import {
  format,
  parseDecimal,
  tryDecimal,
} from '../decimal/index.mjs';
import {
  CHECK_STATES,
  CHECK_STATUSES,
  RECORD_ID_REGEX,
  STATE_FILES,
  isPlainObject,
  isValidIsoDate,
  isValidIsoTimestamp,
  validateApprovalRecord,
  validateCheckSpec,
  validateLastRunDocument,
} from '../vault/contract.mjs';
import {
  DEFAULT_DIV_SCALE,
  DEFAULT_ROUNDING_MODE,
  compareDecimal,
  evaluateAst,
} from './ast.mjs';
import { computeSpecHash } from './canonical.mjs';
import {
  computeDaysBetweenIsoDates,
  loadEntityFacts,
  selectActiveFact,
} from './facts.mjs';
import {
  loadAllChecksDocuments,
  loadEntityRecord,
  parseJsonlStrict,
  readConfinedUtf8,
  resolveConfinedPath,
  resolveVaultRoot,
  writeFileAtomicConfined,
} from './vault-io.mjs';

const CHECK_STATUS_SET = new Set(CHECK_STATUSES);

function failEvaluate(code, message, extra = {}) {
  return Object.freeze({
    ok: false,
    vaultRoot: extra.vaultRoot ?? null,
    code,
    path: extra.path ?? '.',
    message,
  });
}

function makeCheckResult({
  check_id,
  entity_id,
  state,
  spec_hash,
  operator,
  threshold,
  evaluated_value,
  reason_code,
  message,
  fact_ids,
  max_age_days,
  freshness_sla_days,
}) {
  const entry = {
    check_id,
    entity_id,
    state,
    spec_hash: spec_hash ?? null,
    operator: operator ?? null,
    threshold: threshold ?? null,
    evaluated_value: evaluated_value ?? null,
    reason_code,
    message,
    fact_ids: Object.freeze([...(fact_ids || [])]),
  };
  if (max_age_days !== undefined) {
    entry.max_age_days = max_age_days;
  }
  if (freshness_sla_days !== undefined) {
    entry.freshness_sla_days = freshness_sla_days;
  }
  return Object.freeze(entry);
}

/**
 * Evaluates all `active` Decimal Checks in a vault deterministically and fail-closed,
 * strictly enforcing:
 *   1. Vault path/symlink fence and structured I/O error handling
 *   2. Quarantine of `world/claims/` (never opened or read)
 *   3. Precedence: TAMPER_OR_UNAPPROVED > INCOMPLETE > STALE > BREACH / PASS
 *   4. Persistence of `state/last-run.json` conforming to src/vault/contract.mjs
 */
export function evaluateVaultChecks(dirPath, options = {}) {
  if (!isPlainObject(options)) {
    return failEvaluate('INVALID_OPTIONS', 'evaluateVaultChecks options must be a plain object');
  }

  let asOfDate;
  if (options.asOf !== undefined) {
    if (!isValidIsoDate(options.asOf)) {
      return failEvaluate(
        'INVALID_AS_OF_DATE',
        `--as-of "${String(options.asOf)}" must be a valid YYYY-MM-DD calendar date`
      );
    }
    asOfDate = options.asOf;
  } else {
    asOfDate = new Date().toISOString().slice(0, 10);
  }

  let ranAt;
  if (options.ranAt !== undefined) {
    if (!isValidIsoTimestamp(options.ranAt)) {
      return failEvaluate(
        'INVALID_TIMESTAMP',
        `ranAt "${String(options.ranAt)}" must be a valid ISO date or RFC-3339 timestamp`
      );
    }
    ranAt = options.ranAt;
  } else if (options.asOf !== undefined) {
    ranAt = `${asOfDate}T00:00:00Z`;
  } else {
    ranAt = new Date().toISOString();
  }

  const rootRes = resolveVaultRoot(dirPath);
  if (!rootRes.ok) {
    return failEvaluate(rootRes.code, rootRes.message, { path: rootRes.path });
  }
  const realRoot = rootRes.vaultRoot;

  // Verify required vault directories (never touch world/claims/)
  for (const relSegments of [['world'], ['world', 'entities'], ['world', 'facts'], ['checks'], ['state']]) {
    const dirCheck = resolveConfinedPath(realRoot, relSegments, {
      mustExist: true,
      expectType: 'dir',
      allowLeafSymlink: false,
    });
    if (!dirCheck.ok) {
      const code = dirCheck.code === 'ENOENT' ? 'MISSING_REQUIRED_DIR' : dirCheck.code;
      return failEvaluate(code, dirCheck.message, {
        vaultRoot: realRoot,
        path: dirCheck.path,
      });
    }
  }

  // Verify state/last-run.json exists as a non-symlink regular file
  const lastRunSegments = STATE_FILES.LAST_RUN.split('/');
  const lastRunCheck = resolveConfinedPath(realRoot, lastRunSegments, {
    mustExist: true,
    expectType: 'file',
    allowLeafSymlink: false,
  });
  if (!lastRunCheck.ok) {
    const code =
      lastRunCheck.code === 'ENOENT' ? 'MISSING_REQUIRED_STATE_FILE' : lastRunCheck.code;
    return failEvaluate(code, lastRunCheck.message, {
      vaultRoot: realRoot,
      path: lastRunCheck.path,
    });
  }

  // Load and validate state/approvals.jsonl
  const approvalsSegments = STATE_FILES.APPROVALS.split('/');
  const approvalsRead = readConfinedUtf8(realRoot, approvalsSegments, {
    mustExist: true,
    allowLeafSymlink: false,
  });
  if (!approvalsRead.ok) {
    const code =
      approvalsRead.code === 'ENOENT' ? 'MISSING_REQUIRED_STATE_FILE' : approvalsRead.code;
    return failEvaluate(code, approvalsRead.message, {
      vaultRoot: realRoot,
      path: approvalsRead.path,
    });
  }

  const parsedApprovals = parseJsonlStrict(STATE_FILES.APPROVALS, approvalsRead.text);
  if (!parsedApprovals.ok) {
    return failEvaluate(parsedApprovals.code, parsedApprovals.message, {
      vaultRoot: realRoot,
      path: parsedApprovals.path,
    });
  }

  const latestApprovalByCheckId = new Map();
  for (const { lineNum, record } of parsedApprovals.entries) {
    const errs = validateApprovalRecord(record);
    if (errs.length > 0) {
      return failEvaluate(
        errs[0].code,
        `${STATE_FILES.APPROVALS}:${lineNum}: ${errs[0].message}`,
        { vaultRoot: realRoot, path: `${STATE_FILES.APPROVALS}:${lineNum}` }
      );
    }
    latestApprovalByCheckId.set(record.check_id, record);
  }

  // Load all checks/*.checks.json documents (no symlinks allowed)
  const checksRes = loadAllChecksDocuments(realRoot);
  if (!checksRes.ok) {
    return failEvaluate(checksRes.code, checksRes.message, {
      vaultRoot: realRoot,
      path: checksRes.path,
    });
  }

  const activeChecks = [];
  for (const docEntry of checksRes.documents) {
    for (let i = 0; i < docEntry.doc.checks.length; i += 1) {
      const spec = docEntry.doc.checks[i];
      const specPath = `${docEntry.relPath}#checks[${i}]`;
      if (!isPlainObject(spec)) {
        return failEvaluate(
          'INVALID_CHECK_SCHEMA',
          `${specPath}: Check spec must be a JSON object`,
          { vaultRoot: realRoot, path: specPath }
        );
      }
      if (typeof spec.check_id !== 'string' || !RECORD_ID_REGEX.test(spec.check_id)) {
        return failEvaluate(
          'INVALID_CHECK_ID',
          `${specPath}: check_id must be a valid non-empty identifier string`,
          { vaultRoot: realRoot, path: specPath }
        );
      }
      if (spec.entity_id !== docEntry.entityId) {
        return failEvaluate(
          'ENTITY_ID_MISMATCH',
          `${specPath}: Check entity_id "${String(spec.entity_id)}" does not match file entity "${docEntry.entityId}"`,
          { vaultRoot: realRoot, path: specPath }
        );
      }
      if (typeof spec.status !== 'string' || !CHECK_STATUS_SET.has(spec.status)) {
        return failEvaluate(
          'INVALID_CHECK_STATUS',
          `${specPath}: Check "${spec.check_id}" has invalid status "${String(spec.status)}"; expected one of: ${CHECK_STATUSES.join(', ')}`,
          { vaultRoot: realRoot, path: specPath }
        );
      }
      if (spec.status === 'active') {
        activeChecks.push({
          entityId: docEntry.entityId,
          relPath: docEntry.relPath,
          index: i,
          spec,
        });
      } else {
        const nonActiveErrs = validateCheckSpec(spec, docEntry.entityId);
        if (nonActiveErrs.length > 0) {
          return failEvaluate(
            nonActiveErrs[0].code,
            `${specPath}: ${nonActiveErrs[0].message}`,
            { vaultRoot: realRoot, path: specPath }
          );
        }
      }
    }
  }

  activeChecks.sort((a, b) => {
    if (a.entityId !== b.entityId) return a.entityId < b.entityId ? -1 : 1;
    const idA = String(a.spec.check_id ?? '');
    const idB = String(b.spec.check_id ?? '');
    return idA < idB ? -1 : idA > idB ? 1 : 0;
  });

  const entityMetaCache = new Map();
  const entityFactsCache = new Map();
  const results = [];

  for (const item of activeChecks) {
    const { entityId, spec } = item;
    const checkId = typeof spec.check_id === 'string' ? spec.check_id : `unknown-${item.index}`;
    const rawThreshold = typeof spec.threshold === 'string' ? spec.threshold : null;
    const rawOperator = typeof spec.operator === 'string' ? spec.operator : null;

    // Stage 1 (Highest Precedence): Canonical SHA-256 spec_hash integrity check
    let specHash = null;
    try {
      specHash = computeSpecHash(spec);
    } catch (err) {
      results.push(
        makeCheckResult({
          check_id: checkId,
          entity_id: entityId,
          state: 'TAMPER_OR_UNAPPROVED',
          spec_hash: null,
          operator: null,
          threshold: null,
          evaluated_value: null,
          reason_code: 'UNHASHABLE_CHECK_SPEC',
          message: `Active check "${checkId}" cannot be canonically hashed: ${err.message}`,
          fact_ids: [],
        })
      );
      continue;
    }

    const latestApproval = latestApprovalByCheckId.get(checkId);
    if (!latestApproval) {
      results.push(
        makeCheckResult({
          check_id: checkId,
          entity_id: entityId,
          state: 'TAMPER_OR_UNAPPROVED',
          spec_hash: specHash,
          operator: null,
          threshold: null,
          evaluated_value: null,
          reason_code: 'UNAPPROVED_CHECK',
          message: `Active check "${checkId}" has no approval record in ${STATE_FILES.APPROVALS}`,
          fact_ids: [],
        })
      );
      continue;
    }

    if (latestApproval.spec_hash !== specHash) {
      results.push(
        makeCheckResult({
          check_id: checkId,
          entity_id: entityId,
          state: 'TAMPER_OR_UNAPPROVED',
          spec_hash: specHash,
          operator: null,
          threshold: null,
          evaluated_value: null,
          reason_code: 'SPEC_HASH_MISMATCH',
          message: `Active check "${checkId}" spec_hash "${specHash}" does not match latest approved hash "${latestApproval.spec_hash}"`,
          fact_ids: [],
        })
      );
      continue;
    }

    // Stage 2: Spec validation, fact resolution, AST evaluation, currency & basis match -> INCOMPLETE
    const specErrs = validateCheckSpec(spec, entityId);
    if (specErrs.length > 0) {
      results.push(
        makeCheckResult({
          check_id: checkId,
          entity_id: entityId,
          state: 'INCOMPLETE',
          spec_hash: specHash,
          operator: rawOperator,
          threshold: rawThreshold,
          evaluated_value: null,
          reason_code: specErrs[0].code,
          message: `Check spec invalid: ${specErrs[0].message}`,
          fact_ids: [],
        })
      );
      continue;
    }

    let entityMeta = entityMetaCache.get(entityId);
    if (!entityMeta) {
      entityMeta = loadEntityRecord(realRoot, entityId);
      entityMetaCache.set(entityId, entityMeta);
    }

    if (!entityMeta.ok) {
      if (entityMeta.fatal) {
        return failEvaluate(entityMeta.code, entityMeta.message, {
          vaultRoot: realRoot,
          path: entityMeta.path,
        });
      }
      results.push(
        makeCheckResult({
          check_id: checkId,
          entity_id: entityId,
          state: 'INCOMPLETE',
          spec_hash: specHash,
          operator: spec.operator,
          threshold: spec.threshold,
          evaluated_value: null,
          reason_code: entityMeta.code,
          message: entityMeta.message,
          fact_ids: [],
        })
      );
      continue;
    }

    const effectiveSlaDays = Math.min(spec.freshness_sla_days, entityMeta.cadenceMaxDays);

    let factsBundle = entityFactsCache.get(entityId);
    if (!factsBundle) {
      factsBundle = loadEntityFacts(realRoot, entityId);
      entityFactsCache.set(entityId, factsBundle);
    }

    if (!factsBundle.ok) {
      if (factsBundle.fatal) {
        return failEvaluate(factsBundle.code, factsBundle.message, {
          vaultRoot: realRoot,
          path: factsBundle.path,
        });
      }
      results.push(
        makeCheckResult({
          check_id: checkId,
          entity_id: entityId,
          state: 'INCOMPLETE',
          spec_hash: specHash,
          operator: spec.operator,
          threshold: spec.threshold,
          evaluated_value: null,
          reason_code: factsBundle.code,
          message: factsBundle.message,
          fact_ids: [],
        })
      );
      continue;
    }

    const defaultScale =
      Object.hasOwn(spec, 'scale') && spec.scale !== undefined
        ? spec.scale
        : DEFAULT_DIV_SCALE;
    const defaultRounding =
      Object.hasOwn(spec, 'rounding') && spec.rounding !== undefined
        ? spec.rounding
        : DEFAULT_ROUNDING_MODE;

    const astResult = evaluateAst(spec.expression, {
      defaultScale,
      defaultRounding,
      resolveFact(metric, periodEnd) {
        const selected = selectActiveFact(factsBundle.activeByMetric, metric, periodEnd);
        if (!selected.ok) {
          return selected;
        }
        const fact = selected.fact;
        if (fact.currency !== spec.expected_currency) {
          return {
            ok: false,
            code: 'CURRENCY_MISMATCH',
            message: `Fact "${fact.fact_id}" (${metric}) currency "${fact.currency}" does not match expected currency "${spec.expected_currency}"`,
          };
        }
        if (fact.accounting_basis !== spec.expected_accounting_basis) {
          return {
            ok: false,
            code: 'ACCOUNTING_BASIS_MISMATCH',
            message: `Fact "${fact.fact_id}" (${metric}) accounting_basis "${fact.accounting_basis}" does not match expected basis "${spec.expected_accounting_basis}"`,
          };
        }
        const periodAgeDays = computeDaysBetweenIsoDates(fact.period_end, asOfDate);
        if (periodAgeDays < 0) {
          return {
            ok: false,
            code: 'FUTURE_PERIOD_END_AS_OF',
            message: `Fact "${fact.fact_id}" (${metric}) period_end "${fact.period_end}" is after evaluation as-of date "${asOfDate}"`,
          };
        }
        const ageDays = computeDaysBetweenIsoDates(fact.filed_at, asOfDate);
        if (ageDays < 0) {
          return {
            ok: false,
            code: 'FUTURE_FACT_AS_OF',
            message: `Fact "${fact.fact_id}" (${metric}) filed_at "${fact.filed_at}" is after evaluation as-of date "${asOfDate}"`,
          };
        }
        if (computeDaysBetweenIsoDates(fact.period_end, fact.filed_at) < 0) {
          return {
            ok: false,
            code: 'INVALID_FACT_DATES',
            message: `Fact "${fact.fact_id}" (${metric}) filed_at "${fact.filed_at}" precedes period_end "${fact.period_end}"`,
          };
        }
        const decRes = tryDecimal(() => parseDecimal(fact.value));
        if (!decRes.ok) {
          return {
            ok: false,
            code: decRes.code,
            message: decRes.message,
          };
        }
        return {
          ok: true,
          fact,
          decimal: decRes.value,
          currency: fact.currency,
        };
      },
    });

    if (!astResult.ok) {
      results.push(
        makeCheckResult({
          check_id: checkId,
          entity_id: entityId,
          state: 'INCOMPLETE',
          spec_hash: specHash,
          operator: spec.operator,
          threshold: spec.threshold,
          evaluated_value: null,
          reason_code: astResult.code,
          message: astResult.message,
          fact_ids: [],
        })
      );
      continue;
    }

    const thresholdRes = tryDecimal(() => parseDecimal(spec.threshold));
    if (!thresholdRes.ok) {
      results.push(
        makeCheckResult({
          check_id: checkId,
          entity_id: entityId,
          state: 'INCOMPLETE',
          spec_hash: specHash,
          operator: spec.operator,
          threshold: spec.threshold,
          evaluated_value: format(astResult.value),
          reason_code: thresholdRes.code,
          message: thresholdRes.message,
          fact_ids: [],
        })
      );
      continue;
    }

    // Collect deduplicated referenced facts sorted by fact_id
    const uniqueFactsById = new Map();
    for (const fact of astResult.usedFacts) {
      if (fact && typeof fact.fact_id === 'string') {
        uniqueFactsById.set(fact.fact_id, fact);
      }
    }
    const usedFactIds = [...uniqueFactsById.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

    // Stage 3: Freshness SLA check -> STALE (checked AFTER INCOMPLETE guards pass!)
    let maxAgeDays = 0;
    const staleFacts = [];
    for (const factId of usedFactIds) {
      const fact = uniqueFactsById.get(factId);
      const ageDays = computeDaysBetweenIsoDates(fact.filed_at, asOfDate);
      if (ageDays > maxAgeDays) {
        maxAgeDays = ageDays;
      }
      if (ageDays > effectiveSlaDays) {
        staleFacts.push({ fact_id: factId, filed_at: fact.filed_at, age_days: ageDays });
      }
    }

    if (staleFacts.length > 0) {
      const detail = staleFacts
        .map((s) => `${s.fact_id} (filed ${s.filed_at}, ${s.age_days}d > ${effectiveSlaDays}d)`)
        .join('; ');
      results.push(
        makeCheckResult({
          check_id: checkId,
          entity_id: entityId,
          state: 'STALE',
          spec_hash: specHash,
          operator: spec.operator,
          threshold: spec.threshold,
          evaluated_value: format(astResult.value),
          reason_code: 'FRESHNESS_SLA_EXCEEDED',
          message: `Freshness SLA (${effectiveSlaDays}d) exceeded as of ${asOfDate}: ${detail}`,
          fact_ids: usedFactIds,
          max_age_days: maxAgeDays,
          freshness_sla_days: effectiveSlaDays,
        })
      );
      continue;
    }

    // Stage 4: Deterministic exact-decimal comparison -> PASS or BREACH
    const passed = compareDecimal(astResult.value, spec.operator, thresholdRes.value);
    const formattedVal = format(astResult.value);

    results.push(
      makeCheckResult({
        check_id: checkId,
        entity_id: entityId,
        state: passed ? 'PASS' : 'BREACH',
        spec_hash: specHash,
        operator: spec.operator,
        threshold: spec.threshold,
        evaluated_value: formattedVal,
        reason_code: passed ? 'CHECK_PASSED' : 'THRESHOLD_BREACHED',
        message: passed
          ? `Check passed: ${formattedVal} ${spec.operator} ${spec.threshold}`
          : `Check breach candidate for human review: ${formattedVal} failed ${spec.operator} ${spec.threshold}`,
        fact_ids: usedFactIds,
        max_age_days: maxAgeDays,
        freshness_sla_days: effectiveSlaDays,
      })
    );
  }

  const summary = {
    total_active: results.length,
  };
  for (const st of CHECK_STATES) {
    summary[st] = 0;
  }
  for (const r of results) {
    summary[r.state] += 1;
  }

  const lastRunDoc = {
    schema_version: 1,
    ran_at: ranAt,
    as_of: asOfDate,
    summary,
    results,
  };

  const docErrs = validateLastRunDocument(lastRunDoc);
  if (docErrs.length > 0) {
    return failEvaluate(
      docErrs[0].code,
      `Generated last-run.json failed contract validation: ${docErrs[0].message}`,
      { vaultRoot: realRoot, path: STATE_FILES.LAST_RUN }
    );
  }

  const writeRes = writeFileAtomicConfined(
    realRoot,
    lastRunSegments,
    `${JSON.stringify(lastRunDoc, null, 2)}\n`
  );
  if (!writeRes.ok) {
    return failEvaluate(writeRes.code, writeRes.message, {
      vaultRoot: realRoot,
      path: writeRes.path,
    });
  }

  return Object.freeze({
    ok: true,
    vaultRoot: realRoot,
    ran_at: ranAt,
    as_of: asOfDate,
    summary: Object.freeze(summary),
    results: Object.freeze(results),
  });
}
