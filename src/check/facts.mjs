import {
  isValidEntityId,
  isValidIsoDate,
  validateFactRecord,
} from '../vault/contract.mjs';
import { parseJsonlStrict, readConfinedUtf8 } from './vault-io.mjs';

/**
 * Exact proleptic Gregorian civil-date to integer day number (1970-01-01 = 0).
 * Avoids JS Date.UTC two-digit year legacy mapping (years 1..99 -> 1901..1999).
 */
function daysFromCivil(year, month, day) {
  const y = month <= 2 ? year - 1 : year;
  const era = Math.floor(y / 400);
  const yoe = y - era * 400;
  const doy = Math.floor((153 * (month + (month > 2 ? -3 : 9)) + 2) / 5) + day - 1;
  const doe = yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy;
  return era * 146097 + doe - 719468;
}

function parseIsoDayNumber(isoDate) {
  const year = parseInt(isoDate.slice(0, 4), 10);
  const month = parseInt(isoDate.slice(5, 7), 10);
  const day = parseInt(isoDate.slice(8, 10), 10);
  return daysFromCivil(year, month, day);
}

export function computeDaysBetweenIsoDates(fromIsoDate, toIsoDate) {
  if (!isValidIsoDate(fromIsoDate)) {
    throw new RangeError(`Invalid ISO date: "${String(fromIsoDate)}"`);
  }
  if (!isValidIsoDate(toIsoDate)) {
    throw new RangeError(`Invalid ISO date: "${String(toIsoDate)}"`);
  }
  return parseIsoDayNumber(toIsoDate) - parseIsoDayNumber(fromIsoDate);
}

/**
 * Validates fact records and resolves their `supersedes` DAG.
 * Fails closed on invalid provenance/schema, duplicate fact IDs, self-references,
 * dangling targets, cross-metric supersession, cycles, and supersession forks.
 */
export function resolveActiveFacts(records, entityId) {
  if (!Array.isArray(records)) {
    return {
      ok: false,
      code: 'INVALID_FACTS_LIST',
      message: 'Facts input must be an array of fact records',
    };
  }

  const byId = new Map();
  const indexById = new Map();

  for (let i = 0; i < records.length; i += 1) {
    const record = records[i];
    const errs = validateFactRecord(record, entityId);
    if (errs.length > 0) {
      return {
        ok: false,
        code: errs[0].code,
        message: `Fact record #${i + 1}: ${errs[0].message}`,
      };
    }
    if (byId.has(record.fact_id)) {
      return {
        ok: false,
        code: 'DUPLICATE_FACT_ID',
        message: `Duplicate fact_id "${record.fact_id}" in entity "${entityId || record.entity_id}" facts ledger`,
      };
    }
    byId.set(record.fact_id, record);
    indexById.set(record.fact_id, i);
  }

  const supersededBy = new Map();

  for (const record of records) {
    if (record.supersedes === undefined || record.supersedes === null) continue;
    const targetId = record.supersedes;

    if (record.fact_id === targetId) {
      return {
        ok: false,
        code: 'SUPERSEDES_SELF_REF',
        message: `Fact "${record.fact_id}" cannot supersede itself`,
      };
    }

    const targetRecord = byId.get(targetId);
    if (!targetRecord) {
      return {
        ok: false,
        code: 'SUPERSEDES_DANGLING_REF',
        message: `Fact "${record.fact_id}" supersedes unknown fact_id "${targetId}"`,
      };
    }

    if (record.metric !== targetRecord.metric) {
      return {
        ok: false,
        code: 'SUPERSEDES_METRIC_MISMATCH',
        message: `Fact "${record.fact_id}" (metric "${record.metric}") cannot supersede "${targetId}" (metric "${targetRecord.metric}")`,
      };
    }

    const visited = new Set([record.fact_id]);
    let cursor = targetId;
    while (cursor !== undefined && cursor !== null) {
      if (visited.has(cursor)) {
        return {
          ok: false,
          code: 'SUPERSEDES_CYCLE',
          message: `Supersedes cycle detected involving fact "${record.fact_id}"`,
        };
      }
      visited.add(cursor);
      const next = byId.get(cursor);
      cursor = next ? next.supersedes : null;
    }

    const list = supersededBy.get(targetId) || [];
    list.push(record.fact_id);
    supersededBy.set(targetId, list);
  }

  for (const [targetId, children] of supersededBy.entries()) {
    if (children.length > 1) {
      return {
        ok: false,
        code: 'SUPERSEDES_FORK',
        message: `Ambiguous supersession fork: fact "${targetId}" is superseded by multiple facts (${children.join(', ')})`,
      };
    }
  }

  for (let i = 0; i < records.length; i += 1) {
    const record = records[i];
    if (record.supersedes === undefined || record.supersedes === null) continue;
    const targetIndex = indexById.get(record.supersedes);
    if (targetIndex >= i) {
      return {
        ok: false,
        code: 'SUPERSEDES_ORDER_ERROR',
        message: `Fact "${record.fact_id}" must supersede an earlier fact in append-only ledger`,
      };
    }
  }

  const activeRecords = [];
  const activeByMetric = new Map();

  for (const record of records) {
    if (supersededBy.has(record.fact_id)) continue;
    activeRecords.push(record);
    const list = activeByMetric.get(record.metric) || [];
    list.push(record);
    activeByMetric.set(record.metric, list);
  }

  return {
    ok: true,
    records,
    activeRecords,
    activeByMetric,
  };
}

/**
 * Selects the unique active fact for `(metric, optional periodEnd)`.
 * Fails closed when missing or when competing active facts exist for the same period.
 */
export function selectActiveFact(activeByMetric, metric, periodEnd) {
  const candidates = activeByMetric.get(metric);
  if (!candidates || candidates.length === 0) {
    return {
      ok: false,
      code: 'MISSING_FACT',
      message: `No active fact found for metric "${metric}"${periodEnd ? ` (period_end ${periodEnd})` : ''}`,
    };
  }

  if (periodEnd !== undefined) {
    const matched = candidates.filter((f) => f.period_end === periodEnd);
    if (matched.length === 0) {
      return {
        ok: false,
        code: 'MISSING_FACT',
        message: `No active fact found for metric "${metric}" with period_end "${periodEnd}"`,
      };
    }
    if (matched.length > 1) {
      return {
        ok: false,
        code: 'AMBIGUOUS_ACTIVE_FACTS',
        message: `Ambiguous competing active facts for metric "${metric}" and period_end "${periodEnd}" (${matched.map((f) => f.fact_id).join(', ')})`,
      };
    }
    return { ok: true, fact: matched[0] };
  }

  let maxPeriodEnd = candidates[0].period_end;
  for (let i = 1; i < candidates.length; i += 1) {
    if (candidates[i].period_end > maxPeriodEnd) {
      maxPeriodEnd = candidates[i].period_end;
    }
  }

  const latest = candidates.filter((f) => f.period_end === maxPeriodEnd);
  if (latest.length > 1) {
    return {
      ok: false,
      code: 'AMBIGUOUS_ACTIVE_FACTS',
      message: `Ambiguous competing active facts for metric "${metric}" on period_end "${maxPeriodEnd}" (${latest.map((f) => f.fact_id).join(', ')})`,
    };
  }

  return { ok: true, fact: latest[0] };
}

/**
 * Loads and resolves `world/facts/<entityId>.jsonl` ONLY.
 * Strictly quarantined from `world/claims/` (never opened or referenced)
 * and rejects symlinks, invalid UTF-8, malformed JSONL, and schema-invalid lines
 * as fatal vault corruption.
 */
export function loadEntityFacts(realRoot, entityId) {
  if (!isValidEntityId(entityId)) {
    return {
      ok: false,
      fatal: true,
      code: 'INVALID_ENTITY_ID',
      path: 'world/facts',
      message: `Invalid entity_id "${String(entityId)}"`,
    };
  }

  const relPath = `world/facts/${entityId}.jsonl`;
  const readRes = readConfinedUtf8(realRoot, ['world', 'facts', `${entityId}.jsonl`], {
    mustExist: false,
    allowLeafSymlink: false,
  });

  if (!readRes.ok) {
    return {
      ok: false,
      fatal: true,
      code: readRes.code,
      path: readRes.path || relPath,
      message: readRes.message,
    };
  }

  if (!readRes.exists) {
    return {
      ok: true,
      exists: false,
      records: [],
      activeRecords: [],
      activeByMetric: new Map(),
    };
  }

  const parsed = parseJsonlStrict(relPath, readRes.text);
  if (!parsed.ok) {
    return {
      ok: false,
      fatal: true,
      code: parsed.code,
      path: parsed.path,
      message: parsed.message,
    };
  }

  for (const { lineNum, record } of parsed.entries) {
    const errs = validateFactRecord(record, entityId);
    if (errs.length > 0) {
      return {
        ok: false,
        fatal: true,
        code: errs[0].code,
        path: `${relPath}:${lineNum}`,
        message: `${relPath}:${lineNum}: ${errs[0].message}`,
      };
    }
  }

  const records = parsed.entries.map((e) => e.record);
  const resolved = resolveActiveFacts(records, entityId);
  if (!resolved.ok) {
    return {
      ok: false,
      fatal: false,
      code: resolved.code,
      path: relPath,
      message: resolved.message,
    };
  }

  return {
    ok: true,
    exists: true,
    records: resolved.records,
    activeRecords: resolved.activeRecords,
    activeByMetric: resolved.activeByMetric,
  };
}
