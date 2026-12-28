import fs from 'node:fs';
import path from 'node:path';

import {
  RECORD_ID_REGEX,
  STATE_FILES,
  isPlainObject,
  isValidIsoTimestamp,
  validateApprovalRecord,
  validateCheckSpec,
} from '../vault/contract.mjs';
import { scanPrivacyViolations } from '../vault/lint.mjs';
import { computeSpecHash } from './canonical.mjs';
import {
  appendJsonlConfined,
  checkWritableFileConfined,
  loadAllChecksDocuments,
  loadEntityRecord,
  parseJsonlStrict,
  readConfinedUtf8,
  resolveConfinedPath,
  resolveVaultRoot,
  writeFileAtomicConfined,
} from './vault-io.mjs';

const DEFAULT_APPROVER = 'operator';

function failActivate(code, message, extra = {}) {
  return Object.freeze({
    ok: false,
    vaultRoot: extra.vaultRoot ?? null,
    code,
    path: extra.path ?? '.',
    message,
    ...(extra.errors ? { errors: Object.freeze(extra.errors.map((e) => Object.freeze(e))) } : {}),
  });
}

export function activateCheck(dirPath, checkId, options = {}) {
  if (!isPlainObject(options)) {
    return failActivate('INVALID_OPTIONS', 'activateCheck options must be a plain object');
  }

  if (typeof checkId !== 'string' || !RECORD_ID_REGEX.test(checkId)) {
    return failActivate(
      'INVALID_CHECK_ID',
      'check-id must be a valid non-empty identifier string'
    );
  }

  const approvalRef = options.approvalRef ?? options.ref;
  if (
    typeof approvalRef !== 'string' ||
    approvalRef.trim().length === 0 ||
    approvalRef.includes('\0')
  ) {
    return failActivate(
      'INVALID_APPROVAL_REF',
      'Approval reference (--ref) must be a non-empty string without NUL bytes'
    );
  }

  const approver =
    options.approver !== undefined ? options.approver : DEFAULT_APPROVER;
  if (
    typeof approver !== 'string' ||
    approver.trim().length === 0 ||
    approver.includes('\0')
  ) {
    return failActivate(
      'INVALID_APPROVER',
      'Approver (--approver) must be a non-empty string without NUL bytes'
    );
  }

  const approvedAt =
    options.approvedAt !== undefined
      ? options.approvedAt
      : options.at !== undefined
        ? options.at
        : new Date().toISOString();
  if (!isValidIsoTimestamp(approvedAt)) {
    return failActivate(
      'INVALID_TIMESTAMP',
      `Approval timestamp "${String(approvedAt)}" must be a valid ISO date or RFC-3339 timestamp`
    );
  }

  const privacyChecks = [
    ...scanPrivacyViolations(approvalRef, '--ref'),
    ...scanPrivacyViolations(approver, '--approver'),
  ];
  if (privacyChecks.length > 0) {
    return failActivate(
      privacyChecks[0].code,
      `Privacy violation rejected in activation metadata: ${privacyChecks[0].message}`,
      { path: privacyChecks[0].path, errors: privacyChecks }
    );
  }

  const rootRes = resolveVaultRoot(dirPath);
  if (!rootRes.ok) {
    return failActivate(rootRes.code, rootRes.message, { path: rootRes.path });
  }
  const realRoot = rootRes.vaultRoot;

  // Verify state/approvals.jsonl exists as a real non-symlink file and is valid JSONL
  const approvalsSegments = STATE_FILES.APPROVALS.split('/');
  const approvalsRead = readConfinedUtf8(realRoot, approvalsSegments, {
    mustExist: true,
    allowLeafSymlink: false,
  });
  if (!approvalsRead.ok) {
    const code =
      approvalsRead.code === 'ENOENT' ? 'MISSING_REQUIRED_STATE_FILE' : approvalsRead.code;
    return failActivate(code, approvalsRead.message, {
      vaultRoot: realRoot,
      path: approvalsRead.path,
    });
  }

  const parsedApprovals = parseJsonlStrict(STATE_FILES.APPROVALS, approvalsRead.text);
  if (!parsedApprovals.ok) {
    return failActivate(parsedApprovals.code, parsedApprovals.message, {
      vaultRoot: realRoot,
      path: parsedApprovals.path,
    });
  }
  for (const { lineNum, record } of parsedApprovals.entries) {
    const errs = validateApprovalRecord(record);
    if (errs.length > 0) {
      return failActivate(errs[0].code, `${STATE_FILES.APPROVALS}:${lineNum}: ${errs[0].message}`, {
        vaultRoot: realRoot,
        path: `${STATE_FILES.APPROVALS}:${lineNum}`,
      });
    }
  }

  // Load all checks/*.checks.json documents (enforces fence & duplicate check_id guard)
  const checksRes = loadAllChecksDocuments(realRoot);
  if (!checksRes.ok) {
    return failActivate(checksRes.code, checksRes.message, {
      vaultRoot: realRoot,
      path: checksRes.path,
    });
  }

  let matchedDoc = null;
  let matchedIndex = -1;
  for (const entry of checksRes.documents) {
    for (let i = 0; i < entry.doc.checks.length; i += 1) {
      const candidate = entry.doc.checks[i];
      if (candidate && candidate.check_id === checkId) {
        matchedDoc = entry;
        matchedIndex = i;
        break;
      }
    }
    if (matchedDoc) break;
  }

  if (!matchedDoc) {
    return failActivate(
      'CHECK_NOT_FOUND',
      `No check with check_id "${checkId}" found in checks/*.checks.json`,
      { vaultRoot: realRoot, path: 'checks' }
    );
  }

  const spec = matchedDoc.doc.checks[matchedIndex];
  const specErrs = validateCheckSpec(spec, matchedDoc.entityId);
  if (specErrs.length > 0) {
    return failActivate(
      'INVALID_CHECK_SPEC',
      `Check "${checkId}" failed validation: ${specErrs[0].message}`,
      {
        vaultRoot: realRoot,
        path: `${matchedDoc.relPath}#checks[${matchedIndex}]`,
        errors: specErrs,
      }
    );
  }

  // Enforce entity reporting-cadence freshness SLA ceiling (120d quarterly, 210d semi-annual)
  const entityRes = loadEntityRecord(realRoot, matchedDoc.entityId);
  if (!entityRes.ok) {
    return failActivate(entityRes.code, entityRes.message, {
      vaultRoot: realRoot,
      path: entityRes.path,
    });
  }
  if (spec.freshness_sla_days > entityRes.cadenceMaxDays) {
    return failActivate(
      'FRESHNESS_SLA_EXCEEDS_CADENCE_CEILING',
      `Check "${checkId}" freshness_sla_days (${spec.freshness_sla_days}) exceeds entity "${matchedDoc.entityId}" ${entityRes.entity.reporting_cadence} cadence ceiling (${entityRes.cadenceMaxDays}d)`,
      {
        vaultRoot: realRoot,
        path: `${matchedDoc.relPath}#checks[${matchedIndex}]`,
      }
    );
  }

  let specHash;
  try {
    specHash = computeSpecHash(spec);
  } catch (err) {
    return failActivate(
      'CANONICAL_HASH_ERROR',
      `Failed to compute canonical SHA-256 spec_hash for "${checkId}": ${err.message}`,
      { vaultRoot: realRoot, path: matchedDoc.relPath }
    );
  }

  const approvalRecord = {
    check_id: checkId,
    spec_hash: specHash,
    approver: approver.trim(),
    approval_ref: approvalRef.trim(),
    approved_at: approvedAt,
  };

  const approvalErrs = validateApprovalRecord(approvalRecord);
  if (approvalErrs.length > 0) {
    return failActivate(approvalErrs[0].code, approvalErrs[0].message, {
      vaultRoot: realRoot,
      path: STATE_FILES.APPROVALS,
    });
  }

  const serializedApproval = JSON.stringify(approvalRecord);
  const serializedPrivacyErrs = scanPrivacyViolations(serializedApproval, STATE_FILES.APPROVALS);
  if (serializedPrivacyErrs.length > 0) {
    return failActivate(
      serializedPrivacyErrs[0].code,
      `Privacy violation rejected in approval record: ${serializedPrivacyErrs[0].message}`,
      { vaultRoot: realRoot, path: STATE_FILES.APPROVALS, errors: serializedPrivacyErrs }
    );
  }

  // Pre-check writability of target state/approvals.jsonl and target checks file (if status flips)
  const approvalsWritable = checkWritableFileConfined(realRoot, approvalsSegments);
  if (!approvalsWritable.ok) {
    return failActivate(approvalsWritable.code, approvalsWritable.message, {
      vaultRoot: realRoot,
      path: approvalsWritable.path,
    });
  }

  const previousStatus = spec.status;
  const needsStatusFlip = previousStatus !== 'active';
  const checkFileSegments = ['checks', matchedDoc.fileName];

  if (needsStatusFlip) {
    const checkFileWritable = checkWritableFileConfined(realRoot, checkFileSegments);
    if (!checkFileWritable.ok) {
      return failActivate(checkFileWritable.code, checkFileWritable.message, {
        vaultRoot: realRoot,
        path: checkFileWritable.path,
      });
    }
    const checksDir = resolveConfinedPath(realRoot, ['checks'], {
      mustExist: true,
      expectType: 'dir',
      allowLeafSymlink: false,
    });
    if (!checksDir.ok) {
      return failActivate(checksDir.code, checksDir.message, {
        vaultRoot: realRoot,
        path: checksDir.path,
      });
    }
    try {
      fs.accessSync(path.dirname(checkFileWritable.fullPath), fs.constants.W_OK);
    } catch (err) {
      return failActivate(
        'IO_WRITE_ERROR',
        `Directory "checks" is not writable (${err?.code || 'ERR'}): ${err.message}`,
        { vaultRoot: realRoot, path: 'checks' }
      );
    }
  }

  // Append approval first, then atomically flip check status to active when needed
  const appendRes = appendJsonlConfined(realRoot, approvalsSegments, approvalRecord);
  if (!appendRes.ok) {
    return failActivate(appendRes.code, appendRes.message, {
      vaultRoot: realRoot,
      path: appendRes.path,
    });
  }

  if (needsStatusFlip) {
    const updatedChecks = matchedDoc.doc.checks.map((item, idx) =>
      idx === matchedIndex ? { ...item, status: 'active' } : item
    );
    const updatedDoc = { ...matchedDoc.doc, checks: updatedChecks };
    const writeRes = writeFileAtomicConfined(
      realRoot,
      checkFileSegments,
      `${JSON.stringify(updatedDoc, null, 2)}\n`
    );
    if (!writeRes.ok) {
      return failActivate(writeRes.code, writeRes.message, {
        vaultRoot: realRoot,
        path: writeRes.path,
      });
    }
  }

  return Object.freeze({
    ok: true,
    vaultRoot: realRoot,
    check_id: checkId,
    entity_id: matchedDoc.entityId,
    previous_status: previousStatus,
    status: 'active',
    reapproved: !needsStatusFlip,
    spec_hash: specHash,
    approval: Object.freeze(approvalRecord),
  });
}
