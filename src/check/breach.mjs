import {
  BREACH_ACTIONS,
  RECORD_ID_REGEX,
  STATE_FILES,
  isPlainObject,
  isValidIsoTimestamp,
  validateBreachReviewRecord,
} from '../vault/contract.mjs';
import { scanPrivacyViolations } from '../vault/lint.mjs';
import {
  appendJsonlConfined,
  checkWritableFileConfined,
  loadAllChecksDocuments,
  parseJsonlStrict,
  readConfinedUtf8,
  resolveVaultRoot,
} from './vault-io.mjs';

const BREACH_ACTION_SET = new Set(BREACH_ACTIONS);

function failBreach(code, message, extra = {}) {
  return Object.freeze({
    ok: false,
    vaultRoot: extra.vaultRoot ?? null,
    code,
    path: extra.path ?? '.',
    message,
    ...(extra.errors ? { errors: Object.freeze(extra.errors.map((e) => Object.freeze(e))) } : {}),
  });
}

/**
 * Appends a human breach review judgment (`confirm | dismiss | clear`) to
 * `state/breach-reviews.jsonl`. Strictly never mutates `lens/`, `checks/`, or `world/`.
 */
export function recordBreachReview(dirPath, action, checkId, options = {}) {
  if (!isPlainObject(options)) {
    return failBreach('INVALID_OPTIONS', 'recordBreachReview options must be a plain object');
  }

  if (typeof action !== 'string' || !BREACH_ACTION_SET.has(action)) {
    return failBreach(
      'INVALID_BREACH_ACTION',
      `Breach review action must be one of: ${BREACH_ACTIONS.join(', ')}`
    );
  }

  if (typeof checkId !== 'string' || !RECORD_ID_REGEX.test(checkId)) {
    return failBreach(
      'INVALID_CHECK_ID',
      'check-id must be a valid non-empty identifier string'
    );
  }

  const note = options.note;
  if (typeof note !== 'string' || note.trim().length === 0 || note.includes('\0')) {
    return failBreach(
      'INVALID_REVIEW_NOTE',
      'Breach review --note must be a non-empty string without NUL bytes'
    );
  }

  const reviewer = options.reviewer;
  if (
    reviewer !== undefined &&
    (typeof reviewer !== 'string' || reviewer.trim().length === 0 || reviewer.includes('\0'))
  ) {
    return failBreach(
      'INVALID_REVIEWER',
      'Breach review --reviewer must be a non-empty string without NUL bytes when present'
    );
  }

  const reviewedAt =
    options.reviewedAt !== undefined
      ? options.reviewedAt
      : options.at !== undefined
        ? options.at
        : new Date().toISOString();
  if (!isValidIsoTimestamp(reviewedAt)) {
    return failBreach(
      'INVALID_TIMESTAMP',
      `Review timestamp "${String(reviewedAt)}" must be a valid ISO date or RFC-3339 timestamp`
    );
  }

  const privacyErrors = [
    ...scanPrivacyViolations(note, '--note'),
    ...(reviewer !== undefined ? scanPrivacyViolations(reviewer, '--reviewer') : []),
  ];
  if (privacyErrors.length > 0) {
    return failBreach(
      privacyErrors[0].code,
      `Privacy violation rejected in breach review input: ${privacyErrors[0].message}`,
      { path: privacyErrors[0].path, errors: privacyErrors }
    );
  }

  const rootRes = resolveVaultRoot(dirPath);
  if (!rootRes.ok) {
    return failBreach(rootRes.code, rootRes.message, { path: rootRes.path });
  }
  const realRoot = rootRes.vaultRoot;

  // Verify state/breach-reviews.jsonl exists as a real non-symlink file and is valid JSONL
  const reviewsSegments = STATE_FILES.BREACH_REVIEWS.split('/');
  const reviewsRead = readConfinedUtf8(realRoot, reviewsSegments, {
    mustExist: true,
    allowLeafSymlink: false,
  });
  if (!reviewsRead.ok) {
    const code =
      reviewsRead.code === 'ENOENT' ? 'MISSING_REQUIRED_STATE_FILE' : reviewsRead.code;
    return failBreach(code, reviewsRead.message, {
      vaultRoot: realRoot,
      path: reviewsRead.path,
    });
  }

  const parsedReviews = parseJsonlStrict(STATE_FILES.BREACH_REVIEWS, reviewsRead.text);
  if (!parsedReviews.ok) {
    return failBreach(parsedReviews.code, parsedReviews.message, {
      vaultRoot: realRoot,
      path: parsedReviews.path,
    });
  }
  for (const { lineNum, record } of parsedReviews.entries) {
    const errs = validateBreachReviewRecord(record);
    if (errs.length > 0) {
      return failBreach(
        errs[0].code,
        `${STATE_FILES.BREACH_REVIEWS}:${lineNum}: ${errs[0].message}`,
        { vaultRoot: realRoot, path: `${STATE_FILES.BREACH_REVIEWS}:${lineNum}` }
      );
    }
  }

  // Verify check_id exists (and is unique) in checks/*.checks.json
  const checksRes = loadAllChecksDocuments(realRoot, { allowLeafSymlink: true });
  if (!checksRes.ok) {
    return failBreach(checksRes.code, checksRes.message, {
      vaultRoot: realRoot,
      path: checksRes.path,
    });
  }

  let foundEntityId = null;
  for (const docEntry of checksRes.documents) {
    for (const spec of docEntry.doc.checks) {
      if (spec && spec.check_id === checkId) {
        foundEntityId = docEntry.entityId;
        break;
      }
    }
    if (foundEntityId) break;
  }

  if (!foundEntityId) {
    return failBreach(
      'CHECK_NOT_FOUND',
      `No check with check_id "${checkId}" found in checks/*.checks.json`,
      { vaultRoot: realRoot, path: 'checks' }
    );
  }

  const reviewEntry = {
    check_id: checkId,
    action,
    note: note.trim(),
    ...(reviewer !== undefined ? { reviewer: reviewer.trim() } : {}),
    reviewed_at: reviewedAt,
  };

  const entryErrs = validateBreachReviewRecord(reviewEntry);
  if (entryErrs.length > 0) {
    return failBreach(entryErrs[0].code, entryErrs[0].message, {
      vaultRoot: realRoot,
      path: STATE_FILES.BREACH_REVIEWS,
    });
  }

  const serializedPrivacy = scanPrivacyViolations(
    JSON.stringify(reviewEntry),
    STATE_FILES.BREACH_REVIEWS
  );
  if (serializedPrivacy.length > 0) {
    return failBreach(
      serializedPrivacy[0].code,
      `Privacy violation rejected in breach review record: ${serializedPrivacy[0].message}`,
      { vaultRoot: realRoot, path: STATE_FILES.BREACH_REVIEWS, errors: serializedPrivacy }
    );
  }

  const writable = checkWritableFileConfined(realRoot, reviewsSegments);
  if (!writable.ok) {
    return failBreach(writable.code, writable.message, {
      vaultRoot: realRoot,
      path: writable.path,
    });
  }

  const appendRes = appendJsonlConfined(realRoot, reviewsSegments, reviewEntry);
  if (!appendRes.ok) {
    return failBreach(appendRes.code, appendRes.message, {
      vaultRoot: realRoot,
      path: appendRes.path,
    });
  }

  return Object.freeze({
    ok: true,
    vaultRoot: realRoot,
    entity_id: foundEntityId,
    review: Object.freeze(reviewEntry),
  });
}
