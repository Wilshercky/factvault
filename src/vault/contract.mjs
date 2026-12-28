import { MAX_SCALE, ROUNDING_MODES, parseDecimal, tryDecimal } from '../decimal/index.mjs';

export const VAULT_DIRS = Object.freeze([
  'world/entities',
  'world/facts',
  'world/claims',
  'checks',
  'lens/entities',
  'state',
]);

export const VAULT_RULES_FILENAME = 'VAULT-RULES.md';

export const STATE_FILES = Object.freeze({
  APPROVALS: 'state/approvals.jsonl',
  BREACH_REVIEWS: 'state/breach-reviews.jsonl',
  LAST_RUN: 'state/last-run.json',
});

export const ENTITY_ID_REGEX = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;
export const RECORD_ID_REGEX = /^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$/;
export const CURRENCY_CODE_REGEX = /^[A-Z]{3}$/;
export const SHA256_HEX_REGEX = /^[0-9a-f]{64}$/;

export const PROVENANCE_TIERS = Object.freeze([
  'primary_xbrl',
  'primary_ir_extracted',
]);

export const ACCOUNTING_BASES = Object.freeze([
  'us-gaap',
  'ifrs',
  'non-gaap',
]);

export const CHECK_STATUSES = Object.freeze([
  'proposed',
  'active',
  'paused',
  'retired',
]);

export const REPORTING_CADENCES = Object.freeze([
  'quarterly',
  'semi-annual',
  'annual',
]);

export const BREACH_ACTIONS = Object.freeze([
  'confirm',
  'dismiss',
  'clear',
]);

export const CHECK_STATES = Object.freeze([
  'PASS',
  'BREACH',
  'STALE',
  'INCOMPLETE',
  'TAMPER_OR_UNAPPROVED',
]);

export const CHECK_OPERATORS = Object.freeze([
  'gt',
  'gte',
  'lt',
  'lte',
  'eq',
  'neq',
]);

export const AST_OPERATORS = Object.freeze([
  'fact',
  'literal',
  'add',
  'sub',
  'mul',
  'div',
  'neg',
  'abs',
]);

export const FRESHNESS_SLA_DEFAULTS = Object.freeze({
  quarterly: 120,
  'semi-annual': 210,
});

export function getCadenceFreshnessCeiling(cadence) {
  if (typeof cadence !== 'string') return null;
  if (Object.hasOwn(FRESHNESS_SLA_DEFAULTS, cadence)) {
    return FRESHNESS_SLA_DEFAULTS[cadence];
  }
  return null;
}

const FORBIDDEN_CLAIM_FIELDS_IN_FACT = Object.freeze([
  'claim_id',
  'source_type',
  'recorded_at',
  'summary',
  'status',
]);

export const OPERATOR_NOTES_HEADING = '## Operator Notes';
export const CHECKS_MARKER_START = '<!-- cli:checks:start -->';
export const CHECKS_MARKER_END = '<!-- cli:checks:end -->';

export const MAX_AST_DEPTH = 16;
export const MAX_AST_NODES = 64;

const PROVENANCE_TIER_SET = new Set(PROVENANCE_TIERS);
const ACCOUNTING_BASIS_SET = new Set(ACCOUNTING_BASES);
const CHECK_STATUS_SET = new Set(CHECK_STATUSES);
const REPORTING_CADENCE_SET = new Set(REPORTING_CADENCES);
const BREACH_ACTION_SET = new Set(BREACH_ACTIONS);
const CHECK_STATE_SET = new Set(CHECK_STATES);
const CHECK_OPERATOR_SET = new Set(CHECK_OPERATORS);
const BINARY_AST_OPS = new Set(['add', 'sub', 'mul', 'div']);
const UNARY_AST_OPS = new Set(['neg', 'abs']);
const VALID_ROUNDING_MODE_SET = new Set(Object.values(ROUNDING_MODES));
const FORBIDDEN_PROTOTYPE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const ISO_DATE_REGEX = /^(\d{4})-(\d{2})-(\d{2})$/;
const ISO_TIMESTAMP_REGEX =
  /^(\d{4}-\d{2}-\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|[+-](\d{2}):(\d{2}))$/;
const CONTROL_CHAR_REGEX = /[\x00-\x1f\x7f]/;

export function isPlainObject(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function hasForbiddenPrototypeKey(obj) {
  for (const key of Object.keys(obj)) {
    if (FORBIDDEN_PROTOTYPE_KEYS.has(key)) return key;
  }
  return null;
}

function validateOptionalScaleAndRounding(obj, fieldPath, errors) {
  if (Object.hasOwn(obj, 'scale') && obj.scale !== undefined) {
    if (
      typeof obj.scale !== 'number' ||
      !Number.isInteger(obj.scale) ||
      obj.scale < 0 ||
      obj.scale > MAX_SCALE
    ) {
      errors.push({
        code: 'INVALID_SCALE',
        message: `${fieldPath}.scale must be an integer in [0, ${MAX_SCALE}]`,
      });
    }
  }
  if (Object.hasOwn(obj, 'rounding') && obj.rounding !== undefined) {
    if (typeof obj.rounding !== 'string' || !VALID_ROUNDING_MODE_SET.has(obj.rounding)) {
      errors.push({
        code: 'INVALID_ROUNDING',
        message: `${fieldPath}.rounding must be one of: ${Object.values(ROUNDING_MODES).join(', ')}`,
      });
    }
  }
}

function isNonEmptyString(value) {
  return typeof value === 'string' && value.trim().length > 0;
}

export function isValidEntityId(value) {
  return typeof value === 'string' && ENTITY_ID_REGEX.test(value);
}

export function isSafeFilename(name) {
  if (typeof name !== 'string' || name.length === 0) return false;
  if (name === '.' || name === '..') return false;
  if (name.includes('/') || name.includes('\\') || name.includes('\0')) return false;
  if (name.includes('..')) return false;
  if (CONTROL_CHAR_REGEX.test(name)) return false;
  return true;
}

export function isSafeRelativePath(relPath) {
  if (typeof relPath !== 'string' || relPath.length === 0) return false;
  if (relPath.includes('\\') || relPath.includes('\0')) return false;
  if (relPath.startsWith('/') || relPath.endsWith('/')) return false;
  const parts = relPath.split('/');
  for (const part of parts) {
    if (!isSafeFilename(part)) return false;
  }
  return true;
}

function isLeapYear(year) {
  return (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
}

function daysInMonth(year, month) {
  if (month === 2) return isLeapYear(year) ? 29 : 28;
  if (month === 4 || month === 6 || month === 9 || month === 11) return 30;
  return 31;
}

export function isValidIsoDate(value) {
  if (typeof value !== 'string') return false;
  const match = ISO_DATE_REGEX.exec(value);
  if (!match) return false;
  const year = parseInt(match[1], 10);
  const month = parseInt(match[2], 10);
  const day = parseInt(match[3], 10);
  if (year < 1 || month < 1 || month > 12) return false;
  return day >= 1 && day <= daysInMonth(year, month);
}

export function isValidIsoTimestamp(value) {
  if (typeof value !== 'string') return false;
  if (isValidIsoDate(value)) return true;
  const match = ISO_TIMESTAMP_REGEX.exec(value);
  if (!match) return false;
  const datePart = match[1];
  if (!isValidIsoDate(datePart)) return false;
  const hour = parseInt(match[2], 10);
  const minute = parseInt(match[3], 10);
  const second = parseInt(match[4], 10);
  if (hour > 23 || minute > 59 || second > 59) return false;
  if (match[6] !== 'Z') {
    const tzHour = parseInt(match[7], 10);
    const tzMin = parseInt(match[8], 10);
    if (tzHour > 23 || tzMin > 59) return false;
  }
  return true;
}

export function isValidHttpUrl(value) {
  if (typeof value !== 'string' || value.length === 0 || value.trim() !== value) {
    return false;
  }
  try {
    const parsed = new URL(value);
    return (
      (parsed.protocol === 'https:' || parsed.protocol === 'http:') &&
      parsed.hostname.length > 0
    );
  } catch {
    return false;
  }
}

export function validateExactDecimalString(value, fieldName) {
  if (typeof value === 'number') {
    return {
      ok: false,
      code: 'NUMBER_NOT_ALLOWED',
      message: `${fieldName} must be an exact decimal string, not a JavaScript Number`,
    };
  }
  if (typeof value !== 'string') {
    return {
      ok: false,
      code: 'INVALID_DECIMAL',
      message: `${fieldName} must be a canonical exact decimal string`,
    };
  }
  const parsed = tryDecimal(() => parseDecimal(value));
  if (!parsed.ok) {
    return {
      ok: false,
      code: parsed.code || 'INVALID_DECIMAL',
      message: `${fieldName} is not a valid exact decimal string: ${parsed.message}`,
    };
  }
  return { ok: true, decimal: parsed.value };
}

export function validateAstExpression(node) {
  const errors = [];
  let nodeCount = 0;

  function visit(current, depth, fieldPath) {
    if (depth > MAX_AST_DEPTH) {
      errors.push({
        code: 'AST_MAX_DEPTH_EXCEEDED',
        message: `${fieldPath} exceeds maximum AST depth (${MAX_AST_DEPTH})`,
      });
      return;
    }
    if (!isPlainObject(current)) {
      errors.push({
        code: 'INVALID_AST_NODE',
        message: `${fieldPath} must be a plain JSON AST object (raw expression strings or primitives are forbidden)`,
      });
      return;
    }
    nodeCount += 1;
    if (nodeCount > MAX_AST_NODES) {
      errors.push({
        code: 'AST_MAX_NODES_EXCEEDED',
        message: `${fieldPath} exceeds maximum AST node count (${MAX_AST_NODES})`,
      });
      return;
    }

    const forbiddenKey = hasForbiddenPrototypeKey(current);
    if (forbiddenKey !== null) {
      errors.push({
        code: 'FORBIDDEN_PROTOTYPE_KEY',
        message: `${fieldPath} contains forbidden prototype key "${forbiddenKey}"`,
      });
      return;
    }

    const op = Object.hasOwn(current, 'op') ? current.op : undefined;
    if (typeof op !== 'string') {
      errors.push({
        code: 'INVALID_AST_OP',
        message: `${fieldPath}.op must be a string`,
      });
      return;
    }

    const keys = Object.keys(current);
    if (op === 'fact') {
      const metric = Object.hasOwn(current, 'metric') ? current.metric : undefined;
      if (!isNonEmptyString(metric)) {
        errors.push({
          code: 'INVALID_AST_FACT',
          message: `${fieldPath}.metric must be a non-empty string`,
        });
      }
      if (Object.hasOwn(current, 'period_end') && current.period_end !== undefined) {
        if (!isValidIsoDate(current.period_end)) {
          errors.push({
            code: 'INVALID_ISO_DATE',
            message: `${fieldPath}.period_end "${String(current.period_end)}" must be a valid YYYY-MM-DD calendar date`,
          });
        }
      }
      for (const key of keys) {
        if (key !== 'op' && key !== 'metric' && key !== 'period_end') {
          errors.push({
            code: 'UNEXPECTED_AST_FIELD',
            message: `${fieldPath} contains unexpected field "${key}" for op "fact"`,
          });
        }
      }
      return;
    }

    if (op === 'literal') {
      const literalVal = Object.hasOwn(current, 'value') ? current.value : undefined;
      const decCheck = validateExactDecimalString(literalVal, `${fieldPath}.value`);
      if (!decCheck.ok) {
        errors.push({ code: decCheck.code, message: decCheck.message });
      }
      for (const key of keys) {
        if (key !== 'op' && key !== 'value') {
          errors.push({
            code: 'UNEXPECTED_AST_FIELD',
            message: `${fieldPath} contains unexpected field "${key}" for op "literal"`,
          });
        }
      }
      return;
    }

    if (BINARY_AST_OPS.has(op)) {
      const allowedDivKeys = op === 'div';
      for (const key of keys) {
        const isDivOpt = allowedDivKeys && (key === 'scale' || key === 'rounding');
        if (key !== 'op' && key !== 'left' && key !== 'right' && !isDivOpt) {
          errors.push({
            code: 'UNEXPECTED_AST_FIELD',
            message: `${fieldPath} contains unexpected field "${key}" for op "${op}"`,
          });
        }
      }
      if (allowedDivKeys) {
        validateOptionalScaleAndRounding(current, fieldPath, errors);
      }
      visit(Object.hasOwn(current, 'left') ? current.left : undefined, depth + 1, `${fieldPath}.left`);
      visit(Object.hasOwn(current, 'right') ? current.right : undefined, depth + 1, `${fieldPath}.right`);
      return;
    }

    if (UNARY_AST_OPS.has(op)) {
      for (const key of keys) {
        if (key !== 'op' && key !== 'arg') {
          errors.push({
            code: 'UNEXPECTED_AST_FIELD',
            message: `${fieldPath} contains unexpected field "${key}" for op "${op}"`,
          });
        }
      }
      visit(Object.hasOwn(current, 'arg') ? current.arg : undefined, depth + 1, `${fieldPath}.arg`);
      return;
    }

    errors.push({
      code: 'INVALID_AST_OP',
      message: `${fieldPath}.op "${op}" is not an allowed AST operator`,
    });
  }

  visit(node, 0, 'expression');
  return errors;
}

export function validateEntityRecord(record, expectedEntityId) {
  const errors = [];
  if (!isPlainObject(record)) {
    return [{ code: 'INVALID_ENTITY_SCHEMA', message: 'Entity record must be a JSON object' }];
  }
  if (!isValidEntityId(record.entity_id)) {
    errors.push({
      code: 'INVALID_ENTITY_ID',
      message: 'entity_id must match canonical lowercase slug format',
    });
  } else if (expectedEntityId && record.entity_id !== expectedEntityId) {
    errors.push({
      code: 'ENTITY_ID_MISMATCH',
      message: `entity_id "${record.entity_id}" does not match filename entity "${expectedEntityId}"`,
    });
  }
  if (!isNonEmptyString(record.name)) {
    errors.push({ code: 'INVALID_ENTITY_NAME', message: 'name must be a non-empty string' });
  }
  if (!ACCOUNTING_BASIS_SET.has(record.accounting_basis)) {
    errors.push({
      code: 'INVALID_ACCOUNTING_BASIS',
      message: `accounting_basis must be one of: ${ACCOUNTING_BASES.join(', ')}`,
    });
  }
  if (typeof record.reporting_currency !== 'string' || !CURRENCY_CODE_REGEX.test(record.reporting_currency)) {
    errors.push({
      code: 'INVALID_CURRENCY',
      message: 'reporting_currency must be a 3-letter uppercase ISO currency code',
    });
  }
  if (!REPORTING_CADENCE_SET.has(record.reporting_cadence)) {
    errors.push({
      code: 'INVALID_REPORTING_CADENCE',
      message: `reporting_cadence must be one of: ${REPORTING_CADENCES.join(', ')}`,
    });
  }
  if (
    typeof record.freshness_sla_days !== 'number' ||
    !Number.isSafeInteger(record.freshness_sla_days) ||
    record.freshness_sla_days <= 0
  ) {
    errors.push({
      code: 'INVALID_FRESHNESS_SLA',
      message: 'freshness_sla_days must be a positive integer',
    });
  }
  return errors;
}

export function validateFactRecord(record, expectedEntityId) {
  const errors = [];
  if (!isPlainObject(record)) {
    return [{ code: 'INVALID_FACT_SCHEMA', message: 'Fact record must be a JSON object' }];
  }
  for (const forbiddenField of FORBIDDEN_CLAIM_FIELDS_IN_FACT) {
    if (Object.hasOwn(record, forbiddenField)) {
      errors.push({
        code: 'CLAIM_FIELD_IN_FACT',
        message: `Fact record must not contain quarantined claim field "${forbiddenField}"`,
      });
    }
  }
  if (typeof record.fact_id !== 'string' || !RECORD_ID_REGEX.test(record.fact_id)) {
    errors.push({
      code: 'INVALID_FACT_ID',
      message: 'fact_id must be a valid non-empty identifier string',
    });
  }
  if (!isValidEntityId(record.entity_id)) {
    errors.push({
      code: 'INVALID_ENTITY_ID',
      message: 'entity_id must match canonical lowercase slug format',
    });
  } else if (expectedEntityId && record.entity_id !== expectedEntityId) {
    errors.push({
      code: 'ENTITY_ID_MISMATCH',
      message: `Fact entity_id "${record.entity_id}" does not match filename entity "${expectedEntityId}"`,
    });
  }
  if (!isNonEmptyString(record.metric)) {
    errors.push({ code: 'INVALID_METRIC', message: 'metric must be a non-empty string' });
  }
  const decCheck = validateExactDecimalString(record.value, 'fact.value');
  if (!decCheck.ok) {
    errors.push({ code: decCheck.code, message: decCheck.message });
  }
  if (typeof record.currency !== 'string' || !CURRENCY_CODE_REGEX.test(record.currency)) {
    errors.push({
      code: 'INVALID_CURRENCY',
      message: 'currency must be a 3-letter uppercase ISO currency code',
    });
  }
  if (!ACCOUNTING_BASIS_SET.has(record.accounting_basis)) {
    errors.push({
      code: 'INVALID_ACCOUNTING_BASIS',
      message: `accounting_basis must be one of: ${ACCOUNTING_BASES.join(', ')}`,
    });
  }
  if (!PROVENANCE_TIER_SET.has(record.provenance_tier)) {
    errors.push({
      code: 'DISALLOWED_PROVENANCE_TIER',
      message: `provenance_tier "${String(record.provenance_tier)}" is forbidden in world/facts/; only ${PROVENANCE_TIERS.join(' | ')} qualify (quarantine secondary/commentary records in world/claims/)`,
    });
  }
  if (!isValidIsoDate(record.period_end)) {
    errors.push({
      code: 'INVALID_ISO_DATE',
      message: `period_end "${String(record.period_end)}" must be a valid YYYY-MM-DD calendar date`,
    });
  }
  if (!isValidIsoDate(record.filed_at)) {
    errors.push({
      code: 'INVALID_ISO_DATE',
      message: `filed_at "${String(record.filed_at)}" must be a valid YYYY-MM-DD calendar date`,
    });
  }
  if (record.supersedes !== undefined && record.supersedes !== null) {
    if (typeof record.supersedes !== 'string' || !RECORD_ID_REGEX.test(record.supersedes)) {
      errors.push({
        code: 'INVALID_SUPERSEDES',
        message: 'supersedes must be a valid fact_id string when present',
      });
    }
  }
  if (!isPlainObject(record.source)) {
    errors.push({
      code: 'MISSING_SOURCE_METADATA',
      message: 'source metadata object is required on every World Fact',
    });
  } else {
    if (!isValidHttpUrl(record.source.url)) {
      errors.push({
        code: 'INVALID_SOURCE_URL',
        message: 'source.url must be a valid http:// or https:// URL',
      });
    }
    if (!isNonEmptyString(record.source.title)) {
      errors.push({
        code: 'MISSING_SOURCE_TITLE',
        message: 'source.title must be a non-empty string',
      });
    }
    if (!isNonEmptyString(record.source.locator)) {
      errors.push({
        code: 'MISSING_SOURCE_LOCATOR',
        message: 'source.locator must be a non-empty string',
      });
    }
    if (record.provenance_tier === 'primary_ir_extracted') {
      if (!isNonEmptyString(record.source.verbatim_excerpt)) {
        errors.push({
          code: 'MISSING_VERBATIM_EXCERPT',
          message: 'primary_ir_extracted facts require a non-empty source.verbatim_excerpt',
        });
      }
    } else if (
      record.source.verbatim_excerpt !== undefined &&
      typeof record.source.verbatim_excerpt !== 'string'
    ) {
      errors.push({
        code: 'INVALID_VERBATIM_EXCERPT',
        message: 'source.verbatim_excerpt must be a string when present',
      });
    }
  }
  return errors;
}

export function validateClaimRecord(record, expectedEntityId) {
  const errors = [];
  if (!isPlainObject(record)) {
    return [{ code: 'INVALID_CLAIM_SCHEMA', message: 'Claim record must be a JSON object' }];
  }
  if (typeof record.claim_id !== 'string' || !RECORD_ID_REGEX.test(record.claim_id)) {
    errors.push({
      code: 'INVALID_CLAIM_ID',
      message: 'claim_id must be a valid non-empty identifier string',
    });
  }
  if (!isValidEntityId(record.entity_id)) {
    errors.push({
      code: 'INVALID_ENTITY_ID',
      message: 'entity_id must match canonical lowercase slug format',
    });
  } else if (expectedEntityId && record.entity_id !== expectedEntityId) {
    errors.push({
      code: 'ENTITY_ID_MISMATCH',
      message: `Claim entity_id "${record.entity_id}" does not match filename entity "${expectedEntityId}"`,
    });
  }
  if (!isValidIsoTimestamp(record.recorded_at)) {
    errors.push({
      code: 'INVALID_TIMESTAMP',
      message: `recorded_at "${String(record.recorded_at)}" must be a valid ISO date or RFC-3339 timestamp`,
    });
  }
  if (!isNonEmptyString(record.source_type)) {
    errors.push({
      code: 'INVALID_SOURCE_TYPE',
      message: 'source_type must be a non-empty string',
    });
  }
  if (!isNonEmptyString(record.summary)) {
    errors.push({
      code: 'INVALID_CLAIM_SUMMARY',
      message: 'summary must be a non-empty string',
    });
  }
  if (record.status !== 'disputed') {
    errors.push({
      code: 'INVALID_CLAIM_STATUS',
      message: 'Quarantined claim status must strictly be "disputed"',
    });
  }
  if (record.source_url !== undefined && !isValidHttpUrl(record.source_url)) {
    errors.push({
      code: 'INVALID_SOURCE_URL',
      message: 'source_url must be a valid http:// or https:// URL when present',
    });
  }
  return errors;
}

export function validateCheckSpec(spec, expectedEntityId) {
  const errors = [];
  if (!isPlainObject(spec)) {
    return [{ code: 'INVALID_CHECK_SCHEMA', message: 'Check spec must be a JSON object' }];
  }
  const forbiddenKey = hasForbiddenPrototypeKey(spec);
  if (forbiddenKey !== null) {
    errors.push({
      code: 'FORBIDDEN_PROTOTYPE_KEY',
      message: `Check spec contains forbidden prototype key "${forbiddenKey}"`,
    });
  }
  if (typeof spec.check_id !== 'string' || !RECORD_ID_REGEX.test(spec.check_id)) {
    errors.push({
      code: 'INVALID_CHECK_ID',
      message: 'check_id must be a valid non-empty identifier string',
    });
  }
  if (!isValidEntityId(spec.entity_id)) {
    errors.push({
      code: 'INVALID_ENTITY_ID',
      message: 'entity_id must match canonical lowercase slug format',
    });
  } else if (expectedEntityId && spec.entity_id !== expectedEntityId) {
    errors.push({
      code: 'ENTITY_ID_MISMATCH',
      message: `Check entity_id "${spec.entity_id}" does not match filename entity "${expectedEntityId}"`,
    });
  }
  if (!isNonEmptyString(spec.title)) {
    errors.push({ code: 'INVALID_CHECK_TITLE', message: 'title must be a non-empty string' });
  }
  if (!CHECK_STATUS_SET.has(spec.status)) {
    errors.push({
      code: 'INVALID_CHECK_STATUS',
      message: `status must be one of: ${CHECK_STATUSES.join(', ')}`,
    });
  }
  if (typeof spec.expected_currency !== 'string' || !CURRENCY_CODE_REGEX.test(spec.expected_currency)) {
    errors.push({
      code: 'INVALID_CURRENCY',
      message: 'expected_currency must be a 3-letter uppercase ISO currency code',
    });
  }
  if (!ACCOUNTING_BASIS_SET.has(spec.expected_accounting_basis)) {
    errors.push({
      code: 'INVALID_ACCOUNTING_BASIS',
      message: `expected_accounting_basis must be one of: ${ACCOUNTING_BASES.join(', ')}`,
    });
  }
  if (
    typeof spec.freshness_sla_days !== 'number' ||
    !Number.isSafeInteger(spec.freshness_sla_days) ||
    spec.freshness_sla_days <= 0
  ) {
    errors.push({
      code: 'INVALID_FRESHNESS_SLA',
      message: 'freshness_sla_days must be a positive integer',
    });
  }
  if (!CHECK_OPERATOR_SET.has(spec.operator)) {
    errors.push({
      code: 'INVALID_CHECK_OPERATOR',
      message: `operator must be one of: ${CHECK_OPERATORS.join(', ')}`,
    });
  }
  const thresholdCheck = validateExactDecimalString(spec.threshold, 'check.threshold');
  if (!thresholdCheck.ok) {
    errors.push({ code: thresholdCheck.code, message: thresholdCheck.message });
  }
  validateOptionalScaleAndRounding(spec, 'check', errors);
  for (const astErr of validateAstExpression(spec.expression)) {
    errors.push(astErr);
  }
  return errors;
}

export function validateChecksDocument(doc, expectedEntityId) {
  const errors = [];
  if (!isPlainObject(doc)) {
    return [{ code: 'INVALID_CHECKS_FILE', message: 'Checks file must contain a JSON object' }];
  }
  if (doc.schema_version !== undefined && doc.schema_version !== 1) {
    errors.push({
      code: 'INVALID_SCHEMA_VERSION',
      message: 'schema_version must be 1 when present',
    });
  }
  if (!isValidEntityId(doc.entity_id)) {
    errors.push({
      code: 'INVALID_ENTITY_ID',
      message: 'checks document entity_id must match canonical lowercase slug format',
    });
  } else if (expectedEntityId && doc.entity_id !== expectedEntityId) {
    errors.push({
      code: 'ENTITY_ID_MISMATCH',
      message: `Checks file entity_id "${doc.entity_id}" does not match filename entity "${expectedEntityId}"`,
    });
  }
  if (!Array.isArray(doc.checks)) {
    errors.push({
      code: 'INVALID_CHECKS_ARRAY',
      message: 'checks field must be an array of Decimal Check specifications',
    });
  }
  return errors;
}

export function validateApprovalRecord(record) {
  const errors = [];
  if (!isPlainObject(record)) {
    return [{ code: 'INVALID_APPROVAL_SCHEMA', message: 'Approval record must be a JSON object' }];
  }
  if (typeof record.check_id !== 'string' || !RECORD_ID_REGEX.test(record.check_id)) {
    errors.push({ code: 'INVALID_CHECK_ID', message: 'check_id must be a valid non-empty identifier' });
  }
  if (typeof record.spec_hash !== 'string' || !SHA256_HEX_REGEX.test(record.spec_hash)) {
    errors.push({
      code: 'INVALID_SPEC_HASH',
      message: 'spec_hash must be a 64-character lowercase hexadecimal SHA-256 digest',
    });
  }
  if (!isNonEmptyString(record.approver)) {
    errors.push({ code: 'INVALID_APPROVER', message: 'approver must be a non-empty string' });
  }
  if (!isNonEmptyString(record.approval_ref)) {
    errors.push({ code: 'INVALID_APPROVAL_REF', message: 'approval_ref must be a non-empty string' });
  }
  if (!isValidIsoTimestamp(record.approved_at)) {
    errors.push({
      code: 'INVALID_TIMESTAMP',
      message: 'approved_at must be a valid ISO date or RFC-3339 timestamp',
    });
  }
  return errors;
}

export function validateBreachReviewRecord(record) {
  const errors = [];
  if (!isPlainObject(record)) {
    return [{ code: 'INVALID_BREACH_REVIEW_SCHEMA', message: 'Breach review record must be a JSON object' }];
  }
  if (typeof record.check_id !== 'string' || !RECORD_ID_REGEX.test(record.check_id)) {
    errors.push({ code: 'INVALID_CHECK_ID', message: 'check_id must be a valid non-empty identifier' });
  }
  if (!BREACH_ACTION_SET.has(record.action)) {
    errors.push({
      code: 'INVALID_BREACH_ACTION',
      message: `action must be one of: ${BREACH_ACTIONS.join(', ')}`,
    });
  }
  if (!isNonEmptyString(record.note)) {
    errors.push({ code: 'INVALID_REVIEW_NOTE', message: 'note must be a non-empty string' });
  }
  if (!isValidIsoTimestamp(record.reviewed_at)) {
    errors.push({
      code: 'INVALID_TIMESTAMP',
      message: 'reviewed_at must be a valid ISO date or RFC-3339 timestamp',
    });
  }
  if (record.reviewer !== undefined && !isNonEmptyString(record.reviewer)) {
    errors.push({ code: 'INVALID_REVIEWER', message: 'reviewer must be a non-empty string when present' });
  }
  return errors;
}

export function validateLastRunDocument(doc) {
  const errors = [];
  if (!isPlainObject(doc)) {
    return [{ code: 'INVALID_LAST_RUN_SCHEMA', message: 'last-run.json must contain a JSON object' }];
  }
  if (doc.schema_version !== 1) {
    errors.push({
      code: 'INVALID_SCHEMA_VERSION',
      message: 'schema_version must be 1',
    });
  }
  if (doc.ran_at !== null && !isValidIsoTimestamp(doc.ran_at)) {
    errors.push({
      code: 'INVALID_TIMESTAMP',
      message: 'ran_at must be null or a valid ISO date / RFC-3339 timestamp',
    });
  }
  if (!Array.isArray(doc.results)) {
    errors.push({
      code: 'INVALID_RESULTS_ARRAY',
      message: 'results must be an array',
    });
    return errors;
  }
  if (doc.ran_at === null && doc.results.length > 0) {
    errors.push({
      code: 'UNEXPECTED_RESULTS_BEFORE_RUN',
      message: 'results must be empty when ran_at is null',
    });
  }
  for (let i = 0; i < doc.results.length; i += 1) {
    const entry = doc.results[i];
    if (!isPlainObject(entry)) {
      errors.push({
        code: 'INVALID_RESULT_ENTRY',
        message: `results[${i}] must be a non-null plain JSON object`,
      });
      continue;
    }
    if (typeof entry.check_id !== 'string' || !RECORD_ID_REGEX.test(entry.check_id)) {
      errors.push({
        code: 'INVALID_CHECK_ID',
        message: `results[${i}].check_id must be a valid non-empty identifier`,
      });
    }
    if (!isValidEntityId(entry.entity_id)) {
      errors.push({
        code: 'INVALID_ENTITY_ID',
        message: `results[${i}].entity_id must match canonical lowercase slug format`,
      });
    }
    if (!CHECK_STATE_SET.has(entry.state)) {
      errors.push({
        code: 'INVALID_CHECK_STATE',
        message: `results[${i}].state must be one of: ${CHECK_STATES.join(', ')}`,
      });
    }
  }
  return errors;
}
