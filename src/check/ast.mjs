import {
  DECIMAL_ERROR_CODES,
  INCOMPLETE_STATE,
  MAX_SCALE,
  OK_STATE,
  ROUNDING_MODES,
  abs,
  add,
  compare,
  div,
  format,
  isDecimal,
  mul,
  neg,
  parseDecimal,
  sub,
  tryDecimal,
} from '../decimal/index.mjs';
import {
  CHECK_OPERATORS,
  MAX_AST_DEPTH,
  MAX_AST_NODES,
  isPlainObject,
  isValidIsoDate,
} from '../vault/contract.mjs';

export const DEFAULT_DIV_SCALE = 8;
export const DEFAULT_ROUNDING_MODE = ROUNDING_MODES.HALF_EVEN;

const VALID_ROUNDING_SET = new Set(Object.values(ROUNDING_MODES));
const VALID_CHECK_OP_SET = new Set(CHECK_OPERATORS);
const FORBIDDEN_PROTOTYPE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

function incompleteEval(code, message) {
  return Object.freeze({
    ok: false,
    state: INCOMPLETE_STATE,
    code,
    message,
  });
}

function isJsNumber(value) {
  return (
    typeof value === 'number' ||
    (value !== null &&
      typeof value === 'object' &&
      Object.prototype.toString.call(value) === '[object Number]')
  );
}

function findForbiddenPrototypeKey(obj) {
  for (const key of Object.keys(obj)) {
    if (FORBIDDEN_PROTOTYPE_KEYS.has(key)) return key;
  }
  return null;
}

function validateScaleOption(scale, label) {
  if (
    typeof scale !== 'number' ||
    !Number.isInteger(scale) ||
    scale < 0 ||
    scale > MAX_SCALE
  ) {
    return incompleteEval(
      DECIMAL_ERROR_CODES.INVALID_SCALE,
      `${label} must be an integer in [0, ${MAX_SCALE}]`
    );
  }
  return null;
}

function validateRoundingOption(rounding, label) {
  if (typeof rounding !== 'string' || !VALID_ROUNDING_SET.has(rounding)) {
    return incompleteEval(
      DECIMAL_ERROR_CODES.INVALID_ROUNDING,
      `${label} must be one of: ${Object.values(ROUNDING_MODES).join(', ')}`
    );
  }
  return null;
}

function buildFactResolver(options) {
  if (typeof options.resolveFact === 'function') {
    return options.resolveFact;
  }

  const factMap = new Map();
  if (options.facts instanceof Map) {
    for (const [k, v] of options.facts.entries()) {
      if (typeof k === 'string') factMap.set(k, v);
    }
  } else if (isPlainObject(options.facts)) {
    for (const key of Object.keys(options.facts)) {
      if (!FORBIDDEN_PROTOTYPE_KEYS.has(key)) {
        factMap.set(key, options.facts[key]);
      }
    }
  }

  const expectedCurrency =
    Object.hasOwn(options, 'expectedCurrency') && options.expectedCurrency !== undefined
      ? options.expectedCurrency
      : undefined;
  const expectedAccountingBasis =
    Object.hasOwn(options, 'expectedAccountingBasis') &&
    options.expectedAccountingBasis !== undefined
      ? options.expectedAccountingBasis
      : undefined;

  return (metric, periodEnd) => {
    if (!factMap.has(metric)) {
      return incompleteEval(
        'MISSING_FACT',
        `No active fact found for metric "${metric}"${periodEnd ? ` (period_end ${periodEnd})` : ''}`
      );
    }
    const entry = factMap.get(metric);
    if (isDecimal(entry)) {
      if (periodEnd !== undefined) {
        return incompleteEval(
          'MISSING_FACT',
          `Fact "${metric}" has no period_end matching "${periodEnd}"`
        );
      }
      if (expectedCurrency !== undefined) {
        return incompleteEval(
          'CURRENCY_MISMATCH',
          `Fact "${metric}" is missing required currency "${expectedCurrency}"`
        );
      }
      if (expectedAccountingBasis !== undefined) {
        return incompleteEval(
          'ACCOUNTING_BASIS_MISMATCH',
          `Fact "${metric}" is missing required accounting_basis "${expectedAccountingBasis}"`
        );
      }
      return { ok: true, decimal: entry, currency: null, fact: null };
    }
    if (typeof entry === 'string') {
      if (periodEnd !== undefined) {
        return incompleteEval(
          'MISSING_FACT',
          `Fact "${metric}" has no period_end matching "${periodEnd}"`
        );
      }
      if (expectedCurrency !== undefined) {
        return incompleteEval(
          'CURRENCY_MISMATCH',
          `Fact "${metric}" is missing required currency "${expectedCurrency}"`
        );
      }
      if (expectedAccountingBasis !== undefined) {
        return incompleteEval(
          'ACCOUNTING_BASIS_MISMATCH',
          `Fact "${metric}" is missing required accounting_basis "${expectedAccountingBasis}"`
        );
      }
      const parsed = tryDecimal(() => parseDecimal(entry));
      if (!parsed.ok) {
        return incompleteEval(parsed.code, parsed.message);
      }
      return { ok: true, decimal: parsed.value, currency: null, fact: null };
    }
    if (isJsNumber(entry)) {
      return incompleteEval(
        DECIMAL_ERROR_CODES.NUMBER_NOT_ALLOWED,
        `Fact value for "${metric}" must be an exact Decimal or canonical decimal string, not JS Number`
      );
    }
    if (isPlainObject(entry)) {
      if (periodEnd !== undefined) {
        if (!Object.hasOwn(entry, 'period_end') || entry.period_end !== periodEnd) {
          return incompleteEval(
            'MISSING_FACT',
            `Fact "${metric}" is missing or does not match required period_end "${periodEnd}"`
          );
        }
      }
      if (expectedCurrency !== undefined) {
        if (!Object.hasOwn(entry, 'currency') || entry.currency !== expectedCurrency) {
          return incompleteEval(
            'CURRENCY_MISMATCH',
            `Fact "${metric}" currency "${String(entry.currency)}" does not match expected "${expectedCurrency}"`
          );
        }
      }
      if (expectedAccountingBasis !== undefined) {
        if (
          !Object.hasOwn(entry, 'accounting_basis') ||
          entry.accounting_basis !== expectedAccountingBasis
        ) {
          return incompleteEval(
            'ACCOUNTING_BASIS_MISMATCH',
            `Fact "${metric}" accounting_basis "${String(entry.accounting_basis)}" does not match expected "${expectedAccountingBasis}"`
          );
        }
      }
      const rawVal = Object.hasOwn(entry, 'value') ? entry.value : undefined;
      let decimal;
      if (isDecimal(rawVal)) {
        decimal = rawVal;
      } else if (isJsNumber(rawVal)) {
        return incompleteEval(
          DECIMAL_ERROR_CODES.NUMBER_NOT_ALLOWED,
          `Fact value for "${metric}" must be an exact Decimal or canonical decimal string, not JS Number`
        );
      } else {
        const parsed = tryDecimal(() => parseDecimal(rawVal));
        if (!parsed.ok) {
          return incompleteEval(parsed.code, parsed.message);
        }
        decimal = parsed.value;
      }
      const currency =
        Object.hasOwn(entry, 'currency') && typeof entry.currency === 'string'
          ? entry.currency
          : null;
      return { ok: true, decimal, currency, fact: entry };
    }
    return incompleteEval(
      'INVALID_FACT_VALUE',
      `Unsupported fact entry for metric "${metric}"`
    );
  };
}

export function compareDecimal(leftDecimal, operator, rightDecimal) {
  if (!VALID_CHECK_OP_SET.has(operator)) {
    throw new Error(`Unsupported check comparison operator: "${String(operator)}"`);
  }
  const cmp = compare(leftDecimal, rightDecimal);
  switch (operator) {
    case 'gt':
      return cmp > 0;
    case 'gte':
      return cmp >= 0;
    case 'lt':
      return cmp < 0;
    case 'lte':
      return cmp <= 0;
    case 'eq':
      return cmp === 0;
    case 'neq':
      return cmp !== 0;
    default:
      throw new Error(`Unsupported check comparison operator: "${String(operator)}"`);
  }
}

export function evaluateAst(node, options = {}) {
  if (!isPlainObject(options)) {
    return incompleteEval('INVALID_OPTIONS', 'evaluateAst options must be a plain object');
  }

  const defaultScale = Object.hasOwn(options, 'defaultScale') && options.defaultScale !== undefined
    ? options.defaultScale
    : DEFAULT_DIV_SCALE;
  const defaultRounding =
    Object.hasOwn(options, 'defaultRounding') && options.defaultRounding !== undefined
      ? options.defaultRounding
      : DEFAULT_ROUNDING_MODE;
  const maxDepth =
    Object.hasOwn(options, 'maxDepth') && options.maxDepth !== undefined
      ? options.maxDepth
      : MAX_AST_DEPTH;
  const maxNodes =
    Object.hasOwn(options, 'maxNodes') && options.maxNodes !== undefined
      ? options.maxNodes
      : MAX_AST_NODES;

  const scaleErr = validateScaleOption(defaultScale, 'defaultScale');
  if (scaleErr) return scaleErr;
  const roundErr = validateRoundingOption(defaultRounding, 'defaultRounding');
  if (roundErr) return roundErr;

  if (typeof maxDepth !== 'number' || !Number.isInteger(maxDepth) || maxDepth < 0) {
    return incompleteEval('INVALID_OPTIONS', 'maxDepth must be a non-negative integer');
  }
  if (typeof maxNodes !== 'number' || !Number.isInteger(maxNodes) || maxNodes < 1) {
    return incompleteEval('INVALID_OPTIONS', 'maxNodes must be a positive integer');
  }

  const resolveFact = buildFactResolver(options);
  let nodeCount = 0;

  function evalNode(current, depth, fieldPath) {
    if (depth > maxDepth) {
      return incompleteEval(
        'AST_MAX_DEPTH_EXCEEDED',
        `${fieldPath} exceeds maximum AST depth (${maxDepth})`
      );
    }
    if (!isPlainObject(current)) {
      return incompleteEval(
        'INVALID_AST_NODE',
        `${fieldPath} must be a plain JSON AST object`
      );
    }
    const forbiddenKey = findForbiddenPrototypeKey(current);
    if (forbiddenKey !== null) {
      return incompleteEval(
        'FORBIDDEN_PROTOTYPE_KEY',
        `${fieldPath} contains forbidden prototype key "${forbiddenKey}"`
      );
    }

    nodeCount += 1;
    if (nodeCount > maxNodes) {
      return incompleteEval(
        'AST_MAX_NODES_EXCEEDED',
        `${fieldPath} exceeds maximum AST node count (${maxNodes})`
      );
    }

    const op = Object.hasOwn(current, 'op') ? current.op : undefined;
    if (typeof op !== 'string') {
      return incompleteEval('INVALID_AST_OP', `${fieldPath}.op must be a string`);
    }

    const keys = Object.keys(current);

    switch (op) {
      case 'literal': {
        for (const key of keys) {
          if (key !== 'op' && key !== 'value') {
            return incompleteEval(
              'UNEXPECTED_AST_FIELD',
              `${fieldPath} contains unexpected field "${key}" for op "literal"`
            );
          }
        }
        const rawVal = Object.hasOwn(current, 'value') ? current.value : undefined;
        if (isJsNumber(rawVal)) {
          return incompleteEval(
            DECIMAL_ERROR_CODES.NUMBER_NOT_ALLOWED,
            `${fieldPath}.value must be an exact decimal string, not a JavaScript Number`
          );
        }
        const parsed = tryDecimal(() => parseDecimal(rawVal));
        if (!parsed.ok) {
          return incompleteEval(parsed.code, `${fieldPath}.value: ${parsed.message}`);
        }
        return {
          ok: true,
          value: parsed.value,
          currency: null,
          usedFacts: [],
        };
      }

      case 'fact': {
        for (const key of keys) {
          if (key !== 'op' && key !== 'metric' && key !== 'period_end') {
            return incompleteEval(
              'UNEXPECTED_AST_FIELD',
              `${fieldPath} contains unexpected field "${key}" for op "fact"`
            );
          }
        }
        const metric = Object.hasOwn(current, 'metric') ? current.metric : undefined;
        if (typeof metric !== 'string' || metric.trim().length === 0) {
          return incompleteEval(
            'INVALID_AST_FACT',
            `${fieldPath}.metric must be a non-empty string`
          );
        }
        if (FORBIDDEN_PROTOTYPE_KEYS.has(metric)) {
          return incompleteEval(
            'FORBIDDEN_PROTOTYPE_KEY',
            `${fieldPath}.metric "${metric}" is a forbidden prototype key`
          );
        }
        let periodEnd;
        if (Object.hasOwn(current, 'period_end') && current.period_end !== undefined) {
          if (!isValidIsoDate(current.period_end)) {
            return incompleteEval(
              'INVALID_ISO_DATE',
              `${fieldPath}.period_end "${String(current.period_end)}" must be a valid YYYY-MM-DD calendar date`
            );
          }
          periodEnd = current.period_end;
        }

        const resolved = resolveFact(metric, periodEnd);
        if (!resolved || resolved.ok !== true) {
          return incompleteEval(
            resolved?.code || 'MISSING_FACT',
            resolved?.message || `Failed to resolve fact "${metric}"`
          );
        }
        if (!isDecimal(resolved.decimal)) {
          return incompleteEval(
            DECIMAL_ERROR_CODES.INVALID_OPERAND,
            `Resolved fact "${metric}" did not provide an exact Decimal instance`
          );
        }
        return {
          ok: true,
          value: resolved.decimal,
          currency: typeof resolved.currency === 'string' ? resolved.currency : null,
          usedFacts: resolved.fact ? [resolved.fact] : [],
        };
      }

      case 'neg':
      case 'abs': {
        for (const key of keys) {
          if (key !== 'op' && key !== 'arg') {
            return incompleteEval(
              'UNEXPECTED_AST_FIELD',
              `${fieldPath} contains unexpected field "${key}" for op "${op}"`
            );
          }
        }
        const argNode = Object.hasOwn(current, 'arg') ? current.arg : undefined;
        const argRes = evalNode(argNode, depth + 1, `${fieldPath}.arg`);
        if (!argRes.ok) return argRes;
        const opRes = tryDecimal(() => (op === 'neg' ? neg(argRes.value) : abs(argRes.value)));
        if (!opRes.ok) {
          return incompleteEval(opRes.code, opRes.message);
        }
        return {
          ok: true,
          value: opRes.value,
          currency: argRes.currency,
          usedFacts: argRes.usedFacts,
        };
      }

      case 'add':
      case 'sub':
      case 'mul':
      case 'div': {
        const isDiv = op === 'div';
        for (const key of keys) {
          const isDivOpt = isDiv && (key === 'scale' || key === 'rounding');
          if (key !== 'op' && key !== 'left' && key !== 'right' && !isDivOpt) {
            return incompleteEval(
              'UNEXPECTED_AST_FIELD',
              `${fieldPath} contains unexpected field "${key}" for op "${op}"`
            );
          }
        }

        let divScale = defaultScale;
        let divRounding = defaultRounding;
        if (isDiv) {
          if (Object.hasOwn(current, 'scale') && current.scale !== undefined) {
            const err = validateScaleOption(current.scale, `${fieldPath}.scale`);
            if (err) return err;
            divScale = current.scale;
          }
          if (Object.hasOwn(current, 'rounding') && current.rounding !== undefined) {
            const err = validateRoundingOption(current.rounding, `${fieldPath}.rounding`);
            if (err) return err;
            divRounding = current.rounding;
          }
        }

        const leftNode = Object.hasOwn(current, 'left') ? current.left : undefined;
        const rightNode = Object.hasOwn(current, 'right') ? current.right : undefined;
        const leftRes = evalNode(leftNode, depth + 1, `${fieldPath}.left`);
        if (!leftRes.ok) return leftRes;
        const rightRes = evalNode(rightNode, depth + 1, `${fieldPath}.right`);
        if (!rightRes.ok) return rightRes;

        if (
          leftRes.currency !== null &&
          rightRes.currency !== null &&
          leftRes.currency !== rightRes.currency
        ) {
          return incompleteEval(
            'CURRENCY_MISMATCH',
            `Currency mismatch across "${op}" operands: "${leftRes.currency}" vs "${rightRes.currency}"`
          );
        }

        let opRes;
        if (op === 'add') {
          opRes = tryDecimal(() => add(leftRes.value, rightRes.value));
        } else if (op === 'sub') {
          opRes = tryDecimal(() => sub(leftRes.value, rightRes.value));
        } else if (op === 'mul') {
          opRes = tryDecimal(() => mul(leftRes.value, rightRes.value));
        } else {
          opRes = tryDecimal(() =>
            div(leftRes.value, rightRes.value, { scale: divScale, rounding: divRounding })
          );
        }

        if (!opRes.ok) {
          return incompleteEval(opRes.code, opRes.message);
        }

        const resultCurrency =
          isDiv && leftRes.currency !== null && rightRes.currency !== null
            ? null
            : leftRes.currency ?? rightRes.currency;

        return {
          ok: true,
          value: opRes.value,
          currency: resultCurrency,
          usedFacts: [...leftRes.usedFacts, ...rightRes.usedFacts],
        };
      }

      default:
        return incompleteEval(
          'INVALID_AST_OP',
          `${fieldPath}.op "${op}" is not an allowed AST operator`
        );
    }
  }

  const finalRes = evalNode(node, 0, 'expression');
  if (!finalRes.ok) {
    return finalRes;
  }

  return Object.freeze({
    ok: true,
    state: OK_STATE,
    value: finalRes.value,
    formatted: format(finalRes.value),
    currency: finalRes.currency,
    usedFacts: Object.freeze(finalRes.usedFacts),
  });
}
