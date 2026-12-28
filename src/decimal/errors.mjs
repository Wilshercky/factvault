export const INCOMPLETE_STATE = 'INCOMPLETE';
export const OK_STATE = 'OK';

const DECIMAL_RESULT_BRAND = Symbol('factvault.DecimalResult');
const DECIMAL_RESULT_INSTANCES = new WeakSet();

export const DECIMAL_ERROR_CODES = Object.freeze({
  NUMBER_NOT_ALLOWED: 'NUMBER_NOT_ALLOWED',
  INVALID_TYPE: 'INVALID_TYPE',
  INVALID_OPERAND: 'INVALID_OPERAND',
  INVALID_SYNTAX: 'INVALID_SYNTAX',
  INVALID_OPTIONS: 'INVALID_OPTIONS',
  INVALID_SCALE: 'INVALID_SCALE',
  INVALID_ROUNDING: 'INVALID_ROUNDING',
  SCALE_EXCEEDED: 'SCALE_EXCEEDED',
  PRECISION_EXCEEDED: 'PRECISION_EXCEEDED',
  DIVISION_BY_ZERO: 'DIVISION_BY_ZERO',
});

export class DecimalError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'DecimalError';
    Object.defineProperty(this, 'state', {
      value: INCOMPLETE_STATE,
      enumerable: true,
      writable: false,
      configurable: false,
    });
    Object.defineProperty(this, 'code', {
      value: code,
      enumerable: true,
      writable: false,
      configurable: false,
    });
  }
}

export function okResult(value) {
  const result = {
    ok: true,
    state: OK_STATE,
    value,
  };
  Object.defineProperty(result, DECIMAL_RESULT_BRAND, {
    value: true,
    enumerable: false,
    writable: false,
    configurable: false,
  });
  Object.freeze(result);
  DECIMAL_RESULT_INSTANCES.add(result);
  return result;
}

export function incompleteResult(code, message) {
  const result = {
    ok: false,
    state: INCOMPLETE_STATE,
    code,
    message,
  };
  Object.defineProperty(result, DECIMAL_RESULT_BRAND, {
    value: true,
    enumerable: false,
    writable: false,
    configurable: false,
  });
  Object.freeze(result);
  DECIMAL_RESULT_INSTANCES.add(result);
  return result;
}

export function isDecimalResult(value) {
  return (
    value !== null &&
    typeof value === 'object' &&
    DECIMAL_RESULT_INSTANCES.has(value) &&
    value[DECIMAL_RESULT_BRAND] === true
  );
}

export function isIncomplete(result) {
  return (
    result !== null &&
    typeof result === 'object' &&
    result.ok === false &&
    result.state === INCOMPLETE_STATE
  );
}

/**
 * Evaluates a decimal computation and converts any DecimalError into a frozen
 * INCOMPLETE result. Branded DecimalResult envelopes (from div/round/etc.)
 * propagate directly without double-wrapping or masking INCOMPLETE states.
 * Non-DecimalError exceptions are rethrown untouched.
 */
export function tryDecimal(fn) {
  if (typeof fn !== 'function') {
    throw new TypeError('tryDecimal expects a function');
  }
  try {
    const value = fn();
    if (isDecimalResult(value)) {
      return value;
    }
    return okResult(value);
  } catch (err) {
    if (err instanceof DecimalError) {
      return incompleteResult(err.code, err.message);
    }
    throw err;
  }
}
