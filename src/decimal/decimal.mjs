import {
  DECIMAL_ERROR_CODES,
  DecimalError,
  incompleteResult,
  okResult,
} from './errors.mjs';

export const MAX_SCALE = 38;
export const MAX_DIGITS = 128;
export const MAX_INPUT_LENGTH = 256;

export const ROUNDING_MODES = Object.freeze({
  HALF_EVEN: 'HALF_EVEN',
  HALF_AWAY_FROM_ZERO: 'HALF_AWAY_FROM_ZERO',
  HALF_TOWARD_ZERO: 'HALF_TOWARD_ZERO',
  FLOOR: 'FLOOR',
  CEIL: 'CEIL',
  TRUNC: 'TRUNC',
});

const VALID_ROUNDING_MODES = new Set(Object.values(ROUNDING_MODES));
const CANONICAL_DECIMAL_RE = /^[+-]?[0-9]+(?:\.[0-9]+)?$/;

const POW10_CACHE_LIMIT = MAX_DIGITS;
const POW10_CACHE = (() => {
  const table = new Array(POW10_CACHE_LIMIT + 1);
  let value = 1n;
  for (let i = 0; i <= POW10_CACHE_LIMIT; i += 1) {
    table[i] = value;
    value *= 10n;
  }
  return Object.freeze(table);
})();

const MAX_COEF_ABS_EXCLUSIVE = POW10_CACHE[MAX_DIGITS];

const DECIMAL_BRAND = Symbol('factvault.Decimal');
const DECIMAL_INSTANCES = new WeakSet();

const DECIMAL_PROTO = Object.freeze({
  toString() {
    return format(this);
  },
  toJSON() {
    return format(this);
  },
  valueOf() {
    throw new DecimalError(
      DECIMAL_ERROR_CODES.NUMBER_NOT_ALLOWED,
      'Implicit numeric coercion of Decimal is forbidden; use explicit decimal operations'
    );
  },
});

function pow10(exp) {
  if (exp >= 0 && exp <= POW10_CACHE_LIMIT) {
    return POW10_CACHE[exp];
  }
  return 10n ** BigInt(exp);
}

function absBigInt(value) {
  return value < 0n ? -value : value;
}

function isJsNumber(value) {
  return (
    typeof value === 'number' ||
    (value !== null &&
      typeof value === 'object' &&
      Object.prototype.toString.call(value) === '[object Number]')
  );
}

function isPlainObject(value) {
  if (value === null || typeof value !== 'object') {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function createDecimal(coef, scale) {
  const canonicalCoef = coef === 0n ? 0n : coef;
  const canonicalScale = scale === 0 ? 0 : scale;
  const decimal = Object.create(DECIMAL_PROTO);
  decimal.coef = canonicalCoef;
  decimal.scale = canonicalScale;
  Object.defineProperty(decimal, DECIMAL_BRAND, {
    value: true,
    enumerable: false,
    writable: false,
    configurable: false,
  });
  Object.freeze(decimal);
  DECIMAL_INSTANCES.add(decimal);
  return decimal;
}

export function isDecimal(value) {
  return (
    value !== null &&
    typeof value === 'object' &&
    DECIMAL_INSTANCES.has(value) &&
    value[DECIMAL_BRAND] === true
  );
}

function assertDecimalOperand(value, label) {
  if (isJsNumber(value)) {
    throw new DecimalError(
      DECIMAL_ERROR_CODES.NUMBER_NOT_ALLOWED,
      `IEEE-754 JS Number is not allowed for ${label}; pass a Decimal`
    );
  }
  if (!isDecimal(value)) {
    throw new DecimalError(
      DECIMAL_ERROR_CODES.INVALID_OPERAND,
      `Expected a Decimal instance for ${label}`
    );
  }
}

function validateScale(scale) {
  if (typeof scale !== 'number' || !Number.isInteger(scale) || scale < 0) {
    return {
      ok: false,
      code: DECIMAL_ERROR_CODES.INVALID_SCALE,
      message: `Scale must be a non-negative integer in [0, ${MAX_SCALE}]`,
    };
  }
  if (scale > MAX_SCALE) {
    return {
      ok: false,
      code: DECIMAL_ERROR_CODES.SCALE_EXCEEDED,
      message: `Scale ${scale} exceeds maximum allowed scale ${MAX_SCALE}`,
    };
  }
  return {
    ok: true,
    scale: scale === 0 ? 0 : scale,
  };
}

function validateScaleAndRounding(options) {
  if (!isPlainObject(options)) {
    return incompleteResult(
      DECIMAL_ERROR_CODES.INVALID_SCALE,
      'Options must be an object specifying explicit scale and rounding mode'
    );
  }

  const scaleCheck = validateScale(options.scale);
  if (!scaleCheck.ok) {
    return incompleteResult(scaleCheck.code, scaleCheck.message);
  }

  const { rounding } = options;
  if (typeof rounding !== 'string' || !VALID_ROUNDING_MODES.has(rounding)) {
    return incompleteResult(
      DECIMAL_ERROR_CODES.INVALID_ROUNDING,
      `Rounding mode must be one of: ${Object.values(ROUNDING_MODES).join(', ')}`
    );
  }

  return {
    ok: true,
    scale: scaleCheck.scale,
    rounding,
  };
}

function assertPrecisionBound(coef, operation) {
  if (absBigInt(coef) >= MAX_COEF_ABS_EXCLUSIVE) {
    throw new DecimalError(
      DECIMAL_ERROR_CODES.PRECISION_EXCEEDED,
      `Result of ${operation} exceeds maximum precision of ${MAX_DIGITS} digits`
    );
  }
}

/**
 * Computes the exact rounded integer quotient of numerator / denominator.
 * Caller must ensure denominator > 0n and rounding is a valid ROUNDING_MODES member.
 */
function divideAndRoundBigInt(numerator, denominator, rounding) {
  const quotient = numerator / denominator;
  const remainder = numerator % denominator;
  if (remainder === 0n) {
    return quotient;
  }

  const negative = numerator < 0n;
  const stepAway = negative ? -1n : 1n;

  switch (rounding) {
    case ROUNDING_MODES.TRUNC:
      return quotient;

    case ROUNDING_MODES.FLOOR:
      return negative ? quotient - 1n : quotient;

    case ROUNDING_MODES.CEIL:
      return negative ? quotient : quotient + 1n;

    case ROUNDING_MODES.HALF_AWAY_FROM_ZERO: {
      const twiceAbsRem = absBigInt(remainder) * 2n;
      return twiceAbsRem >= denominator ? quotient + stepAway : quotient;
    }

    case ROUNDING_MODES.HALF_TOWARD_ZERO: {
      const twiceAbsRem = absBigInt(remainder) * 2n;
      return twiceAbsRem > denominator ? quotient + stepAway : quotient;
    }

    case ROUNDING_MODES.HALF_EVEN: {
      const twiceAbsRem = absBigInt(remainder) * 2n;
      if (twiceAbsRem > denominator) {
        return quotient + stepAway;
      }
      if (twiceAbsRem < denominator) {
        return quotient;
      }
      return quotient % 2n !== 0n ? quotient + stepAway : quotient;
    }

    default:
      throw new DecimalError(
        DECIMAL_ERROR_CODES.INVALID_ROUNDING,
        `Unsupported rounding mode: ${String(rounding)}`
      );
  }
}

export function parseDecimal(input) {
  if (isJsNumber(input)) {
    throw new DecimalError(
      DECIMAL_ERROR_CODES.NUMBER_NOT_ALLOWED,
      'IEEE-754 JS Number is not allowed in parseDecimal; pass a canonical decimal string'
    );
  }
  if (typeof input !== 'string') {
    throw new DecimalError(
      DECIMAL_ERROR_CODES.INVALID_TYPE,
      'parseDecimal expects a canonical decimal string'
    );
  }
  if (input.length === 0) {
    throw new DecimalError(
      DECIMAL_ERROR_CODES.INVALID_SYNTAX,
      'Decimal string cannot be empty'
    );
  }
  if (input.length > MAX_INPUT_LENGTH) {
    throw new DecimalError(
      DECIMAL_ERROR_CODES.PRECISION_EXCEEDED,
      `Decimal string length exceeds maximum of ${MAX_INPUT_LENGTH} characters`
    );
  }
  if (!CANONICAL_DECIMAL_RE.test(input)) {
    throw new DecimalError(
      DECIMAL_ERROR_CODES.INVALID_SYNTAX,
      'Invalid canonical decimal string syntax'
    );
  }

  const negative = input[0] === '-';
  const unsigned =
    input[0] === '+' || input[0] === '-' ? input.slice(1) : input;
  const dotIndex = unsigned.indexOf('.');
  const intPart = dotIndex === -1 ? unsigned : unsigned.slice(0, dotIndex);
  const fracPart = dotIndex === -1 ? '' : unsigned.slice(dotIndex + 1);
  const scale = fracPart.length;

  if (scale > MAX_SCALE) {
    throw new DecimalError(
      DECIMAL_ERROR_CODES.SCALE_EXCEEDED,
      `Scale ${scale} exceeds maximum allowed scale ${MAX_SCALE}`
    );
  }

  const magnitude = BigInt(intPart + fracPart);
  if (magnitude >= MAX_COEF_ABS_EXCLUSIVE) {
    throw new DecimalError(
      DECIMAL_ERROR_CODES.PRECISION_EXCEEDED,
      `Decimal exceeds maximum precision of ${MAX_DIGITS} digits`
    );
  }

  const coef = magnitude === 0n ? 0n : negative ? -magnitude : magnitude;
  return createDecimal(coef, scale);
}

export function fromBigInt(coef, scale = 0) {
  if (isJsNumber(coef)) {
    throw new DecimalError(
      DECIMAL_ERROR_CODES.NUMBER_NOT_ALLOWED,
      'IEEE-754 JS Number is not allowed as coefficient in fromBigInt; pass a BigInt'
    );
  }
  if (typeof coef !== 'bigint') {
    throw new DecimalError(
      DECIMAL_ERROR_CODES.INVALID_TYPE,
      'fromBigInt expects a BigInt coefficient'
    );
  }

  const scaleCheck = validateScale(scale);
  if (!scaleCheck.ok) {
    throw new DecimalError(scaleCheck.code, scaleCheck.message);
  }

  assertPrecisionBound(coef, 'fromBigInt');
  return createDecimal(coef, scaleCheck.scale);
}

export function add(a, b) {
  assertDecimalOperand(a, 'left operand');
  assertDecimalOperand(b, 'right operand');

  const targetScale = a.scale >= b.scale ? a.scale : b.scale;
  const aCoef =
    a.scale === targetScale ? a.coef : a.coef * pow10(targetScale - a.scale);
  const bCoef =
    b.scale === targetScale ? b.coef : b.coef * pow10(targetScale - b.scale);

  const sum = aCoef + bCoef;
  assertPrecisionBound(sum, 'add');
  return createDecimal(sum, targetScale);
}

export function sub(a, b) {
  assertDecimalOperand(a, 'left operand');
  assertDecimalOperand(b, 'right operand');

  const targetScale = a.scale >= b.scale ? a.scale : b.scale;
  const aCoef =
    a.scale === targetScale ? a.coef : a.coef * pow10(targetScale - a.scale);
  const bCoef =
    b.scale === targetScale ? b.coef : b.coef * pow10(targetScale - b.scale);

  const diff = aCoef - bCoef;
  assertPrecisionBound(diff, 'sub');
  return createDecimal(diff, targetScale);
}

export function mul(a, b) {
  assertDecimalOperand(a, 'left operand');
  assertDecimalOperand(b, 'right operand');

  const resultScale = a.scale + b.scale;
  if (resultScale > MAX_SCALE) {
    throw new DecimalError(
      DECIMAL_ERROR_CODES.SCALE_EXCEEDED,
      `Product scale ${resultScale} exceeds maximum allowed scale ${MAX_SCALE}`
    );
  }

  const product = a.coef * b.coef;
  assertPrecisionBound(product, 'mul');
  return createDecimal(product, resultScale);
}

export function round(a, options) {
  assertDecimalOperand(a, 'value');

  const validated = validateScaleAndRounding(options);
  if (!validated.ok) {
    return validated;
  }

  const { scale: targetScale, rounding } = validated;

  if (targetScale === a.scale) {
    return okResult(a);
  }

  if (targetScale > a.scale) {
    const scaled = a.coef * pow10(targetScale - a.scale);
    if (absBigInt(scaled) >= MAX_COEF_ABS_EXCLUSIVE) {
      return incompleteResult(
        DECIMAL_ERROR_CODES.PRECISION_EXCEEDED,
        `Scaling up to ${targetScale} exceeds maximum precision of ${MAX_DIGITS} digits`
      );
    }
    return okResult(createDecimal(scaled, targetScale));
  }

  const divisor = pow10(a.scale - targetScale);
  const roundedCoef = divideAndRoundBigInt(a.coef, divisor, rounding);
  if (absBigInt(roundedCoef) >= MAX_COEF_ABS_EXCLUSIVE) {
    return incompleteResult(
      DECIMAL_ERROR_CODES.PRECISION_EXCEEDED,
      `Rounded result exceeds maximum precision of ${MAX_DIGITS} digits`
    );
  }
  return okResult(createDecimal(roundedCoef, targetScale));
}

export function div(a, b, options) {
  assertDecimalOperand(a, 'dividend');
  assertDecimalOperand(b, 'divisor');

  const validated = validateScaleAndRounding(options);
  if (!validated.ok) {
    return validated;
  }

  if (b.coef === 0n) {
    return incompleteResult(
      DECIMAL_ERROR_CODES.DIVISION_BY_ZERO,
      'Division by zero is not permitted'
    );
  }

  const { scale: targetScale, rounding } = validated;
  const shift = targetScale + b.scale - a.scale;

  let numerator;
  let denominator;
  if (shift >= 0) {
    numerator = a.coef * pow10(shift);
    denominator = b.coef;
  } else {
    numerator = a.coef;
    denominator = b.coef * pow10(-shift);
  }

  if (denominator < 0n) {
    numerator = -numerator;
    denominator = -denominator;
  }

  const quotientCoef = divideAndRoundBigInt(numerator, denominator, rounding);
  if (absBigInt(quotientCoef) >= MAX_COEF_ABS_EXCLUSIVE) {
    return incompleteResult(
      DECIMAL_ERROR_CODES.PRECISION_EXCEEDED,
      `Quotient exceeds maximum precision of ${MAX_DIGITS} digits`
    );
  }

  return okResult(createDecimal(quotientCoef, targetScale));
}

export function compare(a, b) {
  assertDecimalOperand(a, 'left operand');
  assertDecimalOperand(b, 'right operand');

  if (a.coef === 0n && b.coef === 0n) {
    return 0;
  }
  if (a.coef <= 0n && b.coef > 0n) {
    return -1;
  }
  if (a.coef >= 0n && b.coef < 0n) {
    return 1;
  }

  let left = a.coef;
  let right = b.coef;
  if (a.scale < b.scale) {
    left *= pow10(b.scale - a.scale);
  } else if (a.scale > b.scale) {
    right *= pow10(a.scale - b.scale);
  }

  if (left < right) {
    return -1;
  }
  if (left > right) {
    return 1;
  }
  return 0;
}

export function equals(a, b) {
  return compare(a, b) === 0;
}

export function isZero(a) {
  assertDecimalOperand(a, 'value');
  return a.coef === 0n;
}

export function isNegative(a) {
  assertDecimalOperand(a, 'value');
  return a.coef < 0n;
}

export function isPositive(a) {
  assertDecimalOperand(a, 'value');
  return a.coef > 0n;
}

export function abs(a) {
  assertDecimalOperand(a, 'value');
  if (a.coef >= 0n) {
    return a;
  }
  return createDecimal(-a.coef, a.scale);
}

export function neg(a) {
  assertDecimalOperand(a, 'value');
  if (a.coef === 0n) {
    return a;
  }
  return createDecimal(-a.coef, a.scale);
}

export function format(a, options) {
  assertDecimalOperand(a, 'value');

  let trimTrailingZeros = false;
  if (options !== undefined) {
    if (!isPlainObject(options)) {
      throw new DecimalError(
        DECIMAL_ERROR_CODES.INVALID_OPTIONS,
        'format options must be an object'
      );
    }
    if (options.trimTrailingZeros !== undefined) {
      if (typeof options.trimTrailingZeros !== 'boolean') {
        throw new DecimalError(
          DECIMAL_ERROR_CODES.INVALID_OPTIONS,
          'format option trimTrailingZeros must be a boolean'
        );
      }
      trimTrailingZeros = options.trimTrailingZeros;
    }
  }

  if (a.coef === 0n) {
    if (trimTrailingZeros || a.scale === 0) {
      return '0';
    }
    return `0.${'0'.repeat(a.scale)}`;
  }

  const negative = a.coef < 0n;
  const digits = (negative ? -a.coef : a.coef).toString();
  const sign = negative ? '-' : '';

  if (a.scale === 0) {
    return `${sign}${digits}`;
  }

  const padded =
    digits.length <= a.scale
      ? `${'0'.repeat(a.scale - digits.length + 1)}${digits}`
      : digits;
  const splitPos = padded.length - a.scale;
  const intPart = padded.slice(0, splitPos);
  let fracPart = padded.slice(splitPos);

  if (trimTrailingZeros) {
    let end = fracPart.length;
    while (end > 0 && fracPart.charCodeAt(end - 1) === 48) {
      end -= 1;
    }
    fracPart = fracPart.slice(0, end);
    if (fracPart.length === 0) {
      return `${sign}${intPart}`;
    }
  }

  return `${sign}${intPart}.${fracPart}`;
}
