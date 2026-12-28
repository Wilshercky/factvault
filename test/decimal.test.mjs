import assert from 'node:assert/strict';
import test from 'node:test';

import * as rootApi from '../src/index.mjs';
import * as decimalSubpathApi from '../src/decimal/index.mjs';
import {
  DECIMAL_ERROR_CODES,
  DecimalError,
  INCOMPLETE_STATE,
  MAX_DIGITS,
  MAX_INPUT_LENGTH,
  MAX_SCALE,
  OK_STATE,
  ROUNDING_MODES,
  abs,
  add,
  compare,
  div,
  equals,
  format,
  fromBigInt,
  incompleteResult,
  isDecimal,
  isDecimalResult,
  isIncomplete,
  isNegative,
  isPositive,
  isZero,
  mul,
  neg,
  okResult,
  parseDecimal,
  round,
  sub,
  tryDecimal,
} from '../src/decimal/index.mjs';

const d = parseDecimal;

function assertDecimalThrows(fn, expectedCode) {
  assert.throws(fn, (err) => {
    assert.ok(err instanceof DecimalError, `Expected DecimalError, got ${err}`);
    assert.equal(err.state, INCOMPLETE_STATE);
    if (expectedCode !== undefined) {
      assert.equal(err.code, expectedCode);
    }
    return true;
  });
}

function assertIncompleteCode(res, expectedCode) {
  assert.equal(Object.isFrozen(res), true);
  assert.equal(res.ok, false);
  assert.equal(res.state, INCOMPLETE_STATE);
  assert.equal(isIncomplete(res), true);
  assert.equal(res.code, expectedCode);
  assert.equal(typeof res.message, 'string');
  assert.ok(res.message.length > 0);
}

function assertOkDecimal(res, expectedFormatted, expectedScale) {
  assert.equal(Object.isFrozen(res), true);
  assert.equal(res.ok, true);
  assert.equal(res.state, OK_STATE);
  assert.equal(isIncomplete(res), false);
  assert.equal(isDecimal(res.value), true);
  assert.equal(Object.isFrozen(res.value), true);
  assert.equal(format(res.value), expectedFormatted);
  if (expectedScale !== undefined) {
    assert.equal(res.value.scale, expectedScale);
  }
}

test('package root (src/index.mjs) re-exports complete subpath (src/decimal/index.mjs) API', async () => {
  const pkgRoot = await import('factvault');
  const pkgDecimal = await import('factvault/decimal');
  const rootKeys = Object.keys(rootApi).sort();
  const subpathKeys = Object.keys(decimalSubpathApi).sort();
  assert.deepEqual(Object.keys(pkgRoot).sort(), rootKeys);
  assert.deepEqual(Object.keys(pkgDecimal).sort(), subpathKeys);
  for (const key of subpathKeys) {
    assert.ok(rootKeys.includes(key), `Expected package root to re-export "${key}"`);
    assert.equal(rootApi[key], decimalSubpathApi[key]);
    assert.equal(pkgRoot[key], decimalSubpathApi[key]);
    assert.equal(pkgDecimal[key], decimalSubpathApi[key]);
  }
  assert.equal(Object.isFrozen(ROUNDING_MODES), true);
  assert.equal(Object.isFrozen(DECIMAL_ERROR_CODES), true);
  assert.equal(INCOMPLETE_STATE, 'INCOMPLETE');
  assert.equal(OK_STATE, 'OK');
});

test('exact decimal arithmetic guarantees 0.1 + 0.2 === 0.3 with zero IEEE-754 drift', () => {
  const sum = add(d('0.1'), d('0.2'));
  assert.equal(format(sum), '0.3');
  assert.equal(equals(sum, d('0.3')), true);
  assert.equal(compare(sum, d('0.3')), 0);

  const diff = sub(d('0.3'), d('0.1'));
  assert.equal(format(diff), '0.2');
  assert.equal(equals(diff, d('0.2')), true);

  const prod = mul(d('0.1'), d('0.2'));
  assert.equal(format(prod), '0.02');
  assert.equal(equals(prod, d('0.02')), true);

  // Classic binary floating-point failure cases
  assert.equal(format(add(d('19.99'), d('0.01'))), '20.00');
  assert.equal(format(mul(d('0.14'), d('100'))), '14.00');
  assert.equal(format(sub(d('1.005'), d('0.005'))), '1.000');
});

test('negative values and signed zero canonicalization never produce -0', () => {
  const cases = [
    d('-0'),
    d('+0'),
    d('-0.00'),
    d('+0.00'),
    fromBigInt(0n, 0),
    fromBigInt(-0n, 3),
    neg(d('0')),
    neg(d('0.00')),
    mul(d('0'), d('-5')),
    mul(d('-0.0'), d('12.34')),
    sub(d('1.25'), d('1.25')),
    add(d('-42.50'), d('42.5')),
  ];

  for (const zero of cases) {
    assert.equal(zero.coef, 0n);
    assert.equal(isZero(zero), true);
    assert.equal(isNegative(zero), false);
    assert.equal(isPositive(zero), false);
    assert.equal(format(zero).startsWith('-'), false);
    assert.equal(format(zero, { trimTrailingZeros: true }), '0');
    assert.equal(compare(zero, d('0')), 0);
    assert.equal(compare(zero, d('0.00')), 0);
    assert.equal(equals(zero, d('-0.000')), true);
  }

  assert.equal(format(d('-0')), '0');
  assert.equal(format(d('-0.00')), '0.00');
  assert.equal(format(neg(d('12.34'))), '-12.34');
  assert.equal(format(neg(d('-12.34'))), '12.34');
  assert.equal(format(abs(d('-12.34'))), '12.34');
  assert.equal(format(abs(d('12.34'))), '12.34');
  assert.equal(isNegative(d('-0.0001')), true);
  assert.equal(isPositive(d('-0.0001')), false);
  assert.equal(isPositive(d('0.0001')), true);
  assert.equal(isNegative(d('0.0001')), false);

  const divZeroNeg = div(d('0.00'), d('-2'), {
    scale: 2,
    rounding: ROUNDING_MODES.HALF_EVEN,
  });
  assertOkDecimal(divZeroNeg, '0.00', 2);
  assert.equal(divZeroNeg.value.coef, 0n);

  const roundNegTiny = round(d('-0.004'), {
    scale: 2,
    rounding: ROUNDING_MODES.HALF_EVEN,
  });
  assertOkDecimal(roundNegTiny, '0.00', 2);
  assert.equal(roundNegTiny.value.coef, 0n);
});

test('trailing zeros preservation and trimTrailingZeros formatting', () => {
  assert.equal(format(d('100.00')), '100.00');
  assert.equal(format(d('100.00'), { trimTrailingZeros: false }), '100.00');
  assert.equal(format(d('100.00'), { trimTrailingZeros: true }), '100');

  assert.equal(format(d('100.50')), '100.50');
  assert.equal(format(d('100.50'), { trimTrailingZeros: true }), '100.5');

  assert.equal(format(d('-0.0500')), '-0.0500');
  assert.equal(format(d('-0.0500'), { trimTrailingZeros: true }), '-0.05');

  assert.equal(format(d('0.0000')), '0.0000');
  assert.equal(format(d('0.0000'), { trimTrailingZeros: true }), '0');

  assert.equal(format(d('1000'), { trimTrailingZeros: true }), '1000');
  assert.equal(format(d('00042.100')), '42.100');
  assert.equal(format(d('00042.100'), { trimTrailingZeros: true }), '42.1');
  assert.equal(format(d('0.005')), '0.005');
  assert.equal(format(d('-0.005')), '-0.005');
  assert.equal(format(d('12.34'), {}), '12.34');

  // Invalid format options fail closed
  for (const badOpt of [
    null,
    true,
    false,
    0,
    1,
    'true',
    [],
    new Number(1),
    { trimTrailingZeros: 'true' },
    { trimTrailingZeros: 1 },
    { trimTrailingZeros: null },
  ]) {
    assertDecimalThrows(
      () => format(d('1.00'), badOpt),
      DECIMAL_ERROR_CODES.INVALID_OPTIONS
    );
  }
});

test('very large BigInt values exceeding Number.MAX_SAFE_INTEGER stay exact', () => {
  const bigA = d('999999999999999999999999999999.12345678');
  const bigB = d('100000000000000000000000000000.87654322');

  assert.equal(
    format(add(bigA, bigB)),
    '1100000000000000000000000000000.00000000'
  );
  assert.equal(
    format(sub(bigA, bigB)),
    '899999999999999999999999999998.24691356'
  );
  assert.equal(compare(bigA, bigB), 1);
  assert.equal(compare(bigB, bigA), -1);

  const prod = mul(
    d('123456789012345678901234567890'),
    d('987654321098765432109876543210')
  );
  assert.equal(
    format(prod),
    '121932631137021795226185032733622923332237463801111263526900'
  );

  const exactDiv = div(
    d('1000000000000000000000000000000000000000000'),
    d('4'),
    { scale: 2, rounding: ROUNDING_MODES.HALF_EVEN }
  );
  assertOkDecimal(
    exactDiv,
    '250000000000000000000000000000000000000000.00',
    2
  );
});

test('mismatched scales across add, sub, mul, div, compare, equals', () => {
  assert.equal(format(add(d('1.5'), d('0.0025'))), '1.5025');
  assert.equal(format(add(d('0.0025'), d('1.5'))), '1.5025');
  assert.equal(format(sub(d('10'), d('0.001'))), '9.999');
  assert.equal(format(sub(d('0.001'), d('10'))), '-9.999');
  assert.equal(format(mul(d('2.5'), d('0.04'))), '0.100');
  assert.equal(format(mul(d('-3.00'), d('4.5'))), '-13.500');

  assert.equal(compare(d('1.5'), d('1.5000')), 0);
  assert.equal(equals(d('1.5'), d('1.5000')), true);
  assert.equal(compare(d('1.5'), d('1.5001')), -1);
  assert.equal(compare(d('-1.5'), d('-1.5001')), 1);
  assert.equal(compare(d('-0.01'), d('0.0001')), -1);
  assert.equal(compare(d('0.0001'), d('-0.01')), 1);

  const q = div(d('1.5'), d('0.003'), {
    scale: 2,
    rounding: ROUNDING_MODES.HALF_EVEN,
  });
  assertOkDecimal(q, '500.00', 2);

  const qShiftNeg = div(d('0.001500'), d('3'), {
    scale: 4,
    rounding: ROUNDING_MODES.HALF_EVEN,
  });
  assertOkDecimal(qShiftNeg, '0.0005', 4);
});

test('all 6 rounding modes on positive and negative half-way ties, non-ties, near-zero, exact, and scale-up', () => {
  const cases = [
    // [input, scale, HALF_EVEN, HALF_AWAY_FROM_ZERO, HALF_TOWARD_ZERO, FLOOR, CEIL, TRUNC]
    ['1.25', 1, '1.2', '1.3', '1.2', '1.2', '1.3', '1.2'],
    ['1.35', 1, '1.4', '1.4', '1.3', '1.3', '1.4', '1.3'],
    ['-1.25', 1, '-1.2', '-1.3', '-1.2', '-1.3', '-1.2', '-1.2'],
    ['-1.35', 1, '-1.4', '-1.4', '-1.3', '-1.4', '-1.3', '-1.3'],
    ['2.5', 0, '2', '3', '2', '2', '3', '2'],
    ['3.5', 0, '4', '4', '3', '3', '4', '3'],
    ['-2.5', 0, '-2', '-3', '-2', '-3', '-2', '-2'],
    ['-3.5', 0, '-4', '-4', '-3', '-4', '-3', '-3'],
    ['0.5', 0, '0', '1', '0', '0', '1', '0'],
    ['-0.5', 0, '0', '-1', '0', '-1', '0', '0'],
    ['1.5', 0, '2', '2', '1', '1', '2', '1'],
    ['-1.5', 0, '-2', '-2', '-1', '-2', '-1', '-1'],
    ['1.24', 1, '1.2', '1.2', '1.2', '1.2', '1.3', '1.2'],
    ['1.26', 1, '1.3', '1.3', '1.3', '1.2', '1.3', '1.2'],
    ['-1.24', 1, '-1.2', '-1.2', '-1.2', '-1.3', '-1.2', '-1.2'],
    ['-1.26', 1, '-1.3', '-1.3', '-1.3', '-1.3', '-1.2', '-1.2'],
    ['1.251', 1, '1.3', '1.3', '1.3', '1.2', '1.3', '1.2'],
    ['-1.251', 1, '-1.3', '-1.3', '-1.3', '-1.3', '-1.2', '-1.2'],
    ['0.1', 0, '0', '0', '0', '0', '1', '0'],
    ['-0.1', 0, '0', '0', '0', '-1', '0', '0'],
    // Exact values unchanged under every mode
    ['1.20', 1, '1.2', '1.2', '1.2', '1.2', '1.2', '1.2'],
    ['-1.20', 1, '-1.2', '-1.2', '-1.2', '-1.2', '-1.2', '-1.2'],
    ['7.00', 0, '7', '7', '7', '7', '7', '7'],
    ['-7.00', 0, '-7', '-7', '-7', '-7', '-7', '-7'],
    // Same scale
    ['4.25', 2, '4.25', '4.25', '4.25', '4.25', '4.25', '4.25'],
    // Scale-up pads trailing fractional zeros exactly
    ['4.2', 4, '4.2000', '4.2000', '4.2000', '4.2000', '4.2000', '4.2000'],
    ['-4', 3, '-4.000', '-4.000', '-4.000', '-4.000', '-4.000', '-4.000'],
  ];

  const modeOrder = [
    ROUNDING_MODES.HALF_EVEN,
    ROUNDING_MODES.HALF_AWAY_FROM_ZERO,
    ROUNDING_MODES.HALF_TOWARD_ZERO,
    ROUNDING_MODES.FLOOR,
    ROUNDING_MODES.CEIL,
    ROUNDING_MODES.TRUNC,
  ];

  for (const [input, scale, ...expected] of cases) {
    const dec = d(input);
    for (let i = 0; i < modeOrder.length; i += 1) {
      const mode = modeOrder[i];
      const res = round(dec, { scale, rounding: mode });
      assertOkDecimal(res, expected[i], scale);
    }
  }
});

test('div rounding matches exact rational quotient across ties, repeating decimals, and all sign combos', () => {
  const cases = [
    // [a, b, scale, HALF_EVEN, HALF_AWAY_FROM_ZERO, HALF_TOWARD_ZERO, FLOOR, CEIL, TRUNC]
    ['5', '2', 0, '2', '3', '2', '2', '3', '2'],
    ['-5', '2', 0, '-2', '-3', '-2', '-3', '-2', '-2'],
    ['5', '-2', 0, '-2', '-3', '-2', '-3', '-2', '-2'],
    ['-5', '-2', 0, '2', '3', '2', '2', '3', '2'],
    ['7', '2', 0, '4', '4', '3', '3', '4', '3'],
    ['-7', '2', 0, '-4', '-4', '-3', '-4', '-3', '-3'],
    ['7', '-2', 0, '-4', '-4', '-3', '-4', '-3', '-3'],
    ['1', '2', 0, '0', '1', '0', '0', '1', '0'],
    ['-1', '2', 0, '0', '-1', '0', '-1', '0', '0'],
    ['1', '3', 4, '0.3333', '0.3333', '0.3333', '0.3333', '0.3334', '0.3333'],
    ['-1', '3', 4, '-0.3333', '-0.3333', '-0.3333', '-0.3334', '-0.3333', '-0.3333'],
    ['2', '3', 4, '0.6667', '0.6667', '0.6667', '0.6666', '0.6667', '0.6666'],
    ['-2', '3', 4, '-0.6667', '-0.6667', '-0.6667', '-0.6667', '-0.6666', '-0.6666'],
    ['1', '8', 2, '0.12', '0.13', '0.12', '0.12', '0.13', '0.12'],
    ['-1', '8', 2, '-0.12', '-0.13', '-0.12', '-0.13', '-0.12', '-0.12'],
    ['1', '8', 3, '0.125', '0.125', '0.125', '0.125', '0.125', '0.125'],
    ['100', '3', 2, '33.33', '33.33', '33.33', '33.33', '33.34', '33.33'],
    ['-100', '3', 2, '-33.33', '-33.33', '-33.33', '-33.34', '-33.33', '-33.33'],
  ];

  const modeOrder = [
    ROUNDING_MODES.HALF_EVEN,
    ROUNDING_MODES.HALF_AWAY_FROM_ZERO,
    ROUNDING_MODES.HALF_TOWARD_ZERO,
    ROUNDING_MODES.FLOOR,
    ROUNDING_MODES.CEIL,
    ROUNDING_MODES.TRUNC,
  ];

  for (const [aStr, bStr, scale, ...expected] of cases) {
    const a = d(aStr);
    const b = d(bStr);
    for (let i = 0; i < modeOrder.length; i += 1) {
      const mode = modeOrder[i];
      const res = div(a, b, { scale, rounding: mode });
      assertOkDecimal(res, expected[i], scale);
    }
  }
});

test('div fails closed on division by zero with structured INCOMPLETE result', () => {
  const opts = { scale: 2, rounding: ROUNDING_MODES.HALF_EVEN };
  for (const zero of [d('0'), d('0.00'), d('-0.0'), fromBigInt(0n, 4)]) {
    const res = div(d('10.50'), zero, opts);
    assertIncompleteCode(res, DECIMAL_ERROR_CODES.DIVISION_BY_ZERO);

    const zeroByZero = div(d('0'), zero, opts);
    assertIncompleteCode(zeroByZero, DECIMAL_ERROR_CODES.DIVISION_BY_ZERO);
  }
});

test('div and round fail closed on missing/invalid scale or rounding options', () => {
  const one = d('1.234');
  const two = d('2');

  const invalidScaleInputs = [
    undefined,
    null,
    -1,
    1.5,
    NaN,
    Infinity,
    -Infinity,
    '2',
    2n,
    true,
    false,
    {},
    [],
    new Number(2),
  ];

  for (const badScale of invalidScaleInputs) {
    assertIncompleteCode(
      round(one, { scale: badScale, rounding: ROUNDING_MODES.HALF_EVEN }),
      DECIMAL_ERROR_CODES.INVALID_SCALE
    );
    assertIncompleteCode(
      div(one, two, { scale: badScale, rounding: ROUNDING_MODES.HALF_EVEN }),
      DECIMAL_ERROR_CODES.INVALID_SCALE
    );
  }

  for (const tooBigScale of [MAX_SCALE + 1, MAX_SCALE + 100, 1000000]) {
    assertIncompleteCode(
      round(one, { scale: tooBigScale, rounding: ROUNDING_MODES.HALF_EVEN }),
      DECIMAL_ERROR_CODES.SCALE_EXCEEDED
    );
    assertIncompleteCode(
      div(one, two, { scale: tooBigScale, rounding: ROUNDING_MODES.HALF_EVEN }),
      DECIMAL_ERROR_CODES.SCALE_EXCEEDED
    );
  }

  const invalidRoundingInputs = [
    undefined,
    null,
    '',
    'HALF_UP',
    'half_even',
    'toString',
    'constructor',
    0,
    true,
    {},
  ];

  for (const badRounding of invalidRoundingInputs) {
    assertIncompleteCode(
      round(one, { scale: 2, rounding: badRounding }),
      DECIMAL_ERROR_CODES.INVALID_ROUNDING
    );
    assertIncompleteCode(
      div(one, two, { scale: 2, rounding: badRounding }),
      DECIMAL_ERROR_CODES.INVALID_ROUNDING
    );
  }

  for (const badOptions of [undefined, null, 2, 'HALF_EVEN', true, [], new Number(2)]) {
    assertIncompleteCode(round(one, badOptions), DECIMAL_ERROR_CODES.INVALID_SCALE);
    assertIncompleteCode(div(one, two, badOptions), DECIMAL_ERROR_CODES.INVALID_SCALE);
  }
});

test('strict rejection of JS Number and non-Decimal values across every entrypoint', () => {
  const valid = d('1.5');
  const opts = { scale: 2, rounding: ROUNDING_MODES.HALF_EVEN };

  const jsNumbers = [0, -0, 0.1, 1, -42, NaN, Infinity, -Infinity, new Number(1)];
  const forgedPlain = { coef: 15n, scale: 1 };
  const nonDecimals = [
    true,
    false,
    null,
    undefined,
    Symbol('x'),
    [],
    {},
    forgedPlain,
    '1.5',
    15n,
    () => {},
  ];

  for (const num of jsNumbers) {
    assertDecimalThrows(() => parseDecimal(num), DECIMAL_ERROR_CODES.NUMBER_NOT_ALLOWED);
    assertDecimalThrows(() => fromBigInt(num, 0), DECIMAL_ERROR_CODES.NUMBER_NOT_ALLOWED);
    assertDecimalThrows(() => add(num, valid), DECIMAL_ERROR_CODES.NUMBER_NOT_ALLOWED);
    assertDecimalThrows(() => add(valid, num), DECIMAL_ERROR_CODES.NUMBER_NOT_ALLOWED);
    assertDecimalThrows(() => sub(num, valid), DECIMAL_ERROR_CODES.NUMBER_NOT_ALLOWED);
    assertDecimalThrows(() => sub(valid, num), DECIMAL_ERROR_CODES.NUMBER_NOT_ALLOWED);
    assertDecimalThrows(() => mul(num, valid), DECIMAL_ERROR_CODES.NUMBER_NOT_ALLOWED);
    assertDecimalThrows(() => mul(valid, num), DECIMAL_ERROR_CODES.NUMBER_NOT_ALLOWED);
    assertDecimalThrows(() => div(num, valid, opts), DECIMAL_ERROR_CODES.NUMBER_NOT_ALLOWED);
    assertDecimalThrows(() => div(valid, num, opts), DECIMAL_ERROR_CODES.NUMBER_NOT_ALLOWED);
    assertDecimalThrows(() => round(num, opts), DECIMAL_ERROR_CODES.NUMBER_NOT_ALLOWED);
    assertDecimalThrows(() => compare(num, valid), DECIMAL_ERROR_CODES.NUMBER_NOT_ALLOWED);
    assertDecimalThrows(() => compare(valid, num), DECIMAL_ERROR_CODES.NUMBER_NOT_ALLOWED);
    assertDecimalThrows(() => equals(num, valid), DECIMAL_ERROR_CODES.NUMBER_NOT_ALLOWED);
    assertDecimalThrows(() => equals(valid, num), DECIMAL_ERROR_CODES.NUMBER_NOT_ALLOWED);
    assertDecimalThrows(() => isZero(num), DECIMAL_ERROR_CODES.NUMBER_NOT_ALLOWED);
    assertDecimalThrows(() => isNegative(num), DECIMAL_ERROR_CODES.NUMBER_NOT_ALLOWED);
    assertDecimalThrows(() => isPositive(num), DECIMAL_ERROR_CODES.NUMBER_NOT_ALLOWED);
    assertDecimalThrows(() => abs(num), DECIMAL_ERROR_CODES.NUMBER_NOT_ALLOWED);
    assertDecimalThrows(() => neg(num), DECIMAL_ERROR_CODES.NUMBER_NOT_ALLOWED);
    assertDecimalThrows(() => format(num), DECIMAL_ERROR_CODES.NUMBER_NOT_ALLOWED);
    assert.equal(isDecimal(num), false);
  }

  for (const bad of nonDecimals) {
    if (typeof bad !== 'string') {
      assertDecimalThrows(() => parseDecimal(bad), DECIMAL_ERROR_CODES.INVALID_TYPE);
    }
    if (typeof bad !== 'bigint') {
      assertDecimalThrows(() => fromBigInt(bad, 0), DECIMAL_ERROR_CODES.INVALID_TYPE);
    }
    assertDecimalThrows(() => add(bad, valid), DECIMAL_ERROR_CODES.INVALID_OPERAND);
    assertDecimalThrows(() => add(valid, bad), DECIMAL_ERROR_CODES.INVALID_OPERAND);
    assertDecimalThrows(() => sub(bad, valid), DECIMAL_ERROR_CODES.INVALID_OPERAND);
    assertDecimalThrows(() => sub(valid, bad), DECIMAL_ERROR_CODES.INVALID_OPERAND);
    assertDecimalThrows(() => mul(bad, valid), DECIMAL_ERROR_CODES.INVALID_OPERAND);
    assertDecimalThrows(() => mul(valid, bad), DECIMAL_ERROR_CODES.INVALID_OPERAND);
    assertDecimalThrows(() => div(bad, valid, opts), DECIMAL_ERROR_CODES.INVALID_OPERAND);
    assertDecimalThrows(() => div(valid, bad, opts), DECIMAL_ERROR_CODES.INVALID_OPERAND);
    assertDecimalThrows(() => round(bad, opts), DECIMAL_ERROR_CODES.INVALID_OPERAND);
    assertDecimalThrows(() => compare(bad, valid), DECIMAL_ERROR_CODES.INVALID_OPERAND);
    assertDecimalThrows(() => compare(valid, bad), DECIMAL_ERROR_CODES.INVALID_OPERAND);
    assertDecimalThrows(() => equals(bad, valid), DECIMAL_ERROR_CODES.INVALID_OPERAND);
    assertDecimalThrows(() => equals(valid, bad), DECIMAL_ERROR_CODES.INVALID_OPERAND);
    assertDecimalThrows(() => isZero(bad), DECIMAL_ERROR_CODES.INVALID_OPERAND);
    assertDecimalThrows(() => isNegative(bad), DECIMAL_ERROR_CODES.INVALID_OPERAND);
    assertDecimalThrows(() => isPositive(bad), DECIMAL_ERROR_CODES.INVALID_OPERAND);
    assertDecimalThrows(() => abs(bad), DECIMAL_ERROR_CODES.INVALID_OPERAND);
    assertDecimalThrows(() => neg(bad), DECIMAL_ERROR_CODES.INVALID_OPERAND);
    assertDecimalThrows(() => format(bad), DECIMAL_ERROR_CODES.INVALID_OPERAND);
    assert.equal(isDecimal(bad), false);
  }

  // Boxed String / BigInt rejected by parseDecimal and fromBigInt
  assertDecimalThrows(() => parseDecimal(new String('1.5')), DECIMAL_ERROR_CODES.INVALID_TYPE);
  assertDecimalThrows(() => fromBigInt(Object(15n), 1), DECIMAL_ERROR_CODES.INVALID_TYPE);
});

test('malformed decimal strings are strictly rejected', () => {
  const malformed = [
    '',
    ' ',
    '\t',
    '\n',
    ' 1',
    '1 ',
    ' 1.5 ',
    '1,000',
    '1,000.00',
    '1_000',
    '.5',
    '-.5',
    '+.5',
    '5.',
    '-5.',
    '1e5',
    '1E-2',
    '1.5e2',
    '++1',
    '--1',
    '+-1',
    '-+1',
    '+',
    '-',
    '.',
    '1.2.3',
    'NaN',
    'Infinity',
    '-Infinity',
    'abc',
    '0x10',
    '1n',
    '$100.00',
    '100%',
  ];

  for (const input of malformed) {
    assertDecimalThrows(() => parseDecimal(input), DECIMAL_ERROR_CODES.INVALID_SYNTAX);
  }
});

test('scale and digit DoS bounds enforce MAX_SCALE, MAX_DIGITS, and MAX_INPUT_LENGTH', () => {
  // Exact boundary values succeed
  const maxDigitsStr = '9'.repeat(MAX_DIGITS);
  const maxDec = parseDecimal(maxDigitsStr);
  assert.equal(format(maxDec), maxDigitsStr);

  const maxScaleStr = `0.${'0'.repeat(MAX_SCALE - 1)}1`;
  const tinyDec = parseDecimal(maxScaleStr);
  assert.equal(tinyDec.scale, MAX_SCALE);
  assert.equal(format(tinyDec), maxScaleStr);

  // Exceeding MAX_SCALE
  assertDecimalThrows(
    () => parseDecimal(`0.${'0'.repeat(MAX_SCALE)}1`),
    DECIMAL_ERROR_CODES.SCALE_EXCEEDED
  );
  assertDecimalThrows(
    () => fromBigInt(1n, MAX_SCALE + 1),
    DECIMAL_ERROR_CODES.SCALE_EXCEEDED
  );
  assertDecimalThrows(
    () => fromBigInt(1n, -1),
    DECIMAL_ERROR_CODES.INVALID_SCALE
  );
  assertDecimalThrows(
    () => fromBigInt(1n, 1.5),
    DECIMAL_ERROR_CODES.INVALID_SCALE
  );
  assertDecimalThrows(
    () => fromBigInt(1n, new Number(2)),
    DECIMAL_ERROR_CODES.INVALID_SCALE
  );

  // Exceeding MAX_INPUT_LENGTH and MAX_DIGITS
  assertDecimalThrows(
    () => parseDecimal('1'.repeat(MAX_INPUT_LENGTH + 1)),
    DECIMAL_ERROR_CODES.PRECISION_EXCEEDED
  );
  assertDecimalThrows(
    () => parseDecimal(`1${'0'.repeat(MAX_DIGITS)}`),
    DECIMAL_ERROR_CODES.PRECISION_EXCEEDED
  );
  assertDecimalThrows(
    () => fromBigInt(10n ** BigInt(MAX_DIGITS), 0),
    DECIMAL_ERROR_CODES.PRECISION_EXCEEDED
  );

  // Arithmetic overflow on add, sub, mul, round scale-up, and div
  assertDecimalThrows(
    () => add(maxDec, d('1')),
    DECIMAL_ERROR_CODES.PRECISION_EXCEEDED
  );
  assertDecimalThrows(
    () => sub(neg(maxDec), d('1')),
    DECIMAL_ERROR_CODES.PRECISION_EXCEEDED
  );
  assertDecimalThrows(
    () => mul(maxDec, d('10')),
    DECIMAL_ERROR_CODES.PRECISION_EXCEEDED
  );

  // Product scale exceeding MAX_SCALE
  const halfMaxPlusOne = parseDecimal(`0.${'0'.repeat(19)}1`);
  assertDecimalThrows(
    () => mul(halfMaxPlusOne, halfMaxPlusOne),
    DECIMAL_ERROR_CODES.SCALE_EXCEEDED
  );

  // round scale-up exceeding MAX_DIGITS returns INCOMPLETE
  const roundOverflow = round(maxDec, {
    scale: 1,
    rounding: ROUNDING_MODES.HALF_EVEN,
  });
  assertIncompleteCode(roundOverflow, DECIMAL_ERROR_CODES.PRECISION_EXCEEDED);

  // div exceeding MAX_DIGITS returns INCOMPLETE
  const divOverflow = div(maxDec, d('0.1'), {
    scale: 0,
    rounding: ROUNDING_MODES.HALF_EVEN,
  });
  assertIncompleteCode(divOverflow, DECIMAL_ERROR_CODES.PRECISION_EXCEEDED);
});

test('immutability, private brand forgery defense, and implicit coercion protection', () => {
  const val = d('42.50');
  assert.equal(Object.isFrozen(val), true);
  assert.equal(isDecimal(val), true);
  assert.throws(() => {
    val.coef = 999n;
  }, TypeError);
  assert.throws(() => {
    val.scale = 0;
  }, TypeError);

  // Attempting to forge by stealing own Symbol property fails WeakSet + brand guard
  const symbols = Object.getOwnPropertySymbols(val);
  assert.equal(symbols.length, 1);
  const forgedWithSymbol = Object.freeze({
    coef: 4250n,
    scale: 2,
    [symbols[0]]: true,
  });
  assert.equal(isDecimal(forgedWithSymbol), false);
  assertDecimalThrows(
    () => add(forgedWithSymbol, val),
    DECIMAL_ERROR_CODES.INVALID_OPERAND
  );

  // Implicit numeric coercion via +val, val - 0, val + val, or < / > fails closed
  assertDecimalThrows(() => +val, DECIMAL_ERROR_CODES.NUMBER_NOT_ALLOWED);
  assertDecimalThrows(() => val - 0, DECIMAL_ERROR_CODES.NUMBER_NOT_ALLOWED);
  assertDecimalThrows(() => val + val, DECIMAL_ERROR_CODES.NUMBER_NOT_ALLOWED);
  assertDecimalThrows(() => val < d('50'), DECIMAL_ERROR_CODES.NUMBER_NOT_ALLOWED);
  assertDecimalThrows(() => val > 0, DECIMAL_ERROR_CODES.NUMBER_NOT_ALLOWED);

  // Prototype methods called on forged objects fail closed
  const proto = Object.getPrototypeOf(val);
  assertDecimalThrows(
    () => proto.toString.call({ coef: 4250n, scale: 2 }),
    DECIMAL_ERROR_CODES.INVALID_OPERAND
  );
  assertDecimalThrows(
    () => proto.toJSON.call({ coef: 4250n, scale: 2 }),
    DECIMAL_ERROR_CODES.INVALID_OPERAND
  );

  // String & JSON serialization produce canonical string
  assert.equal(val.toString(), '42.50');
  assert.equal(JSON.stringify({ amount: val }), '{"amount":"42.50"}');
});

test('tryDecimal, okResult, incompleteResult, isDecimalResult, and isIncomplete contracts', () => {
  const ok = tryDecimal(() => add(d('0.1'), d('0.2')));
  assertOkDecimal(ok, '0.3', 1);
  assert.equal(isDecimalResult(ok), true);

  // Branded INCOMPLETE results from div and round propagate without masking
  const divByZero = tryDecimal(() =>
    div(d('1'), d('-0.00'), { scale: 2, rounding: ROUNDING_MODES.HALF_EVEN })
  );
  assertIncompleteCode(divByZero, DECIMAL_ERROR_CODES.DIVISION_BY_ZERO);
  assert.equal(isDecimalResult(divByZero), true);

  const badRound = tryDecimal(() => round(d('1'), {}));
  assertIncompleteCode(badRound, DECIMAL_ERROR_CODES.INVALID_SCALE);
  assert.equal(isDecimalResult(badRound), true);

  // Branded OK results from div and round propagate without double-wrapping
  const okDiv = tryDecimal(() =>
    div(d('1'), d('2'), { scale: 2, rounding: ROUNDING_MODES.HALF_EVEN })
  );
  assertOkDecimal(okDiv, '0.50', 2);
  assert.equal(isDecimalResult(okDiv), true);

  const okRound = tryDecimal(() =>
    round(d('1.235'), { scale: 2, rounding: ROUNDING_MODES.HALF_EVEN })
  );
  assertOkDecimal(okRound, '1.24', 2);
  assert.equal(isDecimalResult(okRound), true);

  // Thrown DecimalErrors are converted to branded INCOMPLETE results
  const errNum = tryDecimal(() => parseDecimal(0.1));
  assertIncompleteCode(errNum, DECIMAL_ERROR_CODES.NUMBER_NOT_ALLOWED);
  assert.equal(isDecimalResult(errNum), true);

  const errSyntax = tryDecimal(() => parseDecimal('1e5'));
  assertIncompleteCode(errSyntax, DECIMAL_ERROR_CODES.INVALID_SYNTAX);
  assert.equal(isDecimalResult(errSyntax), true);

  // Non-DecimalError programming bugs are rethrown untouched
  assert.throws(
    () =>
      tryDecimal(() => {
        throw new TypeError('boom');
      }),
    TypeError
  );
  assert.throws(
    () =>
      tryDecimal(() => {
        throw new RangeError('unexpected programming bug');
      }),
    RangeError
  );
  assert.throws(() => tryDecimal('not-a-function'), TypeError);

  // Result helpers and brand forgery defense
  const rOk = okResult(d('1'));
  assert.equal(Object.isFrozen(rOk), true);
  assert.equal(isDecimalResult(rOk), true);
  assert.equal(isIncomplete(rOk), false);

  const rInc = incompleteResult(
    DECIMAL_ERROR_CODES.DIVISION_BY_ZERO,
    'Division by zero'
  );
  assert.equal(Object.isFrozen(rInc), true);
  assert.equal(isDecimalResult(rInc), true);
  assert.equal(isIncomplete(rInc), true);

  const forgedPlain = { ok: false, state: INCOMPLETE_STATE };
  assert.equal(isDecimalResult(forgedPlain), false);
  const wrappedForged = tryDecimal(() => forgedPlain);
  assert.equal(isDecimalResult(wrappedForged), true);
  assert.equal(wrappedForged.ok, true);
  assert.equal(wrappedForged.state, OK_STATE);
  assert.equal(wrappedForged.value, forgedPlain);

  // Stealing own Symbol property still fails WeakSet check
  const resultSymbols = Object.getOwnPropertySymbols(rInc);
  assert.equal(resultSymbols.length, 1);
  const forgedWithSymbol = Object.freeze({
    ok: false,
    state: INCOMPLETE_STATE,
    code: DECIMAL_ERROR_CODES.DIVISION_BY_ZERO,
    message: 'forged',
    [resultSymbols[0]]: true,
  });
  assert.equal(isDecimalResult(forgedWithSymbol), false);
  const wrappedForgedSym = tryDecimal(() => forgedWithSymbol);
  assert.equal(wrappedForgedSym.ok, true);
  assert.equal(wrappedForgedSym.value, forgedWithSymbol);

  assert.equal(isDecimalResult(null), false);
  assert.equal(isDecimalResult(undefined), false);
  assert.equal(isDecimalResult('INCOMPLETE'), false);

  assert.equal(isIncomplete(null), false);
  assert.equal(isIncomplete(undefined), false);
  assert.equal(isIncomplete({ ok: true, state: INCOMPLETE_STATE }), false);
  assert.equal(isIncomplete({ ok: false, state: OK_STATE }), false);
  assert.equal(isIncomplete('INCOMPLETE'), false);
});
