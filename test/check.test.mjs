import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  ROUNDING_MODES,
  format,
  parseDecimal,
} from '../src/decimal/index.mjs';
import {
  DEFAULT_DIV_SCALE,
  DEFAULT_ROUNDING_MODE,
  activateCheck,
  canonicalJson,
  compareDecimal,
  computeDaysBetweenIsoDates,
  computeSpecHash,
  evaluateAst,
  evaluateVaultChecks,
  extractSemanticCheckSpec,
  recordBreachReview,
  resolveActiveFacts,
} from '../src/check/index.mjs';
import {
  MAX_AST_DEPTH,
  MAX_AST_NODES,
  SHA256_HEX_REGEX,
  lintVault,
} from '../src/vault/index.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const FIXTURE_VAULT = path.join(REPO_ROOT, 'fixtures', 'vault');
const CLI_PATH = path.join(REPO_ROOT, 'bin', 'factvault.mjs');

function makeTempDir(t, prefix = 'factvault-m3-') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => {
    fs.rmSync(dir, { recursive: true, force: true });
  });
  return dir;
}

function copyFixtureVault(t) {
  const dest = makeTempDir(t, 'factvault-m3-copy-');
  fs.cpSync(FIXTURE_VAULT, dest, { recursive: true });
  const baseline = lintVault(dest);
  assert.equal(
    baseline.ok,
    true,
    `Copied fixture vault must lint cleanly: ${JSON.stringify(baseline.errors)}`
  );
  return dest;
}

function runCli(args, extraOpts = {}) {
  return spawnSync(process.execPath, [CLI_PATH, ...args], {
    encoding: 'utf8',
    maxBuffer: 4 * 1024 * 1024,
    ...extraOpts,
  });
}

function readJson(filePath) {
  return JSON.parse(fs.readFileSync(filePath, 'utf8'));
}

function writeJson(filePath, value) {
  fs.writeFileSync(filePath, `${JSON.stringify(value, null, 2)}\n`, 'utf8');
}

function readJsonl(filePath) {
  return fs
    .readFileSync(filePath, 'utf8')
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => JSON.parse(line));
}

function appendFact(vaultDir, entityId, fact) {
  const factsPath = path.join(vaultDir, 'world/facts', `${entityId}.jsonl`);
  fs.appendFileSync(factsPath, `${JSON.stringify(fact)}\n`, 'utf8');
}

function addCheckSpec(vaultDir, entityId, spec) {
  const checksPath = path.join(vaultDir, 'checks', `${entityId}.checks.json`);
  const doc = readJson(checksPath);
  doc.checks.push(spec);
  writeJson(checksPath, doc);
}

function makeFact(overrides = {}) {
  return {
    fact_id: 'acme-test-fact-1',
    entity_id: 'acme-corp',
    metric: 'revenue',
    value: '1000.00',
    currency: 'USD',
    accounting_basis: 'us-gaap',
    provenance_tier: 'primary_xbrl',
    period_end: '2026-09-30',
    filed_at: '2026-10-28',
    source: {
      url: 'https://example.invalid/acme-corp/filings/2026-q3',
      title: 'ACME Corp Synthetic Q3 Filing',
      locator: 'Synthetic Income Statement, p. 1',
    },
    ...overrides,
  };
}

// --- Exports & CLI Hygiene ---

test('package root (factvault) and subpath (factvault/check) export identical M3 API', async () => {
  const pkgRoot = await import('factvault');
  const pkgCheck = await import('factvault/check');
  const keys = Object.keys(pkgCheck).sort();
  for (const expected of [
    'canonicalJson',
    'computeSpecHash',
    'extractSemanticCheckSpec',
    'evaluateAst',
    'compareDecimal',
    'resolveActiveFacts',
    'activateCheck',
    'evaluateVaultChecks',
    'recordBreachReview',
  ]) {
    assert.ok(keys.includes(expected), `Missing export ${expected}`);
  }
  for (const key of keys) {
    assert.equal(pkgRoot[key], pkgCheck[key]);
  }
});

test('bin/factvault.mjs contains zero process.exit() calls', () => {
  const src = fs.readFileSync(CLI_PATH, 'utf8');
  assert.equal(/\bprocess\.exit\s*\(/.test(src), false, 'bin/factvault.mjs must not call process.exit()');
});

// --- 1. Canonical JSON & SHA-256 spec_hash ---

test('canonicalJson and computeSpecHash are deterministic, key-order invariant, and exclude status only', () => {
  const specA = {
    check_id: 'acme-net-debt-ratio',
    entity_id: 'acme-corp',
    title: 'ACME Net Debt / EBITDA',
    status: 'proposed',
    expected_currency: 'USD',
    expected_accounting_basis: 'us-gaap',
    freshness_sla_days: 120,
    operator: 'lte',
    threshold: '3.00',
    scale: 8,
    rounding: 'HALF_EVEN',
    expression: {
      op: 'div',
      left: { op: 'fact', metric: 'net_debt', period_end: '2026-09-30' },
      right: { op: 'fact', metric: 'ebitda' },
    },
  };

  // Identical semantics with completely reversed key order and different status
  const specB = {
    expression: {
      right: { metric: 'ebitda', op: 'fact' },
      left: { period_end: '2026-09-30', metric: 'net_debt', op: 'fact' },
      op: 'div',
    },
    rounding: 'HALF_EVEN',
    scale: 8,
    threshold: '3.00',
    operator: 'lte',
    freshness_sla_days: 120,
    expected_accounting_basis: 'us-gaap',
    expected_currency: 'USD',
    status: 'active',
    title: 'ACME Net Debt / EBITDA',
    entity_id: 'acme-corp',
    check_id: 'acme-net-debt-ratio',
  };

  const hashA = computeSpecHash(specA);
  const hashB = computeSpecHash(specB);
  assert.match(hashA, SHA256_HEX_REGEX);
  assert.equal(hashA, hashB);

  // Lifecycle status transitions preserve spec_hash
  for (const status of ['proposed', 'active', 'paused', 'retired']) {
    assert.equal(computeSpecHash({ ...specA, status }), hashA);
  }
  assert.equal(Object.hasOwn(extractSemanticCheckSpec(specA), 'status'), false);

  // Every semantic field mutation MUST change spec_hash
  const mutations = [
    { ...specA, check_id: 'acme-net-debt-ratio-2' },
    { ...specA, entity_id: 'nordic-ind' },
    { ...specA, title: 'Different title' },
    { ...specA, expected_currency: 'EUR' },
    { ...specA, expected_accounting_basis: 'ifrs' },
    { ...specA, freshness_sla_days: 121 },
    { ...specA, operator: 'lt' },
    { ...specA, threshold: '3.01' },
    { ...specA, scale: 6 },
    { ...specA, rounding: 'FLOOR' },
    {
      ...specA,
      expression: {
        ...specA.expression,
        left: { op: 'fact', metric: 'net_debt', period_end: '2026-06-30' },
      },
    },
    {
      ...specA,
      expression: {
        ...specA.expression,
        right: { op: 'fact', metric: 'revenue' },
      },
    },
    { ...specA, extra_semantic_guard: true },
  ];

  for (const mutated of mutations) {
    assert.notEqual(
      computeSpecHash(mutated),
      hashA,
      `Expected spec_hash to change for mutation: ${JSON.stringify(mutated)}`
    );
  }
});

test('canonicalJson rejects non-finite numbers, unsupported types, sparse arrays, and cycles', () => {
  assert.equal(canonicalJson(-0), '0');
  assert.equal(canonicalJson({ b: 1, a: [true, false, null, 'x'] }), '{"a":[true,false,null,"x"],"b":1}');

  const badValues = [
    Number.NaN,
    Number.POSITIVE_INFINITY,
    Number.NEGATIVE_INFINITY,
    undefined,
    10n,
    Symbol('x'),
    () => 1,
    new Date(),
    /abc/,
    new Map(),
    new Set(),
    { a: undefined },
    [undefined],
  ];
  // eslint-disable-next-line no-sparse-arrays
  const sparse = [1, , 3];
  badValues.push(sparse);

  const cyclicObj = { a: 1 };
  cyclicObj.self = cyclicObj;
  badValues.push(cyclicObj);

  const cyclicArr = [];
  cyclicArr.push(cyclicArr);
  badValues.push(cyclicArr);

  for (const bad of badValues) {
    assert.throws(() => canonicalJson(bad), TypeError);
  }

  assert.throws(() => computeSpecHash(null), TypeError);
  assert.throws(() => computeSpecHash([]), TypeError);
});

// --- 2. Bounded Non-Executable AST DSL ---

test('evaluateAst performs exact BigInt decimal arithmetic (0.1 + 0.2 === 0.3) and rounding', () => {
  assert.equal(DEFAULT_DIV_SCALE, 8);
  assert.equal(DEFAULT_ROUNDING_MODE, ROUNDING_MODES.HALF_EVEN);

  const sumRes = evaluateAst({
    op: 'add',
    left: { op: 'literal', value: '0.1' },
    right: { op: 'literal', value: '0.2' },
  });
  assert.equal(sumRes.ok, true);
  assert.equal(sumRes.formatted, '0.3');
  assert.equal(compareDecimal(sumRes.value, 'eq', parseDecimal('0.3')), true);

  // Full operator coverage: sub, mul, div, neg, abs, custom scale & rounding
  const complexAst = {
    op: 'abs',
    arg: {
      op: 'neg',
      arg: {
        op: 'div',
        scale: 4,
        rounding: 'HALF_AWAY_FROM_ZERO',
        left: {
          op: 'sub',
          left: { op: 'mul', left: { op: 'literal', value: '10' }, right: { op: 'literal', value: '2' } },
          right: { op: 'literal', value: '19' },
        },
        right: { op: 'literal', value: '3' },
      },
    },
  };
  const complexRes = evaluateAst(complexAst);
  assert.equal(complexRes.ok, true);
  assert.equal(complexRes.formatted, '0.3333');

  // All 6 comparison operators
  const a = parseDecimal('2.00');
  const b = parseDecimal('3.00');
  assert.equal(compareDecimal(a, 'lt', b), true);
  assert.equal(compareDecimal(a, 'lte', b), true);
  assert.equal(compareDecimal(a, 'gt', b), false);
  assert.equal(compareDecimal(a, 'gte', b), false);
  assert.equal(compareDecimal(a, 'eq', parseDecimal('2')), true);
  assert.equal(compareDecimal(a, 'neq', b), true);
  assert.throws(() => compareDecimal(a, 'invalid', b));
});

test('evaluateAst fails closed to INCOMPLETE on div-by-zero, bounds, JS Number, unknown ops, prototype keys, and currency mismatch', () => {
  // Division by zero -> INCOMPLETE
  const divZero = evaluateAst({
    op: 'div',
    left: { op: 'literal', value: '100' },
    right: { op: 'literal', value: '0.00' },
  });
  assert.equal(divZero.ok, false);
  assert.equal(divZero.state, 'INCOMPLETE');
  assert.equal(divZero.code, 'DIVISION_BY_ZERO');

  // JS Number literal rejected
  const numLit = evaluateAst({ op: 'literal', value: 0.1 });
  assert.equal(numLit.ok, false);
  assert.equal(numLit.state, 'INCOMPLETE');
  assert.equal(numLit.code, 'NUMBER_NOT_ALLOWED');

  // Boxed Number rejected
  const boxedNum = evaluateAst({ op: 'literal', value: Object(1.5) });
  assert.equal(boxedNum.ok, false);
  assert.equal(boxedNum.state, 'INCOMPLETE');
  assert.equal(boxedNum.code, 'NUMBER_NOT_ALLOWED');

  // Unknown operator rejected
  const badOp = evaluateAst({
    op: 'pow',
    left: { op: 'literal', value: '2' },
    right: { op: 'literal', value: '3' },
  });
  assert.equal(badOp.ok, false);
  assert.equal(badOp.state, 'INCOMPLETE');
  assert.equal(badOp.code, 'INVALID_AST_OP');

  // Raw expression string rejected
  const rawStr = evaluateAst('1 + 2');
  assert.equal(rawStr.ok, false);
  assert.equal(rawStr.state, 'INCOMPLETE');
  assert.equal(rawStr.code, 'INVALID_AST_NODE');

  // Unexpected field rejected
  const extraField = evaluateAst({ op: 'literal', value: '1', injected: 'x' });
  assert.equal(extraField.ok, false);
  assert.equal(extraField.state, 'INCOMPLETE');
  assert.equal(extraField.code, 'UNEXPECTED_AST_FIELD');

  // Prototype-chain keys rejected
  const protoKeyNode = JSON.parse('{"op":"literal","value":"1","__proto__":{"polluted":true}}');
  const protoRes = evaluateAst(protoKeyNode);
  assert.equal(protoRes.ok, false);
  assert.equal(protoRes.state, 'INCOMPLETE');
  assert.equal(protoRes.code, 'FORBIDDEN_PROTOTYPE_KEY');

  const protoMetric = evaluateAst({ op: 'fact', metric: '__proto__' }, { facts: { revenue: '10' } });
  assert.equal(protoMetric.ok, false);
  assert.equal(protoMetric.state, 'INCOMPLETE');
  assert.equal(protoMetric.code, 'FORBIDDEN_PROTOTYPE_KEY');

  const toStringMetric = evaluateAst({ op: 'fact', metric: 'toString' }, { facts: { revenue: '10' } });
  assert.equal(toStringMetric.ok, false);
  assert.equal(toStringMetric.state, 'INCOMPLETE');
  assert.equal(toStringMetric.code, 'MISSING_FACT');

  // Non-plain object (inherited op via prototype) rejected
  const inherited = Object.create({ op: 'literal', value: '1' });
  const inheritedRes = evaluateAst(inherited);
  assert.equal(inheritedRes.ok, false);
  assert.equal(inheritedRes.state, 'INCOMPLETE');
  assert.equal(inheritedRes.code, 'INVALID_AST_NODE');

  // Hard max depth: MAX_AST_DEPTH passes, MAX_AST_DEPTH + 1 fails
  let atDepthLimit = { op: 'literal', value: '1' };
  for (let i = 0; i < MAX_AST_DEPTH; i += 1) {
    atDepthLimit = { op: 'abs', arg: atDepthLimit };
  }
  assert.equal(evaluateAst(atDepthLimit).ok, true);

  const overDepthLimit = { op: 'abs', arg: atDepthLimit };
  const depthRes = evaluateAst(overDepthLimit);
  assert.equal(depthRes.ok, false);
  assert.equal(depthRes.state, 'INCOMPLETE');
  assert.equal(depthRes.code, 'AST_MAX_DEPTH_EXCEEDED');

  // Hard max nodes: build balanced tree exceeding MAX_AST_NODES (64) while staying shallow
  function buildWideTree(leaves) {
    if (leaves === 1) return { op: 'literal', value: '1' };
    const half = Math.floor(leaves / 2);
    return {
      op: 'add',
      left: buildWideTree(half),
      right: buildWideTree(leaves - half),
    };
  }
  // 32 leaves -> 63 total nodes (<= 64) passes
  const tree63 = buildWideTree(32);
  const res63 = evaluateAst(tree63);
  assert.equal(res63.ok, true);
  assert.equal(res63.formatted, '32');

  // 33 leaves -> 65 total nodes (> 64) fails closed
  const tree65 = buildWideTree(33);
  const res65 = evaluateAst(tree65);
  assert.equal(res65.ok, false);
  assert.equal(res65.state, 'INCOMPLETE');
  assert.equal(res65.code, 'AST_MAX_NODES_EXCEEDED');
  assert.equal(MAX_AST_NODES, 64);

  // Currency mismatch across all 4 binary ops
  const mixedFacts = new Map([
    ['usd_metric', { value: '100.00', currency: 'USD' }],
    ['eur_metric', { value: '50.00', currency: 'EUR' }],
  ]);
  for (const op of ['add', 'sub', 'mul', 'div']) {
    const mismatchRes = evaluateAst(
      {
        op,
        left: { op: 'fact', metric: 'usd_metric' },
        right: { op: 'fact', metric: 'eur_metric' },
      },
      { facts: mixedFacts }
    );
    assert.equal(mismatchRes.ok, false, `Expected currency mismatch for ${op}`);
    assert.equal(mismatchRes.state, 'INCOMPLETE');
    assert.equal(mismatchRes.code, 'CURRENCY_MISMATCH');
  }
});

// --- 3. supersedes DAG resolution ---

test('resolveActiveFacts resolves chains and fails closed on cycles, dangling refs, forks, and order/metric errors', () => {
  // Valid 3-version chain
  const v1 = makeFact({ fact_id: 'rev-v1', value: '100.00' });
  const v2 = makeFact({ fact_id: 'rev-v2', value: '110.00', supersedes: 'rev-v1' });
  const v3 = makeFact({ fact_id: 'rev-v3', value: '125.00', supersedes: 'rev-v2' });
  const chainRes = resolveActiveFacts([v1, v2, v3], 'acme-corp');
  assert.equal(chainRes.ok, true);
  assert.equal(chainRes.activeRecords.length, 1);
  assert.equal(chainRes.activeRecords[0].fact_id, 'rev-v3');
  assert.equal(chainRes.activeRecords[0].value, '125.00');

  // Cycle
  const cycA = makeFact({ fact_id: 'cyc-a', supersedes: 'cyc-b' });
  const cycB = makeFact({ fact_id: 'cyc-b', supersedes: 'cyc-a' });
  const cycRes = resolveActiveFacts([cycA, cycB], 'acme-corp');
  assert.equal(cycRes.ok, false);
  assert.equal(cycRes.code, 'SUPERSEDES_CYCLE');

  // Self-ref
  const selfRef = makeFact({ fact_id: 'self-1', supersedes: 'self-1' });
  const selfRes = resolveActiveFacts([selfRef], 'acme-corp');
  assert.equal(selfRes.ok, false);
  assert.equal(selfRes.code, 'SUPERSEDES_SELF_REF');

  // Dangling target
  const dangling = makeFact({ fact_id: 'dangling-1', supersedes: 'does-not-exist' });
  const dangRes = resolveActiveFacts([dangling], 'acme-corp');
  assert.equal(dangRes.ok, false);
  assert.equal(dangRes.code, 'SUPERSEDES_DANGLING_REF');

  // Supersession fork (v2a and v2b both supersede v1)
  const forkBase = makeFact({ fact_id: 'fork-v1', value: '100.00' });
  const forkA = makeFact({ fact_id: 'fork-v2a', value: '105.00', supersedes: 'fork-v1' });
  const forkB = makeFact({ fact_id: 'fork-v2b', value: '106.00', supersedes: 'fork-v1' });
  const forkRes = resolveActiveFacts([forkBase, forkA, forkB], 'acme-corp');
  assert.equal(forkRes.ok, false);
  assert.equal(forkRes.code, 'SUPERSEDES_FORK');

  // Cross-metric supersession
  const m1 = makeFact({ fact_id: 'm1', metric: 'revenue' });
  const m2 = makeFact({ fact_id: 'm2', metric: 'ebitda', supersedes: 'm1' });
  const metricRes = resolveActiveFacts([m1, m2], 'acme-corp');
  assert.equal(metricRes.ok, false);
  assert.equal(metricRes.code, 'SUPERSEDES_METRIC_MISMATCH');

  // Forward order violation
  const fwd2 = makeFact({ fact_id: 'fwd-v2', supersedes: 'fwd-v1' });
  const fwd1 = makeFact({ fact_id: 'fwd-v1' });
  const fwdRes = resolveActiveFacts([fwd2, fwd1], 'acme-corp');
  assert.equal(fwdRes.ok, false);
  assert.equal(fwdRes.code, 'SUPERSEDES_ORDER_ERROR');

  // Date diff helper across leap years
  assert.equal(computeDaysBetweenIsoDates('2024-02-28', '2024-03-01'), 2);
  assert.equal(computeDaysBetweenIsoDates('2026-02-28', '2026-03-01'), 1);
  assert.equal(computeDaysBetweenIsoDates('2026-10-28', '2027-02-25'), 120);
  assert.equal(computeDaysBetweenIsoDates('2026-08-14', '2027-03-12'), 210);
});

// --- 4. Fixtures alignment & check activate / re-approval ---

test('fixtures/vault aligns with canonical SHA-256 spec_hash and evaluates PASS & BREACH cleanly', (t) => {
  const vault = copyFixtureVault(t);
  const res = evaluateVaultChecks(vault, { asOf: '2026-12-28' });
  assert.equal(res.ok, true, JSON.stringify(res));
  assert.equal(res.as_of, '2026-12-28');
  assert.equal(res.ran_at, '2026-12-28T00:00:00Z');
  assert.equal(res.summary.total_active, 2);
  assert.equal(res.summary.PASS, 1);
  assert.equal(res.summary.BREACH, 1);
  assert.equal(res.summary.STALE, 0);
  assert.equal(res.summary.INCOMPLETE, 0);
  assert.equal(res.summary.TAMPER_OR_UNAPPROVED, 0);

  const byId = new Map(res.results.map((r) => [r.check_id, r]));
  const acmeRes = byId.get('acme-net-debt-ratio');
  assert.equal(acmeRes.state, 'PASS');
  assert.equal(acmeRes.evaluated_value, '2.00000000');
  assert.deepEqual([...acmeRes.fact_ids], ['acme-2026q3-ebitda', 'acme-2026q3-net-debt']);

  const nordicRes = byId.get('nordic-ebit-margin');
  assert.equal(nordicRes.state, 'BREACH');
  assert.equal(nordicRes.evaluated_value, '0.07000000');
  assert.deepEqual([...nordicRes.fact_ids], ['nordic-2026h1-ebit', 'nordic-2026h1-revenue']);

  // state/last-run.json must immediately pass factvault lint
  const postLint = lintVault(vault);
  assert.equal(postLint.ok, true, JSON.stringify(postLint.errors));
});

test('check activate activates proposed checks, supports re-approval of edited active checks, and catches rollback tamper', (t) => {
  const vault = copyFixtureVault(t);

  // Activate all 3 proposed synthetic checks from fixtures/vault
  const actBasis = activateCheck(vault, 'acme-basis-mismatch-ebitda', {
    ref: 'review-basis-1',
    approver: 'synthetic-reviewer',
    at: '2026-12-28T10:00:00Z',
  });
  assert.equal(actBasis.ok, true, JSON.stringify(actBasis));
  assert.equal(actBasis.previous_status, 'proposed');
  assert.equal(actBasis.status, 'active');
  assert.equal(actBasis.reapproved, false);
  assert.match(actBasis.spec_hash, SHA256_HEX_REGEX);

  const actStale = activateCheck(vault, 'acme-stale-ocf-check', {
    ref: 'review-stale-1',
    at: '2026-12-28T10:01:00Z',
  });
  assert.equal(actStale.ok, true);
  assert.equal(actStale.approval.approver, 'operator');

  const actCurrency = activateCheck(vault, 'nordic-currency-mismatch-debt', {
    ref: 'review-currency-1',
    at: '2026-12-28T10:02:00Z',
  });
  assert.equal(actCurrency.ok, true);

  // Lint passes immediately after activations
  assert.equal(lintVault(vault).ok, true);

  // Evaluate all 5 active checks -> PASS, BREACH, STALE, INCOMPLETE (basis), INCOMPLETE (currency)
  const evalAll = evaluateVaultChecks(vault, { asOf: '2026-12-28' });
  assert.equal(evalAll.ok, true);
  assert.equal(evalAll.summary.total_active, 5);
  assert.equal(evalAll.summary.PASS, 1);
  assert.equal(evalAll.summary.BREACH, 1);
  assert.equal(evalAll.summary.STALE, 1);
  assert.equal(evalAll.summary.INCOMPLETE, 2);
  assert.equal(evalAll.summary.TAMPER_OR_UNAPPROVED, 0);

  const byId = new Map(evalAll.results.map((r) => [r.check_id, r]));
  assert.equal(byId.get('acme-basis-mismatch-ebitda').state, 'INCOMPLETE');
  assert.equal(byId.get('acme-basis-mismatch-ebitda').reason_code, 'ACCOUNTING_BASIS_MISMATCH');
  assert.equal(byId.get('acme-stale-ocf-check').state, 'STALE');
  assert.equal(byId.get('acme-stale-ocf-check').reason_code, 'FRESHNESS_SLA_EXCEEDED');
  assert.equal(byId.get('nordic-currency-mismatch-debt').state, 'INCOMPLETE');
  assert.equal(byId.get('nordic-currency-mismatch-debt').reason_code, 'CURRENCY_MISMATCH');

  // Edit active check threshold without re-approval -> TAMPER_OR_UNAPPROVED
  const acmeChecksPath = path.join(vault, 'checks/acme-corp.checks.json');
  const acmeDoc = readJson(acmeChecksPath);
  const originalThreshold = acmeDoc.checks[0].threshold;
  acmeDoc.checks[0].threshold = '1.50';
  writeJson(acmeChecksPath, acmeDoc);

  const tamperedEval = evaluateVaultChecks(vault, { asOf: '2026-12-28' });
  assert.equal(tamperedEval.ok, true);
  assert.equal(tamperedEval.summary.TAMPER_OR_UNAPPROVED, 1);
  const tamperedItem = tamperedEval.results.find((r) => r.check_id === 'acme-net-debt-ratio');
  assert.equal(tamperedItem.state, 'TAMPER_OR_UNAPPROVED');
  assert.equal(tamperedItem.reason_code, 'SPEC_HASH_MISMATCH');
  assert.equal(tamperedItem.evaluated_value, null);

  // Re-approve the edited active check -> now evaluates as BREACH (2.00 > 1.50)
  const reapprove = activateCheck(vault, 'acme-net-debt-ratio', {
    ref: 'review-tighten-threshold',
    approver: 'synthetic-reviewer',
    at: '2026-12-28T11:00:00Z',
  });
  assert.equal(reapprove.ok, true);
  assert.equal(reapprove.previous_status, 'active');
  assert.equal(reapprove.reapproved, true);

  const reapprovedEval = evaluateVaultChecks(vault, { asOf: '2026-12-28' });
  assert.equal(reapprovedEval.ok, true);
  const updatedItem = reapprovedEval.results.find((r) => r.check_id === 'acme-net-debt-ratio');
  assert.equal(updatedItem.state, 'BREACH');
  assert.equal(updatedItem.evaluated_value, '2.00000000');

  // Silent rollback to old threshold ('3.00') MUST fail closed with TAMPER_OR_UNAPPROVED
  acmeDoc.checks[0].threshold = originalThreshold;
  writeJson(acmeChecksPath, acmeDoc);
  const rollbackEval = evaluateVaultChecks(vault, { asOf: '2026-12-28' });
  assert.equal(rollbackEval.ok, true);
  const rollbackItem = rollbackEval.results.find((r) => r.check_id === 'acme-net-debt-ratio');
  assert.equal(rollbackItem.state, 'TAMPER_OR_UNAPPROVED');
  assert.equal(rollbackItem.reason_code, 'SPEC_HASH_MISMATCH');

  assert.equal(lintVault(vault).ok, true);
});

test('check activate rejects missing IDs, duplicates, invalid AST/specs, privacy leaks, and symlinks', (t) => {
  const vault = copyFixtureVault(t);

  assert.equal(activateCheck(vault, 'nonexistent-check', { ref: 'r1' }).code, 'CHECK_NOT_FOUND');
  assert.equal(activateCheck(vault, 'acme-stale-ocf-check', { ref: '   ' }).code, 'INVALID_APPROVAL_REF');

  // Privacy leak in --ref and --approver rejected
  const leakRef = activateCheck(vault, 'acme-stale-ocf-check', {
    ref: 'cost_basis: 123',
  });
  assert.equal(leakRef.ok, false);
  assert.equal(leakRef.code, 'PORTFOLIO_MARKER_DETECTED');

  const leakApprover = activateCheck(vault, 'acme-stale-ocf-check', {
    ref: 'valid-ref',
    approver: '/Us' + 'ers/alice/local',
  });
  assert.equal(leakApprover.ok, false);
  assert.equal(leakApprover.code, 'LOCAL_PATH_LEAK');

  // Invalid AST check spec rejected before activation
  addCheckSpec(vault, 'acme-corp', {
    check_id: 'acme-bad-ast',
    entity_id: 'acme-corp',
    title: 'Bad AST check',
    status: 'proposed',
    expected_currency: 'USD',
    expected_accounting_basis: 'us-gaap',
    freshness_sla_days: 120,
    operator: 'gte',
    threshold: '10',
    expression: { op: 'pow', left: { op: 'literal', value: '2' }, right: { op: 'literal', value: '3' } },
  });
  const badSpecRes = activateCheck(vault, 'acme-bad-ast', { ref: 'r-bad' });
  assert.equal(badSpecRes.ok, false);
  assert.equal(badSpecRes.code, 'INVALID_CHECK_SPEC');

  // Duplicate check_id rejected
  const vDup = copyFixtureVault(t);
  addCheckSpec(vDup, 'nordic-ind', {
    check_id: 'acme-net-debt-ratio',
    entity_id: 'nordic-ind',
    title: 'Duplicate ID across entities',
    status: 'proposed',
    expected_currency: 'EUR',
    expected_accounting_basis: 'ifrs',
    freshness_sla_days: 210,
    operator: 'gte',
    threshold: '1',
    expression: { op: 'literal', value: '1' },
  });
  const dupRes = activateCheck(vDup, 'acme-net-debt-ratio', { ref: 'r-dup' });
  assert.equal(dupRes.ok, false);
  assert.equal(dupRes.code, 'DUPLICATE_CHECK_ID');

  // Missing trailing newline in approvals.jsonl handled cleanly
  const vNoNl = copyFixtureVault(t);
  const appPath = path.join(vNoNl, 'state/approvals.jsonl');
  fs.writeFileSync(appPath, fs.readFileSync(appPath, 'utf8').trimEnd(), 'utf8');
  const actNoNl = activateCheck(vNoNl, 'acme-stale-ocf-check', { ref: 'r-nonl' });
  assert.equal(actNoNl.ok, true);
  assert.equal(readJsonl(appPath).length, 3);
  assert.equal(lintVault(vNoNl).ok, true);
});

// --- 5. Freshness SLA exact boundaries (120d & 210d) and future-dated facts ---

test('120d US quarterly and 210d EU semi-annual freshness SLAs enforce exact day and +1 day boundaries', (t) => {
  const vault = copyFixtureVault(t);

  // acme-corp facts filed_at = 2026-10-28 -> +120d = 2027-02-25 (fresh), +121d = 2027-02-26 (STALE)
  // nordic-ind facts filed_at = 2026-08-14 -> +210d = 2027-03-12 (fresh), +211d = 2027-03-13 (STALE)
  const day120 = evaluateVaultChecks(vault, { asOf: '2027-02-25' });
  assert.equal(day120.ok, true);
  assert.equal(day120.results.find((r) => r.check_id === 'acme-net-debt-ratio').state, 'PASS');
  assert.equal(day120.results.find((r) => r.check_id === 'nordic-ebit-margin').state, 'BREACH');

  const day121 = evaluateVaultChecks(vault, { asOf: '2027-02-26' });
  assert.equal(day121.ok, true);
  assert.equal(day121.results.find((r) => r.check_id === 'acme-net-debt-ratio').state, 'STALE');
  assert.equal(day121.results.find((r) => r.check_id === 'acme-net-debt-ratio').max_age_days, 121);
  assert.equal(day121.results.find((r) => r.check_id === 'nordic-ebit-margin').state, 'BREACH');

  const day210 = evaluateVaultChecks(vault, { asOf: '2027-03-12' });
  assert.equal(day210.ok, true);
  assert.equal(day210.results.find((r) => r.check_id === 'nordic-ebit-margin').state, 'BREACH');
  assert.equal(day210.results.find((r) => r.check_id === 'nordic-ebit-margin').max_age_days, 210);

  const day211 = evaluateVaultChecks(vault, { asOf: '2027-03-13' });
  assert.equal(day211.ok, true);
  assert.equal(day211.results.find((r) => r.check_id === 'nordic-ebit-margin').state, 'STALE');
  assert.equal(day211.results.find((r) => r.check_id === 'nordic-ebit-margin').max_age_days, 211);

  // Future-dated filed_at relative to --as-of fails closed to INCOMPLETE
  const beforeFiling = evaluateVaultChecks(vault, { asOf: '2026-10-01' });
  assert.equal(beforeFiling.ok, true);
  const acmeFuture = beforeFiling.results.find((r) => r.check_id === 'acme-net-debt-ratio');
  assert.equal(acmeFuture.state, 'INCOMPLETE');
  assert.equal(acmeFuture.reason_code, 'FUTURE_FACT_AS_OF');
});

// --- 6. Strict world/claims/ quarantine ---

test('world/claims/ is strictly quarantined and never read during evaluation', (t) => {
  const vault = copyFixtureVault(t);

  // Add a check referencing a metric that ONLY exists as a fake record inside world/claims/
  addCheckSpec(vault, 'acme-corp', {
    check_id: 'acme-quarantine-test',
    entity_id: 'acme-corp',
    title: 'Metric only in claims must fail closed',
    status: 'proposed',
    expected_currency: 'USD',
    expected_accounting_basis: 'us-gaap',
    freshness_sla_days: 120,
    operator: 'gte',
    threshold: '100',
    expression: { op: 'fact', metric: 'rumored_backlog' },
  });
  assert.equal(activateCheck(vault, 'acme-quarantine-test', { ref: 'r-q1' }).ok, true);

  // Write a fake fact-shaped JSON line AND even malformed JSON into world/claims/
  const claimsPath = path.join(vault, 'world/claims/acme-corp.jsonl');
  fs.appendFileSync(
    claimsPath,
    `${JSON.stringify(makeFact({ fact_id: 'fake-claim-fact', metric: 'rumored_backlog', value: '999999.00' }))}\nNOT VALID JSON {{{\n`,
    'utf8'
  );

  // Evaluator must NEVER read world/claims/ (neither crashing on malformed JSON nor reading fake fact!)
  const res = evaluateVaultChecks(vault, { asOf: '2026-12-28' });
  assert.equal(res.ok, true);
  const qItem = res.results.find((r) => r.check_id === 'acme-quarantine-test');
  assert.equal(qItem.state, 'INCOMPLETE');
  assert.equal(qItem.reason_code, 'MISSING_FACT');

  // Even chmod 000 on world/claims/acme-corp.jsonl must NOT affect evaluator (proves zero open/stat on claims)
  if (typeof process.getuid !== 'function' || process.getuid() !== 0) {
    fs.chmodSync(claimsPath, 0o000);
    try {
      const resLocked = evaluateVaultChecks(vault, { asOf: '2026-12-28' });
      assert.equal(resLocked.ok, true);
      assert.equal(resLocked.results.find((r) => r.check_id === 'acme-net-debt-ratio').state, 'PASS');
    } finally {
      fs.chmodSync(claimsPath, 0o644);
    }
  }
});

// --- 7. Supersedes in vault evaluation, ambiguous records, and 5-state precedence ---

test('evaluator resolves supersedes restatements and fails closed on cycles, dangling targets, forks, and competing active records', (t) => {
  // 1. Restatement uses v2 (1250000000.00) rather than superseded v1 (1240000000.00)
  const vRestate = copyFixtureVault(t);
  addCheckSpec(vRestate, 'acme-corp', {
    check_id: 'acme-rev-restated',
    entity_id: 'acme-corp',
    title: 'Revenue uses restated v2',
    status: 'proposed',
    expected_currency: 'USD',
    expected_accounting_basis: 'us-gaap',
    freshness_sla_days: 120,
    operator: 'eq',
    threshold: '1250000000.00',
    expression: { op: 'fact', metric: 'revenue' },
  });
  assert.equal(activateCheck(vRestate, 'acme-rev-restated', { ref: 'r-rev' }).ok, true);
  const restateEval = evaluateVaultChecks(vRestate, { asOf: '2026-12-28' });
  assert.equal(restateEval.ok, true);
  const revItem = restateEval.results.find((r) => r.check_id === 'acme-rev-restated');
  assert.equal(revItem.state, 'PASS');
  assert.equal(revItem.evaluated_value, '1250000000.00');
  assert.deepEqual([...revItem.fact_ids], ['acme-2026q3-rev-v2']);

  // 2. Competing active records for same metric & period -> INCOMPLETE
  const vCompete = copyFixtureVault(t);
  appendFact(
    vCompete,
    'acme-corp',
    makeFact({
      fact_id: 'acme-2026q3-ebitda-competing',
      metric: 'ebitda',
      value: '215000000.00',
      period_end: '2026-09-30',
      filed_at: '2026-11-01',
    })
  );
  const competeEval = evaluateVaultChecks(vCompete, { asOf: '2026-12-28' });
  assert.equal(competeEval.ok, true);
  const competeItem = competeEval.results.find((r) => r.check_id === 'acme-net-debt-ratio');
  assert.equal(competeItem.state, 'INCOMPLETE');
  assert.equal(competeItem.reason_code, 'AMBIGUOUS_ACTIVE_FACTS');

  // 3. Forked supersession -> INCOMPLETE
  const vFork = copyFixtureVault(t);
  appendFact(
    vFork,
    'acme-corp',
    makeFact({
      fact_id: 'acme-2026q3-rev-v2b',
      metric: 'revenue',
      value: '1260000000.00',
      supersedes: 'acme-2026q3-rev-v1',
    })
  );
  const forkEval = evaluateVaultChecks(vFork, { asOf: '2026-12-28' });
  assert.equal(forkEval.ok, true);
  const forkItem = forkEval.results.find((r) => r.check_id === 'acme-net-debt-ratio');
  assert.equal(forkItem.state, 'INCOMPLETE');
  assert.equal(forkItem.reason_code, 'SUPERSEDES_FORK');

  // 4. Dangling supersedes -> INCOMPLETE
  const vDangling = copyFixtureVault(t);
  appendFact(
    vDangling,
    'acme-corp',
    makeFact({
      fact_id: 'acme-2026q3-dangling',
      metric: 'revenue',
      supersedes: 'missing-fact-id',
    })
  );
  const dangEval = evaluateVaultChecks(vDangling, { asOf: '2026-12-28' });
  assert.equal(dangEval.ok, true);
  assert.equal(
    dangEval.results.find((r) => r.check_id === 'acme-net-debt-ratio').reason_code,
    'SUPERSEDES_DANGLING_REF'
  );

  // 5. Supersedes cycle -> INCOMPLETE
  const vCycle = copyFixtureVault(t);
  appendFact(vCycle, 'acme-corp', makeFact({ fact_id: 'cyc-1', metric: 'capex', supersedes: 'cyc-2' }));
  appendFact(vCycle, 'acme-corp', makeFact({ fact_id: 'cyc-2', metric: 'capex', supersedes: 'cyc-1' }));
  const cycEval = evaluateVaultChecks(vCycle, { asOf: '2026-12-28' });
  assert.equal(cycEval.ok, true);
  assert.equal(
    cycEval.results.find((r) => r.check_id === 'acme-net-debt-ratio').reason_code,
    'SUPERSEDES_CYCLE'
  );
});

test('fail-closed precedence enforces TAMPER_OR_UNAPPROVED > INCOMPLETE > STALE > BREACH/PASS', (t) => {
  const vault = copyFixtureVault(t);

  // Add a zero metric so we can combine STALE + div-by-zero
  appendFact(
    vault,
    'acme-corp',
    makeFact({
      fact_id: 'acme-2026q3-zero-denom',
      metric: 'zero_denom',
      value: '0.00',
      period_end: '2026-09-30',
      filed_at: '2026-10-28',
    })
  );

  // Check combining stale fact (operating_cash_flow, filed 2025-07-29) / zero_denom -> INCOMPLETE beats STALE
  addCheckSpec(vault, 'acme-corp', {
    check_id: 'acme-stale-and-divzero',
    entity_id: 'acme-corp',
    title: 'INCOMPLETE must beat STALE',
    status: 'proposed',
    expected_currency: 'USD',
    expected_accounting_basis: 'us-gaap',
    freshness_sla_days: 120,
    operator: 'gte',
    threshold: '1.00',
    expression: {
      op: 'div',
      left: { op: 'fact', metric: 'operating_cash_flow' },
      right: { op: 'fact', metric: 'zero_denom' },
    },
  });
  assert.equal(activateCheck(vault, 'acme-stale-and-divzero', { ref: 'r-prec-1' }).ok, true);

  // Check with stale fact whose value would BREACH threshold -> STALE beats BREACH
  addCheckSpec(vault, 'acme-corp', {
    check_id: 'acme-stale-and-breach',
    entity_id: 'acme-corp',
    title: 'STALE must beat BREACH',
    status: 'proposed',
    expected_currency: 'USD',
    expected_accounting_basis: 'us-gaap',
    freshness_sla_days: 120,
    operator: 'gte',
    threshold: '999999999.00',
    expression: { op: 'fact', metric: 'operating_cash_flow' },
  });
  assert.equal(activateCheck(vault, 'acme-stale-and-breach', { ref: 'r-prec-2' }).ok, true);

  // Unapproved active check with missing metric -> TAMPER_OR_UNAPPROVED beats INCOMPLETE
  addCheckSpec(vault, 'acme-corp', {
    check_id: 'acme-unapproved-and-missing',
    entity_id: 'acme-corp',
    title: 'TAMPER_OR_UNAPPROVED must beat INCOMPLETE',
    status: 'active',
    expected_currency: 'USD',
    expected_accounting_basis: 'us-gaap',
    freshness_sla_days: 120,
    operator: 'gte',
    threshold: '1.00',
    expression: { op: 'fact', metric: 'does_not_exist' },
  });

  const evalRes = evaluateVaultChecks(vault, { asOf: '2026-12-28' });
  assert.equal(evalRes.ok, true);
  const byId = new Map(evalRes.results.map((r) => [r.check_id, r]));
  assert.equal(byId.get('acme-stale-and-divzero').state, 'INCOMPLETE');
  assert.equal(byId.get('acme-stale-and-divzero').reason_code, 'DIVISION_BY_ZERO');
  assert.equal(byId.get('acme-stale-and-breach').state, 'STALE');
  assert.equal(byId.get('acme-unapproved-and-missing').state, 'TAMPER_OR_UNAPPROVED');
  assert.equal(byId.get('acme-unapproved-and-missing').reason_code, 'UNAPPROVED_CHECK');

  // Verify all 5 states represented in one run and vault still lints cleanly
  assert.equal(evalRes.summary.PASS, 1);
  assert.equal(evalRes.summary.BREACH, 1);
  assert.equal(evalRes.summary.STALE, 1);
  assert.equal(evalRes.summary.INCOMPLETE, 1);
  assert.equal(evalRes.summary.TAMPER_OR_UNAPPROVED, 1);
  assert.equal(lintVault(vault).ok, true);
});

// --- 8. breach confirm|dismiss|clear & non-mutation of thesis/check state ---

test('recordBreachReview appends confirm/dismiss/clear reviews without mutating lens/ or checks/, and blocks privacy leaks', (t) => {
  const vault = copyFixtureVault(t);

  const lensBefore = fs.readFileSync(path.join(vault, 'lens/entities/nordic-ind.md'), 'utf8');
  const checksBefore = fs.readFileSync(path.join(vault, 'checks/nordic-ind.checks.json'), 'utf8');

  for (const action of ['confirm', 'dismiss', 'clear']) {
    const res = recordBreachReview(vault, action, 'nordic-ebit-margin', {
      note: `Human review action ${action} on synthetic margin candidate.`,
      reviewer: 'synthetic-analyst',
      at: '2026-12-28T15:00:00Z',
    });
    assert.equal(res.ok, true, JSON.stringify(res));
    assert.equal(res.review.action, action);
    assert.equal(res.review.check_id, 'nordic-ebit-margin');
    assert.equal(res.review.reviewer, 'synthetic-analyst');
  }

  // Verify append-only log contains original 1 + 3 new records
  const reviews = readJsonl(path.join(vault, 'state/breach-reviews.jsonl'));
  assert.equal(reviews.length, 4);
  assert.deepEqual(
    reviews.slice(1).map((r) => r.action),
    ['confirm', 'dismiss', 'clear']
  );

  // Verify lens/ and checks/ were NEVER mutated
  assert.equal(fs.readFileSync(path.join(vault, 'lens/entities/nordic-ind.md'), 'utf8'), lensBefore);
  assert.equal(fs.readFileSync(path.join(vault, 'checks/nordic-ind.checks.json'), 'utf8'), checksBefore);

  // Lint exits 0 immediately after breach reviews
  assert.equal(lintVault(vault).ok, true);

  // Validation & privacy rejection tests
  assert.equal(recordBreachReview(vault, 'bogus', 'nordic-ebit-margin', { note: 'x' }).code, 'INVALID_BREACH_ACTION');
  assert.equal(recordBreachReview(vault, 'confirm', 'unknown-id', { note: 'x' }).code, 'CHECK_NOT_FOUND');
  assert.equal(recordBreachReview(vault, 'confirm', 'nordic-ebit-margin', { note: '   ' }).code, 'INVALID_REVIEW_NOTE');

  const leakToken = 'gh' + 'p_' + 'a'.repeat(36);
  const resToken = recordBreachReview(vault, 'confirm', 'nordic-ebit-margin', {
    note: `Leak ${leakToken}`,
  });
  assert.equal(resToken.ok, false);
  assert.equal(resToken.code, 'SECRET_TOKEN_DETECTED');

  const resPortfolio = recordBreachReview(vault, 'dismiss', 'nordic-ebit-margin', {
    note: 'Updated tax_lot: 42',
  });
  assert.equal(resPortfolio.ok, false);
  assert.equal(resPortfolio.code, 'PORTFOLIO_MARKER_DETECTED');

  const resReviewerLeak = recordBreachReview(vault, 'clear', 'nordic-ebit-margin', {
    note: 'Clean note',
    reviewer: 'account_balance',
  });
  assert.equal(resReviewerLeak.ok, false);
  assert.equal(resReviewerLeak.code, 'PORTFOLIO_MARKER_DETECTED');

  // Failed reviews must not have appended anything
  assert.equal(readJsonl(path.join(vault, 'state/breach-reviews.jsonl')).length, 4);
  assert.equal(lintVault(vault).ok, true);
});

// --- 9. CLI end-to-end, symlink fence, EACCES, and >64KB --json drain ---

test('CLI check, check activate, and breach work end-to-end with post-command lint exit 0', (t) => {
  const vault = copyFixtureVault(t);

  // check activate via CLI (--json)
  const actCli = runCli([
    'check',
    'activate',
    vault,
    'acme-stale-ocf-check',
    '--ref=cli-review-1',
    '--approver',
    'synthetic-cli',
    '--at',
    '2026-12-28T12:00:00Z',
    '--json',
  ]);
  assert.equal(actCli.status, 0, actCli.stderr);
  const actJson = JSON.parse(actCli.stdout);
  assert.equal(actJson.ok, true);
  assert.equal(actJson.status, 'active');
  assert.equal(runCli(['lint', vault]).status, 0);

  // check via CLI (--as-of & --json)
  const chkCli = runCli(['check', vault, '--as-of=2026-12-28', '--json']);
  assert.equal(chkCli.status, 0, chkCli.stderr);
  const chkJson = JSON.parse(chkCli.stdout);
  assert.equal(chkJson.ok, true);
  assert.equal(chkJson.summary.PASS, 1);
  assert.equal(chkJson.summary.BREACH, 1);
  assert.equal(chkJson.summary.STALE, 1);
  assert.equal(runCli(['lint', vault]).status, 0);

  // breach confirm via CLI (--json)
  const brCli = runCli([
    'breach',
    'confirm',
    vault,
    'nordic-ebit-margin',
    '--note=Confirmed H1 margin pressure in CLI test.',
    '--reviewer',
    'synthetic-cli',
    '--at',
    '2026-12-28T13:00:00Z',
    '--json',
  ]);
  assert.equal(brCli.status, 0, brCli.stderr);
  const brJson = JSON.parse(brCli.stdout);
  assert.equal(brJson.ok, true);
  assert.equal(brJson.review.action, 'confirm');
  assert.equal(runCli(['lint', vault]).status, 0);

  // Tamper triggers exit 1 in CLI check while still emitting valid JSON and valid last-run.json
  const acmePath = path.join(vault, 'checks/acme-corp.checks.json');
  const acmeDoc = readJson(acmePath);
  acmeDoc.checks[0].threshold = '9.99';
  writeJson(acmePath, acmeDoc);
  const tamperCli = runCli(['check', vault, '--as-of', '2026-12-28', '--json']);
  assert.equal(tamperCli.status, 1);
  const tamperJson = JSON.parse(tamperCli.stdout);
  assert.equal(tamperJson.ok, true);
  assert.equal(tamperJson.summary.TAMPER_OR_UNAPPROVED, 1);
  assert.equal(runCli(['lint', vault]).status, 0);

  // Usage errors exit 2; missing required options (--ref / --note) exit 1 across text and --json
  assert.equal(runCli(['check']).status, 2);
  assert.equal(runCli(['check', 'activate', vault]).status, 2);
  assert.equal(runCli(['check', 'activate', vault, 'acme-net-debt-ratio']).status, 1);
  assert.equal(runCli(['breach']).status, 2);
  assert.equal(runCli(['breach', 'invalid', vault, 'acme-net-debt-ratio', '--note', 'x']).status, 2);
  assert.equal(runCli(['breach', 'confirm', vault, 'acme-net-debt-ratio']).status, 1);
  assert.equal(runCli(['check', vault, '--bogus']).status, 2);
});

test('symlink escape and EACCES fail closed with structured error and exit 1 in CLI --json', (t) => {
  const outside = makeTempDir(t, 'factvault-m3-out-');
  const outsideFile = path.join(outside, 'outside.json');
  fs.writeFileSync(outsideFile, '{"schema_version":1,"entity_id":"acme-corp","checks":[]}\n');

  // Escaping symlink in checks/
  const vEscCheck = copyFixtureVault(t);
  fs.rmSync(path.join(vEscCheck, 'checks/acme-corp.checks.json'));
  fs.symlinkSync(outsideFile, path.join(vEscCheck, 'checks/acme-corp.checks.json'));
  const escCheckCli = runCli(['check', vEscCheck, '--as-of', '2026-12-28', '--json']);
  assert.equal(escCheckCli.status, 1);
  assert.equal(JSON.parse(escCheckCli.stdout).code, 'SYMLINK_ESCAPE');

  // Symlinked state/approvals.jsonl rejected by activate and check
  const vSymState = copyFixtureVault(t);
  fs.rmSync(path.join(vSymState, 'state/approvals.jsonl'));
  fs.symlinkSync(outsideFile, path.join(vSymState, 'state/approvals.jsonl'));
  assert.equal(runCli(['check', vSymState, '--json']).status, 1);
  assert.equal(
    runCli(['check', 'activate', vSymState, 'acme-stale-ocf-check', '--ref', 'r1', '--json']).status,
    1
  );

  // Escaping symlink in world/facts/
  const vEscFact = copyFixtureVault(t);
  fs.rmSync(path.join(vEscFact, 'world/facts/acme-corp.jsonl'));
  fs.symlinkSync(outsideFile, path.join(vEscFact, 'world/facts/acme-corp.jsonl'));
  const escFactCli = runCli(['check', vEscFact, '--as-of', '2026-12-28', '--json']);
  assert.equal(escFactCli.status, 1);
  assert.equal(JSON.parse(escFactCli.stdout).code, 'SYMLINK_ESCAPE');

  // EACCES unreadable world/facts/acme-corp.jsonl fails closed with IO_READ_ERROR, exit 1
  if (typeof process.getuid === 'function' && process.getuid() === 0) {
    t.skip('Skipping chmod 000 permission test under root UID 0');
    return;
  }

  const vPerm = copyFixtureVault(t);
  const factsPath = path.join(vPerm, 'world/facts/acme-corp.jsonl');
  fs.chmodSync(factsPath, 0o000);
  try {
    const cliPerm = runCli(['check', vPerm, '--as-of', '2026-12-28', '--json']);
    assert.equal(cliPerm.status, 1);
    const parsed = JSON.parse(cliPerm.stdout);
    assert.equal(parsed.ok, false);
    assert.equal(parsed.code, 'IO_READ_ERROR');
  } finally {
    fs.chmodSync(factsPath, 0o644);
  }

  // EACCES unreadable state/breach-reviews.jsonl
  const vBreachPerm = copyFixtureVault(t);
  const reviewsPath = path.join(vBreachPerm, 'state/breach-reviews.jsonl');
  fs.chmodSync(reviewsPath, 0o000);
  try {
    const cliBreachPerm = runCli([
      'breach',
      'confirm',
      vBreachPerm,
      'nordic-ebit-margin',
      '--note',
      'Test note',
      '--json',
    ]);
    assert.equal(cliBreachPerm.status, 1);
    const parsed = JSON.parse(cliBreachPerm.stdout);
    assert.equal(parsed.ok, false);
    assert.equal(parsed.code, 'IO_READ_ERROR');
  } finally {
    fs.chmodSync(reviewsPath, 0o644);
  }
});

test('CLI check --json drains >64KB piped stdout cleanly without truncation', (t) => {
  const vault = copyFixtureVault(t);
  const checksPath = path.join(vault, 'checks/acme-corp.checks.json');
  const approvalsPath = path.join(vault, 'state/approvals.jsonl');
  const doc = readJson(checksPath);

  const extraApprovals = [];
  for (let i = 0; i < 180; i += 1) {
    const spec = {
      check_id: `acme-bulk-check-${String(i).padStart(3, '0')}`,
      entity_id: 'acme-corp',
      title: `ACME synthetic bulk drain verification check number ${i} with descriptive label`,
      status: 'active',
      expected_currency: 'USD',
      expected_accounting_basis: 'us-gaap',
      freshness_sla_days: 120,
      operator: 'lte',
      threshold: '3.00',
      expression: {
        op: 'div',
        left: { op: 'fact', metric: 'net_debt' },
        right: { op: 'fact', metric: 'ebitda' },
      },
    };
    doc.checks.push(spec);
    extraApprovals.push(
      JSON.stringify({
        check_id: spec.check_id,
        spec_hash: computeSpecHash(spec),
        approver: 'synthetic-bulk',
        approval_ref: `bulk-ref-${i}`,
        approved_at: '2026-12-28T00:00:00Z',
      })
    );
  }
  writeJson(checksPath, doc);
  fs.appendFileSync(approvalsPath, `${extraApprovals.join('\n')}\n`, 'utf8');

  const res = runCli(['check', vault, '--as-of', '2026-12-28', '--json']);
  assert.equal(res.status, 0, res.stderr);
  assert.ok(
    res.stdout.length > 65536,
    `Expected >64KB JSON stdout, got ${res.stdout.length} bytes`
  );
  const parsed = JSON.parse(res.stdout);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.summary.total_active, 182);
  assert.equal(parsed.summary.PASS, 181);
  assert.equal(parsed.summary.BREACH, 1);
  assert.equal(lintVault(vault).ok, true);
});


// --- 10. Round-1 Blind Review Regression Tests (B1-B5, C1-C2) ---

test('B1: world/facts symlink into world/claims and claim-shaped records in world/facts fail closed in both check and lint', (t) => {
  // Repro 1: world/facts/acme-corp.jsonl -> ../claims/acme-corp.jsonl carrying dual fact+claim fields
  const vSym = copyFixtureVault(t);
  const claimsPath = path.join(vSym, 'world/claims/acme-corp.jsonl');
  const factsPath = path.join(vSym, 'world/facts/acme-corp.jsonl');

  const poisonedClaims = [
    {
      claim_id: 'acme-disputed-debt-1',
      entity_id: 'acme-corp',
      recorded_at: '2026-11-12T10:30:00Z',
      source_type: 'commentary',
      summary: 'Disputed commentary masquerading as net_debt.',
      status: 'disputed',
      fact_id: 'acme-fake-debt',
      metric: 'net_debt',
      value: '840000000.00',
      currency: 'USD',
      accounting_basis: 'us-gaap',
      provenance_tier: 'primary_xbrl',
      period_end: '2026-09-30',
      filed_at: '2026-10-28',
      source: {
        url: 'https://example.invalid/acme-corp/commentary',
        title: 'Disputed Commentary',
        locator: 'Paragraph 1',
      },
    },
    {
      claim_id: 'acme-disputed-ebitda-1',
      entity_id: 'acme-corp',
      recorded_at: '2026-11-12T10:31:00Z',
      source_type: 'commentary',
      summary: 'Disputed commentary masquerading as ebitda.',
      status: 'disputed',
      fact_id: 'acme-fake-ebitda',
      metric: 'ebitda',
      value: '210000000.00',
      currency: 'USD',
      accounting_basis: 'us-gaap',
      provenance_tier: 'primary_xbrl',
      period_end: '2026-09-30',
      filed_at: '2026-10-28',
      source: {
        url: 'https://example.invalid/acme-corp/commentary',
        title: 'Disputed Commentary',
        locator: 'Paragraph 2',
      },
    },
  ];
  fs.writeFileSync(
    claimsPath,
    `${poisonedClaims.map((r) => JSON.stringify(r)).join('\n')}\n`,
    'utf8'
  );
  fs.rmSync(factsPath);
  fs.symlinkSync('../claims/acme-corp.jsonl', factsPath);

  const lastRunBefore = fs.readFileSync(path.join(vSym, 'state/last-run.json'), 'utf8');

  const chkCli = runCli(['check', vSym, '--as-of', '2026-12-28', '--json']);
  assert.equal(chkCli.status, 1);
  const chkParsed = JSON.parse(chkCli.stdout);
  assert.equal(chkParsed.ok, false);
  assert.equal(chkParsed.code, 'SYMLINK_NOT_ALLOWED');
  assert.equal(fs.readFileSync(path.join(vSym, 'state/last-run.json'), 'utf8'), lastRunBefore);

  const lintCli = runCli(['lint', vSym, '--json']);
  assert.equal(lintCli.status, 1);
  const lintParsed = JSON.parse(lintCli.stdout);
  assert.equal(lintParsed.ok, false);
  assert.ok(lintParsed.errors.some((e) => e.code === 'SYMLINK_NOT_ALLOWED'));

  // Repro 2: Claim-shaped record placed directly inside regular world/facts/acme-corp.jsonl
  const vClaimInFact = copyFixtureVault(t);
  fs.appendFileSync(
    path.join(vClaimInFact, 'world/facts/acme-corp.jsonl'),
    `${JSON.stringify(poisonedClaims[0])}\n`,
    'utf8'
  );
  const lastRunBefore2 = fs.readFileSync(path.join(vClaimInFact, 'state/last-run.json'), 'utf8');

  const chkClaimCli = runCli(['check', vClaimInFact, '--as-of', '2026-12-28', '--json']);
  assert.equal(chkClaimCli.status, 1);
  const chkClaimParsed = JSON.parse(chkClaimCli.stdout);
  assert.equal(chkClaimParsed.ok, false);
  assert.equal(chkClaimParsed.code, 'CLAIM_FIELD_IN_FACT');
  assert.equal(
    fs.readFileSync(path.join(vClaimInFact, 'state/last-run.json'), 'utf8'),
    lastRunBefore2
  );

  const lintClaimRes = lintVault(vClaimInFact);
  assert.equal(lintClaimRes.ok, false);
  assert.ok(lintClaimRes.errors.some((e) => e.code === 'CLAIM_FIELD_IN_FACT'));
});

test('B2: CLI option parser rejects missing values before flags (--ref --json, --note --json) with exit 1 and zero vault mutations', (t) => {
  const vault = copyFixtureVault(t);
  const approvalsPath = path.join(vault, 'state/approvals.jsonl');
  const checksPath = path.join(vault, 'checks/acme-corp.checks.json');
  const reviewsPath = path.join(vault, 'state/breach-reviews.jsonl');

  const approvalsBefore = fs.readFileSync(approvalsPath, 'utf8');
  const checksBefore = fs.readFileSync(checksPath, 'utf8');
  const reviewsBefore = fs.readFileSync(reviewsPath, 'utf8');

  const actRes = runCli([
    'check',
    'activate',
    vault,
    'acme-stale-ocf-check',
    '--ref',
    '--json',
  ]);
  assert.equal(actRes.status, 1);
  const actJson = JSON.parse(actRes.stdout);
  assert.equal(actJson.ok, false);
  assert.equal(actJson.code, 'MISSING_OPTION_VALUE');

  const breachRes = runCli([
    'breach',
    'confirm',
    vault,
    'nordic-ebit-margin',
    '--note',
    '--json',
  ]);
  assert.equal(breachRes.status, 1);
  const breachJson = JSON.parse(breachRes.stdout);
  assert.equal(breachJson.ok, false);
  assert.equal(breachJson.code, 'MISSING_OPTION_VALUE');

  const asOfRes = runCli(['check', vault, '--as-of', '--json']);
  assert.equal(asOfRes.status, 1);
  const asOfJson = JSON.parse(asOfRes.stdout);
  assert.equal(asOfJson.ok, false);
  assert.equal(asOfJson.code, 'MISSING_OPTION_VALUE');

  // Verify zero mutations occurred
  assert.equal(fs.readFileSync(approvalsPath, 'utf8'), approvalsBefore);
  assert.equal(fs.readFileSync(checksPath, 'utf8'), checksBefore);
  assert.equal(fs.readFileSync(reviewsPath, 'utf8'), reviewsBefore);
});

test('B3: misspelled check status ("actve") fails closed with exit 1, ok:false, and leaves state/last-run.json untouched', (t) => {
  const vault = copyFixtureVault(t);
  const lastRunPath = path.join(vault, 'state/last-run.json');
  const lastRunBefore = fs.readFileSync(lastRunPath, 'utf8');

  const acmePath = path.join(vault, 'checks/acme-corp.checks.json');
  const acmeDoc = readJson(acmePath);
  acmeDoc.checks[0].status = 'actve';
  writeJson(acmePath, acmeDoc);

  const cliRes = runCli(['check', vault, '--as-of', '2026-12-28', '--json']);
  assert.equal(cliRes.status, 1);
  const parsed = JSON.parse(cliRes.stdout);
  assert.equal(parsed.ok, false);
  assert.equal(parsed.code, 'INVALID_CHECK_STATUS');
  assert.equal(fs.readFileSync(lastRunPath, 'utf8'), lastRunBefore);
});

test('B4: cadence freshness SLA ceiling (120d quarterly / 210d semi-annual) and future period_end lookahead fail closed', (t) => {
  // Repro 1a: check activate and lintVault reject freshness_sla_days=365 on quarterly entity
  const vSla = copyFixtureVault(t);
  const acmePath = path.join(vSla, 'checks/acme-corp.checks.json');
  const acmeDoc = readJson(acmePath);
  acmeDoc.checks[0].freshness_sla_days = 365;
  writeJson(acmePath, acmeDoc);

  const actBlocked = activateCheck(vSla, 'acme-net-debt-ratio', { ref: 'try-365' });
  assert.equal(actBlocked.ok, false);
  assert.equal(actBlocked.code, 'FRESHNESS_SLA_EXCEEDS_CADENCE_CEILING');

  const lintBlocked = lintVault(vSla);
  assert.equal(lintBlocked.ok, false);
  assert.ok(lintBlocked.errors.some((e) => e.code === 'FRESHNESS_SLA_EXCEEDS_CADENCE_CEILING'));

  // Repro 1b: even if manually approved in state/approvals.jsonl, check at 121d (2027-02-26) returns STALE, never PASS
  const manualHash = computeSpecHash(acmeDoc.checks[0]);
  fs.appendFileSync(
    path.join(vSla, 'state/approvals.jsonl'),
    `${JSON.stringify({
      check_id: 'acme-net-debt-ratio',
      spec_hash: manualHash,
      approver: 'synthetic-manual',
      approval_ref: 'manual-365',
      approved_at: '2026-12-28T00:00:00Z',
    })}\n`,
    'utf8'
  );
  const eval121 = evaluateVaultChecks(vSla, { asOf: '2027-02-26' });
  assert.equal(eval121.ok, true);
  const acme121 = eval121.results.find((r) => r.check_id === 'acme-net-debt-ratio');
  assert.equal(acme121.state, 'STALE');
  assert.equal(acme121.freshness_sla_days, 120);
  assert.equal(acme121.max_age_days, 121);

  // Repro 2: future period_end (2027-09-30) with --as-of 2026-12-28 fails closed to INCOMPLETE, never PASS
  const vFuturePeriod = copyFixtureVault(t);
  const acmeFactsPath = path.join(vFuturePeriod, 'world/facts/acme-corp.jsonl');
  const lines = fs
    .readFileSync(acmeFactsPath, 'utf8')
    .trim()
    .split('\n')
    .map((line) => {
      const rec = JSON.parse(line);
      if (rec.metric === 'net_debt') {
        rec.period_end = '2027-09-30';
      }
      return JSON.stringify(rec);
    });
  fs.writeFileSync(acmeFactsPath, `${lines.join('\n')}\n`, 'utf8');

  const evalFuture = evaluateVaultChecks(vFuturePeriod, { asOf: '2026-12-28' });
  assert.equal(evalFuture.ok, true);
  const futureItem = evalFuture.results.find((r) => r.check_id === 'acme-net-debt-ratio');
  assert.equal(futureItem.state, 'INCOMPLETE');
  assert.equal(futureItem.reason_code, 'FUTURE_PERIOD_END_AS_OF');
});

test('B5: corrupted facts file (invalid JSONL or raw byte 0xFF) fails closed with CLI exit 1, ok:false, and leaves last-run.json untouched', (t) => {
  // Invalid JSONL
  const vBadJsonl = copyFixtureVault(t);
  const lastRunBefore1 = fs.readFileSync(path.join(vBadJsonl, 'state/last-run.json'), 'utf8');
  fs.appendFileSync(
    path.join(vBadJsonl, 'world/facts/acme-corp.jsonl'),
    '{not valid jsonl\n',
    'utf8'
  );
  const cliBadJsonl = runCli(['check', vBadJsonl, '--as-of', '2026-12-28', '--json']);
  assert.equal(cliBadJsonl.status, 1);
  const parsedBadJsonl = JSON.parse(cliBadJsonl.stdout);
  assert.equal(parsedBadJsonl.ok, false);
  assert.equal(parsedBadJsonl.code, 'MALFORMED_JSONL');
  assert.equal(
    fs.readFileSync(path.join(vBadJsonl, 'state/last-run.json'), 'utf8'),
    lastRunBefore1
  );

  // Raw invalid UTF-8 byte 0xFF
  const vBadUtf8 = copyFixtureVault(t);
  const lastRunBefore2 = fs.readFileSync(path.join(vBadUtf8, 'state/last-run.json'), 'utf8');
  const existingBytes = fs.readFileSync(path.join(vBadUtf8, 'world/facts/acme-corp.jsonl'));
  fs.writeFileSync(
    path.join(vBadUtf8, 'world/facts/acme-corp.jsonl'),
    Buffer.concat([existingBytes, Buffer.from([0xff, 0x0a])])
  );
  const cliBadUtf8 = runCli(['check', vBadUtf8, '--as-of', '2026-12-28', '--json']);
  assert.equal(cliBadUtf8.status, 1);
  const parsedBadUtf8 = JSON.parse(cliBadUtf8.stdout);
  assert.equal(parsedBadUtf8.ok, false);
  assert.equal(parsedBadUtf8.code, 'INVALID_UTF8');
  assert.equal(
    fs.readFileSync(path.join(vBadUtf8, 'state/last-run.json'), 'utf8'),
    lastRunBefore2
  );
});

test('C1: evaluateAst rejects period_end, expectedCurrency, and expectedAccountingBasis selectors on undated or missing-field facts', () => {
  const astWithPeriod = { op: 'fact', metric: 'revenue', period_end: '2026-09-30' };

  // Undated object fact must fail closed to INCOMPLETE
  const undatedObj = evaluateAst(astWithPeriod, { facts: { revenue: { value: '10' } } });
  assert.equal(undatedObj.ok, false);
  assert.equal(undatedObj.state, 'INCOMPLETE');
  assert.equal(undatedObj.code, 'MISSING_FACT');

  // Undated string or Decimal fact must fail closed to INCOMPLETE
  const undatedStr = evaluateAst(astWithPeriod, { facts: { revenue: '10' } });
  assert.equal(undatedStr.ok, false);
  assert.equal(undatedStr.state, 'INCOMPLETE');
  assert.equal(undatedStr.code, 'MISSING_FACT');

  const undatedDec = evaluateAst(astWithPeriod, { facts: { revenue: parseDecimal('10') } });
  assert.equal(undatedDec.ok, false);
  assert.equal(undatedDec.state, 'INCOMPLETE');
  assert.equal(undatedDec.code, 'MISSING_FACT');

  // Matching period_end succeeds
  const matched = evaluateAst(astWithPeriod, {
    facts: { revenue: { value: '10', period_end: '2026-09-30', currency: 'USD', accounting_basis: 'us-gaap' } },
    expectedCurrency: 'USD',
    expectedAccountingBasis: 'us-gaap',
  });
  assert.equal(matched.ok, true);
  assert.equal(matched.formatted, '10');

  // Missing currency or accounting_basis fails closed when expected
  const missingCurr = evaluateAst(
    { op: 'fact', metric: 'revenue' },
    { facts: { revenue: { value: '10' } }, expectedCurrency: 'USD' }
  );
  assert.equal(missingCurr.ok, false);
  assert.equal(missingCurr.state, 'INCOMPLETE');
  assert.equal(missingCurr.code, 'CURRENCY_MISMATCH');

  const missingBasis = evaluateAst(
    { op: 'fact', metric: 'revenue' },
    { facts: { revenue: { value: '10', currency: 'USD' } }, expectedAccountingBasis: 'us-gaap' }
  );
  assert.equal(missingBasis.ok, false);
  assert.equal(missingBasis.state, 'INCOMPLETE');
  assert.equal(missingBasis.code, 'ACCOUNTING_BASIS_MISMATCH');
});

test('C2: computeDaysBetweenIsoDates handles proleptic Gregorian years 0001-0100 accurately and rejects invalid dates', () => {
  assert.equal(computeDaysBetweenIsoDates('0099-12-31', '0100-01-01'), 1);
  assert.equal(computeDaysBetweenIsoDates('0001-01-01', '0001-01-02'), 1);
  assert.equal(computeDaysBetweenIsoDates('0100-02-28', '0100-03-01'), 1);
  assert.equal(computeDaysBetweenIsoDates('0400-02-28', '0400-03-01'), 2);
  assert.equal(computeDaysBetweenIsoDates('1970-01-01', '2026-12-28'), 20815);
  assert.throws(() => computeDaysBetweenIsoDates('2026-02-30', '2026-03-01'), RangeError);
  assert.throws(() => computeDaysBetweenIsoDates('2026-02-29', '2026-03-01'), RangeError);
});
