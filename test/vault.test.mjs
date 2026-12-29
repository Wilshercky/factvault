import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  ACCOUNTING_BASES,
  BREACH_ACTIONS,
  CHECKS_MARKER_END,
  CHECKS_MARKER_START,
  CHECK_STATUSES,
  FRESHNESS_SLA_DEFAULTS,
  OPERATOR_NOTES_HEADING,
  PROVENANCE_TIERS,
  REPORTING_CADENCES,
  VAULT_DIRS,
  assertCleanLensGit,
  initVault,
  isSafeFilename,
  isSafeRelativePath,
  isValidEntityId,
  isValidIsoDate,
  isValidIsoTimestamp,
  lintVault,
} from '../src/vault/index.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const FIXTURE_VAULT = path.join(REPO_ROOT, 'fixtures', 'vault');
const CLI_PATH = path.join(REPO_ROOT, 'bin', 'factvault.mjs');

function makeTempDir(t, prefix = 'factvault-m2-') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => {
    fs.rmSync(dir, { recursive: true, force: true });
  });
  return dir;
}

function copyFixtureVault(t) {
  const dest = makeTempDir(t, 'factvault-fixture-copy-');
  fs.cpSync(FIXTURE_VAULT, dest, { recursive: true });
  const baseline = lintVault(dest);
  assert.equal(
    baseline.ok,
    true,
    `Copied fixture vault should lint cleanly: ${JSON.stringify(baseline.errors)}`
  );
  return dest;
}

function initGitVault(t) {
  const dir = copyFixtureVault(t);
  const runGit = (args) => {
    const res = spawnSync('git', ['-C', dir, ...args], { encoding: 'utf8' });
    assert.equal(
      res.status,
      0,
      `git ${args.join(' ')} failed: ${res.stderr || res.stdout}`
    );
    return res;
  };
  runGit(['init', '-q']);
  runGit(['config', 'user.email', 'synthetic@example.invalid']);
  runGit(['config', 'user.name', 'Synthetic Tester']);
  runGit(['add', '.']);
  runGit(['commit', '-q', '-m', 'Initial synthetic vault']);
  return dir;
}

function runCli(args) {
  return spawnSync(process.execPath, [CLI_PATH, ...args], { encoding: 'utf8' });
}

// --- Contract helpers ---

test('vault contract constants and validators enforce strict rules', () => {
  assert.ok(Object.isFrozen(VAULT_DIRS));
  assert.ok(Object.isFrozen(PROVENANCE_TIERS));
  assert.ok(Object.isFrozen(ACCOUNTING_BASES));
  assert.ok(Object.isFrozen(CHECK_STATUSES));
  assert.ok(Object.isFrozen(REPORTING_CADENCES));
  assert.ok(Object.isFrozen(BREACH_ACTIONS));
  assert.ok(Object.isFrozen(FRESHNESS_SLA_DEFAULTS));
  assert.equal(FRESHNESS_SLA_DEFAULTS.quarterly, 120);
  assert.equal(FRESHNESS_SLA_DEFAULTS['semi-annual'], 210);
  assert.equal(OPERATOR_NOTES_HEADING, '## Operator Notes');
  assert.equal(CHECKS_MARKER_START, '<!-- cli:checks:start -->');
  assert.equal(CHECKS_MARKER_END, '<!-- cli:checks:end -->');

  assert.equal(isValidEntityId('acme-corp'), true);
  assert.equal(isValidEntityId('nordic-ind'), true);
  assert.equal(isValidEntityId('a'), true);
  assert.equal(isValidEntityId('Bad_Name'), false);
  assert.equal(isValidEntityId('-leading-dash'), false);
  assert.equal(isValidEntityId('trailing-dash-'), false);
  assert.equal(isValidEntityId('a'.repeat(65)), false);

  assert.equal(isSafeFilename('acme-corp.json'), true);
  assert.equal(isSafeFilename('..'), false);
  assert.equal(isSafeFilename('.'), false);
  assert.equal(isSafeFilename('a/b'), false);
  assert.equal(isSafeFilename('a\\b'), false);
  assert.equal(isSafeFilename('bad\0name'), false);
  assert.equal(isSafeFilename('bad..name.json'), false);

  assert.equal(isSafeRelativePath('world/entities/acme-corp.json'), true);
  assert.equal(isSafeRelativePath('../escape.json'), false);
  assert.equal(isSafeRelativePath('/abs/path.json'), false);

  assert.equal(isValidIsoDate('2026-09-30'), true);
  assert.equal(isValidIsoDate('2024-02-29'), true);
  assert.equal(isValidIsoDate('2026-02-29'), false);
  assert.equal(isValidIsoDate('2026-02-30'), false);
  assert.equal(isValidIsoDate('2026-13-01'), false);
  assert.equal(isValidIsoDate('2026-04-31'), false);
  assert.equal(isValidIsoDate('2026-00-10'), false);
  assert.equal(isValidIsoDate('2026-9-30'), false);

  assert.equal(isValidIsoTimestamp('2026-11-12'), true);
  assert.equal(isValidIsoTimestamp('2026-11-12T10:30:00Z'), true);
  assert.equal(isValidIsoTimestamp('2026-11-12T10:30:00.123+02:00'), true);
  assert.equal(isValidIsoTimestamp('2026-02-30T10:30:00Z'), false);
  assert.equal(isValidIsoTimestamp('2026-11-12T25:00:00Z'), false);
});

test('package root (factvault) and subpath (factvault/vault) export identical vault API', async () => {
  const pkgRoot = await import('factvault');
  const pkgVault = await import('factvault/vault');
  const vaultKeys = Object.keys(pkgVault).sort();
  assert.ok(vaultKeys.includes('initVault'));
  assert.ok(vaultKeys.includes('lintVault'));
  assert.ok(vaultKeys.includes('assertCleanLensGit'));
  for (const key of vaultKeys) {
    assert.equal(pkgRoot[key], pkgVault[key]);
  }
});

// --- initVault ---

test('initVault creates full skeleton, passes lintVault, and is idempotent without overwriting', (t) => {
  const parent = makeTempDir(t);
  const vaultDir = path.join(parent, 'my-vault');

  const first = initVault(vaultDir);
  assert.equal(first.ok, true);
  assert.ok(Object.isFrozen(first));
  assert.ok(Object.isFrozen(first.created));
  assert.ok(Object.isFrozen(first.existing));
  assert.equal(first.existing.length, 0);
  assert.ok(first.created.includes('VAULT-RULES.md'));
  assert.ok(first.created.includes('state/last-run.json'));
  assert.ok(first.created.includes('state/approvals.jsonl'));
  assert.ok(first.created.includes('state/breach-reviews.jsonl'));
  for (const relDir of VAULT_DIRS) {
    assert.ok(fs.statSync(path.join(vaultDir, relDir)).isDirectory());
  }

  const lintRes = lintVault(vaultDir);
  assert.equal(
    lintRes.ok,
    true,
    `Freshly initialized vault must pass lintVault: ${JSON.stringify(lintRes.errors)}`
  );

  // Customize VAULT-RULES.md and state/approvals.jsonl, then re-run initVault
  const customRules = `${fs.readFileSync(path.join(vaultDir, 'VAULT-RULES.md'), 'utf8')}\n<!-- custom -->\n`;
  fs.writeFileSync(path.join(vaultDir, 'VAULT-RULES.md'), customRules, 'utf8');
  const sampleApproval =
    '{"check_id":"acme-net-debt-ratio","spec_hash":"' +
    'a'.repeat(64) +
    '","approver":"synthetic","approval_ref":"ref-1","approved_at":"2026-11-01T00:00:00Z"}\n';
  fs.writeFileSync(path.join(vaultDir, 'state/approvals.jsonl'), sampleApproval, 'utf8');

  const second = initVault(vaultDir);
  assert.equal(second.ok, true);
  assert.equal(second.created.length, 0);
  assert.ok(second.existing.includes('VAULT-RULES.md'));
  assert.ok(second.existing.includes('state/approvals.jsonl'));
  assert.equal(fs.readFileSync(path.join(vaultDir, 'VAULT-RULES.md'), 'utf8'), customRules);
  assert.equal(fs.readFileSync(path.join(vaultDir, 'state/approvals.jsonl'), 'utf8'), sampleApproval);
});

test('initVault rejects invalid paths, NUL bytes, non-directory targets, and dangling symlinks', (t) => {
  const parent = makeTempDir(t);

  assert.equal(initVault('').ok, false);
  assert.equal(initVault('   ').ok, false);
  assert.equal(initVault(path.join(parent, 'bad\0path')).ok, false);

  const regularFile = path.join(parent, 'not-a-dir');
  fs.writeFileSync(regularFile, 'hello\n');
  const fileRes = initVault(regularFile);
  assert.equal(fileRes.ok, false);
  assert.equal(fileRes.code, 'NOT_A_DIRECTORY');

  const danglingLink = path.join(parent, 'dangling-vault');
  fs.symlinkSync(path.join(parent, 'does-not-exist'), danglingLink);
  const linkRes = initVault(danglingLink);
  assert.equal(linkRes.ok, false);
  assert.equal(linkRes.code, 'INVALID_SYMLINK_TARGET');
});

// --- Synthetic Fixture Pack ---

test('fixtures/vault passes lintVault cleanly and contains required synthetic scenarios', () => {
  const res = lintVault(FIXTURE_VAULT);
  assert.equal(
    res.ok,
    true,
    `fixtures/vault must lint cleanly: ${JSON.stringify(res.errors)}`
  );
  assert.equal(res.errors.length, 0);
  assert.equal(res.stats.entities, 2);
  assert.equal(res.stats.facts, 9);
  assert.equal(res.stats.claims, 2);
  assert.equal(res.stats.checks, 5);
  assert.equal(res.stats.lensPages, 2);
  assert.equal(res.stats.approvals, 2);
  assert.equal(res.stats.breachReviews, 1);

  const acmeEntity = JSON.parse(
    fs.readFileSync(path.join(FIXTURE_VAULT, 'world/entities/acme-corp.json'), 'utf8')
  );
  assert.equal(acmeEntity.accounting_basis, 'us-gaap');
  assert.equal(acmeEntity.reporting_currency, 'USD');
  assert.equal(acmeEntity.freshness_sla_days, 120);

  const nordicEntity = JSON.parse(
    fs.readFileSync(path.join(FIXTURE_VAULT, 'world/entities/nordic-ind.json'), 'utf8')
  );
  assert.equal(nordicEntity.accounting_basis, 'ifrs');
  assert.equal(nordicEntity.reporting_currency, 'EUR');
  assert.equal(nordicEntity.freshness_sla_days, 210);

  const acmeFacts = fs
    .readFileSync(path.join(FIXTURE_VAULT, 'world/facts/acme-corp.jsonl'), 'utf8')
    .trim()
    .split('\n')
    .map((line) => JSON.parse(line));
  assert.ok(
    acmeFacts.some((f) => f.fact_id === 'acme-2026q3-rev-v2' && f.supersedes === 'acme-2026q3-rev-v1')
  );
  assert.ok(acmeFacts.some((f) => f.accounting_basis === 'non-gaap'));
  assert.ok(acmeFacts.some((f) => f.filed_at === '2025-07-29'));

  const nordicFacts = fs
    .readFileSync(path.join(FIXTURE_VAULT, 'world/facts/nordic-ind.jsonl'), 'utf8')
    .trim()
    .split('\n')
    .map((line) => JSON.parse(line));
  assert.ok(
    nordicFacts.every(
      (f) =>
        f.provenance_tier === 'primary_ir_extracted' &&
        f.source.url.startsWith('https://example.invalid/') &&
        Boolean(f.source.verbatim_excerpt)
    )
  );

  const acmeChecks = JSON.parse(
    fs.readFileSync(path.join(FIXTURE_VAULT, 'checks/acme-corp.checks.json'), 'utf8')
  );
  assert.ok(
    acmeChecks.checks.some(
      (c) => c.check_id === 'acme-basis-mismatch-ebitda' && c.expected_accounting_basis === 'us-gaap'
    )
  );

  const nordicChecks = JSON.parse(
    fs.readFileSync(path.join(FIXTURE_VAULT, 'checks/nordic-ind.checks.json'), 'utf8')
  );
  assert.ok(
    nordicChecks.checks.some(
      (c) => c.check_id === 'nordic-currency-mismatch-debt' && c.expected_currency === 'USD'
    )
  );

  const reviews = fs
    .readFileSync(path.join(FIXTURE_VAULT, 'state/breach-reviews.jsonl'), 'utf8')
    .trim()
    .split('\n')
    .map((line) => JSON.parse(line));
  assert.equal(reviews[0].check_id, 'nordic-ebit-margin');
  assert.equal(reviews[0].action, 'confirm');

  const acmeLens = fs.readFileSync(path.join(FIXTURE_VAULT, 'lens/entities/acme-corp.md'), 'utf8');
  const nordicLens = fs.readFileSync(path.join(FIXTURE_VAULT, 'lens/entities/nordic-ind.md'), 'utf8');
  assert.ok(acmeLens.includes('[[nordic-ind]]'));
  assert.ok(nordicLens.includes('[[acme-corp]]'));
});

// --- Guard #1: path_symlink_fence ---

test('Guard #1 fails closed on escaping file and directory symlinks', (t) => {
  const outside = makeTempDir(t, 'factvault-outside-');
  const outsideFile = path.join(outside, 'secret.txt');
  const outsideSubdir = path.join(outside, 'subdir');
  fs.writeFileSync(outsideFile, 'outside\n');
  fs.mkdirSync(outsideSubdir);

  const v1 = copyFixtureVault(t);
  fs.symlinkSync(outsideFile, path.join(v1, 'escape-file.txt'));
  const r1 = lintVault(v1);
  assert.equal(r1.ok, false);
  assert.ok(
    r1.errors.some((e) => e.guard === 'path_symlink_fence' && e.code === 'SYMLINK_ESCAPE')
  );

  const v2 = copyFixtureVault(t);
  fs.symlinkSync(outsideSubdir, path.join(v2, 'escape-dir'));
  const r2 = lintVault(v2);
  assert.equal(r2.ok, false);
  assert.ok(
    r2.errors.some((e) => e.guard === 'path_symlink_fence' && e.code === 'SYMLINK_ESCAPE')
  );
});

test('Guard #1 fails closed on dangling symlinks and symlink cycles', (t) => {
  const v1 = copyFixtureVault(t);
  fs.symlinkSync(path.join(v1, 'does-not-exist.md'), path.join(v1, 'broken-link.md'));
  const r1 = lintVault(v1);
  assert.equal(r1.ok, false);
  assert.ok(
    r1.errors.some((e) => e.guard === 'path_symlink_fence' && e.code === 'BROKEN_SYMLINK')
  );

  // Direct symlink ELOOP cycle
  const v2 = copyFixtureVault(t);
  fs.symlinkSync(path.join(v2, 'loop-b'), path.join(v2, 'loop-a'));
  fs.symlinkSync(path.join(v2, 'loop-a'), path.join(v2, 'loop-b'));
  const r2 = lintVault(v2);
  assert.equal(r2.ok, false);
  assert.ok(
    r2.errors.some((e) => e.guard === 'path_symlink_fence' && e.code === 'SYMLINK_CYCLE')
  );

  // Directory ancestor symlink cycle inside vault
  const v3 = copyFixtureVault(t);
  fs.symlinkSync(v3, path.join(v3, 'world', 'self-loop'));
  const r3 = lintVault(v3);
  assert.equal(r3.ok, false);
  assert.ok(
    r3.errors.some((e) => e.guard === 'path_symlink_fence' && e.code === 'SYMLINK_CYCLE')
  );
});

test('Guard #1 fails closed on missing required dirs, missing VAULT-RULES.md, and invalid filenames', (t) => {
  const v1 = copyFixtureVault(t);
  fs.rmSync(path.join(v1, 'world/claims'), { recursive: true, force: true });
  const r1 = lintVault(v1);
  assert.equal(r1.ok, false);
  assert.ok(
    r1.errors.some((e) => e.guard === 'path_symlink_fence' && e.code === 'MISSING_REQUIRED_DIR')
  );

  const v2 = copyFixtureVault(t);
  fs.rmSync(path.join(v2, 'VAULT-RULES.md'));
  const r2 = lintVault(v2);
  assert.equal(r2.ok, false);
  assert.ok(
    r2.errors.some((e) => e.guard === 'path_symlink_fence' && e.code === 'MISSING_VAULT_RULES')
  );

  const v3 = copyFixtureVault(t);
  fs.writeFileSync(path.join(v3, 'world/entities/Bad_Entity.json'), '{}');
  fs.writeFileSync(path.join(v3, 'bad..traversal.txt'), 'nope\n');
  const r3 = lintVault(v3);
  assert.equal(r3.ok, false);
  assert.ok(
    r3.errors.some(
      (e) => e.guard === 'path_symlink_fence' && e.code === 'INVALID_ENTITY_FILENAME'
    )
  );
  assert.ok(
    r3.errors.some((e) => e.guard === 'path_symlink_fence' && e.code === 'INVALID_FILENAME')
  );
});

// --- Guard #2: privacy_secret_scan ---

test('Guard #2 fails closed on forbidden files (.env, .sqlite, .pem, id_rsa*, credentials.json)', (t) => {
  const forbiddenNames = ['.env', '.env.local', 'local.sqlite', 'cache.db', 'cert.pem', 'id_rsa_test', 'credentials.json'];
  for (const name of forbiddenNames) {
    const v = copyFixtureVault(t);
    fs.writeFileSync(path.join(v, name), 'synthetic\n');
    const r = lintVault(v);
    assert.equal(r.ok, false, `Expected Guard #2 failure for ${name}`);
    assert.ok(
      r.errors.some((e) => e.guard === 'privacy_secret_scan' && e.code === 'FORBIDDEN_FILE'),
      `Missing FORBIDDEN_FILE for ${name}`
    );
  }
});

test('Guard #2 fails closed on synthetic secret tokens, webhooks, local paths, and portfolio markers', (t) => {
  const syntheticPayloads = [
    ['github token', 'tok=' + 'gh' + 'p_' + 'a'.repeat(30)],
    ['google key', 'key=' + 'AI' + 'za' + 'B'.repeat(28)],
    ['sk key', 'k=' + 'sk' + '-' + 'x'.repeat(28)],
    ['slack token', 's=' + 'xox' + 'b-' + '1234567890abc'],
    ['aws key', 'aws=' + 'AK' + 'IA' + '1234567890ABCDEF'],
    ['private key', '-----' + 'BEGIN RSA PRIVATE KEY' + '-----'],
    ['slack webhook', 'https://' + 'hooks.slack.com/services/T000/B000/XXXX'],
    ['discord webhook', 'https://' + 'discord.com/api/webhooks/123456/abcdef'],
    ['api_key assign', 'api_' + 'key=syntheticvalue123'],
    ['password assign', 'pass' + 'word=syntheticsecret'],
    ['bearer header', 'Bea' + 'rer ' + 'AbCdEfGhIjKlMnOpQrSt'],
    ['mac path', '/Us' + 'ers/example/notes.md'],
    ['linux path', '/ho' + 'me/example/notes.md'],
    ['win path', 'C:\\Us' + 'ers\\example\\notes.md'],
    ['sqlite uri', 'sql' + 'ite:///tmp/demo.db'],
    ['db file ref', 'open ./data/research.sqlite'],
    ['cost_basis', 'cost_basis: 100.00'],
    ['cost basis label', 'Cost Basis: 100.00'],
    ['tax_lot', 'tax_lot: lot-1'],
    ['tax lot label', 'Tax Lot: lot-1'],
    ['share_count', 'share_count: 50'],
    ['shares_held', 'shares_held: 50'],
    ['portfolio_weight', 'portfolio_weight: 0.05'],
    ['account_balance', 'account_balance: 1000'],
    ['cash_balance', 'cash_balance: 500'],
    ['account_number', 'account_number: 12345'],
    ['account_id', 'account_id: acct-1'],
    ['brokerage_account', 'brokerage_account: main'],
    ['iban', 'IBAN DE89370400440532013000'],
  ];

  for (const [label, payload] of syntheticPayloads) {
    const v = copyFixtureVault(t);
    fs.writeFileSync(path.join(v, 'notes.md'), `Test payload (${label}): ${payload}\n`);
    const r = lintVault(v);
    assert.equal(r.ok, false, `Expected Guard #2 failure for ${label}`);
    assert.ok(
      r.errors.some((e) => e.guard === 'privacy_secret_scan'),
      `Expected privacy_secret_scan error for ${label}`
    );
  }
});

// --- Guard #3: source_quarantine ---

test('Guard #3 rejects secondary provenance_tier and incomplete primary_ir_extracted facts', (t) => {
  const v1 = copyFixtureVault(t);
  const badFact = {
    fact_id: 'acme-bad-tier',
    entity_id: 'acme-corp',
    metric: 'revenue',
    value: '100.00',
    currency: 'USD',
    accounting_basis: 'us-gaap',
    provenance_tier: 'secondary_commentary',
    period_end: '2026-09-30',
    filed_at: '2026-10-28',
    source: {
      url: 'https://example.invalid/blog',
      title: 'Blog',
      locator: 'p. 1',
    },
  };
  fs.appendFileSync(path.join(v1, 'world/facts/acme-corp.jsonl'), `${JSON.stringify(badFact)}\n`);
  const r1 = lintVault(v1);
  assert.equal(r1.ok, false);
  assert.ok(
    r1.errors.some(
      (e) => e.guard === 'source_quarantine' && e.code === 'DISALLOWED_PROVENANCE_TIER'
    )
  );

  // primary_ir_extracted missing verbatim_excerpt, locator, title, url, or accounting_basis
  const requiredFields = ['url', 'title', 'locator', 'verbatim_excerpt', 'accounting_basis'];
  for (const missingField of requiredFields) {
    const v = copyFixtureVault(t);
    const fact = {
      fact_id: `nordic-missing-${missingField}`,
      entity_id: 'nordic-ind',
      metric: 'revenue',
      value: '100.00',
      currency: 'EUR',
      accounting_basis: 'ifrs',
      provenance_tier: 'primary_ir_extracted',
      period_end: '2026-06-30',
      filed_at: '2026-08-14',
      source: {
        url: 'https://example.invalid/nordic/report',
        title: 'Report',
        locator: 'p. 2',
        verbatim_excerpt: 'Revenue was EUR 100.00.',
      },
    };
    if (missingField === 'accounting_basis') {
      delete fact.accounting_basis;
    } else {
      delete fact.source[missingField];
    }
    fs.appendFileSync(path.join(v, 'world/facts/nordic-ind.jsonl'), `${JSON.stringify(fact)}\n`);
    const r = lintVault(v);
    assert.equal(r.ok, false, `Expected Guard #3 failure when missing ${missingField}`);
    assert.ok(r.errors.some((e) => e.guard === 'source_quarantine'));
  }
});

test('Guard #3 rejects JS Number in fact.value, check.threshold, and AST literal', (t) => {
  const v1 = copyFixtureVault(t);
  const numFact = {
    fact_id: 'acme-num-val',
    entity_id: 'acme-corp',
    metric: 'revenue',
    value: 1250.5,
    currency: 'USD',
    accounting_basis: 'us-gaap',
    provenance_tier: 'primary_xbrl',
    period_end: '2026-09-30',
    filed_at: '2026-10-28',
    source: {
      url: 'https://example.invalid/acme/10q',
      title: '10-Q',
      locator: 'p. 4',
    },
  };
  fs.appendFileSync(path.join(v1, 'world/facts/acme-corp.jsonl'), `${JSON.stringify(numFact)}\n`);
  const r1 = lintVault(v1);
  assert.equal(r1.ok, false);
  assert.ok(
    r1.errors.some((e) => e.guard === 'source_quarantine' && e.code === 'NUMBER_NOT_ALLOWED')
  );

  const v2 = copyFixtureVault(t);
  const checksPath = path.join(v2, 'checks/acme-corp.checks.json');
  const checksDoc = JSON.parse(fs.readFileSync(checksPath, 'utf8'));
  checksDoc.checks[0].threshold = 3.0;
  fs.writeFileSync(checksPath, JSON.stringify(checksDoc, null, 2));
  const r2 = lintVault(v2);
  assert.equal(r2.ok, false);
  assert.ok(
    r2.errors.some((e) => e.guard === 'source_quarantine' && e.code === 'NUMBER_NOT_ALLOWED')
  );

  const v3 = copyFixtureVault(t);
  const checksPath3 = path.join(v3, 'checks/acme-corp.checks.json');
  const checksDoc3 = JSON.parse(fs.readFileSync(checksPath3, 'utf8'));
  checksDoc3.checks[0].expression = {
    op: 'add',
    left: { op: 'fact', metric: 'net_debt' },
    right: { op: 'literal', value: 10 },
  };
  fs.writeFileSync(checksPath3, JSON.stringify(checksDoc3, null, 2));
  const r3 = lintVault(v3);
  assert.equal(r3.ok, false);
  assert.ok(
    r3.errors.some((e) => e.guard === 'source_quarantine' && e.code === 'NUMBER_NOT_ALLOWED')
  );
});

test('Guard #3 rejects dangling, self, forward-order, and cyclic supersedes references', (t) => {
  const baseFact = (id, supersedes) => ({
    fact_id: id,
    entity_id: 'acme-corp',
    metric: 'revenue',
    value: '100.00',
    currency: 'USD',
    accounting_basis: 'us-gaap',
    provenance_tier: 'primary_xbrl',
    period_end: '2026-09-30',
    filed_at: '2026-10-28',
    ...(supersedes ? { supersedes } : {}),
    source: {
      url: 'https://example.invalid/acme/10q',
      title: '10-Q',
      locator: 'p. 4',
    },
  });

  // Dangling
  const v1 = copyFixtureVault(t);
  fs.appendFileSync(
    path.join(v1, 'world/facts/acme-corp.jsonl'),
    `${JSON.stringify(baseFact('f-dangling', 'missing-fact'))}\n`
  );
  assert.ok(
    lintVault(v1).errors.some((e) => e.code === 'SUPERSEDES_DANGLING_REF')
  );

  // Self-ref
  const v2 = copyFixtureVault(t);
  fs.appendFileSync(
    path.join(v2, 'world/facts/acme-corp.jsonl'),
    `${JSON.stringify(baseFact('f-self', 'f-self'))}\n`
  );
  assert.ok(
    lintVault(v2).errors.some((e) => e.code === 'SUPERSEDES_SELF_REF')
  );

  // Forward-order ref (f-first references f-later which appears after it)
  const v3 = copyFixtureVault(t);
  fs.appendFileSync(
    path.join(v3, 'world/facts/acme-corp.jsonl'),
    `${JSON.stringify(baseFact('f-first', 'f-later'))}\n${JSON.stringify(baseFact('f-later'))}\n`
  );
  assert.ok(
    lintVault(v3).errors.some((e) => e.code === 'SUPERSEDES_ORDER_ERROR')
  );

  // Cycle (f-a -> f-b -> f-a)
  const v4 = copyFixtureVault(t);
  fs.appendFileSync(
    path.join(v4, 'world/facts/acme-corp.jsonl'),
    `${JSON.stringify(baseFact('f-a', 'f-b'))}\n${JSON.stringify(baseFact('f-b', 'f-a'))}\n`
  );
  assert.ok(
    lintVault(v4).errors.some((e) => e.code === 'SUPERSEDES_CYCLE')
  );
});

test('Guard #3 rejects invalid calendar dates, malformed JSONL, orphans, entity mismatch, duplicates, string AST, and bad state files', (t) => {
  // Invalid date 2026-02-30
  const vDate = copyFixtureVault(t);
  fs.appendFileSync(
    path.join(vDate, 'world/facts/acme-corp.jsonl'),
    `${JSON.stringify({
      fact_id: 'acme-bad-date',
      entity_id: 'acme-corp',
      metric: 'revenue',
      value: '10.00',
      currency: 'USD',
      accounting_basis: 'us-gaap',
      provenance_tier: 'primary_xbrl',
      period_end: '2026-02-30',
      filed_at: '2026-10-28',
      source: { url: 'https://example.invalid/a', title: 'T', locator: 'L' },
    })}\n`
  );
  assert.ok(lintVault(vDate).errors.some((e) => e.code === 'INVALID_ISO_DATE'));

  // Malformed JSONL
  const vMalformed = copyFixtureVault(t);
  fs.appendFileSync(path.join(vMalformed, 'world/facts/acme-corp.jsonl'), '{not-json\n');
  assert.ok(lintVault(vMalformed).errors.some((e) => e.code === 'MALFORMED_JSONL'));

  // Orphan fact, claim, check, lens
  const vOrphan = copyFixtureVault(t);
  fs.writeFileSync(path.join(vOrphan, 'world/facts/ghost-co.jsonl'), '');
  fs.writeFileSync(path.join(vOrphan, 'world/claims/ghost-co.jsonl'), '');
  fs.writeFileSync(
    path.join(vOrphan, 'checks/ghost-co.checks.json'),
    JSON.stringify({ schema_version: 1, entity_id: 'ghost-co', checks: [] })
  );
  fs.writeFileSync(
    path.join(vOrphan, 'lens/entities/ghost-co.md'),
    `# Ghost\n\n${CHECKS_MARKER_START}\n${CHECKS_MARKER_END}\n\n${OPERATOR_NOTES_HEADING}\n`
  );
  const rOrphan = lintVault(vOrphan);
  assert.equal(rOrphan.ok, false);
  const orphanPaths = rOrphan.errors
    .filter((e) => e.code === 'ORPHAN_ENTITY_REF')
    .map((e) => e.path);
  assert.ok(orphanPaths.includes('world/facts/ghost-co.jsonl'));
  assert.ok(orphanPaths.includes('world/claims/ghost-co.jsonl'));
  assert.ok(orphanPaths.includes('checks/ghost-co.checks.json'));
  assert.ok(orphanPaths.includes('lens/entities/ghost-co.md'));

  // Mismatched entity_id + duplicate IDs
  const vDup = copyFixtureVault(t);
  const firstAcmeFact = fs
    .readFileSync(path.join(vDup, 'world/facts/acme-corp.jsonl'), 'utf8')
    .split('\n')[0];
  fs.appendFileSync(path.join(vDup, 'world/facts/acme-corp.jsonl'), `${firstAcmeFact}\n`);
  const parsedFirst = JSON.parse(firstAcmeFact);
  parsedFirst.fact_id = 'acme-wrong-entity';
  parsedFirst.entity_id = 'nordic-ind';
  fs.appendFileSync(
    path.join(vDup, 'world/facts/acme-corp.jsonl'),
    `${JSON.stringify(parsedFirst)}\n`
  );
  const rDup = lintVault(vDup);
  assert.ok(rDup.errors.some((e) => e.code === 'DUPLICATE_FACT_ID'));
  assert.ok(rDup.errors.some((e) => e.code === 'ENTITY_ID_MISMATCH'));

  // Non-object string AST expression
  const vAst = copyFixtureVault(t);
  const checksPath = path.join(vAst, 'checks/acme-corp.checks.json');
  const doc = JSON.parse(fs.readFileSync(checksPath, 'utf8'));
  doc.checks[0].expression = 'net_debt / ebitda';
  fs.writeFileSync(checksPath, JSON.stringify(doc, null, 2));
  assert.ok(lintVault(vAst).errors.some((e) => e.code === 'INVALID_AST_NODE'));

  // Invalid approvals.jsonl spec_hash & breach-reviews.jsonl action
  const vState = copyFixtureVault(t);
  fs.writeFileSync(
    path.join(vState, 'state/approvals.jsonl'),
    '{"check_id":"acme-net-debt-ratio","spec_hash":"NOT-A-SHA256","approver":"a","approval_ref":"r","approved_at":"2026-11-01T00:00:00Z"}\n'
  );
  fs.writeFileSync(
    path.join(vState, 'state/breach-reviews.jsonl'),
    '{"check_id":"nordic-ebit-margin","action":"sell","note":"nope","reviewed_at":"2026-08-20T09:00:00Z"}\n'
  );
  const rState = lintVault(vState);
  assert.ok(rState.errors.some((e) => e.code === 'INVALID_SPEC_HASH'));
  assert.ok(rState.errors.some((e) => e.code === 'INVALID_BREACH_ACTION'));
});

// --- Guard #4: obsidian_safe_edit ---

test('Guard #4 validates ## Operator Notes, fenced code blocks, and cli:checks markers', (t) => {
  const cases = [
    [
      'missing Operator Notes',
      `# ACME\n\n${CHECKS_MARKER_START}\nok\n${CHECKS_MARKER_END}\n`,
      'MISSING_OPERATOR_NOTES',
    ],
    [
      'duplicate Operator Notes',
      `# ACME\n\n${CHECKS_MARKER_START}\nok\n${CHECKS_MARKER_END}\n\n${OPERATOR_NOTES_HEADING}\n1\n\n${OPERATOR_NOTES_HEADING}\n2\n`,
      'DUPLICATE_OPERATOR_NOTES',
    ],
    [
      'Operator Notes inside cli:checks block',
      `# ACME\n\n${CHECKS_MARKER_START}\n${OPERATOR_NOTES_HEADING}\n${CHECKS_MARKER_END}\n`,
      'OPERATOR_NOTES_INSIDE_CHECKS_BLOCK',
    ],
    [
      'missing start marker',
      `# ACME\n\n${CHECKS_MARKER_END}\n\n${OPERATOR_NOTES_HEADING}\n`,
      'MISSING_CHECKS_START_MARKER',
    ],
    [
      'missing end marker',
      `# ACME\n\n${CHECKS_MARKER_START}\n\n${OPERATOR_NOTES_HEADING}\n`,
      'MISSING_CHECKS_END_MARKER',
    ],
    [
      'duplicate start marker',
      `# ACME\n\n${CHECKS_MARKER_START}\n${CHECKS_MARKER_START}\n${CHECKS_MARKER_END}\n\n${OPERATOR_NOTES_HEADING}\n`,
      'DUPLICATE_CHECKS_START_MARKER',
    ],
    [
      'duplicate end marker',
      `# ACME\n\n${CHECKS_MARKER_START}\n${CHECKS_MARKER_END}\n${CHECKS_MARKER_END}\n\n${OPERATOR_NOTES_HEADING}\n`,
      'DUPLICATE_CHECKS_END_MARKER',
    ],
    [
      'reversed markers',
      `# ACME\n\n${CHECKS_MARKER_END}\n${CHECKS_MARKER_START}\n\n${OPERATOR_NOTES_HEADING}\n`,
      'REVERSED_CHECKS_MARKERS',
    ],
    [
      'Operator Notes only inside backtick fenced code block',
      `# ACME\n\n${CHECKS_MARKER_START}\n${CHECKS_MARKER_END}\n\n\`\`\`markdown\n${OPERATOR_NOTES_HEADING}\n\`\`\`\n`,
      'MISSING_OPERATOR_NOTES',
    ],
    [
      'Operator Notes only inside tilde fenced code block',
      `# ACME\n\n${CHECKS_MARKER_START}\n${CHECKS_MARKER_END}\n\n~~~markdown\n${OPERATOR_NOTES_HEADING}\n~~~\n`,
      'MISSING_OPERATOR_NOTES',
    ],
  ];

  for (const [label, content, expectedCode] of cases) {
    const v = copyFixtureVault(t);
    fs.writeFileSync(path.join(v, 'lens/entities/acme-corp.md'), content, 'utf8');
    const r = lintVault(v);
    assert.equal(r.ok, false, `Expected Guard #4 failure for: ${label}`);
    assert.ok(
      r.errors.some((e) => e.guard === 'obsidian_safe_edit' && e.code === expectedCode),
      `Expected ${expectedCode} for "${label}", got: ${JSON.stringify(r.errors)}`
    );
  }
});

test('Guard #4 clean-git check enforces clean lens/ on git vaults and --modifying-lens', (t) => {
  // Non-git temp vault: passes default lint, fails --modifying-lens
  const nonGitVault = copyFixtureVault(t);
  assert.equal(lintVault(nonGitVault).ok, true);
  const nonGitMod = lintVault(nonGitVault, { modifyingLens: true });
  assert.equal(nonGitMod.ok, false);
  assert.ok(
    nonGitMod.errors.some(
      (e) => e.guard === 'obsidian_safe_edit' && e.code === 'NOT_A_GIT_WORKTREE'
    )
  );

  // Real offline git-tracked vault: clean passes, dirty lens fails even without --modifying-lens
  const gitVault = initGitVault(t);
  assert.equal(assertCleanLensGit(gitVault).ok, true);
  assert.equal(lintVault(gitVault).ok, true);
  assert.equal(lintVault(gitVault, { modifyingLens: true }).ok, true);

  // Modify a lens file without committing -> must fail closed
  fs.appendFileSync(path.join(gitVault, 'lens/entities/acme-corp.md'), '\n- Uncommitted edit.\n');
  assert.equal(assertCleanLensGit(gitVault).ok, false);
  const dirtyDefault = lintVault(gitVault);
  assert.equal(dirtyDefault.ok, false);
  assert.ok(
    dirtyDefault.errors.some(
      (e) => e.guard === 'obsidian_safe_edit' && e.code === 'DIRTY_LENS_GIT'
    )
  );
  const dirtyMod = lintVault(gitVault, { modifyingLens: true });
  assert.equal(dirtyMod.ok, false);
  assert.ok(
    dirtyMod.errors.some(
      (e) => e.guard === 'obsidian_safe_edit' && e.code === 'DIRTY_LENS_GIT'
    )
  );
});

// --- CLI tests ---

test('CLI supports init, lint, --json, --modifying-lens, and exits with 0 / 1 / 2', (t) => {
  const parent = makeTempDir(t);
  const newVault = path.join(parent, 'cli-vault');

  const initRes = runCli(['init', newVault]);
  assert.equal(initRes.status, 0, initRes.stderr);
  assert.match(initRes.stdout, /factvault init: OK/);

  const lintFresh = runCli(['lint', newVault]);
  assert.equal(lintFresh.status, 0, lintFresh.stderr);
  assert.match(lintFresh.stdout, /factvault lint: PASS/);

  const lintFixtures = runCli(['lint', FIXTURE_VAULT]);
  assert.equal(lintFixtures.status, 0, lintFixtures.stderr);
  assert.match(lintFixtures.stdout, /factvault lint: PASS/);

  const lintJsonPass = runCli(['lint', FIXTURE_VAULT, '--json']);
  assert.equal(lintJsonPass.status, 0, lintJsonPass.stderr);
  const parsedPass = JSON.parse(lintJsonPass.stdout);
  assert.equal(parsedPass.ok, true);
  assert.equal(parsedPass.stats.entities, 2);

  // Break vault and verify exit 1 in both human and --json modes
  fs.writeFileSync(path.join(newVault, '.env'), 'SYNTHETIC=1\n');
  const lintFail = runCli(['lint', newVault]);
  assert.equal(lintFail.status, 1);
  assert.match(lintFail.stderr, /factvault lint: FAIL/);

  const lintJsonFail = runCli(['lint', newVault, '--json']);
  assert.equal(lintJsonFail.status, 1);
  const parsedFail = JSON.parse(lintJsonFail.stdout);
  assert.equal(parsedFail.ok, false);
  assert.ok(parsedFail.errors.some((e) => e.guard === 'privacy_secret_scan'));

  // --modifying-lens fails on non-git vault (exit 1) and passes on clean git vault (exit 0)
  const nonGitVault = copyFixtureVault(t);
  const modFail = runCli(['lint', nonGitVault, '--modifying-lens']);
  assert.equal(modFail.status, 1);

  const gitVault = initGitVault(t);
  const modPass = runCli(['lint', gitVault, '--modifying-lens']);
  assert.equal(modPass.status, 0, modPass.stderr);

  // Usage errors exit 2
  assert.equal(runCli(['init']).status, 2);
  assert.equal(runCli(['lint']).status, 2);
  assert.equal(runCli(['lint', FIXTURE_VAULT, '--bogus-flag']).status, 2);
  assert.equal(runCli(['init', newVault, 'extra']).status, 2);

  // --help and --version remain intact
  const helpRes = runCli(['--help']);
  assert.equal(helpRes.status, 0);
  assert.match(helpRes.stdout, /init <dir>/);
  assert.match(helpRes.stdout, /lint <dir>/);

  const verRes = runCli(['--version']);
  assert.equal(verRes.status, 0);
  assert.match(verRes.stdout.trim(), /^factvault 0\.1\.0$/);
});

// --- Round-1 Blind Review Regression Tests (B1-B5) ---

test('B1: Guard #2 catches .env* prefix files (.envrc, .env_prod) and fails closed on binary / non-UTF-8 files', (t) => {
  for (const name of ['.envrc', '.env_prod', '.ENV.backup']) {
    const v = copyFixtureVault(t);
    fs.writeFileSync(path.join(v, name), 'export SYNTHETIC=1\n');
    const r = lintVault(v);
    assert.equal(r.ok, false, `Expected Guard #2 failure for ${name}`);
    assert.ok(
      r.errors.some((e) => e.guard === 'privacy_secret_scan' && e.code === 'FORBIDDEN_FILE'),
      `Expected FORBIDDEN_FILE for ${name}`
    );
  }

  // Plain binary file with NUL bytes
  const vBin = copyFixtureVault(t);
  fs.writeFileSync(
    path.join(vBin, 'attachment.bin'),
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0x01, 0x02, 0x03])
  );
  const rBin = lintVault(vBin);
  assert.equal(rBin.ok, false);
  assert.ok(
    rBin.errors.some(
      (e) =>
        e.guard === 'privacy_secret_scan' &&
        e.code === 'UNSCANNABLE_BINARY_FILE' &&
        e.path === 'attachment.bin'
    )
  );

  // Invalid UTF-8 bytes without NUL
  const vBadUtf8 = copyFixtureVault(t);
  fs.writeFileSync(path.join(vBadUtf8, 'bad-utf8.dat'), Buffer.from([0xff, 0xfe, 0xfd]));
  const rBadUtf8 = lintVault(vBadUtf8);
  assert.equal(rBadUtf8.ok, false);
  assert.ok(
    rBadUtf8.errors.some(
      (e) =>
        e.guard === 'privacy_secret_scan' &&
        e.code === 'UNSCANNABLE_BINARY_FILE' &&
        e.path === 'bad-utf8.dat'
    )
  );

  // Binary file containing NUL bytes AND embedded account_balance marker
  const vBinLeak = copyFixtureVault(t);
  fs.writeFileSync(
    path.join(vBinLeak, 'leak.bin'),
    Buffer.concat([Buffer.from([0x00, 0x01, 0x02]), Buffer.from('account_balance: 9999\n')])
  );
  const rBinLeak = lintVault(vBinLeak);
  assert.equal(rBinLeak.ok, false);
  assert.ok(
    rBinLeak.errors.some(
      (e) => e.guard === 'privacy_secret_scan' && e.code === 'UNSCANNABLE_BINARY_FILE'
    )
  );
  assert.ok(
    rBinLeak.errors.some(
      (e) => e.guard === 'privacy_secret_scan' && e.code === 'PORTFOLIO_MARKER_DETECTED'
    )
  );
});

test('B2: Guard #2 catches quoted JSON/YAML keys and colon assignments for secrets without token prefixes', (t) => {
  const pwKey = 'pass' + 'word';
  const apiKey = 'api_' + 'key';
  const cases = [
    ['json password', 'config.json', `{"${pwKey}": "demo-opaque-value"}\n`],
    ['json api_key', 'config.json', `{"${apiKey}": "demo-opaque-value"}\n`],
    ['single-quoted api_key', 'notes.md', `'${apiKey}': 'demo-opaque-value'\n`],
    ['yaml api_key', 'notes.md', `${apiKey}: demo-opaque-value\n`],
    ['yaml password', 'notes.md', `${pwKey}: demo-opaque-value\n`],
    ['json refresh_token', 'config.json', '{"refresh_token": "demo-opaque-value"}\n'],
    ['json client_secret', 'config.json', '{"client_secret": "demo-opaque-value"}\n'],
    ['yaml webhook_url', 'notes.md', 'webhook_url: https://example.invalid/hook\n'],
    ['wrapped json api_key LF', 'config.json', `{"${apiKey}":\n  "demo-opaque-value"}\n`],
    ['wrapped json password LF both sides', 'config.json', `{"${pwKey}"\n  :\n  "demo-opaque-value"}\n`],
    ['wrapped json api_key CRLF', 'config.json', `{"${apiKey}":\r\n  "demo-opaque-value"}\n`],
    ['escaped quotes inside json secret value', 'config.json', `{"${apiKey}":\n  "demo-\\"opaque\\"-value"}\n`],
  ];

  for (const [label, fileName, content] of cases) {
    const v = copyFixtureVault(t);
    fs.writeFileSync(path.join(v, fileName), content, 'utf8');
    const r = lintVault(v);
    assert.equal(r.ok, false, `Expected Guard #2 failure for ${label}`);
    assert.ok(
      r.errors.some(
        (e) =>
          e.guard === 'privacy_secret_scan' && e.code === 'CREDENTIAL_ASSIGNMENT_DETECTED'
      ),
      `Expected CREDENTIAL_ASSIGNMENT_DETECTED for ${label}, got: ${JSON.stringify(r.errors)}`
    );
  }
});

test('Issue #11: Guard #2 detects indented multiline YAML credential scalars without false positives on safe mappings', (t) => {
  const apiKey = 'api_' + 'key';
  const pwKey = 'pass' + 'word';

  const flaggedCases = [
    ['unquoted indented scalar LF', 'notes.yaml', `${apiKey}:\n  demo-opaque-value\n`],
    ['unquoted indented scalar CRLF', 'notes.yaml', `${apiKey}:\r\n  demo-opaque-value\r\n`],
    ['double-quoted indented scalar LF', 'notes.yaml', `${apiKey}:\n  "demo-opaque-value"\n`],
    ['double-quoted indented scalar CRLF', 'notes.yaml', `${apiKey}:\r\n  "demo-opaque-value"\r\n`],
    ['double-quoted scalar with colon LF', 'notes.yaml', `${apiKey}:\n  "demo:opaque-value"\n`],
    ['double-quoted scalar with colon-space CRLF', 'notes.yaml', `${apiKey}:\r\n  "demo: opaque-value"\r\n`],
    ['single-quoted indented scalar LF', 'notes.yaml', `${apiKey}:\n  'demo-opaque-value'\n`],
    ['single-quoted indented scalar CRLF', 'notes.yaml', `${apiKey}:\r\n  'demo-opaque-value'\r\n`],
    ['single-quoted URL scalar with colon', 'notes.yaml', `${apiKey}:\n  'https://example.test:8443/token'\n`],
    ['unquoted scalar with non-mapping colon', 'notes.yaml', `${apiKey}:\n  tok:demo-opaque-value\n`],
    ['unquoted scalar with trailing comment colon', 'notes.yaml', `${apiKey}:\n  demo-opaque-value # note: synthetic\n`],
    ['key trailing whitespace/comment and blank/comment lines', 'notes.yaml', `${pwKey}:   # rotated\r\n\r\n  # synthetic comment\r\n  demo-opaque-value\r\n`],
    ['nested-indent credential key', 'notes.yaml', `service:\n  ${apiKey}:\n    demo-opaque-value\n`],
    ['sequence-item credential key', 'notes.yaml', `items:\n  - ${apiKey}:\n      demo-opaque-value\n`],
    ['compact nested sequence credential key', 'notes.yaml', `- - ${apiKey}:\n      demo-opaque-value\n`],
    ['quoted scalar with U+2028 line separator', 'notes.yaml', `${apiKey}:\n  "demo\u2028value"\n`],
    ['key comment containing U+2028 line separator', 'notes.yaml', `${apiKey}: # note\u2028text\n  demo-opaque-value\n`],
    ['intervening comment containing U+2029 paragraph separator', 'notes.yaml', `${apiKey}:\n  # note\u2029text\n  demo-opaque-value\n`],
    ['quoted scalar with trailing U+2029 comment', 'notes.yaml', `${apiKey}:\n  "demo-opaque-value" # note\u2029tail\n`],
    ['unquoted scalar with long trailing spaces (linear time)', 'notes.yaml', `${apiKey}:\n  demo${' '.repeat(16000)}\n`],
  ];

  for (const [label, fileName, content] of flaggedCases) {
    const v = copyFixtureVault(t);
    fs.writeFileSync(path.join(v, fileName), content, 'utf8');
    const r = lintVault(v);
    assert.equal(r.ok, false, `Expected Guard #2 failure for ${label}`);
    assert.ok(
      r.errors.some(
        (e) =>
          e.guard === 'privacy_secret_scan' && e.code === 'CREDENTIAL_ASSIGNMENT_DETECTED'
      ),
      `Expected CREDENTIAL_ASSIGNMENT_DETECTED for ${label}, got: ${JSON.stringify(r.errors)}`
    );
  }

  const safeCases = [
    ['safe nested YAML mapping LF', 'notes.yaml', `${apiKey}:\n  description: Synthetic schema field\n`],
    ['safe nested YAML mapping CRLF', 'notes.yaml', `${apiKey}:\r\n  description: Synthetic schema field\r\n`],
    ['safe nested YAML mapping with U+2029 paragraph separator', 'notes.yaml', `${apiKey}:\n  description: demo\u2029value\n`],
    ['safe nested YAML mapping with long trailing spaces (linear time)', 'notes.yaml', `${apiKey}:\n  description: demo${' '.repeat(16000)}\n`],
    ['safe double-quoted nested mapping key LF', 'notes.yaml', `${apiKey}:\n  "description": "Synthetic schema field"\n`],
    ['safe double-quoted nested mapping key CRLF', 'notes.yaml', `${apiKey}:\r\n  "description": "Synthetic schema field"\r\n`],
    ['safe single-quoted nested mapping key LF', 'notes.yaml', `${apiKey}:\n  'description': 'Synthetic schema field'\n`],
    ['safe single-quoted nested mapping key CRLF', 'notes.yaml', `${apiKey}:\r\n  'description': 'Synthetic schema field'\r\n`],
    ['sibling-indent non-continuation', 'notes.yaml', `service:\n  ${apiKey}:\n  demo-opaque-value\n`],
    ['compact nested sequence exact-column sibling scalar', 'notes.yaml', `- - ${apiKey}:\n    demo-opaque-value\n`],
    ['compact nested sequence exact-column sibling mapping', 'notes.yaml', `- - ${apiKey}:\n    other_key: value\n`],
    ['lower-indent non-continuation', 'notes.yaml', `service:\n  ${apiKey}:\ndemo-opaque-value\n`],
    ['empty double-quoted indented scalar', 'notes.yaml', `${apiKey}:\n  ""\n`],
    ['whitespace-only single-quoted indented scalar', 'notes.yaml', `${apiKey}:\n  '   '\n`],
    ['Markdown heading with key name', 'notes.md', `## ${apiKey}:\n  demo-opaque-value\n`],
  ];

  for (const [label, fileName, content] of safeCases) {
    const v = copyFixtureVault(t);
    fs.writeFileSync(path.join(v, fileName), content, 'utf8');
    const r = lintVault(v);
    assert.equal(
      r.ok,
      true,
      `Expected no Guard #2 false positive for ${label}, got: ${JSON.stringify(r.errors)}`
    );
  }
});

test('B3: lintVault requires all three state/* files and strictly validates last-run.json entries', (t) => {
  for (const stateFile of [
    'state/approvals.jsonl',
    'state/breach-reviews.jsonl',
    'state/last-run.json',
  ]) {
    const v = copyFixtureVault(t);
    fs.rmSync(path.join(v, stateFile));
    const r = lintVault(v);
    assert.equal(r.ok, false, `Expected failure when ${stateFile} is missing`);
    assert.ok(
      r.errors.some(
        (e) => e.code === 'MISSING_REQUIRED_STATE_FILE' && e.path === stateFile
      ),
      `Expected MISSING_REQUIRED_STATE_FILE for ${stateFile}, got: ${JSON.stringify(r.errors)}`
    );
  }

  const invalidLastRuns = [
    ['ran_at null with [null]', { schema_version: 1, ran_at: null, results: [null] }],
    [
      'ran_at null with non-empty valid result',
      {
        schema_version: 1,
        ran_at: null,
        results: [{ check_id: 'c1', entity_id: 'acme-corp', state: 'PASS' }],
      },
    ],
    [
      'populated ran_at with [null]',
      { schema_version: 1, ran_at: '2026-12-28T00:00:00Z', results: [null] },
    ],
    [
      'invalid check state',
      {
        schema_version: 1,
        ran_at: '2026-12-28T00:00:00Z',
        results: [{ check_id: 'c1', entity_id: 'acme-corp', state: 'BOGUS' }],
      },
    ],
    [
      'wrong schema_version',
      { schema_version: 2, ran_at: null, results: [] },
    ],
  ];

  for (const [label, doc] of invalidLastRuns) {
    const v = copyFixtureVault(t);
    fs.writeFileSync(path.join(v, 'state/last-run.json'), `${JSON.stringify(doc, null, 2)}\n`);
    const r = lintVault(v);
    assert.equal(r.ok, false, `Expected failure for last-run.json case: ${label}`);
    assert.ok(
      r.errors.some((e) => e.guard === 'source_quarantine' && e.path === 'state/last-run.json'),
      `Expected source_quarantine error on state/last-run.json for ${label}`
    );
  }

  // Valid populated last-run.json must PASS
  const vValid = copyFixtureVault(t);
  fs.writeFileSync(
    path.join(vValid, 'state/last-run.json'),
    `${JSON.stringify(
      {
        schema_version: 1,
        ran_at: '2026-12-28T00:00:00Z',
        results: [{ check_id: 'c1', entity_id: 'acme-corp', state: 'PASS' }],
      },
      null,
      2
    )}\n`
  );
  const rValid = lintVault(vValid);
  assert.equal(
    rValid.ok,
    true,
    `Valid populated last-run.json should pass: ${JSON.stringify(rValid.errors)}`
  );
});

test('B4: Guard #4 catches untracked lens files even when git status.showUntrackedFiles is no', (t) => {
  const gitVault = initGitVault(t);
  const cfg = spawnSync('git', ['-C', gitVault, 'config', 'status.showUntrackedFiles', 'no'], {
    encoding: 'utf8',
  });
  assert.equal(cfg.status, 0, cfg.stderr);

  fs.writeFileSync(
    path.join(gitVault, 'lens/entities/new-entity.md'),
    `# New Entity\n\n${CHECKS_MARKER_START}\n${CHECKS_MARKER_END}\n\n${OPERATOR_NOTES_HEADING}\n`,
    'utf8'
  );

  const rDefault = lintVault(gitVault);
  assert.equal(rDefault.ok, false);
  assert.ok(
    rDefault.errors.some(
      (e) => e.guard === 'obsidian_safe_edit' && e.code === 'DIRTY_LENS_GIT'
    )
  );

  const rMod = lintVault(gitVault, { modifyingLens: true });
  assert.equal(rMod.ok, false);
  assert.ok(
    rMod.errors.some(
      (e) => e.guard === 'obsidian_safe_edit' && e.code === 'DIRTY_LENS_GIT'
    )
  );
});

test('B5: unreadable vault file and directory fail closed with IO_READ_ERROR and valid CLI --json', (t) => {
  if (typeof process.getuid === 'function' && process.getuid() === 0) {
    t.skip('Skipping chmod 000 permission test under root UID 0');
    return;
  }

  // Unreadable file
  const vFile = copyFixtureVault(t);
  const secretNote = path.join(vFile, 'unreadable-note.md');
  fs.writeFileSync(secretNote, 'cannot read me\n', 'utf8');
  fs.chmodSync(secretNote, 0o000);
  try {
    const rFile = lintVault(vFile);
    assert.equal(rFile.ok, false);
    assert.ok(
      rFile.errors.some((e) => e.code === 'IO_READ_ERROR' && e.path === 'unreadable-note.md'),
      `Expected IO_READ_ERROR for unreadable-note.md, got: ${JSON.stringify(rFile.errors)}`
    );

    const cliFile = runCli(['lint', vFile, '--json']);
    assert.equal(cliFile.status, 1);
    const parsedFile = JSON.parse(cliFile.stdout);
    assert.equal(parsedFile.ok, false);
    assert.ok(
      parsedFile.errors.some((e) => e.code === 'IO_READ_ERROR' && e.path === 'unreadable-note.md')
    );
  } finally {
    fs.chmodSync(secretNote, 0o644);
  }

  // Unreadable directory
  const vDir = copyFixtureVault(t);
  const blockedDir = path.join(vDir, 'blocked-dir');
  fs.mkdirSync(blockedDir);
  fs.writeFileSync(path.join(blockedDir, 'hidden.md'), 'hidden\n', 'utf8');
  fs.chmodSync(blockedDir, 0o000);
  try {
    const rDir = lintVault(vDir);
    assert.equal(rDir.ok, false);
    assert.ok(
      rDir.errors.some((e) => e.code === 'IO_READ_ERROR' && e.path === 'blocked-dir'),
      `Expected IO_READ_ERROR for blocked-dir, got: ${JSON.stringify(rDir.errors)}`
    );

    const cliDir = runCli(['lint', vDir, '--json']);
    assert.equal(cliDir.status, 1);
    const parsedDir = JSON.parse(cliDir.stdout);
    assert.equal(parsedDir.ok, false);
    assert.ok(
      parsedDir.errors.some((e) => e.code === 'IO_READ_ERROR' && e.path === 'blocked-dir')
    );
  } finally {
    fs.chmodSync(blockedDir, 0o755);
  }
});

test('B5: CLI --json drains >64KB piped stdout cleanly without truncation', () => {
  const longMissingPath = path.join('fixtures', 'vault', 'a'.repeat(120000));
  const res = spawnSync(process.execPath, [CLI_PATH, 'lint', longMissingPath, '--json'], {
    encoding: 'utf8',
    maxBuffer: 1024 * 1024,
  });
  assert.equal(res.status, 1);
  assert.ok(
    res.stdout.length > 65536,
    `Expected >64KB JSON stdout, got ${res.stdout.length} bytes`
  );
  const parsed = JSON.parse(res.stdout);
  assert.equal(parsed.ok, false);
  assert.ok(Array.isArray(parsed.errors) && parsed.errors.length > 0);
});
