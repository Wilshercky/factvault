import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import * as rootApi from '../src/index.mjs';
import * as ingestSubpathApi from '../src/ingest/index.mjs';
import {
  BUILTIN_ADAPTERS,
  DEFAULT_ADAPTER_NAME,
  getAdapter,
  ingestVault,
  isForbiddenFixtureUrl,
  listAdapters,
  normalizedJsonAdapter,
} from '../src/ingest/index.mjs';
import { evaluateVaultChecks } from '../src/check/index.mjs';
import { renderLens } from '../src/lens/index.mjs';
import { initVault, lintVault } from '../src/vault/index.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const CLI_PATH = path.join(REPO_ROOT, 'bin', 'factvault.mjs');
const FIXTURE_VAULT = path.join(REPO_ROOT, 'fixtures', 'vault');
const SYNTHETIC_INGEST_FIXTURE = path.join(
  REPO_ROOT,
  'fixtures',
  'ingest',
  'synthetic-batch.json'
);

function makeTempDir(t, prefix = 'factvault-m5-') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => {
    try {
      // Restore permissions if any test restricted them before cleanup
      const stack = [dir];
      while (stack.length > 0) {
        const cur = stack.pop();
        let lst;
        try {
          lst = fs.lstatSync(cur);
        } catch {
          continue;
        }
        if (lst.isSymbolicLink()) continue;
        if (lst.isDirectory()) {
          try {
            fs.chmodSync(cur, 0o755);
          } catch {
            // ignore
          }
          for (const entry of fs.readdirSync(cur)) {
            stack.push(path.join(cur, entry));
          }
        } else {
          try {
            fs.chmodSync(cur, 0o644);
          } catch {
            // ignore
          }
        }
      }
    } catch {
      // ignore
    }
    fs.rmSync(dir, { recursive: true, force: true });
  });
  return dir;
}

function runCli(args, options = {}) {
  return spawnSync(process.execPath, [CLI_PATH, ...args], {
    encoding: 'utf8',
    maxBuffer: 16 * 1024 * 1024,
    ...options,
  });
}

function writeJson(filePath, obj) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, `${JSON.stringify(obj, null, 2)}\n`, 'utf8');
}

function createSeededEmptyFactsVault(t) {
  const vaultDir = makeTempDir(t, 'factvault-m5-vault-');
  const initRes = initVault(vaultDir);
  assert.equal(initRes.ok, true);

  for (const entityFile of ['acme-corp.json', 'nordic-ind.json']) {
    fs.copyFileSync(
      path.join(FIXTURE_VAULT, 'world/entities', entityFile),
      path.join(vaultDir, 'world/entities', entityFile)
    );
  }
  for (const checksFile of ['acme-corp.checks.json', 'nordic-ind.checks.json']) {
    fs.copyFileSync(
      path.join(FIXTURE_VAULT, 'checks', checksFile),
      path.join(vaultDir, 'checks', checksFile)
    );
  }
  for (const lensFile of ['acme-corp.md', 'nordic-ind.md']) {
    fs.copyFileSync(
      path.join(FIXTURE_VAULT, 'lens/entities', lensFile),
      path.join(vaultDir, 'lens/entities', lensFile)
    );
  }
  for (const stateFile of ['approvals.jsonl', 'breach-reviews.jsonl']) {
    fs.copyFileSync(
      path.join(FIXTURE_VAULT, 'state', stateFile),
      path.join(vaultDir, 'state', stateFile)
    );
  }
  return vaultDir;
}

function makeFact(overrides = {}) {
  return {
    fact_id: 'acme-2026q4-rev-v1',
    entity_id: 'acme-corp',
    metric: 'revenue',
    value: '1300000000.00',
    currency: 'USD',
    accounting_basis: 'us-gaap',
    provenance_tier: 'primary_xbrl',
    period_end: '2026-12-31',
    filed_at: '2027-01-28',
    source: {
      url: 'https://example.invalid/acme-corp/filings/2026-q4-10k',
      title: 'ACME Corp FY 2026 Form 10-K',
      locator: 'us-gaap:Revenues (p. 42)',
    },
    ...overrides,
  };
}

function makeIrFact(overrides = {}) {
  return {
    fact_id: 'nordic-2026h2-rev',
    entity_id: 'nordic-ind',
    metric: 'revenue',
    value: '840000000.00',
    currency: 'EUR',
    accounting_basis: 'ifrs',
    provenance_tier: 'primary_ir_extracted',
    period_end: '2026-12-31',
    filed_at: '2027-02-10',
    source: {
      url: 'https://example.invalid/nordic-ind/reports/2026-annual',
      title: 'Nordic Industrial SA FY 2026 Annual Report',
      locator: 'Consolidated Income Statement, p. 14',
      verbatim_excerpt: 'H2 2026 group revenue totaled EUR 840.00 million under IFRS.',
    },
    ...overrides,
  };
}

function makeClaim(overrides = {}) {
  return {
    claim_id: 'acme-claim-2026-99',
    entity_id: 'acme-corp',
    recorded_at: '2026-12-15T12:00:00Z',
    source_type: 'secondary_commentary',
    source_url: 'https://example.invalid/press/acme-rumor',
    summary: 'Unverified trade commentary quarantined outside World Facts.',
    status: 'disputed',
    ...overrides,
  };
}

function snapshotDirFiles(rootDir) {
  const out = {};
  function walk(cur) {
    for (const name of fs.readdirSync(cur).sort()) {
      const full = path.join(cur, name);
      const rel = path.relative(rootDir, full).split(path.sep).join('/');
      const lst = fs.lstatSync(full);
      if (lst.isSymbolicLink()) {
        out[rel] = `symlink:${fs.readlinkSync(full)}`;
      } else if (lst.isDirectory()) {
        walk(full);
      } else {
        out[rel] = fs.readFileSync(full, 'utf8');
      }
    }
  }
  walk(rootDir);
  return out;
}

// --- Exports & Package Contract ---

test('package root (factvault) and subpath (factvault/ingest) export identical ingest API', async () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8'));
  assert.equal(pkg.exports['./ingest'], './src/ingest/index.mjs');

  for (const key of Object.keys(ingestSubpathApi)) {
    assert.equal(rootApi[key], ingestSubpathApi[key], `Missing or mismatched root export "${key}"`);
  }

  assert.equal(DEFAULT_ADAPTER_NAME, 'normalized-json');
  assert.deepEqual(listAdapters(), ['normalized-json']);
  assert.equal(getAdapter('normalized-json'), normalizedJsonAdapter);
  assert.equal(getAdapter('nonexistent'), null);
  assert.equal(getAdapter('toString'), null);
  assert.equal(BUILTIN_ADAPTERS['normalized-json'], normalizedJsonAdapter);
});

// --- Happy Paths & Post-Ingest Parity ---

test('ingestVault happy path ingests primary_xbrl, primary_ir_extracted, supersedes, and quarantines claims', (t) => {
  const vaultDir = createSeededEmptyFactsVault(t);

  const res = ingestVault(vaultDir, { fixturePath: SYNTHETIC_INGEST_FIXTURE });
  assert.equal(res.ok, true, res.message);
  assert.equal(res.adapter, 'normalized-json');
  assert.equal(res.summary.facts_ingested, 9);
  assert.equal(res.summary.facts_skipped, 0);
  assert.equal(res.summary.claims_quarantined, 2);
  assert.equal(res.summary.claims_skipped, 0);
  assert.equal(res.summary.files_written, 4);
  assert.deepEqual(res.files_written, [
    'world/claims/acme-corp.jsonl',
    'world/claims/nordic-ind.jsonl',
    'world/facts/acme-corp.jsonl',
    'world/facts/nordic-ind.jsonl',
  ]);

  // Verify lint passes immediately after ingest
  const lintRes = lintVault(vaultDir);
  assert.equal(lintRes.ok, true, JSON.stringify(lintRes.errors));
  assert.equal(lintRes.stats.facts, 9);
  assert.equal(lintRes.stats.claims, 2);

  // Verify check + render-lens parity with fixtures/vault
  const evalIngested = evaluateVaultChecks(vaultDir, { asOf: '2026-12-28' });
  assert.equal(evalIngested.ok, true, evalIngested.message);
  assert.equal(evalIngested.summary.PASS, 1);
  assert.equal(evalIngested.summary.BREACH, 1);
  assert.equal(evalIngested.summary.TAMPER_OR_UNAPPROVED, 0);

  const renderRes = renderLens(vaultDir);
  assert.equal(renderRes.ok, true, renderRes.message);
  assert.equal(renderRes.files_updated, 2);

  const lintAfterRender = lintVault(vaultDir);
  assert.equal(lintAfterRender.ok, true, JSON.stringify(lintAfterRender.errors));
});

test('ingestVault routes unified records array cleanly between world/facts/ and world/claims/', (t) => {
  const vaultDir = createSeededEmptyFactsVault(t);
  const fixtureDir = makeTempDir(t, 'factvault-m5-unified-');
  const fixtureFile = path.join(fixtureDir, 'unified.json');

  writeJson(fixtureFile, {
    schema_version: 1,
    adapter: 'normalized-json',
    records: [makeFact(), makeIrFact(), makeClaim()],
  });

  const res = ingestVault(vaultDir, { fixturePath: fixtureFile });
  assert.equal(res.ok, true, res.message);
  assert.equal(res.summary.facts_ingested, 2);
  assert.equal(res.summary.claims_quarantined, 1);

  const acmeFacts = fs.readFileSync(path.join(vaultDir, 'world/facts/acme-corp.jsonl'), 'utf8');
  const acmeClaims = fs.readFileSync(path.join(vaultDir, 'world/claims/acme-corp.jsonl'), 'utf8');
  assert.ok(acmeFacts.includes('acme-2026q4-rev-v1'));
  assert.ok(!acmeFacts.includes('acme-claim-2026-99'));
  assert.ok(acmeClaims.includes('acme-claim-2026-99'));
  assert.equal(lintVault(vaultDir).ok, true);
});

test('ingestVault supports programmatic custom adapters (object & function) and rejects invalid/async adapters', (t) => {
  const vaultDir = createSeededEmptyFactsVault(t);
  const fixtureDir = makeTempDir(t, 'factvault-m5-adapter-');
  const fixtureFile = path.join(fixtureDir, 'custom.txt');
  fs.writeFileSync(fixtureFile, 'ACME|revenue|1310000000.00|USD|us-gaap\n', 'utf8');

  // 1. Custom object adapter
  const pipeAdapter = {
    name: 'pipe-tsv-offline',
    parse(rawText, ctx) {
      assert.equal(ctx.adapterName, 'pipe-tsv-offline');
      const [code, metric, value, currency, basis] = rawText.trim().split('|');
      assert.equal(code, 'ACME');
      return {
        facts: [makeFact({ fact_id: 'acme-custom-1', metric, value, currency, accounting_basis: basis })],
        claims: [makeClaim({ claim_id: 'acme-custom-claim-1' })],
      };
    },
  };

  const res1 = ingestVault(vaultDir, { fixturePath: fixtureFile, adapter: pipeAdapter });
  assert.equal(res1.ok, true, res1.message);
  assert.equal(res1.adapter, 'pipe-tsv-offline');
  assert.equal(res1.summary.facts_ingested, 1);
  assert.equal(res1.summary.claims_quarantined, 1);
  assert.equal(lintVault(vaultDir).ok, true);

  // 2. Custom function adapter
  const fnAdapter = function customFnAdapter() {
    return {
      facts: [
        makeFact({
          fact_id: 'acme-custom-2',
          value: '1320000000.00',
          supersedes: 'acme-custom-1',
        }),
      ],
    };
  };
  const res2 = ingestVault(vaultDir, { fixturePath: fixtureFile, adapter: fnAdapter });
  assert.equal(res2.ok, true, res2.message);
  assert.equal(res2.adapter, 'customFnAdapter');
  assert.equal(res2.summary.facts_ingested, 1);
  assert.equal(lintVault(vaultDir).ok, true);

  // 3. Unknown named adapter
  const unknownRes = ingestVault(vaultDir, { fixturePath: fixtureFile, adapter: 'does-not-exist' });
  assert.equal(unknownRes.ok, false);
  assert.equal(unknownRes.code, 'UNKNOWN_ADAPTER');

  // 4. Async Promise adapter rejected fail-closed
  const asyncRes = ingestVault(vaultDir, {
    fixturePath: fixtureFile,
    adapter: { name: 'async-bad', parse: async () => ({ facts: [] }) },
  });
  assert.equal(asyncRes.ok, false);
  assert.equal(asyncRes.code, 'ASYNC_ADAPTER_NOT_SUPPORTED');

  // 5. Throwing adapter caught cleanly
  const throwRes = ingestVault(vaultDir, {
    fixturePath: fixtureFile,
    adapter: {
      name: 'boom',
      parse() {
        throw new Error('synthetic parser failure');
      },
    },
  });
  assert.equal(throwRes.ok, false);
  assert.equal(throwRes.code, 'ADAPTER_ERROR');

  // 6. Custom adapter attempting to smuggle JS Number or secret still fails closed
  const badNumRes = ingestVault(vaultDir, {
    fixturePath: fixtureFile,
    adapter: () => ({ facts: [makeFact({ fact_id: 'acme-num', value: 123.45 })] }),
  });
  assert.equal(badNumRes.ok, false);
  assert.equal(badNumRes.code, 'NUMBER_NOT_ALLOWED');

  const syntheticToken = 'gh' + 'p_' + 'a'.repeat(36);
  const badSecretRes = ingestVault(vaultDir, {
    fixturePath: fixtureFile,
    adapter: () => ({
      claims: [makeClaim({ claim_id: 'acme-sec', summary: `leaked ${syntheticToken}` })],
    }),
  });
  assert.equal(badSecretRes.ok, false);
  assert.equal(badSecretRes.code, 'SECRET_TOKEN_DETECTED');
});

// --- Idempotency, Deduplication & Conflict Detection ---

test('ingestVault is strictly idempotent on repeated runs (zero diff) even with different JSON key order', (t) => {
  const vaultDir = createSeededEmptyFactsVault(t);

  const first = ingestVault(vaultDir, { fixturePath: SYNTHETIC_INGEST_FIXTURE });
  assert.equal(first.ok, true);
  assert.equal(first.summary.files_written, 4);

  const beforeSecond = snapshotDirFiles(vaultDir);

  // Exact re-run produces zero diff and writes zero files
  const second = ingestVault(vaultDir, { fixturePath: SYNTHETIC_INGEST_FIXTURE });
  assert.equal(second.ok, true);
  assert.equal(second.summary.facts_ingested, 0);
  assert.equal(second.summary.facts_skipped, 9);
  assert.equal(second.summary.claims_quarantined, 0);
  assert.equal(second.summary.claims_skipped, 2);
  assert.equal(second.summary.files_written, 0);
  assert.deepEqual(second.files_written, []);
  assert.deepEqual(snapshotDirFiles(vaultDir), beforeSecond);

  // Reordered keys for identical fact & claim also skip idempotently
  const fixtureDir = makeTempDir(t, 'factvault-m5-reorder-');
  const reorderedFile = path.join(fixtureDir, 'reordered.json');
  const orig = JSON.parse(fs.readFileSync(SYNTHETIC_INGEST_FIXTURE, 'utf8'));
  const origFact = orig.facts[0];
  const reorderedFact = Object.fromEntries(Object.entries(origFact).reverse());
  const origClaim = orig.claims[0];
  const reorderedClaim = Object.fromEntries(Object.entries(origClaim).reverse());

  writeJson(reorderedFile, {
    facts: [reorderedFact, reorderedFact],
    claims: [reorderedClaim, reorderedClaim],
  });

  const third = ingestVault(vaultDir, { fixturePath: reorderedFile });
  assert.equal(third.ok, true, third.message);
  assert.equal(third.summary.facts_ingested, 0);
  assert.equal(third.summary.facts_skipped, 2);
  assert.equal(third.summary.claims_quarantined, 0);
  assert.equal(third.summary.claims_skipped, 2);
  assert.equal(third.summary.files_written, 0);
  assert.deepEqual(snapshotDirFiles(vaultDir), beforeSecond);
});

test('ingestVault fails closed with zero writes on conflicting fact_id / claim_id (in-vault and in-batch)', (t) => {
  const vaultDir = createSeededEmptyFactsVault(t);
  const fixtureDir = makeTempDir(t, 'factvault-m5-conflict-');

  // Seed initial batch
  const seed = ingestVault(vaultDir, { fixturePath: SYNTHETIC_INGEST_FIXTURE });
  assert.equal(seed.ok, true);
  const snapAfterSeed = snapshotDirFiles(vaultDir);

  // 1. In-vault conflicting fact_id (different value)
  const vaultConflictFact = path.join(fixtureDir, 'vault-conflict-fact.json');
  writeJson(vaultConflictFact, {
    facts: [
      makeFact({ fact_id: 'acme-fresh-ok', value: '999.00' }),
      makeFact({ fact_id: 'acme-2026q3-net-debt', metric: 'net_debt', value: '420000001.00' }),
    ],
  });
  const r1 = ingestVault(vaultDir, { fixturePath: vaultConflictFact });
  assert.equal(r1.ok, false);
  assert.equal(r1.code, 'CONFLICTING_FACT_ID');
  assert.deepEqual(snapshotDirFiles(vaultDir), snapAfterSeed);

  // 2. In-vault conflicting claim_id (different summary)
  const vaultConflictClaim = path.join(fixtureDir, 'vault-conflict-claim.json');
  writeJson(vaultConflictClaim, {
    claims: [
      makeClaim({ claim_id: 'acme-claim-2026-01', summary: 'Mutated summary content' }),
    ],
  });
  const r2 = ingestVault(vaultDir, { fixturePath: vaultConflictClaim });
  assert.equal(r2.ok, false);
  assert.equal(r2.code, 'CONFLICTING_CLAIM_ID');
  assert.deepEqual(snapshotDirFiles(vaultDir), snapAfterSeed);

  // 3. In-batch conflicting fact_id
  const batchConflictFact = path.join(fixtureDir, 'batch-conflict-fact.json');
  writeJson(batchConflictFact, {
    facts: [
      makeFact({ fact_id: 'acme-dup-batch', value: '100.00' }),
      makeFact({ fact_id: 'acme-dup-batch', value: '100.0' }),
    ],
  });
  const r3 = ingestVault(vaultDir, { fixturePath: batchConflictFact });
  assert.equal(r3.ok, false);
  assert.equal(r3.code, 'CONFLICTING_FACT_ID');
  assert.deepEqual(snapshotDirFiles(vaultDir), snapAfterSeed);

  // 4. In-batch conflicting claim_id
  const batchConflictClaim = path.join(fixtureDir, 'batch-conflict-claim.json');
  writeJson(batchConflictClaim, {
    claims: [
      makeClaim({ claim_id: 'acme-dup-claim', summary: 'Version A' }),
      makeClaim({ claim_id: 'acme-dup-claim', summary: 'Version B' }),
    ],
  });
  const r4 = ingestVault(vaultDir, { fixturePath: batchConflictClaim });
  assert.equal(r4.ok, false);
  assert.equal(r4.code, 'CONFLICTING_CLAIM_ID');
  assert.deepEqual(snapshotDirFiles(vaultDir), snapAfterSeed);
});

// --- Supersedes Validation ---

test('ingestVault validates supersedes chains (dangling, self-loop, order, fork, metric, entity)', (t) => {
  const vaultDir = createSeededEmptyFactsVault(t);
  const fixtureDir = makeTempDir(t, 'factvault-m5-supersedes-');

  const seed = ingestVault(vaultDir, { fixturePath: SYNTHETIC_INGEST_FIXTURE });
  assert.equal(seed.ok, true);
  const baseline = snapshotDirFiles(vaultDir);

  const cases = [
    {
      name: 'self-loop',
      facts: [makeFact({ fact_id: 'acme-self', supersedes: 'acme-self' })],
      code: 'SUPERSEDES_SELF_REF',
    },
    {
      name: 'dangling target',
      facts: [makeFact({ fact_id: 'acme-dangle', supersedes: 'acme-does-not-exist' })],
      code: 'SUPERSEDES_DANGLING_REF',
    },
    {
      name: 'forward order in batch',
      facts: [
        makeFact({ fact_id: 'acme-ord-v2', supersedes: 'acme-ord-v1', value: '200.00' }),
        makeFact({ fact_id: 'acme-ord-v1', value: '100.00' }),
      ],
      code: 'SUPERSEDES_ORDER_ERROR',
    },
    {
      name: 'cycle in batch',
      facts: [
        makeFact({ fact_id: 'acme-cyc-a', supersedes: 'acme-cyc-b' }),
        makeFact({ fact_id: 'acme-cyc-b', supersedes: 'acme-cyc-a' }),
      ],
      code: 'SUPERSEDES_CYCLE',
    },
    {
      name: 'fork against existing vault',
      facts: [
        makeFact({
          fact_id: 'acme-2026q3-rev-fork',
          metric: 'revenue',
          supersedes: 'acme-2026q3-rev-v1',
        }),
      ],
      code: 'SUPERSEDES_FORK',
    },
    {
      name: 'fork within same batch',
      facts: [
        makeFact({ fact_id: 'acme-base', value: '100.00' }),
        makeFact({ fact_id: 'acme-fork-1', supersedes: 'acme-base', value: '101.00' }),
        makeFact({ fact_id: 'acme-fork-2', supersedes: 'acme-base', value: '102.00' }),
      ],
      code: 'SUPERSEDES_FORK',
    },
    {
      name: 'cross-metric supersession',
      facts: [
        makeFact({
          fact_id: 'acme-metric-mismatch',
          metric: 'ebitda',
          supersedes: 'acme-2026q3-rev-v2',
        }),
      ],
      code: 'SUPERSEDES_METRIC_MISMATCH',
    },
    {
      name: 'cross-entity supersession',
      facts: [
        makeFact({
          fact_id: 'acme-entity-mismatch',
          metric: 'revenue',
          supersedes: 'nordic-2026h1-revenue',
        }),
      ],
      code: 'SUPERSEDES_ENTITY_MISMATCH',
    },
  ];

  for (const tc of cases) {
    const f = path.join(fixtureDir, `${tc.name.replaceAll(' ', '-')}.json`);
    writeJson(f, { facts: tc.facts });
    const res = ingestVault(vaultDir, { fixturePath: f });
    assert.equal(res.ok, false, `Expected "${tc.name}" to fail`);
    assert.equal(res.code, tc.code, `Expected "${tc.name}" -> ${tc.code}, got ${res.code}`);
    assert.deepEqual(snapshotDirFiles(vaultDir), baseline, `Atomic zero-write violated for ${tc.name}`);
  }

  // Valid restatement superseding existing vault fact succeeds
  const validSupersede = path.join(fixtureDir, 'valid-supersede.json');
  writeJson(validSupersede, {
    facts: [
      makeFact({
        fact_id: 'acme-2026q3-rev-v3',
        metric: 'revenue',
        value: '1255000000.00',
        period_end: '2026-09-30',
        filed_at: '2026-11-12',
        supersedes: 'acme-2026q3-rev-v2',
      }),
    ],
  });
  const okRes = ingestVault(vaultDir, { fixturePath: validSupersede });
  assert.equal(okRes.ok, true, okRes.message);
  assert.equal(lintVault(vaultDir).ok, true);
});

// --- Atomic Zero-Write & Quarantine Enforcement ---

test('ingestVault enforces strict quarantine, exact decimals, and atomic zero-write on any failing record', (t) => {
  const vaultDir = createSeededEmptyFactsVault(t);
  const fixtureDir = makeTempDir(t, 'factvault-m5-quarantine-');
  const before = snapshotDirFiles(vaultDir);

  const badBatches = [
    {
      name: 'secondary-news-fact',
      payload: {
        facts: [
          makeFact(),
          makeFact({
            fact_id: 'acme-bad-prov',
            provenance_tier: 'secondary_news',
          }),
        ],
      },
      expectedCode: 'DISALLOWED_PROVENANCE_TIER',
    },
    {
      name: 'mixed-fact-and-claim-id',
      payload: {
        records: [
          makeFact(),
          { ...makeFact({ fact_id: 'acme-mix-1' }), claim_id: 'acme-c1' },
        ],
      },
      expectedCode: 'MIXED_FACT_CLAIM_RECORD',
    },
    {
      name: 'mixed-fact-and-commentary',
      payload: {
        facts: [
          makeFact(),
          { ...makeFact({ fact_id: 'acme-mix-2' }), commentary: 'unverified rumor' },
        ],
      },
      expectedCode: 'MIXED_FACT_CLAIM_RECORD',
    },
    {
      name: 'claim-with-primary-provenance',
      payload: {
        claims: [{ ...makeClaim(), provenance_tier: 'primary_xbrl' }],
      },
      expectedCode: 'MIXED_FACT_CLAIM_RECORD',
    },
    {
      name: 'claim-with-primary-source-type',
      payload: {
        claims: [makeClaim({ source_type: 'primary_xbrl' })],
      },
      expectedCode: 'INVALID_CLAIM_SOURCE_TYPE',
    },
    {
      name: 'primary-ir-missing-locator',
      payload: {
        facts: [
          makeIrFact({
            source: {
              url: 'https://example.invalid/nordic-ind/report',
              title: 'Nordic Report',
              verbatim_excerpt: 'Revenue was EUR 840M.',
            },
          }),
        ],
      },
      expectedCode: 'MISSING_SOURCE_LOCATOR',
    },
    {
      name: 'primary-ir-missing-verbatim-excerpt',
      payload: {
        facts: [
          makeIrFact({
            source: {
              url: 'https://example.invalid/nordic-ind/report',
              title: 'Nordic Report',
              locator: 'p. 14',
            },
          }),
        ],
      },
      expectedCode: 'MISSING_VERBATIM_EXCERPT',
    },
    {
      name: 'unknown-entity',
      payload: {
        facts: [makeFact(), makeFact({ fact_id: 'ghost-1', entity_id: 'unknown-co' })],
      },
      expectedCode: 'UNKNOWN_ENTITY',
    },
    {
      name: 'js-number-value',
      payload: {
        facts: [makeFact(), makeFact({ fact_id: 'acme-num-val', value: 1250000000 })],
      },
      expectedCode: 'NUMBER_NOT_ALLOWED',
    },
    {
      name: 'ambiguous-record',
      payload: {
        records: [{ entity_id: 'acme-corp', note: 'neither fact nor claim' }],
      },
      expectedCode: 'AMBIGUOUS_RECORD',
    },
    {
      name: 'path-traversal-entity-id',
      payload: {
        facts: [makeFact({ entity_id: '../escape' })],
      },
      expectedCode: 'INVALID_ENTITY_ID',
    },
  ];

  for (const tc of badBatches) {
    const f = path.join(fixtureDir, `${tc.name}.json`);
    writeJson(f, tc.payload);
    const res = ingestVault(vaultDir, { fixturePath: f });
    assert.equal(res.ok, false, `Expected ${tc.name} to fail`);
    assert.equal(res.code, tc.expectedCode, `${tc.name}: expected ${tc.expectedCode}, got ${res.code}`);
    assert.deepEqual(snapshotDirFiles(vaultDir), before, `${tc.name}: must write ZERO files`);
  }
});

// --- URL, Symlink, Traversal, UTF-8, NUL, Prototype Pollution, EACCES, Privacy ---

test('ingestVault rejects URLs in --fixture (http, https, file, ftp, data)', (t) => {
  const vaultDir = createSeededEmptyFactsVault(t);
  const urls = [
    'http://example.invalid/facts.json',
    'https://example.invalid/facts.json',
    'file:///tmp/facts.json',
    'ftp://example.invalid/facts.json',
    'data:application/json,{"facts":[]}',
  ];

  for (const url of urls) {
    assert.equal(isForbiddenFixtureUrl(url), true);
    const res = ingestVault(vaultDir, { fixturePath: url });
    assert.equal(res.ok, false);
    assert.equal(res.code, 'URL_FIXTURE_NOT_ALLOWED');
  }

  // Also verify via CLI exit code 1
  const cliRes = runCli(['ingest', vaultDir, '--fixture', 'https://example.invalid/facts.json', '--json']);
  assert.equal(cliRes.status, 1);
  assert.equal(JSON.parse(cliRes.stdout).code, 'URL_FIXTURE_NOT_ALLOWED');
});

test('ingestVault rejects symlinks, traversal, invalid UTF-8 (0xFF), raw & escaped NULs, prototype keys, and privacy leaks', (t) => {
  const vaultDir = createSeededEmptyFactsVault(t);
  const workDir = makeTempDir(t, 'factvault-m5-sec-');
  const before = snapshotDirFiles(vaultDir);

  // 1. Path traversal in fixturePath
  const travRes = ingestVault(vaultDir, { fixturePath: '../fixtures/ingest/synthetic-batch.json' });
  assert.equal(travRes.ok, false);
  assert.equal(travRes.code, 'PATH_TRAVERSAL_NOT_ALLOWED');

  // 2. Symlink fixture file
  const realFixture = path.join(workDir, 'real.json');
  writeJson(realFixture, { facts: [makeFact()] });
  const symlinkFixture = path.join(workDir, 'link.json');
  fs.symlinkSync(realFixture, symlinkFixture);
  const symFixRes = ingestVault(vaultDir, { fixturePath: symlinkFixture });
  assert.equal(symFixRes.ok, false);
  assert.equal(symFixRes.code, 'SYMLINK_NOT_ALLOWED');

  // 3. Symlink parent directory for fixture
  const realSub = path.join(workDir, 'real-dir');
  fs.mkdirSync(realSub);
  writeJson(path.join(realSub, 'batch.json'), { facts: [makeFact()] });
  const linkSub = path.join(workDir, 'link-dir');
  fs.symlinkSync(realSub, linkSub);
  const symDirRes = ingestVault(vaultDir, { fixturePath: path.join(linkSub, 'batch.json') });
  assert.equal(symDirRes.ok, false);
  assert.equal(symDirRes.code, 'SYMLINK_NOT_ALLOWED');

  // 4. Raw 0x00 NUL byte in fixture
  const rawNulFile = path.join(workDir, 'raw-nul.json');
  fs.writeFileSync(rawNulFile, Buffer.concat([Buffer.from('{"facts":['), Buffer.from([0x00]), Buffer.from(']}')]));
  const rawNulRes = ingestVault(vaultDir, { fixturePath: rawNulFile });
  assert.equal(rawNulRes.ok, false);
  assert.equal(rawNulRes.code, 'NUL_BYTE_NOT_ALLOWED');

  // 5. Invalid UTF-8 (0xFF) in fixture
  const badUtf8File = path.join(workDir, 'bad-utf8.json');
  fs.writeFileSync(badUtf8File, Buffer.from([0x7b, 0xff, 0x7d]));
  const badUtf8Res = ingestVault(vaultDir, { fixturePath: badUtf8File });
  assert.equal(badUtf8Res.ok, false);
  assert.equal(badUtf8Res.code, 'INVALID_UTF8');

  // 6. Iterative JSON-escaped \u0000 NUL in nested string AND key
  const escapedNulValFile = path.join(workDir, 'escaped-nul-val.json');
  const validFactJson = JSON.stringify({ facts: [makeFact()] });
  fs.writeFileSync(
    escapedNulValFile,
    validFactJson.replace('ACME Corp FY 2026 Form 10-K', 'ACME\\u0000Corp'),
    'utf8'
  );
  const escNulRes = ingestVault(vaultDir, { fixturePath: escapedNulValFile });
  assert.equal(escNulRes.ok, false);
  assert.equal(escNulRes.code, 'NUL_BYTE_NOT_ALLOWED');

  const escapedNulKeyFile = path.join(workDir, 'escaped-nul-key.json');
  fs.writeFileSync(
    escapedNulKeyFile,
    '{"facts":[{"fact_id":"a","bad\\u0000key":"v"}]}',
    'utf8'
  );
  const escNulKeyRes = ingestVault(vaultDir, { fixturePath: escapedNulKeyFile });
  assert.equal(escNulKeyRes.ok, false);
  assert.equal(escNulKeyRes.code, 'NUL_BYTE_NOT_ALLOWED');

  // 7. Prototype-pollution keys (__proto__, constructor, prototype)
  for (const protoKey of ['__proto__', 'constructor', 'prototype']) {
    const protoFile = path.join(workDir, `proto-${protoKey}.json`);
    const raw = `{"facts":[${JSON.stringify(makeFact()).slice(0, -1)},"${protoKey}":{"polluted":true}}]}`;
    fs.writeFileSync(protoFile, raw, 'utf8');
    const protoRes = ingestVault(vaultDir, { fixturePath: protoFile });
    assert.equal(protoRes.ok, false, `Expected ${protoKey} to fail`);
    assert.equal(protoRes.code, 'FORBIDDEN_PROTOTYPE_KEY');
  }

  // 8. Privacy / secret / local-path / portfolio-marker rejection
  const syntheticGhToken = 'gh' + 'p_' + 'x'.repeat(36);
  const syntheticLocalPath = '/' + 'Users/' + 'alice/vault';
  const privacyCases = [
    { name: 'secret-token', summary: `Token ${syntheticGhToken}`, code: 'SECRET_TOKEN_DETECTED' },
    { name: 'local-path', summary: `Path ${syntheticLocalPath}`, code: 'LOCAL_PATH_LEAK' },
    { name: 'cost-basis', summary: 'Tracked cost_basis for position', code: 'PORTFOLIO_MARKER_DETECTED' },
    { name: 'tax-lot', summary: 'Adjusted tax_lot schedule', code: 'PORTFOLIO_MARKER_DETECTED' },
    { name: 'credential', summary: 'api_key: supersecretvalue123', code: 'CREDENTIAL_ASSIGNMENT_DETECTED' },
  ];
  for (const pc of privacyCases) {
    const pf = path.join(workDir, `privacy-${pc.name}.json`);
    writeJson(pf, { claims: [makeClaim({ summary: pc.summary })] });
    const pRes = ingestVault(vaultDir, { fixturePath: pf });
    assert.equal(pRes.ok, false, `Expected privacy case ${pc.name} to fail`);
    assert.equal(pRes.code, pc.code);
  }

  assert.deepEqual(snapshotDirFiles(vaultDir), before);
});

test('ingestVault rejects symlinked or corrupted vault targets and EACCES in preflight with zero writes', (t) => {
  const workDir = makeTempDir(t, 'factvault-m5-targets-');
  const outsideFile = path.join(workDir, 'outside.jsonl');
  fs.writeFileSync(outsideFile, '', 'utf8');

  const validFixture = path.join(workDir, 'valid.json');
  writeJson(validFixture, { facts: [makeFact(), makeIrFact()], claims: [makeClaim()] });

  // 1. Symlink in world/facts/acme-corp.jsonl
  {
    const v = createSeededEmptyFactsVault(t);
    fs.symlinkSync(outsideFile, path.join(v, 'world/facts/acme-corp.jsonl'));
    const res = ingestVault(v, { fixturePath: validFixture });
    assert.equal(res.ok, false);
    assert.equal(res.code, 'SYMLINK_ESCAPE');
    assert.equal(fs.existsSync(path.join(v, 'world/facts/nordic-ind.jsonl')), false);
  }

  // 2. Symlink in world/claims/acme-corp.jsonl
  {
    const v = createSeededEmptyFactsVault(t);
    fs.symlinkSync(outsideFile, path.join(v, 'world/claims/acme-corp.jsonl'));
    const res = ingestVault(v, { fixturePath: validFixture });
    assert.equal(res.ok, false);
    assert.equal(res.code, 'SYMLINK_ESCAPE');
    assert.equal(fs.existsSync(path.join(v, 'world/facts/acme-corp.jsonl')), false);
  }

  // 3. Symlink in world/entities/acme-corp.json
  {
    const v = createSeededEmptyFactsVault(t);
    fs.rmSync(path.join(v, 'world/entities/acme-corp.json'));
    fs.symlinkSync(path.join(FIXTURE_VAULT, 'world/entities/acme-corp.json'), path.join(v, 'world/entities/acme-corp.json'));
    const res = ingestVault(v, { fixturePath: validFixture });
    assert.equal(res.ok, false);
    assert.equal(res.code, 'SYMLINK_ESCAPE');
    assert.equal(fs.existsSync(path.join(v, 'world/facts/nordic-ind.jsonl')), false);
  }

  // 4. Corrupted existing target JSONL fails preflight before writing any other file
  {
    const v = createSeededEmptyFactsVault(t);
    fs.writeFileSync(path.join(v, 'world/facts/acme-corp.jsonl'), '{"broken": true\n', 'utf8');
    const res = ingestVault(v, { fixturePath: validFixture });
    assert.equal(res.ok, false);
    assert.equal(res.code, 'MALFORMED_JSONL');
    assert.equal(fs.existsSync(path.join(v, 'world/facts/nordic-ind.jsonl')), false);
  }

  // 5. EACCES tests (non-root POSIX only)
  if (process.platform !== 'win32' && typeof process.getuid === 'function' && process.getuid() !== 0) {
    // Unreadable fixture
    const v1 = createSeededEmptyFactsVault(t);
    const unreadableFix = path.join(workDir, 'unreadable.json');
    writeJson(unreadableFix, { facts: [makeFact()] });
    fs.chmodSync(unreadableFix, 0o000);
    const rUnreadable = ingestVault(v1, { fixturePath: unreadableFix });
    assert.equal(rUnreadable.ok, false);
    assert.equal(rUnreadable.code, 'IO_READ_ERROR');
    fs.chmodSync(unreadableFix, 0o644);

    // Read-only existing target file -> preflight rejects before writing any other entity file
    const v2 = createSeededEmptyFactsVault(t);
    const roTarget = path.join(v2, 'world/facts/acme-corp.jsonl');
    fs.writeFileSync(roTarget, '', 'utf8');
    fs.chmodSync(roTarget, 0o444);
    const rRo = ingestVault(v2, { fixturePath: validFixture });
    assert.equal(rRo.ok, false);
    assert.equal(rRo.code, 'IO_WRITE_ERROR');
    assert.equal(fs.existsSync(path.join(v2, 'world/facts/nordic-ind.jsonl')), false);
    fs.chmodSync(roTarget, 0o644);
  }
});

// --- CLI Flag Parity & >64KB Piped --json Drain ---

test('CLI ingest enforces strict flag parsing across text and --json modes', (t) => {
  const vaultDir = createSeededEmptyFactsVault(t);

  // --fixture followed by --json -> exit 1 + valid JSON
  const missingValJson = runCli(['ingest', vaultDir, '--fixture', '--json']);
  assert.equal(missingValJson.status, 1);
  assert.equal(JSON.parse(missingValJson.stdout).code, 'MISSING_OPTION_VALUE');

  // --fixture= -> exit 1 in text mode
  const emptyValText = runCli(['ingest', vaultDir, '--fixture=']);
  assert.equal(emptyValText.status, 1);
  assert.match(emptyValText.stderr, /--fixture/);

  // Omitted --fixture -> exit 1 in both text and --json modes
  const omittedText = runCli(['ingest', vaultDir]);
  assert.equal(omittedText.status, 1);
  assert.match(omittedText.stderr, /--fixture/);

  const omittedJson = runCli(['ingest', vaultDir, '--json']);
  assert.equal(omittedJson.status, 1);
  assert.equal(JSON.parse(omittedJson.stdout).code, 'MISSING_REQUIRED_OPTION');

  // --adapter --json -> exit 1
  const missingAdapterJson = runCli([
    'ingest',
    vaultDir,
    '--fixture',
    SYNTHETIC_INGEST_FIXTURE,
    '--adapter',
    '--json',
  ]);
  assert.equal(missingAdapterJson.status, 1);
  assert.equal(JSON.parse(missingAdapterJson.stdout).code, 'MISSING_OPTION_VALUE');

  // Missing <dir> -> exit 2
  const missingDir = runCli(['ingest', '--json']);
  assert.equal(missingDir.status, 2);
  assert.equal(JSON.parse(missingDir.stdout).code, 'USAGE_ERROR');

  // Unknown option -> exit 2
  const unknownFlag = runCli(['ingest', vaultDir, '--bogus', '--json']);
  assert.equal(unknownFlag.status, 2);
  assert.equal(JSON.parse(unknownFlag.stdout).code, 'USAGE_ERROR');

  // Happy CLI ingest text + JSON modes
  const okCli = runCli(['ingest', vaultDir, '--fixture', SYNTHETIC_INGEST_FIXTURE]);
  assert.equal(okCli.status, 0, okCli.stderr);
  assert.match(okCli.stdout, /factvault ingest: OK/);
  assert.match(okCli.stdout, /facts_ingested=9/);
  assert.match(okCli.stdout, /claims_quarantined=2/);

  const okCliJson = runCli(['ingest', vaultDir, '--fixture', SYNTHETIC_INGEST_FIXTURE, '--json']);
  assert.equal(okCliJson.status, 0, okCliJson.stderr);
  const parsed = JSON.parse(okCliJson.stdout);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.summary.facts_ingested, 0);
  assert.equal(parsed.summary.facts_skipped, 9);
  assert.equal(parsed.summary.files_written, 0);
});

test('CLI ingest --json drains >64KB piped stdout cleanly without truncation', (t) => {
  const vaultDir = createSeededEmptyFactsVault(t);
  const workDir = makeTempDir(t, 'factvault-m5-large-');
  const largeFixture = path.join(workDir, 'large-batch.json');

  const facts = [];
  for (let i = 0; i < 1600; i += 1) {
    facts.push(
      makeFact({
        fact_id: `acme-2026q4-synth-metric-record-${String(i).padStart(5, '0')}`,
        metric: `synthetic_metric_${String(i).padStart(5, '0')}`,
        value: `${1000 + i}.00`,
      })
    );
  }
  writeJson(largeFixture, { schema_version: 1, adapter: 'normalized-json', facts });

  const cli = runCli(['ingest', vaultDir, '--fixture', largeFixture, '--json']);
  assert.equal(cli.status, 0, cli.stderr);
  assert.ok(
    Buffer.byteLength(cli.stdout, 'utf8') > 65536,
    `Expected >64KB JSON output, got ${Buffer.byteLength(cli.stdout, 'utf8')} bytes`
  );
  const parsed = JSON.parse(cli.stdout);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.summary.facts_ingested, 1600);
});

// --- Self-Contained SVG Architecture Diagram & Audit Checklist Tests ---

test('docs/architecture.svg is crisp, valid XML/SVG, and strictly self-contained', () => {
  const svgPath = path.join(REPO_ROOT, 'docs', 'architecture.svg');
  assert.equal(fs.existsSync(svgPath), true, 'docs/architecture.svg must exist');
  const svg = fs.readFileSync(svgPath, 'utf8');
  assert.ok(svg.length > 500, 'docs/architecture.svg must be non-empty');

  assert.match(svg, /^<\?xml version="1\.0" encoding="UTF-8"\?>\s*<svg\b/);
  assert.match(svg, /xmlns="http:\/\/www\.w3\.org\/2000\/svg"/);
  assert.match(svg, /<\/svg>\s*$/);

  // Strip the single standard XML namespace URI before checking for zero external URLs
  const withoutStdXmlns = svg.replaceAll('xmlns="http://www.w3.org/2000/svg"', '');
  assert.doesNotMatch(withoutStdXmlns, /https?:\/\//i, 'SVG must contain zero external URLs');
  assert.doesNotMatch(svg, /<script\b/i, 'SVG must contain zero <script> tags');
  assert.doesNotMatch(svg, /<foreignObject\b/i, 'SVG must contain zero <foreignObject> tags');
  assert.doesNotMatch(svg, /<image\b/i, 'SVG must contain zero external <image> tags');
  assert.doesNotMatch(svg, /@import\b/i, 'SVG must not import external fonts or stylesheets');
  assert.doesNotMatch(svg, /\bon[a-z]+\s*=/i, 'SVG must contain zero inline event handlers');
  assert.doesNotMatch(svg, /\bjavascript:/i, 'SVG must contain zero javascript: URIs');

  // Verify all key architectural components appear
  for (const snippet of [
    'factvault ingest',
    'normalized-json',
    'world/facts/',
    'world/claims/',
    'checks/',
    'state/approvals.jsonl',
    'state/breach-reviews.jsonl',
    'spec_hash',
    'BigInt',
    'PASS',
    'BREACH',
    'STALE',
    'INCOMPLETE',
    'TAMPER_OR_UNAPPROVED',
    'cli:checks:start',
    '## Operator Notes',
  ]) {
    assert.ok(svg.includes(snippet), `Expected docs/architecture.svg to illustrate "${snippet}"`);
  }

  // README.md embeds the SVG and has prominent Non-Advice Disclaimer
  const readme = fs.readFileSync(path.join(REPO_ROOT, 'README.md'), 'utf8');
  assert.ok(
    readme.includes('![factvault architecture](docs/architecture.svg)'),
    'README.md must embed ![factvault architecture](docs/architecture.svg)'
  );
  assert.match(readme, /Non-Advice Disclaimer/);
  assert.match(readme, /not investment advice/i);
});

test('docs/v0.1.0-pre-public-audit.md exists, is clean of local paths, notes #9/#11, and keeps operator gates unchecked', () => {
  const auditPath = path.join(REPO_ROOT, 'docs', 'v0.1.0-pre-public-audit.md');
  assert.equal(fs.existsSync(auditPath), true, 'docs/v0.1.0-pre-public-audit.md must exist');
  const audit = fs.readFileSync(auditPath, 'utf8');
  assert.ok(audit.trim().length > 500, 'Audit checklist must be detailed and non-empty');

  // Zero local home paths
  const macHomeRe = new RegExp('(?<![A-Za-z0-9_])/' + 'Users/[A-Za-z0-9._-]+');
  const linuxHomeRe = new RegExp('(?<![A-Za-z0-9_])/' + 'home/[A-Za-z0-9._-]+');
  const winHomeRe = new RegExp('[A-Za-z]:\\\\' + 'Users\\\\[A-Za-z0-9._-]+');
  assert.doesNotMatch(audit, macHomeRe, 'Audit doc must not contain macOS local paths');
  assert.doesNotMatch(audit, linuxHomeRe, 'Audit doc must not contain Linux local paths');
  assert.doesNotMatch(audit, winHomeRe, 'Audit doc must not contain Windows local paths');

  // Follow-ups #9 and #11 documented as non-blocking
  assert.match(audit, /#9/);
  assert.match(audit, /#11/);
  assert.match(audit, /non-blocking/i);

  // Required audit areas covered
  for (const term of [
    'clean-room-guard',
    'acme-corp',
    'nordic-ind',
    'UrhG',
    'Apache-2.0',
    './ingest',
    'OPERATOR-ONLY',
  ]) {
    assert.ok(audit.includes(term), `Expected audit checklist to cover "${term}"`);
  }

  // Operator-only release gates MUST remain unchecked (- [ ])
  const operatorSectionIdx = audit.indexOf('## 8. OPERATOR-ONLY');
  assert.ok(operatorSectionIdx !== -1, 'Audit checklist must include ## 8. OPERATOR-ONLY section');
  const operatorSection = audit.slice(operatorSectionIdx);
  assert.doesNotMatch(
    operatorSection,
    /^\s*-\s*\[[xX]\]/m,
    'All OPERATOR-ONLY release gates must remain unchecked'
  );
  for (const gate of [/visibility/i, /v0\.1\.0/, /GitHub Release/i, /npm publish/i]) {
    assert.match(operatorSection, gate, `Expected operator gate matching ${gate}`);
  }
});

// --- Verbatim README.md 60-Second Synthetic Quickstart E2E ---

test('README.md 60-second synthetic quickstart runs verbatim end-to-end with ingest and leaves fixtures/vault clean', () => {
  const readme = fs.readFileSync(path.join(REPO_ROOT, 'README.md'), 'utf8');
  const sectionIdx = readme.indexOf('## 60-Second Synthetic Quickstart');
  assert.ok(sectionIdx !== -1, 'README.md must have 60-Second Synthetic Quickstart section');
  const rest = readme.slice(sectionIdx);
  const codeBlockMatch = /```sh\n([\s\S]*?)\n```/.exec(rest);
  assert.ok(codeBlockMatch, 'Quickstart must include a ```sh code block');

  const quickstartScript = codeBlockMatch[1];
  assert.ok(
    quickstartScript.includes('node bin/factvault.mjs ingest'),
    'Quickstart must execute factvault ingest'
  );

  const run = spawnSync('sh', ['-eu', '-c', quickstartScript], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
    maxBuffer: 4 * 1024 * 1024,
  });
  assert.equal(run.status, 0, `Quickstart failed:\nSTDOUT:\n${run.stdout}\nSTDERR:\n${run.stderr}`);
  assert.match(run.stdout, /factvault init: OK/);
  assert.match(run.stdout, /factvault ingest: OK/);
  assert.match(run.stdout, /factvault lint: PASS/);
  assert.match(run.stdout, /factvault check activate: OK/);
  assert.match(run.stdout, /factvault check: DONE/);
  assert.match(run.stdout, /PASS=1, BREACH=1, STALE=1/);
  assert.match(run.stdout, /factvault render-lens: OK/);
  assert.match(run.stdout, /factvault breach confirm: OK/);
  assert.match(run.stdout, /factvault breach dismiss: OK/);
  assert.match(run.stdout, /factvault breach clear: OK/);

  // fixtures/vault remains clean and passes lintVault
  const fixtureLint = lintVault(FIXTURE_VAULT);
  assert.equal(fixtureLint.ok, true, JSON.stringify(fixtureLint.errors));
});

// --- Round-1 Blind Review Regression Tests (B1-B4, B6) ---

function copyFixtureVault(t) {
  const vaultDir = makeTempDir(t, 'factvault-m5-fixcopy-');
  fs.cpSync(FIXTURE_VAULT, vaultDir, { recursive: true });
  return vaultDir;
}

test('B1: ENOSPC mid-batch rolls back existing JSONL via truncateSync and unlinks newly created targets; surfaces ROLLBACK_FAILED', (t) => {
  // 1a. Existing claims + facts files on a copy of fixtures/vault: ENOSPC on writeFileSync call 2 onward
  {
    const vaultDir = copyFixtureVault(t);
    const workDir = makeTempDir(t, 'factvault-m5-b1-');
    const fixtureFile = path.join(workDir, 'batch.json');
    writeJson(fixtureFile, {
      schema_version: 1,
      adapter: 'normalized-json',
      claims: [makeClaim({ claim_id: 'acme-claim-enospc-1' })],
      facts: [makeFact({ fact_id: 'acme-fact-enospc-1', metric: 'free_cash_flow', value: '95000000.00' })],
    });

    const claimsPath = path.join(vaultDir, 'world/claims/acme-corp.jsonl');
    const factsPath = path.join(vaultDir, 'world/facts/acme-corp.jsonl');
    const origClaimsBuf = fs.readFileSync(claimsPath);
    const origFactsBuf = fs.readFileSync(factsPath);

    const origWriteFileSync = fs.writeFileSync;
    let writeCalls = 0;
    fs.writeFileSync = function patchedWriteFileSync(...args) {
      writeCalls += 1;
      if (writeCalls >= 2) {
        const err = new Error('no space left on device');
        err.code = 'ENOSPC';
        throw err;
      }
      return origWriteFileSync.apply(this, args);
    };

    let res;
    try {
      res = ingestVault(vaultDir, { fixturePath: fixtureFile });
    } finally {
      fs.writeFileSync = origWriteFileSync;
    }

    assert.equal(res.ok, false);
    assert.equal(res.code, 'IO_WRITE_ERROR');
    assert.ok(Array.isArray(res.errors));
    assert.equal(res.errors.some((e) => e.code === 'IO_WRITE_ERROR'), true);
    assert.equal(res.errors.some((e) => e.code === 'ROLLBACK_FAILED'), false);
    assert.equal(Buffer.compare(fs.readFileSync(claimsPath), origClaimsBuf), 0);
    assert.equal(Buffer.compare(fs.readFileSync(factsPath), origFactsBuf), 0);
    assert.equal(lintVault(vaultDir).ok, true);
  }

  // 1b. Newly created target file is unlinked cleanly under ENOSPC on second file
  {
    const vaultDir = createSeededEmptyFactsVault(t);
    const workDir = makeTempDir(t, 'factvault-m5-b1-new-');
    const fixtureFile = path.join(workDir, 'batch-new.json');
    writeJson(fixtureFile, {
      claims: [makeClaim({ claim_id: 'acme-claim-new-enospc' })],
      facts: [makeFact({ fact_id: 'acme-fact-new-enospc' })],
    });

    const origWriteFileSync = fs.writeFileSync;
    let writeCalls = 0;
    fs.writeFileSync = function patchedWriteFileSync(...args) {
      writeCalls += 1;
      if (writeCalls >= 2) {
        const err = new Error('no space left on device');
        err.code = 'ENOSPC';
        throw err;
      }
      return origWriteFileSync.apply(this, args);
    };

    let res;
    try {
      res = ingestVault(vaultDir, { fixturePath: fixtureFile });
    } finally {
      fs.writeFileSync = origWriteFileSync;
    }

    assert.equal(res.ok, false);
    assert.equal(res.code, 'IO_WRITE_ERROR');
    assert.equal(fs.existsSync(path.join(vaultDir, 'world/claims/acme-corp.jsonl')), false);
    assert.equal(fs.existsSync(path.join(vaultDir, 'world/facts/acme-corp.jsonl')), false);
    assert.equal(lintVault(vaultDir).ok, true);
  }

  // 1c. Rollback failure itself is explicitly surfaced as ROLLBACK_FAILED alongside IO_WRITE_ERROR
  {
    const vaultDir = copyFixtureVault(t);
    const workDir = makeTempDir(t, 'factvault-m5-b1-rbfail-');
    const fixtureFile = path.join(workDir, 'batch-rbfail.json');
    writeJson(fixtureFile, {
      claims: [makeClaim({ claim_id: 'acme-claim-rbfail-1' })],
      facts: [makeFact({ fact_id: 'acme-fact-rbfail-1', metric: 'free_cash_flow', value: '95000000.00' })],
    });

    const origWriteFileSync = fs.writeFileSync;
    const origTruncateSync = fs.truncateSync;
    let writeCalls = 0;
    fs.writeFileSync = function patchedWriteFileSync(...args) {
      writeCalls += 1;
      if (writeCalls >= 2) {
        const err = new Error('no space left on device');
        err.code = 'ENOSPC';
        throw err;
      }
      return origWriteFileSync.apply(this, args);
    };
    fs.truncateSync = function patchedTruncateSync() {
      const err = new Error('synthetic rollback I/O failure');
      err.code = 'EIO';
      throw err;
    };

    let res;
    try {
      res = ingestVault(vaultDir, { fixturePath: fixtureFile });
    } finally {
      fs.writeFileSync = origWriteFileSync;
      fs.truncateSync = origTruncateSync;
    }

    assert.equal(res.ok, false);
    assert.equal(res.code, 'IO_WRITE_ERROR');
    assert.ok(Array.isArray(res.errors));
    assert.equal(res.errors.some((e) => e.code === 'IO_WRITE_ERROR'), true);
    assert.equal(
      res.errors.some((e) => e.code === 'ROLLBACK_FAILED' && e.path === 'world/claims/acme-corp.jsonl'),
      true,
      `Expected ROLLBACK_FAILED in errors, got ${JSON.stringify(res.errors)}`
    );
  }
});

test('B2: leading UTF-8 BOM (EF BB BF) is preserved byte-for-byte on append, idempotent re-run, and ENOSPC rollback', (t) => {
  const BOM = Buffer.from([0xef, 0xbb, 0xbf]);
  const vaultDir = copyFixtureVault(t);
  const workDir = makeTempDir(t, 'factvault-m5-b2-');

  const claimsPath = path.join(vaultDir, 'world/claims/acme-corp.jsonl');
  const factsPath = path.join(vaultDir, 'world/facts/acme-corp.jsonl');

  const bomClaimsOrig = Buffer.concat([BOM, fs.readFileSync(claimsPath)]);
  const bomFactsOrig = Buffer.concat([BOM, fs.readFileSync(factsPath)]);
  fs.writeFileSync(claimsPath, bomClaimsOrig);
  fs.writeFileSync(factsPath, bomFactsOrig);

  // Pre-ingest lint passes on BOM-prefixed ledgers
  assert.equal(lintVault(vaultDir).ok, true);

  const fixtureFile = path.join(workDir, 'bom-batch.json');
  writeJson(fixtureFile, {
    claims: [makeClaim({ claim_id: 'acme-claim-bom-1' })],
    facts: [makeFact({ fact_id: 'acme-fact-bom-1', metric: 'free_cash_flow', value: '88000000.00' })],
  });

  // 1. Transient ENOSPC rollback preserves BOM byte-for-byte
  const origWriteFileSync = fs.writeFileSync;
  let writeCalls = 0;
  fs.writeFileSync = function patchedWriteFileSync(...args) {
    writeCalls += 1;
    if (writeCalls >= 2) {
      const err = new Error('no space left on device');
      err.code = 'ENOSPC';
      throw err;
    }
    return origWriteFileSync.apply(this, args);
  };
  let failedRes;
  try {
    failedRes = ingestVault(vaultDir, { fixturePath: fixtureFile });
  } finally {
    fs.writeFileSync = origWriteFileSync;
  }
  assert.equal(failedRes.ok, false);
  assert.equal(Buffer.compare(fs.readFileSync(claimsPath), bomClaimsOrig), 0);
  assert.equal(Buffer.compare(fs.readFileSync(factsPath), bomFactsOrig), 0);

  // 2. Successful append preserves exact EF BB BF prefix and original bytes
  const okRes = ingestVault(vaultDir, { fixturePath: fixtureFile });
  assert.equal(okRes.ok, true, okRes.message);
  const afterClaims = fs.readFileSync(claimsPath);
  const afterFacts = fs.readFileSync(factsPath);
  assert.equal(Buffer.compare(afterClaims.subarray(0, 3), BOM), 0);
  assert.equal(Buffer.compare(afterFacts.subarray(0, 3), BOM), 0);
  assert.equal(Buffer.compare(afterClaims.subarray(0, bomClaimsOrig.length), bomClaimsOrig), 0);
  assert.equal(Buffer.compare(afterFacts.subarray(0, bomFactsOrig.length), bomFactsOrig), 0);
  assert.equal(lintVault(vaultDir).ok, true);

  // 3. Idempotent re-run writes zero files and preserves BOM byte-for-byte
  const rerunRes = ingestVault(vaultDir, { fixturePath: fixtureFile });
  assert.equal(rerunRes.ok, true);
  assert.equal(rerunRes.summary.files_written, 0);
  assert.equal(Buffer.compare(fs.readFileSync(claimsPath), afterClaims), 0);
  assert.equal(Buffer.compare(fs.readFileSync(factsPath), afterFacts), 0);
  assert.equal(lintVault(vaultDir).ok, true);
});

test('B3: custom adapter non-enumerable properties, undefined values, accessors, and symbols fail closed without throwing', (t) => {
  const vaultDir = createSeededEmptyFactsVault(t);
  const workDir = makeTempDir(t, 'factvault-m5-b3-');
  const dummyFixture = path.join(workDir, 'input.txt');
  fs.writeFileSync(dummyFixture, 'synthetic\n', 'utf8');
  const before = snapshotDirFiles(vaultDir);

  // Repro 1: non-enumerable `value` property
  const nonEnumRes = ingestVault(vaultDir, {
    fixturePath: dummyFixture,
    adapter: {
      name: 'non-enum-adapter',
      parse() {
        const f = makeFact({ fact_id: 'acme-nonenum-1' });
        delete f.value;
        Object.defineProperty(f, 'value', {
          value: '100.00',
          enumerable: false,
          configurable: true,
        });
        return { facts: [f] };
      },
    },
  });
  assert.equal(nonEnumRes.ok, false);
  assert.equal(nonEnumRes.code, 'NON_ENUMERABLE_PROPERTY_NOT_ALLOWED');
  assert.ok(Array.isArray(nonEnumRes.errors) && nonEnumRes.errors.length >= 1);

  // Repro 2: `supersedes: undefined` must NOT throw uncaught from canonicalJson
  const undefRes = ingestVault(vaultDir, {
    fixturePath: dummyFixture,
    adapter: {
      name: 'undef-adapter',
      parse() {
        return { facts: [{ ...makeFact({ fact_id: 'acme-undef-1' }), supersedes: undefined }] };
      },
    },
  });
  assert.equal(undefRes.ok, false);
  assert.equal(undefRes.code, 'UNDEFINED_VALUE_NOT_ALLOWED');
  assert.ok(Array.isArray(undefRes.errors) && undefRes.errors.length >= 1);

  // Accessor getter property
  const getterRes = ingestVault(vaultDir, {
    fixturePath: dummyFixture,
    adapter: {
      name: 'getter-adapter',
      parse() {
        const f = makeFact({ fact_id: 'acme-getter-1' });
        delete f.value;
        Object.defineProperty(f, 'value', {
          get() {
            return '100.00';
          },
          enumerable: true,
        });
        return { facts: [f] };
      },
    },
  });
  assert.equal(getterRes.ok, false);
  assert.equal(getterRes.code, 'ACCESSOR_PROPERTY_NOT_ALLOWED');

  // Symbol key
  const symRes = ingestVault(vaultDir, {
    fixturePath: dummyFixture,
    adapter: {
      name: 'sym-adapter',
      parse() {
        const f = makeFact({ fact_id: 'acme-sym-1' });
        f[Symbol('hidden')] = 'x';
        return { facts: [f] };
      },
    },
  });
  assert.equal(symRes.ok, false);
  assert.equal(symRes.code, 'SYMBOL_KEY_NOT_ALLOWED');

  // BigInt / function values
  const bigintRes = ingestVault(vaultDir, {
    fixturePath: dummyFixture,
    adapter: () => ({ facts: [makeFact({ fact_id: 'acme-bi-1', value: 100n })] }),
  });
  assert.equal(bigintRes.ok, false);
  assert.equal(bigintRes.code, 'UNSUPPORTED_VALUE_TYPE');

  assert.deepEqual(snapshotDirFiles(vaultDir), before);
  assert.equal(lintVault(vaultDir).ok, true);
});

test('B4: duplicate JSON keys (top-level, nested, and Unicode-escaped) are rejected fail-closed with zero writes', (t) => {
  const vaultDir = createSeededEmptyFactsVault(t);
  const workDir = makeTempDir(t, 'factvault-m5-b4-');
  const before = snapshotDirFiles(vaultDir);

  // 1. Top-level duplicate "facts" keys (exact B4 repro)
  const dupTopFile = path.join(workDir, 'dup-top.json');
  const f1 = JSON.stringify(makeFact({ fact_id: 'acme-dup-key-1', value: '1.00' }));
  const f2 = JSON.stringify(makeFact({ fact_id: 'acme-dup-key-1', value: '2.00' }));
  fs.writeFileSync(dupTopFile, `{"facts":[${f1}],"facts":[${f2}]}\n`, 'utf8');

  const rTop = ingestVault(vaultDir, { fixturePath: dupTopFile });
  assert.equal(rTop.ok, false);
  assert.equal(rTop.code, 'DUPLICATE_JSON_KEY');

  const cliTop = runCli(['ingest', vaultDir, '--fixture', dupTopFile, '--json']);
  assert.equal(cliTop.status, 1);
  assert.equal(JSON.parse(cliTop.stdout).code, 'DUPLICATE_JSON_KEY');

  // 2. Nested duplicate key ("value" twice in one fact object)
  const dupNestedFile = path.join(workDir, 'dup-nested.json');
  const rawNested = f1.replace('"value":"1.00"', '"value":"1.00","value":"2.00"');
  fs.writeFileSync(dupNestedFile, `{"facts":[${rawNested}]}\n`, 'utf8');

  const rNested = ingestVault(vaultDir, { fixturePath: dupNestedFile });
  assert.equal(rNested.ok, false);
  assert.equal(rNested.code, 'DUPLICATE_JSON_KEY');

  // 3. Unicode-escaped duplicate top-level & nested keys
  const dupUnicodeTop = path.join(workDir, 'dup-unicode-top.json');
  fs.writeFileSync(dupUnicodeTop, `{"facts":[${f1}],"\\u0066acts":[${f2}]}\n`, 'utf8');
  const rUniTop = ingestVault(vaultDir, { fixturePath: dupUnicodeTop });
  assert.equal(rUniTop.ok, false);
  assert.equal(rUniTop.code, 'DUPLICATE_JSON_KEY');

  const dupUnicodeNested = path.join(workDir, 'dup-unicode-nested.json');
  const rawUniNested = f1.replace('"value":"1.00"', '"value":"1.00","val\\u0075e":"2.00"');
  fs.writeFileSync(dupUnicodeNested, `{"facts":[${rawUniNested}]}\n`, 'utf8');
  const rUniNested = ingestVault(vaultDir, { fixturePath: dupUnicodeNested });
  assert.equal(rUniNested.ok, false);
  assert.equal(rUniNested.code, 'DUPLICATE_JSON_KEY');

  assert.deepEqual(snapshotDirFiles(vaultDir), before);

  // 4. Benign string containing JSON-like duplicate keys does NOT false-positive
  const benignFile = path.join(workDir, 'benign-string.json');
  writeJson(benignFile, {
    claims: [
      makeClaim({
        claim_id: 'acme-claim-json-str',
        summary: 'Quoted JSON snippet {"a":1,"a":2} inside a claim string is plain text.',
      }),
    ],
  });
  const rBenign = ingestVault(vaultDir, { fixturePath: benignFile });
  assert.equal(rBenign.ok, true, rBenign.message);
  assert.equal(lintVault(vaultDir).ok, true);
});

test('B6: docs/architecture.svg has zero CSS fill vs presentation attribute conflicts and visible central heading', () => {
  const svg = fs.readFileSync(path.join(REPO_ROOT, 'docs', 'architecture.svg'), 'utf8');

  const styleMatch = /<style>([\s\S]*?)<\/style>/.exec(svg);
  assert.ok(styleMatch, 'SVG must contain an inline <style> block');
  const styleText = styleMatch[1];

  // Collect all CSS classes that declare a `fill:` rule
  const classesWithFill = new Map();
  const ruleRe = /\.([a-zA-Z0-9_-]+)\s*\{([^}]*)\}/g;
  let ruleMatch;
  while ((ruleMatch = ruleRe.exec(styleText)) !== null) {
    const className = ruleMatch[1];
    const body = ruleMatch[2];
    const fillMatch = /\bfill\s*:\s*([^;]+);?/.exec(body);
    if (fillMatch) {
      classesWithFill.set(className, fillMatch[1].trim().toLowerCase());
    }
  }

  // Ensure .h2-light declares white fill and is used on the dark central vault banner
  assert.equal(classesWithFill.get('h2-light'), '#ffffff');
  assert.match(
    svg,
    new RegExp('<text\\b[^>]*class="[^"]*\\bh2-light\\b[^"]*"[^>]*>2\\. Split-Mutability Vault')
  );

  // Inspect EVERY <text ...> opening tag: no element may combine a fill-setting CSS class
  // with a conflicting presentation fill="..." attribute.
  const textTagRe = new RegExp('<text\\b([^>]*)>', 'g');
  const classAttrRe = new RegExp('\\bclass="([^"]*)"');
  const fillAttrRe = new RegExp('\\bfill="([^"]*)"');
  let textMatch;
  let textCount = 0;
  while ((textMatch = textTagRe.exec(svg)) !== null) {
    textCount += 1;
    const attrs = textMatch[1];
    const classAttr = classAttrRe.exec(attrs);
    const fillAttr = fillAttrRe.exec(attrs);
    if (!classAttr || !fillAttr) continue;
    const attrFill = fillAttr[1].trim().toLowerCase();
    for (const cls of classAttr[1].split(/\s+/).filter(Boolean)) {
      if (classesWithFill.has(cls)) {
        const cssFill = classesWithFill.get(cls);
        assert.equal(
          cssFill,
          attrFill,
          `SVG <text> class ".${cls}" sets fill:${cssFill}, overriding attribute fill="${attrFill}"`
        );
      }
    }
  }
  assert.ok(textCount > 30, 'Expected architecture.svg to contain diagram text labels');
});

test('B1.1: crypto.randomBytes failure on call 2 and unexpected mid-commit throws preserve all-or-nothing atomicity', (t) => {
  // 1. Exact B1.1 repro: crypto.randomBytes throws on call 2 -> precomputed before any write, zero disk mutations
  {
    const vaultDir = copyFixtureVault(t);
    const workDir = makeTempDir(t, 'factvault-m5-b11-rng-');
    const fixtureFile = path.join(workDir, 'batch.json');
    writeJson(fixtureFile, {
      schema_version: 1,
      adapter: 'normalized-json',
      claims: [makeClaim({ claim_id: 'acme-claim-b11-rng' })],
      facts: [makeFact({ fact_id: 'acme-fact-b11-rng', metric: 'free_cash_flow', value: '91000000.00' })],
    });

    const claimsDir = path.join(vaultDir, 'world/claims');
    const factsDir = path.join(vaultDir, 'world/facts');
    const claimsPath = path.join(claimsDir, 'acme-corp.jsonl');
    const factsPath = path.join(factsDir, 'acme-corp.jsonl');
    const origClaimsBuf = fs.readFileSync(claimsPath);
    const origFactsBuf = fs.readFileSync(factsPath);

    const origRandomBytes = crypto.randomBytes;
    let rngCalls = 0;
    crypto.randomBytes = function patchedRandomBytes(...args) {
      rngCalls += 1;
      if (rngCalls >= 2) {
        const err = new Error('synthetic entropy exhaustion');
        err.code = 'ERR_CRYPTO_OPERATION_FAILED';
        throw err;
      }
      return origRandomBytes.apply(this, args);
    };

    let res;
    try {
      res = ingestVault(vaultDir, { fixturePath: fixtureFile });
    } finally {
      crypto.randomBytes = origRandomBytes;
    }

    assert.equal(res.ok, false);
    assert.equal(res.code, 'IO_WRITE_ERROR');
    assert.ok(Array.isArray(res.errors) && res.errors.length >= 1);
    assert.equal(Buffer.compare(fs.readFileSync(claimsPath), origClaimsBuf), 0);
    assert.equal(Buffer.compare(fs.readFileSync(factsPath), origFactsBuf), 0);
    assert.deepEqual(
      fs.readdirSync(claimsDir).filter((n) => n.endsWith('.tmp')),
      []
    );
    assert.deepEqual(
      fs.readdirSync(factsDir).filter((n) => n.endsWith('.tmp')),
      []
    );
    assert.equal(lintVault(vaultDir).ok, true);
  }

  // 2. Mid-commit throw on entry 2 (after entry 1 already committed) rolls back entry 1 cleanly
  {
    const vaultDir = copyFixtureVault(t);
    const workDir = makeTempDir(t, 'factvault-m5-b11-commit-');
    const fixtureFile = path.join(workDir, 'batch-commit.json');
    writeJson(fixtureFile, {
      schema_version: 1,
      adapter: 'normalized-json',
      claims: [makeClaim({ claim_id: 'acme-claim-b11-commit' })],
      facts: [makeFact({ fact_id: 'acme-fact-b11-commit', metric: 'free_cash_flow', value: '92000000.00' })],
    });

    const claimsDir = path.join(vaultDir, 'world/claims');
    const factsDir = path.join(vaultDir, 'world/facts');
    const claimsPath = path.join(claimsDir, 'acme-corp.jsonl');
    const factsPath = path.join(factsDir, 'acme-corp.jsonl');
    const origClaimsBuf = fs.readFileSync(claimsPath);
    const origFactsBuf = fs.readFileSync(factsPath);

    const origRenameSync = fs.renameSync;
    let renameCalls = 0;
    fs.renameSync = function patchedRenameSync(...args) {
      renameCalls += 1;
      if (renameCalls >= 2) {
        const err = new Error('synthetic mid-commit rename failure');
        err.code = 'EIO';
        throw err;
      }
      return origRenameSync.apply(this, args);
    };

    let res;
    try {
      res = ingestVault(vaultDir, { fixturePath: fixtureFile });
    } finally {
      fs.renameSync = origRenameSync;
    }

    assert.equal(res.ok, false);
    assert.equal(res.code, 'IO_WRITE_ERROR');
    assert.equal(res.errors.some((e) => e.code === 'ROLLBACK_FAILED'), false);
    assert.equal(Buffer.compare(fs.readFileSync(claimsPath), origClaimsBuf), 0);
    assert.equal(Buffer.compare(fs.readFileSync(factsPath), origFactsBuf), 0);
    assert.deepEqual(
      fs.readdirSync(claimsDir).filter((n) => n.endsWith('.tmp')),
      []
    );
    assert.deepEqual(
      fs.readdirSync(factsDir).filter((n) => n.endsWith('.tmp')),
      []
    );
    assert.equal(lintVault(vaultDir).ok, true);
  }
});
