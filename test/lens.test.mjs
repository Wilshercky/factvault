import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  activateCheck,
  evaluateVaultChecks,
  recordBreachReview,
} from '../src/check/index.mjs';
import {
  CHECK_STATE_NOT_EVALUATED,
  parseLensMarkers,
  renderEntityChecksBlock,
  renderLens,
  sanitizeMarkdownCell,
  spliceFencedChecksBlock,
} from '../src/lens/index.mjs';
import {
  CHECKS_MARKER_END,
  CHECKS_MARKER_START,
  OPERATOR_NOTES_HEADING,
  lintVault,
} from '../src/vault/index.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const FIXTURE_VAULT = path.join(REPO_ROOT, 'fixtures', 'vault');
const CLI_PATH = path.join(REPO_ROOT, 'bin', 'factvault.mjs');

function makeTempDir(t, prefix = 'factvault-m4-') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  t.after(() => {
    fs.rmSync(dir, { recursive: true, force: true });
  });
  return dir;
}

function copyFixtureVault(t, prefix = 'factvault-m4-copy-') {
  const dest = makeTempDir(t, prefix);
  fs.cpSync(FIXTURE_VAULT, dest, { recursive: true });
  const baseline = lintVault(dest);
  assert.equal(
    baseline.ok,
    true,
    `Copied fixture vault must lint cleanly: ${JSON.stringify(baseline.errors)}`
  );
  return dest;
}

function initGitVault(t) {
  const vault = copyFixtureVault(t, 'factvault-m4-git-');
  const gitEnv = {
    ...process.env,
    GIT_AUTHOR_NAME: 'Synthetic Tester',
    GIT_AUTHOR_EMAIL: 'synthetic@example.invalid',
    GIT_COMMITTER_NAME: 'Synthetic Tester',
    GIT_COMMITTER_EMAIL: 'synthetic@example.invalid',
  };
  const runGit = (args) =>
    spawnSync('git', ['-C', vault, ...args], { encoding: 'utf8', env: gitEnv });

  assert.equal(runGit(['init']).status, 0);
  assert.equal(runGit(['add', '.']).status, 0);
  assert.equal(runGit(['commit', '-m', 'Initial synthetic vault']).status, 0);
  return { vault, runGit };
}

function runCli(args, extraOpts = {}) {
  return spawnSync(process.execPath, [CLI_PATH, ...args], {
    encoding: 'utf8',
    maxBuffer: 8 * 1024 * 1024,
    ...extraOpts,
  });
}

function readJson(filePath) {
  return JSON.parse(fs.readFileSync(filePath, 'utf8'));
}

function writeJson(filePath, value) {
  fs.writeFileSync(filePath, `${JSON.stringify(value, null, 2)}\n`, 'utf8');
}

function extractOutsideMarkers(content) {
  const parsed = parseLensMarkers(content);
  assert.equal(parsed.ok, true, parsed.message);
  return {
    before: content.slice(0, parsed.startEndOffset),
    inside: content.slice(parsed.startEndOffset, parsed.endOffset),
    after: content.slice(parsed.endOffset),
  };
}

// --- Exports & Pure Helper Hygiene ---

test('package root (factvault) and subpath (factvault/lens) export identical M4 API', async () => {
  const pkgRoot = await import('factvault');
  const pkgLens = await import('factvault/lens');

  for (const name of [
    'CHECK_STATE_NOT_EVALUATED',
    'parseLensMarkers',
    'renderEntityChecksBlock',
    'renderLens',
    'sanitizeMarkdownCell',
    'spliceFencedChecksBlock',
  ]) {
    assert.equal(pkgRoot[name], pkgLens[name], `Export mismatch for ${name}`);
  }
  assert.equal(CHECK_STATE_NOT_EVALUATED, 'NOT_EVALUATED');
  assert.equal(typeof renderEntityChecksBlock, 'function');
});

test('bin/factvault.mjs has zero process.exit calls', () => {
  const cliSource = fs.readFileSync(CLI_PATH, 'utf8');
  assert.equal(/\bprocess\.exit\s*\(/.test(cliSource), false);
});

// --- Byte-for-Byte Preservation & Idempotency ---

test('renderLens preserves frontmatter, [[wikilinks]], ## Operator Notes, LF & CRLF byte-for-byte and is idempotent', (t) => {
  const vault = copyFixtureVault(t);
  const evalRes = evaluateVaultChecks(vault, { asOf: '2026-12-28' });
  assert.equal(evalRes.ok, true);

  // Customize acme-corp.md with frontmatter, wikilinks, fenced code block showing fake markers, LF endings, no trailing newline
  const acmePath = path.join(vault, 'lens/entities/acme-corp.md');
  const acmeOriginal = [
    '---',
    'entity: acme-corp',
    'tags: [synthetic, industrial]',
    '---',
    '',
    '# ACME Corp',
    '',
    'Peer link: [[nordic-ind]] and [[sector-industrial|Industrials]].',
    '',
    'Example documentation fence (must be ignored by marker parser):',
    '```markdown',
    CHECKS_MARKER_START,
    OPERATOR_NOTES_HEADING,
    CHECKS_MARKER_END,
    '```',
    '',
    '## Decimal Checks',
    '',
    CHECKS_MARKER_START,
    'stale placeholder line',
    CHECKS_MARKER_END,
    '',
    OPERATOR_NOTES_HEADING,
    '',
    '- Human thesis note with exact spacing   and unicode: — € µ.',
    '- Keep [[nordic-ind]] comparison separate.',
  ].join('\n'); // deliberately no trailing newline
  fs.writeFileSync(acmePath, acmeOriginal, 'utf8');

  // Customize nordic-ind.md with CRLF line endings everywhere + frontmatter + wikilinks
  const nordicPath = path.join(vault, 'lens/entities/nordic-ind.md');
  const nordicOriginal =
    [
      '---',
      'entity: nordic-ind',
      'cadence: semi-annual',
      '---',
      '',
      '# Nordic Industrial SA',
      '',
      'Peer link: [[acme-corp]].',
      '',
      '## Decimal Checks',
      '',
      CHECKS_MARKER_START,
      '| old |',
      CHECKS_MARKER_END,
      '',
      OPERATOR_NOTES_HEADING,
      '',
      '- Human CRLF note line 1.',
      '- Human CRLF note line 2 referencing [[acme-corp]].',
    ].join('\r\n') + '\r\n';
  fs.writeFileSync(nordicPath, nordicOriginal, 'utf8');

  assert.equal(lintVault(vault).ok, true);

  const first = renderLens(vault);
  assert.equal(first.ok, true, first.message);
  assert.equal(first.files_scanned, 2);
  assert.equal(first.files_updated, 2);
  assert.equal(first.files_unchanged, 0);

  const acmeAfter1 = fs.readFileSync(acmePath, 'utf8');
  const nordicAfter1 = fs.readFileSync(nordicPath, 'utf8');

  // Verify byte-for-byte preservation outside markers for LF file (including no trailing newline)
  const acmeBeforeParts = extractOutsideMarkers(acmeOriginal);
  const acmeAfterParts = extractOutsideMarkers(acmeAfter1);
  assert.equal(acmeAfterParts.before, acmeBeforeParts.before);
  assert.equal(acmeAfterParts.after, acmeBeforeParts.after);
  assert.equal(acmeAfter1.includes('\r\n'), false, 'LF file must remain pure LF');
  assert.equal(acmeAfter1.endsWith('\n'), false, 'Absence of trailing newline must be preserved');

  // Verify byte-for-byte preservation outside markers for CRLF file AND CRLF inside block
  const nordicBeforeParts = extractOutsideMarkers(nordicOriginal);
  const nordicAfterParts = extractOutsideMarkers(nordicAfter1);
  assert.equal(nordicAfterParts.before, nordicBeforeParts.before);
  assert.equal(nordicAfterParts.after, nordicBeforeParts.after);
  assert.equal(
    nordicAfter1.replace(/\r\n/g, '').includes('\n'),
    false,
    'CRLF file must remain pure CRLF inside and outside rendered block'
  );

  // Lint MUST pass immediately after render-lens
  const lintAfter = lintVault(vault);
  assert.equal(lintAfter.ok, true, JSON.stringify(lintAfter.errors));

  // Idempotency: second run writes zero files and preserves exact bytes & mtime
  const acmeStat1 = fs.statSync(acmePath);
  const nordicStat1 = fs.statSync(nordicPath);
  const second = renderLens(vault);
  assert.equal(second.ok, true);
  assert.equal(second.files_updated, 0);
  assert.equal(second.files_unchanged, 2);
  assert.equal(fs.readFileSync(acmePath, 'utf8'), acmeAfter1);
  assert.equal(fs.readFileSync(nordicPath, 'utf8'), nordicAfter1);
  assert.equal(fs.statSync(acmePath).mtimeMs, acmeStat1.mtimeMs);
  assert.equal(fs.statSync(nordicPath).mtimeMs, nordicStat1.mtimeMs);
});

// --- Fail-Closed Marker & Structural Guards + Atomic Zero-Write ---

test('renderLens fails closed on broken markers / Operator Notes and performs atomic zero-write across all N lens files', (t) => {
  const brokenCases = [
    {
      name: 'missing start marker',
      code: 'MISSING_CHECKS_START_MARKER',
      content: `# Nordic\n\n${CHECKS_MARKER_END}\n\n${OPERATOR_NOTES_HEADING}\n\n- Note\n`,
    },
    {
      name: 'missing end marker',
      code: 'MISSING_CHECKS_END_MARKER',
      content: `# Nordic\n\n${CHECKS_MARKER_START}\n\n${OPERATOR_NOTES_HEADING}\n\n- Note\n`,
    },
    {
      name: 'duplicate start marker',
      code: 'DUPLICATE_CHECKS_START_MARKER',
      content: `# Nordic\n\n${CHECKS_MARKER_START}\n${CHECKS_MARKER_START}\n${CHECKS_MARKER_END}\n\n${OPERATOR_NOTES_HEADING}\n\n- Note\n`,
    },
    {
      name: 'duplicate end marker',
      code: 'DUPLICATE_CHECKS_END_MARKER',
      content: `# Nordic\n\n${CHECKS_MARKER_START}\n${CHECKS_MARKER_END}\n${CHECKS_MARKER_END}\n\n${OPERATOR_NOTES_HEADING}\n\n- Note\n`,
    },
    {
      name: 'reversed markers',
      code: 'REVERSED_CHECKS_MARKERS',
      content: `# Nordic\n\n${CHECKS_MARKER_END}\n${CHECKS_MARKER_START}\n\n${OPERATOR_NOTES_HEADING}\n\n- Note\n`,
    },
    {
      name: 'missing Operator Notes',
      code: 'MISSING_OPERATOR_NOTES',
      content: `# Nordic\n\n${CHECKS_MARKER_START}\n| x |\n${CHECKS_MARKER_END}\n`,
    },
    {
      name: 'duplicate Operator Notes',
      code: 'DUPLICATE_OPERATOR_NOTES',
      content: `# Nordic\n\n${CHECKS_MARKER_START}\n${CHECKS_MARKER_END}\n\n${OPERATOR_NOTES_HEADING}\n\n${OPERATOR_NOTES_HEADING}\n`,
    },
    {
      name: 'Operator Notes inside fenced block',
      code: 'OPERATOR_NOTES_INSIDE_CHECKS_BLOCK',
      content: `# Nordic\n\n${CHECKS_MARKER_START}\n${OPERATOR_NOTES_HEADING}\n${CHECKS_MARKER_END}\n`,
    },
  ];

  for (const tc of brokenCases) {
    const vault = copyFixtureVault(t);
    const acmePath = path.join(vault, 'lens/entities/acme-corp.md');
    const nordicPath = path.join(vault, 'lens/entities/nordic-ind.md');
    const acmeBefore = fs.readFileSync(acmePath, 'utf8');

    // Break only nordic-ind.md (2nd of 2 files); acme-corp.md is valid and would otherwise be updated
    fs.writeFileSync(nordicPath, tc.content, 'utf8');

    const res = renderLens(vault);
    assert.equal(res.ok, false, `Expected failure for: ${tc.name}`);
    assert.equal(res.code, tc.code, `Wrong code for ${tc.name}: ${res.code} (${res.message})`);

    // Atomic zero-write: acme-corp.md MUST NOT have been modified
    assert.equal(
      fs.readFileSync(acmePath, 'utf8'),
      acmeBefore,
      `Atomic zero-write violated for ${tc.name}`
    );

    // CLI also returns exit 1 with structured JSON
    const cli = runCli(['render-lens', vault, '--json']);
    assert.equal(cli.status, 1, `Expected CLI exit 1 for ${tc.name}`);
    const parsed = JSON.parse(cli.stdout);
    assert.equal(parsed.ok, false);
    assert.equal(parsed.code, tc.code);
    assert.equal(fs.readFileSync(acmePath, 'utf8'), acmeBefore);
  }
});

// --- Fail-Closed Symlinks, UTF-8 / NUL, Corrupt JSON/JSONL, EACCES, Dirty Git ---

test('renderLens fails closed on symlink escapes across lens/entities/*, world/*, checks/*, and state/*', (t) => {
  const outsideDir = makeTempDir(t, 'factvault-m4-outside-');
  const outsideFile = path.join(outsideDir, 'outside.md');
  fs.writeFileSync(
    outsideFile,
    `# Outside\n\n${CHECKS_MARKER_START}\n${CHECKS_MARKER_END}\n\n${OPERATOR_NOTES_HEADING}\n`,
    'utf8'
  );

  // 1. Symlink escape on lens/entities/nordic-ind.md -> outside vault
  const vLensEscape = copyFixtureVault(t);
  const acmeBefore1 = fs.readFileSync(path.join(vLensEscape, 'lens/entities/acme-corp.md'), 'utf8');
  fs.rmSync(path.join(vLensEscape, 'lens/entities/nordic-ind.md'));
  fs.symlinkSync(outsideFile, path.join(vLensEscape, 'lens/entities/nordic-ind.md'));
  const res1 = renderLens(vLensEscape);
  assert.equal(res1.ok, false);
  assert.equal(res1.code, 'SYMLINK_ESCAPE');
  assert.equal(fs.readFileSync(path.join(vLensEscape, 'lens/entities/acme-corp.md'), 'utf8'), acmeBefore1);

  // 2. Symlink inside vault: world/facts/acme-corp.jsonl -> ../claims/acme-corp.jsonl (quarantine bypass attempt)
  const vFactClaim = copyFixtureVault(t);
  const acmeBefore2 = fs.readFileSync(path.join(vFactClaim, 'lens/entities/acme-corp.md'), 'utf8');
  fs.rmSync(path.join(vFactClaim, 'world/facts/acme-corp.jsonl'));
  fs.symlinkSync('../claims/acme-corp.jsonl', path.join(vFactClaim, 'world/facts/acme-corp.jsonl'));
  const res2 = renderLens(vFactClaim);
  assert.equal(res2.ok, false);
  assert.equal(res2.code, 'SYMLINK_NOT_ALLOWED');
  assert.equal(fs.readFileSync(path.join(vFactClaim, 'lens/entities/acme-corp.md'), 'utf8'), acmeBefore2);

  // 3. Symlink on checks/acme-corp.checks.json
  const vChecksSym = copyFixtureVault(t);
  fs.rmSync(path.join(vChecksSym, 'checks/acme-corp.checks.json'));
  fs.symlinkSync(outsideFile, path.join(vChecksSym, 'checks/acme-corp.checks.json'));
  const res3 = renderLens(vChecksSym);
  assert.equal(res3.ok, false);
  assert.equal(res3.code, 'SYMLINK_ESCAPE');

  // 4. Symlink on state/last-run.json
  const vStateSym = copyFixtureVault(t);
  fs.rmSync(path.join(vStateSym, 'state/last-run.json'));
  fs.symlinkSync(outsideFile, path.join(vStateSym, 'state/last-run.json'));
  const res4 = renderLens(vStateSym);
  assert.equal(res4.ok, false);
  assert.equal(res4.code, 'SYMLINK_ESCAPE');

  // 5. Symlink on world/entities/acme-corp.json
  const vEntSym = copyFixtureVault(t);
  fs.rmSync(path.join(vEntSym, 'world/entities/acme-corp.json'));
  fs.symlinkSync(outsideFile, path.join(vEntSym, 'world/entities/acme-corp.json'));
  const res5 = renderLens(vEntSym);
  assert.equal(res5.ok, false);
  assert.equal(res5.code, 'SYMLINK_ESCAPE');
});

test('renderLens fails closed on invalid UTF-8 (0xFF), NUL bytes, and corrupt JSON/JSONL with zero writes', (t) => {
  // Invalid UTF-8 0xFF in lens file
  const vBadUtf8 = copyFixtureVault(t);
  const acmeBefore1 = fs.readFileSync(path.join(vBadUtf8, 'lens/entities/acme-corp.md'), 'utf8');
  const nordicBytes = fs.readFileSync(path.join(vBadUtf8, 'lens/entities/nordic-ind.md'));
  fs.writeFileSync(
    path.join(vBadUtf8, 'lens/entities/nordic-ind.md'),
    Buffer.concat([nordicBytes, Buffer.from([0xff, 0x0a])])
  );
  const resUtf8 = renderLens(vBadUtf8);
  assert.equal(resUtf8.ok, false);
  assert.equal(resUtf8.code, 'INVALID_UTF8');
  assert.equal(fs.readFileSync(path.join(vBadUtf8, 'lens/entities/acme-corp.md'), 'utf8'), acmeBefore1);

  // NUL byte in lens file
  const vNul = copyFixtureVault(t);
  fs.writeFileSync(
    path.join(vNul, 'lens/entities/nordic-ind.md'),
    Buffer.concat([nordicBytes, Buffer.from([0x00])])
  );
  const resNul = renderLens(vNul);
  assert.equal(resNul.ok, false);
  assert.equal(resNul.code, 'INVALID_UTF8');

  // Corrupt state/last-run.json
  const vCorruptLastRun = copyFixtureVault(t);
  fs.writeFileSync(path.join(vCorruptLastRun, 'state/last-run.json'), '{broken json', 'utf8');
  const resLastRun = renderLens(vCorruptLastRun);
  assert.equal(resLastRun.ok, false);
  assert.equal(resLastRun.code, 'MALFORMED_JSON');

  // Corrupt IEEE-754 number inside state/last-run.json evaluated_value
  const vFloatLastRun = copyFixtureVault(t);
  writeJson(path.join(vFloatLastRun, 'state/last-run.json'), {
    schema_version: 1,
    ran_at: '2026-12-28T00:00:00Z',
    results: [
      {
        check_id: 'acme-net-debt-ratio',
        entity_id: 'acme-corp',
        state: 'PASS',
        spec_hash: 'ae5a1dbe2eb58291764793cfa39d37f81553e4b9ab09b121d7ca45781fd22eab',
        evaluated_value: 2.0,
      },
    ],
  });
  const resFloat = renderLens(vFloatLastRun);
  assert.equal(resFloat.ok, false);
  assert.equal(resFloat.code, 'NUMBER_NOT_ALLOWED');

  // Corrupt state/breach-reviews.jsonl
  const vCorruptReviews = copyFixtureVault(t);
  fs.appendFileSync(path.join(vCorruptReviews, 'state/breach-reviews.jsonl'), '{bad jsonl\n', 'utf8');
  const resReviews = renderLens(vCorruptReviews);
  assert.equal(resReviews.ok, false);
  assert.equal(resReviews.code, 'MALFORMED_JSONL');

  // Corrupt world/facts/acme-corp.jsonl (0xFF)
  const vCorruptFacts = copyFixtureVault(t);
  fs.writeFileSync(
    path.join(vCorruptFacts, 'world/facts/acme-corp.jsonl'),
    Buffer.from([0xff, 0x0a])
  );
  const resFacts = renderLens(vCorruptFacts);
  assert.equal(resFacts.ok, false);
  assert.equal(resFacts.code, 'INVALID_UTF8');
});

test('renderLens fails closed on unreadable and unwritable (EACCES) lens files with atomic zero-write', (t) => {
  if (typeof process.getuid === 'function' && process.getuid() === 0) {
    return;
  }

  // Unreadable (0o000) nordic-ind.md -> zero writes to acme-corp.md
  const vUnreadable = copyFixtureVault(t);
  const acmePath1 = path.join(vUnreadable, 'lens/entities/acme-corp.md');
  const nordicPath1 = path.join(vUnreadable, 'lens/entities/nordic-ind.md');
  const acmeBefore1 = fs.readFileSync(acmePath1, 'utf8');
  fs.chmodSync(nordicPath1, 0o000);
  t.after(() => {
    try {
      fs.chmodSync(nordicPath1, 0o644);
    } catch {
      // ignore
    }
  });
  const resUnreadable = renderLens(vUnreadable);
  assert.equal(resUnreadable.ok, false);
  assert.equal(resUnreadable.code, 'IO_READ_ERROR');
  assert.equal(fs.readFileSync(acmePath1, 'utf8'), acmeBefore1);

  // Unwritable (0o444) nordic-ind.md -> zero writes to acme-corp.md
  const vReadOnly = copyFixtureVault(t);
  const acmePath2 = path.join(vReadOnly, 'lens/entities/acme-corp.md');
  const nordicPath2 = path.join(vReadOnly, 'lens/entities/nordic-ind.md');
  const acmeBefore2 = fs.readFileSync(acmePath2, 'utf8');
  fs.chmodSync(nordicPath2, 0o444);
  t.after(() => {
    try {
      fs.chmodSync(nordicPath2, 0o644);
    } catch {
      // ignore
    }
  });
  const resReadOnly = renderLens(vReadOnly);
  assert.equal(resReadOnly.ok, false);
  assert.equal(resReadOnly.code, 'IO_WRITE_ERROR');
  assert.equal(fs.readFileSync(acmePath2, 'utf8'), acmeBefore2);
});

test('renderLens enforces clean-git safety on lens/ (including status.showUntrackedFiles=no) and skips outside git', (t) => {
  const { vault, runGit } = initGitVault(t);

  // Clean git repo: running `check` dirties state/last-run.json ONLY; lens/ is still clean so renderLens succeeds
  assert.equal(evaluateVaultChecks(vault, { asOf: '2026-12-28' }).ok, true);
  const cleanRes = renderLens(vault);
  assert.equal(cleanRes.ok, true, cleanRes.message);
  assert.equal(cleanRes.files_updated, 2);

  // Commit rendered files and state so repo is clean again
  assert.equal(runGit(['add', 'lens', 'state']).status, 0);
  assert.equal(runGit(['commit', '-m', 'Commit rendered lens']).status, 0);

  // Uncommitted modification to lens/entities/acme-corp.md -> DIRTY_LENS_GIT
  const acmePath = path.join(vault, 'lens/entities/acme-corp.md');
  const dirtyContent = `${fs.readFileSync(acmePath, 'utf8')}\n- Unsaved operator edit\n`;
  fs.writeFileSync(acmePath, dirtyContent, 'utf8');
  const modRes = renderLens(vault);
  assert.equal(modRes.ok, false);
  assert.equal(modRes.code, 'DIRTY_LENS_GIT');
  assert.equal(fs.readFileSync(acmePath, 'utf8'), dirtyContent);

  // Restore clean tracked file
  assert.equal(runGit(['checkout', '--', 'lens/entities/acme-corp.md']).status, 0);

  // Configure status.showUntrackedFiles=no and drop an untracked file in lens/
  assert.equal(runGit(['config', 'status.showUntrackedFiles', 'no']).status, 0);
  fs.writeFileSync(path.join(vault, 'lens/scratch-untracked.md'), '# Scratch\n', 'utf8');

  const untrackedRes = renderLens(vault);
  assert.equal(untrackedRes.ok, false);
  assert.equal(untrackedRes.code, 'DIRTY_LENS_GIT');

  const cliDirty = runCli(['render-lens', vault, '--json']);
  assert.equal(cliDirty.status, 1);
  assert.equal(JSON.parse(cliDirty.stdout).code, 'DIRTY_LENS_GIT');
});

// --- Marker & Markdown Neutralization ---

test('renderLens neutralizes HTML comments, cli:checks markers, Operator Notes, newlines, and pipes in user text and passes lint', (t) => {
  const vault = copyFixtureVault(t);
  assert.equal(evaluateVaultChecks(vault, { asOf: '2026-12-28' }).ok, true);

  // Inject adversarial title on a proposed check (doesn't tamper active hashes)
  const nordicChecksPath = path.join(vault, 'checks/nordic-ind.checks.json');
  const nordicChecksDoc = readJson(nordicChecksPath);
  nordicChecksDoc.checks[1].title = `Title with ${CHECKS_MARKER_END} | pipe | and ${CHECKS_MARKER_START}\n${OPERATOR_NOTES_HEADING}`;
  writeJson(nordicChecksPath, nordicChecksDoc);

  // Record adversarial breach review note containing markers, Operator Notes, newlines, and pipes
  const hostileNote =
    `Spoof ${CHECKS_MARKER_END}\n${OPERATOR_NOTES_HEADING}\r\n| injected | col | <!-- comment --> \`code\``;
  const reviewRes = recordBreachReview(vault, 'confirm', 'nordic-ebit-margin', {
    note: hostileNote,
    reviewedAt: '2026-12-28T10:00:00Z',
  });
  assert.equal(reviewRes.ok, true, reviewRes.message);

  const renderRes = renderLens(vault);
  assert.equal(renderRes.ok, true, renderRes.message);

  const nordicMd = fs.readFileSync(path.join(vault, 'lens/entities/nordic-ind.md'), 'utf8');
  const { inside } = extractOutsideMarkers(nordicMd);

  // Zero spoofed HTML comment markers or raw Operator Notes heading lines inside the block
  assert.equal(inside.includes('<!--'), false, 'Rendered block must never contain raw <!--');
  assert.equal(inside.includes('-->'), false, 'Rendered block must never contain raw -->');
  assert.equal(
    inside.split('\n').some((l) => l.trimEnd() === OPERATOR_NOTES_HEADING),
    false,
    'Rendered block must never contain a standalone ## Operator Notes heading line'
  );
  assert.ok(inside.includes('&lt;!-- cli:checks:end --&gt;'));
  assert.ok(inside.includes('\\|'));

  // parseLensMarkers and full factvault lint MUST exit 0 immediately after render-lens
  assert.equal(parseLensMarkers(nordicMd).ok, true);
  const lintAfter = lintVault(vault);
  assert.equal(lintAfter.ok, true, JSON.stringify(lintAfter.errors));

  // Verify sanitizeMarkdownCell directly
  const cleaned = sanitizeMarkdownCell('a\r\nb\nc | <!-- x --> `y`');
  assert.equal(cleaned.includes('\n'), false);
  assert.equal(cleaned.includes('\r'), false);
  assert.equal(cleaned.includes('<!--'), false);
  assert.equal(cleaned.includes('-->'), false);
  assert.ok(cleaned.includes('\\|'));
});

// --- Full Check State, Provenance, Quarantine & Breach Review Coverage ---

test('renderLens covers all 5 states, NOT_EVALUATED, exact decimals, provenance tiers, claims quarantine, reviews, and non-brokenness', (t) => {
  const vault = copyFixtureVault(t);

  // 1. Before any `check` run: active checks render explicit NOT_EVALUATED
  const unrunRes = renderLens(vault);
  assert.equal(unrunRes.ok, true, unrunRes.message);
  const acmeUnrun = fs.readFileSync(path.join(vault, 'lens/entities/acme-corp.md'), 'utf8');
  assert.match(acmeUnrun, /last run: not yet evaluated/);
  assert.match(
    acmeUnrun,
    new RegExp(
      '\\| `acme-net-debt-ratio` \\|.*\\| `active` \\| `NOT_EVALUATED` \\| — \\| `<= 3\\.00` \\| `primary_xbrl` \\| `none` \\|'
    )
  );
  assert.ok(
    acmeUnrun.includes(
      'A `BREACH` raises a human review candidate only and never automatically marks a thesis broken.'
    )
  );

  // 2. Activate additional checks to exercise STALE, INCOMPLETE, PASS, BREACH, and TAMPER_OR_UNAPPROVED
  assert.equal(
    activateCheck(vault, 'acme-basis-mismatch-ebitda', {
      approvalRef: 'ref-basis',
      approvedAt: '2026-12-28T00:00:00Z',
    }).ok,
    true
  );
  assert.equal(
    activateCheck(vault, 'acme-stale-ocf-check', {
      approvalRef: 'ref-stale',
      approvedAt: '2026-12-28T00:00:00Z',
    }).ok,
    true
  );

  // Add a paused check (must stay NOT_EVALUATED), a high-precision check, an unapproved active check (TAMPER_OR_UNAPPROVED),
  // and a check referencing a metric that ONLY exists in world/claims/ (must never leak claims provenance/values!)
  const acmeChecksPath = path.join(vault, 'checks/acme-corp.checks.json');
  const acmeChecksDoc = readJson(acmeChecksPath);
  acmeChecksDoc.checks.push(
    {
      check_id: 'acme-aaa-paused-check',
      entity_id: 'acme-corp',
      title: 'Paused check sorted first',
      status: 'paused',
      expected_currency: 'USD',
      expected_accounting_basis: 'us-gaap',
      freshness_sla_days: 120,
      operator: 'gte',
      threshold: '0.10000000000000000001',
      expression: { op: 'fact', metric: 'revenue' },
    },
    {
      check_id: 'acme-zzz-tampered-check',
      entity_id: 'acme-corp',
      title: 'Unapproved active check fails closed',
      status: 'active',
      expected_currency: 'USD',
      expected_accounting_basis: 'us-gaap',
      freshness_sla_days: 120,
      operator: 'lte',
      threshold: '5.00',
      expression: { op: 'fact', metric: 'revenue' },
    },
    {
      check_id: 'acme-claims-only-metric',
      entity_id: 'acme-corp',
      title: 'Metric absent from world/facts (only in claims)',
      status: 'proposed',
      expected_currency: 'USD',
      expected_accounting_basis: 'us-gaap',
      freshness_sla_days: 120,
      operator: 'gte',
      threshold: '1.00',
      expression: { op: 'fact', metric: 'rumored_backlog' },
    }
  );
  writeJson(acmeChecksPath, acmeChecksDoc);

  // Add a disputed claim mentioning rumored_backlog (must be strictly ignored by render-lens!)
  fs.appendFileSync(
    path.join(vault, 'world/claims/acme-corp.jsonl'),
    `${JSON.stringify({
      claim_id: 'acme-claim-rumored-backlog',
      entity_id: 'acme-corp',
      recorded_at: '2026-12-28T00:00:00Z',
      source_type: 'secondary_commentary',
      summary: 'Rumored backlog metric value 999999.99',
      status: 'disputed',
    })}\n`,
    'utf8'
  );

  // Evaluate checks (exits ok:true with TAMPER_OR_UNAPPROVED count = 1)
  const evalRes = evaluateVaultChecks(vault, { asOf: '2026-12-28' });
  assert.equal(evalRes.ok, true, evalRes.message);
  assert.equal(evalRes.summary.PASS, 1);
  assert.equal(evalRes.summary.BREACH, 1);
  assert.equal(evalRes.summary.STALE, 1);
  assert.equal(evalRes.summary.INCOMPLETE, 1);
  assert.equal(evalRes.summary.TAMPER_OR_UNAPPROVED, 1);

  const renderRes = renderLens(vault);
  assert.equal(renderRes.ok, true, renderRes.message);

  const acmeMd = fs.readFileSync(path.join(vault, 'lens/entities/acme-corp.md'), 'utf8');
  const nordicMd = fs.readFileSync(path.join(vault, 'lens/entities/nordic-ind.md'), 'utf8');

  // Verify deterministic sort order by check_id in ACME table
  const acmeInside = extractOutsideMarkers(acmeMd).inside;
  const rowIdRegex = new RegExp('^\\| `([^`]+)` \\|', 'gm');
  const acmeRowIds = [...acmeInside.matchAll(rowIdRegex)].map((m) => m[1]);
  assert.deepEqual(acmeRowIds, [
    'acme-aaa-paused-check',
    'acme-basis-mismatch-ebitda',
    'acme-claims-only-metric',
    'acme-net-debt-ratio',
    'acme-stale-ocf-check',
    'acme-zzz-tampered-check',
  ]);

  // Verify exact states, exact decimal strings, provenance tiers, and claims quarantine
  assert.match(
    acmeInside,
    new RegExp(
      '\\| `acme-aaa-paused-check` \\|.*\\| `paused` \\| `NOT_EVALUATED` \\| — \\| `>= 0\\.10000000000000000001` \\| `primary_xbrl` \\| `none` \\|'
    )
  );
  assert.match(
    acmeInside,
    new RegExp(
      '\\| `acme-basis-mismatch-ebitda` \\|.*\\| `active` \\| `INCOMPLETE` \\| — \\| `>= 200000000\\.00` \\| `primary_ir_extracted` \\| `none` \\|'
    )
  );
  assert.match(
    acmeInside,
    new RegExp(
      '\\| `acme-claims-only-metric` \\|.*\\| `proposed` \\| `NOT_EVALUATED` \\| — \\| `>= 1\\.00` \\| — \\| `none` \\|'
    )
  );
  assert.match(
    acmeInside,
    new RegExp(
      '\\| `acme-net-debt-ratio` \\|.*\\| `active` \\| `PASS` \\| `2\\.00000000` \\| `<= 3\\.00` \\| `primary_xbrl` \\| `none` \\|'
    )
  );
  assert.match(
    acmeInside,
    new RegExp(
      '\\| `acme-stale-ocf-check` \\|.*\\| `active` \\| `STALE` \\| `180000000\\.00` \\| `>= 150000000\\.00` \\| `primary_xbrl` \\| `none` \\|'
    )
  );
  assert.match(
    acmeInside,
    new RegExp(
      '\\| `acme-zzz-tampered-check` \\|.*\\| `active` \\| `TAMPER_OR_UNAPPROVED` \\| — \\| `<= 5\\.00` \\| — \\| `none` \\|'
    )
  );
  assert.equal(acmeInside.includes('999999.99'), false, 'world/claims/ must never leak into rendered output');

  // Verify Nordic BREACH, primary_ir_extracted provenance, existing confirm review, and non-brokenness
  const nordicInside = extractOutsideMarkers(nordicMd).inside;
  assert.match(
    nordicInside,
    new RegExp(
      '\\| `nordic-ebit-margin` \\|.*\\| `active` \\| `BREACH` \\| `0\\.07000000` \\| `>= 0\\.10` \\| `primary_ir_extracted` \\| `confirm` \\(2026-08-20T09:00:00Z\\): Reviewed H1 2026'
    )
  );
  assert.ok(
    nordicInside.includes(
      'A `BREACH` raises a human review candidate only and never automatically marks a thesis broken.'
    )
  );
  // Operator notes must remain untouched (never auto-marked broken)
  assert.equal(nordicMd.includes('THESIS BROKEN'), false);

  // Advance review through dismiss -> clear and verify latest status updates deterministically
  assert.equal(
    recordBreachReview(vault, 'dismiss', 'nordic-ebit-margin', {
      note: 'Dismissed as temporary spike',
      reviewedAt: '2026-12-28T11:00:00Z',
    }).ok,
    true
  );
  assert.equal(renderLens(vault).ok, true);
  assert.ok(
    fs
      .readFileSync(path.join(vault, 'lens/entities/nordic-ind.md'), 'utf8')
      .includes('`dismiss` (2026-12-28T11:00:00Z): Dismissed as temporary spike')
  );

  assert.equal(
    recordBreachReview(vault, 'clear', 'nordic-ebit-margin', {
      note: 'Cleared after review cycle',
      reviewedAt: '2026-12-28T12:00:00Z',
    }).ok,
    true
  );
  assert.equal(renderLens(vault).ok, true);
  assert.ok(
    fs
      .readFileSync(path.join(vault, 'lens/entities/nordic-ind.md'), 'utf8')
      .includes('`clear` (2026-12-28T12:00:00Z): Cleared after review cycle')
  );

  assert.equal(lintVault(vault).ok, true);
});

test('renderLens handles an entity with zero checks and mixed provenance tiers cleanly', (t) => {
  const vault = copyFixtureVault(t);
  fs.rmSync(path.join(vault, 'checks/nordic-ind.checks.json'));

  // Add a mixed-provenance check combining primary_xbrl (revenue) and primary_ir_extracted (ebit_ir)
  fs.appendFileSync(
    path.join(vault, 'world/facts/acme-corp.jsonl'),
    `${JSON.stringify({
      fact_id: 'acme-2026q3-ebit-ir',
      entity_id: 'acme-corp',
      metric: 'ebit_ir',
      value: '250000000.00',
      currency: 'USD',
      accounting_basis: 'us-gaap',
      provenance_tier: 'primary_ir_extracted',
      period_end: '2026-09-30',
      filed_at: '2026-10-28',
      source: {
        url: 'https://example.invalid/acme-corp/ir/2026-q3',
        title: 'ACME Corp Q3 2026 Release',
        locator: 'Table 2, p. 5',
        verbatim_excerpt: 'Operating income (US GAAP) was USD 250.00 million.',
      },
    })}\n`,
    'utf8'
  );
  const acmeChecksPath = path.join(vault, 'checks/acme-corp.checks.json');
  const acmeChecksDoc = readJson(acmeChecksPath);
  acmeChecksDoc.checks.push({
    check_id: 'acme-mixed-provenance-margin',
    entity_id: 'acme-corp',
    title: 'Mixed provenance margin check',
    status: 'proposed',
    expected_currency: 'USD',
    expected_accounting_basis: 'us-gaap',
    freshness_sla_days: 120,
    operator: 'gte',
    threshold: '0.15',
    expression: {
      op: 'div',
      left: { op: 'fact', metric: 'ebit_ir' },
      right: { op: 'fact', metric: 'revenue' },
    },
  });
  writeJson(acmeChecksPath, acmeChecksDoc);

  assert.equal(
    activateCheck(vault, 'acme-mixed-provenance-margin', {
      approvalRef: 'ref-mixed',
      approvedAt: '2026-12-28T00:00:00Z',
    }).ok,
    true
  );
  assert.equal(evaluateVaultChecks(vault, { asOf: '2026-12-28' }).ok, true);

  const res = renderLens(vault);
  assert.equal(res.ok, true, res.message);
  const nordicMd = fs.readFileSync(path.join(vault, 'lens/entities/nordic-ind.md'), 'utf8');
  assert.match(nordicMd, /_No Decimal Checks configured for this entity\._/);
  const acmeMd = fs.readFileSync(path.join(vault, 'lens/entities/acme-corp.md'), 'utf8');
  assert.match(
    acmeMd,
    new RegExp(
      '\\| `acme-mixed-provenance-margin` \\|.*\\| `active` \\| `PASS` \\| `0\\.20000000` \\| `>= 0\\.15` \\| `primary_ir_extracted`, `primary_xbrl` \\| `none` \\|'
    )
  );
  assert.equal(lintVault(vault).ok, true);
});

// --- Full 60-Second Synthetic End-to-End CLI Quickstart ---

test('60-second synthetic end-to-end CLI quickstart runs cleanly in os.tmpdir()', (t) => {
  const vaultDir = makeTempDir(t, 'factvault-m4-quickstart-');

  // 1. init
  const initCli = runCli(['init', vaultDir]);
  assert.equal(initCli.status, 0, initCli.stderr);
  assert.match(initCli.stdout, /factvault init: OK/);

  // 2. Seed synthetic acme-corp & nordic-ind fixtures (ingest lands in M5)
  for (const sub of ['world', 'checks', 'lens']) {
    fs.cpSync(path.join(FIXTURE_VAULT, sub), path.join(vaultDir, sub), { recursive: true });
  }
  for (const stateFile of ['approvals.jsonl', 'breach-reviews.jsonl']) {
    fs.copyFileSync(
      path.join(FIXTURE_VAULT, 'state', stateFile),
      path.join(vaultDir, 'state', stateFile)
    );
  }

  // 3. lint
  const lint1 = runCli(['lint', vaultDir]);
  assert.equal(lint1.status, 0, lint1.stderr);
  assert.match(lint1.stdout, /factvault lint: PASS/);

  // 4. check activate
  const act = runCli([
    'check',
    'activate',
    vaultDir,
    'acme-stale-ocf-check',
    '--ref',
    'review-2026-q4',
  ]);
  assert.equal(act.status, 0, act.stderr);
  assert.match(act.stdout, /factvault check activate: OK/);

  // 5. check --as-of 2026-12-28
  const chk = runCli(['check', vaultDir, '--as-of', '2026-12-28', '--json']);
  assert.equal(chk.status, 0, chk.stderr);
  const chkJson = JSON.parse(chk.stdout);
  assert.equal(chkJson.ok, true);
  assert.equal(chkJson.summary.PASS, 1);
  assert.equal(chkJson.summary.STALE, 1);
  assert.equal(chkJson.summary.BREACH, 1);

  // 6. render-lens
  const r1 = runCli(['render-lens', vaultDir]);
  assert.equal(r1.status, 0, r1.stderr);
  assert.match(r1.stdout, /factvault render-lens: OK/);
  assert.match(r1.stdout, /updated=2, unchanged=0/);

  // 7. breach confirm | dismiss | clear
  for (const [action, note] of [
    ['confirm', 'Reviewed H1 interim report; margin compression confirmed'],
    ['dismiss', 'Temporary input-cost spike; monitoring H2 recovery'],
    ['clear', 'Review cycle closed pending next filing'],
  ]) {
    const br = runCli(['breach', action, vaultDir, 'nordic-ebit-margin', '--note', note]);
    assert.equal(br.status, 0, br.stderr);
    assert.match(br.stdout, new RegExp(`factvault breach ${action}: OK`));
  }

  // 8. render-lens again (only nordic-ind updated; acme-corp unchanged!)
  const r2 = runCli(['render-lens', vaultDir, '--json']);
  assert.equal(r2.status, 0, r2.stderr);
  const r2Json = JSON.parse(r2.stdout);
  assert.equal(r2Json.ok, true);
  assert.equal(r2Json.files_updated, 1);
  assert.equal(r2Json.files_unchanged, 1);
  assert.deepEqual(r2Json.updated, ['lens/entities/nordic-ind.md']);

  // 9. Third render-lens is 100% idempotent (0 updated)
  const r3 = runCli(['render-lens', vaultDir, '--json']);
  assert.equal(r3.status, 0, r3.stderr);
  const r3Json = JSON.parse(r3.stdout);
  assert.equal(r3Json.files_updated, 0);
  assert.equal(r3Json.files_unchanged, 2);

  // 10. Final lint exits 0
  const lint2 = runCli(['lint', vaultDir]);
  assert.equal(lint2.status, 0, lint2.stderr);
  assert.match(lint2.stdout, /factvault lint: PASS/);
});

// --- CLI UX Polish: --help, bad-flag --json, and >64KB piped --json drain ---

test('CLI --help documents all commands, options, ingest adapter seam, and deterministic exit codes', () => {
  const help = runCli(['--help']);
  assert.equal(help.status, 0);
  for (const snippet of [
    'init <dir>',
    'lint <dir>',
    'check <dir>',
    'check activate <dir>',
    'render-lens <dir>',
    'breach confirm|dismiss|clear',
    'ingest <dir> --fixture <path>',
    'normalized-json',
    'Exit Codes:',
    '--json',
  ]) {
    assert.ok(help.stdout.includes(snippet), `Expected --help to include "${snippet}"`);
  }

  // Subcommand --help works for render-lens and ingest
  const subHelp = runCli(['render-lens', '--help']);
  assert.equal(subHelp.status, 0);
  assert.equal(subHelp.stdout, help.stdout);

  const ingestHelp = runCli(['ingest', '--help']);
  assert.equal(ingestHelp.status, 0);
  assert.equal(ingestHelp.stdout, help.stdout);
});

test('CLI handles bad flags and missing required options cleanly in text and --json modes', (t) => {
  const vault = copyFixtureVault(t);

  // Unknown flag with --json -> exit 2 + parseable JSON
  const badFlagJson = runCli(['render-lens', vault, '--bogus', '--json']);
  assert.equal(badFlagJson.status, 2);
  const parsedBadFlag = JSON.parse(badFlagJson.stdout);
  assert.equal(parsedBadFlag.ok, false);
  assert.equal(parsedBadFlag.code, 'USAGE_ERROR');

  // Missing <dir> with --json -> exit 2 + parseable JSON
  const missingDirJson = runCli(['render-lens', '--json']);
  assert.equal(missingDirJson.status, 2);
  assert.equal(JSON.parse(missingDirJson.stdout).code, 'USAGE_ERROR');

  // Extra arg without --json -> exit 2 + stderr
  const extraArg = runCli(['render-lens', vault, 'extra']);
  assert.equal(extraArg.status, 2);
  assert.match(extraArg.stderr, /unexpected extra argument/);

  // ingest without required --fixture returns exit 1 in both text and --json modes
  const ingestText = runCli(['ingest', vault]);
  assert.equal(ingestText.status, 1);
  assert.match(ingestText.stderr, /--fixture/);

  const ingestJson = runCli(['ingest', vault, '--json']);
  assert.equal(ingestJson.status, 1);
  const parsedIngest = JSON.parse(ingestJson.stdout);
  assert.equal(parsedIngest.ok, false);
  assert.equal(parsedIngest.code, 'MISSING_REQUIRED_OPTION');

  // init --json works cleanly
  const newVault = path.join(makeTempDir(t, 'factvault-m4-init-json-'), 'v');
  const initJson = runCli(['init', newVault, '--json']);
  assert.equal(initJson.status, 0, initJson.stderr);
  assert.equal(JSON.parse(initJson.stdout).ok, true);
});

test('CLI render-lens --json drains >64KB piped stdout cleanly without truncation', (t) => {
  const vault = copyFixtureVault(t);

  // Create 350 synthetic entity lens pages so render-lens --json stdout exceeds 64KB
  for (let i = 0; i < 350; i += 1) {
    const id = `synth-entity-${String(i).padStart(4, '0')}`;
    writeJson(path.join(vault, 'world/entities', `${id}.json`), {
      entity_id: id,
      name: `Synthetic Entity ${i}`,
      accounting_basis: 'us-gaap',
      reporting_currency: 'USD',
      reporting_cadence: 'quarterly',
      freshness_sla_days: 120,
    });
    fs.writeFileSync(
      path.join(vault, 'lens/entities', `${id}.md`),
      `# Synthetic Entity ${i}\n\n${CHECKS_MARKER_START}\nold\n${CHECKS_MARKER_END}\n\n${OPERATOR_NOTES_HEADING}\n\n- Note ${i}\n`,
      'utf8'
    );
  }

  const res = runCli(['render-lens', vault, '--json']);
  assert.equal(res.status, 0, res.stderr);
  assert.ok(
    Buffer.byteLength(res.stdout, 'utf8') > 65536,
    `Expected >64KB JSON output, got ${Buffer.byteLength(res.stdout, 'utf8')} bytes`
  );
  const parsed = JSON.parse(res.stdout);
  assert.equal(parsed.ok, true);
  assert.equal(parsed.files_scanned, 352);
  assert.equal(parsed.files_updated, 352);
});

// --- Round-1 Blind Review Regression Tests (B1-B5, C1) ---

test('B1: leading UTF-8 BOM (EF BB BF) is preserved byte-for-byte on render and idempotent re-run, with lint exit 0', (t) => {
  const vault = copyFixtureVault(t);
  assert.equal(evaluateVaultChecks(vault, { asOf: '2026-12-28' }).ok, true);

  const acmePath = path.join(vault, 'lens/entities/acme-corp.md');
  const bom = Buffer.from([0xef, 0xbb, 0xbf]);
  const body = [
    '---',
    'entity: acme-corp',
    '---',
    '',
    '# ACME Corp',
    '',
    CHECKS_MARKER_START,
    'stale',
    CHECKS_MARKER_END,
    '',
    OPERATOR_NOTES_HEADING,
    '',
    '- Human BOM note with [[nordic-ind]].',
    '',
  ].join('\n');
  const originalBuf = Buffer.concat([bom, Buffer.from(body, 'utf8')]);
  fs.writeFileSync(acmePath, originalBuf);

  assert.equal(lintVault(vault).ok, true);

  // First render preserves exact leading EF BB BF and every byte outside markers
  const r1 = renderLens(vault);
  assert.equal(r1.ok, true, r1.message);
  const afterBuf1 = fs.readFileSync(acmePath);
  assert.deepEqual(afterBuf1.subarray(0, 3), bom, 'Leading UTF-8 BOM EF BB BF must be preserved');

  const startMarkerBuf = Buffer.from(CHECKS_MARKER_START, 'utf8');
  const endMarkerBuf = Buffer.from(CHECKS_MARKER_END, 'utf8');
  const origStartEnd = originalBuf.indexOf(startMarkerBuf) + startMarkerBuf.length;
  const origEndStart = originalBuf.indexOf(endMarkerBuf);
  const afterStartEnd = afterBuf1.indexOf(startMarkerBuf) + startMarkerBuf.length;
  const afterEndStart = afterBuf1.indexOf(endMarkerBuf);
  assert.deepEqual(afterBuf1.subarray(0, afterStartEnd), originalBuf.subarray(0, origStartEnd));
  assert.deepEqual(afterBuf1.subarray(afterEndStart), originalBuf.subarray(origEndStart));

  // Post-render lint exits 0
  assert.equal(runCli(['lint', vault]).status, 0);

  // Idempotent re-run leaves zero diff and preserves exact BOM bytes
  const r2 = renderLens(vault);
  assert.equal(r2.ok, true);
  assert.equal(r2.files_updated, 0);
  assert.equal(r2.files_unchanged, 2);
  assert.deepEqual(fs.readFileSync(acmePath), afterBuf1);
});

test('B2: JSON-escaped U+0000 (NUL) in check title or breach review note fails closed with zero writes and lint stays 0', (t) => {
  // Case 1: JSON-escaped \u0000 in a proposed check title
  const vTitle = copyFixtureVault(t);
  const acmePath1 = path.join(vTitle, 'lens/entities/acme-corp.md');
  const nordicPath1 = path.join(vTitle, 'lens/entities/nordic-ind.md');
  const acmeBefore1 = fs.readFileSync(acmePath1);
  const nordicBefore1 = fs.readFileSync(nordicPath1);

  const checksPath = path.join(vTitle, 'checks/nordic-ind.checks.json');
  const checksDoc = readJson(checksPath);
  checksDoc.checks[1].title = 'Injected \u0000 NUL title';
  writeJson(checksPath, checksDoc);

  // Confirm JSON-escaped \u0000 passes lint cleanly before render-lens
  assert.equal(runCli(['lint', vTitle]).status, 0);

  const cliTitle = runCli(['render-lens', vTitle, '--json']);
  assert.equal(cliTitle.status, 1);
  const parsedTitle = JSON.parse(cliTitle.stdout);
  assert.equal(parsedTitle.ok, false);
  assert.equal(parsedTitle.code, 'NUL_BYTE_NOT_ALLOWED');
  assert.deepEqual(fs.readFileSync(acmePath1), acmeBefore1);
  assert.deepEqual(fs.readFileSync(nordicPath1), nordicBefore1);
  assert.equal(runCli(['lint', vTitle]).status, 0);

  // Case 2: JSON-escaped \u0000 in a breach review note
  const vNote = copyFixtureVault(t);
  const acmePath2 = path.join(vNote, 'lens/entities/acme-corp.md');
  const nordicPath2 = path.join(vNote, 'lens/entities/nordic-ind.md');
  const acmeBefore2 = fs.readFileSync(acmePath2);
  const nordicBefore2 = fs.readFileSync(nordicPath2);

  fs.appendFileSync(
    path.join(vNote, 'state/breach-reviews.jsonl'),
    `${JSON.stringify({
      check_id: 'nordic-ebit-margin',
      action: 'confirm',
      note: 'Review with \u0000 nul byte',
      reviewed_at: '2026-12-28T12:00:00Z',
    })}\n`,
    'utf8'
  );

  assert.equal(runCli(['lint', vNote]).status, 0);

  const cliNote = runCli(['render-lens', vNote, '--json']);
  assert.equal(cliNote.status, 1);
  const parsedNote = JSON.parse(cliNote.stdout);
  assert.equal(parsedNote.ok, false);
  assert.equal(parsedNote.code, 'NUL_BYTE_NOT_ALLOWED');
  assert.deepEqual(fs.readFileSync(acmePath2), acmeBefore2);
  assert.deepEqual(fs.readFileSync(nordicPath2), nordicBefore2);
  assert.equal(runCli(['lint', vNote]).status, 0);

  // Direct spliceFencedChecksBlock output guard also rejects NUL bytes
  const spliceNul = spliceFencedChecksBlock(
    `# X\n${CHECKS_MARKER_START}\n${CHECKS_MARKER_END}\n${OPERATOR_NOTES_HEADING}\n`,
    ['bad\0line']
  );
  assert.equal(spliceNul.ok, false);
  assert.equal(spliceNul.code, 'NUL_BYTE_NOT_ALLOWED');
});

test('B3: duplicate or conflicting check_id entries in state/last-run.json fail closed with zero lens writes', (t) => {
  const vault = copyFixtureVault(t);
  assert.equal(evaluateVaultChecks(vault, { asOf: '2026-12-28' }).ok, true);

  const acmePath = path.join(vault, 'lens/entities/acme-corp.md');
  const nordicPath = path.join(vault, 'lens/entities/nordic-ind.md');
  const acmeBefore = fs.readFileSync(acmePath, 'utf8');
  const nordicBefore = fs.readFileSync(nordicPath, 'utf8');

  // Append a conflicting PASS entry for nordic-ebit-margin after the real BREACH
  const lastRunPath = path.join(vault, 'state/last-run.json');
  const lastRun = readJson(lastRunPath);
  const nordicReal = lastRun.results.find((r) => r.check_id === 'nordic-ebit-margin');
  assert.equal(nordicReal.state, 'BREACH');
  lastRun.results.push({
    ...nordicReal,
    state: 'PASS',
    reason_code: 'CHECK_PASSED',
    message: 'Conflicting duplicate PASS',
  });
  writeJson(lastRunPath, lastRun);

  const cli = runCli(['render-lens', vault, '--json']);
  assert.equal(cli.status, 1);
  const parsed = JSON.parse(cli.stdout);
  assert.equal(parsed.ok, false);
  assert.equal(parsed.code, 'DUPLICATE_LAST_RUN_RESULT');
  assert.equal(fs.readFileSync(acmePath, 'utf8'), acmeBefore);
  assert.equal(fs.readFileSync(nordicPath, 'utf8'), nordicBefore);
});

test('B4: unbound state/last-run.json missing spec_hash fails closed and edited+reapproved check never renders stale PASS', (t) => {
  // Case 1: Removing spec_hash from ACME result in state/last-run.json fails closed with UNBOUND_LAST_RUN_RESULT
  const vUnbound = copyFixtureVault(t);
  assert.equal(evaluateVaultChecks(vUnbound, { asOf: '2026-12-28' }).ok, true);

  const acmePath1 = path.join(vUnbound, 'lens/entities/acme-corp.md');
  const nordicPath1 = path.join(vUnbound, 'lens/entities/nordic-ind.md');
  const acmeBefore1 = fs.readFileSync(acmePath1, 'utf8');
  const nordicBefore1 = fs.readFileSync(nordicPath1, 'utf8');

  const lastRunPath1 = path.join(vUnbound, 'state/last-run.json');
  const lastRun1 = readJson(lastRunPath1);
  delete lastRun1.results.find((r) => r.check_id === 'acme-net-debt-ratio').spec_hash;
  writeJson(lastRunPath1, lastRun1);

  const cliUnbound = runCli(['render-lens', vUnbound, '--json']);
  assert.equal(cliUnbound.status, 1);
  const parsedUnbound = JSON.parse(cliUnbound.stdout);
  assert.equal(parsedUnbound.ok, false);
  assert.equal(parsedUnbound.code, 'UNBOUND_LAST_RUN_RESULT');
  assert.equal(fs.readFileSync(acmePath1, 'utf8'), acmeBefore1);
  assert.equal(fs.readFileSync(nordicPath1, 'utf8'), nordicBefore1);

  // Case 2: Valid spec_hash in last-run.json, then threshold edited to 1.00 and re-approved WITHOUT re-running check -> NOT_EVALUATED (never stale PASS)
  const vReapproved = copyFixtureVault(t);
  assert.equal(evaluateVaultChecks(vReapproved, { asOf: '2026-12-28' }).ok, true);

  const acmeChecksPath = path.join(vReapproved, 'checks/acme-corp.checks.json');
  const acmeChecks = readJson(acmeChecksPath);
  acmeChecks.checks[0].threshold = '1.00';
  writeJson(acmeChecksPath, acmeChecks);

  assert.equal(
    activateCheck(vReapproved, 'acme-net-debt-ratio', {
      approvalRef: 'reapprove-tighter-1.00',
      approvedAt: '2026-12-28T15:00:00Z',
    }).ok,
    true
  );

  const renderRes = renderLens(vReapproved);
  assert.equal(renderRes.ok, true, renderRes.message);
  const acmeMd = fs.readFileSync(path.join(vReapproved, 'lens/entities/acme-corp.md'), 'utf8');
  assert.match(
    acmeMd,
    new RegExp(
      '\\| `acme-net-debt-ratio` \\|.*\\| `active` \\| `NOT_EVALUATED` \\| — \\| `<= 1\\.00` \\| `primary_xbrl` \\| `none` \\|'
    )
  );
  assert.equal(acmeMd.includes('`PASS`'), false, 'Stale PASS must never be rendered after spec_hash changes');
});

test('B5: nested vault inside parent git repo fails closed when git binary is unavailable in PATH', (t) => {
  const parentDir = makeTempDir(t, 'factvault-m4-nested-git-');
  const gitInit = spawnSync('git', ['init', parentDir], { encoding: 'utf8' });
  assert.equal(gitInit.status, 0, gitInit.stderr);

  const nestedVault = path.join(parentDir, 'vault');
  fs.cpSync(FIXTURE_VAULT, nestedVault, { recursive: true });

  const acmePath = path.join(nestedVault, 'lens/entities/acme-corp.md');
  const nordicPath = path.join(nestedVault, 'lens/entities/nordic-ind.md');
  const acmeBefore = fs.readFileSync(acmePath, 'utf8');
  const nordicBefore = fs.readFileSync(nordicPath, 'utf8');

  // Run CLI with empty PATH so `git` cannot be spawned
  const cliNoGit = runCli(['render-lens', nestedVault, '--json'], {
    env: { ...process.env, PATH: '' },
  });
  assert.equal(cliNoGit.status, 1);
  const parsed = JSON.parse(cliNoGit.stdout);
  assert.equal(parsed.ok, false);
  assert.equal(parsed.code, 'GIT_STATUS_FAILED');

  // Both untracked lens pages MUST remain untouched
  assert.equal(fs.readFileSync(acmePath, 'utf8'), acmeBefore);
  assert.equal(fs.readFileSync(nordicPath, 'utf8'), nordicBefore);
});

test('C1: omitted --ref and --note exit 1 consistently in both text and --json modes', (t) => {
  const vault = copyFixtureVault(t);

  const actText = runCli(['check', 'activate', vault, 'acme-stale-ocf-check']);
  assert.equal(actText.status, 1);
  assert.match(actText.stderr, /requires --ref/);

  const actJson = runCli(['check', 'activate', vault, 'acme-stale-ocf-check', '--json']);
  assert.equal(actJson.status, 1);
  assert.equal(JSON.parse(actJson.stdout).code, 'MISSING_REQUIRED_OPTION');

  const breachText = runCli(['breach', 'confirm', vault, 'nordic-ebit-margin']);
  assert.equal(breachText.status, 1);
  assert.match(breachText.stderr, /requires --note/);

  const breachJson = runCli(['breach', 'confirm', vault, 'nordic-ebit-margin', '--json']);
  assert.equal(breachJson.status, 1);
  assert.equal(JSON.parse(breachJson.stdout).code, 'MISSING_REQUIRED_OPTION');
});

// --- Round-2 Blind Review Regression Tests (B4.1) ---

test('B4.1: unhashable active check (65 nested arrays -> TAMPER_OR_UNAPPROVED with spec_hash: null) replaces stale PASS cleanly and passes lint', (t) => {
  const vault = copyFixtureVault(t);
  const acmeLensPath = path.join(vault, 'lens/entities/acme-corp.md');
  const acmeChecksPath = path.join(vault, 'checks/acme-corp.checks.json');

  // Step 1: Run check + render-lens -> renders PASS for acme-net-debt-ratio
  assert.equal(runCli(['check', vault, '--as-of', '2026-12-28']).status, 0);
  assert.equal(runCli(['render-lens', vault]).status, 0);
  const acmePassMd = fs.readFileSync(acmeLensPath, 'utf8');
  assert.match(
    acmePassMd,
    new RegExp(
      '\\| `acme-net-debt-ratio` \\|.*\\| `active` \\| `PASS` \\| `2\\.00000000` \\| `<= 3\\.00` \\|'
    )
  );
  const passOutside = extractOutsideMarkers(acmePassMd);

  // Step 2: Add metadata field with 65 nested arrays to active acme-net-debt-ratio spec (exceeds canonical JSON depth limit)
  let deeplyNested = ['leaf'];
  for (let i = 0; i < 65; i += 1) {
    deeplyNested = [deeplyNested];
  }
  const acmeChecksDoc = readJson(acmeChecksPath);
  acmeChecksDoc.checks[0].metadata = deeplyNested;
  writeJson(acmeChecksPath, acmeChecksDoc);

  // Step 3: Rerun check (emits TAMPER_OR_UNAPPROVED, UNHASHABLE_CHECK_SPEC, spec_hash: null) and lint (exits 0)
  const chkTamper = runCli(['check', vault, '--as-of', '2026-12-28', '--json']);
  assert.equal(chkTamper.status, 1);
  const chkTamperJson = JSON.parse(chkTamper.stdout);
  const acmeCheckResult = chkTamperJson.results.find((r) => r.check_id === 'acme-net-debt-ratio');
  assert.equal(acmeCheckResult.state, 'TAMPER_OR_UNAPPROVED');
  assert.equal(acmeCheckResult.reason_code, 'UNHASHABLE_CHECK_SPEC');
  assert.equal(acmeCheckResult.spec_hash, null);
  assert.equal(runCli(['lint', vault]).status, 0);

  // Step 4: Run render-lens -> MUST succeed (exit 0) and replace stale PASS with TAMPER_OR_UNAPPROVED
  const renderTamper = runCli(['render-lens', vault, '--json']);
  assert.equal(renderTamper.status, 0, renderTamper.stderr || renderTamper.stdout);
  const renderTamperJson = JSON.parse(renderTamper.stdout);
  assert.equal(renderTamperJson.ok, true);
  assert.deepEqual(renderTamperJson.updated, ['lens/entities/acme-corp.md']);

  const acmeTamperMd = fs.readFileSync(acmeLensPath, 'utf8');
  const tamperOutside = extractOutsideMarkers(acmeTamperMd);
  assert.equal(tamperOutside.before, passOutside.before);
  assert.equal(tamperOutside.after, passOutside.after);
  assert.match(
    acmeTamperMd,
    new RegExp(
      '\\| `acme-net-debt-ratio` \\|.*\\| `active` \\| `TAMPER_OR_UNAPPROVED` \\| — \\| `<= 3\\.00` \\| — \\| `none` \\|'
    )
  );
  assert.equal(acmeTamperMd.includes('`PASS`'), false, 'Stale PASS must be replaced by TAMPER_OR_UNAPPROVED');

  // Step 5: Post-render lint MUST exit 0
  assert.equal(runCli(['lint', vault]).status, 0);

  // Step 6: Reverted/reapproved control — removing 65-nested-array metadata while last-run.json still holds
  // TAMPER_OR_UNAPPROVED + spec_hash: null renders NOT_EVALUATED (never stale PASS)
  delete acmeChecksDoc.checks[0].metadata;
  writeJson(acmeChecksPath, acmeChecksDoc);

  const renderReverted = runCli(['render-lens', vault, '--json']);
  assert.equal(renderReverted.status, 0, renderReverted.stderr || renderReverted.stdout);
  const acmeRevertedMd = fs.readFileSync(acmeLensPath, 'utf8');
  assert.match(
    acmeRevertedMd,
    new RegExp(
      '\\| `acme-net-debt-ratio` \\|.*\\| `active` \\| `NOT_EVALUATED` \\| — \\| `<= 3\\.00` \\| `primary_xbrl` \\| `none` \\|'
    )
  );
  assert.equal(acmeRevertedMd.includes('`PASS`'), false);
  assert.equal(runCli(['lint', vault]).status, 0);
});

test('B4.1 negative controls: spec_hash null on non-TAMPER states and omitted spec_hash on TAMPER still fail closed with zero writes', (t) => {
  for (const state of ['PASS', 'BREACH', 'STALE', 'INCOMPLETE']) {
    const vault = copyFixtureVault(t);
    const acmePath = path.join(vault, 'lens/entities/acme-corp.md');
    const nordicPath = path.join(vault, 'lens/entities/nordic-ind.md');
    const acmeBefore = fs.readFileSync(acmePath, 'utf8');
    const nordicBefore = fs.readFileSync(nordicPath, 'utf8');

    writeJson(path.join(vault, 'state/last-run.json'), {
      schema_version: 1,
      ran_at: '2026-12-28T00:00:00Z',
      as_of: '2026-12-28',
      results: [
        {
          check_id: 'acme-net-debt-ratio',
          entity_id: 'acme-corp',
          state,
          spec_hash: null,
          evaluated_value: state === 'INCOMPLETE' ? null : '2.00000000',
        },
      ],
    });

    const cli = runCli(['render-lens', vault, '--json']);
    assert.equal(cli.status, 1, `Expected exit 1 for spec_hash: null with state ${state}`);
    const parsed = JSON.parse(cli.stdout);
    assert.equal(parsed.ok, false);
    assert.equal(parsed.code, 'UNBOUND_LAST_RUN_RESULT');
    assert.equal(fs.readFileSync(acmePath, 'utf8'), acmeBefore);
    assert.equal(fs.readFileSync(nordicPath, 'utf8'), nordicBefore);
  }

  // Omitted spec_hash even on TAMPER_OR_UNAPPROVED must still fail closed
  const vOmittedTamper = copyFixtureVault(t);
  const acmePath = path.join(vOmittedTamper, 'lens/entities/acme-corp.md');
  const nordicPath = path.join(vOmittedTamper, 'lens/entities/nordic-ind.md');
  const acmeBefore = fs.readFileSync(acmePath, 'utf8');
  const nordicBefore = fs.readFileSync(nordicPath, 'utf8');

  writeJson(path.join(vOmittedTamper, 'state/last-run.json'), {
    schema_version: 1,
    ran_at: '2026-12-28T00:00:00Z',
    as_of: '2026-12-28',
    results: [
      {
        check_id: 'acme-net-debt-ratio',
        entity_id: 'acme-corp',
        state: 'TAMPER_OR_UNAPPROVED',
        evaluated_value: null,
      },
    ],
  });

  const cliOmitted = runCli(['render-lens', vOmittedTamper, '--json']);
  assert.equal(cliOmitted.status, 1);
  const parsedOmitted = JSON.parse(cliOmitted.stdout);
  assert.equal(parsedOmitted.ok, false);
  assert.equal(parsedOmitted.code, 'UNBOUND_LAST_RUN_RESULT');
  assert.equal(fs.readFileSync(acmePath, 'utf8'), acmeBefore);
  assert.equal(fs.readFileSync(nordicPath, 'utf8'), nordicBefore);
});
