import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { lexJs, runGuard, stripJsComments } from '../scripts/clean-room-guard.mjs';

const REPO_ROOT = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '..'
);
const CLI_PATH = path.join(REPO_ROOT, 'bin', 'factvault.mjs');

const FIXTURE_FILES = [
  'LICENSE',
  'package.json',
  'README.md',
  'GLOSSARY.md',
  'AGENTS.md',
  'Makefile',
  '.github/workflows/ci.yml',
  'docs/adr/0001-split-mutability-public-vault.md',
  'docs/adr/0002-sha256-human-gated-checks.md',
  'docs/adr/0003-zero-dep-node-bigint-decimal-engine.md',
  'bin/factvault.mjs',
  'scripts/clean-room-guard.mjs',
];

function createValidFixture(t) {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'factvault-m0-'));
  t.after(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  for (const relPath of FIXTURE_FILES) {
    const srcPath = path.join(REPO_ROOT, relPath);
    const destPath = path.join(tmpDir, relPath);
    fs.mkdirSync(path.dirname(destPath), { recursive: true });
    fs.copyFileSync(srcPath, destPath);
  }

  const baseline = runGuard(tmpDir);
  assert.equal(
    baseline.ok,
    true,
    `Baseline fixture should pass: ${baseline.errors.join('; ')}`
  );
  return tmpDir;
}

test('runGuard passes on repository root', () => {
  const result = runGuard(REPO_ROOT);
  assert.equal(result.ok, true, `Unexpected guard errors: ${result.errors.join('; ')}`);
  assert.equal(result.errors.length, 0);
});

test('runGuard fails closed when package.json declares dependencies', (t) => {
  const tmpDir = createValidFixture(t);
  const pkgPath = path.join(tmpDir, 'package.json');
  const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
  pkg.dependencies = { 'synthetic-pkg': '^1.0.0' };
  fs.writeFileSync(pkgPath, JSON.stringify(pkg, null, 2));

  const result = runGuard(tmpDir);
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => e.includes('dependencies')));
});

test('runGuard fails closed when package.json declares devDependencies', (t) => {
  const tmpDir = createValidFixture(t);
  const pkgPath = path.join(tmpDir, 'package.json');
  const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
  pkg.devDependencies = {};
  fs.writeFileSync(pkgPath, JSON.stringify(pkg, null, 2));

  const result = runGuard(tmpDir);
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => e.includes('devDependencies')));
});

test('runGuard fails closed when node_modules or package-lock.json is present', (t) => {
  const tmpDir = createValidFixture(t);
  fs.mkdirSync(path.join(tmpDir, 'node_modules'), { recursive: true });
  fs.writeFileSync(path.join(tmpDir, 'package-lock.json'), '{}\n');

  const result = runGuard(tmpDir);
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => e.includes('node_modules')));
  assert.ok(result.errors.some((e) => e.includes('package-lock.json')));
});

test('runGuard fails closed when a .env file is added', (t) => {
  const tmpDir = createValidFixture(t);
  fs.writeFileSync(path.join(tmpDir, '.env'), 'SYNTHETIC=1\n');

  const result = runGuard(tmpDir);
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => e.includes('.env')));
});

test('runGuard fails closed when a synthetic secret token is present', (t) => {
  const tmpDir = createValidFixture(t);
  const syntheticToken = 'gh' + 'p_' + 'a'.repeat(36);
  fs.writeFileSync(
    path.join(tmpDir, 'notes.md'),
    `Synthetic token: ${syntheticToken}\n`
  );

  const result = runGuard(tmpDir);
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => e.includes('GitHub')));
});

test('runGuard fails closed when a local user path leak is present', (t) => {
  const tmpDir = createValidFixture(t);
  const syntheticLeak = '/Us' + 'ers/example/secret.txt';
  fs.writeFileSync(
    path.join(tmpDir, 'notes.md'),
    `Path leak: ${syntheticLeak}\n`
  );

  const result = runGuard(tmpDir);
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => e.includes('home path leak')));
});

test('runGuard fails closed on dynamic code execution in src/ or bin/', (t) => {
  const tmpDir = createValidFixture(t);
  fs.mkdirSync(path.join(tmpDir, 'src'), { recursive: true });
  const badEval = 'ev' + 'al("1 + 1");\n';
  const badFn = 'const fn = new ' + 'Func' + 'tion("return 1");\n';
  fs.writeFileSync(path.join(tmpDir, 'src', 'bad-eval.mjs'), badEval);
  fs.writeFileSync(path.join(tmpDir, 'bin', 'bad-fn.mjs'), badFn);

  const result = runGuard(tmpDir);
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => e.includes('src/bad-eval.mjs')));
  assert.ok(result.errors.some((e) => e.includes('bin/bad-fn.mjs')));
});

test('runGuard does not false-positive on benign identifiers like retrieval()', (t) => {
  const tmpDir = createValidFixture(t);
  fs.mkdirSync(path.join(tmpDir, 'src'), { recursive: true });
  fs.writeFileSync(
    path.join(tmpDir, 'src', 'benign.mjs'),
    'export function retrieval(x) { return x; }\nconst v = retrieval(1);\nexport { v };\n'
  );

  const result = runGuard(tmpDir);
  assert.equal(result.ok, true, `Unexpected guard errors: ${result.errors.join('; ')}`);
});

test('runGuard fails closed on network imports or calls in src/', (t) => {
  const tmpDir = createValidFixture(t);
  fs.mkdirSync(path.join(tmpDir, 'src'), { recursive: true });
  const badNetImport = 'import https from "node:' + 'https";\n';
  const badNetCall = 'const res = ' + 'fet' + 'ch("https://example.invalid");\n';
  fs.writeFileSync(path.join(tmpDir, 'src', 'net-import.mjs'), badNetImport);
  fs.writeFileSync(path.join(tmpDir, 'src', 'net-call.mjs'), badNetCall);

  const result = runGuard(tmpDir);
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => e.includes('src/net-import.mjs')));
  assert.ok(result.errors.some((e) => e.includes('src/net-call.mjs')));
});

test('runGuard fails closed when a required ADR is missing', (t) => {
  const tmpDir = createValidFixture(t);
  fs.rmSync(path.join(tmpDir, 'docs/adr/0002-sha256-human-gated-checks.md'));

  const result = runGuard(tmpDir);
  assert.equal(result.ok, false);
  assert.ok(
    result.errors.some((e) =>
      e.includes('docs/adr/0002-sha256-human-gated-checks.md')
    )
  );
});

test('runGuard fails closed when a canonical term is removed from GLOSSARY.md', (t) => {
  const tmpDir = createValidFixture(t);
  const glossaryPath = path.join(tmpDir, 'GLOSSARY.md');
  const updated = fs
    .readFileSync(glossaryPath, 'utf8')
    .replaceAll('Check State', 'Status Flag');
  fs.writeFileSync(glossaryPath, updated);

  const result = runGuard(tmpDir);
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => e.includes('Check State')));
});

test('runGuard fails closed when a symlink escapes the repository root', (t) => {
  const tmpDir = createValidFixture(t);
  const outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), 'factvault-out-'));
  t.after(() => {
    fs.rmSync(outsideDir, { recursive: true, force: true });
  });
  const outsideFile = path.join(outsideDir, 'outside.txt');
  fs.writeFileSync(outsideFile, 'outside\n');
  fs.symlinkSync(outsideFile, path.join(tmpDir, 'escape-link.txt'));

  const result = runGuard(tmpDir);
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => e.includes('escape-link.txt')));
});

test('CLI supports --help, -h, --version, -v and rejects unknown flags/commands', () => {
  const helpRes = spawnSync(process.execPath, [CLI_PATH, '--help'], {
    encoding: 'utf8',
  });
  assert.equal(helpRes.status, 0);
  for (const cmd of [
    'init',
    'lint',
    'check',
    'check activate',
    'render-lens',
    'breach',
    'ingest',
  ]) {
    assert.ok(
      helpRes.stdout.includes(cmd),
      `Expected --help output to mention "${cmd}"`
    );
  }

  const shortHelpRes = spawnSync(process.execPath, [CLI_PATH, '-h'], {
    encoding: 'utf8',
  });
  assert.equal(shortHelpRes.status, 0);
  assert.equal(shortHelpRes.stdout, helpRes.stdout);

  const versionRes = spawnSync(process.execPath, [CLI_PATH, '--version'], {
    encoding: 'utf8',
  });
  assert.equal(versionRes.status, 0);
  assert.match(versionRes.stdout.trim(), /^factvault 0\.0\.1$/);

  const shortVersionRes = spawnSync(process.execPath, [CLI_PATH, '-v'], {
    encoding: 'utf8',
  });
  assert.equal(shortVersionRes.status, 0);
  assert.equal(shortVersionRes.stdout, versionRes.stdout);

  const unknownFlagRes = spawnSync(process.execPath, [CLI_PATH, '--bogus'], {
    encoding: 'utf8',
  });
  assert.notEqual(unknownFlagRes.status, 0);
  assert.match(unknownFlagRes.stderr, /--help/);

  const unknownCmdRes = spawnSync(process.execPath, [CLI_PATH, 'unknown-cmd'], {
    encoding: 'utf8',
  });
  assert.notEqual(unknownCmdRes.status, 0);
  assert.match(unknownCmdRes.stderr, /--help/);

  const noArgsRes = spawnSync(process.execPath, [CLI_PATH], {
    encoding: 'utf8',
  });
  assert.notEqual(noArgsRes.status, 0);
  assert.match(noArgsRes.stderr, /--help/);
});

test('runGuard fails closed on IEEE-754 float coercion inside src/decimal/', (t) => {
  const num = 'Num' + 'ber';
  const pf = 'parse' + 'Float';
  const badSnippets = [
    ['bare-parsefloat.mjs', `export const x = ${pf}("0.1");\n`],
    ['spaced-parsefloat.mjs', `export const x = ${pf} ("0.1");\n`],
    ['global-parsefloat.mjs', `export const x = globalThis.${pf}("0.1");\n`],
    ['number-parsefloat.mjs', `export const x = ${num}.${pf}("0.1");\n`],
    ['bracket-parsefloat.mjs', `export const x = globalThis['${pf}']("0.1");\n`],
    ['string-destructure-parsefloat.mjs', `const { "${pf}": f } = globalThis; export const y = f("0.1");\n`],
    ['bare-number.mjs', `export const y = ${num}("0.1");\n`],
    ['paren-number.mjs', `export const y = (${num})("0.1");\n`],
    ['paren-call-number.mjs', `export const y = (${num}).call(null, "0.1");\n`],
    ['alias-number.mjs', `const convert = ${num}; export const y = convert("0.1");\n`],
    ['destructured-number.mjs', `const { ${num}: n } = globalThis; export const y = n("0.1");\n`],
    ['optional-number.mjs', `export const y = ${num}?.("0.1");\n`],
    ['new-number.mjs', `export const z = new ${num}(1);\n`],
    ['global-number.mjs', `export const y = globalThis.${num}(x);\n`],
    ['global-spaced-number.mjs', `export const y = globalThis . ${num} (x);\n`],
    ['global-alias-number.mjs', `const fn = globalThis.${num}; export const y = fn(x);\n`],
    ['window-number.mjs', `export const y = window . ${num} (x);\n`],
    ['self-number.mjs', `export const y = self . ${num} (x);\n`],
    ['bracket-number-single.mjs', `export const y = globalThis['${num}'](x);\n`],
    ['bracket-number-double.mjs', `export const y = globalThis [ "${num}" ] (x);\n`],
    ['bracket-number-template.mjs', `export const y = globalThis[\`${num}\`](x);\n`],
    ['bracket-number-escaped.mjs', `export const y = globalThis["\\u004eumber"](x);\n`],
    ['paren-bracket-number.mjs', `export const y = globalThis[("${num}")]("0.1");\n`],
    ['string-destructure-number.mjs', `const { "${num}": n } = globalThis; export const y = n("0.1");\n`],
    ['indirect-key-number.mjs', `const k = "${num}"; export const y = globalThis[k]("0.1");\n`],
    ['unicode-ident-number.mjs', `export const y = N\\u0075mber("0.1");\n`],
    ['nbsp-after-number.mjs', `export const y = ${num}\u00a0("0.1");\n`],
    ['u2028-after-number.mjs', `export const y = ${num}\u2028("0.1");\n`],
    ['u2029-after-number.mjs', `export const y = ${num}\u2029("0.1");\n`],
    ['es2019-u2028-in-string.mjs', `const s = "abc\u2028//"; export const y = ${num}("0.1");\n`],
    ['es2019-u2029-in-string.mjs', `const s = "abc\u2029//"; export const y = ${num}("0.1");\n`],
    ['crlf-line-continuation.mjs', `'line1\\` + `\r\n// not a comment'; ${num}("0.1");\n`],
    ['ls-u2028-comment.mjs', `// notes\u2028${num}("0.1");\n`],
    ['ps-u2029-comment.mjs', `// notes\u2029${num}("0.1");\n`],
    ['call-number.mjs', `export const y = ${num}.call(null, x);\n`],
    ['apply-number.mjs', `export const y = ${num} . apply (null, [x]);\n`],
    ['bind-number.mjs', `export const y = ${num} . bind (null);\n`],
    ['template-interp-number.mjs', `export const y = \`\${/* ok */ globalThis.${num}(x)}\`;\n`],
    ['string-comment-evasion.mjs', `const s = "/*"; export const y = globalThis.${num}(x); // */\n`],
    ['bare-pow.mjs', 'export const p = Math.' + 'pow(10, 2);\n'],
    ['spaced-pow.mjs', 'export const p = Math . ' + 'pow (10, 2);\n'],
    ['optional-pow.mjs', 'export const p = Math?.pow(10, 2);\n'],
    ['global-pow.mjs', 'export const p = globalThis.Math.' + 'pow(10, 2);\n'],
    ['bracket-pow.mjs', "export const p = Math['" + "pow'](10, 2);\n"],
    ['bracket-math-pow.mjs', 'export const p = globalThis["Math"]["pow"](10, 2);\n'],
    ['paren-bracket-math-pow.mjs', 'export const p = globalThis[("Math")][("pow")](10, 2);\n'],
    ['destructured-math.mjs', 'const { pow } = Math; export const p = pow(10, 2);\n'],
  ];

  for (const [filename, code] of badSnippets) {
    const tmpDir = createValidFixture(t);
    fs.mkdirSync(path.join(tmpDir, 'src', 'decimal'), { recursive: true });
    fs.writeFileSync(path.join(tmpDir, 'src', 'decimal', filename), code);

    const result = runGuard(tmpDir);
    assert.equal(result.ok, false, `Expected guard to fail for ${filename}`);
    assert.ok(
      result.errors.some((e) => e.includes(`src/decimal/${filename}`)),
      `Expected error mentioning src/decimal/${filename}, got: ${result.errors.join('; ')}`
    );
  }
});

test('runGuard catches CODE_SAFETY_RULES across line terminators and string continuations', (t) => {
  const ev = 'ev' + 'al';
  const badCodeFiles = [
    ['u2028-eval.mjs', `// note\u2028${ev}("1");\n`],
    ['crlf-cont-eval.mjs', `'line1\\` + `\r\n// not a comment'; ${ev}("1");\n`],
  ];

  for (const [filename, code] of badCodeFiles) {
    const tmpDir = createValidFixture(t);
    fs.mkdirSync(path.join(tmpDir, 'src'), { recursive: true });
    fs.writeFileSync(path.join(tmpDir, 'src', filename), code);

    const result = runGuard(tmpDir);
    assert.equal(result.ok, false, `Expected guard to fail for ${filename}`);
    assert.ok(
      result.errors.some((e) => e.includes(`src/${filename}`)),
      `Expected error mentioning src/${filename}, got: ${result.errors.join('; ')}`
    );
  }
});

test('runGuard fails closed on malformed or unterminated JS constructs without hanging', (t) => {
  const malformedFiles = [
    ['truncated-unicode-eof.mjs', 'const x = 1; \\u'],
    ['truncated-unicode-short.mjs', 'const x = \\u12;'],
    ['empty-unicode-brace.mjs', 'const x = \\u{};'],
    ['unterminated-string-eof.mjs', 'const x = "unterminated'],
    ['unterminated-string-lf.mjs', 'const x = "unterminated\nconst y = 1;\n'],
    ['unterminated-template.mjs', 'const x = `unterminated'],
    ['unterminated-block-comment.mjs', 'const x = 1; /* unterminated'],
  ];

  for (const [filename, code] of malformedFiles) {
    const tmpDir = createValidFixture(t);
    fs.mkdirSync(path.join(tmpDir, 'src', 'decimal'), { recursive: true });
    fs.writeFileSync(path.join(tmpDir, 'src', 'decimal', filename), code);

    const result = runGuard(tmpDir);
    assert.equal(result.ok, false, `Expected guard to fail closed for ${filename}`);
    assert.ok(
      result.errors.some((e) => e.includes(`src/decimal/${filename}`)),
      `Expected error mentioning src/decimal/${filename}, got: ${result.errors.join('; ')}`
    );
  }
});

test('runGuard ignores JS comments for code bans while keeping safe Number helpers and messages allowed', (t) => {
  const tmpDir = createValidFixture(t);
  fs.mkdirSync(path.join(tmpDir, 'src', 'decimal'), { recursive: true });
  const num = 'Num' + 'ber';
  const pf = 'parse' + 'Float';
  const content = [
    `// Never call ${num}("0.1"), ${pf}(x), or Math.pow(10, 2)`,
    `/* globalThis["Math"]["pow"](10, 2) ${num}(x) Math . pow(10, 2) ev` +
      `al("1") new Func` +
      `tion("1") */`,
    `export const msg = "${num} is forbidden";`,
    `export const tag = '[object ${num}]';`,
    'export function isValidScale(s) {',
    '  return typeof s === "number" && Number.isInteger(s) && Number.isSafeInteger(s) && !Number.isNaN(s) && Number.isFinite(s) && s <= Number.MAX_SAFE_INTEGER && s >= Number.MIN_SAFE_INTEGER;',
    '}',
    '',
  ].join('\n');
  fs.writeFileSync(path.join(tmpDir, 'src', 'decimal', 'check.mjs'), content);

  const result = runGuard(tmpDir);
  assert.equal(
    result.ok,
    true,
    `Unexpected guard errors: ${result.errors.join('; ')}`
  );

  // Verify scanner helpers directly
  const stripped = stripJsComments('const a = 1; // comment\u2028const b = 2;\n');
  assert.ok(stripped.includes('const b = 2;'));
  assert.equal(stripped.includes('comment'), false);
  const hashbangTokens = lexJs('#!/usr/bin/env node\nconst x = 10n;\n');
  assert.equal(hashbangTokens[0].type, 'identifier');
  assert.equal(hashbangTokens[0].value, 'const');
  const crlfTokens = lexJs(`'line1\\` + `\r\n// not a comment'; x;\n`);
  assert.equal(crlfTokens[0].type, 'string');
  assert.ok(crlfTokens[0].value.includes('// not a comment'));
  assert.equal(crlfTokens[2].type, 'identifier');
  assert.equal(crlfTokens[2].value, 'x');
});

test('runGuard still fails closed on secrets and local paths hidden inside JS comments', (t) => {
  const tmpDir = createValidFixture(t);
  fs.mkdirSync(path.join(tmpDir, 'src', 'decimal'), { recursive: true });
  const syntheticToken = 'gh' + 'p_' + 'b'.repeat(36);
  const syntheticLeak = '/Us' + 'ers/example/private.txt';
  fs.writeFileSync(
    path.join(tmpDir, 'src', 'decimal', 'comment-leak.mjs'),
    `// secret: ${syntheticToken}\n/* path: ${syntheticLeak} */\nexport const ok = 1n;\n`
  );

  const result = runGuard(tmpDir);
  assert.equal(result.ok, false);
  assert.ok(result.errors.some((e) => e.includes('GitHub')));
  assert.ok(result.errors.some((e) => e.includes('home path leak')));
});

test('Refs #9: clean-room-guard preserves fail-closed invariants at the non-AST scanner boundary', (t) => {
  const syntheticToken = 'gh' + 'p_' + 'c'.repeat(36);
  const syntheticLeak = '/Us' + 'ers/example/boundary.txt';
  const ev = 'ev' + 'al';

  // Raw secret/path scans operate on unstripped source even after obscure for-of / for-await regex shapes
  const tmpSecrets = createValidFixture(t);
  fs.mkdirSync(path.join(tmpSecrets, 'src'), { recursive: true });
  fs.writeFileSync(
    path.join(tmpSecrets, 'src', 'boundary-secret.mjs'),
    `export async function demo() {\n  for (class extends class {} {}.foo of /[//]/.exec('/')) { /* ${syntheticToken} */ }\n  for await (async of /[//]/.exec('/')) { /* ${syntheticLeak} */ }\n}\n`
  );
  const secRes = runGuard(tmpSecrets);
  assert.equal(secRes.ok, false);
  assert.ok(secRes.errors.some((e) => e.includes('GitHub')));
  assert.ok(secRes.errors.some((e) => e.includes('home path leak')));

  // Unescaped `/*` inside a regex character class fails closed as an unterminated block comment
  const tmpFailClosed = createValidFixture(t);
  fs.mkdirSync(path.join(tmpFailClosed, 'src'), { recursive: true });
  fs.writeFileSync(
    path.join(tmpFailClosed, 'src', 'unclosed-regex-comment.mjs'),
    `export const re = /[/*]/;\nexport const x = 1;\n`
  );
  const fcRes = runGuard(tmpFailClosed);
  assert.equal(fcRes.ok, false);
  assert.ok(
    fcRes.errors.some(
      (e) => e.includes('src/unclosed-regex-comment.mjs') && e.includes('Unterminated block comment')
    )
  );

  // Standard escaped regexes and benign for-of / for-await headers pass cleanly,
  // while forbidden calls in ordinary for-of headers, for-await headers, and loop bodies are caught
  const tmpBenign = createValidFixture(t);
  fs.mkdirSync(path.join(tmpBenign, 'src'), { recursive: true });
  fs.writeFileSync(
    path.join(tmpBenign, 'src', 'benign-loops.mjs'),
    [
      'export async function demo(items) {',
      '  const re = /\\/\\//;',
      '  for (const item of items) { if (re.test(String(item))) return 1; }',
      '  let async;',
      '  for await (async of items) { if (re.test(String(async))) return 2; }',
      '  return 0;',
      '}',
      '',
    ].join('\n')
  );
  const benignRes = runGuard(tmpBenign);
  assert.equal(benignRes.ok, true, `Unexpected guard errors: ${benignRes.errors.join('; ')}`);

  const forbiddenLoopCases = [
    [
      'bad-for-of-header.mjs',
      `export function demo() {\n  const re = /\\/\\//;\n  for (class extends class {} {}.foo of ${ev}("x")) { return re; }\n}\n`,
    ],
    [
      'bad-for-await-header.mjs',
      `export async function demo() {\n  const re = /\\/\\//;\n  let async;\n  for await (async of ${ev}("x")) { return re; }\n}\n`,
    ],
    [
      'bad-for-await-body.mjs',
      `export async function demo(items) {\n  const re = /\\/\\//;\n  let async;\n  for await (async of items) { ${ev}("1"); }\n  return re;\n}\n`,
    ],
  ];

  for (const [filename, code] of forbiddenLoopCases) {
    const tmpBadLoop = createValidFixture(t);
    fs.mkdirSync(path.join(tmpBadLoop, 'src'), { recursive: true });
    fs.writeFileSync(path.join(tmpBadLoop, 'src', filename), code);
    const badLoopRes = runGuard(tmpBadLoop);
    assert.equal(badLoopRes.ok, false, `Expected guard failure for ${filename}`);
    assert.ok(
      badLoopRes.errors.some(
        (e) => e.includes('Dynamic eval call forbidden') && e.includes(`src/${filename}`)
      ),
      `Expected "Dynamic eval call forbidden" for src/${filename}, got: ${badLoopRes.errors.join('; ')}`
    );
  }
});
