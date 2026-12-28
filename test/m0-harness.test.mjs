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
    ['string-destructure-parsefloat.mjs', `const { "${pf}": f } = globalThis; export const y = f("0.1");\n`],
    ['unicode-ident-number.mjs', `export const y = N\\u0075mber("0.1");\n`],
    ['nbsp-after-number.mjs', `export const y = ${num}\u00a0("0.1");\n`],
    ['u2028-after-number.mjs', `export const y = ${num}\u2028("0.1");\n`],
    ['u2029-after-number.mjs', `export const y = ${num}\u2029("0.1");\n`],
    ['es2019-u2028-in-string.mjs', `const s = "abc\u2028//"; export const y = ${num}("0.1");\n`],
    ['es2019-u2029-in-string.mjs', `const s = "abc\u2029//"; export const y = ${num}("0.1");\n`],
    ['contextual-of-div.mjs', `const of = 2; export const q = of / ${num}("0.1");\n`],
    ['for-of-regex-slashes.mjs', `for (const x of /[//]/.exec("/")) ${num}("0.1");\n`],
    ['for-await-of-regex.mjs', `async function run() { for await (const x of /[//]/.exec("/")) ${num}("0.1"); }\n`],
    ['for-const-of-of-regex.mjs', `for (const of of /[//]/.exec("/")) ${num}("0.1");\n`],
    ['for-bare-of-of-regex.mjs', `for (of of /[//]/.exec("/")) ${num}("0.1");\n`],
    ['for-array-destructure-default-of.mjs', `for (const [a = 1] of /[//]/.exec("/")) ${num}("0.1");\n`],
    ['for-object-destructure-default-of.mjs', `for (const { a = 1 } of /[//]/.exec("/")) ${num}("0.1");\n`],
    ['for-c-style-let-of-div.mjs', `for (let of = 2; of / ${num}("0.1"); ) {}\n`],
    ['for-of-rhs-of-div.mjs', `for (x of of / ${num}("0.1")) {}\n`],
    ['for-c-style-bare-of-div.mjs', `for (of / ${num}("0.1"); false; ) {}\n`],
    ['for-obj-let-of-regex.mjs', `const obj = {}; for (obj.let of /[//]/.exec("/")) ${num}("0.1");\n`],
    ['for-obj-var-of-regex.mjs', `const obj = {}; for (obj.var of /[//]/.exec("/")) ${num}("0.1");\n`],
    ['for-obj-const-of-regex.mjs', `const obj = {}; for (obj.const of /[//]/.exec("/")) ${num}("0.1");\n`],
    ['for-obj-of-of-regex.mjs', `const obj = {}; for (obj.of of /[//]/.exec("/")) ${num}("0.1");\n`],
    ['for-1-plus-of-div.mjs', `const of = 2; for (1 + of / ${num}("0.1") / 2; false; ) {}\n`],
    ['for-a-plus-of-div.mjs', `const of = 2; const a = 1; for (a + of / ${num}("0.1") / 2; false; ) {}\n`],
    ['obj-return-prop-div.mjs', `const obj = { return: 2 }; export const q = obj.return / ${num}("0.1") / 2;\n`],
    ['obj-if-prop-div.mjs', `const obj = { if: () => 2 }; export const q = obj.if(true) / ${num}("0.1") / 2;\n`],
    ['for-regex-member-of.mjs', `for (/a/.lastIndex of /[//]/.exec("/")) ${num}("0.1");\n`],
    ['for-fn-member-of.mjs', `for (function(){}.foo of /[//]/.exec("/")) ${num}("0.1");\n`],
    ['for-async-fn-member-of.mjs', `for (async function(){}.foo of /[//]/.exec("/")) ${num}("0.1");\n`],
    ['for-class-member-of.mjs', `for (class{}.foo of /[//]/.exec("/")) ${num}("0.1");\n`],
    ['for-tagged-template-member-of.mjs', `const tag = () => ({ value: "" }); for (tag\`x\`.value of /[//]/.exec("/")) ${num}("0.1");\n`],
    ['for-tagged-interp-template-member-of.mjs', `const tag = () => ({ value: "" }); for (tag\`a\${1}b\`.value of /[//]/.exec("/")) ${num}("0.1");\n`],
    ['for-string-member-of.mjs', `for ("a".x of /[//]/.exec("/")) ${num}("0.1");\n`],
    ['for-call-of.mjs', `for (fn() of /[//]/.exec("/")) ${num}("0.1");\n`],
    ['for-regex-plus-of-div.mjs', `const of = 2; for (/a/ + of / ${num}("0.1") / 2; false; ) {}\n`],
    ['fn-expr-div.mjs', `export const q = function() {} / ${num}("0.1");\n`],
    ['async-fn-expr-div.mjs', `export const q = async function() {} / ${num}("0.1");\n`],
    ['class-expr-div.mjs', `export const q = class {} / ${num}("0.1");\n`],
    ['fn-decl-then-regex.mjs', `const q = 1; function f() {} /[/*]/.test("a"); export const y = ${num}("0.1");\n`],
    ['call-number.mjs', `export const y = ${num}.call(null, x);\n`],
    ['apply-number.mjs', `export const y = ${num} . apply (null, [x]);\n`],
    ['bind-number.mjs', `export const y = ${num} . bind (null);\n`],
    ['template-interp-number.mjs', `export const y = \`\${/* ok */ globalThis.${num}(x)}\`;\n`],
    ['string-comment-evasion.mjs', `const s = "/*"; export const y = globalThis.${num}(x); // */\n`],
    ['regex-comment-evasion.mjs', `const r = /\\/\\*/; export const y = globalThis.${num}(x); // */\n`],
    ['if-regex-block-star.mjs', `if (true) /[/*]/.test("a"); ${num}("0.1");\n`],
    ['div-then-regex-slashes.mjs', `const q = 3 / /[//]/.test("/"); ${num}("0.1");\n`],
    ['ls-u2028-comment.mjs', `// notes\u2028${num}("0.1");\n`],
    ['ps-u2029-comment.mjs', `// notes\u2029${num}("0.1");\n`],
    ['crlf-line-continuation.mjs', `'line1\\` + `\r\n// not a comment'; ${num}("0.1");\n`],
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

test('runGuard catches CODE_SAFETY_RULES after control-paren regex and line terminators', (t) => {
  const ev = 'ev' + 'al';
  const badCodeFiles = [
    ['if-regex-eval.mjs', `if (true) /[/*]/.test("a"); ${ev}("1");\n`],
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
    ['unterminated-regex.mjs', 'const x = /unterminated\nconst y = 1;\n'],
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
    'export const slashRegex = /https?:\\/\\//;',
    'export function safeForOf() { for (const x of /[/*]/.exec("*")) { void x; } }',
    'export function safeForObjLet() { const obj = {}; for (obj.let of /[/*]/.exec("*")) { void obj; } }',
    'export function safeForExprOf1() { const of = 2; for (1 + of / 2; false; ) {} }',
    'export function safeForExprOf2() { const of = 2; const a = 1; for (a + of / 2; false; ) {} }',
    'export function safeForRegexMember() { for (/a/.lastIndex of /[/*]/.exec("*")) {} }',
    'export function safeForFnMember() { for (function(){}.foo of /[/*]/.exec("*")) {} }',
    'export function safeForAsyncFnMember() { for (async function(){}.foo of /[/*]/.exec("*")) {} }',
    'export function safeForClassMember() { for (class{}.foo of /[/*]/.exec("*")) {} }',
    'export function safeForTagMember() { const tag = () => ({ value: "" }); for (tag`x`.value of /[/*]/.exec("*")) {} }',
    'export function safeForTagInterpMember() { const tag = () => ({ value: "" }); for (tag`a${1}b`.value of /[/*]/.exec("*")) {} }',
    'export function safeForRegexPlusOf() { const of = 2; for (/a/ + of / 2; false; ) {} }',
    '',
  ].join('\n');
  fs.writeFileSync(path.join(tmpDir, 'src', 'decimal', 'check.mjs'), content);

  const result = runGuard(tmpDir);
  assert.equal(
    result.ok,
    true,
    `Unexpected guard errors: ${result.errors.join('; ')}`
  );

  // Verify lexer + comment stripper directly on tricky ECMAScript constructs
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

  const ifRegexTokens = lexJs('if (true) /[/*]/.test("a"); x;\n');
  assert.ok(ifRegexTokens.some((tok) => tok.type === 'regex' && tok.value === '/[/*]/'));
  assert.ok(ifRegexTokens.some((tok) => tok.type === 'identifier' && tok.value === 'x'));

  const divRegexTokens = lexJs('const q = 3 / /[//]/.test("/"); x;\n');
  assert.ok(divRegexTokens.some((tok) => tok.type === 'punctuator' && tok.value === '/'));
  assert.ok(divRegexTokens.some((tok) => tok.type === 'regex' && tok.value === '/[//]/'));
  assert.ok(divRegexTokens.some((tok) => tok.type === 'identifier' && tok.value === 'x'));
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
