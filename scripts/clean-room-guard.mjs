#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const FORBIDDEN_DEP_KEYS = ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'];
const FORBIDDEN_LOCKFILES = new Set(['package-lock.json', 'yarn.lock', 'pnpm-lock.yaml']);
const FORBIDDEN_EXTENSIONS = new Set(['.sqlite', '.db', '.pem', '.key']);
const CANONICAL_GLOSSARY_TERMS = [
  'World', 'Fact', 'Disputed Claim', 'Entity', 'Lens',
  'Decimal Check', 'Check Breach', 'Provenance Tier', 'Check State',
];
const REQUIRED_NON_EMPTY_FILES = [
  'LICENSE', 'README.md', 'GLOSSARY.md',
  'docs/adr/0001-split-mutability-public-vault.md',
  'docs/adr/0002-sha256-human-gated-checks.md',
  'docs/adr/0003-zero-dep-node-bigint-decimal-engine.md',
  'AGENTS.md', 'Makefile', '.github/workflows/ci.yml',
];

const SECRET_RULES = [
  { name: 'Private key header', regex: new RegExp('-----' + 'BEGIN [A-Z0-9 ]*PRIVATE KEY' + '-----') },
  { name: 'GitHub classic token', regex: new RegExp('\\b' + 'gh' + '[pousr]_' + '[A-Za-z0-9_]{20,}\\b') },
  { name: 'GitHub fine-grained token', regex: new RegExp('\\b' + 'github_' + 'pat_[A-Za-z0-9_]{20,}\\b') },
  { name: 'Google API key', regex: new RegExp('\\b' + 'AI' + 'za[0-9A-Za-z_-]{20,}\\b') },
  { name: 'Secret API key (sk-)', regex: new RegExp('\\b' + 'sk' + '-(?:proj-)?[A-Za-z0-9_-]{20,}\\b') },
  { name: 'Slack token', regex: new RegExp('\\b' + 'xox' + '[baprs]-[A-Za-z0-9-]{10,}\\b') },
  { name: 'Slack webhook URL', regex: new RegExp('https://' + 'hooks\\.slack\\.com/services/[^\\s"\'<>]+') },
  { name: 'Discord webhook URL', regex: new RegExp('https://(?:ptb\\.|canary\\.)?' + 'discord(?:app)?\\.com/api/webhooks/[^\\s"\'<>]+') },
];

const LOCAL_PATH_RULES = [
  { name: 'macOS home path leak', regex: new RegExp('(?<![A-Za-z0-9_])/' + 'Users/[A-Za-z0-9._-]+') },
  { name: 'Linux home path leak', regex: new RegExp('(?<![A-Za-z0-9_])/' + 'home/[A-Za-z0-9._-]+') },
  { name: 'Windows home path leak', regex: new RegExp('[A-Za-z]:\\\\' + 'Users\\\\[A-Za-z0-9._-]+') },
];

const CODE_SAFETY_RULES = [
  { name: 'Dynamic eval call', regex: new RegExp('\\b' + 'ev' + 'al\\s*\\(') },
  { name: 'Dynamic Function constructor', regex: new RegExp('\\bnew\\s+' + 'Func' + 'tion\\s*\\(') },
  { name: 'Network fetch call', regex: new RegExp('\\b' + 'fet' + 'ch\\s*\\(') },
  { name: 'Node network module import', regex: new RegExp('node:(?:' + 'http|https|net|dgram' + ')\\b') },
];

const PARSE_FLOAT_IDENT = 'parse' + 'Float';
const NUMBER_IDENT = 'Num' + 'ber';
const MATH_IDENT = 'Math';
const ALLOWED_NUMBER_STATIC_PROPS = new Set([
  'isInteger', 'isSafeInteger', 'isNaN', 'isFinite', 'MAX_SAFE_INTEGER', 'MIN_SAFE_INTEGER',
]);
const FORBIDDEN_DECIMAL_LITERAL_KEYS = new Set([PARSE_FLOAT_IDENT, MATH_IDENT, 'pow', NUMBER_IDENT]);

const SPACE_SEPARATOR_RE = /^\p{Space_Separator}$/u;
const ID_START_RE = /^[\p{ID_Start}$_]$/u;
const ID_CONTINUE_RE = /^[\p{ID_Continue}$\u200c\u200d]$/u;
const SIMPLE_ESCAPES = { n: '\n', r: '\r', t: '\t', b: '\b', f: '\f', v: '\v', '0': '\0' };

const isLineTerminator = (ch) => ch === '\n' || ch === '\r' || ch === '\u2028' || ch === '\u2029';
const isJsWhitespace = (ch) =>
  ch === ' ' || ch === '\t' || ch === '\f' || ch === '\v' ||
  ch === '\u00a0' || ch === '\ufeff' || isLineTerminator(ch) || SPACE_SEPARATOR_RE.test(ch);

function parseUnicodeEscape(source, index) {
  if (source[index + 2] === '{') {
    const close = source.indexOf('}', index + 3);
    const hex = close === -1 ? '' : source.slice(index + 3, close);
    if (close === -1 || !/^[0-9a-fA-F]+$/.test(hex)) {
      return { ok: false, reason: 'Invalid unicode escape' };
    }
    const cp = parseInt(hex, 16);
    if (!Number.isInteger(cp) || cp < 0 || cp > 0x10ffff) {
      return { ok: false, reason: 'Out-of-range unicode escape' };
    }
    return { ok: true, decoded: String.fromCodePoint(cp), endIndex: close + 1 };
  }
  const hex = index + 6 <= source.length ? source.slice(index + 2, index + 6) : '';
  if (!/^[0-9a-fA-F]{4}$/.test(hex)) {
    return { ok: false, reason: index + 6 > source.length ? 'Truncated unicode escape' : 'Invalid unicode escape' };
  }
  return { ok: true, decoded: String.fromCharCode(parseInt(hex, 16)), endIndex: index + 6 };
}

function decodeStringContent(rawBody) {
  if (!rawBody.includes('\\')) return rawBody;
  let out = '';
  for (let i = 0; i < rawBody.length; i += 1) {
    const ch = rawBody[i];
    if (ch !== '\\' || i + 1 >= rawBody.length) {
      out += ch;
      continue;
    }
    const next = rawBody[i + 1];
    if (next === '\r' && rawBody[i + 2] === '\n') {
      i += 2;
    } else if (isLineTerminator(next)) {
      i += 1;
    } else if (next === 'x' && i + 3 < rawBody.length && /^[0-9a-fA-F]{2}$/.test(rawBody.slice(i + 2, i + 4))) {
      out += String.fromCharCode(parseInt(rawBody.slice(i + 2, i + 4), 16));
      i += 3;
    } else if (next === 'u') {
      const esc = parseUnicodeEscape(rawBody, i);
      if (esc.ok) {
        out += esc.decoded;
        i = esc.endIndex - 1;
      } else {
        out += next;
        i += 1;
      }
    } else {
      out += Object.prototype.hasOwnProperty.call(SIMPLE_ESCAPES, next) ? SIMPLE_ESCAPES[next] : next;
      i += 1;
    }
  }
  return out;
}

/**
 * Bounded zero-dependency static hygiene scanner for JS comments, strings,
 * templates, and identifiers. Intentionally does not implement full ECMAScript
 * InputElementRegExp vs InputElementDiv parsing (Refs #9: obscure regex-literal
 * vs division cases such as `for-of` headers with nested `class extends`
 * heritage expressions and `for await (async of ...)` target disambiguation).
 * `runGuard` still scans raw unstripped text of non-binary files for secrets
 * and local paths, reports lexer errors it detects (unterminated strings,
 * template literals/expressions, block comments, and invalid Unicode identifier
 * escapes; `node --check` handles full JS syntax validation separately), and
 * enforces `src/decimal/` bans on `parseFloat`/`Math`/`pow`/`Number` string or
 * no-substitution template literals and `parseFloat`/`Math` identifiers, with a
 * static-member allowlist for `Number`.
 */
function scanJs(source) {
  const tokens = [];
  const out = [];
  const lexerErrors = [];
  const templateBraceDepths = [];
  const len = source.length;
  let i = 0;

  if (len >= 2 && source[0] === '#' && source[1] === '!') {
    while (i < len && !isLineTerminator(source[i])) {
      out.push(' ');
      i += 1;
    }
  }

  function advanceEscape() {
    out.push('\\');
    i += 1;
    if (i >= len) return false;
    if (source[i] === '\r' && i + 1 < len && source[i + 1] === '\n') {
      out.push('\r', '\n');
      i += 2;
    } else {
      out.push(source[i]);
      i += 1;
    }
    return true;
  }

  function scanTemplateChunk(startCh) {
    const start = i;
    out.push(startCh);
    i += 1;
    while (i < len) {
      const c = source[i];
      if (c === '\\') {
        if (!advanceEscape()) break;
        continue;
      }
      if (c === '$' && i + 1 < len && source[i + 1] === '{') {
        out.push('$', '{');
        i += 2;
        tokens.push({ type: 'template', value: source.slice(start, i), isNoSub: false });
        templateBraceDepths.push(1);
        return;
      }
      out.push(c);
      i += 1;
      if (c === '`') {
        tokens.push({ type: 'template', value: source.slice(start, i), isNoSub: startCh === '`' });
        return;
      }
    }
    lexerErrors.push('Unterminated template literal');
    tokens.push({ type: 'template', value: source.slice(start, i), isNoSub: false });
  }

  function scanNext() {
    const ch = source[i];
    const next = i + 1 < len ? source[i + 1] : '';

    if (isJsWhitespace(ch)) {
      out.push(ch);
      i += 1;
      return;
    }
    if (ch === '/' && next === '/') {
      out.push(' ', ' ');
      i += 2;
      while (i < len && !isLineTerminator(source[i])) {
        out.push(' ');
        i += 1;
      }
      return;
    }
    if (ch === '/' && next === '*') {
      out.push(' ', ' ');
      i += 2;
      let closed = false;
      while (i < len) {
        if (source[i] === '*' && i + 1 < len && source[i + 1] === '/') {
          out.push(' ', ' ');
          i += 2;
          closed = true;
          break;
        }
        out.push(isLineTerminator(source[i]) ? source[i] : ' ');
        i += 1;
      }
      if (!closed) lexerErrors.push('Unterminated block comment');
      return;
    }
    if (ch === '\'' || ch === '"') {
      const start = i;
      out.push(ch);
      i += 1;
      let closed = false;
      while (i < len) {
        const c = source[i];
        if (c === '\\') {
          if (!advanceEscape()) break;
          continue;
        }
        out.push(c);
        i += 1;
        if (c === ch) {
          closed = true;
          break;
        }
        if (c === '\n' || c === '\r') break;
      }
      if (!closed) lexerErrors.push('Unterminated string literal');
      tokens.push({ type: 'string', value: source.slice(start, i) });
      return;
    }
    if (
      ch === '`' ||
      (ch === '}' && templateBraceDepths.length > 0 && templateBraceDepths[templateBraceDepths.length - 1] === 1)
    ) {
      if (ch === '}') templateBraceDepths.pop();
      scanTemplateChunk(ch);
      return;
    }

    const firstChar = String.fromCodePoint(source.codePointAt(i));
    if (ID_START_RE.test(firstChar) || (ch === '\\' && next === 'u')) {
      let ident = '';
      let isFirst = true;
      let failed = false;
      while (i < len) {
        if (source[i] === '\\' && source[i + 1] === 'u') {
          const esc = parseUnicodeEscape(source, i);
          const valid = esc.ok && (isFirst ? ID_START_RE.test(esc.decoded) : ID_CONTINUE_RE.test(esc.decoded));
          if (!valid) {
            lexerErrors.push(esc.ok ? 'Invalid decoded identifier character' : esc.reason);
            out.push('\\', 'u');
            i += 2;
            failed = true;
            break;
          }
          for (let k = i; k < esc.endIndex; k += 1) out.push(source[k]);
          ident += esc.decoded;
          i = esc.endIndex;
          isFirst = false;
          continue;
        }
        const cpChar = String.fromCodePoint(source.codePointAt(i));
        if (!(isFirst ? ID_START_RE.test(cpChar) : ID_CONTINUE_RE.test(cpChar))) break;
        for (let k = 0; k < cpChar.length; k += 1) out.push(source[i + k]);
        ident += cpChar;
        i += cpChar.length;
        isFirst = false;
      }
      if (!failed && ident.length > 0) tokens.push({ type: 'identifier', value: ident });
      return;
    }

    if (ch === '{' && templateBraceDepths.length > 0) {
      templateBraceDepths[templateBraceDepths.length - 1] += 1;
    } else if (ch === '}' && templateBraceDepths.length > 0) {
      templateBraceDepths[templateBraceDepths.length - 1] -= 1;
    }
    if (ch === '?' && next === '.') {
      out.push('?', '.');
      i += 2;
      tokens.push({ type: 'punctuator', value: '?.' });
      return;
    }
    out.push(ch);
    i += 1;
    tokens.push({ type: 'punctuator', value: ch });
  }

  while (i < len) {
    const startIndex = i;
    scanNext();
    if (i <= startIndex) {
      lexerErrors.push(`Scanner failed to advance at offset ${startIndex}`);
      out.push(source[startIndex]);
      i = startIndex + 1;
    }
  }
  if (templateBraceDepths.length > 0) lexerErrors.push('Unterminated template literal expression');
  return { tokens, stripped: out.join(''), lexerErrors };
}

export const lexJs = (source) => scanJs(source).tokens;
export const stripJsComments = (source) => scanJs(source).stripped;

function checkDecimalEngineTokens(tokens, relPath, errors) {
  for (let idx = 0; idx < tokens.length; idx += 1) {
    const tok = tokens[idx];
    const prev = idx > 0 ? tokens[idx - 1] : null;
    const next = idx + 1 < tokens.length ? tokens[idx + 1] : null;
    const next2 = idx + 2 < tokens.length ? tokens[idx + 2] : null;

    if (tok.type === 'string' || (tok.type === 'template' && tok.isNoSub)) {
      const decoded = decodeStringContent(tok.value.slice(1, -1));
      if (FORBIDDEN_DECIMAL_LITERAL_KEYS.has(decoded)) {
        errors.push(`IEEE-754 forbidden literal "${decoded}" in ${relPath}`);
      }
      continue;
    }
    if (tok.type !== 'identifier') continue;
    if (tok.value === PARSE_FLOAT_IDENT) {
      errors.push(`IEEE-754 parseFloat reference forbidden in ${relPath}`);
    } else if (tok.value === MATH_IDENT) {
      errors.push(`IEEE-754 Math reference forbidden in ${relPath}`);
    } else if (tok.value === NUMBER_IDENT) {
      const isPropertyName = prev?.type === 'punctuator' && (prev.value === '.' || prev.value === '?.');
      const isNewCtor = prev?.type === 'identifier' && prev.value === 'new';
      const isAllowedStatic =
        !isPropertyName &&
        !isNewCtor &&
        next?.type === 'punctuator' &&
        next.value === '.' &&
        next2?.type === 'identifier' &&
        ALLOWED_NUMBER_STATIC_PROPS.has(next2.value);
      if (!isAllowedStatic) errors.push(`IEEE-754 Number usage forbidden in ${relPath}`);
    }
  }
}

const escapeRegex = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const toPosixRelPath = (rootDir, fullPath) => path.relative(rootDir, fullPath).split(path.sep).join('/');
const isJsExt = (relPath) => relPath.endsWith('.mjs') || relPath.endsWith('.js') || relPath.endsWith('.cjs');
const isCodeGuardTarget = (relPath) =>
  (relPath.startsWith('src/') || relPath.startsWith('bin/') || relPath.startsWith('test/')) && isJsExt(relPath);
const isDecimalEngineTarget = (relPath) => relPath.startsWith('src/decimal/') && isJsExt(relPath);

function isBinaryBuffer(buf) {
  const limit = Math.min(buf.length, 8192);
  for (let i = 0; i < limit; i += 1) {
    if (buf[i] === 0) return true;
  }
  return false;
}

function checkPackageJson(rootDir, errors) {
  const pkgPath = path.join(rootDir, 'package.json');
  if (!fs.existsSync(pkgPath)) {
    errors.push('Missing required file: package.json');
    return;
  }
  let pkg;
  try {
    pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
  } catch (err) {
    errors.push(`Invalid JSON in package.json: ${err.message}`);
    return;
  }
  if (!pkg || typeof pkg !== 'object' || Array.isArray(pkg)) {
    errors.push('package.json must contain a JSON object');
    return;
  }
  for (const depKey of FORBIDDEN_DEP_KEYS) {
    if (Object.prototype.hasOwnProperty.call(pkg, depKey)) {
      errors.push(`package.json must not declare "${depKey}"`);
    }
  }
  if (pkg.type !== 'module') errors.push('package.json must set "type": "module"');
  const nodeEngine = pkg.engines?.node;
  if (typeof nodeEngine !== 'string' || !/^>=\s*22(\.\d+){0,2}$/.test(nodeEngine.trim())) {
    errors.push('package.json must set "engines.node" to ">=22" (or ">=22.x.y")');
  }
}

function checkRequiredArtifacts(rootDir, errors) {
  for (const relPath of REQUIRED_NON_EMPTY_FILES) {
    const fullPath = path.join(rootDir, relPath);
    if (!fs.existsSync(fullPath)) {
      errors.push(`Missing required M0 artifact: ${relPath}`);
      continue;
    }
    if (!fs.lstatSync(fullPath).isFile()) {
      errors.push(`Required M0 artifact is not a regular file: ${relPath}`);
      continue;
    }
    const content = fs.readFileSync(fullPath, 'utf8');
    if (content.trim().length === 0) {
      errors.push(`Required M0 artifact is empty: ${relPath}`);
      continue;
    }
    if (relPath === 'LICENSE') {
      if (!content.includes('Apache License') || !content.includes('Version 2.0')) {
        errors.push('LICENSE must contain "Apache License" and "Version 2.0"');
      }
    } else if (relPath === 'README.md') {
      const lower = content.toLowerCase();
      if (!lower.includes('disclaimer') || !lower.includes('not investment advice')) {
        errors.push('README.md must include a non-advice disclaimer stating it is not investment advice');
      }
    } else if (relPath === 'GLOSSARY.md') {
      for (const term of CANONICAL_GLOSSARY_TERMS) {
        const termPattern = new RegExp(`(?:^#+\\s+(?:\\*\\*)?|\\*\\*)${escapeRegex(term)}(?:\\*\\*)?(?:\\s|$|:)`, 'm');
        if (!termPattern.test(content)) errors.push(`GLOSSARY.md is missing canonical term: "${term}"`);
      }
    }
  }
}

function walkAndScan(rootDir, realRoot, currentDir, errors) {
  const entries = fs.readdirSync(currentDir, { withFileTypes: true });
  entries.sort((a, b) => a.name.localeCompare(b.name));

  for (const entry of entries) {
    if (entry.name === '.git' && (entry.isDirectory() || (currentDir === realRoot && entry.isFile()))) continue;
    const fullPath = path.join(currentDir, entry.name);
    const relPath = toPosixRelPath(rootDir, fullPath);

    if (entry.isSymbolicLink()) {
      try {
        const resolved = fs.realpathSync(fullPath);
        if (resolved !== realRoot && !resolved.startsWith(realRoot + path.sep)) {
          errors.push(`Symlink escapes repository root: ${relPath}`);
        }
      } catch {
        errors.push(`Broken symlink detected: ${relPath}`);
      }
      continue;
    }
    if (entry.isDirectory()) {
      if (entry.name === 'node_modules') {
        errors.push(`Forbidden dependency directory present: ${relPath}`);
        continue;
      }
      walkAndScan(rootDir, realRoot, fullPath, errors);
      continue;
    }
    if (!entry.isFile()) continue;

    const lowerName = entry.name.toLowerCase();
    const ext = path.extname(lowerName);
    if (FORBIDDEN_LOCKFILES.has(lowerName)) errors.push(`Forbidden lockfile present: ${relPath}`);
    if (lowerName === '.env' || lowerName.startsWith('.env.')) errors.push(`Forbidden environment file present: ${relPath}`);
    if (FORBIDDEN_EXTENSIONS.has(ext)) errors.push(`Forbidden sensitive or database file present: ${relPath}`);
    if (lowerName.startsWith('id_rsa')) errors.push(`Forbidden SSH private key file present: ${relPath}`);

    const buf = fs.readFileSync(fullPath);
    if (isBinaryBuffer(buf)) continue;
    const text = buf.toString('utf8');

    for (const rule of SECRET_RULES) {
      if (rule.regex.test(text)) errors.push(`${rule.name} detected in ${relPath}`);
    }
    for (const rule of LOCAL_PATH_RULES) {
      if (rule.regex.test(text)) errors.push(`${rule.name} detected in ${relPath}`);
    }

    const checkCodeSafety = isCodeGuardTarget(relPath);
    const checkDecimalEngine = isDecimalEngineTarget(relPath);
    if (checkCodeSafety || checkDecimalEngine) {
      const { tokens, stripped, lexerErrors } = scanJs(text);
      for (const lexErr of lexerErrors) errors.push(`JS scanner error (${lexErr}) in ${relPath}`);
      if (checkCodeSafety) {
        for (const rule of CODE_SAFETY_RULES) {
          if (rule.regex.test(stripped)) errors.push(`${rule.name} forbidden in ${relPath}`);
        }
      }
      if (checkDecimalEngine) checkDecimalEngineTokens(tokens, relPath, errors);
    }
  }
}

export function runGuard(rootDir) {
  const errors = [];
  if (!rootDir || !fs.existsSync(rootDir)) {
    return { ok: false, errors: [`Target directory does not exist: ${rootDir}`] };
  }
  let realRoot;
  try {
    realRoot = fs.realpathSync(rootDir);
  } catch (err) {
    return { ok: false, errors: [`Cannot resolve target directory: ${err.message}`] };
  }
  if (!fs.statSync(realRoot).isDirectory()) {
    return { ok: false, errors: [`Target path is not a directory: ${rootDir}`] };
  }
  checkPackageJson(realRoot, errors);
  checkRequiredArtifacts(realRoot, errors);
  walkAndScan(realRoot, realRoot, realRoot, errors);
  return { ok: errors.length === 0, errors };
}

const isDirectRun = Boolean(process.argv[1]) && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isDirectRun) {
  const targetDir = process.argv[2] ? path.resolve(process.argv[2]) : process.cwd();
  const result = runGuard(targetDir);
  if (!result.ok) {
    process.stderr.write('clean-room-guard: FAIL\n');
    for (const err of result.errors) process.stderr.write(`  - ${err}\n`);
    process.exit(1);
  }
  process.stdout.write('clean-room-guard: PASS\n');
}
