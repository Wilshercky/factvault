#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const FORBIDDEN_DEP_KEYS = [
  'dependencies',
  'devDependencies',
  'optionalDependencies',
  'peerDependencies',
];

const FORBIDDEN_LOCKFILES = new Set([
  'package-lock.json',
  'yarn.lock',
  'pnpm-lock.yaml',
]);

const FORBIDDEN_EXTENSIONS = new Set(['.sqlite', '.db', '.pem', '.key']);

const CANONICAL_GLOSSARY_TERMS = [
  'World',
  'Fact',
  'Disputed Claim',
  'Entity',
  'Lens',
  'Decimal Check',
  'Check Breach',
  'Provenance Tier',
  'Check State',
];

const REQUIRED_NON_EMPTY_FILES = [
  'LICENSE',
  'README.md',
  'GLOSSARY.md',
  'docs/adr/0001-split-mutability-public-vault.md',
  'docs/adr/0002-sha256-human-gated-checks.md',
  'docs/adr/0003-zero-dep-node-bigint-decimal-engine.md',
  'AGENTS.md',
  'Makefile',
  '.github/workflows/ci.yml',
];

const SECRET_RULES = [
  {
    name: 'Private key header',
    regex: new RegExp('-----' + 'BEGIN [A-Z0-9 ]*PRIVATE KEY' + '-----'),
  },
  {
    name: 'GitHub classic token',
    regex: new RegExp('\\b' + 'gh' + '[pousr]_' + '[A-Za-z0-9_]{20,}\\b'),
  },
  {
    name: 'GitHub fine-grained token',
    regex: new RegExp('\\b' + 'github_' + 'pat_[A-Za-z0-9_]{20,}\\b'),
  },
  {
    name: 'Google API key',
    regex: new RegExp('\\b' + 'AI' + 'za[0-9A-Za-z_-]{20,}\\b'),
  },
  {
    name: 'Secret API key (sk-)',
    regex: new RegExp('\\b' + 'sk' + '-(?:proj-)?[A-Za-z0-9_-]{20,}\\b'),
  },
  {
    name: 'Slack token',
    regex: new RegExp('\\b' + 'xox' + '[baprs]-[A-Za-z0-9-]{10,}\\b'),
  },
  {
    name: 'Slack webhook URL',
    regex: new RegExp('https://' + 'hooks\\.slack\\.com/services/[^\\s"\'<>]+'),
  },
  {
    name: 'Discord webhook URL',
    regex: new RegExp(
      'https://(?:ptb\\.|canary\\.)?' +
        'discord(?:app)?\\.com/api/webhooks/[^\\s"\'<>]+'
    ),
  },
];

const LOCAL_PATH_RULES = [
  {
    name: 'macOS home path leak',
    regex: new RegExp('(?<![A-Za-z0-9_])/' + 'Users/[A-Za-z0-9._-]+'),
  },
  {
    name: 'Linux home path leak',
    regex: new RegExp('(?<![A-Za-z0-9_])/' + 'home/[A-Za-z0-9._-]+'),
  },
  {
    name: 'Windows home path leak',
    regex: new RegExp('[A-Za-z]:\\\\' + 'Users\\\\[A-Za-z0-9._-]+'),
  },
];

const CODE_SAFETY_RULES = [
  {
    name: 'Dynamic eval call',
    regex: new RegExp('\\b' + 'ev' + 'al\\s*\\('),
  },
  {
    name: 'Dynamic Function constructor',
    regex: new RegExp('\\bnew\\s+' + 'Func' + 'tion\\s*\\('),
  },
  {
    name: 'Network fetch call',
    regex: new RegExp('\\b' + 'fet' + 'ch\\s*\\('),
  },
  {
    name: 'Node network module import',
    regex: new RegExp('node:(?:' + 'http|https|net|dgram' + ')\\b'),
  },
];

const PARSE_FLOAT_IDENT = 'parse' + 'Float';
const NUMBER_IDENT = 'Num' + 'ber';
const MATH_IDENT = 'Math';

const ALLOWED_NUMBER_STATIC_PROPS = new Set([
  'isInteger',
  'isSafeInteger',
  'isNaN',
  'isFinite',
  'MAX_SAFE_INTEGER',
  'MIN_SAFE_INTEGER',
]);

const FORBIDDEN_DECIMAL_LITERAL_KEYS = new Set([
  PARSE_FLOAT_IDENT,
  MATH_IDENT,
  'pow',
  NUMBER_IDENT,
]);

const CONTROL_PAREN_KEYWORDS = new Set(['if', 'while', 'for', 'with']);

const FOR_START_OPERATOR_KEYWORDS = new Set([
  'typeof',
  'void',
  'delete',
  'await',
  'yield',
  'throw',
  'return',
]);

const PRIMARY_LITERAL_KEYWORDS = new Set(['true', 'false', 'null', 'import']);

const EXPRESSION_KEYWORDS = new Set([
  'return',
  'throw',
  'case',
  'delete',
  'void',
  'typeof',
  'yield',
  'await',
  'in',
  'instanceof',
  'new',
  'do',
  'else',
]);

const EXPRESSION_PUNCTUATORS = new Set([
  '(',
  '[',
  '{',
  ',',
  ';',
  ':',
  '?',
  '=',
  '+=',
  '-=',
  '*=',
  '/=',
  '%=',
  '**=',
  '&=',
  '|=',
  '^=',
  '<<=',
  '>>=',
  '>>>=',
  '&&=',
  '||=',
  '??=',
  '!',
  '~',
  '+',
  '-',
  '*',
  '/',
  '%',
  '**',
  '&',
  '|',
  '^',
  '<',
  '>',
  '<=',
  '>=',
  '==',
  '!=',
  '===',
  '!==',
  '&&',
  '||',
  '??',
  '<<',
  '>>',
  '>>>',
  '=>',
  '...',
]);

const OBJECT_BRACE_PRECEDING_PUNCTUATORS = new Set([
  '=',
  '(',
  '[',
  ',',
  ':',
  '?',
  '+=',
  '-=',
  '*=',
  '/=',
  '%=',
  '**=',
  '&=',
  '|=',
  '^=',
  '<<=',
  '>>=',
  '>>>=',
  '&&=',
  '||=',
  '??=',
  '!',
  '~',
  '+',
  '-',
  '*',
  '/',
  '%',
  '**',
  '&',
  '|',
  '^',
  '<',
  '>',
  '<=',
  '>=',
  '==',
  '!=',
  '===',
  '!==',
  '&&',
  '||',
  '??',
  '<<',
  '>>',
  '>>>',
  '...',
]);

const OBJECT_BRACE_PRECEDING_KEYWORDS = new Set([
  'return',
  'throw',
  'case',
  'default',
  'delete',
  'void',
  'typeof',
  'yield',
  'await',
  'in',
  'instanceof',
  'new',
]);

const FOUR_CHAR_PUNCT = new Set(['>>>=']);
const THREE_CHAR_PUNCT = new Set([
  '===',
  '!==',
  '<<=',
  '>>=',
  '>>>',
  '**=',
  '&&=',
  '||=',
  '??=',
  '...',
]);
const TWO_CHAR_PUNCT = new Set([
  '=>',
  '<=',
  '>=',
  '==',
  '!=',
  '&&',
  '||',
  '??',
  '**',
  '<<',
  '>>',
  '++',
  '--',
  '+=',
  '-=',
  '*=',
  '/=',
  '%=',
  '&=',
  '|=',
  '^=',
]);

const SPACE_SEPARATOR_RE = /^\p{Space_Separator}$/u;
const ID_START_RE = /^[\p{ID_Start}$_]$/u;
const ID_CONTINUE_RE = /^[\p{ID_Continue}$\u200c\u200d]$/u;

function isLineTerminator(ch) {
  return ch === '\n' || ch === '\r' || ch === '\u2028' || ch === '\u2029';
}

function isHorizontalWhitespace(ch) {
  return (
    ch === ' ' ||
    ch === '\t' ||
    ch === '\f' ||
    ch === '\v' ||
    ch === '\u00a0' ||
    ch === '\ufeff' ||
    SPACE_SEPARATOR_RE.test(ch)
  );
}

function isJsWhitespace(ch) {
  return isHorizontalWhitespace(ch) || isLineTerminator(ch);
}

function isDigit(ch) {
  const code = ch.charCodeAt(0);
  return code >= 48 && code <= 57;
}

function isHexDigit(ch) {
  const code = ch.charCodeAt(0);
  return (
    (code >= 48 && code <= 57) ||
    (code >= 65 && code <= 70) ||
    (code >= 97 && code <= 102)
  );
}

function readCodePoint(source, index) {
  const cp = source.codePointAt(index);
  const char = String.fromCodePoint(cp);
  return { char, length: char.length };
}

function isIdentStartChar(char) {
  return ID_START_RE.test(char);
}

function isIdentPartChar(char) {
  return ID_CONTINUE_RE.test(char);
}

function readIdentUnicodeEscape(source, index, isStart) {
  const len = source.length;
  if (source[index] !== '\\' || source[index + 1] !== 'u') {
    return { ok: false, reason: 'Invalid unicode escape prefix in identifier' };
  }
  let hex;
  let endIndex;
  if (source[index + 2] === '{') {
    const close = source.indexOf('}', index + 3);
    if (close === -1) {
      return {
        ok: false,
        reason: 'Unterminated unicode code point escape in identifier',
      };
    }
    hex = source.slice(index + 3, close);
    if (hex.length === 0 || !/^[0-9a-fA-F]+$/.test(hex)) {
      return {
        ok: false,
        reason: 'Invalid unicode code point escape in identifier',
      };
    }
    endIndex = close + 1;
  } else {
    if (index + 6 > len) {
      return { ok: false, reason: 'Truncated unicode escape in identifier' };
    }
    hex = source.slice(index + 2, index + 6);
    if (!/^[0-9a-fA-F]{4}$/.test(hex)) {
      return { ok: false, reason: 'Invalid unicode escape in identifier' };
    }
    endIndex = index + 6;
  }

  const cp = parseInt(hex, 16);
  if (!Number.isInteger(cp) || cp < 0 || cp > 0x10ffff) {
    return { ok: false, reason: 'Out-of-range unicode escape in identifier' };
  }
  const decoded = String.fromCodePoint(cp);
  const valid = isStart ? isIdentStartChar(decoded) : isIdentPartChar(decoded);
  if (!valid) {
    return {
      ok: false,
      reason: 'Decoded unicode escape is not a valid identifier character',
    };
  }
  return { ok: true, decoded, endIndex };
}

function decodeStringContent(rawBody) {
  if (!rawBody.includes('\\')) {
    return rawBody;
  }
  let result = '';
  for (let i = 0; i < rawBody.length; i += 1) {
    const ch = rawBody[i];
    if (ch !== '\\' || i + 1 >= rawBody.length) {
      result += ch;
      continue;
    }
    const next = rawBody[i + 1];
    if (next === '\r' && rawBody[i + 2] === '\n') {
      i += 2;
      continue;
    }
    if (isLineTerminator(next)) {
      i += 1;
      continue;
    }
    if (next === 'x' && i + 3 < rawBody.length) {
      const hex = rawBody.slice(i + 2, i + 4);
      if (/^[0-9a-fA-F]{2}$/.test(hex)) {
        result += String.fromCharCode(parseInt(hex, 16));
        i += 3;
        continue;
      }
    }
    if (next === 'u') {
      if (rawBody[i + 2] === '{') {
        const close = rawBody.indexOf('}', i + 3);
        if (close !== -1) {
          const hex = rawBody.slice(i + 3, close);
          if (/^[0-9a-fA-F]+$/.test(hex)) {
            const cp = parseInt(hex, 16);
            if (cp <= 0x10ffff) {
              result += String.fromCodePoint(cp);
              i = close;
              continue;
            }
          }
        }
      } else if (i + 5 < rawBody.length) {
        const hex = rawBody.slice(i + 2, i + 6);
        if (/^[0-9a-fA-F]{4}$/.test(hex)) {
          result += String.fromCharCode(parseInt(hex, 16));
          i += 5;
          continue;
        }
      }
    }
    const simpleEscapes = {
      n: '\n',
      r: '\r',
      t: '\t',
      b: '\b',
      f: '\f',
      v: '\v',
      '0': '\0',
    };
    result += Object.prototype.hasOwnProperty.call(simpleEscapes, next)
      ? simpleEscapes[next]
      : next;
    i += 1;
  }
  return result;
}

/**
 * Single-pass fail-closed token-aware ECMAScript lexer producing non-comment
 * tokens, comment-stripped source text (preserving all 4 ECMAScript line
 * terminators), and any lexerErrors encountered on malformed/unterminated
 * constructs. Disambiguates regex literals vs division using paren/brace/body
 * stacks and handles full Unicode identifiers and ES2019 string literals.
 */
function scanJs(source) {
  const tokens = [];
  const out = [];
  const lexerErrors = [];
  const len = source.length;
  let i = 0;
  let expectRegex = true;
  let atStatementStart = true;
  let asyncAtStatementStart = null;
  let bracketDepth = 0;
  const parenStack = [];
  const braceStack = [];
  const pendingBodyStack = [];

  function getTopForHeaderAtExactDepth() {
    if (parenStack.length === 0) {
      return null;
    }
    const top = parenStack[parenStack.length - 1];
    if (
      top.isForHeader &&
      braceStack.length === top.braceDepth &&
      bracketDepth === top.bracketDepth &&
      parenStack.length === top.parenDepth
    ) {
      return top;
    }
    return null;
  }

  function maybeRestoreForHeaderContainer() {
    const top = getTopForHeaderAtExactDepth();
    if (top && top.forState === 'in-container') {
      top.forState = top.pendingContainerTarget;
      top.pendingContainerTarget = null;
    }
  }

  function failForHeaderIfActive(includeBodyWait = false) {
    const top = getTopForHeaderAtExactDepth();
    if (
      top &&
      top.forState !== 'in-container' &&
      top.forState !== 'done' &&
      top.forState !== 'not-for-of' &&
      (includeBodyWait || top.forState !== 'lhs-body-wait')
    ) {
      top.forState = 'not-for-of';
    }
  }

  function onForHeaderPrimaryLiteral() {
    const top = getTopForHeaderAtExactDepth();
    if (!top) {
      return;
    }
    if (top.forState === 'start' || top.forState === 'lhs-new') {
      top.forState = 'lhs-base';
    } else if (
      top.forState !== 'lhs-body-wait' &&
      top.forState !== 'in-container' &&
      top.forState !== 'done' &&
      top.forState !== 'not-for-of'
    ) {
      top.forState = 'not-for-of';
    }
  }

  function onForHeaderTemplateStart(isTemplateHead) {
    const top = getTopForHeaderAtExactDepth();
    if (!top) {
      return;
    }
    if (
      top.forState === 'start' ||
      top.forState === 'lhs-new' ||
      top.forState === 'lhs-async' ||
      top.forState === 'lhs-base' ||
      top.forState === 'lhs-target'
    ) {
      if (isTemplateHead) {
        top.forState = 'in-container';
        top.pendingContainerTarget = 'lhs-base';
      } else {
        top.forState = 'lhs-base';
      }
    } else if (
      top.forState !== 'lhs-body-wait' &&
      top.forState !== 'in-container' &&
      top.forState !== 'done' &&
      top.forState !== 'not-for-of'
    ) {
      top.forState = 'not-for-of';
    }
  }

  if (len >= 2 && source[0] === '#' && source[1] === '!') {
    while (i < len && !isLineTerminator(source[i])) {
      out.push(' ');
      i += 1;
    }
  }

  function scanTemplateChunk(startCh) {
    const start = i;
    out.push(startCh);
    i += 1;
    while (i < len) {
      const c = source[i];
      if (c === '\\') {
        out.push(c);
        i += 1;
        if (i >= len) {
          break;
        }
        if (source[i] === '\r' && i + 1 < len && source[i + 1] === '\n') {
          out.push('\r', '\n');
          i += 2;
        } else {
          out.push(source[i]);
          i += 1;
        }
        continue;
      }
      if (c === '$' && i + 1 < len && source[i + 1] === '{') {
        out.push('$', '{');
        i += 2;
        const raw = source.slice(start, i);
        tokens.push({ type: 'template', value: raw, isNoSub: false });
        if (startCh === '`') {
          onForHeaderTemplateStart(true);
        }
        braceStack.push('template-expr');
        expectRegex = true;
        atStatementStart = false;
        asyncAtStatementStart = null;
        return;
      }
      out.push(c);
      i += 1;
      if (c === '`') {
        const raw = source.slice(start, i);
        tokens.push({
          type: 'template',
          value: raw,
          isNoSub: startCh === '`',
        });
        if (startCh === '`') {
          onForHeaderTemplateStart(false);
        } else {
          maybeRestoreForHeaderContainer();
        }
        expectRegex = false;
        atStatementStart = false;
        asyncAtStatementStart = null;
        return;
      }
    }
    lexerErrors.push('Unterminated template literal');
    const raw = source.slice(start, i);
    tokens.push({ type: 'template', value: raw, isNoSub: false });
    failForHeaderIfActive(true);
    expectRegex = false;
    atStatementStart = false;
    asyncAtStatementStart = null;
  }

  function scanNext() {
    const ch = source[i];
    const next = i + 1 < len ? source[i + 1] : '';

    if (isJsWhitespace(ch)) {
      out.push(ch);
      i += 1;
      return;
    }

    // Line comment: // ... (stops at any of \n, \r, \u2028, \u2029)
    if (ch === '/' && next === '/') {
      out.push(' ', ' ');
      i += 2;
      while (i < len && !isLineTerminator(source[i])) {
        out.push(' ');
        i += 1;
      }
      return;
    }

    // Block comment: /* ... */ (preserves all 4 ECMAScript line terminators)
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
      if (!closed) {
        lexerErrors.push('Unterminated block comment');
      }
      return;
    }

    // Quoted string literal ('...' or "...") per ES2019:
    // literal \u2028/\u2029 are valid inside strings; only unescaped \n/\r or EOF fails closed.
    if (ch === '\'' || ch === '"') {
      const quote = ch;
      const start = i;
      out.push(ch);
      i += 1;
      let closed = false;
      while (i < len) {
        const c = source[i];
        out.push(c);
        i += 1;
        if (c === '\\') {
          if (i >= len) {
            break;
          }
          if (source[i] === '\r' && i + 1 < len && source[i + 1] === '\n') {
            out.push('\r', '\n');
            i += 2;
          } else {
            out.push(source[i]);
            i += 1;
          }
          continue;
        }
        if (c === quote) {
          closed = true;
          break;
        }
        if (c === '\n' || c === '\r') {
          break;
        }
      }
      if (!closed) {
        lexerErrors.push('Unterminated string literal');
      }
      tokens.push({ type: 'string', value: source.slice(start, i) });
      onForHeaderPrimaryLiteral();
      expectRegex = false;
      atStatementStart = false;
      asyncAtStatementStart = null;
      return;
    }

    // Template literal start or continuation after template-expr closing '}'
    if (
      ch === '`' ||
      (ch === '}' &&
        braceStack.length > 0 &&
        braceStack[braceStack.length - 1] === 'template-expr')
    ) {
      if (ch === '}') {
        braceStack.pop();
      }
      scanTemplateChunk(ch);
      return;
    }

    // Regex literal when expectRegex is true (checked after // and /*)
    if (ch === '/' && expectRegex) {
      const start = i;
      out.push(ch);
      i += 1;
      let inCharClass = false;
      let closed = false;
      while (i < len) {
        const c = source[i];
        if (isLineTerminator(c)) {
          break;
        }
        out.push(c);
        i += 1;
        if (c === '\\') {
          if (i >= len || isLineTerminator(source[i])) {
            break;
          }
          out.push(source[i]);
          i += 1;
          continue;
        }
        if (c === '[') {
          inCharClass = true;
        } else if (c === ']') {
          inCharClass = false;
        } else if (c === '/' && !inCharClass) {
          closed = true;
          while (i < len) {
            const flagCp = readCodePoint(source, i);
            if (!isIdentPartChar(flagCp.char)) {
              break;
            }
            for (let k = 0; k < flagCp.length; k += 1) {
              out.push(source[i + k]);
            }
            i += flagCp.length;
          }
          break;
        }
      }
      if (!closed) {
        lexerErrors.push('Unterminated regex literal');
      }
      tokens.push({ type: 'regex', value: source.slice(start, i) });
      onForHeaderPrimaryLiteral();
      expectRegex = false;
      atStatementStart = false;
      asyncAtStatementStart = null;
      return;
    }

    // Numeric / BigInt literal
    if (isDigit(ch) || (ch === '.' && next !== '' && isDigit(next))) {
      const start = i;
      if (ch === '0' && (next === 'x' || next === 'X')) {
        out.push(ch, next);
        i += 2;
        while (i < len && (isHexDigit(source[i]) || source[i] === '_')) {
          out.push(source[i]);
          i += 1;
        }
      } else if (
        ch === '0' &&
        (next === 'b' || next === 'B' || next === 'o' || next === 'O')
      ) {
        out.push(ch, next);
        i += 2;
        while (i < len && (isDigit(source[i]) || source[i] === '_')) {
          out.push(source[i]);
          i += 1;
        }
      } else {
        while (i < len && (isDigit(source[i]) || source[i] === '_')) {
          out.push(source[i]);
          i += 1;
        }
        if (i < len && source[i] === '.') {
          out.push('.');
          i += 1;
          while (i < len && (isDigit(source[i]) || source[i] === '_')) {
            out.push(source[i]);
            i += 1;
          }
        }
        if (i < len && (source[i] === 'e' || source[i] === 'E')) {
          out.push(source[i]);
          i += 1;
          if (i < len && (source[i] === '+' || source[i] === '-')) {
            out.push(source[i]);
            i += 1;
          }
          while (i < len && (isDigit(source[i]) || source[i] === '_')) {
            out.push(source[i]);
            i += 1;
          }
        }
      }
      if (i < len && source[i] === 'n') {
        out.push('n');
        i += 1;
      }
      tokens.push({ type: 'number', value: source.slice(start, i) });
      onForHeaderPrimaryLiteral();
      expectRegex = false;
      atStatementStart = false;
      asyncAtStatementStart = null;
      return;
    }

    // Private identifier (#foo)
    if (ch === '#' && i + 1 < len) {
      const afterHashCp = readCodePoint(source, i + 1);
      if (
        isIdentStartChar(afterHashCp.char) ||
        (source[i + 1] === '\\' && source[i + 2] === 'u')
      ) {
        out.push('#');
        i += 1;
        let decodedPriv = '#';
        let isFirstPriv = true;
        let privFailed = false;
        while (i < len) {
          if (source[i] === '\\' && source[i + 1] === 'u') {
            const esc = readIdentUnicodeEscape(source, i, isFirstPriv);
            if (!esc.ok) {
              lexerErrors.push(esc.reason);
              out.push('\\', 'u');
              i += 2;
              privFailed = true;
              break;
            }
            for (let k = i; k < esc.endIndex; k += 1) {
              out.push(source[k]);
            }
            decodedPriv += esc.decoded;
            i = esc.endIndex;
            isFirstPriv = false;
            continue;
          }
          const cp = readCodePoint(source, i);
          const matches = isFirstPriv
            ? isIdentStartChar(cp.char)
            : isIdentPartChar(cp.char);
          if (!matches) {
            break;
          }
          for (let k = 0; k < cp.length; k += 1) {
            out.push(source[i + k]);
          }
          decodedPriv += cp.char;
          i += cp.length;
          isFirstPriv = false;
        }
        if (!privFailed) {
          tokens.push({ type: 'private-identifier', value: decodedPriv });
          const topFor = getTopForHeaderAtExactDepth();
          if (topFor) {
            if (topFor.forState === 'lhs-member') {
              topFor.forState = 'lhs-target';
            } else if (
              topFor.forState !== 'lhs-body-wait' &&
              topFor.forState !== 'in-container' &&
              topFor.forState !== 'done' &&
              topFor.forState !== 'not-for-of'
            ) {
              topFor.forState = 'not-for-of';
            }
          }
        }
        expectRegex = false;
        atStatementStart = false;
        asyncAtStatementStart = null;
        return;
      }
    }

    // Identifier or keyword (full Unicode code points + \uXXXX / \u{...} escapes)
    const firstCp = readCodePoint(source, i);
    if (isIdentStartChar(firstCp.char) || (ch === '\\' && next === 'u')) {
      let decodedIdent = '';
      let isFirst = true;
      let identFailed = false;

      while (i < len) {
        if (source[i] === '\\' && source[i + 1] === 'u') {
          const esc = readIdentUnicodeEscape(source, i, isFirst);
          if (!esc.ok) {
            lexerErrors.push(esc.reason);
            out.push('\\', 'u');
            i += 2;
            identFailed = true;
            break;
          }
          for (let k = i; k < esc.endIndex; k += 1) {
            out.push(source[k]);
          }
          decodedIdent += esc.decoded;
          i = esc.endIndex;
          isFirst = false;
          continue;
        }
        const cp = readCodePoint(source, i);
        const matches = isFirst
          ? isIdentStartChar(cp.char)
          : isIdentPartChar(cp.char);
        if (!matches) {
          break;
        }
        for (let k = 0; k < cp.length; k += 1) {
          out.push(source[i + k]);
        }
        decodedIdent += cp.char;
        i += cp.length;
        isFirst = false;
      }

      if (!identFailed && decodedIdent.length > 0) {
        const prevTok = tokens.length > 0 ? tokens[tokens.length - 1] : null;
        const isPropertyName =
          prevTok?.type === 'punctuator' &&
          (prevTok.value === '.' || prevTok.value === '?.');
        const prevAsyncStmtStart = asyncAtStatementStart;
        asyncAtStatementStart = null;

        const tok = { type: 'identifier', value: decodedIdent };
        tokens.push(tok);

        // Advance exact for-header LHS state machine when at top depth of a for header
        let isForOfSeparator = false;
        const topFor = getTopForHeaderAtExactDepth();
        if (topFor) {
          switch (topFor.forState) {
            case 'start':
              if (
                !isPropertyName &&
                (decodedIdent === 'var' ||
                  decodedIdent === 'let' ||
                  decodedIdent === 'const')
              ) {
                topFor.forState = 'decl-binding';
              } else if (!isPropertyName && decodedIdent === 'new') {
                topFor.forState = 'lhs-new';
              } else if (!isPropertyName && decodedIdent === 'async') {
                topFor.forState = 'lhs-async';
              } else if (
                !isPropertyName &&
                (decodedIdent === 'function' || decodedIdent === 'class')
              ) {
                topFor.forState = 'lhs-body-wait';
              } else if (
                !isPropertyName &&
                PRIMARY_LITERAL_KEYWORDS.has(decodedIdent)
              ) {
                topFor.forState = 'lhs-base';
              } else if (
                !isPropertyName &&
                FOR_START_OPERATOR_KEYWORDS.has(decodedIdent)
              ) {
                topFor.forState = 'not-for-of';
              } else {
                topFor.forState = 'lhs-target';
              }
              break;
            case 'decl-binding':
              topFor.forState = 'decl-complete';
              break;
            case 'decl-complete':
              if (!isPropertyName && decodedIdent === 'of') {
                topFor.forState = 'done';
                isForOfSeparator = true;
              } else {
                topFor.forState = 'not-for-of';
              }
              break;
            case 'lhs-new':
              if (!isPropertyName && decodedIdent === 'new') {
                topFor.forState = 'lhs-new';
              } else if (!isPropertyName && decodedIdent === 'async') {
                topFor.forState = 'lhs-async';
              } else if (
                !isPropertyName &&
                (decodedIdent === 'function' || decodedIdent === 'class')
              ) {
                topFor.forState = 'lhs-body-wait';
              } else if (
                !isPropertyName &&
                PRIMARY_LITERAL_KEYWORDS.has(decodedIdent)
              ) {
                topFor.forState = 'lhs-base';
              } else if (
                !isPropertyName &&
                FOR_START_OPERATOR_KEYWORDS.has(decodedIdent)
              ) {
                topFor.forState = 'not-for-of';
              } else {
                topFor.forState = 'lhs-target';
              }
              break;
            case 'lhs-async':
              if (!isPropertyName && decodedIdent === 'function') {
                topFor.forState = 'lhs-body-wait';
              } else {
                topFor.forState = 'not-for-of';
              }
              break;
            case 'lhs-body-wait':
              // Ignore header tokens (name, extends, base) until '{' opens body
              break;
            case 'lhs-base':
              topFor.forState = 'not-for-of';
              break;
            case 'lhs-target':
              if (!isPropertyName && decodedIdent === 'of') {
                topFor.forState = 'done';
                isForOfSeparator = true;
              } else {
                topFor.forState = 'not-for-of';
              }
              break;
            case 'lhs-member':
              topFor.forState = 'lhs-target';
              break;
            default:
              break;
          }
        }

        if (isPropertyName) {
          expectRegex = false;
          atStatementStart = false;
        } else if (isForOfSeparator) {
          tok.isForOfSeparator = true;
          expectRegex = true;
          atStatementStart = false;
        } else if (decodedIdent === 'async') {
          asyncAtStatementStart = atStatementStart;
          expectRegex = false;
          atStatementStart = false;
        } else if (decodedIdent === 'function') {
          const isStmtStart =
            prevAsyncStmtStart !== null ? prevAsyncStmtStart : atStatementStart;
          pendingBodyStack.push({
            kind: isStmtStart ? 'block' : 'expr-body',
            parenDepth: parenStack.length,
          });
          expectRegex = false;
          atStatementStart = false;
        } else if (decodedIdent === 'class') {
          pendingBodyStack.push({
            kind: atStatementStart ? 'block' : 'expr-body',
            parenDepth: parenStack.length,
          });
          expectRegex = false;
          atStatementStart = false;
        } else if (decodedIdent === 'export') {
          expectRegex = false;
          atStatementStart = true;
        } else if (
          decodedIdent === 'default' &&
          prevTok?.type === 'identifier' &&
          prevTok.value === 'export'
        ) {
          expectRegex = true;
          atStatementStart = true;
        } else if (decodedIdent === 'else' || decodedIdent === 'do') {
          expectRegex = true;
          atStatementStart = true;
        } else if (EXPRESSION_KEYWORDS.has(decodedIdent)) {
          expectRegex = true;
          atStatementStart = false;
        } else {
          expectRegex = false;
          atStatementStart = false;
        }
      } else {
        expectRegex = false;
        atStatementStart = false;
        asyncAtStatementStart = null;
      }
      return;
    }

    // Stray backslash outside string/template/regex/valid unicode identifier fails closed
    if (ch === '\\') {
      lexerErrors.push('Unexpected backslash outside literal');
      out.push(ch);
      i += 1;
      expectRegex = false;
      atStatementStart = false;
      asyncAtStatementStart = null;
      return;
    }

    // Punctuators (longest match first)
    const prevTok = tokens.length > 0 ? tokens[tokens.length - 1] : null;
    const prevPrevTok = tokens.length > 1 ? tokens[tokens.length - 2] : null;
    const prevPrevPrevTok =
      tokens.length > 2 ? tokens[tokens.length - 3] : null;
    asyncAtStatementStart = null;

    let punct = null;
    if (i + 4 <= len && FOUR_CHAR_PUNCT.has(source.slice(i, i + 4))) {
      punct = source.slice(i, i + 4);
    } else if (i + 3 <= len && THREE_CHAR_PUNCT.has(source.slice(i, i + 3))) {
      punct = source.slice(i, i + 3);
    } else if (
      ch === '?' &&
      next === '.' &&
      !(i + 2 < len && isDigit(source[i + 2]))
    ) {
      punct = '?.';
    } else if (i + 2 <= len && TWO_CHAR_PUNCT.has(source.slice(i, i + 2))) {
      punct = source.slice(i, i + 2);
    } else {
      punct = ch;
    }

    for (let k = 0; k < punct.length; k += 1) {
      out.push(punct[k]);
    }
    i += punct.length;
    tokens.push({ type: 'punctuator', value: punct });

    const topForBeforePunct = getTopForHeaderAtExactDepth();

    if (punct === '(') {
      if (topForBeforePunct) {
        if (
          topForBeforePunct.forState === 'start' ||
          topForBeforePunct.forState === 'lhs-new' ||
          topForBeforePunct.forState === 'lhs-async' ||
          topForBeforePunct.forState === 'lhs-base' ||
          topForBeforePunct.forState === 'lhs-target'
        ) {
          topForBeforePunct.forState = 'in-container';
          topForBeforePunct.pendingContainerTarget = 'lhs-target';
        } else if (
          topForBeforePunct.forState !== 'lhs-body-wait' &&
          topForBeforePunct.forState !== 'in-container' &&
          topForBeforePunct.forState !== 'done' &&
          topForBeforePunct.forState !== 'not-for-of'
        ) {
          topForBeforePunct.forState = 'not-for-of';
        }
      }
      const prevWasProp =
        prevPrevTok?.type === 'punctuator' &&
        (prevPrevTok.value === '.' || prevPrevTok.value === '?.');
      const prevPrevWasProp =
        prevPrevPrevTok?.type === 'punctuator' &&
        (prevPrevPrevTok.value === '.' || prevPrevPrevTok.value === '?.');
      const isDirectFor =
        !prevWasProp && prevTok?.type === 'identifier' && prevTok.value === 'for';
      const isForAwait =
        !prevPrevWasProp &&
        prevTok?.type === 'identifier' &&
        prevTok.value === 'await' &&
        prevPrevTok?.type === 'identifier' &&
        prevPrevTok.value === 'for';
      const isForHeader = isDirectFor || isForAwait;
      const isControlParen =
        isForHeader ||
        (!prevWasProp &&
          prevTok?.type === 'identifier' &&
          CONTROL_PAREN_KEYWORDS.has(prevTok.value));
      parenStack.push({
        kind: isControlParen ? 'control-paren' : 'expr-paren',
        isForHeader,
        forState: isForHeader ? 'start' : 'done',
        pendingContainerTarget: null,
        braceDepth: braceStack.length,
        bracketDepth,
        parenDepth: parenStack.length + 1,
      });
      expectRegex = true;
      atStatementStart = false;
    } else if (punct === ')') {
      const frame = parenStack.pop();
      maybeRestoreForHeaderContainer();
      const isControl = frame?.kind === 'control-paren';
      expectRegex = isControl;
      atStatementStart = isControl;
    } else if (punct === '[') {
      if (topForBeforePunct) {
        if (
          topForBeforePunct.forState === 'start' ||
          topForBeforePunct.forState === 'lhs-new' ||
          topForBeforePunct.forState === 'lhs-async' ||
          topForBeforePunct.forState === 'lhs-base' ||
          topForBeforePunct.forState === 'lhs-target'
        ) {
          topForBeforePunct.forState = 'in-container';
          topForBeforePunct.pendingContainerTarget = 'lhs-target';
        } else if (topForBeforePunct.forState === 'decl-binding') {
          topForBeforePunct.forState = 'in-container';
          topForBeforePunct.pendingContainerTarget = 'decl-complete';
        } else if (
          topForBeforePunct.forState !== 'lhs-body-wait' &&
          topForBeforePunct.forState !== 'in-container' &&
          topForBeforePunct.forState !== 'done' &&
          topForBeforePunct.forState !== 'not-for-of'
        ) {
          topForBeforePunct.forState = 'not-for-of';
        }
      }
      bracketDepth += 1;
      expectRegex = true;
      atStatementStart = false;
    } else if (punct === ']') {
      if (bracketDepth > 0) {
        bracketDepth -= 1;
      }
      maybeRestoreForHeaderContainer();
      expectRegex = false;
      atStatementStart = false;
    } else if (punct === '{') {
      let isForDestructureBrace = false;
      let isForBodyWaitBrace = false;
      if (topForBeforePunct) {
        if (topForBeforePunct.forState === 'start') {
          topForBeforePunct.forState = 'in-container';
          topForBeforePunct.pendingContainerTarget = 'lhs-target';
          isForDestructureBrace = true;
        } else if (topForBeforePunct.forState === 'lhs-new') {
          topForBeforePunct.forState = 'in-container';
          topForBeforePunct.pendingContainerTarget = 'lhs-target';
          isForDestructureBrace = true;
        } else if (topForBeforePunct.forState === 'decl-binding') {
          topForBeforePunct.forState = 'in-container';
          topForBeforePunct.pendingContainerTarget = 'decl-complete';
          isForDestructureBrace = true;
        } else if (topForBeforePunct.forState === 'lhs-body-wait') {
          topForBeforePunct.forState = 'in-container';
          topForBeforePunct.pendingContainerTarget = 'lhs-base';
          isForBodyWaitBrace = true;
        } else if (
          topForBeforePunct.forState !== 'in-container' &&
          topForBeforePunct.forState !== 'done' &&
          topForBeforePunct.forState !== 'not-for-of'
        ) {
          topForBeforePunct.forState = 'not-for-of';
        }
      }
      const topPending =
        pendingBodyStack.length > 0
          ? pendingBodyStack[pendingBodyStack.length - 1]
          : null;
      if (topPending && topPending.parenDepth === parenStack.length) {
        pendingBodyStack.pop();
        braceStack.push(topPending.kind);
        expectRegex = true;
        atStatementStart = true;
      } else if (isForBodyWaitBrace) {
        braceStack.push('expr-body');
        expectRegex = true;
        atStatementStart = true;
      } else {
        const isObjectBrace =
          isForDestructureBrace ||
          Boolean(prevTok?.isForOfSeparator) ||
          (prevTok?.type === 'punctuator' &&
            OBJECT_BRACE_PRECEDING_PUNCTUATORS.has(prevTok.value)) ||
          (prevTok?.type === 'identifier' &&
            OBJECT_BRACE_PRECEDING_KEYWORDS.has(prevTok.value));
        braceStack.push(isObjectBrace ? 'object' : 'block');
        expectRegex = true;
        atStatementStart = !isObjectBrace;
      }
    } else if (punct === '}') {
      const kind = braceStack.pop();
      maybeRestoreForHeaderContainer();
      if (kind === 'object' || kind === 'expr-body') {
        expectRegex = false;
        atStatementStart = false;
      } else {
        expectRegex = true;
        atStatementStart = true;
      }
    } else if (punct === '.' || punct === '?.') {
      if (topForBeforePunct) {
        if (
          topForBeforePunct.forState === 'lhs-new' ||
          topForBeforePunct.forState === 'lhs-async' ||
          topForBeforePunct.forState === 'lhs-base' ||
          topForBeforePunct.forState === 'lhs-target'
        ) {
          topForBeforePunct.forState = 'lhs-member';
        } else if (
          topForBeforePunct.forState !== 'lhs-body-wait' &&
          topForBeforePunct.forState !== 'in-container' &&
          topForBeforePunct.forState !== 'done' &&
          topForBeforePunct.forState !== 'not-for-of'
        ) {
          topForBeforePunct.forState = 'not-for-of';
        }
      }
      expectRegex = false;
      atStatementStart = false;
    } else if (punct === ';') {
      failForHeaderIfActive(true);
      while (
        pendingBodyStack.length > 0 &&
        pendingBodyStack[pendingBodyStack.length - 1].parenDepth ===
          parenStack.length
      ) {
        pendingBodyStack.pop();
      }
      expectRegex = true;
      atStatementStart = true;
    } else if (punct === '++' || punct === '--') {
      failForHeaderIfActive();
      atStatementStart = false;
    } else if (EXPRESSION_PUNCTUATORS.has(punct)) {
      failForHeaderIfActive();
      expectRegex = true;
      atStatementStart = false;
    } else {
      failForHeaderIfActive();
      expectRegex = false;
      atStatementStart = false;
    }
  }

  while (i < len) {
    const startIndex = i;
    scanNext();
    // Strict unconditional progress guard: guarantees termination on every iteration
    if (i <= startIndex) {
      lexerErrors.push(`Lexer failed to advance at offset ${startIndex}`);
      out.push(source[startIndex]);
      i = startIndex + 1;
    }
  }

  if (braceStack.includes('template-expr')) {
    lexerErrors.push('Unterminated template literal expression');
  }

  return {
    tokens,
    stripped: out.join(''),
    lexerErrors,
  };
}

export function lexJs(source) {
  return scanJs(source).tokens;
}

export function stripJsComments(source) {
  return scanJs(source).stripped;
}

function checkDecimalEngineTokens(tokens, relPath, errors) {
  for (let idx = 0; idx < tokens.length; idx += 1) {
    const tok = tokens[idx];
    const prev = idx > 0 ? tokens[idx - 1] : null;
    const next = idx + 1 < tokens.length ? tokens[idx + 1] : null;
    const next2 = idx + 2 < tokens.length ? tokens[idx + 2] : null;

    // Ban exact forbidden string/template literal keys anywhere in src/decimal/
    if (tok.type === 'string' || (tok.type === 'template' && tok.isNoSub)) {
      const decoded = decodeStringContent(tok.value.slice(1, -1));
      if (FORBIDDEN_DECIMAL_LITERAL_KEYS.has(decoded)) {
        errors.push(`IEEE-754 forbidden literal "${decoded}" in ${relPath}`);
      }
      continue;
    }

    if (tok.type !== 'identifier') {
      continue;
    }

    if (tok.value === PARSE_FLOAT_IDENT) {
      errors.push(`IEEE-754 parseFloat reference forbidden in ${relPath}`);
      continue;
    }

    if (tok.value === MATH_IDENT) {
      errors.push(`IEEE-754 Math reference forbidden in ${relPath}`);
      continue;
    }

    if (tok.value === NUMBER_IDENT) {
      const prevDisallowed =
        (prev?.type === 'punctuator' &&
          (prev.value === '.' || prev.value === '?.')) ||
        (prev?.type === 'identifier' && prev.value === 'new');

      const isAllowedStaticMeta =
        !prevDisallowed &&
        next?.type === 'punctuator' &&
        next.value === '.' &&
        next2?.type === 'identifier' &&
        ALLOWED_NUMBER_STATIC_PROPS.has(next2.value);

      if (!isAllowedStaticMeta) {
        errors.push(`IEEE-754 Number usage forbidden in ${relPath}`);
      }
    }
  }
}

function escapeRegex(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function toPosixRelPath(rootDir, fullPath) {
  return path.relative(rootDir, fullPath).split(path.sep).join('/');
}

function isBinaryBuffer(buf) {
  const limit = Math.min(buf.length, 8192);
  for (let i = 0; i < limit; i += 1) {
    if (buf[i] === 0) {
      return true;
    }
  }
  return false;
}

function isCodeGuardTarget(relPath) {
  const inRuntimeDir =
    relPath.startsWith('src/') ||
    relPath.startsWith('bin/') ||
    relPath.startsWith('test/');
  if (!inRuntimeDir) {
    return false;
  }
  return (
    relPath.endsWith('.mjs') ||
    relPath.endsWith('.js') ||
    relPath.endsWith('.cjs')
  );
}

function isDecimalEngineTarget(relPath) {
  if (!relPath.startsWith('src/decimal/')) {
    return false;
  }
  return (
    relPath.endsWith('.mjs') ||
    relPath.endsWith('.js') ||
    relPath.endsWith('.cjs')
  );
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

  if (pkg.type !== 'module') {
    errors.push('package.json must set "type": "module"');
  }

  const nodeEngine = pkg.engines?.node;
  if (
    typeof nodeEngine !== 'string' ||
    !/^>=\s*22(\.\d+){0,2}$/.test(nodeEngine.trim())
  ) {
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
    const stat = fs.lstatSync(fullPath);
    if (!stat.isFile()) {
      errors.push(`Required M0 artifact is not a regular file: ${relPath}`);
      continue;
    }
    const content = fs.readFileSync(fullPath, 'utf8');
    if (content.trim().length === 0) {
      errors.push(`Required M0 artifact is empty: ${relPath}`);
      continue;
    }

    if (relPath === 'LICENSE') {
      if (
        !content.includes('Apache License') ||
        !content.includes('Version 2.0')
      ) {
        errors.push('LICENSE must contain "Apache License" and "Version 2.0"');
      }
    } else if (relPath === 'README.md') {
      const lower = content.toLowerCase();
      if (
        !lower.includes('disclaimer') ||
        !lower.includes('not investment advice')
      ) {
        errors.push(
          'README.md must include a non-advice disclaimer stating it is not investment advice'
        );
      }
    } else if (relPath === 'GLOSSARY.md') {
      for (const term of CANONICAL_GLOSSARY_TERMS) {
        const termPattern = new RegExp(
          `(?:^#+\\s+(?:\\*\\*)?|\\*\\*)${escapeRegex(term)}(?:\\*\\*)?(?:\\s|$|:)`,
          'm'
        );
        if (!termPattern.test(content)) {
          errors.push(`GLOSSARY.md is missing canonical term: "${term}"`);
        }
      }
    }
  }
}

function walkAndScan(rootDir, realRoot, currentDir, errors) {
  const entries = fs.readdirSync(currentDir, { withFileTypes: true });
  entries.sort((a, b) => a.name.localeCompare(b.name));

  for (const entry of entries) {
    if (
      entry.name === '.git' &&
      (entry.isDirectory() || (currentDir === realRoot && entry.isFile()))
    ) {
      continue;
    }

    const fullPath = path.join(currentDir, entry.name);
    const relPath = toPosixRelPath(rootDir, fullPath);

    if (entry.isSymbolicLink()) {
      try {
        const resolved = fs.realpathSync(fullPath);
        const insideRoot =
          resolved === realRoot || resolved.startsWith(realRoot + path.sep);
        if (!insideRoot) {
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

    if (!entry.isFile()) {
      continue;
    }

    const lowerName = entry.name.toLowerCase();
    const ext = path.extname(lowerName);

    if (FORBIDDEN_LOCKFILES.has(lowerName)) {
      errors.push(`Forbidden lockfile present: ${relPath}`);
    }
    if (lowerName === '.env' || lowerName.startsWith('.env.')) {
      errors.push(`Forbidden environment file present: ${relPath}`);
    }
    if (FORBIDDEN_EXTENSIONS.has(ext)) {
      errors.push(`Forbidden sensitive or database file present: ${relPath}`);
    }
    if (lowerName.startsWith('id_rsa')) {
      errors.push(`Forbidden SSH private key file present: ${relPath}`);
    }

    const buf = fs.readFileSync(fullPath);
    if (isBinaryBuffer(buf)) {
      continue;
    }
    const text = buf.toString('utf8');

    for (const rule of SECRET_RULES) {
      if (rule.regex.test(text)) {
        errors.push(`${rule.name} detected in ${relPath}`);
      }
    }

    for (const rule of LOCAL_PATH_RULES) {
      if (rule.regex.test(text)) {
        errors.push(`${rule.name} detected in ${relPath}`);
      }
    }

    const checkCodeSafety = isCodeGuardTarget(relPath);
    const checkDecimalEngine = isDecimalEngineTarget(relPath);
    if (checkCodeSafety || checkDecimalEngine) {
      const { tokens, stripped, lexerErrors } = scanJs(text);

      for (const lexErr of lexerErrors) {
        errors.push(`JS lexer error (${lexErr}) in ${relPath}`);
      }

      if (checkCodeSafety) {
        for (const rule of CODE_SAFETY_RULES) {
          if (rule.regex.test(stripped)) {
            errors.push(`${rule.name} forbidden in ${relPath}`);
          }
        }
      }

      if (checkDecimalEngine) {
        checkDecimalEngineTokens(tokens, relPath, errors);
      }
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
    return {
      ok: false,
      errors: [`Cannot resolve target directory: ${err.message}`],
    };
  }

  if (!fs.statSync(realRoot).isDirectory()) {
    return { ok: false, errors: [`Target path is not a directory: ${rootDir}`] };
  }

  checkPackageJson(realRoot, errors);
  checkRequiredArtifacts(realRoot, errors);
  walkAndScan(realRoot, realRoot, realRoot, errors);

  return {
    ok: errors.length === 0,
    errors,
  };
}

const isDirectRun =
  Boolean(process.argv[1]) &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isDirectRun) {
  const targetDir = process.argv[2]
    ? path.resolve(process.argv[2])
    : process.cwd();
  const result = runGuard(targetDir);
  if (!result.ok) {
    process.stderr.write('clean-room-guard: FAIL\n');
    for (const err of result.errors) {
      process.stderr.write(`  - ${err}\n`);
    }
    process.exit(1);
  }
  process.stdout.write('clean-room-guard: PASS\n');
}
