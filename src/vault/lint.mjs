import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

import {
  CHECKS_MARKER_END,
  CHECKS_MARKER_START,
  OPERATOR_NOTES_HEADING,
  STATE_FILES,
  VAULT_DIRS,
  VAULT_RULES_FILENAME,
  getCadenceFreshnessCeiling,
  isSafeFilename,
  isValidEntityId,
  validateApprovalRecord,
  validateBreachReviewRecord,
  validateCheckSpec,
  validateChecksDocument,
  validateClaimRecord,
  validateEntityRecord,
  validateFactRecord,
  validateLastRunDocument,
} from './contract.mjs';

const GUARD_PATH = 'path_symlink_fence';
const GUARD_PRIVACY = 'privacy_secret_scan';
const GUARD_QUARANTINE = 'source_quarantine';
const GUARD_OBSIDIAN = 'obsidian_safe_edit';

const MAX_WALK_DEPTH = 32;

const FORBIDDEN_EXACT_NAMES = new Set(['.env', 'credentials.json', 'id_rsa', 'id_ed25519']);
const FORBIDDEN_EXTENSIONS = new Set([
  '.sqlite',
  '.sqlite3',
  '.db',
  '.pem',
  '.key',
  '.p12',
  '.pfx',
]);

const SECRET_KEY_NAMES =
  'api_key|api-key|secret_key|secret-key|access_token|access-token|' +
  'auth_token|auth-token|refresh_token|refresh-token|client_secret|client-secret|' +
  'private_key|private-key|webhook_url|webhook-url|pass' +
  'word|pass' +
  'wd';

const SECRET_VALUE_PATTERN =
  '(?:"[ \\t\\r\\n]*(?:\\\\.|[^"\\\\\\s])(?:\\\\.|[^"\\\\])*"' +
  '|\x27[ \\t\\r\\n]*(?:\\\\.|[^\x27\\\\\\s])(?:\\\\.|[^\x27\\\\])*\x27' +
  '|[^\\s;,#"\x27\\r\\n\\}\\]]+)';

const PRIVACY_CONTENT_RULES = Object.freeze([
  {
    code: 'PRIVATE_KEY_DETECTED',
    label: 'Private key header',
    regex: new RegExp('-----' + 'BEGIN [A-Z0-9 ]*PRIVATE KEY' + '-----'),
  },
  {
    code: 'SECRET_TOKEN_DETECTED',
    label: 'GitHub classic token',
    regex: new RegExp('\\b' + 'gh' + '[pousr]_' + '[A-Za-z0-9_]{20,}\\b'),
  },
  {
    code: 'SECRET_TOKEN_DETECTED',
    label: 'GitHub fine-grained token',
    regex: new RegExp('\\b' + 'github_' + 'pat_[A-Za-z0-9_]{20,}\\b'),
  },
  {
    code: 'SECRET_TOKEN_DETECTED',
    label: 'Google API key',
    regex: new RegExp('\\b' + 'AI' + 'za[0-9A-Za-z_-]{20,}\\b'),
  },
  {
    code: 'SECRET_TOKEN_DETECTED',
    label: 'Secret API key (sk-)',
    regex: new RegExp('\\b' + 'sk' + '-(?:proj-)?[A-Za-z0-9_-]{20,}\\b'),
  },
  {
    code: 'SECRET_TOKEN_DETECTED',
    label: 'Slack token',
    regex: new RegExp('\\b' + 'xox' + '[baprs]-[A-Za-z0-9-]{10,}\\b'),
  },
  {
    code: 'SECRET_TOKEN_DETECTED',
    label: 'AWS access key ID',
    regex: new RegExp('\\b' + 'AK' + 'IA[0-9A-Z]{16}\\b'),
  },
  {
    code: 'WEBHOOK_URL_DETECTED',
    label: 'Slack webhook URL',
    regex: new RegExp('https://' + 'hooks\\.slack\\.com/services/[^\\s"<>]+'),
  },
  {
    code: 'WEBHOOK_URL_DETECTED',
    label: 'Discord webhook URL',
    regex: new RegExp(
      'https://(?:ptb\\.|canary\\.)?' + 'discord(?:app)?\\.com/api/webhooks/[^\\s"<>]+'
    ),
  },
  {
    code: 'CREDENTIAL_ASSIGNMENT_DETECTED',
    label: 'Explicit quoted credential or secret assignment',
    regex: new RegExp(
      '(?:^|[^A-Za-z0-9_\\-"\x27])(?:"(?:' +
        SECRET_KEY_NAMES +
        ')"|\x27(?:' +
        SECRET_KEY_NAMES +
        ')\x27)\\s*[:=]\\s*' +
        SECRET_VALUE_PATTERN,
      'im'
    ),
  },
  {
    code: 'CREDENTIAL_ASSIGNMENT_DETECTED',
    label: 'Explicit credential or secret assignment',
    regex: new RegExp(
      '(?:^|[^A-Za-z0-9_\\-"\x27])(?:' +
        SECRET_KEY_NAMES +
        ')[ \\t]*[:=][ \\t]*' +
        SECRET_VALUE_PATTERN,
      'im'
    ),
  },
  {
    code: 'CREDENTIAL_ASSIGNMENT_DETECTED',
    label: 'Bearer token header',
    regex: new RegExp('\\b' + 'Bea' + 'rer\\s+[A-Za-z0-9._~+/=-]{12,}'),
  },
  {
    code: 'LOCAL_PATH_LEAK',
    label: 'macOS home path leak',
    regex: new RegExp('(?<![A-Za-z0-9_])/' + 'Users/[A-Za-z0-9._-]+'),
  },
  {
    code: 'LOCAL_PATH_LEAK',
    label: 'Linux home path leak',
    regex: new RegExp('(?<![A-Za-z0-9_])/' + 'home/[A-Za-z0-9._-]+'),
  },
  {
    code: 'LOCAL_PATH_LEAK',
    label: 'Windows home path leak',
    regex: new RegExp('[A-Za-z]:\\\\' + 'Users\\\\[A-Za-z0-9._-]+'),
  },
  {
    code: 'LOCAL_DB_PATH_LEAK',
    label: 'SQLite URI reference',
    regex: new RegExp('\\b' + 'sqlite' + '://', 'i'),
  },
  {
    code: 'LOCAL_DB_PATH_LEAK',
    label: 'Local database file reference',
    regex: new RegExp(
      '(?:[A-Za-z0-9_./~\\\\-]+)\\.(?:' + 'sqlite3?' + '|' + 'db' + ')(?![A-Za-z0-9_])',
      'i'
    ),
  },
  {
    code: 'PORTFOLIO_MARKER_DETECTED',
    label: 'Personal portfolio marker (cost basis)',
    regex: new RegExp('\\b(?:' + 'cost_basis' + '|' + 'cost\\s+basis\\s*:' + ')', 'i'),
  },
  {
    code: 'PORTFOLIO_MARKER_DETECTED',
    label: 'Personal portfolio marker (tax lot)',
    regex: new RegExp('\\b(?:' + 'tax_lot' + '|' + 'tax\\s+lot\\s*:' + ')', 'i'),
  },
  {
    code: 'PORTFOLIO_MARKER_DETECTED',
    label: 'Personal portfolio marker (share count / holdings)',
    regex: new RegExp('\\b(?:' + 'share_count' + '|' + 'shares_held' + ')\\b', 'i'),
  },
  {
    code: 'PORTFOLIO_MARKER_DETECTED',
    label: 'Personal portfolio marker (portfolio weight)',
    regex: new RegExp('\\b' + 'portfolio_weight' + '\\b', 'i'),
  },
  {
    code: 'PORTFOLIO_MARKER_DETECTED',
    label: 'Personal account marker (balance)',
    regex: new RegExp('\\b(?:' + 'account_balance' + '|' + 'cash_balance' + ')\\b', 'i'),
  },
  {
    code: 'PORTFOLIO_MARKER_DETECTED',
    label: 'Personal account marker (account identifier)',
    regex: new RegExp(
      '\\b(?:' + 'account_number' + '|' + 'account_id' + '|' + 'brokerage_account' + ')\\b',
      'i'
    ),
  },
  {
    code: 'PORTFOLIO_MARKER_DETECTED',
    label: 'Personal banking identifier (IBAN)',
    regex: new RegExp('\\b' + 'ib' + 'an' + '\\b', 'i'),
  },
]);

function toPosixRelPath(rootDir, fullPath) {
  const rel = path.relative(rootDir, fullPath);
  return rel === '' ? '.' : rel.split(path.sep).join('/');
}

function isInsideRoot(realRoot, targetRealPath) {
  const rel = path.relative(realRoot, targetRealPath);
  return (
    rel === '' ||
    (rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel))
  );
}

const UTF8_FATAL_DECODER = new TextDecoder('utf-8', { fatal: true });
const DOT_ENV_PREFIX_REGEX = /^\.env/i;

function decodeScannableUtf8(buf) {
  if (buf.includes(0)) {
    return { ok: false, reason: 'contains NUL bytes' };
  }
  try {
    return { ok: true, text: UTF8_FATAL_DECODER.decode(buf) };
  } catch {
    return { ok: false, reason: 'invalid UTF-8 byte sequence' };
  }
}

function dirKey(stat) {
  return `${stat.dev}:${stat.ino}`;
}

function hasForbiddenFilename(name) {
  const lower = name.toLowerCase();
  if (FORBIDDEN_EXACT_NAMES.has(lower)) return true;
  if (DOT_ENV_PREFIX_REGEX.test(name)) return true;
  if (lower.startsWith('id_rsa') || lower.startsWith('id_ed25519')) return true;
  const ext = path.extname(lower);
  if (FORBIDDEN_EXTENSIONS.has(ext)) return true;
  return false;
}

function detectSymlinkDirCycle(realRoot, targetRealDir, ancestorKeys, depth = 0) {
  if (depth > MAX_WALK_DEPTH) return true;
  let st;
  try {
    st = fs.statSync(targetRealDir);
  } catch {
    return false;
  }
  if (!st.isDirectory()) return false;
  const key = dirKey(st);
  if (ancestorKeys.has(key)) return true;

  const nextAncestors = new Set(ancestorKeys);
  nextAncestors.add(key);

  let entries;
  try {
    entries = fs.readdirSync(targetRealDir);
  } catch {
    return false;
  }
  entries.sort((a, b) => a.localeCompare(b));

  for (const name of entries) {
    if (name === '.git' && targetRealDir === realRoot) continue;
    const childPath = path.join(targetRealDir, name);
    let lst;
    try {
      lst = fs.lstatSync(childPath);
    } catch {
      continue;
    }
    if (lst.isSymbolicLink()) {
      let resolved;
      try {
        resolved = fs.realpathSync(childPath);
      } catch (err) {
        if (err && err.code === 'ELOOP') return true;
        continue;
      }
      if (!isInsideRoot(realRoot, resolved)) continue;
      if (detectSymlinkDirCycle(realRoot, resolved, nextAncestors, depth + 1)) {
        return true;
      }
    } else if (lst.isDirectory()) {
      if (detectSymlinkDirCycle(realRoot, childPath, nextAncestors, depth + 1)) {
        return true;
      }
    }
  }
  return false;
}

function checkStructuredFilename(relPath, isDirectory, errors) {
  const parts = relPath.split('/');
  const addErr = (code, message) => {
    errors.push({ guard: GUARD_PATH, path: relPath, code, message });
  };

  if (parts[0] === 'world' && parts[1] === 'entities' && parts.length >= 3) {
    if (isDirectory || parts.length !== 3) {
      addErr('INVALID_ENTITY_FILENAME', 'world/entities/ must contain only <entity-id>.json files');
      return;
    }
    const name = parts[2];
    if (!name.endsWith('.json') || !isValidEntityId(name.slice(0, -5))) {
      addErr(
        'INVALID_ENTITY_FILENAME',
        `Entity file "${name}" must match <valid-entity-id>.json`
      );
    }
    return;
  }

  if (parts[0] === 'world' && parts[1] === 'facts' && parts.length >= 3) {
    if (isDirectory || parts.length !== 3) {
      addErr('INVALID_ENTITY_FILENAME', 'world/facts/ must contain only <entity-id>.jsonl files');
      return;
    }
    const name = parts[2];
    if (!name.endsWith('.jsonl') || !isValidEntityId(name.slice(0, -6))) {
      addErr(
        'INVALID_ENTITY_FILENAME',
        `Facts file "${name}" must match <valid-entity-id>.jsonl`
      );
    }
    return;
  }

  if (parts[0] === 'world' && parts[1] === 'claims' && parts.length >= 3) {
    if (isDirectory || parts.length !== 3) {
      addErr('INVALID_ENTITY_FILENAME', 'world/claims/ must contain only <entity-id>.jsonl files');
      return;
    }
    const name = parts[2];
    if (!name.endsWith('.jsonl') || !isValidEntityId(name.slice(0, -6))) {
      addErr(
        'INVALID_ENTITY_FILENAME',
        `Claims file "${name}" must match <valid-entity-id>.jsonl`
      );
    }
    return;
  }

  if (parts[0] === 'checks' && parts.length >= 2) {
    if (isDirectory || parts.length !== 2) {
      addErr('INVALID_ENTITY_FILENAME', 'checks/ must contain only <entity-id>.checks.json files');
      return;
    }
    const name = parts[1];
    if (!name.endsWith('.checks.json') || !isValidEntityId(name.slice(0, -12))) {
      addErr(
        'INVALID_ENTITY_FILENAME',
        `Checks file "${name}" must match <valid-entity-id>.checks.json`
      );
    }
    return;
  }

  if (parts[0] === 'lens' && parts[1] === 'entities' && parts.length >= 3) {
    if (isDirectory || parts.length !== 3) {
      addErr('INVALID_ENTITY_FILENAME', 'lens/entities/ must contain only <entity-id>.md files');
      return;
    }
    const name = parts[2];
    if (!name.endsWith('.md') || !isValidEntityId(name.slice(0, -3))) {
      addErr(
        'INVALID_ENTITY_FILENAME',
        `Lens entity file "${name}" must match <valid-entity-id>.md`
      );
    }
  }
}

const YAML_CREDENTIAL_KEY_AT_START_REGEX = new RegExp(
  '^(?:' + SECRET_KEY_NAMES + ')[ \\t]*:',
  'i'
);
const YAML_NON_SCALAR_START_REGEX = /^(?:[{[\]},;]|-(?:[ \t]|$)|\?(?:[ \t]|$))/;
const YAML_PLAIN_MAPPING_SEP_REGEX = /:(?:[ \t]|$)/;

function leadingIndentEnd(line, startIdx = 0) {
  let idx = startIdx;
  while (idx < line.length && (line[idx] === ' ' || line[idx] === '\t')) {
    idx += 1;
  }
  return idx;
}

function trimEndHorizontal(str) {
  let end = str.length;
  while (end > 0 && (str[end - 1] === ' ' || str[end - 1] === '\t')) {
    end -= 1;
  }
  return str.slice(0, end);
}

function isYamlBlankOrCommentLine(line) {
  const idx = leadingIndentEnd(line);
  return idx === line.length || line[idx] === '#';
}

function stripYamlTrailingComment(str) {
  const commentIdx = str.search(/[ \t]#/);
  const base = commentIdx === -1 ? str : str.slice(0, commentIdx);
  return trimEndHorizontal(base);
}

function measureIndent(prefix) {
  let col = 0;
  for (let i = 0; i < prefix.length; i += 1) {
    col += prefix[i] === '\t' ? 4 - (col % 4) : 1;
  }
  return col;
}

function parseYamlCredentialKeyIndent(line) {
  let idx = leadingIndentEnd(line);
  while (idx < line.length && line[idx] === '-') {
    const nextIdx = leadingIndentEnd(line, idx + 1);
    if (nextIdx === idx + 1) return -1;
    idx = nextIdx;
  }
  const keyMatch = YAML_CREDENTIAL_KEY_AT_START_REGEX.exec(line.slice(idx));
  if (!keyMatch) return -1;
  const afterColon = line.slice(idx + keyMatch[0].length);
  if (!isYamlBlankOrCommentLine(afterColon)) return -1;
  return measureIndent(line.slice(0, idx));
}

function scanYamlQuotedScalarOrKey(lines, startIdx, keyIndent, quoteChar) {
  const firstTrimmed = lines[startIdx].slice(leadingIndentEnd(lines[startIdx]));
  let lineIdx = startIdx;
  let pos = 1;
  let hasNonWhitespace = false;

  while (lineIdx < lines.length) {
    const line = lineIdx === startIdx ? firstTrimmed : lines[lineIdx];
    if (lineIdx > startIdx) {
      const contIndentEnd = leadingIndentEnd(line);
      if (
        contIndentEnd < line.length &&
        measureIndent(line.slice(0, contIndentEnd)) <= keyIndent
      ) {
        return { closed: false, isMappingKey: false, validScalarTrail: false, hasNonWhitespace: false };
      }
    }
    while (pos < line.length) {
      const ch = line[pos];
      if (quoteChar === '"' && ch === '\\') {
        if (pos + 1 < line.length) {
          hasNonWhitespace = true;
          pos += 2;
          continue;
        }
        break;
      }
      if (quoteChar === "'" && ch === "'") {
        if (pos + 1 < line.length && line[pos + 1] === "'") {
          hasNonWhitespace = true;
          pos += 2;
          continue;
        }
        const trailing = line.slice(pos + 1);
        const trailIdx = leadingIndentEnd(trailing);
        return {
          closed: true,
          isMappingKey: trailIdx < trailing.length && trailing[trailIdx] === ':',
          validScalarTrail: trailIdx === trailing.length || trailing[trailIdx] === '#',
          hasNonWhitespace,
        };
      }
      if (quoteChar === '"' && ch === '"') {
        const trailing = line.slice(pos + 1);
        const trailIdx = leadingIndentEnd(trailing);
        return {
          closed: true,
          isMappingKey: trailIdx < trailing.length && trailing[trailIdx] === ':',
          validScalarTrail: trailIdx === trailing.length || trailing[trailIdx] === '#',
          hasNonWhitespace,
        };
      }
      if (ch !== ' ' && ch !== '\t') {
        hasNonWhitespace = true;
      }
      pos += 1;
    }
    lineIdx += 1;
    pos = 0;
  }

  return { closed: false, isMappingKey: false, validScalarTrail: false, hasNonWhitespace: false };
}

function hasMultilineYamlCredentialAssignment(text) {
  const lines = text.split(/\r?\n/);
  for (let i = 0; i < lines.length; i += 1) {
    const keyIndent = parseYamlCredentialKeyIndent(lines[i]);
    if (keyIndent < 0) continue;

    let j = i + 1;
    while (j < lines.length && isYamlBlankOrCommentLine(lines[j])) {
      j += 1;
    }
    if (j >= lines.length) continue;

    const indentEnd = leadingIndentEnd(lines[j]);
    if (measureIndent(lines[j].slice(0, indentEnd)) <= keyIndent) continue;

    const trimmed = lines[j].slice(indentEnd);
    if (trimmed.length === 0) continue;

    if (trimmed[0] === '"' || trimmed[0] === "'") {
      const quoted = scanYamlQuotedScalarOrKey(lines, j, keyIndent, trimmed[0]);
      if (quoted.closed && !quoted.isMappingKey && quoted.validScalarTrail && quoted.hasNonWhitespace) {
        return true;
      }
      continue;
    }

    if (YAML_NON_SCALAR_START_REGEX.test(trimmed)) continue;

    const withoutComment = stripYamlTrailingComment(trimmed);
    if (withoutComment.length === 0) continue;
    if (YAML_PLAIN_MAPPING_SEP_REGEX.test(withoutComment)) continue;

    return true;
  }
  return false;
}

function scanPrivacyContent(relPath, text, errors) {
  for (const rule of PRIVACY_CONTENT_RULES) {
    if (rule.regex.test(text)) {
      errors.push({
        guard: GUARD_PRIVACY,
        path: relPath,
        code: rule.code,
        message: `${rule.label} detected in ${relPath}`,
      });
    }
  }
  if (hasMultilineYamlCredentialAssignment(text)) {
    errors.push({
      guard: GUARD_PRIVACY,
      path: relPath,
      code: 'CREDENTIAL_ASSIGNMENT_DETECTED',
      message: `Multiline YAML credential or secret assignment detected in ${relPath}`,
    });
  }
}

export function scanPrivacyViolations(text, relPath = '<input>') {
  if (typeof text !== 'string') return Object.freeze([]);
  const errors = [];
  scanPrivacyContent(relPath, text, errors);
  return Object.freeze(errors.map((e) => Object.freeze(e)));
}

function parseJsonlLines(relPath, content, errors) {
  const records = [];
  const rawLines = content.split('\n');
  for (let i = 0; i < rawLines.length; i += 1) {
    const line = rawLines[i].replace(/\r$/, '');
    if (line.trim().length === 0) continue;
    const lineNum = i + 1;
    try {
      const parsed = JSON.parse(line);
      records.push({ lineNum, record: parsed });
    } catch (err) {
      errors.push({
        guard: GUARD_QUARANTINE,
        path: `${relPath}:${lineNum}`,
        code: 'MALFORMED_JSONL',
        message: `Malformed JSONL on line ${lineNum}: ${err.message}`,
      });
    }
  }
  return records;
}

function findAllOccurrences(haystack, needle) {
  const cols = [];
  let idx = haystack.indexOf(needle);
  while (idx !== -1) {
    cols.push(idx);
    idx = haystack.indexOf(needle, idx + needle.length);
  }
  return cols;
}

const FENCE_OPEN_REGEX = new RegExp('^ {0,3}(' + '`{3,}|~{3,})(.*)$');
const FENCE_CLOSE_REGEX = new RegExp('^ {0,3}(' + '`{3,}|~{3,})[ \\t]*$');

function validateLensMarkdown(relPath, content, errors) {
  const lines = content.split('\n');
  let inFence = false;
  let fenceChar = '';
  let fenceLen = 0;

  const operatorNotesLines = [];
  const startHits = [];
  const endHits = [];

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i].replace(/\r$/, '');

    if (!inFence) {
      const openMatch = FENCE_OPEN_REGEX.exec(line);
      if (openMatch) {
        const marker = openMatch[1];
        const info = openMatch[2];
        if (marker[0] === '~' || !info.includes('`')) {
          inFence = true;
          fenceChar = marker[0];
          fenceLen = marker.length;
          continue;
        }
      }
    } else {
      const closeMatch = FENCE_CLOSE_REGEX.exec(line);
      if (
        closeMatch &&
        closeMatch[1][0] === fenceChar &&
        closeMatch[1].length >= fenceLen
      ) {
        inFence = false;
        fenceChar = '';
        fenceLen = 0;
      }
      continue;
    }

    if (line.trimEnd() === OPERATOR_NOTES_HEADING) {
      operatorNotesLines.push(i);
    }

    for (const col of findAllOccurrences(line, CHECKS_MARKER_START)) {
      startHits.push({ line: i, col });
    }
    for (const col of findAllOccurrences(line, CHECKS_MARKER_END)) {
      endHits.push({ line: i, col });
    }
  }

  if (operatorNotesLines.length === 0) {
    errors.push({
      guard: GUARD_OBSIDIAN,
      path: relPath,
      code: 'MISSING_OPERATOR_NOTES',
      message: `Missing required "${OPERATOR_NOTES_HEADING}" heading outside fenced code blocks`,
    });
  } else if (operatorNotesLines.length > 1) {
    errors.push({
      guard: GUARD_OBSIDIAN,
      path: relPath,
      code: 'DUPLICATE_OPERATOR_NOTES',
      message: `Found ${operatorNotesLines.length} "${OPERATOR_NOTES_HEADING}" headings; expected exactly 1`,
    });
  }

  if (startHits.length === 0) {
    errors.push({
      guard: GUARD_OBSIDIAN,
      path: relPath,
      code: 'MISSING_CHECKS_START_MARKER',
      message: `Missing required "${CHECKS_MARKER_START}" marker outside fenced code blocks`,
    });
  } else if (startHits.length > 1) {
    errors.push({
      guard: GUARD_OBSIDIAN,
      path: relPath,
      code: 'DUPLICATE_CHECKS_START_MARKER',
      message: `Found ${startHits.length} "${CHECKS_MARKER_START}" markers; expected exactly 1`,
    });
  }

  if (endHits.length === 0) {
    errors.push({
      guard: GUARD_OBSIDIAN,
      path: relPath,
      code: 'MISSING_CHECKS_END_MARKER',
      message: `Missing required "${CHECKS_MARKER_END}" marker outside fenced code blocks`,
    });
  } else if (endHits.length > 1) {
    errors.push({
      guard: GUARD_OBSIDIAN,
      path: relPath,
      code: 'DUPLICATE_CHECKS_END_MARKER',
      message: `Found ${endHits.length} "${CHECKS_MARKER_END}" markers; expected exactly 1`,
    });
  }

  if (startHits.length === 1 && endHits.length === 1) {
    const start = startHits[0];
    const end = endHits[0];
    const startBeforeEnd =
      start.line < end.line || (start.line === end.line && start.col < end.col);
    if (!startBeforeEnd) {
      errors.push({
        guard: GUARD_OBSIDIAN,
        path: relPath,
        code: 'REVERSED_CHECKS_MARKERS',
        message: `"${CHECKS_MARKER_START}" must appear strictly before "${CHECKS_MARKER_END}"`,
      });
    } else {
      for (const noteLine of operatorNotesLines) {
        if (noteLine >= start.line && noteLine <= end.line) {
          errors.push({
            guard: GUARD_OBSIDIAN,
            path: relPath,
            code: 'OPERATOR_NOTES_INSIDE_CHECKS_BLOCK',
            message: `"${OPERATOR_NOTES_HEADING}" must not be inside the "${CHECKS_MARKER_START}" .. "${CHECKS_MARKER_END}" block`,
          });
        }
      }
    }
  }
}

export function assertCleanLensGit(vaultRoot) {
  if (typeof vaultRoot !== 'string' || vaultRoot.trim().length === 0 || vaultRoot.includes('\0')) {
    return Object.freeze({
      ok: false,
      code: 'INVALID_VAULT_ROOT',
      message: 'Vault root path is invalid',
    });
  }

  let realRoot;
  try {
    realRoot = fs.realpathSync(vaultRoot);
  } catch (err) {
    return Object.freeze({
      ok: false,
      code: 'INVALID_VAULT_ROOT',
      message: `Cannot resolve vault root: ${err.message}`,
    });
  }

  const worktreeCheck = spawnSync(
    'git',
    ['-C', realRoot, 'rev-parse', '--is-inside-work-tree'],
    { encoding: 'utf8' }
  );
  if (
    worktreeCheck.error ||
    worktreeCheck.status !== 0 ||
    worktreeCheck.stdout.trim() !== 'true'
  ) {
    return Object.freeze({
      ok: false,
      code: 'NOT_A_GIT_WORKTREE',
      message: 'Clean-lens git check requires the vault to be inside a valid git worktree',
    });
  }

  const statusCheck = spawnSync(
    'git',
    ['-C', realRoot, 'status', '--porcelain', '--untracked-files=all', '--', 'lens'],
    { encoding: 'utf8' }
  );
  if (statusCheck.error || statusCheck.status !== 0) {
    const detail = statusCheck.error
      ? statusCheck.error.message
      : statusCheck.stderr.trim() || `exit ${statusCheck.status}`;
    return Object.freeze({
      ok: false,
      code: 'GIT_STATUS_FAILED',
      message: `git status check failed for lens/: ${detail}`,
    });
  }

  const dirty = statusCheck.stdout.trim();
  if (dirty.length > 0) {
    return Object.freeze({
      ok: false,
      code: 'DIRTY_LENS_GIT',
      message: 'lens/ has uncommitted or untracked git changes',
      dirtyOutput: dirty,
    });
  }

  return Object.freeze({ ok: true });
}

export function lintVault(dirPath, options = {}) {
  const errors = [];
  const stats = {
    filesScanned: 0,
    entities: 0,
    facts: 0,
    claims: 0,
    checks: 0,
    lensPages: 0,
    approvals: 0,
    breachReviews: 0,
  };

  function finish(vaultRoot) {
    return Object.freeze({
      ok: errors.length === 0,
      vaultRoot,
      errors: Object.freeze(errors.map((e) => Object.freeze(e))),
      stats: Object.freeze({ ...stats }),
    });
  }

  if (typeof dirPath !== 'string' || dirPath.trim().length === 0 || dirPath.includes('\0')) {
    errors.push({
      guard: GUARD_PATH,
      path: '.',
      code: 'INVALID_VAULT_PATH',
      message: 'Vault path must be a non-empty string without NUL bytes',
    });
    return finish(null);
  }

  const resolvedPath = path.resolve(dirPath);
  let initialLstat;
  try {
    initialLstat = fs.lstatSync(resolvedPath);
  } catch {
    errors.push({
      guard: GUARD_PATH,
      path: '.',
      code: 'VAULT_NOT_FOUND',
      message: `Vault directory does not exist: ${dirPath}`,
    });
    return finish(null);
  }

  let realRoot;
  try {
    realRoot = fs.realpathSync(resolvedPath);
  } catch (err) {
    errors.push({
      guard: GUARD_PATH,
      path: '.',
      code: initialLstat.isSymbolicLink() ? 'BROKEN_SYMLINK' : 'INVALID_VAULT_ROOT',
      message: `Cannot resolve vault directory: ${err.message}`,
    });
    return finish(null);
  }

  let rootStat;
  try {
    rootStat = fs.statSync(realRoot);
  } catch (err) {
    errors.push({
      guard: GUARD_PATH,
      path: '.',
      code: 'INVALID_VAULT_ROOT',
      message: `Cannot stat vault directory: ${err.message}`,
    });
    return finish(null);
  }

  if (!rootStat.isDirectory()) {
    errors.push({
      guard: GUARD_PATH,
      path: '.',
      code: 'VAULT_NOT_DIRECTORY',
      message: `Vault path is not a directory: ${dirPath}`,
    });
    return finish(null);
  }

  // Guard #1: Required vault layout directories & VAULT-RULES.md
  for (const relDir of ['world', 'lens', ...VAULT_DIRS]) {
    const fullDir = path.join(realRoot, ...relDir.split('/'));
    let st;
    try {
      st = fs.lstatSync(fullDir);
    } catch (err) {
      if (err && err.code === 'ENOENT') {
        errors.push({
          guard: GUARD_PATH,
          path: relDir,
          code: 'MISSING_REQUIRED_DIR',
          message: `Missing required vault directory: ${relDir}`,
        });
      } else {
        errors.push({
          guard: GUARD_PATH,
          path: relDir,
          code: 'IO_READ_ERROR',
          message: `Cannot inspect required directory "${relDir}" (${err?.code || 'ERR'}): ${err.message}`,
        });
      }
      continue;
    }
    if (st.isSymbolicLink() || !st.isDirectory()) {
      errors.push({
        guard: GUARD_PATH,
        path: relDir,
        code: 'INVALID_REQUIRED_DIR',
        message: `Required vault directory "${relDir}" must be a real directory`,
      });
    }
  }

  const rulesPath = path.join(realRoot, VAULT_RULES_FILENAME);
  let rulesStat = null;
  try {
    rulesStat = fs.lstatSync(rulesPath);
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      errors.push({
        guard: GUARD_PATH,
        path: VAULT_RULES_FILENAME,
        code: 'MISSING_VAULT_RULES',
        message: `Missing required vault contract file: ${VAULT_RULES_FILENAME}`,
      });
    } else {
      errors.push({
        guard: GUARD_PATH,
        path: VAULT_RULES_FILENAME,
        code: 'IO_READ_ERROR',
        message: `Cannot inspect ${VAULT_RULES_FILENAME} (${err?.code || 'ERR'}): ${err.message}`,
      });
    }
  }
  if (rulesStat !== null) {
    if (rulesStat.isSymbolicLink() || !rulesStat.isFile()) {
      errors.push({
        guard: GUARD_PATH,
        path: VAULT_RULES_FILENAME,
        code: 'INVALID_VAULT_RULES',
        message: `${VAULT_RULES_FILENAME} must be a regular file`,
      });
    } else {
      try {
        if (fs.readFileSync(rulesPath, 'utf8').trim().length === 0) {
          errors.push({
            guard: GUARD_PATH,
            path: VAULT_RULES_FILENAME,
            code: 'EMPTY_VAULT_RULES',
            message: `${VAULT_RULES_FILENAME} must not be empty`,
          });
        }
      } catch (err) {
        errors.push({
          guard: GUARD_PATH,
          path: VAULT_RULES_FILENAME,
          code: 'IO_READ_ERROR',
          message: `Cannot read ${VAULT_RULES_FILENAME} (${err?.code || 'ERR'}): ${err.message}`,
        });
      }
    }
  }

  // Guard #1 + Guard #2 tree walk (lstatSync only; never blindly follow symlinks)
  const entityFiles = [];
  const factFiles = [];
  const claimFiles = [];
  const checkFiles = [];
  const lensFiles = [];
  const textCache = new Map();
  const ioErrorPaths = new Set();

  const activeDirKeys = new Set([dirKey(rootStat)]);

  function walk(currentDir, depth) {
    if (depth > MAX_WALK_DEPTH) {
      errors.push({
        guard: GUARD_PATH,
        path: toPosixRelPath(realRoot, currentDir),
        code: 'MAX_DEPTH_EXCEEDED',
        message: `Directory nesting exceeds maximum depth (${MAX_WALK_DEPTH})`,
      });
      return;
    }

    let entries;
    try {
      entries = fs.readdirSync(currentDir);
    } catch (err) {
      const dirRel = toPosixRelPath(realRoot, currentDir);
      ioErrorPaths.add(dirRel);
      errors.push({
        guard: GUARD_PATH,
        path: dirRel,
        code: 'IO_READ_ERROR',
        message: `Cannot read directory "${dirRel}" (${err?.code || 'ERR'}): ${err.message}`,
      });
      return;
    }
    entries.sort((a, b) => a.localeCompare(b));

    for (const name of entries) {
      if (currentDir === realRoot && name === '.git') continue;
      const fullPath = path.join(currentDir, name);
      const relPath = toPosixRelPath(realRoot, fullPath);

      if (!isSafeFilename(name)) {
        errors.push({
          guard: GUARD_PATH,
          path: relPath,
          code: 'INVALID_FILENAME',
          message: `Unsafe filename detected: "${name}"`,
        });
      }

      if (hasForbiddenFilename(name)) {
        errors.push({
          guard: GUARD_PRIVACY,
          path: relPath,
          code: 'FORBIDDEN_FILE',
          message: `Forbidden secret, credential, environment, or database file: ${relPath}`,
        });
      }

      let lst;
      try {
        lst = fs.lstatSync(fullPath);
      } catch (err) {
        errors.push({
          guard: GUARD_PATH,
          path: relPath,
          code: 'LSTAT_FAILED',
          message: `Cannot inspect entry: ${err.message}`,
        });
        continue;
      }

      if (lst.isSymbolicLink()) {
        let resolved;
        try {
          resolved = fs.realpathSync(fullPath);
        } catch (err) {
          if (err && err.code === 'ELOOP') {
            errors.push({
              guard: GUARD_PATH,
              path: relPath,
              code: 'SYMLINK_CYCLE',
              message: `Symlink cycle detected at ${relPath}`,
            });
          } else {
            errors.push({
              guard: GUARD_PATH,
              path: relPath,
              code: 'BROKEN_SYMLINK',
              message: `Broken or dangling symlink detected at ${relPath}`,
            });
          }
          continue;
        }

        if (!isInsideRoot(realRoot, resolved)) {
          errors.push({
            guard: GUARD_PATH,
            path: relPath,
            code: 'SYMLINK_ESCAPE',
            message: `Symlink escapes vault root: ${relPath}`,
          });
          continue;
        }

        let targetStat;
        try {
          targetStat = fs.statSync(resolved);
        } catch {
          errors.push({
            guard: GUARD_PATH,
            path: relPath,
            code: 'BROKEN_SYMLINK',
            message: `Cannot stat symlink target at ${relPath}`,
          });
          continue;
        }

        const resolvedRel = toPosixRelPath(realRoot, resolved);
        const parts = relPath.split('/');
        const inProtectedSubdir =
          parts[0] === 'checks' ||
          parts[0] === 'state' ||
          (parts[0] === 'world' &&
            (parts[1] === 'entities' || parts[1] === 'facts' || parts[1] === 'claims')) ||
          (parts[0] === 'lens' && parts[1] === 'entities');
        const resolvesIntoClaims =
          resolvedRel === 'world/claims' || resolvedRel.startsWith('world/claims/');

        if (targetStat.isDirectory()) {
          checkStructuredFilename(relPath, true, errors);
          if (
            activeDirKeys.has(dirKey(targetStat)) ||
            detectSymlinkDirCycle(realRoot, resolved, activeDirKeys, depth + 1)
          ) {
            errors.push({
              guard: GUARD_PATH,
              path: relPath,
              code: 'SYMLINK_CYCLE',
              message: `Directory symlink cycle detected at ${relPath}`,
            });
          } else if (inProtectedSubdir || resolvesIntoClaims) {
            errors.push({
              guard: GUARD_PATH,
              path: relPath,
              code: 'SYMLINK_NOT_ALLOWED',
              message: `Symlink is not allowed at ${relPath} (resolved target: ${resolvedRel})`,
            });
          }
        } else if (targetStat.isFile()) {
          checkStructuredFilename(relPath, false, errors);
          const expectedParent = parts.length > 1 ? parts.slice(0, -1).join('/') : '';
          const targetParent = resolvedRel.includes('/')
            ? resolvedRel.slice(0, resolvedRel.lastIndexOf('/'))
            : '';
          const crossesSubdir = expectedParent !== targetParent;
          if (inProtectedSubdir || resolvesIntoClaims || crossesSubdir) {
            errors.push({
              guard: GUARD_PATH,
              path: relPath,
              code: 'SYMLINK_NOT_ALLOWED',
              message: `Symlink is not allowed at ${relPath} (resolved target: ${resolvedRel})`,
            });
          }
        }
        continue;
      }

      if (lst.isDirectory()) {
        checkStructuredFilename(relPath, true, errors);
        const key = dirKey(lst);
        if (activeDirKeys.has(key)) {
          errors.push({
            guard: GUARD_PATH,
            path: relPath,
            code: 'DIRECTORY_CYCLE',
            message: `Directory cycle detected at ${relPath}`,
          });
          continue;
        }
        activeDirKeys.add(key);
        walk(fullPath, depth + 1);
        activeDirKeys.delete(key);
        continue;
      }

      if (!lst.isFile()) {
        errors.push({
          guard: GUARD_PATH,
          path: relPath,
          code: 'UNSUPPORTED_FILE_TYPE',
          message: `Unsupported non-regular filesystem entry: ${relPath}`,
        });
        continue;
      }

      checkStructuredFilename(relPath, false, errors);

      let buf;
      try {
        buf = fs.readFileSync(fullPath);
      } catch (err) {
        ioErrorPaths.add(relPath);
        errors.push({
          guard: GUARD_PATH,
          path: relPath,
          code: 'IO_READ_ERROR',
          message: `Cannot read file "${relPath}" (${err?.code || 'ERR'}): ${err.message}`,
        });
        continue;
      }
      stats.filesScanned += 1;
      const decoded = decodeScannableUtf8(buf);
      if (decoded.ok) {
        textCache.set(relPath, decoded.text);
        scanPrivacyContent(relPath, decoded.text, errors);
      } else {
        errors.push({
          guard: GUARD_PRIVACY,
          path: relPath,
          code: 'UNSCANNABLE_BINARY_FILE',
          message: `Binary or non-UTF-8 file cannot be verified cleanly (${decoded.reason}): ${relPath}`,
        });
        scanPrivacyContent(relPath, buf.toString('latin1'), errors);
      }

      const parts = relPath.split('/');
      if (parts.length === 3 && parts[0] === 'world' && parts[1] === 'entities' && name.endsWith('.json')) {
        const id = name.slice(0, -5);
        if (isValidEntityId(id)) entityFiles.push({ entityId: id, relPath });
      } else if (parts.length === 3 && parts[0] === 'world' && parts[1] === 'facts' && name.endsWith('.jsonl')) {
        const id = name.slice(0, -6);
        if (isValidEntityId(id)) factFiles.push({ entityId: id, relPath });
      } else if (parts.length === 3 && parts[0] === 'world' && parts[1] === 'claims' && name.endsWith('.jsonl')) {
        const id = name.slice(0, -6);
        if (isValidEntityId(id)) claimFiles.push({ entityId: id, relPath });
      } else if (parts.length === 2 && parts[0] === 'checks' && name.endsWith('.checks.json')) {
        const id = name.slice(0, -12);
        if (isValidEntityId(id)) checkFiles.push({ entityId: id, relPath });
      } else if (parts.length === 3 && parts[0] === 'lens' && parts[1] === 'entities' && name.endsWith('.md')) {
        const id = name.slice(0, -3);
        if (isValidEntityId(id)) lensFiles.push({ entityId: id, relPath });
      }
    }
  }

  walk(realRoot, 0);

  // Guard #3: Source quarantine & schema integrity
  const knownEntities = new Set();
  const entityRecordById = new Map();

  for (const { entityId, relPath } of entityFiles) {
    const raw = textCache.get(relPath);
    if (raw === undefined) {
      errors.push({
        guard: GUARD_QUARANTINE,
        path: relPath,
        code: 'BINARY_STRUCTURED_FILE',
        message: `Entity file must be valid UTF-8 JSON: ${relPath}`,
      });
      continue;
    }
    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch (err) {
      errors.push({
        guard: GUARD_QUARANTINE,
        path: relPath,
        code: 'MALFORMED_JSON',
        message: `Malformed JSON in entity file: ${err.message}`,
      });
      continue;
    }
    const entityErrs = validateEntityRecord(parsed, entityId);
    for (const err of entityErrs) {
      errors.push({ guard: GUARD_QUARANTINE, path: relPath, code: err.code, message: err.message });
    }
    if (parsed && parsed.entity_id === entityId) {
      knownEntities.add(entityId);
      entityRecordById.set(entityId, parsed);
      const cadenceCeiling = getCadenceFreshnessCeiling(parsed.reporting_cadence);
      if (
        cadenceCeiling !== null &&
        typeof parsed.freshness_sla_days === 'number' &&
        parsed.freshness_sla_days > cadenceCeiling
      ) {
        errors.push({
          guard: GUARD_QUARANTINE,
          path: relPath,
          code: 'FRESHNESS_SLA_EXCEEDS_CADENCE_CEILING',
          message: `Entity "${entityId}" freshness_sla_days (${parsed.freshness_sla_days}) exceeds ${parsed.reporting_cadence} cadence ceiling (${cadenceCeiling}d)`,
        });
      }
    }
    stats.entities += 1;
  }

  const seenFactIdsGlobal = new Set();
  for (const { entityId, relPath } of factFiles) {
    if (!knownEntities.has(entityId)) {
      errors.push({
        guard: GUARD_QUARANTINE,
        path: relPath,
        code: 'ORPHAN_ENTITY_REF',
        message: `Facts file references nonexistent entity "${entityId}"`,
      });
    }
    const raw = textCache.get(relPath);
    if (raw === undefined) {
      errors.push({
        guard: GUARD_QUARANTINE,
        path: relPath,
        code: 'BINARY_STRUCTURED_FILE',
        message: `Facts file must be valid UTF-8 JSONL: ${relPath}`,
      });
      continue;
    }

    const parsedLines = parseJsonlLines(relPath, raw, errors);
    const indexByFactId = new Map();
    const recordByFactId = new Map();

    for (let idx = 0; idx < parsedLines.length; idx += 1) {
      const { lineNum, record } = parsedLines[idx];
      stats.facts += 1;
      const linePath = `${relPath}:${lineNum}`;
      const factErrs = validateFactRecord(record, entityId);
      for (const err of factErrs) {
        errors.push({ guard: GUARD_QUARANTINE, path: linePath, code: err.code, message: err.message });
      }
      if (record && typeof record.fact_id === 'string' && record.fact_id.length > 0) {
        if (seenFactIdsGlobal.has(record.fact_id)) {
          errors.push({
            guard: GUARD_QUARANTINE,
            path: linePath,
            code: 'DUPLICATE_FACT_ID',
            message: `Duplicate fact_id "${record.fact_id}"`,
          });
        } else {
          seenFactIdsGlobal.add(record.fact_id);
          indexByFactId.set(record.fact_id, idx);
          recordByFactId.set(record.fact_id, record);
        }
      }
    }

    for (let idx = 0; idx < parsedLines.length; idx += 1) {
      const { lineNum, record } = parsedLines[idx];
      if (!record || record.supersedes === undefined || record.supersedes === null) continue;
      if (typeof record.supersedes !== 'string' || record.supersedes.length === 0) continue;

      const linePath = `${relPath}:${lineNum}`;
      const targetId = record.supersedes;

      if (record.fact_id === targetId) {
        errors.push({
          guard: GUARD_QUARANTINE,
          path: linePath,
          code: 'SUPERSEDES_SELF_REF',
          message: `Fact "${record.fact_id}" cannot supersede itself`,
        });
        continue;
      }

      if (!indexByFactId.has(targetId)) {
        errors.push({
          guard: GUARD_QUARANTINE,
          path: linePath,
          code: 'SUPERSEDES_DANGLING_REF',
          message: `Fact "${record.fact_id}" supersedes unknown fact_id "${targetId}" in ${relPath}`,
        });
        continue;
      }

      const visited = new Set([record.fact_id]);
      let cursor = targetId;
      let hasCycle = false;
      while (cursor !== undefined && cursor !== null) {
        if (visited.has(cursor)) {
          hasCycle = true;
          break;
        }
        visited.add(cursor);
        const nextRec = recordByFactId.get(cursor);
        cursor = nextRec ? nextRec.supersedes : null;
      }

      if (hasCycle) {
        errors.push({
          guard: GUARD_QUARANTINE,
          path: linePath,
          code: 'SUPERSEDES_CYCLE',
          message: `Supersedes cycle detected involving fact "${record.fact_id}"`,
        });
        continue;
      }

      if (indexByFactId.get(targetId) >= idx) {
        errors.push({
          guard: GUARD_QUARANTINE,
          path: linePath,
          code: 'SUPERSEDES_ORDER_ERROR',
          message: `Fact "${record.fact_id}" must supersede an earlier fact in append-only file ${relPath}`,
        });
      }
    }
  }

  const seenClaimIdsGlobal = new Set();
  for (const { entityId, relPath } of claimFiles) {
    if (!knownEntities.has(entityId)) {
      errors.push({
        guard: GUARD_QUARANTINE,
        path: relPath,
        code: 'ORPHAN_ENTITY_REF',
        message: `Claims file references nonexistent entity "${entityId}"`,
      });
    }
    const raw = textCache.get(relPath);
    if (raw === undefined) {
      errors.push({
        guard: GUARD_QUARANTINE,
        path: relPath,
        code: 'BINARY_STRUCTURED_FILE',
        message: `Claims file must be valid UTF-8 JSONL: ${relPath}`,
      });
      continue;
    }

    const parsedLines = parseJsonlLines(relPath, raw, errors);
    for (const { lineNum, record } of parsedLines) {
      stats.claims += 1;
      const linePath = `${relPath}:${lineNum}`;
      const claimErrs = validateClaimRecord(record, entityId);
      for (const err of claimErrs) {
        errors.push({ guard: GUARD_QUARANTINE, path: linePath, code: err.code, message: err.message });
      }
      if (record && typeof record.claim_id === 'string' && record.claim_id.length > 0) {
        if (seenClaimIdsGlobal.has(record.claim_id)) {
          errors.push({
            guard: GUARD_QUARANTINE,
            path: linePath,
            code: 'DUPLICATE_CLAIM_ID',
            message: `Duplicate claim_id "${record.claim_id}"`,
          });
        } else {
          seenClaimIdsGlobal.add(record.claim_id);
        }
      }
    }
  }

  const seenCheckIdsGlobal = new Set();
  for (const { entityId, relPath } of checkFiles) {
    if (!knownEntities.has(entityId)) {
      errors.push({
        guard: GUARD_QUARANTINE,
        path: relPath,
        code: 'ORPHAN_ENTITY_REF',
        message: `Checks file references nonexistent entity "${entityId}"`,
      });
    }
    const raw = textCache.get(relPath);
    if (raw === undefined) {
      errors.push({
        guard: GUARD_QUARANTINE,
        path: relPath,
        code: 'BINARY_STRUCTURED_FILE',
        message: `Checks file must be valid UTF-8 JSON: ${relPath}`,
      });
      continue;
    }

    let doc;
    try {
      doc = JSON.parse(raw);
    } catch (err) {
      errors.push({
        guard: GUARD_QUARANTINE,
        path: relPath,
        code: 'MALFORMED_JSON',
        message: `Malformed JSON in checks file: ${err.message}`,
      });
      continue;
    }

    const docErrs = validateChecksDocument(doc, entityId);
    for (const err of docErrs) {
      errors.push({ guard: GUARD_QUARANTINE, path: relPath, code: err.code, message: err.message });
    }

    if (doc && Array.isArray(doc.checks)) {
      const entityRec = entityRecordById.get(entityId);
      const cadenceCeiling = entityRec
        ? getCadenceFreshnessCeiling(entityRec.reporting_cadence)
        : null;
      for (let i = 0; i < doc.checks.length; i += 1) {
        const spec = doc.checks[i];
        stats.checks += 1;
        const specPath = `${relPath}#checks[${i}]`;
        const specErrs = validateCheckSpec(spec, entityId);
        for (const err of specErrs) {
          errors.push({ guard: GUARD_QUARANTINE, path: specPath, code: err.code, message: err.message });
        }
        if (entityRec && spec && typeof spec.freshness_sla_days === 'number') {
          if (cadenceCeiling === null) {
            errors.push({
              guard: GUARD_QUARANTINE,
              path: specPath,
              code: 'UNSUPPORTED_REPORTING_CADENCE',
              message: `Entity "${entityId}" has unsupported reporting_cadence "${String(entityRec.reporting_cadence)}" for freshness SLA ceiling`,
            });
          } else if (spec.freshness_sla_days > cadenceCeiling) {
            errors.push({
              guard: GUARD_QUARANTINE,
              path: specPath,
              code: 'FRESHNESS_SLA_EXCEEDS_CADENCE_CEILING',
              message: `Check freshness_sla_days (${spec.freshness_sla_days}) exceeds entity "${entityId}" ${entityRec.reporting_cadence} cadence ceiling (${cadenceCeiling}d)`,
            });
          }
        }
        if (spec && typeof spec.check_id === 'string' && spec.check_id.length > 0) {
          if (seenCheckIdsGlobal.has(spec.check_id)) {
            errors.push({
              guard: GUARD_QUARANTINE,
              path: specPath,
              code: 'DUPLICATE_CHECK_ID',
              message: `Duplicate check_id "${spec.check_id}"`,
            });
          } else {
            seenCheckIdsGlobal.add(spec.check_id);
          }
        }
      }
    }
  }

  // Validate required state/* files (fail closed if missing, unreadable, or invalid)
  for (const stateRel of Object.values(STATE_FILES)) {
    const stateFull = path.join(realRoot, ...stateRel.split('/'));
    let st = null;
    try {
      st = fs.lstatSync(stateFull);
    } catch (err) {
      if (err && err.code === 'ENOENT') {
        errors.push({
          guard: GUARD_PATH,
          path: stateRel,
          code: 'MISSING_REQUIRED_STATE_FILE',
          message: `Missing required state file: ${stateRel}`,
        });
      } else if (!ioErrorPaths.has(stateRel)) {
        errors.push({
          guard: GUARD_PATH,
          path: stateRel,
          code: 'IO_READ_ERROR',
          message: `Cannot inspect required state file "${stateRel}" (${err?.code || 'ERR'}): ${err.message}`,
        });
      }
      continue;
    }
    if (!st.isFile() || st.isSymbolicLink()) {
      errors.push({
        guard: GUARD_QUARANTINE,
        path: stateRel,
        code: 'INVALID_STATE_FILE',
        message: `State file "${stateRel}" must be a regular UTF-8 file`,
      });
    } else if (!textCache.has(stateRel) && !ioErrorPaths.has(stateRel)) {
      errors.push({
        guard: GUARD_QUARANTINE,
        path: stateRel,
        code: 'BINARY_STRUCTURED_FILE',
        message: `State file "${stateRel}" must be valid UTF-8 text`,
      });
    }
  }

  if (textCache.has(STATE_FILES.APPROVALS)) {
    const parsedLines = parseJsonlLines(STATE_FILES.APPROVALS, textCache.get(STATE_FILES.APPROVALS), errors);
    for (const { lineNum, record } of parsedLines) {
      stats.approvals += 1;
      const linePath = `${STATE_FILES.APPROVALS}:${lineNum}`;
      for (const err of validateApprovalRecord(record)) {
        errors.push({ guard: GUARD_QUARANTINE, path: linePath, code: err.code, message: err.message });
      }
    }
  }

  if (textCache.has(STATE_FILES.BREACH_REVIEWS)) {
    const parsedLines = parseJsonlLines(
      STATE_FILES.BREACH_REVIEWS,
      textCache.get(STATE_FILES.BREACH_REVIEWS),
      errors
    );
    for (const { lineNum, record } of parsedLines) {
      stats.breachReviews += 1;
      const linePath = `${STATE_FILES.BREACH_REVIEWS}:${lineNum}`;
      for (const err of validateBreachReviewRecord(record)) {
        errors.push({ guard: GUARD_QUARANTINE, path: linePath, code: err.code, message: err.message });
      }
    }
  }

  if (textCache.has(STATE_FILES.LAST_RUN)) {
    const raw = textCache.get(STATE_FILES.LAST_RUN);
    try {
      const doc = JSON.parse(raw);
      for (const err of validateLastRunDocument(doc)) {
        errors.push({
          guard: GUARD_QUARANTINE,
          path: STATE_FILES.LAST_RUN,
          code: err.code,
          message: err.message,
        });
      }
    } catch (err) {
      errors.push({
        guard: GUARD_QUARANTINE,
        path: STATE_FILES.LAST_RUN,
        code: 'MALFORMED_JSON',
        message: `Malformed JSON in ${STATE_FILES.LAST_RUN}: ${err.message}`,
      });
    }
  }

  // Guard #4: Obsidian safe-edit & orphan check for lens/entities/<id>.md
  for (const { entityId, relPath } of lensFiles) {
    stats.lensPages += 1;
    if (!knownEntities.has(entityId)) {
      errors.push({
        guard: GUARD_QUARANTINE,
        path: relPath,
        code: 'ORPHAN_ENTITY_REF',
        message: `Lens page references nonexistent entity "${entityId}"`,
      });
    }
    const raw = textCache.get(relPath);
    if (raw === undefined) {
      errors.push({
        guard: GUARD_OBSIDIAN,
        path: relPath,
        code: 'BINARY_LENS_FILE',
        message: `Lens file must be valid UTF-8 Markdown: ${relPath}`,
      });
      continue;
    }
    validateLensMarkdown(relPath, raw, errors);
  }

  const shouldCheckGit =
    options.modifyingLens === true || fs.existsSync(path.join(realRoot, '.git'));
  if (shouldCheckGit) {
    const gitResult = assertCleanLensGit(realRoot);
    if (!gitResult.ok) {
      errors.push({
        guard: GUARD_OBSIDIAN,
        path: 'lens',
        code: gitResult.code,
        message: gitResult.message,
      });
    }
  }

  return finish(realRoot);
}
