import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

import {
  CHECK_STATES,
  CHECK_STATUSES,
  CHECKS_MARKER_END,
  CHECKS_MARKER_START,
  OPERATOR_NOTES_HEADING,
  PROVENANCE_TIERS,
  RECORD_ID_REGEX,
  SHA256_HEX_REGEX,
  STATE_FILES,
  isPlainObject,
  isSafeFilename,
  isValidEntityId,
  isValidIsoDate,
  validateApprovalRecord,
  validateBreachReviewRecord,
  validateCheckSpec,
  validateEntityRecord,
  validateExactDecimalString,
  validateLastRunDocument,
} from '../vault/contract.mjs';
import { computeSpecHash } from '../check/canonical.mjs';
import { loadEntityFacts, selectActiveFact } from '../check/facts.mjs';
import {
  checkWritableFileConfined,
  loadAllChecksDocuments,
  parseJsonlStrict,
  readConfinedUtf8,
  resolveConfinedPath,
  resolveVaultRoot,
  writeFileAtomicConfined,
} from '../check/vault-io.mjs';

export const CHECK_STATE_NOT_EVALUATED = 'NOT_EVALUATED';

const CHECK_STATUS_SET = new Set(CHECK_STATUSES);
const CHECK_STATE_SET = new Set(CHECK_STATES);
const PROVENANCE_TIER_SET = new Set(PROVENANCE_TIERS);

const OPERATOR_DISPLAY = Object.freeze({
  gt: '>',
  gte: '>=',
  lt: '<',
  lte: '<=',
  eq: '=',
  neq: '!=',
});

const FENCE_OPEN_REGEX = new RegExp('^ {0,3}(' + '`{3,}|~{3,})(.*)$');
const FENCE_CLOSE_REGEX = new RegExp('^ {0,3}(' + '`{3,}|~{3,})[ \\t]*$');
const LINE_TERMINATOR_REGEX = new RegExp('\\r\\n|\\r|\\n|\\u2028|\\u2029', 'g');
const UTF8_PRESERVE_BOM_DECODER = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const MAX_ANCESTOR_WALK_DEPTH = 256;

function containsNul(value) {
  return typeof value === 'string' && value.includes('\0');
}

function findNulInValue(rootValue, rootPath) {
  const stack = [{ value: rootValue, path: rootPath }];
  while (stack.length > 0) {
    const { value, path: fieldPath } = stack.pop();
    if (typeof value === 'string') {
      if (value.includes('\0')) return fieldPath;
      continue;
    }
    if (Array.isArray(value)) {
      for (let i = value.length - 1; i >= 0; i -= 1) {
        stack.push({ value: value[i], path: `${fieldPath}[${i}]` });
      }
      continue;
    }
    if (isPlainObject(value)) {
      const keys = Object.keys(value);
      for (let i = keys.length - 1; i >= 0; i -= 1) {
        const key = keys[i];
        if (key.includes('\0')) return `${fieldPath}.<key>`;
        stack.push({ value: value[key], path: `${fieldPath}.${key}` });
      }
    }
  }
  return null;
}

function readConfinedLensMarkdownPreserveBom(realRoot, relSegments) {
  const resolved = resolveConfinedPath(realRoot, relSegments, {
    mustExist: true,
    expectType: 'file',
    allowLeafSymlink: false,
  });
  if (!resolved.ok) return resolved;

  let buf;
  try {
    buf = fs.readFileSync(resolved.fullPath);
  } catch (err) {
    return {
      ok: false,
      code: 'IO_READ_ERROR',
      path: resolved.relPath,
      message: `Cannot read "${resolved.relPath}" (${err?.code || 'ERR'}): ${err.message}`,
    };
  }

  if (buf.includes(0)) {
    return {
      ok: false,
      code: 'INVALID_UTF8',
      path: resolved.relPath,
      message: `${resolved.relPath}: File contains NUL bytes`,
    };
  }

  let text;
  try {
    text = UTF8_PRESERVE_BOM_DECODER.decode(buf);
  } catch {
    return {
      ok: false,
      code: 'INVALID_UTF8',
      path: resolved.relPath,
      message: `${resolved.relPath}: File contains invalid UTF-8 bytes`,
    };
  }

  return {
    ok: true,
    exists: true,
    fullPath: resolved.fullPath,
    relPath: resolved.relPath,
    text,
    rawBytes: buf,
  };
}

function failRender(code, message, extra = {}) {
  return Object.freeze({
    ok: false,
    vaultRoot: extra.vaultRoot ?? null,
    code,
    path: extra.path ?? '.',
    message,
    ...(extra.dirtyOutput !== undefined ? { dirtyOutput: extra.dirtyOutput } : {}),
  });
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

/**
 * Neutralizes user-authored strings for safe single-line Markdown table rendering:
 * - Collapses all line terminators (\r\n, \r, \n, U+2028, U+2029) to spaces so headings
 *   (e.g. `## Operator Notes`) and fences can never start a new line.
 * - Escapes `<` and `>` as `&lt;` and `&gt;` so HTML comments (`<!--`, `-->`) and
 *   `cli:checks` markers can never be spoofed.
 * - Escapes backslashes, pipes (`|`), and backticks so Markdown table columns and inline
 *   code spans cannot break or inject formatting.
 */
export function sanitizeMarkdownCell(value) {
  if (typeof value !== 'string') return '';
  return value
    .replace(LINE_TERMINATOR_REGEX, ' ')
    .replaceAll('\\', '\\\\')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('|', '\\|')
    .replaceAll('`', '\\`')
    .replace(/[ \t]{2,}/g, ' ')
    .trim();
}

/**
 * Parses a Lens Markdown file using the exact same fenced-code-block and marker rules as
 * Guard #4 in `src/vault/lint.mjs`, returning exact byte/char offsets for safe splicing.
 */
export function parseLensMarkers(content) {
  if (typeof content !== 'string') {
    return {
      ok: false,
      code: 'INVALID_LENS_CONTENT',
      message: 'Lens content must be a UTF-8 string',
    };
  }

  const rawLines = content.split('\n');
  let inFence = false;
  let fenceChar = '';
  let fenceLen = 0;
  let offset = 0;

  const operatorNotesLines = [];
  const startHits = [];
  const endHits = [];

  for (let i = 0; i < rawLines.length; i += 1) {
    const rawLine = rawLines[i];
    const line = rawLine.endsWith('\r') ? rawLine.slice(0, -1) : rawLine;
    const structuralLine = i === 0 && line.startsWith('\uFEFF') ? line.slice(1) : line;

    if (!inFence) {
      const openMatch = FENCE_OPEN_REGEX.exec(structuralLine);
      if (openMatch) {
        const marker = openMatch[1];
        const info = openMatch[2];
        if (marker[0] === '~' || !info.includes('`')) {
          inFence = true;
          fenceChar = marker[0];
          fenceLen = marker.length;
          offset += rawLine.length + 1;
          continue;
        }
      }
    } else {
      const closeMatch = FENCE_CLOSE_REGEX.exec(structuralLine);
      if (
        closeMatch &&
        closeMatch[1][0] === fenceChar &&
        closeMatch[1].length >= fenceLen
      ) {
        inFence = false;
        fenceChar = '';
        fenceLen = 0;
      }
      offset += rawLine.length + 1;
      continue;
    }

    if (structuralLine.trimEnd() === OPERATOR_NOTES_HEADING) {
      operatorNotesLines.push(i);
    }

    for (const col of findAllOccurrences(line, CHECKS_MARKER_START)) {
      startHits.push({ line: i, col, offset: offset + col });
    }
    for (const col of findAllOccurrences(line, CHECKS_MARKER_END)) {
      endHits.push({ line: i, col, offset: offset + col });
    }

    offset += rawLine.length + 1;
  }

  if (operatorNotesLines.length === 0) {
    return {
      ok: false,
      code: 'MISSING_OPERATOR_NOTES',
      message: `Missing required "${OPERATOR_NOTES_HEADING}" heading outside fenced code blocks`,
    };
  }
  if (operatorNotesLines.length > 1) {
    return {
      ok: false,
      code: 'DUPLICATE_OPERATOR_NOTES',
      message: `Found ${operatorNotesLines.length} "${OPERATOR_NOTES_HEADING}" headings; expected exactly 1`,
    };
  }

  if (startHits.length === 0) {
    return {
      ok: false,
      code: 'MISSING_CHECKS_START_MARKER',
      message: `Missing required "${CHECKS_MARKER_START}" marker outside fenced code blocks`,
    };
  }
  if (startHits.length > 1) {
    return {
      ok: false,
      code: 'DUPLICATE_CHECKS_START_MARKER',
      message: `Found ${startHits.length} "${CHECKS_MARKER_START}" markers; expected exactly 1`,
    };
  }

  if (endHits.length === 0) {
    return {
      ok: false,
      code: 'MISSING_CHECKS_END_MARKER',
      message: `Missing required "${CHECKS_MARKER_END}" marker outside fenced code blocks`,
    };
  }
  if (endHits.length > 1) {
    return {
      ok: false,
      code: 'DUPLICATE_CHECKS_END_MARKER',
      message: `Found ${endHits.length} "${CHECKS_MARKER_END}" markers; expected exactly 1`,
    };
  }

  const start = startHits[0];
  const end = endHits[0];
  const startBeforeEnd =
    start.line < end.line || (start.line === end.line && start.col < end.col);
  if (!startBeforeEnd) {
    return {
      ok: false,
      code: 'REVERSED_CHECKS_MARKERS',
      message: `"${CHECKS_MARKER_START}" must appear strictly before "${CHECKS_MARKER_END}"`,
    };
  }

  for (const noteLine of operatorNotesLines) {
    if (noteLine >= start.line && noteLine <= end.line) {
      return {
        ok: false,
        code: 'OPERATOR_NOTES_INSIDE_CHECKS_BLOCK',
        message: `"${OPERATOR_NOTES_HEADING}" must not be inside the "${CHECKS_MARKER_START}" .. "${CHECKS_MARKER_END}" block`,
      };
    }
  }

  const eol = content.includes('\r\n') ? '\r\n' : '\n';
  return {
    ok: true,
    eol,
    startOffset: start.offset,
    startEndOffset: start.offset + CHECKS_MARKER_START.length,
    endOffset: end.offset,
    operatorNotesLine: operatorNotesLines[0],
  };
}

/**
 * Replaces strictly the region between `<!-- cli:checks:start -->` and
 * `<!-- cli:checks:end -->`, preserving every byte outside the markers
 * (frontmatter, wikilinks, `## Operator Notes`, trailing newline, CRLF/LF).
 */
export function spliceFencedChecksBlock(content, renderedLines) {
  const parsed = parseLensMarkers(content);
  if (!parsed.ok) return parsed;

  if (!Array.isArray(renderedLines) || renderedLines.some((l) => typeof l !== 'string')) {
    return {
      ok: false,
      code: 'INVALID_RENDERED_BLOCK',
      message: 'Rendered lines must be an array of strings',
    };
  }

  for (let i = 0; i < renderedLines.length; i += 1) {
    const line = renderedLines[i];
    if (containsNul(line)) {
      return {
        ok: false,
        code: 'NUL_BYTE_NOT_ALLOWED',
        message: `Rendered line ${i + 1} contains a forbidden NUL (U+0000) character`,
      };
    }
    if (line.includes(CHECKS_MARKER_START) || line.includes(CHECKS_MARKER_END)) {
      return {
        ok: false,
        code: 'POST_SPLICE_INVARIANT_FAILED',
        message: `Rendered line ${i + 1} contains unescaped cli:checks marker`,
      };
    }
    if (line.replace(/\r$/, '').trimEnd() === OPERATOR_NOTES_HEADING) {
      return {
        ok: false,
        code: 'POST_SPLICE_INVARIANT_FAILED',
        message: `Rendered line ${i + 1} contains forbidden "${OPERATOR_NOTES_HEADING}" heading inside fenced block`,
      };
    }
  }

  const { eol, startEndOffset, endOffset } = parsed;
  const prefix = content.slice(0, startEndOffset);
  const suffix = content.slice(endOffset);
  const body = renderedLines.join(eol);
  const updated = `${prefix}${eol}${body}${eol}${suffix}`;

  const updatedBuf = Buffer.from(updated, 'utf8');
  if (updatedBuf.includes(0)) {
    return {
      ok: false,
      code: 'NUL_BYTE_NOT_ALLOWED',
      message: 'Rendered lens output contains forbidden 0x00 NUL byte',
    };
  }

  // Belt-and-suspenders invariant check: spliced output must remain structurally valid
  // and preserve prefix/suffix bytes outside the fenced block identically.
  const verify = parseLensMarkers(updated);
  if (!verify.ok) {
    return {
      ok: false,
      code: 'POST_SPLICE_INVARIANT_FAILED',
      message: `Rendered output failed marker safety invariant (${verify.code}): ${verify.message}`,
    };
  }
  if (
    updated.slice(0, verify.startEndOffset) !== prefix ||
    updated.slice(verify.endOffset) !== suffix
  ) {
    return {
      ok: false,
      code: 'POST_SPLICE_INVARIANT_FAILED',
      message: 'Rendered output failed outside-marker byte-for-byte preservation check',
    };
  }

  return {
    ok: true,
    content: updated,
    changed: updated !== content,
    eol,
  };
}

function collectAstFactSelectors(node, out) {
  if (!isPlainObject(node)) return;
  if (node.op === 'fact' && typeof node.metric === 'string') {
    out.push({ metric: node.metric, period_end: node.period_end });
    return;
  }
  if (node.left !== undefined) collectAstFactSelectors(node.left, out);
  if (node.right !== undefined) collectAstFactSelectors(node.right, out);
  if (node.arg !== undefined) collectAstFactSelectors(node.arg, out);
}

function resolveProvenanceTiers(spec, effectiveState, lastRunEntry, factsBundle) {
  if (effectiveState === 'TAMPER_OR_UNAPPROVED') {
    return [];
  }
  if (!factsBundle) {
    return [];
  }

  const tiers = new Set();

  if (
    lastRunEntry &&
    effectiveState !== CHECK_STATE_NOT_EVALUATED &&
    Array.isArray(lastRunEntry.fact_ids) &&
    lastRunEntry.fact_ids.length > 0
  ) {
    const byId = new Map();
    for (const rec of factsBundle.records) {
      byId.set(rec.fact_id, rec);
    }
    for (const factId of lastRunEntry.fact_ids) {
      const rec = byId.get(factId);
      if (rec && PROVENANCE_TIER_SET.has(rec.provenance_tier)) {
        tiers.add(rec.provenance_tier);
      }
    }
  } else {
    const selectors = [];
    collectAstFactSelectors(spec.expression, selectors);
    for (const sel of selectors) {
      const selected = selectActiveFact(factsBundle.activeByMetric, sel.metric, sel.period_end);
      if (selected.ok && PROVENANCE_TIER_SET.has(selected.fact.provenance_tier)) {
        tiers.add(selected.fact.provenance_tier);
      }
    }
  }

  return [...tiers].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

function formatThreshold(spec) {
  const opSym = Object.hasOwn(OPERATOR_DISPLAY, spec.operator)
    ? OPERATOR_DISPLAY[spec.operator]
    : sanitizeMarkdownCell(String(spec.operator ?? ''));
  const thresholdStr = typeof spec.threshold === 'string' ? spec.threshold : '';
  if (!opSym || !thresholdStr) return '—';
  return `\`${opSym} ${sanitizeMarkdownCell(thresholdStr)}\``;
}

function formatBreachReviewCell(review) {
  if (!review) {
    return '`none`';
  }
  const action = sanitizeMarkdownCell(review.action);
  const note = sanitizeMarkdownCell(review.note);
  const at = sanitizeMarkdownCell(review.reviewed_at);
  return `\`${action}\` (${at}): ${note}`;
}

/**
 * Deterministically renders the Markdown lines for an entity's fenced `cli:checks` block.
 * Zero LLMs, zero wall-clock timestamps, zero IEEE-754 floats.
 */
export function renderEntityChecksBlock({
  checks,
  lastRunDoc,
  lastRunByCheckId,
  latestApprovalByCheckId,
  latestReviewByCheckId,
  factsBundle,
}) {
  const sortedChecks = [...checks].sort((a, b) => {
    const idA = String(a.check_id ?? '');
    const idB = String(b.check_id ?? '');
    return idA < idB ? -1 : idA > idB ? 1 : 0;
  });

  const runMeta = lastRunDoc.ran_at
    ? `last run: \`${sanitizeMarkdownCell(lastRunDoc.ran_at)}\`${
        typeof lastRunDoc.as_of === 'string' && lastRunDoc.as_of.length > 0
          ? `, as-of: \`${sanitizeMarkdownCell(lastRunDoc.as_of)}\``
          : ''
      }`
    : 'last run: not yet evaluated';

  const headerLine =
    `_Deterministic 0-LLM check summary (${runMeta}). ` +
    'A `BREACH` raises a human review candidate only and never automatically marks a thesis broken._';

  const lines = [headerLine, ''];
  const renderedStates = [];

  if (sortedChecks.length === 0) {
    lines.push('_No Decimal Checks configured for this entity._');
    return { lines, states: renderedStates };
  }

  lines.push(
    '| Check ID | Title | Lifecycle | Check State | Value | Threshold | Provenance | Breach Review |'
  );
  lines.push('| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |');

  for (const spec of sortedChecks) {
    const checkId = spec.check_id;
    const lastRunEntry = lastRunByCheckId.get(checkId) ?? null;

    let effectiveState = CHECK_STATE_NOT_EVALUATED;
    if (spec.status === 'active') {
      let specHash = null;
      let hashOk = true;
      try {
        specHash = computeSpecHash(spec);
      } catch {
        hashOk = false;
      }

      const approval = latestApprovalByCheckId.get(checkId);
      if (!hashOk || !approval || approval.spec_hash !== specHash) {
        effectiveState = 'TAMPER_OR_UNAPPROVED';
      } else if (
        lastRunEntry &&
        lastRunEntry.state !== 'TAMPER_OR_UNAPPROVED' &&
        typeof lastRunEntry.spec_hash === 'string' &&
        SHA256_HEX_REGEX.test(lastRunEntry.spec_hash) &&
        lastRunEntry.spec_hash === specHash
      ) {
        effectiveState = lastRunEntry.state;
      } else {
        effectiveState = CHECK_STATE_NOT_EVALUATED;
      }
    }

    renderedStates.push({ check_id: checkId, lifecycle: spec.status, state: effectiveState });

    const valueCell =
      effectiveState !== CHECK_STATE_NOT_EVALUATED &&
      effectiveState !== 'TAMPER_OR_UNAPPROVED' &&
      lastRunEntry &&
      typeof lastRunEntry.evaluated_value === 'string'
        ? `\`${sanitizeMarkdownCell(lastRunEntry.evaluated_value)}\``
        : '—';

    const thresholdCell =
      effectiveState === 'TAMPER_OR_UNAPPROVED' && typeof spec.threshold !== 'string'
        ? '—'
        : formatThreshold(spec);

    const tiers = resolveProvenanceTiers(spec, effectiveState, lastRunEntry, factsBundle);
    const provenanceCell =
      tiers.length > 0 ? tiers.map((t) => `\`${t}\``).join(', ') : '—';

    const reviewCell = formatBreachReviewCell(latestReviewByCheckId.get(checkId) ?? null);
    const titleCell = sanitizeMarkdownCell(typeof spec.title === 'string' ? spec.title : '');

    lines.push(
      `| \`${sanitizeMarkdownCell(checkId)}\` | ${titleCell} | \`${spec.status}\` | \`${effectiveState}\` | ${valueCell} | ${thresholdCell} | ${provenanceCell} | ${reviewCell} |`
    );
  }

  return { lines, states: renderedStates };
}

function findAncestorGitMarker(startDir) {
  let current = startDir;
  for (let depth = 0; depth < MAX_ANCESTOR_WALK_DEPTH; depth += 1) {
    const candidate = path.join(current, '.git');
    try {
      const st = fs.lstatSync(candidate);
      if (st.isDirectory() || st.isFile() || st.isSymbolicLink()) {
        return { ok: true, found: true, gitMarkerPath: candidate };
      }
    } catch (err) {
      if (!err || err.code !== 'ENOENT') {
        return {
          ok: false,
          code: 'GIT_STATUS_FAILED',
          message: `Cannot inspect ancestor git marker at "${candidate}" (${err?.code || 'ERR'}): ${err?.message || String(err)}`,
        };
      }
    }
    const parent = path.dirname(current);
    if (parent === current) {
      return { ok: true, found: false, gitMarkerPath: null };
    }
    current = parent;
  }
  return {
    ok: false,
    code: 'GIT_STATUS_FAILED',
    message: 'Exceeded maximum ancestor depth while checking for git repository',
  };
}

function checkGitWorktreeSafety(realRoot) {
  const ancestor = findAncestorGitMarker(realRoot);
  if (!ancestor.ok) {
    return ancestor;
  }

  const hasGitEnv = Boolean(process.env.GIT_DIR || process.env.GIT_WORK_TREE);
  if (!ancestor.found && !hasGitEnv) {
    return { ok: true, insideGitWorktree: false };
  }

  const worktreeCheck = spawnSync(
    'git',
    ['-C', realRoot, 'rev-parse', '--is-inside-work-tree'],
    { encoding: 'utf8' }
  );

  if (worktreeCheck.error) {
    return {
      ok: false,
      code: 'GIT_STATUS_FAILED',
      message: `Vault is inside a git repository but git cannot be executed (${worktreeCheck.error.code || 'ERR'}): ${worktreeCheck.error.message}`,
    };
  }

  if (worktreeCheck.status !== 0) {
    const detail = worktreeCheck.stderr.trim() || `exit ${worktreeCheck.status}`;
    return {
      ok: false,
      code: 'GIT_STATUS_FAILED',
      message: `git rev-parse failed for vault inside git repository: ${detail}`,
    };
  }

  if (worktreeCheck.stdout.trim() !== 'true') {
    return {
      ok: false,
      code: 'NOT_A_GIT_WORKTREE',
      message: 'Vault contains or sits beneath .git but is not inside a valid git worktree',
    };
  }

  const statusCheck = spawnSync(
    'git',
    ['-C', realRoot, 'status', '--porcelain=v1', '--untracked-files=all', '--', 'lens'],
    { encoding: 'utf8' }
  );
  if (statusCheck.error || statusCheck.status !== 0) {
    const detail = statusCheck.error
      ? statusCheck.error.message
      : statusCheck.stderr.trim() || `exit ${statusCheck.status}`;
    return {
      ok: false,
      code: 'GIT_STATUS_FAILED',
      message: `git status check failed for lens/: ${detail}`,
    };
  }

  const dirty = statusCheck.stdout.trim();
  if (dirty.length > 0) {
    return {
      ok: false,
      code: 'DIRTY_LENS_GIT',
      message: 'lens/ has uncommitted or untracked git changes',
      dirtyOutput: dirty,
    };
  }

  return { ok: true, insideGitWorktree: true };
}

function checkStateDirForSymlinks(realRoot) {
  const stateDir = resolveConfinedPath(realRoot, ['state'], {
    mustExist: true,
    expectType: 'dir',
    allowLeafSymlink: false,
  });
  if (!stateDir.ok) return stateDir;

  let entries;
  try {
    entries = fs.readdirSync(stateDir.fullPath);
  } catch (err) {
    return {
      ok: false,
      code: 'IO_READ_ERROR',
      path: 'state',
      message: `Cannot read state/ directory (${err?.code || 'ERR'}): ${err.message}`,
    };
  }
  entries.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  for (const name of entries) {
    const check = resolveConfinedPath(realRoot, ['state', name], {
      mustExist: true,
      allowLeafSymlink: false,
    });
    if (!check.ok) return check;
  }
  return { ok: true };
}

function validateLastRunExtras(doc) {
  const nulHit = findNulInValue(doc, STATE_FILES.LAST_RUN);
  if (nulHit !== null) {
    return {
      ok: false,
      code: 'NUL_BYTE_NOT_ALLOWED',
      message: `${nulHit} contains a forbidden NUL (U+0000) character`,
    };
  }
  if (doc.as_of !== undefined && doc.as_of !== null && !isValidIsoDate(doc.as_of)) {
    return {
      ok: false,
      code: 'INVALID_ISO_DATE',
      message: `${STATE_FILES.LAST_RUN}: as_of "${String(doc.as_of)}" must be a valid YYYY-MM-DD calendar date`,
    };
  }
  const seenCheckIds = new Set();
  for (let i = 0; i < doc.results.length; i += 1) {
    const entry = doc.results[i];
    if (seenCheckIds.has(entry.check_id)) {
      return {
        ok: false,
        code: 'DUPLICATE_LAST_RUN_RESULT',
        message: `${STATE_FILES.LAST_RUN}: duplicate result entry for check_id "${entry.check_id}"`,
      };
    }
    seenCheckIds.add(entry.check_id);

    const hasOwnSpecHash = Object.hasOwn(entry, 'spec_hash');
    const isExplicitNullTamper =
      hasOwnSpecHash &&
      entry.spec_hash === null &&
      entry.state === 'TAMPER_OR_UNAPPROVED';
    const isValidSha256Hash =
      hasOwnSpecHash &&
      typeof entry.spec_hash === 'string' &&
      SHA256_HEX_REGEX.test(entry.spec_hash);
    if (!isValidSha256Hash && !isExplicitNullTamper) {
      return {
        ok: false,
        code: 'UNBOUND_LAST_RUN_RESULT',
        message: `${STATE_FILES.LAST_RUN}: results[${i}] (${entry.check_id}) must carry a valid 64-character lowercase SHA-256 spec_hash (explicit null is permitted only for TAMPER_OR_UNAPPROVED)`,
      };
    }

    if (entry.evaluated_value !== undefined && entry.evaluated_value !== null) {
      const decCheck = validateExactDecimalString(
        entry.evaluated_value,
        `results[${i}].evaluated_value`
      );
      if (!decCheck.ok) {
        return {
          ok: false,
          code: decCheck.code,
          message: `${STATE_FILES.LAST_RUN}: ${decCheck.message}`,
        };
      }
    }
    if (entry.fact_ids !== undefined) {
      if (
        !Array.isArray(entry.fact_ids) ||
        entry.fact_ids.some((id) => typeof id !== 'string' || !RECORD_ID_REGEX.test(id))
      ) {
        return {
          ok: false,
          code: 'INVALID_FACT_IDS',
          message: `${STATE_FILES.LAST_RUN}: results[${i}].fact_ids must be an array of valid fact_id strings`,
        };
      }
    }
    if (!CHECK_STATE_SET.has(entry.state)) {
      return {
        ok: false,
        code: 'INVALID_CHECK_STATE',
        message: `${STATE_FILES.LAST_RUN}: results[${i}].state is invalid`,
      };
    }
  }
  return { ok: true };
}

/**
 * Deterministically renders check summaries into `lens/entities/<id>.md` strictly
 * between `<!-- cli:checks:start -->` and `<!-- cli:checks:end -->`.
 *
 * Guarantees:
 * - Clean-git safety when inside a git worktree (`--untracked-files=all`).
 * - Atomic all-or-nothing preflight before ANY file write (zero files modified on error).
 * - Byte-for-byte preservation outside fenced markers (frontmatter, wikilinks,
 *   `## Operator Notes`, CRLF/LF line endings).
 * - Idempotent writes (unchanged files are never rewritten).
 * - Strict quarantine of `world/claims/` (never opened or read).
 */
export function renderLens(dirPath, options = {}) {
  if (!isPlainObject(options)) {
    return failRender('INVALID_OPTIONS', 'renderLens options must be a plain object');
  }

  const rootRes = resolveVaultRoot(dirPath);
  if (!rootRes.ok) {
    return failRender(rootRes.code, rootRes.message, { path: rootRes.path });
  }
  const realRoot = rootRes.vaultRoot;

  // Phase 1: Verify required vault directories (strictly never touch world/claims/)
  for (const relSegments of [
    ['world'],
    ['world', 'entities'],
    ['world', 'facts'],
    ['checks'],
    ['lens'],
    ['lens', 'entities'],
    ['state'],
  ]) {
    const dirCheck = resolveConfinedPath(realRoot, relSegments, {
      mustExist: true,
      expectType: 'dir',
      allowLeafSymlink: false,
    });
    if (!dirCheck.ok) {
      const code = dirCheck.code === 'ENOENT' ? 'MISSING_REQUIRED_DIR' : dirCheck.code;
      return failRender(code, dirCheck.message, {
        vaultRoot: realRoot,
        path: dirCheck.path,
      });
    }
  }

  // Phase 2: Clean-git safety when inside a git worktree
  const gitCheck = checkGitWorktreeSafety(realRoot);
  if (!gitCheck.ok) {
    return failRender(gitCheck.code, gitCheck.message, {
      vaultRoot: realRoot,
      path: 'lens',
      dirtyOutput: gitCheck.dirtyOutput,
    });
  }

  // Phase 3: Full all-or-nothing preflight (ZERO disk writes until every check succeeds)

  // 3a. Verify state/ contains no symlinks and read/validate all 3 state files
  const stateDirCheck = checkStateDirForSymlinks(realRoot);
  if (!stateDirCheck.ok) {
    return failRender(stateDirCheck.code, stateDirCheck.message, {
      vaultRoot: realRoot,
      path: stateDirCheck.path,
    });
  }

  const approvalsRead = readConfinedUtf8(realRoot, STATE_FILES.APPROVALS.split('/'), {
    mustExist: true,
    allowLeafSymlink: false,
  });
  if (!approvalsRead.ok) {
    const code =
      approvalsRead.code === 'ENOENT' ? 'MISSING_REQUIRED_STATE_FILE' : approvalsRead.code;
    return failRender(code, approvalsRead.message, {
      vaultRoot: realRoot,
      path: approvalsRead.path,
    });
  }
  const parsedApprovals = parseJsonlStrict(STATE_FILES.APPROVALS, approvalsRead.text);
  if (!parsedApprovals.ok) {
    return failRender(parsedApprovals.code, parsedApprovals.message, {
      vaultRoot: realRoot,
      path: parsedApprovals.path,
    });
  }
  const latestApprovalByCheckId = new Map();
  for (const { lineNum, record } of parsedApprovals.entries) {
    const nulField = findNulInValue(record, `${STATE_FILES.APPROVALS}:${lineNum}`);
    if (nulField !== null) {
      return failRender(
        'NUL_BYTE_NOT_ALLOWED',
        `${nulField} contains a forbidden NUL (U+0000) character`,
        { vaultRoot: realRoot, path: `${STATE_FILES.APPROVALS}:${lineNum}` }
      );
    }
    const errs = validateApprovalRecord(record);
    if (errs.length > 0) {
      return failRender(
        errs[0].code,
        `${STATE_FILES.APPROVALS}:${lineNum}: ${errs[0].message}`,
        { vaultRoot: realRoot, path: `${STATE_FILES.APPROVALS}:${lineNum}` }
      );
    }
    latestApprovalByCheckId.set(record.check_id, record);
  }

  const reviewsRead = readConfinedUtf8(realRoot, STATE_FILES.BREACH_REVIEWS.split('/'), {
    mustExist: true,
    allowLeafSymlink: false,
  });
  if (!reviewsRead.ok) {
    const code =
      reviewsRead.code === 'ENOENT' ? 'MISSING_REQUIRED_STATE_FILE' : reviewsRead.code;
    return failRender(code, reviewsRead.message, {
      vaultRoot: realRoot,
      path: reviewsRead.path,
    });
  }
  const parsedReviews = parseJsonlStrict(STATE_FILES.BREACH_REVIEWS, reviewsRead.text);
  if (!parsedReviews.ok) {
    return failRender(parsedReviews.code, parsedReviews.message, {
      vaultRoot: realRoot,
      path: parsedReviews.path,
    });
  }
  const latestReviewByCheckId = new Map();
  for (const { lineNum, record } of parsedReviews.entries) {
    const nulField = findNulInValue(record, `${STATE_FILES.BREACH_REVIEWS}:${lineNum}`);
    if (nulField !== null) {
      return failRender(
        'NUL_BYTE_NOT_ALLOWED',
        `${nulField} contains a forbidden NUL (U+0000) character`,
        { vaultRoot: realRoot, path: `${STATE_FILES.BREACH_REVIEWS}:${lineNum}` }
      );
    }
    const errs = validateBreachReviewRecord(record);
    if (errs.length > 0) {
      return failRender(
        errs[0].code,
        `${STATE_FILES.BREACH_REVIEWS}:${lineNum}: ${errs[0].message}`,
        { vaultRoot: realRoot, path: `${STATE_FILES.BREACH_REVIEWS}:${lineNum}` }
      );
    }
    latestReviewByCheckId.set(record.check_id, record);
  }

  const lastRunRead = readConfinedUtf8(realRoot, STATE_FILES.LAST_RUN.split('/'), {
    mustExist: true,
    allowLeafSymlink: false,
  });
  if (!lastRunRead.ok) {
    const code =
      lastRunRead.code === 'ENOENT' ? 'MISSING_REQUIRED_STATE_FILE' : lastRunRead.code;
    return failRender(code, lastRunRead.message, {
      vaultRoot: realRoot,
      path: lastRunRead.path,
    });
  }
  let lastRunDoc;
  try {
    lastRunDoc = JSON.parse(lastRunRead.text);
  } catch (err) {
    return failRender(
      'MALFORMED_JSON',
      `Malformed JSON in ${STATE_FILES.LAST_RUN}: ${err.message}`,
      { vaultRoot: realRoot, path: STATE_FILES.LAST_RUN }
    );
  }
  const lastRunErrs = validateLastRunDocument(lastRunDoc);
  if (lastRunErrs.length > 0) {
    return failRender(
      lastRunErrs[0].code,
      `${STATE_FILES.LAST_RUN}: ${lastRunErrs[0].message}`,
      { vaultRoot: realRoot, path: STATE_FILES.LAST_RUN }
    );
  }
  const lastRunExtraCheck = validateLastRunExtras(lastRunDoc);
  if (!lastRunExtraCheck.ok) {
    return failRender(lastRunExtraCheck.code, lastRunExtraCheck.message, {
      vaultRoot: realRoot,
      path: STATE_FILES.LAST_RUN,
    });
  }

  const lastRunByEntityAndCheck = new Map();
  for (const entry of lastRunDoc.results) {
    let byCheck = lastRunByEntityAndCheck.get(entry.entity_id);
    if (!byCheck) {
      byCheck = new Map();
      lastRunByEntityAndCheck.set(entry.entity_id, byCheck);
    }
    byCheck.set(entry.check_id, entry);
  }

  // 3b. Load & validate all checks/*.checks.json
  const checksRes = loadAllChecksDocuments(realRoot);
  if (!checksRes.ok) {
    return failRender(checksRes.code, checksRes.message, {
      vaultRoot: realRoot,
      path: checksRes.path,
    });
  }

  const checksByEntityId = new Map();
  for (const docEntry of checksRes.documents) {
    const list = [];
    for (let i = 0; i < docEntry.doc.checks.length; i += 1) {
      const spec = docEntry.doc.checks[i];
      const specPath = `${docEntry.relPath}#checks[${i}]`;
      const nulField = findNulInValue(spec, specPath);
      if (nulField !== null) {
        return failRender(
          'NUL_BYTE_NOT_ALLOWED',
          `${nulField} contains a forbidden NUL (U+0000) character`,
          { vaultRoot: realRoot, path: specPath }
        );
      }
      if (!isPlainObject(spec)) {
        return failRender(
          'INVALID_CHECK_SCHEMA',
          `${specPath}: Check spec must be a JSON object`,
          { vaultRoot: realRoot, path: specPath }
        );
      }
      if (typeof spec.check_id !== 'string' || !RECORD_ID_REGEX.test(spec.check_id)) {
        return failRender(
          'INVALID_CHECK_ID',
          `${specPath}: check_id must be a valid non-empty identifier string`,
          { vaultRoot: realRoot, path: specPath }
        );
      }
      if (spec.entity_id !== docEntry.entityId) {
        return failRender(
          'ENTITY_ID_MISMATCH',
          `${specPath}: Check entity_id "${String(spec.entity_id)}" does not match file entity "${docEntry.entityId}"`,
          { vaultRoot: realRoot, path: specPath }
        );
      }
      if (typeof spec.status !== 'string' || !CHECK_STATUS_SET.has(spec.status)) {
        return failRender(
          'INVALID_CHECK_STATUS',
          `${specPath}: Check "${spec.check_id}" has invalid status "${String(spec.status)}"`,
          { vaultRoot: realRoot, path: specPath }
        );
      }
      if (spec.status !== 'active') {
        const specErrs = validateCheckSpec(spec, docEntry.entityId);
        if (specErrs.length > 0) {
          return failRender(specErrs[0].code, `${specPath}: ${specErrs[0].message}`, {
            vaultRoot: realRoot,
            path: specPath,
          });
        }
      }
      list.push(spec);
    }
    checksByEntityId.set(docEntry.entityId, list);
  }

  // 3c. Validate world/entities/* (reject symlinks, escapes, invalid UTF-8, corrupt JSON)
  const worldEntitiesDir = resolveConfinedPath(realRoot, ['world', 'entities'], {
    mustExist: true,
    expectType: 'dir',
    allowLeafSymlink: false,
  });
  let entityFileNames;
  try {
    entityFileNames = fs.readdirSync(worldEntitiesDir.fullPath);
  } catch (err) {
    return failRender(
      'IO_READ_ERROR',
      `Cannot read world/entities/ directory (${err?.code || 'ERR'}): ${err.message}`,
      { vaultRoot: realRoot, path: 'world/entities' }
    );
  }
  entityFileNames.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  for (const name of entityFileNames) {
    const relPath = `world/entities/${name}`;
    const entryCheck = resolveConfinedPath(realRoot, ['world', 'entities', name], {
      mustExist: true,
      expectType: 'file',
      allowLeafSymlink: false,
    });
    if (!entryCheck.ok) {
      return failRender(entryCheck.code, entryCheck.message, {
        vaultRoot: realRoot,
        path: entryCheck.path,
      });
    }
    if (!isSafeFilename(name) || !name.endsWith('.json')) {
      return failRender(
        'INVALID_ENTITY_FILENAME',
        `Entity file "${name}" must match <valid-entity-id>.json`,
        { vaultRoot: realRoot, path: relPath }
      );
    }
    const entityId = name.slice(0, -5);
    if (!isValidEntityId(entityId)) {
      return failRender(
        'INVALID_ENTITY_FILENAME',
        `Entity file "${name}" has invalid entity id "${entityId}"`,
        { vaultRoot: realRoot, path: relPath }
      );
    }
    const readRes = readConfinedUtf8(realRoot, ['world', 'entities', name], {
      mustExist: true,
      allowLeafSymlink: false,
    });
    if (!readRes.ok) {
      return failRender(readRes.code, readRes.message, {
        vaultRoot: realRoot,
        path: readRes.path,
      });
    }
    let parsed;
    try {
      parsed = JSON.parse(readRes.text);
    } catch (err) {
      return failRender('MALFORMED_JSON', `Malformed JSON in ${relPath}: ${err.message}`, {
        vaultRoot: realRoot,
        path: relPath,
      });
    }
    const errs = validateEntityRecord(parsed, entityId);
    if (errs.length > 0) {
      return failRender(errs[0].code, `${relPath}: ${errs[0].message}`, {
        vaultRoot: realRoot,
        path: relPath,
      });
    }
  }

  // 3d. Load & validate world/facts/* (strictly rejects symlinks including -> ../claims/*)
  const worldFactsDir = resolveConfinedPath(realRoot, ['world', 'facts'], {
    mustExist: true,
    expectType: 'dir',
    allowLeafSymlink: false,
  });
  let factFileNames;
  try {
    factFileNames = fs.readdirSync(worldFactsDir.fullPath);
  } catch (err) {
    return failRender(
      'IO_READ_ERROR',
      `Cannot read world/facts/ directory (${err?.code || 'ERR'}): ${err.message}`,
      { vaultRoot: realRoot, path: 'world/facts' }
    );
  }
  factFileNames.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  const factsByEntityId = new Map();
  for (const name of factFileNames) {
    const relPath = `world/facts/${name}`;
    const entryCheck = resolveConfinedPath(realRoot, ['world', 'facts', name], {
      mustExist: true,
      expectType: 'file',
      allowLeafSymlink: false,
    });
    if (!entryCheck.ok) {
      return failRender(entryCheck.code, entryCheck.message, {
        vaultRoot: realRoot,
        path: entryCheck.path,
      });
    }
    if (!isSafeFilename(name) || !name.endsWith('.jsonl')) {
      return failRender(
        'INVALID_ENTITY_FILENAME',
        `Facts file "${name}" must match <valid-entity-id>.jsonl`,
        { vaultRoot: realRoot, path: relPath }
      );
    }
    const entityId = name.slice(0, -6);
    if (!isValidEntityId(entityId)) {
      return failRender(
        'INVALID_ENTITY_FILENAME',
        `Facts file "${name}" has invalid entity id "${entityId}"`,
        { vaultRoot: realRoot, path: relPath }
      );
    }
    const factsRes = loadEntityFacts(realRoot, entityId);
    if (!factsRes.ok) {
      return failRender(factsRes.code, factsRes.message, {
        vaultRoot: realRoot,
        path: factsRes.path,
      });
    }
    factsByEntityId.set(entityId, factsRes);
  }

  // 3e. Inspect, validate, and prepare spliced output for EVERY lens/entities/*.md
  const lensEntitiesDir = resolveConfinedPath(realRoot, ['lens', 'entities'], {
    mustExist: true,
    expectType: 'dir',
    allowLeafSymlink: false,
  });
  let lensFileNames;
  try {
    lensFileNames = fs.readdirSync(lensEntitiesDir.fullPath);
  } catch (err) {
    return failRender(
      'IO_READ_ERROR',
      `Cannot read lens/entities/ directory (${err?.code || 'ERR'}): ${err.message}`,
      { vaultRoot: realRoot, path: 'lens/entities' }
    );
  }
  lensFileNames.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  const planned = [];
  for (const name of lensFileNames) {
    const relPath = `lens/entities/${name}`;
    const entryCheck = resolveConfinedPath(realRoot, ['lens', 'entities', name], {
      mustExist: true,
      expectType: 'file',
      allowLeafSymlink: false,
    });
    if (!entryCheck.ok) {
      return failRender(entryCheck.code, entryCheck.message, {
        vaultRoot: realRoot,
        path: entryCheck.path,
      });
    }
    if (!isSafeFilename(name) || !name.endsWith('.md')) {
      return failRender(
        'INVALID_ENTITY_FILENAME',
        `Lens entity file "${name}" must match <valid-entity-id>.md`,
        { vaultRoot: realRoot, path: relPath }
      );
    }
    const entityId = name.slice(0, -3);
    if (!isValidEntityId(entityId)) {
      return failRender(
        'INVALID_ENTITY_FILENAME',
        `Lens entity file "${name}" has invalid entity id "${entityId}"`,
        { vaultRoot: realRoot, path: relPath }
      );
    }

    const readRes = readConfinedLensMarkdownPreserveBom(realRoot, ['lens', 'entities', name]);
    if (!readRes.ok) {
      return failRender(readRes.code, readRes.message, {
        vaultRoot: realRoot,
        path: readRes.path,
      });
    }

    // Preflight writability check on every lens file before ANY write occurs
    const writableRes = checkWritableFileConfined(realRoot, ['lens', 'entities', name]);
    if (!writableRes.ok) {
      return failRender(writableRes.code, writableRes.message, {
        vaultRoot: realRoot,
        path: writableRes.path,
      });
    }

    const checks = checksByEntityId.get(entityId) ?? [];
    const lastRunByCheckId = lastRunByEntityAndCheck.get(entityId) ?? new Map();
    const factsBundle = factsByEntityId.get(entityId) ?? null;

    const rendered = renderEntityChecksBlock({
      checks,
      lastRunDoc,
      lastRunByCheckId,
      latestApprovalByCheckId,
      latestReviewByCheckId,
      factsBundle,
    });

    const spliced = spliceFencedChecksBlock(readRes.text, rendered.lines);
    if (!spliced.ok) {
      return failRender(spliced.code, `${relPath}: ${spliced.message}`, {
        vaultRoot: realRoot,
        path: relPath,
      });
    }

    planned.push({
      entityId,
      fileName: name,
      relPath,
      nextContent: spliced.content,
      changed: spliced.changed,
      states: rendered.states,
    });
  }

  // Preflight directory writability if any file needs rewriting (atomic rename requires dir W_OK)
  if (planned.some((item) => item.changed)) {
    try {
      fs.accessSync(lensEntitiesDir.fullPath, fs.constants.W_OK);
    } catch (err) {
      return failRender(
        'IO_WRITE_ERROR',
        `Directory "lens/entities" is not writable (${err?.code || 'ERR'}): ${err.message}`,
        { vaultRoot: realRoot, path: 'lens/entities' }
      );
    }
  }

  // Phase 4: Atomic idempotent writes (only files whose bytes actually changed)
  const updatedPaths = [];
  const unchangedPaths = [];
  const entitySummaries = [];

  for (const item of planned) {
    if (item.changed) {
      const writeRes = writeFileAtomicConfined(
        realRoot,
        ['lens', 'entities', item.fileName],
        item.nextContent
      );
      if (!writeRes.ok) {
        return failRender(writeRes.code, writeRes.message, {
          vaultRoot: realRoot,
          path: writeRes.path,
        });
      }
      updatedPaths.push(item.relPath);
    } else {
      unchangedPaths.push(item.relPath);
    }

    entitySummaries.push(
      Object.freeze({
        entity_id: item.entityId,
        path: item.relPath,
        updated: item.changed,
        checks_rendered: item.states.length,
        states: Object.freeze(item.states.map((s) => Object.freeze(s))),
      })
    );
  }

  return Object.freeze({
    ok: true,
    vaultRoot: realRoot,
    rendered_at_run: lastRunDoc.ran_at,
    as_of: lastRunDoc.as_of ?? null,
    files_scanned: planned.length,
    files_updated: updatedPaths.length,
    files_unchanged: unchangedPaths.length,
    updated: Object.freeze(updatedPaths),
    unchanged: Object.freeze(unchangedPaths),
    entities: Object.freeze(entitySummaries),
  });
}
