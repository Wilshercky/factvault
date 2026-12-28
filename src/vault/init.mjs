import fs from 'node:fs';
import path from 'node:path';

import {
  CHECKS_MARKER_END,
  CHECKS_MARKER_START,
  OPERATOR_NOTES_HEADING,
  STATE_FILES,
  VAULT_DIRS,
  VAULT_RULES_FILENAME,
} from './contract.mjs';

export const VAULT_RULES_CONTENT = [
  '# FactVault Rules',
  '',
  'This directory is a split-mutability `factvault` public research vault.',
  '',
  '## Split-Mutability Layout',
  '',
  '- `world/entities/<id>.json` — Canonical entity identity records.',
  '- `world/facts/<id>.jsonl` — Append-only primary-source verified facts (`primary_xbrl` or `primary_ir_extracted`; restatements append with `supersedes`).',
  '- `world/claims/<id>.jsonl` — Quarantined disputed claims (secondary commentary or unverified items; never read by check evaluation).',
  '- `checks/<id>.checks.json` — Declarative exact-decimal check specifications (`proposed`, `active`, `paused`, `retired`).',
  `- \`lens/entities/<id>.md\` — Obsidian research notes with \`[[wikilinks]]\`, human-owned \`${OPERATOR_NOTES_HEADING}\`, and CLI output fenced between \`${CHECKS_MARKER_START}\` and \`${CHECKS_MARKER_END}\`.`,
  '- `state/approvals.jsonl` — Append-only SHA-256 human approval audit log.',
  '- `state/breach-reviews.jsonl` — Append-only human breach review log (`confirm`, `dismiss`, `clear`).',
  '- `state/last-run.json` — Latest deterministic evaluation summary.',
  '',
  '## Public-Research-Only Contract',
  '',
  '- Store public, primary-source research records and declarative thesis rules only.',
  '- Never store private holdings, personal ledgers, private credentials, local database artifacts, or machine-local home paths in this vault.',
  '- All financial figures and check thresholds must be canonical exact-decimal strings (never floating-point numbers).',
  '- Run `factvault lint <vault-dir>` to verify all four fail-closed vault guards before committing changes.',
  '',
].join('\n');

const INITIAL_LAST_RUN = `${JSON.stringify({ schema_version: 1, ran_at: null, results: [] }, null, 2)}\n`;

function failInit(code, error) {
  return Object.freeze({
    ok: false,
    vaultRoot: null,
    code,
    error,
    created: Object.freeze([]),
    existing: Object.freeze([]),
  });
}

function lstatOrNull(targetPath) {
  try {
    return fs.lstatSync(targetPath);
  } catch (err) {
    if (err && err.code === 'ENOENT') return null;
    throw err;
  }
}

export function initVault(dirPath) {
  if (typeof dirPath !== 'string' || dirPath.trim().length === 0) {
    return failInit('INVALID_PATH', 'Vault directory path must be a non-empty string');
  }
  if (dirPath.includes('\0')) {
    return failInit('INVALID_PATH', 'Vault directory path must not contain NUL bytes');
  }

  const resolvedTarget = path.resolve(dirPath);
  let targetStat;
  try {
    targetStat = lstatOrNull(resolvedTarget);
  } catch (err) {
    return failInit('INVALID_PATH', `Cannot inspect target path: ${err.message}`);
  }

  if (targetStat !== null) {
    if (targetStat.isSymbolicLink()) {
      let realTarget;
      try {
        realTarget = fs.realpathSync(resolvedTarget);
      } catch (err) {
        return failInit(
          'INVALID_SYMLINK_TARGET',
          `Target symlink is dangling or invalid: ${err.message}`
        );
      }
      if (!fs.statSync(realTarget).isDirectory()) {
        return failInit('NOT_A_DIRECTORY', 'Target symlink does not resolve to a directory');
      }
    } else if (!targetStat.isDirectory()) {
      return failInit('NOT_A_DIRECTORY', `Target path exists and is not a directory: ${dirPath}`);
    }
  } else {
    try {
      fs.mkdirSync(resolvedTarget, { recursive: true });
    } catch (err) {
      return failInit('MKDIR_FAILED', `Cannot create vault directory: ${err.message}`);
    }
  }

  let vaultRoot;
  try {
    vaultRoot = fs.realpathSync(resolvedTarget);
  } catch (err) {
    return failInit('REALPATH_FAILED', `Cannot resolve vault root: ${err.message}`);
  }

  const created = [];
  const existing = [];

  const requiredDirs = ['world', 'lens', ...VAULT_DIRS];
  for (const relDir of requiredDirs) {
    const fullDir = path.join(vaultRoot, ...relDir.split('/'));
    let st;
    try {
      st = lstatOrNull(fullDir);
    } catch (err) {
      return failInit('FS_ERROR', `Cannot inspect "${relDir}": ${err.message}`);
    }
    if (st !== null) {
      if (st.isSymbolicLink() || !st.isDirectory()) {
        return failInit(
          'INVALID_LAYOUT_ENTRY',
          `Required directory "${relDir}" exists as a non-directory or symlink`
        );
      }
      if (VAULT_DIRS.includes(relDir)) existing.push(relDir);
    } else {
      try {
        fs.mkdirSync(fullDir, { recursive: true });
      } catch (err) {
        return failInit('MKDIR_FAILED', `Cannot create "${relDir}": ${err.message}`);
      }
      if (VAULT_DIRS.includes(relDir)) created.push(relDir);
    }
  }

  const initialFiles = [
    [VAULT_RULES_FILENAME, VAULT_RULES_CONTENT],
    [STATE_FILES.APPROVALS, ''],
    [STATE_FILES.BREACH_REVIEWS, ''],
    [STATE_FILES.LAST_RUN, INITIAL_LAST_RUN],
  ];

  for (const [relFile, content] of initialFiles) {
    const fullFile = path.join(vaultRoot, ...relFile.split('/'));
    let st;
    try {
      st = lstatOrNull(fullFile);
    } catch (err) {
      return failInit('FS_ERROR', `Cannot inspect "${relFile}": ${err.message}`);
    }
    if (st !== null) {
      if (st.isSymbolicLink() || !st.isFile()) {
        return failInit(
          'INVALID_LAYOUT_ENTRY',
          `Required file "${relFile}" exists as a non-file or symlink`
        );
      }
      existing.push(relFile);
    } else {
      try {
        fs.writeFileSync(fullFile, content, { encoding: 'utf8', flag: 'wx' });
      } catch (err) {
        return failInit('WRITE_FAILED', `Cannot write "${relFile}": ${err.message}`);
      }
      created.push(relFile);
    }
  }

  created.sort((a, b) => a.localeCompare(b));
  existing.sort((a, b) => a.localeCompare(b));

  return Object.freeze({
    ok: true,
    vaultRoot,
    created: Object.freeze(created),
    existing: Object.freeze(existing),
  });
}
