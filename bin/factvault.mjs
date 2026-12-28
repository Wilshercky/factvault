#!/usr/bin/env node
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';

import {
  activateCheck,
  evaluateVaultChecks,
  recordBreachReview,
} from '../src/check/index.mjs';
import { BREACH_ACTIONS, initVault, lintVault } from '../src/vault/index.mjs';

const pkgPath = fileURLToPath(new URL('../package.json', import.meta.url));
const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));

const PLANNED_UNIMPLEMENTED_COMMANDS = new Set([
  'render-lens',
  'ingest',
]);

const BREACH_ACTION_SET = new Set(BREACH_ACTIONS);

const USAGE = `factvault v${pkg.version} — Exact-decimal research vault & deterministic thesis checker

Usage:
  factvault <command> [options]

Commands:
  init <dir>                                                      Bootstrap vault skeleton
  lint <dir> [--modifying-lens] [--json]                          Run 4 fail-closed vault guards
  check <dir> [--as-of <YYYY-MM-DD>] [--json]                     Evaluate active Decimal Checks
  check activate <dir> <check-id> --ref <ref> [--approver <name>] [--at <iso>] [--json]
                                                                  Approve & activate check via SHA-256
  breach confirm|dismiss|clear <dir> <check-id> --note <text> [--reviewer <name>] [--at <iso>] [--json]
                                                                  Record human breach review judgment
  render-lens <dir>                                               Render checks inside fenced lens markers (planned)
  ingest <dir> --fixture <path>                                   Ingest offline primary-source fixture (planned)

Options:
  -h, --help      Show this help message
  -v, --version   Show version
`;

function usageError(message) {
  process.stderr.write(`Error: ${message}\nRun "factvault --help" for usage.\n`);
  return 2;
}

function optionValueError(message, jsonOutput, code = 'MISSING_OPTION_VALUE') {
  if (jsonOutput) {
    const payload = {
      ok: false,
      vaultRoot: null,
      code,
      path: '.',
      message,
    };
    process.stdout.write(`${JSON.stringify(payload, null, 2)}\n`);
    return 1;
  }
  process.stderr.write(`Error: ${message}\nRun "factvault --help" for usage.\n`);
  return 1;
}

function looksLikeFlagToken(token) {
  return (
    typeof token === 'string' &&
    (token.startsWith('--') || token === '-h' || token === '-v')
  );
}

function readFlagValue(args, index, flagName) {
  const arg = args[index];
  const eqPrefix = `${flagName}=`;
  if (arg.startsWith(eqPrefix)) {
    const value = arg.slice(eqPrefix.length);
    if (value.length === 0) {
      return { ok: false, error: `option "${flagName}" requires a non-empty value.` };
    }
    return { ok: true, value, nextIndex: index };
  }
  if (index + 1 >= args.length) {
    return { ok: false, error: `option "${flagName}" requires a value.` };
  }
  const nextToken = args[index + 1];
  if (looksLikeFlagToken(nextToken)) {
    return {
      ok: false,
      error: `option "${flagName}" requires a value (got flag "${nextToken}").`,
    };
  }
  return { ok: true, value: nextToken, nextIndex: index + 1 };
}

function handleInit(rest) {
  let targetDir = null;
  for (const arg of rest) {
    if (arg === '--help' || arg === '-h') {
      process.stdout.write(USAGE);
      return 0;
    }
    if (arg.startsWith('-')) {
      return usageError(`unknown option for init: "${arg}"`);
    }
    if (targetDir !== null) {
      return usageError(`unexpected extra argument for init: "${arg}"`);
    }
    targetDir = arg;
  }

  if (targetDir === null) {
    return usageError('init requires a target <dir> argument.');
  }

  let result;
  try {
    result = initVault(targetDir);
  } catch (err) {
    process.stderr.write(
      `factvault init: FAIL (UNEXPECTED_ERROR): ${err?.message || String(err)}\n`
    );
    return 1;
  }
  if (!result.ok) {
    process.stderr.write(`factvault init: FAIL (${result.code}): ${result.error}\n`);
    return 1;
  }

  process.stdout.write(
    `factvault init: OK (${result.vaultRoot}) — created ${result.created.length}, existing ${result.existing.length}\n`
  );
  return 0;
}

function handleLint(rest) {
  let targetDir = null;
  let modifyingLens = false;
  let jsonOutput = false;

  for (const arg of rest) {
    if (arg === '--help' || arg === '-h') {
      process.stdout.write(USAGE);
      return 0;
    }
    if (arg === '--modifying-lens') {
      modifyingLens = true;
      continue;
    }
    if (arg === '--json') {
      jsonOutput = true;
      continue;
    }
    if (arg.startsWith('-')) {
      return usageError(`unknown option for lint: "${arg}"`);
    }
    if (targetDir !== null) {
      return usageError(`unexpected extra argument for lint: "${arg}"`);
    }
    targetDir = arg;
  }

  if (targetDir === null) {
    return usageError('lint requires a target <dir> argument.');
  }

  let result;
  try {
    result = lintVault(targetDir, { modifyingLens });
  } catch (err) {
    result = {
      ok: false,
      vaultRoot: null,
      errors: [
        {
          guard: 'runtime',
          path: '.',
          code: 'UNEXPECTED_ERROR',
          message: err?.message || String(err),
        },
      ],
      stats: null,
    };
  }

  if (jsonOutput) {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    return result.ok ? 0 : 1;
  }

  if (!result.ok) {
    process.stderr.write(`factvault lint: FAIL (${result.errors.length} error(s))\n`);
    for (const err of result.errors) {
      process.stderr.write(`  - [${err.guard}] ${err.path} (${err.code}): ${err.message}\n`);
    }
    return 1;
  }

  process.stdout.write(
    `factvault lint: PASS (${result.vaultRoot}) — files=${result.stats.filesScanned}, entities=${result.stats.entities}, facts=${result.stats.facts}, claims=${result.stats.claims}, checks=${result.stats.checks}, lens=${result.stats.lensPages}\n`
  );
  return 0;
}

function handleCheckActivate(rest) {
  const positionals = [];
  let approvalRef;
  let approver;
  let approvedAt;
  let jsonOutput = rest.includes('--json');

  for (let i = 0; i < rest.length; i += 1) {
    const arg = rest[i];
    if (arg === '--help' || arg === '-h') {
      process.stdout.write(USAGE);
      return 0;
    }
    if (arg === '--json') {
      jsonOutput = true;
      continue;
    }
    if (arg === '--ref' || arg.startsWith('--ref=')) {
      const parsed = readFlagValue(rest, i, '--ref');
      if (!parsed.ok) return optionValueError(parsed.error, jsonOutput);
      approvalRef = parsed.value;
      i = parsed.nextIndex;
      continue;
    }
    if (arg === '--approver' || arg.startsWith('--approver=')) {
      const parsed = readFlagValue(rest, i, '--approver');
      if (!parsed.ok) return optionValueError(parsed.error, jsonOutput);
      approver = parsed.value;
      i = parsed.nextIndex;
      continue;
    }
    if (arg === '--at' || arg.startsWith('--at=')) {
      const parsed = readFlagValue(rest, i, '--at');
      if (!parsed.ok) return optionValueError(parsed.error, jsonOutput);
      approvedAt = parsed.value;
      i = parsed.nextIndex;
      continue;
    }
    if (arg.startsWith('-')) {
      return usageError(`unknown option for check activate: "${arg}"`);
    }
    positionals.push(arg);
  }

  if (positionals.length < 2) {
    return usageError('check activate requires <dir> and <check-id> arguments.');
  }
  if (positionals.length > 2) {
    return usageError(`unexpected extra argument for check activate: "${positionals[2]}"`);
  }
  if (approvalRef === undefined) {
    if (jsonOutput) {
      return optionValueError(
        'check activate requires --ref <approval-ref>.',
        true,
        'MISSING_REQUIRED_OPTION'
      );
    }
    return usageError('check activate requires --ref <approval-ref>.');
  }

  const [targetDir, checkId] = positionals;
  const opts = { approvalRef };
  if (approver !== undefined) opts.approver = approver;
  if (approvedAt !== undefined) opts.approvedAt = approvedAt;

  let result;
  try {
    result = activateCheck(targetDir, checkId, opts);
  } catch (err) {
    result = {
      ok: false,
      vaultRoot: null,
      code: 'UNEXPECTED_ERROR',
      path: '.',
      message: err?.message || String(err),
    };
  }

  if (jsonOutput) {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    return result.ok ? 0 : 1;
  }

  if (!result.ok) {
    process.stderr.write(
      `factvault check activate: FAIL (${result.code}): ${result.message}\n`
    );
    return 1;
  }

  const verb = result.reapproved ? 're-approved' : `${result.previous_status} -> active`;
  process.stdout.write(
    `factvault check activate: OK (${result.check_id}, ${verb}) spec_hash=${result.spec_hash}\n`
  );
  return 0;
}

function handleCheck(rest) {
  if (rest.length > 0 && rest[0] === 'activate') {
    return handleCheckActivate(rest.slice(1));
  }

  let targetDir = null;
  let asOf;
  let jsonOutput = rest.includes('--json');

  for (let i = 0; i < rest.length; i += 1) {
    const arg = rest[i];
    if (arg === '--help' || arg === '-h') {
      process.stdout.write(USAGE);
      return 0;
    }
    if (arg === '--json') {
      jsonOutput = true;
      continue;
    }
    if (arg === '--as-of' || arg.startsWith('--as-of=')) {
      const parsed = readFlagValue(rest, i, '--as-of');
      if (!parsed.ok) return optionValueError(parsed.error, jsonOutput);
      asOf = parsed.value;
      i = parsed.nextIndex;
      continue;
    }
    if (arg.startsWith('-')) {
      return usageError(`unknown option for check: "${arg}"`);
    }
    if (targetDir !== null) {
      return usageError(`unexpected extra argument for check: "${arg}"`);
    }
    targetDir = arg;
  }

  if (targetDir === null) {
    return usageError('check requires a target <dir> argument.');
  }

  const opts = {};
  if (asOf !== undefined) opts.asOf = asOf;

  let result;
  try {
    result = evaluateVaultChecks(targetDir, opts);
  } catch (err) {
    result = {
      ok: false,
      vaultRoot: null,
      code: 'UNEXPECTED_ERROR',
      path: '.',
      message: err?.message || String(err),
    };
  }

  if (jsonOutput) {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    if (!result.ok) return 1;
    return result.summary.TAMPER_OR_UNAPPROVED > 0 ? 1 : 0;
  }

  if (!result.ok) {
    process.stderr.write(`factvault check: FAIL (${result.code}): ${result.message}\n`);
    return 1;
  }

  const s = result.summary;
  process.stdout.write(
    `factvault check: DONE (${result.vaultRoot}, as-of=${result.as_of}) — active=${s.total_active}, PASS=${s.PASS}, BREACH=${s.BREACH}, STALE=${s.STALE}, INCOMPLETE=${s.INCOMPLETE}, TAMPER_OR_UNAPPROVED=${s.TAMPER_OR_UNAPPROVED}\n`
  );
  for (const r of result.results) {
    process.stdout.write(`  - [${r.state}] ${r.entity_id}/${r.check_id}: ${r.message}\n`);
  }
  return s.TAMPER_OR_UNAPPROVED > 0 ? 1 : 0;
}

function handleBreach(rest) {
  if (rest.length === 0) {
    return usageError('breach requires an action (confirm|dismiss|clear).');
  }
  const action = rest[0];
  if (action === '--help' || action === '-h') {
    process.stdout.write(USAGE);
    return 0;
  }
  if (!BREACH_ACTION_SET.has(action)) {
    return usageError(
      `unknown breach action "${action}"; expected one of: ${BREACH_ACTIONS.join(', ')}.`
    );
  }

  const positionals = [];
  let note;
  let reviewer;
  let reviewedAt;
  let jsonOutput = rest.includes('--json');

  for (let i = 1; i < rest.length; i += 1) {
    const arg = rest[i];
    if (arg === '--help' || arg === '-h') {
      process.stdout.write(USAGE);
      return 0;
    }
    if (arg === '--json') {
      jsonOutput = true;
      continue;
    }
    if (arg === '--note' || arg.startsWith('--note=')) {
      const parsed = readFlagValue(rest, i, '--note');
      if (!parsed.ok) return optionValueError(parsed.error, jsonOutput);
      note = parsed.value;
      i = parsed.nextIndex;
      continue;
    }
    if (arg === '--reviewer' || arg.startsWith('--reviewer=')) {
      const parsed = readFlagValue(rest, i, '--reviewer');
      if (!parsed.ok) return optionValueError(parsed.error, jsonOutput);
      reviewer = parsed.value;
      i = parsed.nextIndex;
      continue;
    }
    if (arg === '--at' || arg.startsWith('--at=')) {
      const parsed = readFlagValue(rest, i, '--at');
      if (!parsed.ok) return optionValueError(parsed.error, jsonOutput);
      reviewedAt = parsed.value;
      i = parsed.nextIndex;
      continue;
    }
    if (arg.startsWith('-')) {
      return usageError(`unknown option for breach ${action}: "${arg}"`);
    }
    positionals.push(arg);
  }

  if (positionals.length < 2) {
    return usageError(`breach ${action} requires <dir> and <check-id> arguments.`);
  }
  if (positionals.length > 2) {
    return usageError(`unexpected extra argument for breach ${action}: "${positionals[2]}"`);
  }
  if (note === undefined) {
    if (jsonOutput) {
      return optionValueError(
        `breach ${action} requires --note <text>.`,
        true,
        'MISSING_REQUIRED_OPTION'
      );
    }
    return usageError(`breach ${action} requires --note <text>.`);
  }

  const [targetDir, checkId] = positionals;
  const opts = { note };
  if (reviewer !== undefined) opts.reviewer = reviewer;
  if (reviewedAt !== undefined) opts.reviewedAt = reviewedAt;

  let result;
  try {
    result = recordBreachReview(targetDir, action, checkId, opts);
  } catch (err) {
    result = {
      ok: false,
      vaultRoot: null,
      code: 'UNEXPECTED_ERROR',
      path: '.',
      message: err?.message || String(err),
    };
  }

  if (jsonOutput) {
    process.stdout.write(`${JSON.stringify(result, null, 2)}\n`);
    return result.ok ? 0 : 1;
  }

  if (!result.ok) {
    process.stderr.write(
      `factvault breach ${action}: FAIL (${result.code}): ${result.message}\n`
    );
    return 1;
  }

  process.stdout.write(
    `factvault breach ${action}: OK (${result.review.check_id}) recorded at ${result.review.reviewed_at}\n`
  );
  return 0;
}

function main(argv) {
  if (argv.length === 0) {
    return usageError('missing command.');
  }

  const first = argv[0];

  if (first === '--help' || first === '-h') {
    process.stdout.write(USAGE);
    return 0;
  }

  if (first === '--version' || first === '-v') {
    process.stdout.write(`factvault ${pkg.version}\n`);
    return 0;
  }

  if (first === 'init') {
    return handleInit(argv.slice(1));
  }

  if (first === 'lint') {
    return handleLint(argv.slice(1));
  }

  if (first === 'check') {
    return handleCheck(argv.slice(1));
  }

  if (first === 'breach') {
    return handleBreach(argv.slice(1));
  }

  if (PLANNED_UNIMPLEMENTED_COMMANDS.has(first)) {
    process.stderr.write(
      `Error: command "${first}" is part of the planned CLI contract and not yet implemented.\nRun "factvault --help" for usage.\n`
    );
    return 1;
  }

  return usageError(`unknown command or flag "${first}".`);
}

process.exitCode = main(process.argv.slice(2));
