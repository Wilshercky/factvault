#!/usr/bin/env node
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';

import { initVault, lintVault } from '../src/vault/index.mjs';

const pkgPath = fileURLToPath(new URL('../package.json', import.meta.url));
const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));

const PLANNED_UNIMPLEMENTED_COMMANDS = new Set([
  'check',
  'render-lens',
  'breach',
  'ingest',
]);

const USAGE = `factvault v${pkg.version} — Exact-decimal research vault & deterministic thesis checker

Usage:
  factvault <command> [options]

Commands:
  init <dir>                                         Bootstrap vault skeleton
  lint <dir> [--modifying-lens] [--json]             Run 4 fail-closed vault guards
  check <dir>                                        Evaluate active Decimal Checks (planned)
  check activate <dir> <check-id> --ref <ref>        Approve & activate check via SHA-256 (planned)
  render-lens <dir>                                  Render checks inside fenced lens markers (planned)
  breach confirm|dismiss|clear <dir> <id> --note <t> Record human breach review judgment (planned)
  ingest <dir> --fixture <path>                      Ingest offline primary-source fixture (planned)

Options:
  -h, --help      Show this help message
  -v, --version   Show version
`;

function usageError(message) {
  process.stderr.write(`Error: ${message}\nRun "factvault --help" for usage.\n`);
  return 2;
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

  if (PLANNED_UNIMPLEMENTED_COMMANDS.has(first)) {
    process.stderr.write(
      `Error: command "${first}" is part of the planned CLI contract and not yet implemented.\nRun "factvault --help" for usage.\n`
    );
    return 1;
  }

  return usageError(`unknown command or flag "${first}".`);
}

process.exitCode = main(process.argv.slice(2));
