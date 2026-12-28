#!/usr/bin/env node
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';

const pkgPath = fileURLToPath(new URL('../package.json', import.meta.url));
const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));

const PLANNED_COMMANDS = new Set([
  'init',
  'lint',
  'check',
  'render-lens',
  'breach',
  'ingest',
]);

const USAGE = `factvault v${pkg.version} — Exact-decimal research vault & deterministic thesis checker

Usage:
  factvault <command> [options]

Planned CLI contract commands:
  init <dir>                                         Bootstrap vault skeleton
  lint <dir>                                         Run 4 fail-closed vault guards
  check <dir>                                        Evaluate active Decimal Checks
  check activate <dir> <check-id> --ref <ref>        Approve & activate check via SHA-256
  render-lens <dir>                                  Render checks inside fenced lens markers
  breach confirm|dismiss|clear <dir> <id> --note <t> Record human breach review judgment
  ingest <dir> --fixture <path>                      Ingest offline primary-source fixture

Options:
  -h, --help      Show this help message
  -v, --version   Show version
`;

const args = process.argv.slice(2);

if (args.length === 0) {
  process.stderr.write('Error: missing command. Run "factvault --help" for usage.\n');
  process.exit(1);
}

const first = args[0];

if (first === '--help' || first === '-h') {
  process.stdout.write(USAGE);
  process.exit(0);
}

if (first === '--version' || first === '-v') {
  process.stdout.write(`factvault ${pkg.version}\n`);
  process.exit(0);
}

if (PLANNED_COMMANDS.has(first)) {
  process.stderr.write(
    `Error: command "${first}" is part of the planned CLI contract and not yet implemented in M0.\nRun "factvault --help" for usage.\n`
  );
  process.exit(1);
}

process.stderr.write(
  `Error: unknown command or flag "${first}".\nRun "factvault --help" for usage.\n`
);
process.exit(1);
