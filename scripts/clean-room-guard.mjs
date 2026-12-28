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

const DECIMAL_ENGINE_RULES = [
  {
    name: 'IEEE-754 parseFloat call',
    regex: new RegExp('\\bparse' + 'Float\\s*\\('),
  },
  {
    name: 'IEEE-754 Number() coercion call',
    regex: new RegExp('(?<!\\.)\\bNum' + 'ber\\s*\\('),
  },
  {
    name: 'IEEE-754 Math.pow call',
    regex: new RegExp('\\bMath\\.' + 'pow\\s*\\('),
  },
];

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

    if (isCodeGuardTarget(relPath)) {
      for (const rule of CODE_SAFETY_RULES) {
        if (rule.regex.test(text)) {
          errors.push(`${rule.name} forbidden in ${relPath}`);
        }
      }
    }

    if (isDecimalEngineTarget(relPath)) {
      for (const rule of DECIMAL_ENGINE_RULES) {
        if (rule.regex.test(text)) {
          errors.push(`${rule.name} forbidden in ${relPath}`);
        }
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
