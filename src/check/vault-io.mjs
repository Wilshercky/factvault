import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

import {
  getCadenceFreshnessCeiling,
  isSafeFilename,
  isValidEntityId,
  validateChecksDocument,
  validateEntityRecord,
} from '../vault/contract.mjs';

const UTF8_FATAL_DECODER = new TextDecoder('utf-8', { fatal: true });

export function isInsideRoot(realRoot, targetRealPath) {
  const rel = path.relative(realRoot, targetRealPath);
  return (
    rel === '' ||
    (rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel))
  );
}

export function decodeUtf8Strict(buf) {
  if (buf.includes(0)) {
    return { ok: false, code: 'INVALID_UTF8', message: 'File contains NUL bytes' };
  }
  try {
    return { ok: true, text: UTF8_FATAL_DECODER.decode(buf) };
  } catch {
    return { ok: false, code: 'INVALID_UTF8', message: 'File contains invalid UTF-8 bytes' };
  }
}

export function resolveVaultRoot(dirPath) {
  if (typeof dirPath !== 'string' || dirPath.trim().length === 0 || dirPath.includes('\0')) {
    return {
      ok: false,
      code: 'INVALID_VAULT_PATH',
      path: '.',
      message: 'Vault directory path must be a non-empty string without NUL bytes',
    };
  }

  const resolvedPath = path.resolve(dirPath);
  let initialLstat;
  try {
    initialLstat = fs.lstatSync(resolvedPath);
  } catch (err) {
    if (err && err.code === 'ENOENT') {
      return {
        ok: false,
        code: 'VAULT_NOT_FOUND',
        path: '.',
        message: `Vault directory does not exist: ${dirPath}`,
      };
    }
    return {
      ok: false,
      code: 'IO_READ_ERROR',
      path: '.',
      message: `Cannot inspect vault directory (${err?.code || 'ERR'}): ${err.message}`,
    };
  }

  let realRoot;
  try {
    realRoot = fs.realpathSync(resolvedPath);
  } catch (err) {
    return {
      ok: false,
      code: initialLstat.isSymbolicLink() ? 'BROKEN_SYMLINK' : 'IO_READ_ERROR',
      path: '.',
      message: `Cannot resolve vault directory: ${err.message}`,
    };
  }

  let rootStat;
  try {
    rootStat = fs.statSync(realRoot);
  } catch (err) {
    return {
      ok: false,
      code: 'IO_READ_ERROR',
      path: '.',
      message: `Cannot stat vault directory (${err?.code || 'ERR'}): ${err.message}`,
    };
  }

  if (!rootStat.isDirectory()) {
    return {
      ok: false,
      code: 'VAULT_NOT_DIRECTORY',
      path: '.',
      message: `Vault path is not a directory: ${dirPath}`,
    };
  }

  return { ok: true, vaultRoot: realRoot };
}

/**
 * Walks path segments component-by-component from realRoot using lstatSync,
 * enforcing vault containment and rejecting escaping, broken, cyclic, or
 * disallowed symlinks.
 */
export function resolveConfinedPath(realRoot, relSegments, options = {}) {
  const {
    mustExist = true,
    expectType = null,
    allowLeafSymlink = false,
  } = options;

  if (!Array.isArray(relSegments) || relSegments.length === 0) {
    return {
      ok: false,
      code: 'INVALID_PATH',
      path: '.',
      message: 'Relative path segments must be a non-empty array',
    };
  }

  let current = realRoot;
  const relPath = relSegments.join('/');

  for (let i = 0; i < relSegments.length; i += 1) {
    const seg = relSegments[i];
    const isLeaf = i === relSegments.length - 1;
    const partialRel = relSegments.slice(0, i + 1).join('/');

    if (!isSafeFilename(seg)) {
      return {
        ok: false,
        code: 'INVALID_FILENAME',
        path: partialRel,
        message: `Unsafe path segment "${seg}"`,
      };
    }

    current = path.join(current, seg);
    let lst;
    try {
      lst = fs.lstatSync(current);
    } catch (err) {
      if (err && err.code === 'ENOENT') {
        if (isLeaf && !mustExist) {
          return { ok: true, exists: false, fullPath: current, relPath };
        }
        return {
          ok: false,
          code: 'ENOENT',
          path: partialRel,
          message: `Path does not exist inside vault: ${partialRel}`,
        };
      }
      return {
        ok: false,
        code: 'IO_READ_ERROR',
        path: partialRel,
        message: `Cannot inspect "${partialRel}" (${err?.code || 'ERR'}): ${err.message}`,
      };
    }

    if (lst.isSymbolicLink()) {
      let resolved;
      try {
        resolved = fs.realpathSync(current);
      } catch (err) {
        const code = err && err.code === 'ELOOP' ? 'SYMLINK_CYCLE' : 'BROKEN_SYMLINK';
        return {
          ok: false,
          code,
          path: partialRel,
          message: `${code === 'SYMLINK_CYCLE' ? 'Symlink cycle' : 'Broken symlink'} detected at ${partialRel}`,
        };
      }
      if (!isInsideRoot(realRoot, resolved)) {
        return {
          ok: false,
          code: 'SYMLINK_ESCAPE',
          path: partialRel,
          message: `Symlink escapes vault root: ${partialRel}`,
        };
      }
      if (!isLeaf || !allowLeafSymlink) {
        return {
          ok: false,
          code: 'SYMLINK_NOT_ALLOWED',
          path: partialRel,
          message: `Symlink is not allowed at ${partialRel}`,
        };
      }
      let targetStat;
      try {
        targetStat = fs.statSync(resolved);
      } catch (err) {
        return {
          ok: false,
          code: 'IO_READ_ERROR',
          path: partialRel,
          message: `Cannot stat symlink target at ${partialRel}: ${err.message}`,
        };
      }
      if (expectType === 'file' && !targetStat.isFile()) {
        return {
          ok: false,
          code: 'INVALID_FILE_TYPE',
          path: partialRel,
          message: `Expected regular file at ${partialRel}`,
        };
      }
      if (expectType === 'dir' && !targetStat.isDirectory()) {
        return {
          ok: false,
          code: 'INVALID_FILE_TYPE',
          path: partialRel,
          message: `Expected directory at ${partialRel}`,
        };
      }
      return { ok: true, exists: true, fullPath: resolved, relPath, stat: targetStat };
    }

    if (!isLeaf) {
      if (!lst.isDirectory()) {
        return {
          ok: false,
          code: 'NOT_A_DIRECTORY',
          path: partialRel,
          message: `Expected directory at ${partialRel}`,
        };
      }
    } else {
      if (expectType === 'file' && !lst.isFile()) {
        return {
          ok: false,
          code: 'INVALID_FILE_TYPE',
          path: partialRel,
          message: `Expected regular file at ${partialRel}`,
        };
      }
      if (expectType === 'dir' && !lst.isDirectory()) {
        return {
          ok: false,
          code: 'INVALID_FILE_TYPE',
          path: partialRel,
          message: `Expected directory at ${partialRel}`,
        };
      }
      return { ok: true, exists: true, fullPath: current, relPath, stat: lst };
    }
  }

  return { ok: true, exists: true, fullPath: current, relPath };
}

export function readConfinedUtf8(realRoot, relSegments, options = {}) {
  const resolved = resolveConfinedPath(realRoot, relSegments, {
    mustExist: options.mustExist ?? true,
    expectType: 'file',
    allowLeafSymlink: options.allowLeafSymlink ?? false,
  });
  if (!resolved.ok) return resolved;
  if (!resolved.exists) return resolved;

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

  const decoded = decodeUtf8Strict(buf);
  if (!decoded.ok) {
    return {
      ok: false,
      code: decoded.code,
      path: resolved.relPath,
      message: `${resolved.relPath}: ${decoded.message}`,
    };
  }

  return {
    ok: true,
    exists: true,
    fullPath: resolved.fullPath,
    relPath: resolved.relPath,
    text: decoded.text,
  };
}

export function parseJsonlStrict(relPath, content) {
  const entries = [];
  const rawLines = content.split('\n');
  for (let i = 0; i < rawLines.length; i += 1) {
    const line = rawLines[i].replace(/\r$/, '');
    if (line.trim().length === 0) continue;
    const lineNum = i + 1;
    try {
      const record = JSON.parse(line);
      entries.push({ lineNum, record });
    } catch (err) {
      return {
        ok: false,
        code: 'MALFORMED_JSONL',
        path: `${relPath}:${lineNum}`,
        message: `Malformed JSONL on ${relPath}:${lineNum}: ${err.message}`,
      };
    }
  }
  return { ok: true, entries };
}

export function writeFileAtomicConfined(realRoot, relSegments, content) {
  const target = resolveConfinedPath(realRoot, relSegments, {
    mustExist: false,
    expectType: 'file',
    allowLeafSymlink: false,
  });
  if (!target.ok) return target;

  const dir = path.dirname(target.fullPath);
  const base = path.basename(target.fullPath);
  const nonce = crypto.randomBytes(6).toString('hex');
  const tmpPath = path.join(dir, `.${base}.${process.pid}.${nonce}.tmp`);

  try {
    fs.writeFileSync(tmpPath, content, { encoding: 'utf8', flag: 'wx' });
    fs.renameSync(tmpPath, target.fullPath);
  } catch (err) {
    try {
      fs.rmSync(tmpPath, { force: true });
    } catch {
      // ignore cleanup error
    }
    return {
      ok: false,
      code: 'IO_WRITE_ERROR',
      path: target.relPath,
      message: `Cannot write "${target.relPath}" (${err?.code || 'ERR'}): ${err.message}`,
    };
  }

  return { ok: true, fullPath: target.fullPath, relPath: target.relPath };
}

export function appendJsonlConfined(realRoot, relSegments, record) {
  const target = resolveConfinedPath(realRoot, relSegments, {
    mustExist: true,
    expectType: 'file',
    allowLeafSymlink: false,
  });
  if (!target.ok) return target;

  let prefix = '';
  try {
    const existingBuf = fs.readFileSync(target.fullPath);
    if (existingBuf.length > 0 && existingBuf[existingBuf.length - 1] !== 0x0a) {
      prefix = '\n';
    }
    fs.appendFileSync(target.fullPath, `${prefix}${JSON.stringify(record)}\n`, {
      encoding: 'utf8',
    });
  } catch (err) {
    return {
      ok: false,
      code: 'IO_WRITE_ERROR',
      path: target.relPath,
      message: `Cannot append to "${target.relPath}" (${err?.code || 'ERR'}): ${err.message}`,
    };
  }

  return { ok: true, fullPath: target.fullPath, relPath: target.relPath };
}

export function checkWritableFileConfined(realRoot, relSegments) {
  const target = resolveConfinedPath(realRoot, relSegments, {
    mustExist: true,
    expectType: 'file',
    allowLeafSymlink: false,
  });
  if (!target.ok) return target;

  try {
    fs.accessSync(target.fullPath, fs.constants.R_OK | fs.constants.W_OK);
  } catch (err) {
    return {
      ok: false,
      code: 'IO_WRITE_ERROR',
      path: target.relPath,
      message: `File "${target.relPath}" is not writable (${err?.code || 'ERR'}): ${err.message}`,
    };
  }
  return target;
}

/**
 * Loads all `checks/<entity-id>.checks.json` files inside `realRoot` strictly
 * through the vault path/symlink fence, failing closed on any unreadable,
 * escaping, malformed, or duplicate-check-id document.
 */
export function loadAllChecksDocuments(realRoot) {
  const checksDir = resolveConfinedPath(realRoot, ['checks'], {
    mustExist: true,
    expectType: 'dir',
    allowLeafSymlink: false,
  });
  if (!checksDir.ok) {
    return {
      ok: false,
      code: checksDir.code === 'ENOENT' ? 'MISSING_REQUIRED_DIR' : checksDir.code,
      path: checksDir.path,
      message: checksDir.message,
    };
  }

  let names;
  try {
    names = fs.readdirSync(checksDir.fullPath);
  } catch (err) {
    return {
      ok: false,
      code: 'IO_READ_ERROR',
      path: 'checks',
      message: `Cannot read checks/ directory (${err?.code || 'ERR'}): ${err.message}`,
    };
  }
  names.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  const documents = [];
  const seenCheckIds = new Map();

  for (const name of names) {
    const relPath = `checks/${name}`;
    if (!isSafeFilename(name) || !name.endsWith('.checks.json')) {
      return {
        ok: false,
        code: 'INVALID_ENTITY_FILENAME',
        path: relPath,
        message: `Checks file "${name}" must match <valid-entity-id>.checks.json`,
      };
    }
    const entityId = name.slice(0, -12);
    if (!isValidEntityId(entityId)) {
      return {
        ok: false,
        code: 'INVALID_ENTITY_FILENAME',
        path: relPath,
        message: `Checks file "${name}" has invalid entity id "${entityId}"`,
      };
    }

    const readRes = readConfinedUtf8(realRoot, ['checks', name], {
      mustExist: true,
      allowLeafSymlink: false,
    });
    if (!readRes.ok) return readRes;

    let doc;
    try {
      doc = JSON.parse(readRes.text);
    } catch (err) {
      return {
        ok: false,
        code: 'MALFORMED_JSON',
        path: relPath,
        message: `Malformed JSON in ${relPath}: ${err.message}`,
      };
    }

    const docErrs = validateChecksDocument(doc, entityId);
    if (docErrs.length > 0) {
      return {
        ok: false,
        code: docErrs[0].code,
        path: relPath,
        message: `${relPath}: ${docErrs[0].message}`,
      };
    }

    for (let i = 0; i < doc.checks.length; i += 1) {
      const spec = doc.checks[i];
      if (spec && typeof spec.check_id === 'string' && spec.check_id.length > 0) {
        if (seenCheckIds.has(spec.check_id)) {
          return {
            ok: false,
            code: 'DUPLICATE_CHECK_ID',
            path: `${relPath}#checks[${i}]`,
            message: `Duplicate check_id "${spec.check_id}" (also defined in ${seenCheckIds.get(spec.check_id)})`,
          };
        }
        seenCheckIds.set(spec.check_id, relPath);
      }
    }

    documents.push({
      entityId,
      fileName: name,
      relPath,
      fullPath: readRes.fullPath,
      doc,
    });
  }

  return { ok: true, documents };
}

/**
 * Loads and validates `world/entities/<entityId>.json` strictly without symlinks,
 * returning the entity record and its reporting-cadence freshness SLA ceiling.
 */
export function loadEntityRecord(realRoot, entityId) {
  if (!isValidEntityId(entityId)) {
    return {
      ok: false,
      fatal: true,
      code: 'INVALID_ENTITY_ID',
      path: 'world/entities',
      message: `Invalid entity_id "${String(entityId)}"`,
    };
  }

  const relPath = `world/entities/${entityId}.json`;
  const readRes = readConfinedUtf8(realRoot, ['world', 'entities', `${entityId}.json`], {
    mustExist: false,
    allowLeafSymlink: false,
  });

  if (!readRes.ok) {
    return {
      ok: false,
      fatal: true,
      code: readRes.code,
      path: readRes.path || relPath,
      message: readRes.message,
    };
  }

  if (!readRes.exists) {
    return {
      ok: false,
      fatal: false,
      code: 'MISSING_ENTITY',
      path: relPath,
      message: `Missing entity identity file: ${relPath}`,
    };
  }

  let parsed;
  try {
    parsed = JSON.parse(readRes.text);
  } catch (err) {
    return {
      ok: false,
      fatal: true,
      code: 'MALFORMED_JSON',
      path: relPath,
      message: `Malformed JSON in ${relPath}: ${err.message}`,
    };
  }

  const errs = validateEntityRecord(parsed, entityId);
  if (errs.length > 0) {
    return {
      ok: false,
      fatal: true,
      code: errs[0].code,
      path: relPath,
      message: `${relPath}: ${errs[0].message}`,
    };
  }

  const cadenceMaxDays = getCadenceFreshnessCeiling(parsed.reporting_cadence);
  if (cadenceMaxDays === null) {
    return {
      ok: false,
      fatal: false,
      code: 'UNSUPPORTED_REPORTING_CADENCE',
      path: relPath,
      message: `Entity "${entityId}" reporting_cadence "${String(parsed.reporting_cadence)}" has no supported freshness SLA ceiling`,
    };
  }

  return {
    ok: true,
    entity: parsed,
    cadenceMaxDays,
  };
}
