import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { parseDecimal, tryDecimal } from '../decimal/index.mjs';
import { canonicalJson } from '../check/canonical.mjs';
import { resolveActiveFacts } from '../check/facts.mjs';
import {
  parseJsonlStrict,
  readConfinedUtf8,
  resolveConfinedPath,
  resolveVaultRoot,
} from '../check/vault-io.mjs';
import {
  PROVENANCE_TIERS,
  isPlainObject,
  isSafeFilename,
  isValidEntityId,
  validateClaimRecord,
  validateEntityRecord,
  validateFactRecord,
} from '../vault/contract.mjs';
import { scanPrivacyViolations } from '../vault/lint.mjs';
import {
  checkNoDuplicateJsonKeys,
  resolveAdapter,
  scanValueSafety,
} from './adapters.mjs';

const UTF8_FATAL_DECODER = new TextDecoder('utf-8', { fatal: true });
const UTF8_PRESERVE_BOM_DECODER = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

const URL_SCHEME_DOUBLE_SLASH_REGEX = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//;
const URL_FORBIDDEN_SINGLE_COLON_REGEX =
  /^(?:https?|file|ftp|ftps|data|ws|wss|s3|ssh|mailto|javascript):/i;

const PROVENANCE_TIER_SET = new Set(PROVENANCE_TIERS);

const FACT_ONLY_FIELDS = Object.freeze([
  'fact_id',
  'provenance_tier',
  'metric',
  'value',
  'currency',
  'accounting_basis',
  'period_end',
  'filed_at',
  'supersedes',
  'source',
]);

const CLAIM_ONLY_FIELDS = Object.freeze([
  'claim_id',
  'source_type',
  'recorded_at',
  'summary',
  'status',
  'source_url',
  'commentary',
]);

export function isForbiddenFixtureUrl(value) {
  if (typeof value !== 'string') return false;
  const trimmed = value.trim();
  return (
    URL_SCHEME_DOUBLE_SLASH_REGEX.test(trimmed) ||
    URL_FORBIDDEN_SINGLE_COLON_REGEX.test(trimmed)
  );
}

function hasPathTraversalSegments(rawPath) {
  if (typeof rawPath !== 'string') return true;
  const segments = rawPath.split(/[\\/]/);
  return segments.includes('..');
}

function failIngest(code, message, extra = {}) {
  const errPath = extra.path ?? '.';
  const errorsList =
    Array.isArray(extra.errors) && extra.errors.length > 0
      ? extra.errors.map((e) =>
          Object.freeze({
            code: e.code,
            path: e.path ?? '.',
            message: e.message,
          })
        )
      : [Object.freeze({ code, path: errPath, message })];

  return Object.freeze({
    ok: false,
    vaultRoot: extra.vaultRoot ?? null,
    code,
    path: errPath,
    message,
    errors: Object.freeze(errorsList),
  });
}

function readConfinedRawBuffer(realRoot, relSegments) {
  const resolved = resolveConfinedPath(realRoot, relSegments, {
    mustExist: true,
    expectType: 'file',
    allowLeafSymlink: false,
  });
  if (!resolved.ok) return resolved;

  let rawBuffer;
  try {
    rawBuffer = fs.readFileSync(resolved.fullPath);
  } catch (err) {
    return {
      ok: false,
      code: 'IO_READ_ERROR',
      path: resolved.relPath,
      message: `Cannot read "${resolved.relPath}" (${err?.code || 'ERR'}): ${err.message}`,
    };
  }

  if (rawBuffer.includes(0)) {
    return {
      ok: false,
      code: 'INVALID_UTF8',
      path: resolved.relPath,
      message: `${resolved.relPath}: File contains NUL bytes`,
    };
  }

  let text;
  try {
    text = UTF8_PRESERVE_BOM_DECODER.decode(rawBuffer);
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
    rawBuffer,
    text,
  };
}

function writeBufferAtomicConfined(realRoot, relSegments, buf, precomputedNonce) {
  let tmpPath = null;
  let relPath = Array.isArray(relSegments) ? relSegments.join('/') : '.';

  try {
    const target = resolveConfinedPath(realRoot, relSegments, {
      mustExist: false,
      expectType: 'file',
      allowLeafSymlink: false,
    });
    if (!target.ok) return target;
    relPath = target.relPath;

    const dir = path.dirname(target.fullPath);
    const base = path.basename(target.fullPath);
    const nonce =
      typeof precomputedNonce === 'string' && precomputedNonce.length > 0
        ? precomputedNonce
        : crypto.randomBytes(6).toString('hex');
    tmpPath = path.join(dir, `.${base}.${process.pid}.${nonce}.tmp`);

    fs.writeFileSync(tmpPath, buf, { flag: 'wx' });
    fs.renameSync(tmpPath, target.fullPath);
    tmpPath = null;

    return { ok: true, fullPath: target.fullPath, relPath: target.relPath };
  } catch (err) {
    if (tmpPath !== null) {
      try {
        fs.unlinkSync(tmpPath);
      } catch {
        // ignore cleanup error if tmp file was not created
      }
    }
    return {
      ok: false,
      code: 'IO_WRITE_ERROR',
      path: relPath,
      message: `Cannot write "${relPath}" (${err?.code || 'ERR'}): ${err?.message || String(err)}`,
    };
  }
}

function rollbackCommittedWrites(realRoot, writtenEntries, allErrors) {
  for (let i = writtenEntries.length - 1; i >= 0; i -= 1) {
    const prev = writtenEntries[i];
    const targetFullPath = path.join(realRoot, ...prev.relSegments);
    try {
      if (!prev.existed) {
        fs.unlinkSync(targetFullPath);
      } else {
        const st = fs.lstatSync(targetFullPath);
        if (st.isFile() && !st.isSymbolicLink() && st.size >= prev.origBuffer.length) {
          fs.truncateSync(targetFullPath, prev.origBuffer.length);
        } else {
          fs.writeFileSync(targetFullPath, prev.origBuffer);
        }
      }
    } catch (rollbackErr) {
      allErrors.push({
        code: 'ROLLBACK_FAILED',
        path: prev.relPath,
        message: `Failed to roll back "${prev.relPath}" (${rollbackErr?.code || 'ERR'}): ${rollbackErr?.message || String(rollbackErr)}`,
      });
    }
  }
}

function checkNoSymlinkChain(baseDir, segments, displayPath) {
  let current = baseDir;
  for (let i = 0; i < segments.length; i += 1) {
    const seg = segments[i];
    const isLeaf = i === segments.length - 1;
    current = path.join(current, seg);
    let lst;
    try {
      lst = fs.lstatSync(current);
    } catch (err) {
      if (err && err.code === 'ENOENT') {
        return {
          ok: false,
          code: 'FIXTURE_NOT_FOUND',
          path: displayPath,
          message: `Fixture file does not exist: ${displayPath}`,
        };
      }
      return {
        ok: false,
        code: 'IO_READ_ERROR',
        path: displayPath,
        message: `Cannot inspect fixture path "${displayPath}" (${err?.code || 'ERR'}): ${err.message}`,
      };
    }

    if (lst.isSymbolicLink()) {
      let code = 'SYMLINK_NOT_ALLOWED';
      try {
        fs.realpathSync(current);
      } catch (err) {
        if (err && err.code === 'ELOOP') code = 'SYMLINK_CYCLE';
        else code = 'BROKEN_SYMLINK';
      }
      return {
        ok: false,
        code,
        path: displayPath,
        message: `Symlink is not allowed in fixture path: ${displayPath}`,
      };
    }

    if (!isLeaf && !lst.isDirectory()) {
      return {
        ok: false,
        code: 'INVALID_FIXTURE_PATH',
        path: displayPath,
        message: `Fixture parent path is not a directory: ${displayPath}`,
      };
    }
    if (isLeaf && !lst.isFile()) {
      return {
        ok: false,
        code: 'INVALID_FILE_TYPE',
        path: displayPath,
        message: `Fixture path must be a regular file: ${displayPath}`,
      };
    }
  }
  return { ok: true, fullPath: current };
}

function resolveAndReadFixture(fixturePath) {
  if (typeof fixturePath !== 'string' || fixturePath.trim().length === 0) {
    return {
      ok: false,
      code: 'INVALID_FIXTURE_PATH',
      path: '.',
      message: 'Fixture path must be a non-empty local file path',
    };
  }
  if (fixturePath.includes('\0')) {
    return {
      ok: false,
      code: 'NUL_BYTE_NOT_ALLOWED',
      path: '.',
      message: 'Fixture path must not contain NUL bytes',
    };
  }
  if (isForbiddenFixtureUrl(fixturePath)) {
    return {
      ok: false,
      code: 'URL_FIXTURE_NOT_ALLOWED',
      path: fixturePath,
      message: `Offline ingest rejects URL fixture "${fixturePath}"; provide a local file path only`,
    };
  }
  if (hasPathTraversalSegments(fixturePath)) {
    return {
      ok: false,
      code: 'PATH_TRAVERSAL_NOT_ALLOWED',
      path: fixturePath,
      message: `Fixture path must not contain ".." traversal segments: "${fixturePath}"`,
    };
  }

  let checkResult;
  if (!path.isAbsolute(fixturePath)) {
    let realCwd;
    try {
      realCwd = fs.realpathSync(process.cwd());
    } catch (err) {
      return {
        ok: false,
        code: 'IO_READ_ERROR',
        path: fixturePath,
        message: `Cannot resolve working directory: ${err.message}`,
      };
    }
    const segments = fixturePath
      .split(/[\\/]/)
      .filter((seg) => seg.length > 0 && seg !== '.');
    if (segments.length === 0) {
      return {
        ok: false,
        code: 'INVALID_FIXTURE_PATH',
        path: fixturePath,
        message: `Fixture path must point to a regular file: "${fixturePath}"`,
      };
    }
    checkResult = checkNoSymlinkChain(realCwd, segments, fixturePath);
  } else {
    const normalized = path.normalize(fixturePath);
    let baseDir = path.parse(normalized).root;
    let remainder = normalized.slice(baseDir.length);

    // Allow OS-level system symlink prefix for os.tmpdir() (e.g. macOS /var -> /private/var)
    // while strictly rejecting any user-created symlink directories or leaf symlinks below it.
    const rawTmp = path.resolve(os.tmpdir());
    let realTmp = rawTmp;
    try {
      realTmp = fs.realpathSync(rawTmp);
    } catch {
      realTmp = rawTmp;
    }

    if (normalized.startsWith(rawTmp + path.sep)) {
      baseDir = realTmp;
      remainder = normalized.slice(rawTmp.length + 1);
    } else if (process.platform === 'darwin' && normalized.startsWith('/tmp/')) {
      baseDir = '/private/tmp';
      remainder = normalized.slice('/tmp/'.length);
    } else if (process.platform === 'darwin' && normalized.startsWith('/var/')) {
      baseDir = '/private/var';
      remainder = normalized.slice('/var/'.length);
    }

    const segments = remainder.split(path.sep).filter((seg) => seg.length > 0);
    if (segments.length === 0) {
      return {
        ok: false,
        code: 'INVALID_FIXTURE_PATH',
        path: fixturePath,
        message: `Fixture path must point to a regular file: "${fixturePath}"`,
      };
    }
    checkResult = checkNoSymlinkChain(baseDir, segments, fixturePath);
  }

  if (!checkResult.ok) {
    return checkResult;
  }

  let buf;
  try {
    buf = fs.readFileSync(checkResult.fullPath);
  } catch (err) {
    return {
      ok: false,
      code: 'IO_READ_ERROR',
      path: fixturePath,
      message: `Cannot read fixture "${fixturePath}" (${err?.code || 'ERR'}): ${err.message}`,
    };
  }

  if (buf.includes(0)) {
    return {
      ok: false,
      code: 'NUL_BYTE_NOT_ALLOWED',
      path: fixturePath,
      message: `Fixture file contains forbidden raw 0x00 NUL bytes: ${fixturePath}`,
    };
  }

  let rawText;
  try {
    rawText = UTF8_FATAL_DECODER.decode(buf);
  } catch {
    return {
      ok: false,
      code: 'INVALID_UTF8',
      path: fixturePath,
      message: `Fixture file contains invalid UTF-8 byte sequence: ${fixturePath}`,
    };
  }

  return {
    ok: true,
    fullPath: checkResult.fullPath,
    displayPath: fixturePath,
    rawText,
  };
}

function hasAnyOwnField(obj, fields) {
  for (const field of fields) {
    if (Object.hasOwn(obj, field)) return field;
  }
  return null;
}

function validateStrictFact(record, recordPath) {
  if (!isPlainObject(record)) {
    return {
      ok: false,
      code: 'INVALID_FACT_SCHEMA',
      path: recordPath,
      message: `${recordPath}: Fact record must be a plain JSON object`,
    };
  }

  const mixedClaimField = hasAnyOwnField(record, CLAIM_ONLY_FIELDS);
  if (mixedClaimField !== null) {
    return {
      ok: false,
      code: 'MIXED_FACT_CLAIM_RECORD',
      path: recordPath,
      message: `${recordPath}: Fact record must not contain claim/commentary field "${mixedClaimField}"`,
    };
  }

  if (typeof record.value === 'number') {
    return {
      ok: false,
      code: 'NUMBER_NOT_ALLOWED',
      path: `${recordPath}.value`,
      message: `${recordPath}.value must be an exact decimal string, not a JavaScript Number`,
    };
  }

  const factErrs = validateFactRecord(record);
  if (factErrs.length > 0) {
    return {
      ok: false,
      code: factErrs[0].code,
      path: recordPath,
      message: `${recordPath}: ${factErrs[0].message}`,
    };
  }

  const parsedDecimal = tryDecimal(() => parseDecimal(record.value));
  if (!parsedDecimal.ok) {
    return {
      ok: false,
      code: parsedDecimal.code || 'INVALID_DECIMAL',
      path: `${recordPath}.value`,
      message: `${recordPath}.value failed exact decimal parsing: ${parsedDecimal.message}`,
    };
  }

  return { ok: true };
}

function validateStrictClaim(record, recordPath) {
  if (!isPlainObject(record)) {
    return {
      ok: false,
      code: 'INVALID_CLAIM_SCHEMA',
      path: recordPath,
      message: `${recordPath}: Claim record must be a plain JSON object`,
    };
  }

  const mixedFactField = hasAnyOwnField(record, FACT_ONLY_FIELDS);
  if (mixedFactField !== null) {
    return {
      ok: false,
      code: 'MIXED_FACT_CLAIM_RECORD',
      path: recordPath,
      message: `${recordPath}: Quarantined claim record must not contain primary fact field "${mixedFactField}"`,
    };
  }

  const claimErrs = validateClaimRecord(record);
  if (claimErrs.length > 0) {
    return {
      ok: false,
      code: claimErrs[0].code,
      path: recordPath,
      message: `${recordPath}: ${claimErrs[0].message}`,
    };
  }

  if (PROVENANCE_TIER_SET.has(record.source_type)) {
    return {
      ok: false,
      code: 'INVALID_CLAIM_SOURCE_TYPE',
      path: `${recordPath}.source_type`,
      message: `${recordPath}: Quarantined claim source_type must not be a primary provenance tier ("${record.source_type}")`,
    };
  }

  return { ok: true };
}

function classifyAndValidateBatch(adapterOutput) {
  if (!isPlainObject(adapterOutput)) {
    return {
      ok: false,
      code: 'INVALID_ADAPTER_OUTPUT',
      path: 'adapter',
      message: 'Ingest adapter must return a plain object containing facts, claims, and/or records',
    };
  }

  const hasFacts = Object.hasOwn(adapterOutput, 'facts') && adapterOutput.facts !== undefined;
  const hasClaims = Object.hasOwn(adapterOutput, 'claims') && adapterOutput.claims !== undefined;
  const hasRecords = Object.hasOwn(adapterOutput, 'records') && adapterOutput.records !== undefined;

  if (!hasFacts && !hasClaims && !hasRecords) {
    return {
      ok: false,
      code: 'INVALID_ADAPTER_OUTPUT',
      path: 'adapter',
      message: 'Ingest adapter output must include at least one of: facts, claims, or records',
    };
  }

  if (hasFacts && !Array.isArray(adapterOutput.facts)) {
    return {
      ok: false,
      code: 'INVALID_ADAPTER_OUTPUT',
      path: 'adapter.facts',
      message: 'Adapter output "facts" must be an array',
    };
  }
  if (hasClaims && !Array.isArray(adapterOutput.claims)) {
    return {
      ok: false,
      code: 'INVALID_ADAPTER_OUTPUT',
      path: 'adapter.claims',
      message: 'Adapter output "claims" must be an array',
    };
  }
  if (hasRecords && !Array.isArray(adapterOutput.records)) {
    return {
      ok: false,
      code: 'INVALID_ADAPTER_OUTPUT',
      path: 'adapter.records',
      message: 'Adapter output "records" must be an array',
    };
  }

  const incomingFacts = [];
  const incomingClaims = [];

  const factsList = hasFacts ? adapterOutput.facts : [];
  for (let i = 0; i < factsList.length; i += 1) {
    const rec = factsList[i];
    const recPath = `facts[${i}]`;
    const valid = validateStrictFact(rec, recPath);
    if (!valid.ok) return valid;
    incomingFacts.push({ record: rec, sourcePath: recPath });
  }

  const claimsList = hasClaims ? adapterOutput.claims : [];
  for (let i = 0; i < claimsList.length; i += 1) {
    const rec = claimsList[i];
    const recPath = `claims[${i}]`;
    const valid = validateStrictClaim(rec, recPath);
    if (!valid.ok) return valid;
    incomingClaims.push({ record: rec, sourcePath: recPath });
  }

  const recordsList = hasRecords ? adapterOutput.records : [];
  for (let i = 0; i < recordsList.length; i += 1) {
    const rec = recordsList[i];
    const recPath = `records[${i}]`;
    if (!isPlainObject(rec)) {
      return {
        ok: false,
        code: 'INVALID_RECORD_SCHEMA',
        path: recPath,
        message: `${recPath}: Record must be a plain JSON object`,
      };
    }

    const factField = hasAnyOwnField(rec, FACT_ONLY_FIELDS);
    const claimField = hasAnyOwnField(rec, CLAIM_ONLY_FIELDS);

    if (factField !== null && claimField !== null) {
      return {
        ok: false,
        code: 'MIXED_FACT_CLAIM_RECORD',
        path: recPath,
        message: `${recPath}: Ambiguous mixed record combines fact field "${factField}" and claim field "${claimField}"`,
      };
    }

    if (Object.hasOwn(rec, 'fact_id') || factField !== null) {
      const valid = validateStrictFact(rec, recPath);
      if (!valid.ok) return valid;
      incomingFacts.push({ record: rec, sourcePath: recPath });
      continue;
    }

    if (Object.hasOwn(rec, 'claim_id') || claimField !== null) {
      const valid = validateStrictClaim(rec, recPath);
      if (!valid.ok) return valid;
      incomingClaims.push({ record: rec, sourcePath: recPath });
      continue;
    }

    return {
      ok: false,
      code: 'AMBIGUOUS_RECORD',
      path: recPath,
      message: `${recPath}: Record is neither a valid World Fact (fact_id) nor a valid Disputed Claim (claim_id)`,
    };
  }

  return { ok: true, incomingFacts, incomingClaims };
}

function loadExistingJsonlLedger(realRoot, subdirSegments, kind) {
  const dirCheck = resolveConfinedPath(realRoot, subdirSegments, {
    mustExist: true,
    expectType: 'dir',
    allowLeafSymlink: false,
  });
  if (!dirCheck.ok) {
    return {
      ok: false,
      code: dirCheck.code === 'ENOENT' ? 'MISSING_REQUIRED_DIR' : dirCheck.code,
      path: dirCheck.path,
      message: dirCheck.message,
    };
  }

  let names;
  try {
    names = fs.readdirSync(dirCheck.fullPath);
  } catch (err) {
    return {
      ok: false,
      code: 'IO_READ_ERROR',
      path: subdirSegments.join('/'),
      message: `Cannot read ${subdirSegments.join('/')}/ (${err?.code || 'ERR'}): ${err.message}`,
    };
  }
  names.sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  const byEntity = new Map();
  const byIdGlobal = new Map();

  for (const name of names) {
    const relSegments = [...subdirSegments, name];
    const relPath = relSegments.join('/');
    if (!isSafeFilename(name) || !name.endsWith('.jsonl')) {
      return {
        ok: false,
        code: 'INVALID_ENTITY_FILENAME',
        path: relPath,
        message: `${subdirSegments.join('/')}/ must contain only <entity-id>.jsonl files (found "${name}")`,
      };
    }

    const entityId = name.slice(0, -6);
    if (!isValidEntityId(entityId)) {
      return {
        ok: false,
        code: 'INVALID_ENTITY_FILENAME',
        path: relPath,
        message: `Invalid entity filename "${name}" in ${subdirSegments.join('/')}/`,
      };
    }

    const readRes = readConfinedRawBuffer(realRoot, relSegments);
    if (!readRes.ok) {
      return readRes;
    }

    const parseText = readRes.text.startsWith('\uFEFF') ? readRes.text.slice(1) : readRes.text;
    const parsed = parseJsonlStrict(relPath, parseText);
    if (!parsed.ok) {
      return parsed;
    }

    const records = [];
    for (const { lineNum, record } of parsed.entries) {
      const linePath = `${relPath}:${lineNum}`;
      const safety = scanValueSafety(record, linePath);
      if (!safety.ok) return safety;

      if (kind === 'fact') {
        const errs = validateFactRecord(record, entityId);
        if (errs.length > 0) {
          return {
            ok: false,
            code: errs[0].code,
            path: linePath,
            message: `${linePath}: ${errs[0].message}`,
          };
        }
        const id = record.fact_id;
        if (byIdGlobal.has(id)) {
          return {
            ok: false,
            code: 'DUPLICATE_FACT_ID',
            path: linePath,
            message: `Existing vault contains duplicate fact_id "${id}"`,
          };
        }
        byIdGlobal.set(id, {
          entityId,
          record,
          canonical: canonicalJson(record),
          relPath: linePath,
        });
      } else {
        const errs = validateClaimRecord(record, entityId);
        if (errs.length > 0) {
          return {
            ok: false,
            code: errs[0].code,
            path: linePath,
            message: `${linePath}: ${errs[0].message}`,
          };
        }
        const id = record.claim_id;
        if (byIdGlobal.has(id)) {
          return {
            ok: false,
            code: 'DUPLICATE_CLAIM_ID',
            path: linePath,
            message: `Existing vault contains duplicate claim_id "${id}"`,
          };
        }
        byIdGlobal.set(id, {
          entityId,
          record,
          canonical: canonicalJson(record),
          relPath: linePath,
        });
      }
      records.push(record);
    }

    if (kind === 'fact') {
      const resolved = resolveActiveFacts(records, entityId);
      if (!resolved.ok) {
        return {
          ok: false,
          code: resolved.code,
          path: relPath,
          message: `Existing facts ledger ${relPath} is invalid: ${resolved.message}`,
        };
      }
    }

    byEntity.set(entityId, {
      relPath,
      relSegments,
      fullPath: readRes.fullPath,
      origBuffer: readRes.rawBuffer,
      existed: true,
      records,
    });
  }

  return {
    ok: true,
    dirFullPath: dirCheck.fullPath,
    byEntity,
    byIdGlobal,
  };
}

function verifyTargetEntityExists(realRoot, entityId) {
  if (!isValidEntityId(entityId)) {
    return {
      ok: false,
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
  if (!readRes.ok) return readRes;
  if (!readRes.exists) {
    return {
      ok: false,
      code: 'UNKNOWN_ENTITY',
      path: relPath,
      message: `Entity "${entityId}" does not exist in world/entities/ (create ${relPath} before ingesting)`,
    };
  }

  let parsed;
  try {
    parsed = JSON.parse(readRes.text);
  } catch (err) {
    return {
      ok: false,
      code: 'MALFORMED_JSON',
      path: relPath,
      message: `Malformed JSON in ${relPath}: ${err.message}`,
    };
  }

  const safety = scanValueSafety(parsed, relPath);
  if (!safety.ok) return safety;

  const errs = validateEntityRecord(parsed, entityId);
  if (errs.length > 0) {
    return {
      ok: false,
      code: errs[0].code,
      path: relPath,
      message: `${relPath}: ${errs[0].message}`,
    };
  }

  return { ok: true, entity: parsed };
}

function checkDirectoryWritable(dirPath, relPath) {
  try {
    fs.accessSync(dirPath, fs.constants.R_OK | fs.constants.W_OK | fs.constants.X_OK);
  } catch (err) {
    return {
      ok: false,
      code: 'IO_WRITE_ERROR',
      path: relPath,
      message: `Directory "${relPath}" is not writable (${err?.code || 'ERR'}): ${err.message}`,
    };
  }
  return { ok: true };
}

function checkExistingFileWritable(fullPath, relPath) {
  try {
    fs.accessSync(fullPath, fs.constants.R_OK | fs.constants.W_OK);
  } catch (err) {
    return {
      ok: false,
      code: 'IO_WRITE_ERROR',
      path: relPath,
      message: `Target file "${relPath}" is not writable (${err?.code || 'ERR'}): ${err.message}`,
    };
  }
  return { ok: true };
}

function scanRecordPrivacy(record, sourcePath) {
  const serialized = JSON.stringify(record);
  const jsonErrs = scanPrivacyViolations(serialized, sourcePath);
  if (jsonErrs.length > 0) return jsonErrs[0];

  const stack = [{ value: record, path: sourcePath }];
  while (stack.length > 0) {
    const { value, path: fieldPath } = stack.pop();
    if (typeof value === 'string') {
      const strErrs = scanPrivacyViolations(value, fieldPath);
      if (strErrs.length > 0) return strErrs[0];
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
        const k = keys[i];
        stack.push({ value: value[k], path: `${fieldPath}.${k}` });
      }
    }
  }
  return null;
}

function serializeAndVerifyRecord(record, kind, targetPath) {
  let line;
  try {
    line = JSON.stringify(record);
  } catch (err) {
    return {
      ok: false,
      code: 'SERIALIZATION_ROUNDTRIP_MISMATCH',
      path: targetPath,
      message: `Failed to serialize ${kind} record: ${err?.message || String(err)}`,
    };
  }

  if (typeof line !== 'string' || line.length === 0 || /[\r\n\0]/.test(line)) {
    return {
      ok: false,
      code: 'SERIALIZATION_ROUNDTRIP_MISMATCH',
      path: targetPath,
      message: `Serialized ${kind} JSONL line is invalid or contains forbidden line/NUL characters`,
    };
  }

  const dupCheck = checkNoDuplicateJsonKeys(line, targetPath);
  if (!dupCheck.ok) {
    return {
      ok: false,
      code: dupCheck.code,
      path: targetPath,
      message: dupCheck.message,
    };
  }

  let reparsed;
  try {
    reparsed = JSON.parse(line);
  } catch (err) {
    return {
      ok: false,
      code: 'SERIALIZATION_ROUNDTRIP_MISMATCH',
      path: targetPath,
      message: `Serialized ${kind} JSONL line failed round-trip JSON.parse: ${err.message}`,
    };
  }

  const safety = scanValueSafety(reparsed, targetPath);
  if (!safety.ok) return safety;

  const contractCheck =
    kind === 'fact'
      ? validateStrictFact(reparsed, targetPath)
      : validateStrictClaim(reparsed, targetPath);
  if (!contractCheck.ok) return contractCheck;

  if (canonicalJson(reparsed) !== canonicalJson(record)) {
    return {
      ok: false,
      code: 'SERIALIZATION_ROUNDTRIP_MISMATCH',
      path: targetPath,
      message: `Serialized ${kind} record did not round-trip identically to canonical input`,
    };
  }

  return { ok: true, line };
}

function buildAppendedBuffer(origBuffer, serializedLines) {
  const isBomOnly =
    origBuffer.length === 3 &&
    origBuffer[0] === 0xef &&
    origBuffer[1] === 0xbb &&
    origBuffer[2] === 0xbf;
  const needsLeadingNewline =
    origBuffer.length > 0 && !isBomOnly && origBuffer[origBuffer.length - 1] !== 0x0a;
  const sepBuf = needsLeadingNewline ? Buffer.from('\n', 'utf8') : Buffer.alloc(0);
  const appendedBuf = Buffer.from(`${serializedLines.join('\n')}\n`, 'utf8');
  return Buffer.concat([origBuffer, sepBuf, appendedBuf]);
}

function ingestVaultImpl(vaultDir, options = {}) {
  if (options === null || typeof options !== 'object' || Array.isArray(options)) {
    return failIngest('INVALID_OPTIONS', 'ingestVault options must be a plain object');
  }

  const { fixturePath, adapter: adapterOption } = options;

  // 1. Validate vault root and required world/* directories (no symlinks).
  const rootRes = resolveVaultRoot(vaultDir);
  if (!rootRes.ok) {
    return failIngest(rootRes.code, rootRes.message, { path: rootRes.path });
  }
  const realRoot = rootRes.vaultRoot;

  for (const relSegments of [
    ['world'],
    ['world', 'entities'],
    ['world', 'facts'],
    ['world', 'claims'],
  ]) {
    const dirCheck = resolveConfinedPath(realRoot, relSegments, {
      mustExist: true,
      expectType: 'dir',
      allowLeafSymlink: false,
    });
    if (!dirCheck.ok) {
      return failIngest(
        dirCheck.code === 'ENOENT' ? 'MISSING_REQUIRED_DIR' : dirCheck.code,
        dirCheck.message,
        { vaultRoot: realRoot, path: dirCheck.path }
      );
    }
  }

  // 2. Resolve offline adapter.
  const adapterRes = resolveAdapter(adapterOption);
  if (!adapterRes.ok) {
    return failIngest(adapterRes.code, adapterRes.message, {
      vaultRoot: realRoot,
      path: '.',
    });
  }
  const activeAdapter = adapterRes.adapter;

  // 3. Validate & read local fixture through URL, traversal, symlink, UTF-8, and NUL fences.
  const fixtureRes = resolveAndReadFixture(fixturePath);
  if (!fixtureRes.ok) {
    return failIngest(fixtureRes.code, fixtureRes.message, {
      vaultRoot: realRoot,
      path: fixtureRes.path,
    });
  }

  // 4. Privacy & secret scan on raw fixture text BEFORE parsing.
  const rawPrivacyErrors = scanPrivacyViolations(fixtureRes.rawText, fixtureRes.displayPath);
  if (rawPrivacyErrors.length > 0) {
    return failIngest(rawPrivacyErrors[0].code, rawPrivacyErrors[0].message, {
      vaultRoot: realRoot,
      path: fixtureRes.displayPath,
    });
  }

  // 5. Execute offline adapter synchronously.
  let rawOutput;
  try {
    rawOutput = activeAdapter.parse(
      fixtureRes.rawText,
      Object.freeze({
        fixturePath: fixtureRes.displayPath,
        adapterName: activeAdapter.name,
      })
    );
  } catch (err) {
    return failIngest(
      'ADAPTER_ERROR',
      `Adapter "${activeAdapter.name}" threw an error: ${err?.message || String(err)}`,
      { vaultRoot: realRoot, path: fixtureRes.displayPath }
    );
  }

  if (
    rawOutput !== null &&
    (typeof rawOutput === 'object' || typeof rawOutput === 'function') &&
    typeof rawOutput.then === 'function'
  ) {
    return failIngest(
      'ASYNC_ADAPTER_NOT_SUPPORTED',
      `Adapter "${activeAdapter.name}" returned a Promise; offline ingest adapters must be synchronous`,
      { vaultRoot: realRoot, path: fixtureRes.displayPath }
    );
  }

  if (isPlainObject(rawOutput) && rawOutput.ok === false) {
    return failIngest(
      typeof rawOutput.code === 'string' ? rawOutput.code : 'ADAPTER_ERROR',
      typeof rawOutput.message === 'string'
        ? rawOutput.message
        : `Adapter "${activeAdapter.name}" rejected fixture`,
      {
        vaultRoot: realRoot,
        path: typeof rawOutput.path === 'string' ? rawOutput.path : fixtureRes.displayPath,
      }
    );
  }

  // 6. Post-adapter structural safety scan (prototype pollution, escaped \u0000 NULs, cycles).
  const outputSafety = scanValueSafety(rawOutput, 'adapter_output');
  if (!outputSafety.ok) {
    return failIngest(outputSafety.code, outputSafety.message, {
      vaultRoot: realRoot,
      path: outputSafety.path,
    });
  }

  // 7. Strict quarantine classification, contract validation, and exact-decimal verification.
  const classified = classifyAndValidateBatch(rawOutput);
  if (!classified.ok) {
    return failIngest(classified.code, classified.message, {
      vaultRoot: realRoot,
      path: classified.path,
    });
  }

  const { incomingFacts, incomingClaims } = classified;

  // 8. Privacy & secret scan on every normalized record (protects custom adapters too).
  for (const { record, sourcePath } of incomingFacts) {
    const privacyErr = scanRecordPrivacy(record, sourcePath);
    if (privacyErr !== null) {
      return failIngest(privacyErr.code, privacyErr.message, {
        vaultRoot: realRoot,
        path: privacyErr.path || sourcePath,
      });
    }
  }
  for (const { record, sourcePath } of incomingClaims) {
    const privacyErr = scanRecordPrivacy(record, sourcePath);
    if (privacyErr !== null) {
      return failIngest(privacyErr.code, privacyErr.message, {
        vaultRoot: realRoot,
        path: privacyErr.path || sourcePath,
      });
    }
  }

  // 9. Verify every referenced entity exists and is valid in world/entities/<id>.json.
  const referencedEntities = new Set();
  for (const { record } of incomingFacts) referencedEntities.add(record.entity_id);
  for (const { record } of incomingClaims) referencedEntities.add(record.entity_id);

  for (const entityId of [...referencedEntities].sort()) {
    const entityCheck = verifyTargetEntityExists(realRoot, entityId);
    if (!entityCheck.ok) {
      return failIngest(entityCheck.code, entityCheck.message, {
        vaultRoot: realRoot,
        path: entityCheck.path,
      });
    }
  }

  // 10. Preflight-load existing world/facts/*.jsonl and world/claims/*.jsonl ledgers.
  const existingFactsLedger = loadExistingJsonlLedger(realRoot, ['world', 'facts'], 'fact');
  if (!existingFactsLedger.ok) {
    return failIngest(existingFactsLedger.code, existingFactsLedger.message, {
      vaultRoot: realRoot,
      path: existingFactsLedger.path,
    });
  }

  const existingClaimsLedger = loadExistingJsonlLedger(realRoot, ['world', 'claims'], 'claim');
  if (!existingClaimsLedger.ok) {
    return failIngest(existingClaimsLedger.code, existingClaimsLedger.message, {
      vaultRoot: realRoot,
      path: existingClaimsLedger.path,
    });
  }

  // 11. Deduplication & conflict detection (against BOTH existing vault AND earlier batch records).
  const knownFactsById = new Map(existingFactsLedger.byIdGlobal);
  const newFactsByEntity = new Map();
  const ingestedFactIds = [];
  const skippedFactIds = [];

  for (const { record, sourcePath } of incomingFacts) {
    const id = record.fact_id;
    const canon = canonicalJson(record);
    const existing = knownFactsById.get(id);

    if (existing !== undefined) {
      if (existing.canonical === canon) {
        skippedFactIds.push(id);
        continue;
      }
      return failIngest(
        'CONFLICTING_FACT_ID',
        `Conflicting content for fact_id "${id}" (conflicts with ${existing.relPath})`,
        { vaultRoot: realRoot, path: sourcePath }
      );
    }

    knownFactsById.set(id, {
      entityId: record.entity_id,
      record,
      canonical: canon,
      relPath: sourcePath,
    });
    const list = newFactsByEntity.get(record.entity_id) || [];
    list.push(record);
    newFactsByEntity.set(record.entity_id, list);
    ingestedFactIds.push(id);
  }

  const knownClaimsById = new Map(existingClaimsLedger.byIdGlobal);
  const newClaimsByEntity = new Map();
  const quarantinedClaimIds = [];
  const skippedClaimIds = [];

  for (const { record, sourcePath } of incomingClaims) {
    const id = record.claim_id;
    const canon = canonicalJson(record);
    const existing = knownClaimsById.get(id);

    if (existing !== undefined) {
      if (existing.canonical === canon) {
        skippedClaimIds.push(id);
        continue;
      }
      return failIngest(
        'CONFLICTING_CLAIM_ID',
        `Conflicting content for claim_id "${id}" (conflicts with ${existing.relPath})`,
        { vaultRoot: realRoot, path: sourcePath }
      );
    }

    knownClaimsById.set(id, {
      entityId: record.entity_id,
      record,
      canonical: canon,
      relPath: sourcePath,
    });
    const list = newClaimsByEntity.get(record.entity_id) || [];
    list.push(record);
    newClaimsByEntity.set(record.entity_id, list);
    quarantinedClaimIds.push(id);
  }

  // 12. Validate supersedes DAG on combined existing + incoming facts per entity.
  for (const [entityId, newRecords] of [...newFactsByEntity.entries()].sort((a, b) =>
    a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0
  )) {
    for (const rec of newRecords) {
      if (rec.supersedes === undefined || rec.supersedes === null) continue;
      const globalTarget = knownFactsById.get(rec.supersedes);
      if (globalTarget && globalTarget.entityId !== entityId) {
        return failIngest(
          'SUPERSEDES_ENTITY_MISMATCH',
          `Fact "${rec.fact_id}" (entity "${entityId}") cannot supersede "${rec.supersedes}" belonging to entity "${globalTarget.entityId}"`,
          { vaultRoot: realRoot, path: `world/facts/${entityId}.jsonl` }
        );
      }
    }

    const existingEntry = existingFactsLedger.byEntity.get(entityId);
    const existingRecords = existingEntry ? existingEntry.records : [];
    const combined = [...existingRecords, ...newRecords];
    const resolved = resolveActiveFacts(combined, entityId);
    if (!resolved.ok) {
      return failIngest(resolved.code, resolved.message, {
        vaultRoot: realRoot,
        path: `world/facts/${entityId}.jsonl`,
      });
    }
  }

  // 13. Build atomic write plan and preflight-check writability BEFORE touching disk.
  const writePlan = [];

  if (newFactsByEntity.size > 0) {
    const dirWritable = checkDirectoryWritable(existingFactsLedger.dirFullPath, 'world/facts');
    if (!dirWritable.ok) {
      return failIngest(dirWritable.code, dirWritable.message, {
        vaultRoot: realRoot,
        path: dirWritable.path,
      });
    }
  }

  if (newClaimsByEntity.size > 0) {
    const dirWritable = checkDirectoryWritable(existingClaimsLedger.dirFullPath, 'world/claims');
    if (!dirWritable.ok) {
      return failIngest(dirWritable.code, dirWritable.message, {
        vaultRoot: realRoot,
        path: dirWritable.path,
      });
    }
  }

  for (const [entityId, records] of [...newFactsByEntity.entries()].sort((a, b) =>
    a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0
  )) {
    const relSegments = ['world', 'facts', `${entityId}.jsonl`];
    const relPath = relSegments.join('/');
    const existingEntry = existingFactsLedger.byEntity.get(entityId);
    if (existingEntry) {
      const writable = checkExistingFileWritable(existingEntry.fullPath, relPath);
      if (!writable.ok) {
        return failIngest(writable.code, writable.message, {
          vaultRoot: realRoot,
          path: writable.path,
        });
      }
    }
    const serializedLines = [];
    for (let i = 0; i < records.length; i += 1) {
      const verified = serializeAndVerifyRecord(records[i], 'fact', `${relPath}#new[${i}]`);
      if (!verified.ok) {
        return failIngest(verified.code, verified.message, {
          vaultRoot: realRoot,
          path: verified.path,
        });
      }
      serializedLines.push(verified.line);
    }
    const origBuffer = existingEntry ? existingEntry.origBuffer : Buffer.alloc(0);
    writePlan.push({
      relSegments,
      relPath,
      existed: Boolean(existingEntry),
      origBuffer,
      nextBuffer: buildAppendedBuffer(origBuffer, serializedLines),
    });
  }

  for (const [entityId, records] of [...newClaimsByEntity.entries()].sort((a, b) =>
    a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0
  )) {
    const relSegments = ['world', 'claims', `${entityId}.jsonl`];
    const relPath = relSegments.join('/');
    const existingEntry = existingClaimsLedger.byEntity.get(entityId);
    if (existingEntry) {
      const writable = checkExistingFileWritable(existingEntry.fullPath, relPath);
      if (!writable.ok) {
        return failIngest(writable.code, writable.message, {
          vaultRoot: realRoot,
          path: writable.path,
        });
      }
    }
    const serializedLines = [];
    for (let i = 0; i < records.length; i += 1) {
      const verified = serializeAndVerifyRecord(records[i], 'claim', `${relPath}#new[${i}]`);
      if (!verified.ok) {
        return failIngest(verified.code, verified.message, {
          vaultRoot: realRoot,
          path: verified.path,
        });
      }
      serializedLines.push(verified.line);
    }
    const origBuffer = existingEntry ? existingEntry.origBuffer : Buffer.alloc(0);
    writePlan.push({
      relSegments,
      relPath,
      existed: Boolean(existingEntry),
      origBuffer,
      nextBuffer: buildAppendedBuffer(origBuffer, serializedLines),
    });
  }

  writePlan.sort((a, b) => (a.relPath < b.relPath ? -1 : a.relPath > b.relPath ? 1 : 0));

  // Precompute all temp nonces for the entire batch BEFORE touching any file on disk.
  try {
    for (const entry of writePlan) {
      entry.nonce = crypto.randomBytes(6).toString('hex');
    }
  } catch (err) {
    return failIngest(
      'IO_WRITE_ERROR',
      `Failed to prepare atomic write nonce (${err?.code || 'ERR'}): ${err?.message || String(err)}`,
      { vaultRoot: realRoot, path: '.' }
    );
  }

  // 14. Execute atomic writes with ENOSPC-safe rollback (truncateSync / unlinkSync) and
  //     explicit ROLLBACK_FAILED reporting if any restore fails.
  const writtenEntries = [];
  let currentEntryPath = '.';
  try {
    for (const entry of writePlan) {
      currentEntryPath = entry.relPath;
      const writeRes = writeBufferAtomicConfined(
        realRoot,
        entry.relSegments,
        entry.nextBuffer,
        entry.nonce
      );
      if (!writeRes.ok) {
        const allErrors = [
          {
            code: writeRes.code,
            path: writeRes.path || entry.relPath,
            message: writeRes.message,
          },
        ];
        rollbackCommittedWrites(realRoot, writtenEntries, allErrors);
        return failIngest(writeRes.code, writeRes.message, {
          vaultRoot: realRoot,
          path: writeRes.path || entry.relPath,
          errors: allErrors,
        });
      }
      writtenEntries.push(entry);
    }
  } catch (err) {
    const primaryMessage = `Unexpected commit failure at "${currentEntryPath}" (${err?.code || 'ERR'}): ${err?.message || String(err)}`;
    const allErrors = [
      {
        code: 'IO_WRITE_ERROR',
        path: currentEntryPath,
        message: primaryMessage,
      },
    ];
    rollbackCommittedWrites(realRoot, writtenEntries, allErrors);
    return failIngest('IO_WRITE_ERROR', primaryMessage, {
      vaultRoot: realRoot,
      path: currentEntryPath,
      errors: allErrors,
    });
  }

  const filesWritten = writePlan.map((w) => w.relPath);

  return Object.freeze({
    ok: true,
    vaultRoot: realRoot,
    adapter: activeAdapter.name,
    fixture_path: fixtureRes.displayPath,
    summary: Object.freeze({
      facts_ingested: ingestedFactIds.length,
      facts_skipped: skippedFactIds.length,
      claims_quarantined: quarantinedClaimIds.length,
      claims_skipped: skippedClaimIds.length,
      files_written: filesWritten.length,
    }),
    files_written: Object.freeze(filesWritten),
    ingested_fact_ids: Object.freeze(ingestedFactIds),
    skipped_fact_ids: Object.freeze(skippedFactIds),
    quarantined_claim_ids: Object.freeze(quarantinedClaimIds),
    skipped_claim_ids: Object.freeze(skippedClaimIds),
  });
}

/**
 * Deterministically ingests offline primary-source Facts into `world/facts/<entity_id>.jsonl`
 * and quarantines Disputed Claims into `world/claims/<entity_id>.jsonl` using a pluggable
 * offline adapter seam. Strictly atomic and fail-closed: zero files are written if any check fails.
 */
export function ingestVault(vaultDir, options = {}) {
  try {
    return ingestVaultImpl(vaultDir, options);
  } catch (err) {
    return failIngest(
      'UNEXPECTED_ERROR',
      err?.message || String(err),
      { path: '.' }
    );
  }
}
