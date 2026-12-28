import crypto from 'node:crypto';

export const MAX_CANONICAL_DEPTH = 64;
export const MUTABLE_CHECK_FIELDS = Object.freeze(['status']);

const MUTABLE_CHECK_FIELD_SET = new Set(MUTABLE_CHECK_FIELDS);

function isStrictPlainObject(value) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function compareCodeUnit(a, b) {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

function serializeCanonical(value, seen, depth) {
  if (depth > MAX_CANONICAL_DEPTH) {
    throw new TypeError(
      `canonicalJson: maximum nesting depth (${MAX_CANONICAL_DEPTH}) exceeded`
    );
  }

  if (value === null) {
    return 'null';
  }

  const valueType = typeof value;
  if (valueType === 'boolean') {
    return value ? 'true' : 'false';
  }
  if (valueType === 'string') {
    return JSON.stringify(value);
  }
  if (valueType === 'number') {
    if (!Number.isFinite(value)) {
      throw new TypeError(
        `canonicalJson: non-finite Number (${String(value)}) is not supported`
      );
    }
    return Object.is(value, -0) ? '0' : JSON.stringify(value);
  }
  if (valueType !== 'object') {
    throw new TypeError(
      `canonicalJson: unsupported value type "${valueType}"`
    );
  }

  if (Array.isArray(value)) {
    if (seen.has(value)) {
      throw new TypeError('canonicalJson: circular reference detected');
    }
    seen.add(value);
    try {
      const parts = new Array(value.length);
      for (let i = 0; i < value.length; i += 1) {
        if (!Object.hasOwn(value, i)) {
          throw new TypeError(
            `canonicalJson: sparse array hole at index ${i} is not supported`
          );
        }
        parts[i] = serializeCanonical(value[i], seen, depth + 1);
      }
      return `[${parts.join(',')}]`;
    } finally {
      seen.delete(value);
    }
  }

  if (!isStrictPlainObject(value)) {
    const tag = Object.prototype.toString.call(value);
    throw new TypeError(
      `canonicalJson: unsupported non-plain object (${tag})`
    );
  }

  if (seen.has(value)) {
    throw new TypeError('canonicalJson: circular reference detected');
  }
  seen.add(value);
  try {
    const keys = Object.keys(value).sort(compareCodeUnit);
    const parts = new Array(keys.length);
    for (let i = 0; i < keys.length; i += 1) {
      const key = keys[i];
      const encodedKey = JSON.stringify(key);
      const encodedVal = serializeCanonical(value[key], seen, depth + 1);
      parts[i] = `${encodedKey}:${encodedVal}`;
    }
    return `{${parts.join(',')}}`;
  } finally {
    seen.delete(value);
  }
}

export function canonicalJson(value) {
  return serializeCanonical(value, new Set(), 0);
}

/**
 * Extracts all semantic fields of a check specification by excluding mutable
 * lifecycle fields (currently `status`) so activating/pausing/retiring a check
 * preserves its canonical SHA-256 `spec_hash` while hashing every semantic field.
 */
export function extractSemanticCheckSpec(spec) {
  if (!isStrictPlainObject(spec)) {
    throw new TypeError('extractSemanticCheckSpec: check spec must be a plain object');
  }
  const semantic = Object.create(null);
  const keys = Object.keys(spec).sort(compareCodeUnit);
  for (const key of keys) {
    if (MUTABLE_CHECK_FIELD_SET.has(key)) continue;
    semantic[key] = spec[key];
  }
  return semantic;
}

export function computeSpecHash(spec) {
  const semantic = extractSemanticCheckSpec(spec);
  const canonical = canonicalJson(semantic);
  return crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
}
