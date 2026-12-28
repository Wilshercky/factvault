import { isPlainObject } from '../vault/contract.mjs';

export const DEFAULT_ADAPTER_NAME = 'normalized-json';

const ALLOWED_TOP_LEVEL_KEYS = new Set([
  'schema_version',
  'adapter',
  'description',
  'facts',
  'claims',
  'records',
]);

const FORBIDDEN_PROTOTYPE_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const MAX_SCAN_DEPTH = 64;
const CONTROL_CHAR_REGEX = /[\x00-\x1f\x7f]/;

/**
 * Iteratively scans any parsed JSON or JS value for:
 * - Forbidden prototype-pollution keys (`__proto__`, `constructor`, `prototype`)
 * - NUL (`\u0000`) characters in any string key or string value
 * - Non-plain objects, circular references, or excessive nesting depth
 */
export function scanValueSafety(rootValue, rootPath = 'fixture') {
  const stack = [{ value: rootValue, path: rootPath, depth: 0, ancestors: new Set() }];

  while (stack.length > 0) {
    const { value, path: fieldPath, depth, ancestors } = stack.pop();

    if (depth > MAX_SCAN_DEPTH) {
      return {
        ok: false,
        code: 'MAX_DEPTH_EXCEEDED',
        path: fieldPath,
        message: `${fieldPath} exceeds maximum nesting depth (${MAX_SCAN_DEPTH})`,
      };
    }

    if (typeof value === 'string') {
      if (value.includes('\0')) {
        return {
          ok: false,
          code: 'NUL_BYTE_NOT_ALLOWED',
          path: fieldPath,
          message: `${fieldPath} contains a forbidden NUL (U+0000) character`,
        };
      }
      continue;
    }

    if (
      value === null ||
      value === undefined ||
      typeof value === 'boolean' ||
      typeof value === 'number'
    ) {
      continue;
    }

    if (typeof value !== 'object') {
      return {
        ok: false,
        code: 'UNSUPPORTED_VALUE_TYPE',
        path: fieldPath,
        message: `${fieldPath} has unsupported type "${typeof value}"`,
      };
    }

    if (ancestors.has(value)) {
      return {
        ok: false,
        code: 'CIRCULAR_REFERENCE',
        path: fieldPath,
        message: `${fieldPath} contains a circular reference`,
      };
    }

    const nextAncestors = new Set(ancestors);
    nextAncestors.add(value);

    if (Array.isArray(value)) {
      for (let i = value.length - 1; i >= 0; i -= 1) {
        if (!Object.hasOwn(value, i)) {
          return {
            ok: false,
            code: 'SPARSE_ARRAY_NOT_ALLOWED',
            path: `${fieldPath}[${i}]`,
            message: `${fieldPath}[${i}] is a sparse array hole`,
          };
        }
        stack.push({
          value: value[i],
          path: `${fieldPath}[${i}]`,
          depth: depth + 1,
          ancestors: nextAncestors,
        });
      }
      continue;
    }

    if (!isPlainObject(value)) {
      return {
        ok: false,
        code: 'NON_PLAIN_OBJECT',
        path: fieldPath,
        message: `${fieldPath} must be a plain JSON object`,
      };
    }

    const ownKeys = Object.getOwnPropertyNames(value);
    for (let i = ownKeys.length - 1; i >= 0; i -= 1) {
      const key = ownKeys[i];
      if (FORBIDDEN_PROTOTYPE_KEYS.has(key)) {
        return {
          ok: false,
          code: 'FORBIDDEN_PROTOTYPE_KEY',
          path: `${fieldPath}.${key}`,
          message: `${fieldPath} contains forbidden prototype-pollution key "${key}"`,
        };
      }
      if (key.includes('\0')) {
        return {
          ok: false,
          code: 'NUL_BYTE_NOT_ALLOWED',
          path: `${fieldPath}.<key>`,
          message: `${fieldPath} contains a key with a forbidden NUL (U+0000) character`,
        };
      }
      stack.push({
        value: value[key],
        path: `${fieldPath}.${key}`,
        depth: depth + 1,
        ancestors: nextAncestors,
      });
    }
  }

  return { ok: true };
}

/**
 * Built-in offline `normalized-json` adapter.
 * Parses a strictly formatted UTF-8 JSON fixture containing `facts`, `claims`,
 * and/or `records` arrays without performing any network or dynamic code execution.
 */
export const normalizedJsonAdapter = Object.freeze({
  name: DEFAULT_ADAPTER_NAME,
  parse(rawText) {
    if (typeof rawText !== 'string') {
      return {
        ok: false,
        code: 'INVALID_FIXTURE_CONTENT',
        path: 'fixture',
        message: 'Fixture input must be a UTF-8 string',
      };
    }

    let parsed;
    try {
      parsed = JSON.parse(rawText);
    } catch (err) {
      return {
        ok: false,
        code: 'MALFORMED_JSON',
        path: 'fixture',
        message: `Malformed fixture JSON: ${err.message}`,
      };
    }

    const safety = scanValueSafety(parsed, 'fixture');
    if (!safety.ok) {
      return safety;
    }

    if (!isPlainObject(parsed)) {
      return {
        ok: false,
        code: 'INVALID_FIXTURE_SCHEMA',
        path: 'fixture',
        message: 'Fixture JSON root must be a plain object',
      };
    }

    for (const key of Object.keys(parsed)) {
      if (!ALLOWED_TOP_LEVEL_KEYS.has(key)) {
        return {
          ok: false,
          code: 'UNEXPECTED_FIXTURE_FIELD',
          path: `fixture.${key}`,
          message: `Unexpected top-level fixture field "${key}"`,
        };
      }
    }

    if (Object.hasOwn(parsed, 'schema_version') && parsed.schema_version !== 1) {
      return {
        ok: false,
        code: 'INVALID_SCHEMA_VERSION',
        path: 'fixture.schema_version',
        message: 'Fixture schema_version must be 1 when present',
      };
    }

    if (
      Object.hasOwn(parsed, 'adapter') &&
      parsed.adapter !== DEFAULT_ADAPTER_NAME
    ) {
      return {
        ok: false,
        code: 'ADAPTER_MISMATCH',
        path: 'fixture.adapter',
        message: `Fixture declares adapter "${String(parsed.adapter)}", expected "${DEFAULT_ADAPTER_NAME}"`,
      };
    }

    if (
      Object.hasOwn(parsed, 'description') &&
      typeof parsed.description !== 'string'
    ) {
      return {
        ok: false,
        code: 'INVALID_FIXTURE_SCHEMA',
        path: 'fixture.description',
        message: 'Fixture description must be a string when present',
      };
    }

    const hasFacts = Object.hasOwn(parsed, 'facts');
    const hasClaims = Object.hasOwn(parsed, 'claims');
    const hasRecords = Object.hasOwn(parsed, 'records');

    if (!hasFacts && !hasClaims && !hasRecords) {
      return {
        ok: false,
        code: 'INVALID_FIXTURE_SCHEMA',
        path: 'fixture',
        message: 'Fixture must declare at least one of: "facts", "claims", or "records"',
      };
    }

    if (hasFacts && !Array.isArray(parsed.facts)) {
      return {
        ok: false,
        code: 'INVALID_FIXTURE_SCHEMA',
        path: 'fixture.facts',
        message: 'Fixture "facts" field must be an array',
      };
    }

    if (hasClaims && !Array.isArray(parsed.claims)) {
      return {
        ok: false,
        code: 'INVALID_FIXTURE_SCHEMA',
        path: 'fixture.claims',
        message: 'Fixture "claims" field must be an array',
      };
    }

    if (hasRecords && !Array.isArray(parsed.records)) {
      return {
        ok: false,
        code: 'INVALID_FIXTURE_SCHEMA',
        path: 'fixture.records',
        message: 'Fixture "records" field must be an array',
      };
    }

    return {
      ok: true,
      facts: hasFacts ? parsed.facts : [],
      claims: hasClaims ? parsed.claims : [],
      records: hasRecords ? parsed.records : [],
    };
  },
});

export const BUILTIN_ADAPTERS = Object.freeze({
  [DEFAULT_ADAPTER_NAME]: normalizedJsonAdapter,
});

export function listAdapters() {
  return Object.freeze(Object.keys(BUILTIN_ADAPTERS));
}

export function getAdapter(name) {
  if (typeof name !== 'string' || !Object.hasOwn(BUILTIN_ADAPTERS, name)) {
    return null;
  }
  return BUILTIN_ADAPTERS[name];
}

export function resolveAdapter(adapterOption) {
  if (adapterOption === undefined) {
    return { ok: true, adapter: normalizedJsonAdapter };
  }

  if (typeof adapterOption === 'string') {
    const trimmed = adapterOption.trim();
    if (trimmed.length === 0 || trimmed !== adapterOption || CONTROL_CHAR_REGEX.test(trimmed)) {
      return {
        ok: false,
        code: 'INVALID_ADAPTER',
        message: `Invalid adapter name "${String(adapterOption)}"`,
      };
    }
    const found = getAdapter(trimmed);
    if (!found) {
      return {
        ok: false,
        code: 'UNKNOWN_ADAPTER',
        message: `Unknown ingest adapter "${trimmed}"; available built-in adapters: ${listAdapters().join(', ')}`,
      };
    }
    return { ok: true, adapter: found };
  }

  if (typeof adapterOption === 'function') {
    const fnName =
      typeof adapterOption.name === 'string' &&
      adapterOption.name.trim().length > 0 &&
      !CONTROL_CHAR_REGEX.test(adapterOption.name)
        ? adapterOption.name.trim()
        : 'custom';
    return {
      ok: true,
      adapter: Object.freeze({ name: fnName, parse: adapterOption }),
    };
  }

  if (isPlainObject(adapterOption) && typeof adapterOption.parse === 'function') {
    let name = 'custom';
    if (Object.hasOwn(adapterOption, 'name') && adapterOption.name !== undefined) {
      if (
        typeof adapterOption.name !== 'string' ||
        adapterOption.name.trim().length === 0 ||
        CONTROL_CHAR_REGEX.test(adapterOption.name)
      ) {
        return {
          ok: false,
          code: 'INVALID_ADAPTER',
          message: 'Custom adapter.name must be a non-empty string without control characters',
        };
      }
      name = adapterOption.name.trim();
    }
    return {
      ok: true,
      adapter: Object.freeze({ name, parse: adapterOption.parse }),
    };
  }

  return {
    ok: false,
    code: 'INVALID_ADAPTER',
    message:
      'Adapter must be a built-in adapter name string, a parse function, or an object with a parse(rawText, context) method',
  };
}
