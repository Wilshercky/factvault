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

function isJsonWhitespace(code) {
  return code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d;
}

function skipJsonWhitespace(text, index) {
  let i = index;
  while (i < text.length && isJsonWhitespace(text.charCodeAt(i))) {
    i += 1;
  }
  return i;
}

function readJsonStringToken(text, startIndex) {
  const len = text.length;
  let i = startIndex + 1;
  while (i < len) {
    const ch = text.charCodeAt(i);
    if (ch === 0x22) {
      const raw = text.slice(startIndex, i + 1);
      try {
        const value = JSON.parse(raw);
        return { ok: true, value, nextIndex: i + 1 };
      } catch (err) {
        return {
          ok: false,
          code: 'MALFORMED_JSON',
          message: `Malformed JSON string escape at offset ${startIndex}: ${err.message}`,
        };
      }
    }
    if (ch === 0x5c) {
      i += 2;
      continue;
    }
    if (ch < 0x20) {
      return {
        ok: false,
        code: 'MALFORMED_JSON',
        message: `Unescaped control character in JSON string at offset ${i}`,
      };
    }
    i += 1;
  }
  return {
    ok: false,
    code: 'MALFORMED_JSON',
    message: `Unterminated JSON string starting at offset ${startIndex}`,
  };
}

function skipJsonPrimitiveToken(text, startIndex) {
  const len = text.length;
  const first = text[startIndex];
  if (first === 't' && text.startsWith('true', startIndex)) {
    return { ok: true, nextIndex: startIndex + 4 };
  }
  if (first === 'f' && text.startsWith('false', startIndex)) {
    return { ok: true, nextIndex: startIndex + 5 };
  }
  if (first === 'n' && text.startsWith('null', startIndex)) {
    return { ok: true, nextIndex: startIndex + 4 };
  }
  if (first === '-' || (first >= '0' && first <= '9')) {
    let i = startIndex;
    while (i < len) {
      const c = text[i];
      if (
        (c >= '0' && c <= '9') ||
        c === '-' ||
        c === '+' ||
        c === '.' ||
        c === 'e' ||
        c === 'E'
      ) {
        i += 1;
      } else {
        break;
      }
    }
    return { ok: true, nextIndex: i };
  }
  return {
    ok: false,
    code: 'MALFORMED_JSON',
    message: `Unexpected JSON token "${first}" at offset ${startIndex}`,
  };
}

/**
 * Strict iterative RFC 8259 duplicate-JSON-key scanner.
 * Decodes every object key via `JSON.parse` so Unicode-escaped duplicates
 * (e.g. `"facts"` vs `"\u0066acts"`) are detected at every nesting level.
 */
export function checkNoDuplicateJsonKeys(rawText, rootPath = 'fixture') {
  if (typeof rawText !== 'string') {
    return {
      ok: false,
      code: 'INVALID_FIXTURE_CONTENT',
      path: rootPath,
      message: 'JSON input must be a string',
    };
  }

  const len = rawText.length;
  let i = skipJsonWhitespace(rawText, 0);
  if (i >= len) {
    return {
      ok: false,
      code: 'MALFORMED_JSON',
      path: rootPath,
      message: 'Unexpected end of JSON input',
    };
  }

  const stack = [];
  let rootDone = false;

  function formatPath(basePath, keyOrIndex) {
    if (typeof keyOrIndex === 'number') return `${basePath}[${keyOrIndex}]`;
    return `${basePath}.${keyOrIndex}`;
  }

  function finishValue() {
    if (stack.length === 0) {
      rootDone = true;
      return;
    }
    const top = stack[stack.length - 1];
    if (top.type === 'object') {
      top.expect = 'comma_or_end';
    } else {
      top.expect = 'comma_or_end';
      top.index += 1;
    }
  }

  function currentValuePath() {
    if (stack.length === 0) return rootPath;
    const top = stack[stack.length - 1];
    if (top.type === 'object') {
      return formatPath(top.path, top.currentKey);
    }
    return formatPath(top.path, top.index);
  }

  while (true) {
    i = skipJsonWhitespace(rawText, i);

    if (rootDone) {
      if (i < len) {
        return {
          ok: false,
          code: 'MALFORMED_JSON',
          path: rootPath,
          message: `Unexpected trailing JSON content at offset ${i}`,
        };
      }
      return { ok: true };
    }

    if (i >= len) {
      return {
        ok: false,
        code: 'MALFORMED_JSON',
        path: rootPath,
        message: 'Unexpected end of JSON input',
      };
    }

    const top = stack.length > 0 ? stack[stack.length - 1] : null;
    const ch = rawText[i];

    if (top && top.type === 'object') {
      if (top.expect === 'key_or_end') {
        if (ch === '}') {
          i += 1;
          stack.pop();
          finishValue();
          continue;
        }
        if (ch !== '"') {
          return {
            ok: false,
            code: 'MALFORMED_JSON',
            path: top.path,
            message: `Expected JSON object key string at offset ${i}`,
          };
        }
        const keyTok = readJsonStringToken(rawText, i);
        if (!keyTok.ok) return { ...keyTok, path: top.path };
        if (top.keys.has(keyTok.value)) {
          return {
            ok: false,
            code: 'DUPLICATE_JSON_KEY',
            path: formatPath(top.path, keyTok.value),
            message: `Duplicate JSON key "${keyTok.value}" in ${top.path}`,
          };
        }
        top.keys.add(keyTok.value);
        top.currentKey = keyTok.value;
        top.expect = 'colon';
        i = keyTok.nextIndex;
        continue;
      }

      if (top.expect === 'key') {
        if (ch !== '"') {
          return {
            ok: false,
            code: 'MALFORMED_JSON',
            path: top.path,
            message: `Expected JSON object key string after "," at offset ${i}`,
          };
        }
        const keyTok = readJsonStringToken(rawText, i);
        if (!keyTok.ok) return { ...keyTok, path: top.path };
        if (top.keys.has(keyTok.value)) {
          return {
            ok: false,
            code: 'DUPLICATE_JSON_KEY',
            path: formatPath(top.path, keyTok.value),
            message: `Duplicate JSON key "${keyTok.value}" in ${top.path}`,
          };
        }
        top.keys.add(keyTok.value);
        top.currentKey = keyTok.value;
        top.expect = 'colon';
        i = keyTok.nextIndex;
        continue;
      }

      if (top.expect === 'colon') {
        if (ch !== ':') {
          return {
            ok: false,
            code: 'MALFORMED_JSON',
            path: formatPath(top.path, top.currentKey),
            message: `Expected ":" after JSON object key at offset ${i}`,
          };
        }
        top.expect = 'value';
        i += 1;
        continue;
      }

      if (top.expect === 'comma_or_end') {
        if (ch === ',') {
          top.expect = 'key';
          i += 1;
          continue;
        }
        if (ch === '}') {
          i += 1;
          stack.pop();
          finishValue();
          continue;
        }
        return {
          ok: false,
          code: 'MALFORMED_JSON',
          path: top.path,
          message: `Expected "," or "}" in JSON object at offset ${i}`,
        };
      }
    }

    if (top && top.type === 'array') {
      if (top.expect === 'value_or_end' && ch === ']') {
        i += 1;
        stack.pop();
        finishValue();
        continue;
      }
      if (top.expect === 'comma_or_end') {
        if (ch === ',') {
          top.expect = 'value';
          i += 1;
          continue;
        }
        if (ch === ']') {
          i += 1;
          stack.pop();
          finishValue();
          continue;
        }
        return {
          ok: false,
          code: 'MALFORMED_JSON',
          path: top.path,
          message: `Expected "," or "]" in JSON array at offset ${i}`,
        };
      }
    }

    // Parse a JSON value
    const valPath = currentValuePath();
    if (ch === '{') {
      if (stack.length >= MAX_SCAN_DEPTH) {
        return {
          ok: false,
          code: 'MAX_DEPTH_EXCEEDED',
          path: valPath,
          message: `${valPath} exceeds maximum nesting depth (${MAX_SCAN_DEPTH})`,
        };
      }
      stack.push({ type: 'object', keys: new Set(), expect: 'key_or_end', currentKey: '', path: valPath });
      i += 1;
      continue;
    }

    if (ch === '[') {
      if (stack.length >= MAX_SCAN_DEPTH) {
        return {
          ok: false,
          code: 'MAX_DEPTH_EXCEEDED',
          path: valPath,
          message: `${valPath} exceeds maximum nesting depth (${MAX_SCAN_DEPTH})`,
        };
      }
      stack.push({ type: 'array', index: 0, expect: 'value_or_end', path: valPath });
      i += 1;
      continue;
    }

    if (ch === '"') {
      const strTok = readJsonStringToken(rawText, i);
      if (!strTok.ok) return { ...strTok, path: valPath };
      i = strTok.nextIndex;
      finishValue();
      continue;
    }

    const prim = skipJsonPrimitiveToken(rawText, i);
    if (!prim.ok) return { ...prim, path: valPath };
    i = prim.nextIndex;
    finishValue();
  }
}

/**
 * Iteratively scans any parsed JSON or JS value for:
 * - Forbidden prototype-pollution keys (`__proto__`, `constructor`, `prototype`)
 * - Symbol keys, accessor properties (`get`/`set`), non-enumerable own properties
 * - `undefined` values, functions, BigInt, symbols, non-finite numbers
 * - NUL (`\u0000`) characters in any string key or string value
 * - Non-plain objects, sparse arrays, circular references, or excessive nesting depth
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

    if (value === undefined) {
      return {
        ok: false,
        code: 'UNDEFINED_VALUE_NOT_ALLOWED',
        path: fieldPath,
        message: `${fieldPath} must not have an undefined value`,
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

    if (value === null || typeof value === 'boolean') {
      continue;
    }

    if (typeof value === 'number') {
      if (!Number.isFinite(value)) {
        return {
          ok: false,
          code: 'UNSUPPORTED_VALUE_TYPE',
          path: fieldPath,
          message: `${fieldPath} has non-finite Number (${String(value)})`,
        };
      }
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

    const ownSymbols = Object.getOwnPropertySymbols(value);
    if (ownSymbols.length > 0) {
      return {
        ok: false,
        code: 'SYMBOL_KEY_NOT_ALLOWED',
        path: fieldPath,
        message: `${fieldPath} contains forbidden Symbol property key(s)`,
      };
    }

    if (Array.isArray(value)) {
      const ownNames = Object.getOwnPropertyNames(value);
      for (let i = 0; i < ownNames.length; i += 1) {
        const key = ownNames[i];
        if (key === 'length') continue;
        if (FORBIDDEN_PROTOTYPE_KEYS.has(key)) {
          return {
            ok: false,
            code: 'FORBIDDEN_PROTOTYPE_KEY',
            path: `${fieldPath}.${key}`,
            message: `${fieldPath} contains forbidden prototype-pollution key "${key}"`,
          };
        }
        const idx = Number(key);
        if (!Number.isInteger(idx) || idx < 0 || idx >= value.length || String(idx) !== key) {
          return {
            ok: false,
            code: 'UNEXPECTED_ARRAY_PROPERTY',
            path: `${fieldPath}.${key}`,
            message: `${fieldPath} contains non-index own property "${key}"`,
          };
        }
        const desc = Object.getOwnPropertyDescriptor(value, key);
        if (!desc || typeof desc.get === 'function' || typeof desc.set === 'function') {
          return {
            ok: false,
            code: 'ACCESSOR_PROPERTY_NOT_ALLOWED',
            path: `${fieldPath}[${key}]`,
            message: `${fieldPath}[${key}] must not be an accessor property`,
          };
        }
        if (desc.enumerable !== true) {
          return {
            ok: false,
            code: 'NON_ENUMERABLE_PROPERTY_NOT_ALLOWED',
            path: `${fieldPath}[${key}]`,
            message: `${fieldPath}[${key}] must be an enumerable data property`,
          };
        }
      }

      for (let i = value.length - 1; i >= 0; i -= 1) {
        const desc = Object.getOwnPropertyDescriptor(value, String(i));
        if (!desc) {
          return {
            ok: false,
            code: 'SPARSE_ARRAY_NOT_ALLOWED',
            path: `${fieldPath}[${i}]`,
            message: `${fieldPath}[${i}] is a sparse array hole`,
          };
        }
        stack.push({
          value: desc.value,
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
      const desc = Object.getOwnPropertyDescriptor(value, key);
      if (!desc || typeof desc.get === 'function' || typeof desc.set === 'function') {
        return {
          ok: false,
          code: 'ACCESSOR_PROPERTY_NOT_ALLOWED',
          path: `${fieldPath}.${key}`,
          message: `${fieldPath}.${key} must not be an accessor property (getter/setter)`,
        };
      }
      if (desc.enumerable !== true) {
        return {
          ok: false,
          code: 'NON_ENUMERABLE_PROPERTY_NOT_ALLOWED',
          path: `${fieldPath}.${key}`,
          message: `${fieldPath}.${key} must be an enumerable data property`,
        };
      }
      stack.push({
        value: desc.value,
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

    const dupKeyCheck = checkNoDuplicateJsonKeys(rawText, 'fixture');
    if (!dupKeyCheck.ok) {
      return dupKeyCheck;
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
