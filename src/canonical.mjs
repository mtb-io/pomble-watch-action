// Versioned capability-contract canonicalisation for Pomble Watch.
// Algorithm tag: v1-jcs-rfc8785 (RFC 8785 JSON Canonicalization Scheme).
// Strips MCP envelope `_meta` only (SEP-1766), then hashes.
// Standalone copy kept inside this package so the public action stays zero-dep.
import { createHash } from 'node:crypto';

export const CANONICAL_VERSION = 'v1-jcs-rfc8785';

/**
 * Strip MCP envelope `_meta` keys only (SEP-1766).
 * Walks objects/arrays recursively but NEVER drops non-`_meta` keys.
 */
export function stripVolatile(value) {
  if (value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) {
    return value.map((item) => stripVolatile(item));
  }
  const out = {};
  for (const key of Object.keys(value)) {
    if (key === '_meta') continue;
    out[key] = stripVolatile(value[key]);
  }
  return out;
}

/**
 * RFC 8785 JCS serialisation for JSON values.
 * Object keys sorted by UTF-16 code units; no insignificant whitespace.
 */
export function jcsCanonicalize(value) {
  if (value === null) return 'null';
  const t = typeof value;
  if (t === 'boolean') return value ? 'true' : 'false';
  if (t === 'number') {
    if (!Number.isFinite(value)) {
      throw new TypeError('JCS rejects non-finite numbers');
    }
    return JSON.stringify(value);
  }
  if (t === 'string') return JSON.stringify(value);
  if (t !== 'object') {
    throw new TypeError(`JCS cannot serialise ${t}`);
  }
  if (Array.isArray(value)) {
    let out = '[';
    for (let i = 0; i < value.length; i++) {
      if (i > 0) out += ',';
      out += value[i] === undefined ? 'null' : jcsCanonicalize(value[i]);
    }
    return out + ']';
  }
  const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
  let out = '{';
  for (let i = 0; i < keys.length; i++) {
    if (i > 0) out += ',';
    const k = keys[i];
    out += JSON.stringify(k) + ':' + jcsCanonicalize(value[k]);
  }
  return out + '}';
}

export function sha256Hex(text) {
  return createHash('sha256').update(String(text), 'utf8').digest('hex');
}

export function extractTools(payload) {
  if (!payload || typeof payload !== 'object') return [];
  if (Array.isArray(payload)) return payload;
  if (Array.isArray(payload.tools)) return payload.tools;
  if (payload.result && Array.isArray(payload.result.tools)) return payload.result.tools;
  return [];
}

function toolName(tool) {
  const name = tool && typeof tool === 'object' ? tool.name : '';
  return typeof name === 'string' && name ? name : '';
}

/** UTF-16 code-unit order (matches JS `<`). */
export function compareToolNames(a, b) {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

/**
 * Canonicalise a capability contract (typically tools/list result).
 * Tools are sorted by name before hashing so list reorder is not drift.
 */
export function canonicaliseCapability(payload) {
  const tools = extractTools(payload)
    .filter((tool) => tool && typeof tool === 'object')
    .map((tool) => stripVolatile(tool))
    .filter((tool) => toolName(tool))
    .sort((a, b) => compareToolNames(toolName(a), toolName(b)));

  const contract = { tools };
  const canonical_json = jcsCanonicalize(contract);
  const full_digest = sha256Hex(canonical_json);
  const tool_digests = {};
  for (const tool of tools) {
    const name = toolName(tool);
    tool_digests[name] = sha256Hex(jcsCanonicalize(tool));
  }
  return {
    canonical_version: CANONICAL_VERSION,
    canonical_json,
    full_digest,
    tool_digests,
    tools,
  };
}

/** Canonical digest for OAuth / RFC 9728 protected-resource metadata. */
export function canonicaliseOauthMetadata(metadata) {
  if (metadata == null) {
    return {
      canonical_version: CANONICAL_VERSION,
      canonical_json: 'null',
      digest: sha256Hex('null'),
    };
  }
  const cleaned = stripVolatile(metadata);
  const canonical_json = jcsCanonicalize(cleaned);
  return {
    canonical_version: CANONICAL_VERSION,
    canonical_json,
    digest: sha256Hex(canonical_json),
  };
}
