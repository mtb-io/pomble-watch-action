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

/** Cap raw WWW-Authenticate input before parsing (DoS / quadratic guard). */
export const WWW_AUTHENTICATE_MAX_BYTES = 4096;
export const WWW_AUTHENTICATE_MAX_PARAMS = 16;
export const WWW_AUTHENTICATE_MAX_KEY_LEN = 64;
export const WWW_AUTHENTICATE_MAX_VALUE_LEN = 512;

/**
 * Stable structural auth-params included in digests / auth_changed diffs.
 * Volatile per-request params (error, nonce, state, …) are excluded.
 */
export const WWW_AUTHENTICATE_STABLE_PARAMS = Object.freeze(new Set([
  'realm',
  'scope',
  'resource_metadata',
  'as_uri',
  'charset',
  'algs',
]));

/** Marker written by post-fix auth_gated captures (mtb-io/pomble PR #17). */
export const AUTH_CAPTURE_VERSION = 1;

export function isSha256Hex(value) {
  return typeof value === 'string' && /^[0-9a-f]{64}$/i.test(value);
}

function isTokenChar(ch) {
  const code = ch.charCodeAt(0);
  return (code >= 65 && code <= 90) // A-Z
    || (code >= 97 && code <= 122) // a-z
    || (code >= 48 && code <= 57) // 0-9
    || ch === '_'
    || ch === '-';
}

function isSchemeStart(ch) {
  const code = ch.charCodeAt(0);
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

function skipWs(header, i) {
  while (i < header.length) {
    const ch = header[i];
    if (ch === ' ' || ch === '\t') {
      i++;
      continue;
    }
    break;
  }
  return i;
}

/**
 * Parse a WWW-Authenticate challenge into scheme + auth-params.
 * Linear O(n) scanner with hard length / param bounds. Scheme is lowercased
 * (RFC 9110 case-insensitive). Does not retain raw whitespace or param order.
 */
export function parseWwwAuthenticateChallenge(wwwAuthenticate) {
  let header = Array.isArray(wwwAuthenticate)
    ? wwwAuthenticate.join(', ')
    : String(wwwAuthenticate || '');
  if (!header) return null;
  if (header.length > WWW_AUTHENTICATE_MAX_BYTES) {
    header = header.slice(0, WWW_AUTHENTICATE_MAX_BYTES);
  }

  let i = skipWs(header, 0);
  if (i >= header.length || !isSchemeStart(header[i])) return null;
  const schemeStart = i;
  i++;
  while (i < header.length && isTokenChar(header[i])) i++;
  const scheme = header.slice(schemeStart, i).toLowerCase();
  i = skipWs(header, i);

  const params = {};
  let paramCount = 0;
  while (i < header.length && paramCount < WWW_AUTHENTICATE_MAX_PARAMS) {
    while (i < header.length) {
      const ch = header[i];
      if (ch === ',' || ch === ';' || ch === ' ' || ch === '\t') {
        i++;
        continue;
      }
      break;
    }
    if (i >= header.length) break;
    if (!isSchemeStart(header[i])) break;

    const keyStart = i;
    i++;
    while (i < header.length && isTokenChar(header[i])) i++;
    let key = header.slice(keyStart, i).toLowerCase();
    if (key.length > WWW_AUTHENTICATE_MAX_KEY_LEN) {
      key = key.slice(0, WWW_AUTHENTICATE_MAX_KEY_LEN);
    }

    i = skipWs(header, i);
    if (i >= header.length || header[i] !== '=') break;
    i++;
    i = skipWs(header, i);

    let value = '';
    if (i < header.length && header[i] === '"') {
      i++;
      let raw = '';
      while (i < header.length) {
        const ch = header[i];
        if (ch === '\\' && i + 1 < header.length) {
          if (raw.length < WWW_AUTHENTICATE_MAX_VALUE_LEN) raw += header[i + 1];
          i += 2;
          continue;
        }
        if (ch === '"') {
          i++;
          break;
        }
        if (raw.length < WWW_AUTHENTICATE_MAX_VALUE_LEN) raw += ch;
        i++;
      }
      value = raw;
    } else {
      const valStart = i;
      while (i < header.length) {
        const ch = header[i];
        if (ch === ',' || ch === ';' || ch === ' ' || ch === '\t') break;
        i++;
      }
      value = header.slice(valStart, i).slice(0, WWW_AUTHENTICATE_MAX_VALUE_LEN);
    }

    params[key] = value;
    paramCount++;
  }

  return { scheme, params };
}

/**
 * Normalise a parsed WWW-Authenticate challenge for JCS hashing / storage.
 * Lowercases scheme, keeps only stable structural params, bounds sizes.
 */
export function normaliseWwwAuthenticateChallenge(challenge) {
  if (!challenge || typeof challenge !== 'object') return null;
  const schemeRaw = typeof challenge.scheme === 'string' ? challenge.scheme.trim() : '';
  if (!schemeRaw) return null;
  const scheme = schemeRaw.toLowerCase().slice(0, WWW_AUTHENTICATE_MAX_KEY_LEN);
  const rawParams = challenge.params && typeof challenge.params === 'object' && !Array.isArray(challenge.params)
    ? challenge.params
    : {};
  const params = {};
  let kept = 0;
  for (const key of Object.keys(rawParams).sort()) {
    if (kept >= WWW_AUTHENTICATE_MAX_PARAMS) break;
    const normalisedKey = String(key).toLowerCase().slice(0, WWW_AUTHENTICATE_MAX_KEY_LEN);
    if (!WWW_AUTHENTICATE_STABLE_PARAMS.has(normalisedKey)) continue;
    const value = rawParams[key];
    if (value == null) continue;
    params[normalisedKey] = String(value).slice(0, WWW_AUTHENTICATE_MAX_VALUE_LEN);
    kept++;
  }
  return { scheme, params };
}

function authGatedOauthSurface(observation) {
  const metadata = observation?.oauth_metadata;
  if (metadata != null && typeof metadata === 'object' && !Array.isArray(metadata)) {
    return { oauth_metadata: stripVolatile(metadata) };
  }
  const digest = observation?.oauth_metadata_digest;
  if (typeof digest === 'string' && /^[0-9a-fA-F]{64}$/.test(digest)) {
    return { oauth_metadata_digest: digest.toLowerCase() };
  }
  return { oauth_metadata: null };
}

function authGatedWwwSurface(observation) {
  if (observation?.www_authenticate && typeof observation.www_authenticate === 'object') {
    return normaliseWwwAuthenticateChallenge(observation.www_authenticate);
  }
  const header = observation?.www_authenticate_header
    ?? (typeof observation?.www_authenticate === 'string' ? observation.www_authenticate : null);
  if (header) return normaliseWwwAuthenticateChallenge(parseWwwAuthenticateChallenge(header));
  return null;
}

function authGatedBlindSpots(observation) {
  const raw = Array.isArray(observation?.blind_spots) ? observation.blind_spots : [];
  return [...new Set(raw.filter((spot) => typeof spot === 'string' && spot))].sort();
}

/**
 * Deterministic full_digest for auth_gated observations (same shape as
 * mtb-io/pomble PR #17): state, OAuth / RFC 9728 metadata, WWW-Authenticate
 * scheme + stable params, resource_metadata_url, and sorted blind_spots.
 */
export function canonicaliseAuthGated(observation = {}) {
  const oauth = authGatedOauthSurface(observation);
  const contract = {
    state: 'auth_gated',
    ...oauth,
    www_authenticate: authGatedWwwSurface(observation),
    resource_metadata_url: typeof observation?.resource_metadata_url === 'string'
      && observation.resource_metadata_url
      ? observation.resource_metadata_url
      : null,
    blind_spots: authGatedBlindSpots(observation),
  };
  const canonical_json = jcsCanonicalize(contract);
  return {
    canonical_version: CANONICAL_VERSION,
    canonical_json,
    full_digest: sha256Hex(canonical_json),
    contract,
  };
}

/**
 * Return an existing 64-hex digest, or derive one for auth_gated observations
 * that carry a fresh auth-metadata capture (never synthesise for legacy rows).
 */
export function resolveAuthGatedFullDigest(observation, { requireFreshCapture = false } = {}) {
  if (observation && typeof observation.full_digest === 'string'
    && /^[0-9a-fA-F]{64}$/.test(observation.full_digest)) {
    return observation.full_digest.toLowerCase();
  }
  if (observation?.state !== 'auth_gated' && observation?.status !== 'auth_gated') {
    return null;
  }
  if (requireFreshCapture && !hasFreshAuthCapture(observation)) return null;
  return canonicaliseAuthGated(observation).full_digest;
}

/**
 * True when an observation (or its capability_snapshot) was produced by a
 * post-fix path that captures WWW-Authenticate / resource metadata.
 * Legacy rows lack `auth_capture_version` and must not be backfilled.
 */
export function hasFreshAuthCapture(observation) {
  if (!observation || typeof observation !== 'object') return false;
  if (observation.auth_capture_version === AUTH_CAPTURE_VERSION) return true;
  const snapshot = observation.capability_snapshot;
  if (snapshot && typeof snapshot === 'object' && !Array.isArray(snapshot)) {
    return snapshot.auth_capture_version === AUTH_CAPTURE_VERSION;
  }
  return false;
}
