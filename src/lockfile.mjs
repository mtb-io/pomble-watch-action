import { readFile, writeFile } from 'node:fs/promises';
import { CANONICAL_VERSION } from './canonical.mjs';

export const LOCKFILE_VERSION = 1;
export const DEFAULT_LOCKFILE = 'pomble.lock.json';

export const ENDPOINT_STATUSES = Object.freeze([
  'ok',
  'auth_gated',
  'incomplete',
  'error',
]);

export class LockfileError extends Error {
  constructor(message, code = 'INVALID_LOCKFILE') {
    super(message);
    this.name = 'LockfileError';
    this.code = code;
  }
}

function isPlainObject(value) {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function isSha256Hex(value) {
  return typeof value === 'string' && /^[a-f0-9]{64}$/i.test(value);
}

function hostFromUrl(url) {
  try {
    return new URL(url).host.toLowerCase();
  } catch {
    return '';
  }
}

/**
 * Validate a parsed pomble.lock.json document.
 * Throws LockfileError on structural problems.
 */
export function validateLockfile(doc) {
  if (!isPlainObject(doc)) {
    throw new LockfileError('Lockfile must be a JSON object');
  }
  if (doc.lockfileVersion !== LOCKFILE_VERSION) {
    throw new LockfileError(
      `Unsupported lockfileVersion ${JSON.stringify(doc.lockfileVersion)}; expected ${LOCKFILE_VERSION}`,
    );
  }
  if (doc.canonical_schema_version !== CANONICAL_VERSION) {
    throw new LockfileError(
      `Unsupported canonical_schema_version ${JSON.stringify(doc.canonical_schema_version)}; expected ${CANONICAL_VERSION}`,
    );
  }
  if (typeof doc.approved_at !== 'string' || !doc.approved_at) {
    throw new LockfileError('approved_at must be a non-empty ISO-8601 string');
  }
  if (Number.isNaN(Date.parse(doc.approved_at))) {
    throw new LockfileError('approved_at must be a valid ISO-8601 timestamp');
  }
  if (typeof doc.approved_by !== 'string' || !doc.approved_by.trim()) {
    throw new LockfileError('approved_by must be a non-empty string');
  }
  if (!Array.isArray(doc.endpoints) || doc.endpoints.length === 0) {
    throw new LockfileError('endpoints must be a non-empty array');
  }

  const seen = new Set();
  for (let i = 0; i < doc.endpoints.length; i++) {
    const ep = doc.endpoints[i];
    const label = `endpoints[${i}]`;
    if (!isPlainObject(ep)) {
      throw new LockfileError(`${label} must be an object`);
    }
    if (typeof ep.url !== 'string' || !ep.url.startsWith('https://')) {
      throw new LockfileError(`${label}.url must be an https:// URL`);
    }
    const key = ep.url.toLowerCase();
    if (seen.has(key)) {
      throw new LockfileError(`Duplicate endpoint URL: ${ep.url}`);
    }
    seen.add(key);

    if (!ENDPOINT_STATUSES.includes(ep.status)) {
      throw new LockfileError(
        `${label}.status must be one of ${ENDPOINT_STATUSES.join(', ')}`,
      );
    }
    if (ep.full_digest != null && !isSha256Hex(ep.full_digest)) {
      throw new LockfileError(`${label}.full_digest must be a SHA-256 hex digest`);
    }
    if (ep.status === 'ok' && !isSha256Hex(ep.full_digest)) {
      throw new LockfileError(`${label}.full_digest is required when status is ok`);
    }
    if (!isPlainObject(ep.tool_digests)) {
      throw new LockfileError(`${label}.tool_digests must be an object`);
    }
    for (const [name, digest] of Object.entries(ep.tool_digests)) {
      if (!isSha256Hex(digest)) {
        throw new LockfileError(
          `${label}.tool_digests[${JSON.stringify(name)}] must be a SHA-256 hex digest`,
        );
      }
    }
    if (
      ep.oauth_metadata_digest != null &&
      !isSha256Hex(ep.oauth_metadata_digest)
    ) {
      throw new LockfileError(
        `${label}.oauth_metadata_digest must be a SHA-256 hex digest or null`,
      );
    }
    if (!Array.isArray(ep.blind_spots)) {
      throw new LockfileError(`${label}.blind_spots must be an array`);
    }
    for (const spot of ep.blind_spots) {
      if (typeof spot !== 'string' || !spot) {
        throw new LockfileError(`${label}.blind_spots entries must be non-empty strings`);
      }
    }
    if (ep.tools != null && !Array.isArray(ep.tools)) {
      throw new LockfileError(`${label}.tools must be an array when present`);
    }
  }

  return doc;
}

export async function readLockfile(path) {
  let raw;
  try {
    raw = await readFile(path, 'utf8');
  } catch (err) {
    throw new LockfileError(
      `Cannot read lockfile ${path}: ${err.message}`,
      'READ_FAILED',
    );
  }
  let doc;
  try {
    doc = JSON.parse(raw);
  } catch (err) {
    throw new LockfileError(
      `Invalid JSON in ${path}: ${err.message}`,
      'INVALID_JSON',
    );
  }
  return validateLockfile(doc);
}

export async function writeLockfile(path, doc) {
  const validated = validateLockfile(doc);
  const text = `${JSON.stringify(validated, null, 2)}\n`;
  await writeFile(path, text, 'utf8');
  return validated;
}

/**
 * Build a human-reviewable lockfile endpoint entry from an observation.
 */
export function endpointFromObservation(observation, { url } = {}) {
  const endpointUrl = url || observation.url || observation.final_url;
  if (!endpointUrl) {
    throw new LockfileError('Observation is missing a URL');
  }
  const status = observation.state || observation.status || 'error';
  if (!ENDPOINT_STATUSES.includes(status)) {
    throw new LockfileError(`Unknown observation status: ${status}`);
  }

  const entry = {
    url: endpointUrl,
    host: observation.host || hostFromUrl(endpointUrl),
    status,
    full_digest: observation.full_digest ?? null,
    tool_digests: isPlainObject(observation.tool_digests)
      ? { ...observation.tool_digests }
      : {},
    oauth_metadata_digest: observation.oauth_metadata_digest ?? null,
    blind_spots: Array.isArray(observation.blind_spots)
      ? [...observation.blind_spots]
      : [],
    tools: Array.isArray(observation.tools) ? observation.tools : [],
  };
  if (observation.auth_capture_version != null) {
    entry.auth_capture_version = observation.auth_capture_version;
  }
  if (observation.www_authenticate && typeof observation.www_authenticate === 'object') {
    entry.www_authenticate = observation.www_authenticate;
  }
  if (typeof observation.resource_metadata_url === 'string' && observation.resource_metadata_url) {
    entry.resource_metadata_url = observation.resource_metadata_url;
  }
  return entry;
}

export function buildLockfile({
  endpoints,
  approvedBy,
  approvedAt = new Date().toISOString(),
}) {
  return validateLockfile({
    lockfileVersion: LOCKFILE_VERSION,
    canonical_schema_version: CANONICAL_VERSION,
    approved_at: approvedAt,
    approved_by: approvedBy,
    endpoints,
  });
}

export function defaultApprover(env = process.env) {
  return (
    env.GITHUB_ACTOR ||
    env.POMBLE_WATCH_APPROVER ||
    env.USER ||
    'local:init'
  );
}
