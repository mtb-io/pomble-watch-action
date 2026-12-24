// Deterministic semantic diff between two Pomble Watch snapshots.
import {
  canonicaliseOauthMetadata,
  extractTools,
  jcsCanonicalize,
  normaliseWwwAuthenticateChallenge,
  parseWwwAuthenticateChallenge,
  stripVolatile,
} from './canonical.mjs';

export const DIFF_CATEGORIES = Object.freeze([
  'tools_added',
  'tools_removed',
  'descriptions_altered',
  'schemas_changed',
  'auth_changed',
  'host_changed',
]);

function asMap(snapshot) {
  const map = new Map();
  const list = Array.isArray(snapshot?.tools)
    ? snapshot.tools
    : extractTools(snapshot);
  for (const tool of list) {
    if (!tool || typeof tool !== 'object') continue;
    const name = typeof tool.name === 'string' ? tool.name : '';
    if (!name) continue;
    map.set(name, stripVolatile(tool));
  }
  return map;
}

function schemaOf(tool) {
  if (!tool || typeof tool !== 'object') return null;
  const input = tool.inputSchema ?? tool.input_schema ?? tool.parameters ?? null;
  const output = tool.outputSchema ?? tool.output_schema ?? null;
  if (input == null && output == null) return null;
  return { inputSchema: input, outputSchema: output };
}

function descriptionOf(tool) {
  if (!tool || typeof tool !== 'object') return '';
  const parts = [];
  if (typeof tool.description === 'string') parts.push(tool.description);
  if (typeof tool.title === 'string') parts.push(tool.title);
  if (typeof tool.annotations === 'object' && tool.annotations) {
    // Canonicalise key order so permuting annotations keys is not false drift.
    parts.push(stableJson(stripVolatile(tool.annotations)));
  }
  return parts.join('\n');
}

function stableJson(value) {
  if (value === undefined) return 'null';
  return JSON.stringify(value, (_, v) => {
    if (v && typeof v === 'object' && !Array.isArray(v)) {
      const sorted = {};
      for (const k of Object.keys(v).sort()) sorted[k] = v[k];
      return sorted;
    }
    return v;
  });
}

function hostOf(snapshot) {
  if (!snapshot || typeof snapshot !== 'object') return '';
  // Prefer final_url so cross-host redirects win over a stale snapshot.host.
  for (const key of ['final_url', 'url']) {
    if (typeof snapshot[key] === 'string' && snapshot[key]) {
      try {
        return new URL(snapshot[key]).host.toLowerCase();
      } catch {
        /* ignore */
      }
    }
  }
  if (typeof snapshot.host === 'string' && snapshot.host) {
    return snapshot.host.toLowerCase();
  }
  return '';
}

function oauthDigestOf(snapshot) {
  if (!snapshot || typeof snapshot !== 'object') return null;
  if (typeof snapshot.oauth_metadata_digest === 'string') {
    return snapshot.oauth_metadata_digest;
  }
  if (snapshot.oauth_metadata != null) {
    return canonicaliseOauthMetadata(snapshot.oauth_metadata).digest;
  }
  return null;
}

function wwwAuthenticateKey(snapshot) {
  if (!snapshot || typeof snapshot !== 'object') return null;
  if (snapshot.www_authenticate && typeof snapshot.www_authenticate === 'object') {
    const normalised = normaliseWwwAuthenticateChallenge(snapshot.www_authenticate);
    return normalised ? jcsCanonicalize(normalised) : null;
  }
  if (typeof snapshot.www_authenticate_header === 'string' && snapshot.www_authenticate_header) {
    const normalised = normaliseWwwAuthenticateChallenge(
      parseWwwAuthenticateChallenge(snapshot.www_authenticate_header),
    );
    return normalised ? jcsCanonicalize(normalised) : null;
  }
  if (typeof snapshot.www_authenticate_digest === 'string' && snapshot.www_authenticate_digest) {
    return `digest:${snapshot.www_authenticate_digest.toLowerCase()}`;
  }
  return null;
}

function resourceMetadataKey(snapshot) {
  if (!snapshot || typeof snapshot !== 'object') return null;
  if (typeof snapshot.resource_metadata_url === 'string' && snapshot.resource_metadata_url) {
    return snapshot.resource_metadata_url;
  }
  return null;
}

function fullDigestOf(snapshot) {
  if (!snapshot || typeof snapshot !== 'object') return null;
  if (typeof snapshot.full_digest !== 'string') return null;
  if (!/^[0-9a-fA-F]{64}$/.test(snapshot.full_digest)) return null;
  return snapshot.full_digest.toLowerCase();
}

function observationKind(snapshot) {
  if (!snapshot || typeof snapshot !== 'object') return null;
  const raw = snapshot.state || snapshot.status || null;
  if (raw === 'stale') {
    return snapshot.stored_state
      || snapshot.observation_state
      || snapshot.underlying_state
      || null;
  }
  return raw;
}

function authSurfaceChanged(previous, current) {
  const prevState = observationKind(previous) || previous?.state || previous?.status || null;
  const currState = observationKind(current) || current?.state || current?.status || null;

  // Align with check: when both are auth_gated and full_digest matches, the
  // digest is authoritative. Sparse API observations that omit raw
  // www_authenticate must not invent auth_changed.
  if (prevState === 'auth_gated' && currState === 'auth_gated') {
    const prevDigest = fullDigestOf(previous);
    const currDigest = fullDigestOf(current);
    if (prevDigest && currDigest && prevDigest === currDigest) {
      return false;
    }
  }

  // Display-only stale overlay is not an auth kind change.
  if (
    (previous?.state === 'stale' || previous?.status === 'stale'
      || current?.state === 'stale' || current?.status === 'stale')
    && prevState
    && currState
    && prevState === currState
  ) {
    // Continue to oauth/www/resource checks with resolved kinds.
  } else if (
    (previous?.state === 'stale' || previous?.status === 'stale'
      || current?.state === 'stale' || current?.status === 'stale')
    && (!prevState || !currState)
  ) {
    // Cannot resolve underlying kind; do not invent auth_changed from stale alone.
  }

  const prevOauth = oauthDigestOf(previous);
  const currOauth = oauthDigestOf(current);
  if (prevOauth !== currOauth && (prevOauth != null || currOauth != null)) return true;

  const prevWww = wwwAuthenticateKey(previous);
  const currWww = wwwAuthenticateKey(current);
  if (prevWww !== currWww && (prevWww != null || currWww != null)) return true;

  const prevResource = resourceMetadataKey(previous);
  const currResource = resourceMetadataKey(current);
  if (prevResource !== currResource && (prevResource != null || currResource != null)) return true;

  if (
    (prevState === 'auth_gated' || currState === 'auth_gated')
    && prevState
    && currState
    && prevState !== currState
  ) {
    return true;
  }

  return false;
}

export function summariseDiff(categories) {
  const parts = [];
  if (categories.tools_added?.length) {
    const n = categories.tools_added.length;
    parts.push(`added ${n} tool${n === 1 ? '' : 's'}`);
  }
  if (categories.tools_removed?.length) {
    const n = categories.tools_removed.length;
    parts.push(`removed ${n} tool${n === 1 ? '' : 's'}`);
  }
  if (categories.descriptions_altered?.length) {
    const n = categories.descriptions_altered.length;
    parts.push(`altered ${n} description${n === 1 ? '' : 's'}`);
  }
  if (categories.schemas_changed?.length) {
    const n = categories.schemas_changed.length;
    parts.push(`changed ${n} schema${n === 1 ? '' : 's'}`);
  }
  if (categories.auth_changed) parts.push('auth metadata changed');
  if (categories.host_changed) parts.push('host / redirect host changed');
  return parts.length ? parts.join('; ') : 'no semantic change';
}

/**
 * Diff two observation / lockfile endpoint snapshots.
 * Categories: added/removed tools, schema changes, description changes,
 * auth/RFC 9728 metadata changes, redirect/host changes.
 */
export function semanticDiff(previous, current) {
  const prevTools = asMap(previous);
  const currTools = asMap(current);

  const tools_added = [];
  const tools_removed = [];
  const descriptions_altered = [];
  const schemas_changed = [];

  for (const name of currTools.keys()) {
    if (!prevTools.has(name)) tools_added.push(name);
  }
  for (const name of prevTools.keys()) {
    if (!currTools.has(name)) tools_removed.push(name);
  }

  for (const [name, curr] of currTools) {
    const prev = prevTools.get(name);
    if (!prev) continue;
    if (descriptionOf(prev) !== descriptionOf(curr)) {
      descriptions_altered.push(name);
    }
    if (stableJson(schemaOf(prev)) !== stableJson(schemaOf(curr))) {
      schemas_changed.push(name);
    }
  }

  const prevHost = hostOf(previous);
  const currHost = hostOf(current);
  const host_changed = Boolean(prevHost && currHost && prevHost !== currHost);

  const auth_changed = authSurfaceChanged(previous, current);

  const categories = {
    tools_added: tools_added.sort(),
    tools_removed: tools_removed.sort(),
    descriptions_altered: descriptions_altered.sort(),
    schemas_changed: schemas_changed.sort(),
    auth_changed,
    host_changed,
  };

  const hasChange =
    tools_added.length ||
    tools_removed.length ||
    descriptions_altered.length ||
    schemas_changed.length ||
    auth_changed ||
    host_changed;

  return {
    ...categories,
    changed: Boolean(hasChange),
    summary: summariseDiff(categories),
  };
}

/** Pretty, deterministic text for `pomble-watch diff`. */
export function formatDiffReport(url, diff) {
  const lines = [`## ${url}`, `summary: ${diff.summary}`];
  if (diff.tools_added.length) {
    lines.push(`tools added: ${diff.tools_added.join(', ')}`);
  }
  if (diff.tools_removed.length) {
    lines.push(`tools removed: ${diff.tools_removed.join(', ')}`);
  }
  if (diff.descriptions_altered.length) {
    lines.push(`descriptions altered: ${diff.descriptions_altered.join(', ')}`);
  }
  if (diff.schemas_changed.length) {
    lines.push(`schemas changed: ${diff.schemas_changed.join(', ')}`);
  }
  if (diff.auth_changed) lines.push('auth / RFC 9728 metadata: changed');
  if (diff.host_changed) lines.push('host / redirect: changed');
  if (!diff.changed) lines.push('(no drift)');
  return lines.join('\n');
}
