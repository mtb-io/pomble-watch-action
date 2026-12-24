// Deterministic semantic diff between two Pomble Watch snapshots.
import {
  canonicaliseOauthMetadata,
  extractTools,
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

  const prevAuth = oauthDigestOf(previous);
  const currAuth = oauthDigestOf(current);
  const auth_changed =
    prevAuth !== currAuth && (prevAuth != null || currAuth != null);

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
