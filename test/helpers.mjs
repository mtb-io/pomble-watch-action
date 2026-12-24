import { createHash } from 'node:crypto';
import { mkdir, mkdtemp, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  AUTH_CAPTURE_VERSION,
  canonicaliseAuthGated,
  canonicaliseCapability,
  canonicaliseOauthMetadata,
  jcsCanonicalize,
  normaliseWwwAuthenticateChallenge,
  parseWwwAuthenticateChallenge,
  sha256Hex,
} from '../src/canonical.mjs';

export function digestTools(tools) {
  return canonicaliseCapability({ tools });
}

export function sampleTools(variant = 'base') {
  if (variant === 'drift') {
    return [
      {
        name: 'search',
        description: 'Search the docs (CHANGED)',
        inputSchema: {
          type: 'object',
          properties: { q: { type: 'string' }, limit: { type: 'number' } },
        },
      },
      {
        name: 'explode',
        description: 'Newly added destructive tool',
        inputSchema: { type: 'object', properties: {} },
      },
    ];
  }
  return [
    {
      name: 'search',
      description: 'Search the docs',
      inputSchema: {
        type: 'object',
        properties: { q: { type: 'string' } },
      },
    },
    {
      name: 'ping',
      description: 'Health check',
      inputSchema: { type: 'object', properties: {} },
    },
  ];
}

export function buildLockfileDoc({
  url = 'https://mcp.example.com/mcp',
  tools = sampleTools(),
  status = 'ok',
  blind_spots = [],
  oauth_metadata_digest = null,
  approved_by = 'test@mtb',
  approved_at = '2026-12-24T10:00:00.000Z',
  full_digest = undefined,
  auth_capture_version = undefined,
  www_authenticate = undefined,
  resource_metadata_url = undefined,
} = {}) {
  const canon = digestTools(tools);
  const endpoint = {
    url,
    host: new URL(url).host,
    status,
    full_digest: full_digest !== undefined
      ? full_digest
      : (status === 'ok' ? canon.full_digest : null),
    tool_digests: status === 'ok' ? canon.tool_digests : {},
    oauth_metadata_digest,
    blind_spots,
    tools: status === 'ok' ? canon.tools : [],
  };
  if (auth_capture_version !== undefined) {
    endpoint.auth_capture_version = auth_capture_version;
  }
  if (www_authenticate !== undefined) {
    endpoint.www_authenticate = www_authenticate;
  }
  if (resource_metadata_url !== undefined) {
    endpoint.resource_metadata_url = resource_metadata_url;
  }
  return {
    lockfileVersion: 1,
    canonical_schema_version: 'v1-jcs-rfc8785',
    approved_at,
    approved_by,
    endpoints: [endpoint],
  };
}

export function jsonResponse(status, body, headers = {}) {
  const text = typeof body === 'string' ? body : JSON.stringify(body);
  return {
    ok: status >= 200 && status < 300,
    status,
    url: headers.url || undefined,
    headers: {
      get(name) {
        const key = String(name).toLowerCase();
        const map = {
          'content-type': 'application/json',
          ...Object.fromEntries(
            Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v]),
          ),
        };
        return map[key] ?? null;
      },
    },
    async text() {
      return text;
    },
    async json() {
      return typeof body === 'string' ? JSON.parse(body) : body;
    },
  };
}

/**
 * Mock fetch router for Pomble API + direct MCP endpoints.
 * routes: Array of { match: (url, init) => boolean, handle: (url, init) => ResponseLike }
 */
export function mockFetch(routes) {
  return async (url, init = {}) => {
    const href = String(url);
    for (const route of routes) {
      if (route.match(href, init)) {
        return route.handle(href, init);
      }
    }
    throw new Error(`Unexpected fetch in test: ${init.method || 'GET'} ${href}`);
  };
}

export function mcpOkRoute(endpointUrl, tools) {
  const canon = digestTools(tools);
  return {
    match: (href) => href === endpointUrl || href.startsWith(endpointUrl),
    handle: async (_href, init) => {
      const body = JSON.parse(init.body || '{}');
      if (body.method === 'initialize') {
        return jsonResponse(200, {
          jsonrpc: '2.0',
          id: body.id,
          result: {
            protocolVersion: '2025-06-18',
            capabilities: {},
            serverInfo: { name: 'fixture', version: '1.0.0' },
          },
        });
      }
      if (body.method === 'tools/list') {
        return jsonResponse(200, {
          jsonrpc: '2.0',
          id: body.id,
          result: { tools: canon.tools },
        });
      }
      return jsonResponse(400, { error: 'unexpected method' });
    },
  };
}

export function mcpAuthGatedRoute(endpointUrl, {
  resourceMetadataUrl = 'https://mcp.example.com/.well-known/oauth-protected-resource',
  metadata = {
    resource: endpointUrl,
    authorization_servers: ['https://auth.example.com'],
  },
  wwwAuthenticateParams = null,
  includeResourceMetadata = true,
} = {}) {
  const oauth = includeResourceMetadata ? canonicaliseOauthMetadata(metadata) : {
    digest: null,
    metadata: null,
  };
  const params = wwwAuthenticateParams || {
    realm: 'mcp',
    ...(includeResourceMetadata && resourceMetadataUrl
      ? { resource_metadata: resourceMetadataUrl }
      : {}),
  };
  // Build the challenge from parts so tooling does not redact the header fixture.
  const paramParts = Object.entries(params).map(
    ([key, value]) => `${key}=${JSON.stringify(String(value))}`,
  );
  const challenge = `Bearer ${paramParts.join(', ')}`;
  const wwwNorm = normaliseWwwAuthenticateChallenge(
    parseWwwAuthenticateChallenge(challenge),
  );
  const authCanon = canonicaliseAuthGated({
    state: 'auth_gated',
    oauth_metadata: includeResourceMetadata ? metadata : null,
    oauth_metadata_digest: oauth.digest,
    www_authenticate: wwwNorm,
    resource_metadata_url: includeResourceMetadata ? resourceMetadataUrl : null,
    auth_capture_version: AUTH_CAPTURE_VERSION,
    blind_spots: includeResourceMetadata
      ? ['AUTH_GATED_TOOLS_LIST']
      : ['AUTH_GATED_TOOLS_LIST', 'NO_RFC9728_RESOURCE_METADATA'],
  });
  const routes = [
    {
      match: (href) => href === endpointUrl,
      handle: async () =>
        jsonResponse(401, { error: 'unauthorized' }, {
          'www-authenticate': challenge,
          'content-type': 'application/json',
        }),
    },
  ];
  if (includeResourceMetadata && resourceMetadataUrl) {
    routes.push({
      match: (href) => href === resourceMetadataUrl,
      handle: async () => jsonResponse(200, metadata),
    });
  }
  routes.push({
    oauth,
    www_authenticate: wwwNorm,
    auth_capture_version: AUTH_CAPTURE_VERSION,
    full_digest: authCanon.full_digest,
    blind_spots: authCanon.contract.blind_spots,
    resource_metadata_url: includeResourceMetadata ? resourceMetadataUrl : null,
  });
  return routes;
}

export { AUTH_CAPTURE_VERSION, canonicaliseAuthGated };

export function apiObservationRoute(endpointUrl, observation) {
  return {
    match: (href) => {
      try {
        const u = new URL(href);
        return (
          u.pathname === '/api/v1/watch/observations/latest' &&
          u.searchParams.get('url') === endpointUrl
        );
      } catch {
        return false;
      }
    },
    handle: async () => jsonResponse(200, { observation }),
  };
}

export function apiVerifyRoute(subject, verification) {
  return {
    match: (href) => {
      try {
        const u = new URL(href);
        if (u.pathname !== '/api/v1/verify/status') return false;
        return (
          u.searchParams.get('subject') === subject ||
          u.searchParams.get('id') === subject ||
          u.searchParams.get('url') === subject
        );
      } catch {
        return false;
      }
    },
    handle: async () =>
      jsonResponse(200, {
        verification,
        badge: verification.badge || verification.status,
        notice: 'Publisher verification is free.',
      }),
  };
}

export async function withTempDir(fn) {
  const dir = await mkdtemp(join(tmpdir(), 'pomble-watch-'));
  try {
    return await fn(dir);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

export async function writeTempLockfile(dir, doc, name = 'pomble.lock.json') {
  const path = join(dir, name);
  await writeFile(path, `${JSON.stringify(doc, null, 2)}\n`, 'utf8');
  return path;
}

export function captureStreams() {
  const out = [];
  const err = [];
  return {
    stdout: { write: (chunk) => out.push(String(chunk)) },
    stderr: { write: (chunk) => err.push(String(chunk)) },
    out: () => out.join(''),
    err: () => err.join(''),
  };
}

export { sha256Hex, jcsCanonicalize, canonicaliseOauthMetadata, mkdir };
