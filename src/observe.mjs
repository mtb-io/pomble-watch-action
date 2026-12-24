// Direct (credential-free) MCP endpoint observation for `pomble-watch init`
// and `--mode direct` checks. Uses hardenedFetch; callers inject mocks in tests.
import {
  AUTH_CAPTURE_VERSION,
  CANONICAL_VERSION,
  canonicaliseAuthGated,
  canonicaliseCapability,
  canonicaliseOauthMetadata,
  jcsCanonicalize,
  normaliseWwwAuthenticateChallenge,
  parseWwwAuthenticateChallenge,
  sha256Hex,
} from './canonical.mjs';
import {
  SSRF_MAX_BODY_BYTES,
  SSRF_OAUTH_MAX_BODY_BYTES,
  SSRF_TIMEOUT_MS,
  SsrfError,
  assertSafeUrl,
  hardenedFetch,
} from './ssrf-fetch.mjs';

export const BLIND_SPOT_AUTH_GATED_TOOLS = 'AUTH_GATED_TOOLS_LIST';
export const MCP_PROTOCOL_VERSION = '2025-06-18';
export const USER_AGENT = 'PombleWatch-CLI/0.1 (+https://pomblebot.com)';

const CLIENT_INFO = { name: 'PombleWatchCLI', version: '0.1.0' };

export function parseSseJsonRpc(text) {
  const messages = [];
  const events = String(text || '').split(/\r?\n\r?\n/);
  for (const event of events) {
    if (!event.trim()) continue;
    const dataLines = [];
    for (const line of event.split(/\r?\n/)) {
      if (line.startsWith('data:')) {
        dataLines.push(line.slice(5).replace(/^ /, ''));
      }
    }
    if (!dataLines.length) continue;
    const payload = dataLines.join('\n');
    if (!payload || payload === '[DONE]') continue;
    try {
      messages.push(JSON.parse(payload));
    } catch {
      /* skip malformed frames */
    }
  }
  return messages;
}

export function decodeMcpBody(text, contentType = '') {
  const ct = String(contentType || '').toLowerCase();
  const trimmed = String(text || '').trim();
  if (!trimmed) return { messages: [], format: 'empty' };

  if (ct.includes('text/event-stream') || /(?:^|\n)\s*data:/.test(trimmed)) {
    return { messages: parseSseJsonRpc(trimmed), format: 'sse' };
  }
  try {
    return { messages: [JSON.parse(trimmed)], format: 'json' };
  } catch (err) {
    if (/(?:^|\n)\s*data:/.test(trimmed)) {
      return { messages: parseSseJsonRpc(trimmed), format: 'sse' };
    }
    throw err;
  }
}

export function parseResourceMetadataUrl(wwwAuthenticate, { allowLoopback = false } = {}) {
  const header = Array.isArray(wwwAuthenticate)
    ? wwwAuthenticate.join(', ')
    : String(wwwAuthenticate || '');
  if (!header) return null;
  const match =
    /(?:^|[,;\s])resource_metadata\s*=\s*(?:"([^"]+)"|([^\s,;]+))/i.exec(header);
  if (!match) return null;
  const raw = match[1] || match[2];
  try {
    return assertSafeUrl(raw, { allowLoopback }).toString();
  } catch {
    return null;
  }
}

function rpcRequest(id, method, params) {
  return { jsonrpc: '2.0', id, method, params };
}

function findRpcResult(messages, id) {
  for (const msg of messages) {
    if (!msg || typeof msg !== 'object') continue;
    if (msg.id === id && (msg.result !== undefined || msg.error !== undefined)) {
      return msg;
    }
  }
  if (messages.length === 1 && messages[0] && typeof messages[0] === 'object') {
    const sole = messages[0];
    if (sole.result !== undefined || sole.error !== undefined) return sole;
  }
  return null;
}

function headerGet(headers, name) {
  if (!headers) return null;
  if (typeof headers.get === 'function') return headers.get(name);
  const key = String(name).toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === key) return v;
  }
  return null;
}

function hostFromUrl(url) {
  try {
    return new URL(url).host.toLowerCase();
  } catch {
    return '';
  }
}

function applyFinalUrl(observation, finalUrl) {
  if (!finalUrl) return;
  observation.final_url = finalUrl;
  observation.host = hostFromUrl(finalUrl);
}

function baseObservation(url) {
  return {
    url,
    state: 'error',
    canonical_version: CANONICAL_VERSION,
    full_digest: null,
    tool_digests: {},
    tools: [],
    oauth_metadata: null,
    oauth_metadata_digest: null,
    blind_spots: [],
    content_type: null,
    format: null,
    http_status: null,
    final_url: url,
    host: hostFromUrl(url),
    mcp_session_id: null,
    error: null,
    error_code: null,
    observed_at: new Date().toISOString(),
  };
}

async function postMcp(url, payload, fetchImpl, {
  allowLoopback = false,
  lookup,
  extraHeaders = {},
  timeoutMs = SSRF_TIMEOUT_MS,
  maxBytes = SSRF_MAX_BODY_BYTES,
} = {}) {
  return hardenedFetch(
    url,
    {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
        'user-agent': USER_AGENT,
        'mcp-protocol-version': MCP_PROTOCOL_VERSION,
        ...extraHeaders,
      },
      body: JSON.stringify(payload),
    },
    {
      fetchImpl,
      allowLoopback,
      lookup,
      timeoutMs,
      maxBytes,
    },
  );
}

async function fetchOauthMetadata(resourceMetadataUrl, fetchImpl, {
  allowLoopback = false,
  lookup,
  timeoutMs = SSRF_TIMEOUT_MS,
} = {}) {
  // Re-validate server-supplied resource_metadata before any fetch.
  assertSafeUrl(resourceMetadataUrl, { allowLoopback });
  const response = await hardenedFetch(
    resourceMetadataUrl,
    {
      method: 'GET',
      headers: {
        accept: 'application/json',
        'user-agent': USER_AGENT,
      },
    },
    {
      fetchImpl,
      allowLoopback,
      lookup,
      timeoutMs,
      maxBytes: SSRF_OAUTH_MAX_BODY_BYTES,
    },
  );
  if (response.status < 200 || response.status >= 300) {
    return { metadata: null, digest: null, status: response.status };
  }
  const text = await response.text();
  const metadata = JSON.parse(text);
  const canon = canonicaliseOauthMetadata(metadata);
  return { metadata, digest: canon.digest, status: response.status };
}

async function handleAuthGated(observation, response, fetchImpl, fetchOptions) {
  const www = headerGet(response.headers, 'www-authenticate');
  const wwwHeader = Array.isArray(www) ? www.join(', ') : (www || null);
  const www_authenticate = parseWwwAuthenticateChallenge(wwwHeader);
  const resourceMetadataUrl = parseResourceMetadataUrl(www, {
    allowLoopback: fetchOptions.allowLoopback,
  });
  const blind_spots = [BLIND_SPOT_AUTH_GATED_TOOLS];
  let oauth_metadata = null;
  let oauth_metadata_digest = null;

  if (resourceMetadataUrl) {
    try {
      const fetched = await fetchOauthMetadata(resourceMetadataUrl, fetchImpl, fetchOptions);
      oauth_metadata = fetched.metadata;
      oauth_metadata_digest = fetched.digest;
    } catch {
      // Do not hash variable err.message into the digest (false auth_changed).
      blind_spots.push('OAUTH_METADATA_FETCH_FAILED');
      oauth_metadata_digest = null;
    }
  } else {
    blind_spots.push('NO_RFC9728_RESOURCE_METADATA');
  }

  // Persist only stable structural WWW-Authenticate params (no volatile tokens).
  const wwwNorm = normaliseWwwAuthenticateChallenge(www_authenticate);
  const wwwDigest = wwwNorm
    ? sha256Hex(jcsCanonicalize(wwwNorm))
    : null;

  const gated = {
    ...observation,
    state: 'auth_gated',
    http_status: response.status,
    oauth_metadata,
    oauth_metadata_digest,
    www_authenticate: wwwNorm,
    www_authenticate_header: wwwHeader
      ? String(wwwHeader).slice(0, 4096)
      : null,
    www_authenticate_digest: wwwDigest,
    resource_metadata_url: resourceMetadataUrl,
    auth_capture_version: AUTH_CAPTURE_VERSION,
    blind_spots,
    error: null,
    error_code: null,
  };
  const canon = canonicaliseAuthGated(gated);
  return {
    ...gated,
    full_digest: canon.full_digest,
    canonical_json: canon.canonical_json,
  };
}

function isHardHttpError(status) {
  return status === 400
    || status === 404
    || status === 405
    || status === 410
    || status === 429
    || status >= 500;
}

/**
 * Observe a remote MCP endpoint without credentials.
 * @param {string} url
 * @param {{
 *   fetchImpl?: typeof fetch,
 *   allowLoopback?: boolean,
 *   lookup?: Function,
 *   timeoutMs?: number,
 * }} [options]
 */
export async function observeMcpEndpoint(url, options = {}) {
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  const allowLoopback = Boolean(options.allowLoopback);
  const lookup = options.lookup;
  const timeoutMs = options.timeoutMs || SSRF_TIMEOUT_MS;
  const fetchOptions = { allowLoopback, lookup, timeoutMs };

  if (typeof fetchImpl !== 'function') {
    throw new Error('fetch is not available; Node 22+ is required');
  }

  let parsed;
  try {
    parsed = assertSafeUrl(url, { allowLoopback });
  } catch (err) {
    const code = err instanceof SsrfError ? err.code : 'INVALID_URL';
    return {
      ...baseObservation(url),
      state: 'error',
      error: err.message || 'invalid_url',
      error_code: code === 'SCHEME' ? 'HTTPS_REQUIRED' : code,
    };
  }

  const observation = baseObservation(parsed.toString());

  try {
    const initPayload = rpcRequest(1, 'initialize', {
      protocolVersion: MCP_PROTOCOL_VERSION,
      capabilities: {},
      clientInfo: CLIENT_INFO,
    });

    let initOk = false;
    let sessionHeaders = {};
    try {
      const initResponse = await postMcp(url, initPayload, fetchImpl, fetchOptions);
      observation.http_status = initResponse.status;
      observation.content_type = headerGet(initResponse.headers, 'content-type');
      applyFinalUrl(observation, initResponse.finalUrl || initResponse.url);

      if (initResponse.status === 401 || initResponse.status === 403) {
        return await handleAuthGated(observation, initResponse, fetchImpl, fetchOptions);
      }
      if (initResponse.status >= 200 && initResponse.status < 300) {
        initOk = true;
        const sessionId = headerGet(initResponse.headers, 'mcp-session-id');
        if (sessionId) {
          sessionHeaders = { 'mcp-session-id': sessionId };
          observation.mcp_session_id = sessionId;
        }
      }
    } catch (err) {
      if (err instanceof SsrfError && ['SCHEME', 'BLOCKED_IP', 'USERINFO', 'INVALID_URL'].includes(err.code)) {
        return {
          ...observation,
          state: 'error',
          error: err.message,
          error_code: err.code === 'SCHEME' ? 'HTTPS_REQUIRED' : err.code,
        };
      }
      // Fall through to tools/list; some endpoints reject initialize.
    }

    const listPayload = rpcRequest(2, 'tools/list', {});
    let listResponse;
    try {
      listResponse = await postMcp(
        observation.final_url || url,
        listPayload,
        fetchImpl,
        { ...fetchOptions, extraHeaders: sessionHeaders },
      );
    } catch (err) {
      return {
        ...observation,
        state: initOk ? 'incomplete' : 'error',
        error: err.message || String(err),
        error_code: err.code || 'REQUEST',
        blind_spots: initOk
          ? ['TOOLS_LIST_INCOMPLETE']
          : ['INITIALIZE_OR_TOOLS_INCOMPLETE'],
      };
    }

    observation.http_status = listResponse.status;
    observation.content_type =
      headerGet(listResponse.headers, 'content-type') || observation.content_type;
    applyFinalUrl(observation, listResponse.finalUrl || listResponse.url);

    if (listResponse.status === 401 || listResponse.status === 403) {
      return await handleAuthGated(observation, listResponse, fetchImpl, fetchOptions);
    }
    if (isHardHttpError(listResponse.status)) {
      return {
        ...observation,
        state: 'error',
        error: `HTTP ${listResponse.status}`,
        error_code: 'HTTP',
      };
    }

    let decoded;
    try {
      const text = await listResponse.text();
      decoded = decodeMcpBody(text, observation.content_type);
      observation.format = decoded.format;
    } catch (err) {
      return {
        ...observation,
        state: 'incomplete',
        error: err.message || 'Failed to decode tools/list',
        error_code: err.code || 'DECODE',
        blind_spots: ['TOOLS_LIST_DECODE'],
      };
    }

    const listMsg = findRpcResult(decoded.messages, 2);
    if (!listMsg) {
      return {
        ...observation,
        state: 'incomplete',
        error: 'tools/list returned no JSON-RPC result',
        error_code: 'NO_RESULT',
        blind_spots: ['TOOLS_LIST_MISSING'],
      };
    }
    if (listMsg.error) {
      return {
        ...observation,
        state: 'error',
        error: listMsg.error.message || 'tools/list JSON-RPC error',
        error_code: 'RPC_ERROR',
      };
    }

    const canon = canonicaliseCapability(listMsg.result || listMsg);
    return {
      ...observation,
      state: 'ok',
      full_digest: canon.full_digest,
      tool_digests: canon.tool_digests,
      tools: canon.tools,
      error: null,
      error_code: null,
    };
  } catch (err) {
    return {
      ...observation,
      state: 'error',
      error: err.message || String(err),
      error_code: err.code || 'UNEXPECTED',
    };
  }
}
