// Thin Pomble Watch HTTP client. Callers inject fetchImpl for tests.
// Expected public contracts (WP-4):
//   GET  {api}/api/v1/watch/observations/latest?url=<canonical>
//   GET  {api}/api/v1/verify/status?subject=<domain|owner/repo|slug>
//        or GET {api}/api/v1/verify/status?id=<public_id>

export const DEFAULT_API_URL = 'https://pomblebot.com';

export class ApiError extends Error {
  constructor(message, { status = 0, code = 'API_ERROR', body = null } = {}) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.body = body;
  }
}

function normaliseOrigin(apiUrl) {
  const raw = String(apiUrl || DEFAULT_API_URL).trim().replace(/\/+$/, '');
  if (!raw) return DEFAULT_API_URL;
  try {
    const u = new URL(raw);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') {
      throw new Error('API URL must be http(s)');
    }
    return u.origin;
  } catch (err) {
    throw new ApiError(`Invalid API URL: ${err.message}`, { code: 'INVALID_API_URL' });
  }
}

function authHeaders(apiKey) {
  if (!apiKey) return {};
  return { authorization: `Bearer ${apiKey}` };
}

const API_TIMEOUT_MS = 15_000;
const API_MAX_BODY_BYTES = 512 * 1024;

async function readJson(response) {
  let text = '';
  if (typeof response.text === 'function') {
    text = await response.text();
    if (Buffer.byteLength(text, 'utf8') > API_MAX_BODY_BYTES) {
      throw new ApiError(`API response exceeded ${API_MAX_BODY_BYTES} byte cap`, {
        status: response.status,
        code: 'RESPONSE_TOO_LARGE',
      });
    }
  }
  if (!text) return null;
  try {
    return JSON.parse(text);
  } catch {
    throw new ApiError('API returned non-JSON body', {
      status: response.status,
      code: 'INVALID_JSON',
      body: text.slice(0, 200),
    });
  }
}

function apiFetchInit(headers) {
  return {
    method: 'GET',
    headers,
    redirect: 'manual',
    signal: AbortSignal.timeout(API_TIMEOUT_MS),
  };
}

/** Public verification ids: UUID or prefixed pv_… — never hyphenated slugs. */
export function isVerificationPublicId(value) {
  const v = String(value || '').trim();
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(v)) {
    return true;
  }
  if (/^pv_[A-Za-z0-9_-]{8,64}$/.test(v)) return true;
  return false;
}

/**
 * Fetch the latest Pomble Watch observation for a locked endpoint URL.
 */
export async function fetchLatestObservation(url, {
  apiUrl = DEFAULT_API_URL,
  apiKey = '',
  fetchImpl = globalThis.fetch,
} = {}) {
  const origin = normaliseOrigin(apiUrl);
  const target = new URL('/api/v1/watch/observations/latest', origin);
  target.searchParams.set('url', url);

  let response;
  try {
    response = await fetchImpl(
      target.toString(),
      apiFetchInit({
        accept: 'application/json',
        'user-agent': 'PombleWatch-CLI/0.1 (+https://pomblebot.com)',
        ...authHeaders(apiKey),
      }),
    );
  } catch (err) {
    throw new ApiError(`Failed to reach Pomble Watch API: ${err.message}`, {
      code: 'NETWORK',
    });
  }

  if (response.status >= 300 && response.status < 400) {
    throw new ApiError('Pomble Watch API returned an unexpected redirect', {
      status: response.status,
      code: 'REDIRECT',
    });
  }

  const body = await readJson(response);
  if (response.status === 404) {
    throw new ApiError('No Pomble Watch observation found for that URL', {
      status: 404,
      code: 'NOT_FOUND',
      body,
    });
  }
  if (!(response.status >= 200 && response.status < 300)) {
    throw new ApiError(
      body?.message || `Pomble Watch API returned HTTP ${response.status}`,
      { status: response.status, code: body?.error || 'HTTP', body },
    );
  }

  // Accept either a bare observation or { observation: {...} }.
  const observation = body?.observation && typeof body.observation === 'object'
    ? body.observation
    : body;
  if (!observation || typeof observation !== 'object') {
    throw new ApiError('Malformed observation payload', { code: 'MALFORMED', body });
  }

  return normaliseObservation(observation, url);
}

/**
 * Fetch factual publisher verification state (zero arbitrary scores).
 */
export async function fetchVerification(subjectOrSlug, {
  apiUrl = DEFAULT_API_URL,
  apiKey = '',
  fetchImpl = globalThis.fetch,
} = {}) {
  const origin = normaliseOrigin(apiUrl);
  const target = new URL('/api/v1/verify/status', origin);
  const value = String(subjectOrSlug || '').trim();
  if (!value) {
    throw new ApiError('Provide an endpoint URL, domain, owner/repo, or verification id', {
      code: 'MISSING_SUBJECT',
    });
  }

  if (isVerificationPublicId(value)) {
    target.searchParams.set('id', value);
  } else if (value.startsWith('https://') || value.startsWith('http://')) {
    target.searchParams.set('url', value);
  } else {
    target.searchParams.set('subject', value);
  }

  let response;
  try {
    response = await fetchImpl(
      target.toString(),
      apiFetchInit({
        accept: 'application/json',
        'user-agent': 'PombleWatch-CLI/0.1 (+https://pomblebot.com)',
        ...authHeaders(apiKey),
      }),
    );
  } catch (err) {
    throw new ApiError(`Failed to reach Pomble Verify API: ${err.message}`, {
      code: 'NETWORK',
    });
  }

  if (response.status >= 300 && response.status < 400) {
    throw new ApiError('Pomble Verify API returned an unexpected redirect', {
      status: response.status,
      code: 'REDIRECT',
    });
  }

  const body = await readJson(response);
  if (response.status === 404) {
    return {
      subject: value,
      status: 'unverified',
      badge: 'unverified',
      method: null,
      proof_method: null,
      verified_at: null,
      expires_at: null,
      revalidated_at: null,
      revoked_at: null,
      notice: 'No publisher verification record found.',
    };
  }
  if (!(response.status >= 200 && response.status < 300)) {
    throw new ApiError(
      body?.message || `Pomble Verify API returned HTTP ${response.status}`,
      { status: response.status, code: body?.error || 'HTTP', body },
    );
  }

  const verification = body?.verification && typeof body.verification === 'object'
    ? body.verification
    : body;

  const badge =
    verification.badge ||
    verification.status ||
    body?.badge ||
    'unverified';

  return {
    subject: verification.subject || value,
    status: badge,
    badge,
    method: verification.method || null,
    proof_method: verification.method || verification.proof_method || null,
    verified_at: verification.verified_at || null,
    expires_at: verification.expires_at || body?.expires_at || null,
    revalidated_at:
      verification.last_revalidated_at ||
      verification.revalidated_at ||
      null,
    revoked_at: verification.revoked_at || null,
    notice: body?.notice || null,
  };
}

export function normaliseObservation(raw, fallbackUrl) {
  const status = raw.state || raw.status || 'error';
  const out = {
    url: raw.url || raw.canonical_url || fallbackUrl,
    final_url: raw.final_url || raw.url || fallbackUrl,
    host: raw.host || null,
    state: status,
    status,
    full_digest: raw.full_digest ?? null,
    tool_digests:
      raw.tool_digests && typeof raw.tool_digests === 'object'
        ? raw.tool_digests
        : {},
    tools: Array.isArray(raw.tools) ? raw.tools : [],
    oauth_metadata_digest: raw.oauth_metadata_digest ?? null,
    oauth_metadata: raw.oauth_metadata ?? null,
    blind_spots: Array.isArray(raw.blind_spots) ? raw.blind_spots : [],
    observed_at: raw.observed_at || null,
    stale: Boolean(raw.stale) || status === 'stale',
  };
  if (raw.auth_capture_version != null) {
    out.auth_capture_version = raw.auth_capture_version;
  }
  if (raw.www_authenticate != null) {
    out.www_authenticate = raw.www_authenticate;
  }
  if (typeof raw.www_authenticate_header === 'string') {
    out.www_authenticate_header = raw.www_authenticate_header;
  }
  if (typeof raw.www_authenticate_digest === 'string') {
    out.www_authenticate_digest = raw.www_authenticate_digest;
  }
  if (typeof raw.resource_metadata_url === 'string' || raw.resource_metadata_url === null) {
    out.resource_metadata_url = raw.resource_metadata_url;
  }
  return out;
}
