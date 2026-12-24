// Defence-in-depth HTTPS client for the CLI / Action.
// HTTPS-only, manual redirect re-validation, private/reserved/metadata IP blocking,
// AbortSignal.timeout, streaming byte caps, Node 22 lookup({ all: true }) support.
import dns from 'node:dns';
import net from 'node:net';
import { promisify } from 'node:util';

const dnsLookupAll = promisify(dns.lookup);

export const SSRF_MAX_REDIRECTS = 5;
export const SSRF_TIMEOUT_MS = 10_000;
export const SSRF_MAX_BODY_BYTES = 512 * 1024;
export const SSRF_OAUTH_MAX_BODY_BYTES = 64 * 1024;

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const REDIRECT_DROP_HEADERS = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'cookie2',
  'x-api-key',
]);

export class SsrfError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'SsrfError';
    this.code = code;
  }
}

function ipv4ToInt(ip) {
  const parts = ip.split('.').map((p) => Number(p));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return null;
  }
  return (((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3]) >>> 0;
}

function inCidrV4(ip, base, prefix) {
  const a = ipv4ToInt(ip);
  const b = ipv4ToInt(base);
  if (a == null || b == null) return false;
  const mask = prefix === 0 ? 0 : ((0xffffffff << (32 - prefix)) >>> 0);
  return (a & mask) === (b & mask);
}

function parseIpv6(ip) {
  let s = String(ip).toLowerCase();
  if (s.startsWith('[') && s.endsWith(']')) s = s.slice(1, -1);
  const zone = s.indexOf('%');
  if (zone !== -1) s = s.slice(0, zone);

  if (s.includes('.')) {
    const lastColon = s.lastIndexOf(':');
    const v4 = s.slice(lastColon + 1);
    const v4int = ipv4ToInt(v4);
    if (v4int == null) return null;
    const hi = (v4int >>> 16) & 0xffff;
    const lo = v4int & 0xffff;
    s = `${s.slice(0, lastColon)}:${hi.toString(16)}:${lo.toString(16)}`;
  }

  const sides = s.split('::');
  if (sides.length > 2) return null;
  let head = sides[0] ? sides[0].split(':') : [];
  let tail = sides.length === 2 ? (sides[1] ? sides[1].split(':') : []) : [];
  if (sides.length === 1) {
    head = s.split(':');
    tail = [];
  }
  const missing = 8 - (head.length + tail.length);
  if (sides.length === 2) {
    if (missing < 0) return null;
  } else if (head.length !== 8) {
    return null;
  }
  const parts = [
    ...head,
    ...Array(sides.length === 2 ? missing : 0).fill('0'),
    ...tail,
  ];
  if (parts.length !== 8) return null;
  const hextets = [];
  for (const p of parts) {
    if (!/^[0-9a-f]{1,4}$/.test(p)) return null;
    hextets.push(parseInt(p, 16));
  }
  return hextets;
}

function isIpv4MappedIpv6(hextets) {
  return hextets[0] === 0 && hextets[1] === 0 && hextets[2] === 0
    && hextets[3] === 0 && hextets[4] === 0 && hextets[5] === 0xffff;
}

function mappedIpv4(hextets) {
  return `${(hextets[6] >> 8) & 0xff}.${hextets[6] & 0xff}.${(hextets[7] >> 8) & 0xff}.${hextets[7] & 0xff}`;
}

function isLoopbackIp(address) {
  const family = net.isIP(address);
  if (family === 4) return inCidrV4(address, '127.0.0.0', 8);
  if (family === 6) {
    const h = parseIpv6(address);
    if (!h) return false;
    if (isIpv4MappedIpv6(h)) return isLoopbackIp(mappedIpv4(h));
    return h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0
      && h[4] === 0 && h[5] === 0 && h[6] === 0 && h[7] === 1;
  }
  return false;
}

/** True when the address must not be contacted (SSRF blocklist). */
export function isBlockedIp(address, { allowLoopback = false } = {}) {
  if (allowLoopback && isLoopbackIp(address)) return false;
  const family = net.isIP(address);
  if (family === 4) {
    if (inCidrV4(address, '0.0.0.0', 8)) return true;
    if (inCidrV4(address, '10.0.0.0', 8)) return true;
    if (inCidrV4(address, '127.0.0.0', 8)) return true;
    if (inCidrV4(address, '169.254.0.0', 16)) return true;
    if (inCidrV4(address, '172.16.0.0', 12)) return true;
    if (inCidrV4(address, '192.168.0.0', 16)) return true;
    if (inCidrV4(address, '100.64.0.0', 10)) return true;
    if (inCidrV4(address, '192.0.0.0', 24)) return true;
    if (inCidrV4(address, '192.0.2.0', 24)) return true;
    if (inCidrV4(address, '198.18.0.0', 15)) return true;
    if (inCidrV4(address, '198.51.100.0', 24)) return true;
    if (inCidrV4(address, '203.0.113.0', 24)) return true;
    if (inCidrV4(address, '224.0.0.0', 4)) return true;
    if (inCidrV4(address, '240.0.0.0', 4)) return true;
    if (address === '255.255.255.255') return true;
    return false;
  }
  if (family === 6) {
    const h = parseIpv6(address);
    if (!h) return true;
    if (h.every((x) => x === 0)) return true;
    if (h[0] === 0 && h[1] === 0 && h[2] === 0 && h[3] === 0
      && h[4] === 0 && h[5] === 0 && h[6] === 0 && h[7] === 1) return true;
    if ((h[0] & 0xffc0) === 0xfe80) return true;
    if ((h[0] & 0xffc0) === 0xfec0) return true;
    if ((h[0] & 0xfe00) === 0xfc00) return true;
    if ((h[0] & 0xff00) === 0xff00) return true;
    if (h[0] === 0x2002) return true;
    if (h[0] === 0x2001 && h[1] === 0) return true;
    if (h[0] === 0x64 && h[1] === 0xff9b
      && h[2] === 0 && h[3] === 0 && h[4] === 0 && h[5] === 0) return true;
    if (h[0] === 0x64 && h[1] === 0xff9b && h[2] === 1) return true;
    if (isIpv4MappedIpv6(h)) return isBlockedIp(mappedIpv4(h), { allowLoopback });
    if (h[0] === 0 && h[1] === 0 && h[2] === 0
      && h[3] === 0 && h[4] === 0 && h[5] === 0) return true;
    return false;
  }
  return true;
}

/** Validate candidate URL before any network I/O. HTTPS only. */
export function assertSafeUrl(raw, { allowLoopback = false } = {}) {
  let url;
  try {
    url = new URL(String(raw));
  } catch {
    throw new SsrfError('INVALID_URL', 'URL is not valid');
  }
  if (url.protocol !== 'https:') {
    throw new SsrfError('SCHEME', 'Only https:// URLs are allowed');
  }
  if (url.username || url.password) {
    throw new SsrfError('USERINFO', 'URL userinfo is not allowed');
  }
  const host = url.hostname;
  if (!host) throw new SsrfError('HOST', 'URL host is required');
  const bare = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
  if (net.isIP(bare) && isBlockedIp(bare, { allowLoopback })) {
    throw new SsrfError('BLOCKED_IP', `Blocked address: ${bare}`);
  }
  return url;
}

export async function resolveAndPin(hostname, {
  lookup = dnsLookupAll,
  allowLoopback = false,
} = {}) {
  const bare = hostname.startsWith('[') && hostname.endsWith(']')
    ? hostname.slice(1, -1)
    : hostname;
  if (net.isIP(bare)) {
    if (isBlockedIp(bare, { allowLoopback })) {
      throw new SsrfError('BLOCKED_IP', `Blocked address: ${bare}`);
    }
    return { address: bare, family: net.isIP(bare), records: [{ address: bare, family: net.isIP(bare) }] };
  }

  let records;
  try {
    records = await lookup(bare, { all: true, verbatim: true });
  } catch (err) {
    throw new SsrfError('DNS', `DNS lookup failed: ${err.message}`);
  }
  if (!Array.isArray(records) || records.length === 0) {
    throw new SsrfError('DNS', 'DNS lookup returned no records');
  }
  for (const rec of records) {
    if (isBlockedIp(rec.address, { allowLoopback })) {
      throw new SsrfError('BLOCKED_IP', `Blocked address in DNS: ${rec.address}`);
    }
  }
  return { address: records[0].address, family: records[0].family, records };
}

/**
 * DNS lookup that always returns the pinned address.
 * Honours `options.all` (Node 22 autoSelectFamily passes `{ all: true }`).
 */
export function createPinnedLookup(pin) {
  return (hostname, options, callback) => {
    const cb = typeof options === 'function' ? options : callback;
    const opts = typeof options === 'function' ? null : options;
    if (opts && typeof opts === 'object' && opts.all) {
      cb(null, [{ address: pin.address, family: pin.family }]);
      return;
    }
    cb(null, pin.address, pin.family);
  };
}

function headerGet(headers, name) {
  if (!headers) return null;
  if (typeof headers.get === 'function') return headers.get(name);
  const key = String(name).toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === key) return Array.isArray(v) ? v[0] : v;
  }
  return null;
}

function stripRedirectHeaders(headers, { crossOrigin }) {
  const out = { ...(headers || {}) };
  if (!crossOrigin) return out;
  for (const key of Object.keys(out)) {
    if (REDIRECT_DROP_HEADERS.has(key.toLowerCase())) delete out[key];
  }
  return out;
}

/**
 * Stream-read a response body with a hard UTF-8 byte cap before buffering the whole payload.
 */
export async function readBodyCapped(response, maxBytes = SSRF_MAX_BODY_BYTES) {
  const limit = Number(maxBytes) || SSRF_MAX_BODY_BYTES;

  if (response?.body && typeof response.body.getReader === 'function') {
    const reader = response.body.getReader();
    const chunks = [];
    let size = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      const chunk = value instanceof Uint8Array ? value : new Uint8Array(value);
      size += chunk.byteLength;
      if (size > limit) {
        try { await reader.cancel(); } catch { /* ignore */ }
        const err = new SsrfError('RESPONSE_TOO_LARGE', `Response exceeded ${limit} byte cap`);
        throw err;
      }
      chunks.push(chunk);
    }
    const merged = new Uint8Array(size);
    let offset = 0;
    for (const chunk of chunks) {
      merged.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return Buffer.from(merged).toString('utf8');
  }

  if (typeof response?.arrayBuffer === 'function') {
    const buf = Buffer.from(await response.arrayBuffer());
    if (buf.length > limit) {
      throw new SsrfError('RESPONSE_TOO_LARGE', `Response exceeded ${limit} byte cap`);
    }
    return buf.toString('utf8');
  }

  if (typeof response?.text === 'function') {
    const text = await response.text();
    if (Buffer.byteLength(text, 'utf8') > limit) {
      throw new SsrfError('RESPONSE_TOO_LARGE', `Response exceeded ${limit} byte cap`);
    }
    return text;
  }

  return '';
}

function mergeSignals(timeoutMs, outer) {
  const timeout = AbortSignal.timeout(timeoutMs);
  if (!outer) return timeout;
  if (typeof AbortSignal.any === 'function') {
    return AbortSignal.any([timeout, outer]);
  }
  return timeout;
}

/**
 * Hardened fetch: HTTPS-only, manual redirects, IP checks, timeouts, capped bodies.
 * When `fetchImpl` is injected (tests), DNS pinning is skipped but URL / redirect /
 * timeout / body-cap rules still apply. Set `allowLoopback: true` only for local fixtures.
 */
export async function hardenedFetch(rawUrl, init = {}, options = {}) {
  const {
    fetchImpl = globalThis.fetch,
    timeoutMs = SSRF_TIMEOUT_MS,
    maxBytes = SSRF_MAX_BODY_BYTES,
    maxRedirects = SSRF_MAX_REDIRECTS,
    allowLoopback = false,
    lookup,
    pinDns = fetchImpl === globalThis.fetch,
  } = options;

  if (typeof fetchImpl !== 'function') {
    throw new SsrfError('NO_FETCH', 'fetch is not available; Node 22+ is required');
  }

  let current = assertSafeUrl(rawUrl, { allowLoopback });
  if (pinDns) {
    await resolveAndPin(current.hostname, { lookup, allowLoopback });
  }

  let method = String(init.method || 'GET').toUpperCase();
  let body = init.body ?? null;
  let headers = { ...(init.headers || {}) };
  const redirectChain = [];
  const deadlineSignal = mergeSignals(timeoutMs, init.signal);

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const response = await fetchImpl(current.toString(), {
      ...init,
      method,
      headers,
      body,
      redirect: 'manual',
      signal: deadlineSignal,
    });

    if (REDIRECT_STATUSES.has(response.status)) {
      const location = headerGet(response.headers, 'location');
      if (!location) {
        throw new SsrfError('REDIRECT', 'Redirect without Location header');
      }
      if (hop >= maxRedirects) {
        throw new SsrfError('REDIRECT_LIMIT', `Exceeded ${maxRedirects} redirects`);
      }
      let next;
      try {
        next = new URL(String(location), current);
      } catch {
        throw new SsrfError('REDIRECT', 'Invalid redirect Location');
      }
      const previous = current;
      current = assertSafeUrl(next, { allowLoopback });
      if (pinDns) {
        await resolveAndPin(current.hostname, { lookup, allowLoopback });
      }
      redirectChain.push(current.toString());

      const methodDowngraded = response.status === 303
        || ((response.status === 301 || response.status === 302)
          && method !== 'GET' && method !== 'HEAD');
      if (methodDowngraded) {
        method = 'GET';
        body = null;
      }
      headers = stripRedirectHeaders(headers, {
        crossOrigin: previous.origin !== current.origin,
      });
      continue;
    }

    const text = await readBodyCapped(response, maxBytes);
    return {
      ok: response.status >= 200 && response.status < 300,
      status: response.status,
      headers: response.headers,
      url: current.toString(),
      finalUrl: current.toString(),
      redirectChain,
      async text() {
        return text;
      },
      async arrayBuffer() {
        return Buffer.from(text, 'utf8');
      },
      async json() {
        return JSON.parse(text);
      },
    };
  }

  throw new SsrfError('REDIRECT_LIMIT', `Exceeded ${maxRedirects} redirects`);
}
