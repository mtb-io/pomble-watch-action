import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  AUTH_CAPTURE_VERSION,
  WWW_AUTHENTICATE_MAX_BYTES,
  canonicaliseAuthGated,
  hasFreshAuthCapture,
  normaliseWwwAuthenticateChallenge,
  parseWwwAuthenticateChallenge,
} from '../src/canonical.mjs';
import { compareEndpoint, runCheck, unsupportedComparisonReason } from '../src/check.mjs';
import { semanticDiff } from '../src/diff.mjs';
import { EXIT, STATUS } from '../src/exit-codes.mjs';
import { endpointFromObservation } from '../src/lockfile.mjs';
import { observeMcpEndpoint } from '../src/observe.mjs';
import {
  AUTH_CAPTURE_VERSION as HELPER_AUTH_CAPTURE_VERSION,
  buildLockfileDoc,
  mcpAuthGatedRoute,
  mockFetch,
} from './helpers.mjs';

const URL = 'https://mcp.example.com/mcp';

assert.equal(HELPER_AUTH_CAPTURE_VERSION, AUTH_CAPTURE_VERSION);

describe('auth_gated --direct digest (PR #17 parity)', () => {
  it('matches a pinned auth_gated baseline when auth posture is unchanged', async () => {
    const [authRoute, metaRoute, fixture] = mcpAuthGatedRoute(URL);
    const lockfile = buildLockfileDoc({
      url: URL,
      status: 'auth_gated',
      tools: [],
      full_digest: fixture.full_digest,
      oauth_metadata_digest: fixture.oauth.digest,
      blind_spots: fixture.blind_spots,
      auth_capture_version: AUTH_CAPTURE_VERSION,
      www_authenticate: fixture.www_authenticate,
      resource_metadata_url: fixture.resource_metadata_url,
    });

    const result = await runCheck(lockfile, {
      mode: 'direct',
      fetchImpl: mockFetch([authRoute, metaRoute]),
    });
    assert.equal(result.status, STATUS.MATCH);
    assert.equal(result.exitCode, EXIT.MATCH);
    assert.equal(result.driftCount, 0);
    assert.equal(result.results[0].matched, true);
    assert.equal(result.results[0].live.auth_capture_version, AUTH_CAPTURE_VERSION);
    assert.equal(result.results[0].live.full_digest, fixture.full_digest);
  });

  it('ignores volatile WWW-Authenticate params (nonce/error) for drift', async () => {
    const baseParams = {
      realm: 'mcp',
      scope: 'tools',
      resource_metadata: 'https://mcp.example.com/.well-known/oauth-protected-resource',
    };
    const [baseAuth, baseMeta, baseFixture] = mcpAuthGatedRoute(URL, {
      wwwAuthenticateParams: baseParams,
    });
    const lockfile = buildLockfileDoc({
      url: URL,
      status: 'auth_gated',
      tools: [],
      full_digest: baseFixture.full_digest,
      oauth_metadata_digest: baseFixture.oauth.digest,
      blind_spots: baseFixture.blind_spots,
      auth_capture_version: AUTH_CAPTURE_VERSION,
      www_authenticate: baseFixture.www_authenticate,
      resource_metadata_url: baseFixture.resource_metadata_url,
    });

    const [volatileAuth, volatileMeta] = mcpAuthGatedRoute(URL, {
      wwwAuthenticateParams: {
        ...baseParams,
        error: 'invalid_token',
        error_description: 'The access token expired',
        error_uri: 'https://example.com/error',
        nonce: 'abc123',
        state: 'xyz',
      },
    });

    const result = await runCheck(lockfile, {
      mode: 'direct',
      fetchImpl: mockFetch([volatileAuth, volatileMeta]),
    });
    assert.equal(result.status, STATUS.MATCH);
    assert.equal(result.exitCode, EXIT.MATCH);

    const base = {
      state: 'auth_gated',
      www_authenticate: { scheme: 'Bearer', params: baseParams },
      resource_metadata_url: baseParams.resource_metadata,
      blind_spots: ['AUTH_GATED_TOOLS_LIST'],
    };
    const volatile = {
      ...base,
      www_authenticate: {
        scheme: 'Bearer',
        params: {
          ...baseParams,
          error: 'invalid_token',
          nonce: 'abc123',
          state: 'xyz',
        },
      },
    };
    assert.equal(
      canonicaliseAuthGated(base).full_digest,
      canonicaliseAuthGated(volatile).full_digest,
    );
    assert.equal(semanticDiff(base, volatile).auth_changed, false);
  });

  it('flags explicit auth posture drift when scope/realm changes', async () => {
    const [baseAuth, baseMeta, baseFixture] = mcpAuthGatedRoute(URL, {
      wwwAuthenticateParams: {
        realm: 'mcp',
        scope: 'tools',
        resource_metadata: 'https://mcp.example.com/.well-known/oauth-protected-resource',
      },
    });
    const lockfile = buildLockfileDoc({
      url: URL,
      status: 'auth_gated',
      tools: [],
      full_digest: baseFixture.full_digest,
      oauth_metadata_digest: baseFixture.oauth.digest,
      blind_spots: baseFixture.blind_spots,
      auth_capture_version: AUTH_CAPTURE_VERSION,
      www_authenticate: baseFixture.www_authenticate,
      resource_metadata_url: baseFixture.resource_metadata_url,
    });

    const [driftAuth, driftMeta, driftFixture] = mcpAuthGatedRoute(URL, {
      wwwAuthenticateParams: {
        realm: 'other',
        scope: 'openid',
        resource_metadata: 'https://mcp.example.com/.well-known/oauth-protected-resource',
      },
    });
    assert.notEqual(baseFixture.full_digest, driftFixture.full_digest);

    const result = await runCheck(lockfile, {
      mode: 'direct',
      fetchImpl: mockFetch([driftAuth, driftMeta]),
    });
    assert.equal(result.status, STATUS.DRIFT);
    assert.equal(result.exitCode, EXIT.DRIFT);
    assert.ok(
      result.results[0].driftReasons.some((r) => /auth posture digest mismatch/.test(r)),
    );
    assert.equal(result.results[0].diff.auth_changed, true);
    assert.ok(!result.results[0].driftReasons.includes('full_digest mismatch'));
  });

  it('parses WWW-Authenticate in linear time with hard bounds', () => {
    const huge = `Bearer ${'a'.repeat(50000)}=`;
    const start = performance.now();
    const parsed = parseWwwAuthenticateChallenge(huge);
    const elapsed = performance.now() - start;
    assert.ok(elapsed < 50, `parse took ${elapsed}ms`);
    assert.equal(parsed.scheme, 'bearer');

    const capped = parseWwwAuthenticateChallenge(`Bearer realm="${'x'.repeat(2000)}"`);
    assert.ok(capped.params.realm.length <= 512);

    const overCap = 'B'.repeat(WWW_AUTHENTICATE_MAX_BYTES + 100);
    // Still returns quickly; may be null if scheme truncated oddly.
    const start2 = performance.now();
    parseWwwAuthenticateChallenge(overCap);
    assert.ok(performance.now() - start2 < 50);
  });

  it('lowercases scheme per RFC 9110 and keeps only stable params', () => {
    const parsed = parseWwwAuthenticateChallenge(
      'Bearer realm="mcp", resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource", nonce="n1", error="invalid_token"',
    );
    assert.equal(parsed.scheme, 'bearer');
    const normalised = normaliseWwwAuthenticateChallenge(parsed);
    assert.equal(normalised.scheme, 'bearer');
    assert.equal(normalised.params.realm, 'mcp');
    assert.equal(normalised.params.nonce, undefined);
    assert.equal(normalised.params.error, undefined);

    const upper = canonicaliseAuthGated({
      state: 'auth_gated',
      www_authenticate: { scheme: 'Bearer', params: { realm: 'mcp' } },
      blind_spots: ['AUTH_GATED_TOOLS_LIST'],
    });
    const lower = canonicaliseAuthGated({
      state: 'auth_gated',
      www_authenticate: { scheme: 'bearer', params: { realm: 'mcp' } },
      blind_spots: ['AUTH_GATED_TOOLS_LIST'],
    });
    assert.equal(upper.full_digest, lower.full_digest);
  });

  it('emits unsupported for legacy null-digest auth_gated pins', async () => {
    const [authRoute, metaRoute] = mcpAuthGatedRoute(URL);
    const lockfile = buildLockfileDoc({
      url: URL,
      status: 'auth_gated',
      tools: [],
      full_digest: null,
      blind_spots: ['AUTH_GATED_TOOLS_LIST'],
    });
    // Explicitly omit auth_capture_version (legacy).
    delete lockfile.endpoints[0].auth_capture_version;

    const result = await runCheck(lockfile, {
      mode: 'direct',
      fetchImpl: mockFetch([authRoute, metaRoute]),
    });
    assert.equal(result.status, STATUS.UNSUPPORTED);
    assert.equal(result.exitCode, EXIT.ERROR);
    assert.equal(result.errorCode, 'UNSUPPORTED_COMPARISON');
    assert.match(result.diffSummary, /unsupported comparison/i);
    assert.match(result.diffSummary, /null or invalid full_digest|legacy/i);
    assert.match(result.diffSummary, /re-pin/i);
    assert.equal(result.results[0].drifted, false);
    assert.equal(result.results[0].unsupported, true);
  });

  it('emits unsupported when auth_capture_version is missing on the lockfile pin', () => {
    const digest = canonicaliseAuthGated({
      state: 'auth_gated',
      www_authenticate: { scheme: 'bearer', params: { realm: 'mcp' } },
      blind_spots: ['AUTH_GATED_TOOLS_LIST'],
    }).full_digest;
    const locked = {
      url: URL,
      status: 'auth_gated',
      full_digest: digest,
      tool_digests: {},
      oauth_metadata_digest: null,
      blind_spots: ['AUTH_GATED_TOOLS_LIST'],
      tools: [],
    };
    const live = {
      url: URL,
      state: 'auth_gated',
      full_digest: digest,
      auth_capture_version: AUTH_CAPTURE_VERSION,
      tool_digests: {},
      oauth_metadata_digest: null,
      blind_spots: ['AUTH_GATED_TOOLS_LIST'],
      tools: [],
      www_authenticate: { scheme: 'bearer', params: { realm: 'mcp' } },
    };
    assert.equal(hasFreshAuthCapture(locked), false);
    const reason = unsupportedComparisonReason(locked, live);
    assert.match(reason, /missing auth_capture_version/);
    const compared = compareEndpoint(locked, live);
    assert.equal(compared.unsupported, true);
    assert.equal(compared.drifted, false);
  });

  it('emits unsupported for ok vs auth_gated kind mismatch', () => {
    const locked = buildLockfileDoc({ url: URL, tools: [] }).endpoints[0];
    const live = {
      url: URL,
      state: 'auth_gated',
      full_digest: 'a'.repeat(64),
      auth_capture_version: AUTH_CAPTURE_VERSION,
      tool_digests: {},
      tools: [],
      blind_spots: ['AUTH_GATED_TOOLS_LIST'],
      oauth_metadata_digest: null,
    };
    const compared = compareEndpoint(locked, live);
    assert.equal(compared.unsupported, true);
    assert.match(compared.unsupportedReason, /not comparable/);
    assert.equal(compared.drifted, false);
  });

  it('init/observe writes auth_capture_version and a 64-hex digest for auth_gated', async () => {
    const [authRoute, metaRoute, fixture] = mcpAuthGatedRoute(URL);
    const obs = await observeMcpEndpoint(URL, {
      fetchImpl: mockFetch([authRoute, metaRoute]),
    });
    assert.equal(obs.state, 'auth_gated');
    assert.equal(obs.auth_capture_version, AUTH_CAPTURE_VERSION);
    assert.match(obs.full_digest, /^[0-9a-f]{64}$/);
    assert.equal(obs.full_digest, fixture.full_digest);
    assert.equal(obs.www_authenticate.scheme, 'bearer');

    const entry = endpointFromObservation(obs, { url: URL });
    assert.equal(entry.auth_capture_version, AUTH_CAPTURE_VERSION);
    assert.equal(entry.full_digest, fixture.full_digest);
  });
});
