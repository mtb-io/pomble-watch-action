import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { runCheck, compareEndpoint } from '../src/check.mjs';
import { EXIT, STATUS } from '../src/exit-codes.mjs';
import {
  apiObservationRoute,
  buildLockfileDoc,
  digestTools,
  mcpAuthGatedRoute,
  mcpOkRoute,
  mockFetch,
  sampleTools,
} from './helpers.mjs';

const URL = 'https://mcp.example.com/mcp';

describe('compareEndpoint / runCheck', () => {
  it('matches when digests and status align', async () => {
    const tools = sampleTools();
    const lockfile = buildLockfileDoc({ url: URL, tools });
    const canon = digestTools(tools);
    const fetchImpl = mockFetch([
      apiObservationRoute(URL, {
        url: URL,
        state: 'ok',
        full_digest: canon.full_digest,
        tool_digests: canon.tool_digests,
        tools: canon.tools,
        oauth_metadata_digest: null,
        blind_spots: [],
      }),
    ]);

    const result = await runCheck(lockfile, {
      mode: 'api',
      apiUrl: 'https://pomblebot.com',
      fetchImpl,
    });
    assert.equal(result.status, STATUS.MATCH);
    assert.equal(result.exitCode, EXIT.MATCH);
    assert.equal(result.driftCount, 0);
  });

  it('detects drift even when upstream still returns HTTP 200', async () => {
    const lockfile = buildLockfileDoc({ url: URL, tools: sampleTools() });
    const drifted = digestTools(sampleTools('drift'));
    const fetchImpl = mockFetch([
      apiObservationRoute(URL, {
        url: URL,
        state: 'ok',
        full_digest: drifted.full_digest,
        tool_digests: drifted.tool_digests,
        tools: drifted.tools,
        oauth_metadata_digest: null,
        blind_spots: [],
        http_status: 200,
      }),
    ]);

    const result = await runCheck(lockfile, {
      mode: 'api',
      apiUrl: 'https://pomblebot.com',
      fetchImpl,
    });
    assert.equal(result.status, STATUS.DRIFT);
    assert.equal(result.exitCode, EXIT.DRIFT);
    assert.equal(result.driftCount, 1);
    assert.ok(result.results[0].driftReasons.some((r) => /full_digest/.test(r)));
  });

  it('treats declared auth_gated baselines as a match when digests align', async () => {
    const [authRoute, metaRoute, fixture] = mcpAuthGatedRoute(URL);
    const lockfile = buildLockfileDoc({
      url: URL,
      status: 'auth_gated',
      tools: [],
      full_digest: fixture.full_digest,
      blind_spots: fixture.blind_spots,
      oauth_metadata_digest: fixture.oauth.digest,
      auth_capture_version: fixture.auth_capture_version,
      www_authenticate: fixture.www_authenticate,
      resource_metadata_url: fixture.resource_metadata_url,
    });

    const fetchImpl = mockFetch([
      apiObservationRoute(URL, {
        url: URL,
        state: 'auth_gated',
        full_digest: fixture.full_digest,
        tool_digests: {},
        tools: [],
        oauth_metadata_digest: fixture.oauth.digest,
        blind_spots: fixture.blind_spots,
        auth_capture_version: fixture.auth_capture_version,
        www_authenticate: fixture.www_authenticate,
        resource_metadata_url: fixture.resource_metadata_url,
      }),
      authRoute,
      metaRoute,
    ]);

    const result = await runCheck(lockfile, {
      mode: 'api',
      apiUrl: 'https://pomblebot.com',
      fetchImpl,
    });
    assert.equal(result.status, STATUS.MATCH);
    assert.equal(result.exitCode, EXIT.MATCH);
    assert.deepEqual(result.results[0].blind_spots, fixture.blind_spots);
  });

  it('fails with exit 3 on incomplete when --fail-on-incomplete (default)', async () => {
    const lockfile = buildLockfileDoc({ url: URL, tools: sampleTools() });
    const fetchImpl = mockFetch([
      apiObservationRoute(URL, {
        url: URL,
        state: 'incomplete',
        full_digest: lockfile.endpoints[0].full_digest,
        tool_digests: lockfile.endpoints[0].tool_digests,
        tools: lockfile.endpoints[0].tools,
        blind_spots: ['TOOLS_LIST_INCOMPLETE'],
      }),
    ]);

    const result = await runCheck(lockfile, {
      mode: 'api',
      apiUrl: 'https://pomblebot.com',
      fetchImpl,
      failOnIncomplete: true,
      failOnDrift: false,
    });
    // status mismatch also causes drift; with failOnDrift false we still hit policy
    assert.ok(
      result.exitCode === EXIT.POLICY || result.status === STATUS.POLICY_FAILURE ||
        result.policyFailures.length > 0,
    );
    // Force status-aligned incomplete case:
    const incompleteLock = buildLockfileDoc({
      url: URL,
      status: 'incomplete',
      tools: [],
      blind_spots: ['TOOLS_LIST_INCOMPLETE'],
    });
    incompleteLock.endpoints[0].full_digest = null;
    incompleteLock.endpoints[0].tool_digests = {};
    incompleteLock.endpoints[0].tools = [];

    const fetchImpl2 = mockFetch([
      apiObservationRoute(URL, {
        url: URL,
        state: 'incomplete',
        full_digest: null,
        tool_digests: {},
        tools: [],
        blind_spots: ['TOOLS_LIST_INCOMPLETE'],
      }),
    ]);
    const policy = await runCheck(incompleteLock, {
      mode: 'api',
      apiUrl: 'https://pomblebot.com',
      fetchImpl: fetchImpl2,
      failOnIncomplete: true,
    });
    assert.equal(policy.status, STATUS.POLICY_FAILURE);
    assert.equal(policy.exitCode, EXIT.POLICY);
  });

  it('warns on stale by default and fails with exit 3 when failOnStale', async () => {
    const tools = sampleTools();
    const lockfile = buildLockfileDoc({ url: URL, tools });
    const canon = digestTools(tools);
    const fetchImpl = mockFetch([
      apiObservationRoute(URL, {
        url: URL,
        state: 'ok',
        stale: true,
        full_digest: canon.full_digest,
        tool_digests: canon.tool_digests,
        tools: canon.tools,
        blind_spots: [],
      }),
    ]);

    const warn = await runCheck(lockfile, {
      mode: 'api',
      apiUrl: 'https://pomblebot.com',
      fetchImpl,
      failOnStale: false,
    });
    assert.equal(warn.exitCode, EXIT.MATCH);

    const fail = await runCheck(lockfile, {
      mode: 'api',
      apiUrl: 'https://pomblebot.com',
      fetchImpl,
      failOnStale: true,
    });
    assert.equal(fail.status, STATUS.POLICY_FAILURE);
    assert.equal(fail.exitCode, EXIT.POLICY);
  });

  it('supports direct endpoint mode without Pomble API', async () => {
    const tools = sampleTools();
    const lockfile = buildLockfileDoc({ url: URL, tools });
    const fetchImpl = mockFetch([mcpOkRoute(URL, tools)]);
    const result = await runCheck(lockfile, {
      mode: 'direct',
      fetchImpl,
    });
    assert.equal(result.status, STATUS.MATCH);
    assert.equal(result.exitCode, EXIT.MATCH);
  });

  it('compareEndpoint lists explicit blind_spots for auth_gated live state', () => {
    const locked = buildLockfileDoc({ url: URL }).endpoints[0];
    const compared = compareEndpoint(locked, {
      url: URL,
      state: 'auth_gated',
      full_digest: null,
      tool_digests: {},
      tools: [],
      blind_spots: ['AUTH_GATED_TOOLS_LIST', 'NO_RFC9728_RESOURCE_METADATA'],
      oauth_metadata_digest: null,
    });
    // ok vs auth_gated is an unsupported kind mismatch, not capability drift.
    assert.equal(compared.unsupported, true);
    assert.equal(compared.drifted, false);
    assert.deepEqual(compared.blind_spots, [
      'AUTH_GATED_TOOLS_LIST',
      'NO_RFC9728_RESOURCE_METADATA',
    ]);
  });
});
