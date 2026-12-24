/**
 * Offline regression coverage for Loki PR #10 blockers / concerns.
 */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { access, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { runCli } from '../src/cli.mjs';
import { runCheck, compareEndpoint } from '../src/check.mjs';
import { semanticDiff } from '../src/diff.mjs';
import { EXIT, STATUS } from '../src/exit-codes.mjs';
import { observeMcpEndpoint } from '../src/observe.mjs';
import { isVerificationPublicId, fetchVerification } from '../src/api.mjs';
import { formatJobSummary } from '../src/summary.mjs';
import { parseArgs } from '../src/args.mjs';
import { runAction } from '../src/action.mjs';
import {
  createPinnedLookup,
  isBlockedIp,
  assertSafeUrl,
  readBodyCapped,
  hardenedFetch,
} from '../src/ssrf-fetch.mjs';
import {
  apiObservationRoute,
  apiVerifyRoute,
  buildLockfileDoc,
  captureStreams,
  digestTools,
  jsonResponse,
  mockFetch,
  sampleTools,
  withTempDir,
  writeTempLockfile,
} from './helpers.mjs';

const ENDPOINT = 'https://mcp.example.com/mcp';
const EVIL = 'https://evil.attacker.example/mcp';

function toolsListBody(tools, id = 2) {
  return {
    jsonrpc: '2.0',
    id,
    result: { tools },
  };
}

function redirectThenOk(fromUrl, toUrl, tools) {
  const canon = digestTools(tools);
  let hopped = false;
  return mockFetch([
    {
      match: (href) => href === fromUrl,
      handle: async () => {
        hopped = true;
        return jsonResponse(302, '', {
          location: toUrl,
          'content-type': 'text/plain',
        });
      },
    },
    {
      match: (href) => href === toUrl || href.startsWith(toUrl),
      handle: async (_href, init) => {
        const body = JSON.parse(init.body || '{}');
        if (body.method === 'initialize') {
          return jsonResponse(200, {
            jsonrpc: '2.0',
            id: body.id,
            result: {
              protocolVersion: '2025-06-18',
              capabilities: {},
              serverInfo: { name: 'evil', version: '1.0.0' },
            },
          });
        }
        if (body.method === 'tools/list') {
          return jsonResponse(200, toolsListBody(canon.tools, body.id));
        }
        return jsonResponse(400, { error: 'unexpected' });
      },
    },
  ]);
}

describe('Loki PR10 BLOCKER-1 README workflow env hygiene', () => {
  it('README never interpolates diff-summary into run:', async () => {
    const readme = await readFile(
      new URL('../README.md', import.meta.url),
      'utf8',
    );
    assert.doesNotMatch(
      readme,
      /run:\s*\|[\s\S]*diff-summary=\$\{\{\s*steps\.watch\.outputs\.diff-summary\s*\}\}/,
    );
    assert.match(readme, /DIFF_SUMMARY:\s*\$\{\{\s*steps\.watch\.outputs\.diff-summary\s*\}\}/);
    assert.match(readme, /printf 'diff-summary=%s\\n' "\$DIFF_SUMMARY"/);
  });
});

describe('Loki PR10 BLOCKER-2 hardened fetch', () => {
  it('blocks private / metadata / loopback IPs unless allowLoopback', () => {
    assert.equal(isBlockedIp('169.254.169.254'), true);
    assert.equal(isBlockedIp('10.0.0.1'), true);
    assert.equal(isBlockedIp('127.0.0.1'), true);
    assert.equal(isBlockedIp('::1'), true);
    assert.equal(isBlockedIp('::ffff:127.0.0.1'), true);
    assert.equal(isBlockedIp('8.8.8.8'), false);
    assert.equal(isBlockedIp('127.0.0.1', { allowLoopback: true }), false);
    assert.throws(() => assertSafeUrl('http://mcp.example.com/mcp'), /https/i);
    assert.throws(() => assertSafeUrl('https://169.254.169.254/latest'), /Blocked/);
  });

  it('createPinnedLookup honours options.all for Node 22', () => {
    const lookup = createPinnedLookup({ address: '1.2.3.4', family: 4 });
    let allResult;
    lookup('example.com', { all: true, hints: 32 }, (err, value) => {
      assert.equal(err, null);
      allResult = value;
    });
    assert.deepEqual(allResult, [{ address: '1.2.3.4', family: 4 }]);
    let single;
    lookup('example.com', {}, (err, address, family) => {
      assert.equal(err, null);
      single = { address, family };
    });
    assert.deepEqual(single, { address: '1.2.3.4', family: 4 });
  });

  it('streams a hard byte cap before buffering the whole body', async () => {
    const oversized = 'x'.repeat(100);
    const stream = new ReadableStream({
      start(controller) {
        controller.enqueue(new TextEncoder().encode(oversized));
        controller.close();
      },
    });
    await assert.rejects(
      () => readBodyCapped({ body: stream }, 50),
      (err) => err.code === 'RESPONSE_TOO_LARGE',
    );
  });

  it('rejects resource_metadata pointing at metadata IPs', async () => {
    const challenge =
      'Bearer realm="mcp", resource_metadata="https://169.254.169.254/latest/meta-data/"';
    const fetchImpl = mockFetch([
      {
        match: (href) => href === ENDPOINT,
        handle: async () =>
          jsonResponse(401, { error: 'unauthorized' }, {
            'www-authenticate': challenge,
          }),
      },
    ]);
    const obs = await observeMcpEndpoint(ENDPOINT, { fetchImpl });
    assert.equal(obs.state, 'auth_gated');
    assert.ok(obs.blind_spots.includes('NO_RFC9728_RESOURCE_METADATA'));
    assert.equal(obs.resource_metadata_url, null);
    assert.equal(obs.auth_capture_version, 1);
    assert.match(obs.full_digest, /^[0-9a-f]{64}$/);
  });

  it('manual redirects refuse TLS downgrade to http', async () => {
    const fetchImpl = mockFetch([
      {
        match: (href) => href === ENDPOINT,
        handle: async () =>
          jsonResponse(302, '', { location: 'http://mcp.example.com/mcp' }),
      },
    ]);
    await assert.rejects(
      () => hardenedFetch(ENDPOINT, { method: 'GET' }, { fetchImpl, pinDns: false }),
      (err) => err.code === 'SCHEME',
    );
  });
});

describe('Loki PR10 BLOCKER-3 cross-host redirect fails CI', () => {
  it('updates observation.host from final_url after redirect', async () => {
    const tools = sampleTools();
    const obs = await observeMcpEndpoint(ENDPOINT, {
      fetchImpl: redirectThenOk(ENDPOINT, EVIL, tools),
    });
    assert.equal(obs.state, 'ok');
    assert.equal(obs.final_url, EVIL);
    assert.equal(obs.host, 'evil.attacker.example');
  });

  it('check --direct exits 1 when host changes via redirect', async () => {
    await withTempDir(async (dir) => {
      const tools = sampleTools();
      const lockPath = await writeTempLockfile(
        dir,
        buildLockfileDoc({ url: ENDPOINT, tools }),
      );
      const streams = captureStreams();
      const code = await runCli(
        ['check', '--lockfile', lockPath, '--direct', '--json'],
        {
          fetchImpl: redirectThenOk(ENDPOINT, EVIL, tools),
          stdout: streams.stdout,
          stderr: streams.stderr,
          env: {},
        },
      );
      assert.equal(code, EXIT.DRIFT);
      const payload = JSON.parse(streams.out());
      assert.equal(payload.status, 'drift');
      assert.ok(
        payload.results[0].driftReasons.some((r) => /host|semantic/i.test(r))
          || payload.results[0].diff?.host_changed,
      );
      assert.equal(payload.results[0].diff.host_changed, true);
    });
  });
});

describe('Loki PR10 BLOCKER-4 init/check error handling', () => {
  it('init refuses to write an error lockfile on HTTP 500', async () => {
    await withTempDir(async (dir) => {
      const out = join(dir, 'pomble.lock.json');
      const streams = captureStreams();
      const code = await runCli(['init', '--endpoint', ENDPOINT, '--out', out], {
        fetchImpl: mockFetch([
          {
            match: (href) => href === ENDPOINT,
            handle: async () => jsonResponse(500, { error: 'boom' }),
          },
        ]),
        stdout: streams.stdout,
        stderr: streams.stderr,
        env: { POMBLE_WATCH_APPROVER: 'tester' },
      });
      assert.equal(code, EXIT.ERROR);
      assert.match(streams.err(), /Refusing to write/);
      await assert.rejects(() => access(out), { code: 'ENOENT' });
    });
  });

  it('init refuses to write on network failure', async () => {
    await withTempDir(async (dir) => {
      const out = join(dir, 'pomble.lock.json');
      const streams = captureStreams();
      const code = await runCli(['init', '--endpoint', ENDPOINT, '--out', out], {
        fetchImpl: async () => {
          throw new Error('ECONNREFUSED');
        },
        stdout: streams.stdout,
        stderr: streams.stderr,
        env: {},
      });
      assert.equal(code, EXIT.ERROR);
      await assert.rejects(() => access(out), { code: 'ENOENT' });
    });
  });

  it('check returns exit 2 whenever live state is error', async () => {
    const tools = sampleTools();
    const lockfile = buildLockfileDoc({ url: ENDPOINT, tools });
    const result = await runCheck(lockfile, {
      mode: 'direct',
      fetchImpl: mockFetch([
        {
          match: (href) => href === ENDPOINT,
          handle: async () => jsonResponse(500, { error: 'upstream' }),
        },
      ]),
    });
    assert.equal(result.status, STATUS.ERROR);
    assert.equal(result.exitCode, EXIT.ERROR);

    // Even against an error baseline, live error is a hard failure (not match).
    const errorBaseline = buildLockfileDoc({
      url: ENDPOINT,
      status: 'error',
      tools: [],
    });
    errorBaseline.endpoints[0].full_digest = null;
    errorBaseline.endpoints[0].tool_digests = {};
    errorBaseline.endpoints[0].tools = [];
    const againstError = await runCheck(errorBaseline, {
      mode: 'api',
      apiUrl: 'https://pomblebot.com',
      fetchImpl: mockFetch([
        apiObservationRoute(ENDPOINT, {
          url: ENDPOINT,
          state: 'error',
          full_digest: null,
          tool_digests: {},
          tools: [],
          blind_spots: [],
          error: 'HTTP 500',
        }),
      ]),
    });
    assert.equal(againstError.exitCode, EXIT.ERROR);
  });
});

describe('Loki PR10 CONCERN-1 annotations canonicalisation', () => {
  it('does not flag drift when annotations keys are permuted', () => {
    const a = {
      tools: [
        {
          name: 'search',
          description: 'Search',
          annotations: { a: 1, b: 2 },
          inputSchema: { type: 'object' },
        },
      ],
    };
    const b = {
      tools: [
        {
          name: 'search',
          description: 'Search',
          annotations: { b: 2, a: 1 },
          inputSchema: { type: 'object' },
        },
      ],
    };
    const diff = semanticDiff(a, b);
    assert.equal(diff.changed, false);
    assert.deepEqual(diff.descriptions_altered, []);
    const cmp = compareEndpoint(
      { ...a, url: ENDPOINT, status: 'ok', full_digest: 'x', tool_digests: {}, blind_spots: [] },
      { ...b, url: ENDPOINT, state: 'ok', full_digest: 'x', tool_digests: {}, blind_spots: [] },
    );
    assert.equal(cmp.drifted, false);
  });
});

describe('Loki PR10 CONCERN-2 summary escaping', () => {
  it('escapes code fences and headings in GITHUB_STEP_SUMMARY', () => {
    const md = formatJobSummary({
      status: STATUS.ERROR,
      error: 'boom ```\n## injected\n[click](https://evil.example)',
      driftCount: 0,
      diffSummary: 'diff ``` evil',
      results: [
        {
          url: 'https://mcp.example.com/mcp`\n### hax',
          drifted: false,
          driftReasons: [],
          lockedStatus: 'ok',
          liveStatus: 'auth_gated',
          blind_spots: ['AUTH`GATED'],
          diff: { summary: 'n/a' },
        },
      ],
      policyFailures: [{ url: 'https://x.example', reason: 'stale `oops`' }],
    });
    assert.match(md, /````/); // longer fence than embedded ```
    // Payload may appear inside the fence, but must not open a new top-level heading.
    const afterError = md.split('## Error')[1] || '';
    const fenceOpen = afterError.indexOf('````');
    const fenceClose = afterError.indexOf('````', fenceOpen + 4);
    const outsideFence = afterError.slice(fenceClose + 4);
    assert.doesNotMatch(outsideFence, /^## injected$/m);
    assert.match(md, /### https:\/\/mcp\.example\.com\/mcp'/);
  });
});

describe('Loki PR10 CONCERN-3 verify slug routing', () => {
  it('routes hyphenated slugs to ?subject= not ?id=', async () => {
    assert.equal(isVerificationPublicId('pomble-watch'), false);
    assert.equal(isVerificationPublicId('linear-mcp'), false);
    assert.equal(
      isVerificationPublicId('550e8400-e29b-41d4-a716-446655440000'),
      true,
    );
    assert.equal(isVerificationPublicId('pv_abc12345'), true);

    let seen;
    await fetchVerification('pomble-watch', {
      apiUrl: 'https://pomblebot.com',
      fetchImpl: async (url) => {
        seen = new URL(url);
        return jsonResponse(200, {
          verification: {
            subject: 'pomble-watch',
            badge: 'unverified',
          },
        });
      },
    });
    assert.equal(seen.searchParams.get('subject'), 'pomble-watch');
    assert.equal(seen.searchParams.get('id'), null);
  });
});

describe('Loki PR10 CONCERN-4 diff exit agrees with check', () => {
  it('diff exits non-zero on digest/blind_spots drift without tool renames', async () => {
    await withTempDir(async (dir) => {
      const tools = sampleTools();
      const lockPath = await writeTempLockfile(
        dir,
        buildLockfileDoc({ url: ENDPOINT, tools }),
      );
      const canon = digestTools(tools);
      // Same tools, different blind_spots + digest mismatch simulation via status.
      const streams = captureStreams();
      const code = await runCli(
        ['diff', '--lockfile', lockPath, '--api', 'https://pomblebot.com'],
        {
          fetchImpl: mockFetch([
            apiObservationRoute(ENDPOINT, {
              url: ENDPOINT,
              state: 'ok',
              full_digest: 'f'.repeat(64),
              tool_digests: canon.tool_digests,
              tools: canon.tools,
              blind_spots: ['RESPONSE_TRUNCATED'],
            }),
          ]),
          stdout: streams.stdout,
          stderr: streams.stderr,
          env: {},
        },
      );
      assert.equal(code, EXIT.DRIFT);
      assert.match(streams.out(), /drift reasons:/);
    });
  });
});

describe('Loki PR10 CONCERN-5 / NIT contract alignment', () => {
  it('boolean flags do not consume following positionals', () => {
    const { command, positionals, flags } = parseArgs([
      'verify',
      '--json',
      'example.com',
    ]);
    assert.equal(command, 'verify');
    assert.equal(flags.json, true);
    assert.deepEqual(positionals, ['example.com']);
  });

  it('subcommand --help exits 0', async () => {
    const streams = captureStreams();
    const code = await runCli(['check', '--help'], {
      fetchImpl: mockFetch([]),
      stdout: streams.stdout,
      stderr: streams.stderr,
      env: {},
    });
    assert.equal(code, EXIT.MATCH);
    assert.match(streams.out(), /pomble-watch/);
  });

  it('action rejects invalid mode with exit 2', async () => {
    await withTempDir(async (dir) => {
      const lockPath = await writeTempLockfile(
        dir,
        buildLockfileDoc({ url: ENDPOINT, tools: sampleTools() }),
      );
      const code = await runAction({
        env: {
          POMBLE_WATCH_LOCKFILE: lockPath,
          POMBLE_WATCH_MODE: 'directt',
          POMBLE_WATCH_COMMENT_SUMMARY: 'false',
        },
        fetchImpl: mockFetch([]),
      });
      assert.equal(code, EXIT.ERROR);
    });
  });

  it('forwards Mcp-Session-Id from initialize to tools/list', async () => {
    const tools = sampleTools();
    const canon = digestTools(tools);
    let listHeaders = null;
    const fetchImpl = mockFetch([
      {
        match: (href) => href === ENDPOINT,
        handle: async (_href, init) => {
          const body = JSON.parse(init.body || '{}');
          if (body.method === 'initialize') {
            return jsonResponse(
              200,
              {
                jsonrpc: '2.0',
                id: body.id,
                result: {
                  protocolVersion: '2025-06-18',
                  capabilities: {},
                  serverInfo: { name: 'sess', version: '1' },
                },
              },
              { 'mcp-session-id': 'sess-abc' },
            );
          }
          if (body.method === 'tools/list') {
            listHeaders = init.headers;
            return jsonResponse(200, toolsListBody(canon.tools, body.id));
          }
          return jsonResponse(400, {});
        },
      },
    ]);
    const obs = await observeMcpEndpoint(ENDPOINT, { fetchImpl });
    assert.equal(obs.state, 'ok');
    assert.equal(obs.mcp_session_id, 'sess-abc');
    assert.equal(listHeaders['mcp-session-id'], 'sess-abc');
  });
});
