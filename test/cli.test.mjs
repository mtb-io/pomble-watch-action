import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { runCli } from '../src/cli.mjs';
import { EXIT } from '../src/exit-codes.mjs';
import { validateLockfile } from '../src/lockfile.mjs';
import {
  apiObservationRoute,
  apiVerifyRoute,
  buildLockfileDoc,
  captureStreams,
  digestTools,
  mcpAuthGatedRoute,
  mcpOkRoute,
  mockFetch,
  sampleTools,
  withTempDir,
  writeTempLockfile,
} from './helpers.mjs';

const URL = 'https://mcp.example.com/mcp';

describe('cli commands', () => {
  it('init writes a human-reviewable pomble.lock.json', async () => {
    await withTempDir(async (dir) => {
      const out = join(dir, 'pomble.lock.json');
      const streams = captureStreams();
      const code = await runCli(
        ['init', '--endpoint', URL, '--out', out],
        {
          fetchImpl: mockFetch([mcpOkRoute(URL, sampleTools())]),
          stdout: streams.stdout,
          stderr: streams.stderr,
          env: { POMBLE_WATCH_APPROVER: 'cli-tester' },
        },
      );
      assert.equal(code, EXIT.MATCH);
      const doc = JSON.parse(await readFile(out, 'utf8'));
      validateLockfile(doc);
      assert.equal(doc.lockfileVersion, 1);
      assert.equal(doc.canonical_schema_version, 'v1-jcs-rfc8785');
      assert.equal(doc.approved_by, 'cli-tester');
      assert.equal(doc.endpoints[0].status, 'ok');
      assert.ok(doc.endpoints[0].full_digest);
      assert.ok(doc.endpoints[0].tool_digests.search);
      assert.deepEqual(doc.endpoints[0].blind_spots, []);
      assert.match(streams.out(), /Wrote /);
    });
  });

  it('init records auth_gated status and blind_spots', async () => {
    await withTempDir(async (dir) => {
      const out = join(dir, 'pomble.lock.json');
      const routes = mcpAuthGatedRoute(URL);
      const streams = captureStreams();
      const code = await runCli(['init', '--endpoint', URL, '--out', out], {
        fetchImpl: mockFetch(routes.slice(0, 2)),
        stdout: streams.stdout,
        stderr: streams.stderr,
        env: { POMBLE_WATCH_APPROVER: 'cli-tester' },
      });
      assert.equal(code, EXIT.MATCH);
      const doc = JSON.parse(await readFile(out, 'utf8'));
      assert.equal(doc.endpoints[0].status, 'auth_gated');
      assert.ok(doc.endpoints[0].blind_spots.includes('AUTH_GATED_TOOLS_LIST'));
      assert.ok(doc.endpoints[0].oauth_metadata_digest);
      assert.match(doc.endpoints[0].full_digest, /^[0-9a-f]{64}$/);
      assert.equal(doc.endpoints[0].auth_capture_version, 1);
    });
  });

  it('check exits 0 on match and 1 on drift', async () => {
    await withTempDir(async (dir) => {
      const tools = sampleTools();
      const lockPath = await writeTempLockfile(
        dir,
        buildLockfileDoc({ url: URL, tools }),
      );
      const canon = digestTools(tools);

      const matchStreams = captureStreams();
      const matchCode = await runCli(
        ['check', '--lockfile', lockPath, '--api', 'https://pomblebot.com', '--json'],
        {
          fetchImpl: mockFetch([
            apiObservationRoute(URL, {
              url: URL,
              state: 'ok',
              full_digest: canon.full_digest,
              tool_digests: canon.tool_digests,
              tools: canon.tools,
              blind_spots: [],
            }),
          ]),
          stdout: matchStreams.stdout,
          stderr: matchStreams.stderr,
          env: {},
        },
      );
      assert.equal(matchCode, EXIT.MATCH);

      const drift = digestTools(sampleTools('drift'));
      const driftStreams = captureStreams();
      const driftCode = await runCli(
        ['check', '--lockfile', lockPath, '--api', 'https://pomblebot.com', '--json'],
        {
          fetchImpl: mockFetch([
            apiObservationRoute(URL, {
              url: URL,
              state: 'ok',
              full_digest: drift.full_digest,
              tool_digests: drift.tool_digests,
              tools: drift.tools,
              blind_spots: [],
            }),
          ]),
          stdout: driftStreams.stdout,
          stderr: driftStreams.stderr,
          env: {},
        },
      );
      assert.equal(driftCode, EXIT.DRIFT);
      const payload = JSON.parse(driftStreams.out());
      assert.equal(payload.status, 'drift');
      assert.equal(payload.driftCount, 1);
    });
  });

  it('check exits 2 on invalid lockfile', async () => {
    await withTempDir(async (dir) => {
      const bad = join(dir, 'bad.lock.json');
      await writeTempLockfile(dir, { lockfileVersion: 1 }, 'bad.lock.json');
      // rewrite invalid
      const { writeFile } = await import('node:fs/promises');
      await writeFile(bad, '{"lockfileVersion":1}\n', 'utf8');
      const streams = captureStreams();
      const code = await runCli(['check', '--lockfile', bad], {
        fetchImpl: mockFetch([]),
        stdout: streams.stdout,
        stderr: streams.stderr,
        env: {},
      });
      assert.equal(code, EXIT.ERROR);
      assert.match(streams.err(), /error:/);
    });
  });

  it('check exits 3 on stale when --fail-on-stale', async () => {
    await withTempDir(async (dir) => {
      const tools = sampleTools();
      const lockPath = await writeTempLockfile(
        dir,
        buildLockfileDoc({ url: URL, tools }),
      );
      const canon = digestTools(tools);
      const streams = captureStreams();
      const code = await runCli(
        [
          'check',
          '--lockfile',
          lockPath,
          '--api',
          'https://pomblebot.com',
          '--fail-on-stale',
          '--json',
        ],
        {
          fetchImpl: mockFetch([
            apiObservationRoute(URL, {
              url: URL,
              state: 'ok',
              stale: true,
              full_digest: canon.full_digest,
              tool_digests: canon.tool_digests,
              tools: canon.tools,
              blind_spots: [],
            }),
          ]),
          stdout: streams.stdout,
          stderr: streams.stderr,
          env: {},
        },
      );
      assert.equal(code, EXIT.POLICY);
    });
  });

  it('diff prints deterministic semantic changes', async () => {
    await withTempDir(async (dir) => {
      const lockPath = await writeTempLockfile(
        dir,
        buildLockfileDoc({ url: URL, tools: sampleTools() }),
      );
      const drift = digestTools(sampleTools('drift'));
      const streams = captureStreams();
      const code = await runCli(
        ['diff', '--lockfile', lockPath, '--api', 'https://pomblebot.com'],
        {
          fetchImpl: mockFetch([
            apiObservationRoute(URL, {
              url: URL,
              state: 'ok',
              full_digest: drift.full_digest,
              tool_digests: drift.tool_digests,
              tools: drift.tools,
              blind_spots: [],
            }),
          ]),
          stdout: streams.stdout,
          stderr: streams.stderr,
          env: {},
        },
      );
      assert.equal(code, EXIT.DRIFT);
      assert.match(streams.out(), /tools added: explode/);
      assert.match(streams.out(), /tools removed: ping/);
    });
  });

  it('verify prints factual publisher state without scores', async () => {
    const streams = captureStreams();
    const code = await runCli(
      ['verify', 'example.com', '--api', 'https://pomblebot.com'],
      {
        fetchImpl: mockFetch([
          apiVerifyRoute('example.com', {
            subject: 'example.com',
            badge: 'verified',
            method: 'dns_txt',
            verified_at: '2026-12-01T00:00:00.000Z',
            expires_at: '2027-03-01T00:00:00.000Z',
            last_revalidated_at: '2026-12-20T00:00:00.000Z',
            revoked_at: null,
          }),
        ]),
        stdout: streams.stdout,
        stderr: streams.stderr,
        env: {},
      },
    );
    assert.equal(code, EXIT.MATCH);
    const out = streams.out();
    assert.match(out, /status: verified/);
    assert.match(out, /proof_method: dns_txt/);
    assert.match(out, /expires_at: 2027-03-01/);
    assert.doesNotMatch(out, /score/i);
    assert.doesNotMatch(out, /\b\d{1,3}\/100\b/);
  });

  it('verify reports unverified / expired / revoked factually', async () => {
    for (const badge of ['unverified', 'expired', 'revoked']) {
      const streams = captureStreams();
      const code = await runCli(['verify', 'acme.dev'], {
        fetchImpl: mockFetch([
          apiVerifyRoute('acme.dev', {
            subject: 'acme.dev',
            badge,
            method: 'well_known',
            verified_at: null,
            expires_at: null,
            last_revalidated_at: null,
            revoked_at: badge === 'revoked' ? '2026-12-24T00:00:00.000Z' : null,
          }),
        ]),
        stdout: streams.stdout,
        stderr: streams.stderr,
        env: {},
      });
      assert.equal(code, EXIT.MATCH);
      assert.match(streams.out(), new RegExp(`status: ${badge}`));
    }
  });
});
