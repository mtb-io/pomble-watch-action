import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { writeFile, readFile, mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { formatJobSummary, writeStepSummary } from '../src/summary.mjs';
import { runAction } from '../src/action.mjs';
import { EXIT, STATUS } from '../src/exit-codes.mjs';
import {
  apiObservationRoute,
  buildLockfileDoc,
  digestTools,
  mockFetch,
  sampleTools,
  withTempDir,
  writeTempLockfile,
} from './helpers.mjs';

const URL = 'https://mcp.example.com/mcp';

describe('GITHUB_STEP_SUMMARY formatting', () => {
  it('includes explicit blind_spots for auth_gated and incomplete', () => {
    const md = formatJobSummary(
      {
        status: STATUS.DRIFT,
        driftCount: 1,
        diffSummary: 'status ok -> auth_gated',
        results: [
          {
            url: URL,
            drifted: true,
            driftReasons: ['status ok -> auth_gated'],
            lockedStatus: 'ok',
            liveStatus: 'auth_gated',
            blind_spots: ['AUTH_GATED_TOOLS_LIST'],
            diff: { summary: 'auth metadata changed' },
          },
          {
            url: 'https://other.example.com/mcp',
            drifted: false,
            driftReasons: [],
            lockedStatus: 'incomplete',
            liveStatus: 'incomplete',
            blind_spots: ['TOOLS_LIST_INCOMPLETE'],
            diff: { summary: 'no semantic change' },
          },
        ],
        policyFailures: [],
      },
      { lockfilePath: 'pomble.lock.json' },
    );

    assert.match(md, /# Pomble Watch/);
    assert.match(md, /AUTH_GATED_TOOLS_LIST/);
    assert.match(md, /TOOLS_LIST_INCOMPLETE/);
    assert.match(md, /Explicit blind spots/);
    assert.match(md, /never auto-updates/);
    assert.doesNotMatch(md, /\u2014/); // no em dash
  });

  it('writeStepSummary appends markdown to GITHUB_STEP_SUMMARY', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'pomble-summary-'));
    try {
      const path = join(dir, 'summary.md');
      await writeFile(path, '', 'utf8');
      const ok = await writeStepSummary('# hello\n', { summaryPath: path });
      assert.equal(ok, true);
      assert.equal(await readFile(path, 'utf8'), '# hello\n');
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('action.mjs sets outputs and writes the job summary', async () => {
    await withTempDir(async (dir) => {
      const tools = sampleTools();
      const lockPath = await writeTempLockfile(
        dir,
        buildLockfileDoc({ url: URL, tools }),
      );
      const summaryPath = join(dir, 'step-summary.md');
      const outputPath = join(dir, 'github-output.txt');
      await writeFile(summaryPath, '', 'utf8');
      await writeFile(outputPath, '', 'utf8');
      const canon = digestTools(tools);

      const code = await runAction({
        env: {
          POMBLE_WATCH_LOCKFILE: lockPath,
          POMBLE_WATCH_API_URL: 'https://pomblebot.com',
          POMBLE_WATCH_FAIL_ON_DRIFT: 'true',
          POMBLE_WATCH_FAIL_ON_STALE: 'false',
          POMBLE_WATCH_FAIL_ON_INCOMPLETE: 'true',
          POMBLE_WATCH_COMMENT_SUMMARY: 'true',
          POMBLE_WATCH_MODE: 'api',
          GITHUB_STEP_SUMMARY: summaryPath,
          GITHUB_OUTPUT: outputPath,
        },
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
      });

      assert.equal(code, EXIT.MATCH);
      const summary = await readFile(summaryPath, 'utf8');
      assert.match(summary, /\*\*Result:\*\* `match`/);
      const outputs = await readFile(outputPath, 'utf8');
      assert.match(outputs, /status=match/);
      assert.match(outputs, /drift-count=0/);
    });
  });
});
