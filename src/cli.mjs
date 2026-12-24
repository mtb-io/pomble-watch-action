import { parseArgs, flagBool, flagString } from './args.mjs';
import { DEFAULT_API_URL, fetchVerification } from './api.mjs';
import { runCheck } from './check.mjs';
import { formatDiffReport, semanticDiff } from './diff.mjs';
import { EXIT } from './exit-codes.mjs';
import {
  DEFAULT_LOCKFILE,
  LockfileError,
  buildLockfile,
  defaultApprover,
  endpointFromObservation,
  readLockfile,
  writeLockfile,
} from './lockfile.mjs';
import { observeMcpEndpoint } from './observe.mjs';
import { formatJobSummary, writeStepSummary } from './summary.mjs';

export const HELP = `pomble-watch - baseline-anchored MCP / remote-agent contract checks

Usage:
  pomble-watch init --endpoint <url> [--out pomble.lock.json]
  pomble-watch check [--lockfile pomble.lock.json] [--api https://pomblebot.com]
                     [--direct] [--fail-on-stale] [--fail-on-incomplete] [--json]
  pomble-watch diff [--lockfile pomble.lock.json] [--api https://pomblebot.com] [--direct]
  pomble-watch verify <endpoint-or-slug> [--api https://pomblebot.com]

Exit codes:
  0  match
  1  drift detected
  2  error / invalid lockfile / live observation failure / unsupported comparison
  3  stale / incomplete policy failure (when --fail-on-stale / --fail-on-incomplete)

--direct probes the endpoint over HTTPS without credentials. Auth-gated (HTTP 401/403)
endpoints hash stable WWW-Authenticate posture (auth_capture_version 1) rather than
tools/list. Legacy auth_gated pins with null full_digest cannot be compared: re-pin
with pomble-watch init, or use API mode against a fresh observation.

Pomble Watch never auto-updates or auto-trusts the latest upstream state.
`;

function print(stream, text) {
  stream.write(text.endsWith('\n') ? text : `${text}\n`);
}

async function cmdInit(flags, { fetchImpl, stdout, stderr, env = process.env }) {
  const endpoint = flagString(flags, 'endpoint');
  if (!endpoint) {
    print(stderr, 'error: --endpoint <url> is required');
    return EXIT.ERROR;
  }
  const out = flagString(flags, 'out', DEFAULT_LOCKFILE);
  const observation = await observeMcpEndpoint(endpoint, {
    fetchImpl,
    allowLoopback: flagBool(flags, 'allow-loopback', false),
  });
  if (observation.state === 'error') {
    print(
      stderr,
      `error: observation failed (${observation.error_code || 'error'}): ${observation.error || 'unknown'}`,
    );
    print(stderr, 'Refusing to write a broken lockfile for an error observation.');
    return EXIT.ERROR;
  }

  const entry = endpointFromObservation(observation, { url: endpoint });
  const doc = buildLockfile({
    endpoints: [entry],
    approvedBy: defaultApprover(env),
  });
  await writeLockfile(out, doc);
  print(stdout, `Wrote ${out}`);
  print(stdout, `status: ${entry.status}`);
  print(stdout, `full_digest: ${entry.full_digest || '(none)'}`);
  if (entry.blind_spots.length) {
    print(stdout, `blind_spots: ${entry.blind_spots.join(', ')}`);
  }
  print(
    stdout,
    'Review the lockfile, then commit it. Pomble Watch will not auto-trust later upstream changes.',
  );
  return EXIT.MATCH;
}

async function cmdCheck(flags, { fetchImpl, stdout, stderr, env = process.env }) {
  const lockfilePath = flagString(flags, 'lockfile', DEFAULT_LOCKFILE);
  const apiUrl = flagString(flags, 'api', DEFAULT_API_URL);
  const asJson = flagBool(flags, 'json', false);
  const direct = flagBool(flags, 'direct', false);
  const failOnStale = flagBool(flags, 'fail-on-stale', false);
  const failOnIncomplete = flagBool(flags, 'fail-on-incomplete', true);
  const failOnDrift = flagBool(flags, 'fail-on-drift', true);
  const writeSummary = flagBool(
    flags,
    'comment-summary',
    Boolean(env.GITHUB_STEP_SUMMARY),
  );

  let lockfile;
  try {
    lockfile = await readLockfile(lockfilePath);
  } catch (err) {
    const message = err instanceof LockfileError ? err.message : String(err);
    if (asJson) {
      print(stdout, JSON.stringify({ status: 'error', error: message }, null, 2));
    } else {
      print(stderr, `error: ${message}`);
    }
    return EXIT.ERROR;
  }

  const result = await runCheck(lockfile, {
    mode: direct ? 'direct' : 'api',
    apiUrl,
    apiKey: env.POMBLE_WATCH_API_KEY || env.POMBLE_API_KEY || '',
    fetchImpl,
    failOnDrift,
    failOnStale,
    failOnIncomplete,
  });

  if (writeSummary) {
    const md = formatJobSummary(result, { lockfilePath });
    await writeStepSummary(md, { summaryPath: env.GITHUB_STEP_SUMMARY });
  }

  if (asJson) {
    print(
      stdout,
      JSON.stringify(
        {
          status: result.status,
          exitCode: result.exitCode,
          driftCount: result.driftCount,
          diffSummary: result.diffSummary,
          policyFailures: result.policyFailures,
          error: result.error || null,
          results: (result.results || []).map((r) => ({
            url: r.url,
            matched: r.matched,
            drifted: r.drifted,
            driftReasons: r.driftReasons,
            lockedStatus: r.lockedStatus,
            liveStatus: r.liveStatus,
            blind_spots: r.blind_spots,
            diff: r.diff,
          })),
        },
        null,
        2,
      ),
    );
  } else if (result.error) {
    print(stderr, `error: ${result.error}`);
  } else {
    for (const r of result.results || []) {
      const mark = r.unsupported ? 'UNSUPPORTED' : r.drifted ? 'DRIFT' : 'MATCH';
      print(stdout, `[${mark}] ${r.url}`);
      if (r.unsupported) {
        print(stdout, `  ${r.unsupportedReason}`);
      } else if (r.drifted) {
        print(stdout, `  reasons: ${(r.driftReasons || []).join('; ')}`);
        print(stdout, `  ${r.diff.summary}`);
      }
      if (
        r.liveStatus === 'auth_gated' ||
        r.liveStatus === 'incomplete' ||
        (r.blind_spots || []).length
      ) {
        print(
          stdout,
          `  blind_spots: ${(r.blind_spots || []).join(', ') || '(none)'}`,
        );
      }
    }
    print(stdout, `status: ${result.status}`);
    print(stdout, `drift_count: ${result.driftCount}`);
  }

  return result.exitCode;
}

async function cmdDiff(flags, { fetchImpl, stdout, stderr, env = process.env }) {
  const lockfilePath = flagString(flags, 'lockfile', DEFAULT_LOCKFILE);
  const apiUrl = flagString(flags, 'api', DEFAULT_API_URL);
  const direct = flagBool(flags, 'direct', false);

  let lockfile;
  try {
    lockfile = await readLockfile(lockfilePath);
  } catch (err) {
    print(stderr, `error: ${err.message}`);
    return EXIT.ERROR;
  }

  const result = await runCheck(lockfile, {
    mode: direct ? 'direct' : 'api',
    apiUrl,
    apiKey: env.POMBLE_WATCH_API_KEY || env.POMBLE_API_KEY || '',
    fetchImpl,
    failOnDrift: false,
    failOnStale: false,
    failOnIncomplete: false,
  });

  if (result.error) {
    print(stderr, `error: ${result.error}`);
    return EXIT.ERROR;
  }

  let anyDrift = false;
  for (const r of result.results || []) {
    // Prefer check's authoritative diff (digest-aware for auth_gated). Recomputing
    // semanticDiff alone can false-flag when the API omits www_authenticate.
    const diff = r.diff || semanticDiff(r.locked, r.live);
    print(stdout, formatDiffReport(r.url, diff));
    if (r.drifted && (r.driftReasons || []).length) {
      print(stdout, `drift reasons: ${(r.driftReasons || []).join('; ')}`);
    }
    print(stdout, '');
    if (r.unsupported) {
      return EXIT.ERROR;
    }
    // Align with check: matched endpoints are not drift even if a sparse payload
    // would make a naive surface diff look different.
    if (r.drifted) anyDrift = true;
  }

  return anyDrift ? EXIT.DRIFT : EXIT.MATCH;
}

async function cmdVerify(positionals, flags, { fetchImpl, stdout, stderr, env = process.env }) {
  const subject = positionals[0];
  if (!subject) {
    print(stderr, 'error: verify requires <endpoint-or-slug>');
    return EXIT.ERROR;
  }
  const apiUrl = flagString(flags, 'api', DEFAULT_API_URL);
  try {
    const verification = await fetchVerification(subject, {
      apiUrl,
      apiKey: env.POMBLE_WATCH_API_KEY || env.POMBLE_API_KEY || '',
      fetchImpl,
    });
    print(stdout, `subject: ${verification.subject}`);
    print(stdout, `status: ${verification.status}`);
    print(stdout, `proof_method: ${verification.proof_method || '(none)'}`);
    print(stdout, `verified_at: ${verification.verified_at || '(none)'}`);
    print(stdout, `expires_at: ${verification.expires_at || '(none)'}`);
    print(stdout, `revalidated_at: ${verification.revalidated_at || '(none)'}`);
    print(stdout, `revoked_at: ${verification.revoked_at || '(none)'}`);
    if (verification.notice) print(stdout, `notice: ${verification.notice}`);
    return EXIT.MATCH;
  } catch (err) {
    print(stderr, `error: ${err.message}`);
    return EXIT.ERROR;
  }
}

/**
 * Programmatic CLI entry. Returns an exit code (does not call process.exit).
 */
export async function runCli(argv, {
  fetchImpl = globalThis.fetch,
  stdout = process.stdout,
  stderr = process.stderr,
  env = process.env,
} = {}) {
  const { command, positionals, flags } = parseArgs(argv);

  if (!command || command === 'help' || flags.help || flags.h) {
    print(stdout, HELP);
    // `--help` / `-h` always exits 0, including `pomble-watch check --help`.
    return EXIT.MATCH;
  }

  try {
    switch (command) {
      case 'init':
        return await cmdInit(flags, { fetchImpl, stdout, stderr, env });
      case 'check':
        return await cmdCheck(flags, { fetchImpl, stdout, stderr, env });
      case 'diff':
        return await cmdDiff(flags, { fetchImpl, stdout, stderr, env });
      case 'verify':
        return await cmdVerify(positionals, flags, {
          fetchImpl,
          stdout,
          stderr,
          env,
        });
      default:
        print(stderr, `error: unknown command ${JSON.stringify(command)}`);
        print(stderr, HELP);
        return EXIT.ERROR;
    }
  } catch (err) {
    print(stderr, `error: ${err.message || String(err)}`);
    return EXIT.ERROR;
  }
}
