#!/usr/bin/env node
/**
 * GitHub Actions composite entry. Reads inputs from env (set in action.yml),
 * runs check, writes outputs + GITHUB_STEP_SUMMARY, exits with policy codes.
 */
import { appendFile } from 'node:fs/promises';
import { DEFAULT_API_URL } from './api.mjs';
import { runCheck } from './check.mjs';
import { EXIT, STATUS } from './exit-codes.mjs';
import { LockfileError, readLockfile, DEFAULT_LOCKFILE } from './lockfile.mjs';
import { formatJobSummary, writeStepSummary } from './summary.mjs';

function envBool(env, name, fallback) {
  const raw = env[name];
  if (raw == null || raw === '') return fallback;
  const s = String(raw).toLowerCase();
  if (['1', 'true', 'yes', 'on'].includes(s)) return true;
  if (['0', 'false', 'no', 'off'].includes(s)) return false;
  return fallback;
}

function envString(env, name, fallback) {
  const raw = env[name];
  if (raw == null || raw === '') return fallback;
  return String(raw);
}

async function setOutput(name, value, env = process.env) {
  const safe = String(value ?? '')
    .replace(/\r/g, '')
    .replace(/\n/g, '%0A');
  if (env.GITHUB_OUTPUT) {
    await appendFile(env.GITHUB_OUTPUT, `${name}=${safe}\n`, 'utf8');
  }
  // Also echo for local debugging / composite consumers.
  process.stdout.write(`${name}=${safe}\n`);
}

export async function runAction({
  env = process.env,
  fetchImpl = globalThis.fetch,
} = {}) {
  const lockfilePath = envString(env, 'POMBLE_WATCH_LOCKFILE', DEFAULT_LOCKFILE);
  const apiUrl = envString(env, 'POMBLE_WATCH_API_URL', DEFAULT_API_URL);
  const apiKey = envString(env, 'POMBLE_WATCH_API_KEY', '');
  const failOnDrift = envBool(env, 'POMBLE_WATCH_FAIL_ON_DRIFT', true);
  const failOnStale = envBool(env, 'POMBLE_WATCH_FAIL_ON_STALE', false);
  const failOnIncomplete = envBool(env, 'POMBLE_WATCH_FAIL_ON_INCOMPLETE', true);
  const commentSummary = envBool(env, 'POMBLE_WATCH_COMMENT_SUMMARY', true);
  const modeRaw = envString(env, 'POMBLE_WATCH_MODE', 'api').trim().toLowerCase();
  if (modeRaw !== 'api' && modeRaw !== 'direct') {
    const message = `Invalid mode ${JSON.stringify(modeRaw)}; expected "api" or "direct"`;
    await setOutput('status', STATUS.ERROR, env);
    await setOutput('drift-count', '0', env);
    await setOutput('diff-summary', message, env);
    if (commentSummary) {
      await writeStepSummary(
        formatJobSummary(
          { status: STATUS.ERROR, error: message, results: [], driftCount: 0, diffSummary: message },
          { lockfilePath },
        ),
        { summaryPath: env.GITHUB_STEP_SUMMARY },
      );
    }
    return EXIT.ERROR;
  }
  const mode = modeRaw;

  let lockfile;
  try {
    lockfile = await readLockfile(lockfilePath);
  } catch (err) {
    const message = err instanceof LockfileError ? err.message : String(err);
    await setOutput('status', STATUS.ERROR, env);
    await setOutput('drift-count', '0', env);
    await setOutput('diff-summary', message, env);
    if (commentSummary) {
      await writeStepSummary(
        formatJobSummary(
          { status: STATUS.ERROR, error: message, results: [], driftCount: 0, diffSummary: message },
          { lockfilePath },
        ),
        { summaryPath: env.GITHUB_STEP_SUMMARY },
      );
    }
    return EXIT.ERROR;
  }

  const result = await runCheck(lockfile, {
    mode,
    apiUrl,
    apiKey,
    fetchImpl,
    failOnDrift,
    failOnStale,
    failOnIncomplete,
  });

  await setOutput('status', result.status, env);
  await setOutput('drift-count', String(result.driftCount ?? 0), env);
  await setOutput('diff-summary', result.diffSummary || '', env);

  if (commentSummary) {
    await writeStepSummary(formatJobSummary(result, { lockfilePath }), {
      summaryPath: env.GITHUB_STEP_SUMMARY,
    });
  }

  return result.exitCode;
}

const isDirect =
  import.meta.url === `file://${process.argv[1]}` ||
  process.argv[1]?.endsWith('/action.mjs') ||
  process.argv[1]?.endsWith('\\action.mjs');

if (isDirect) {
  runAction()
    .then((code) => {
      process.exitCode = code;
    })
    .catch((err) => {
      console.error(err);
      process.exitCode = EXIT.ERROR;
    });
}
