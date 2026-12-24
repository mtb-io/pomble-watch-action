import { semanticDiff } from './diff.mjs';
import { EXIT, STATUS } from './exit-codes.mjs';
import { fetchLatestObservation } from './api.mjs';
import { observeMcpEndpoint } from './observe.mjs';

function digestsEqual(a, b) {
  if (a == null && b == null) return true;
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  return a.toLowerCase() === b.toLowerCase();
}

function toolDigestsEqual(a = {}, b = {}) {
  const keysA = Object.keys(a).sort();
  const keysB = Object.keys(b).sort();
  if (keysA.length !== keysB.length) return false;
  for (let i = 0; i < keysA.length; i++) {
    if (keysA[i] !== keysB[i]) return false;
    if (!digestsEqual(a[keysA[i]], b[keysB[i]])) return false;
  }
  return true;
}

function blindSpotsEqual(a = [], b = []) {
  const left = [...a].map(String).sort();
  const right = [...b].map(String).sort();
  if (left.length !== right.length) return false;
  return left.every((v, i) => v === right[i]);
}

/**
 * Compare one lockfile endpoint against a live observation.
 * Never auto-approves. Drift is any digest / declared-status mismatch.
 */
export function compareEndpoint(locked, live) {
  const diff = semanticDiff(locked, live);
  const digestMatch = digestsEqual(locked.full_digest, live.full_digest);
  const toolsMatch = toolDigestsEqual(locked.tool_digests, live.tool_digests);
  const authMatch = digestsEqual(
    locked.oauth_metadata_digest,
    live.oauth_metadata_digest,
  );
  const statusMatch =
    String(locked.status) === String(live.state || live.status);
  const spotsMatch = blindSpotsEqual(locked.blind_spots, live.blind_spots);

  const driftReasons = [];
  if (!digestMatch) driftReasons.push('full_digest mismatch');
  if (!toolsMatch) driftReasons.push('tool_digests mismatch');
  if (!authMatch) driftReasons.push('oauth_metadata_digest mismatch');
  if (!statusMatch) {
    driftReasons.push(
      `status ${locked.status} -> ${live.state || live.status}`,
    );
  }
  if (!spotsMatch) driftReasons.push('blind_spots mismatch');
  if (diff.changed && !driftReasons.includes('full_digest mismatch')) {
    // Semantic change without digest change is still reported for clarity.
    driftReasons.push(`semantic: ${diff.summary}`);
  }

  const drifted = driftReasons.length > 0;
  const liveStatus = live.state || live.status || 'error';
  const stale = Boolean(live.stale) || liveStatus === 'stale';
  const incomplete = liveStatus === 'incomplete';
  const authGated = liveStatus === 'auth_gated';

  return {
    url: locked.url,
    matched: !drifted,
    drifted,
    driftReasons,
    diff,
    lockedStatus: locked.status,
    liveStatus,
    stale,
    incomplete,
    authGated,
    blind_spots: Array.isArray(live.blind_spots)
      ? live.blind_spots
      : locked.blind_spots || [],
    locked,
    live,
  };
}

async function loadLiveObservation(locked, {
  mode = 'api',
  apiUrl,
  apiKey,
  fetchImpl,
}) {
  if (mode === 'direct') {
    const observation = await observeMcpEndpoint(locked.url, { fetchImpl });
    return {
      ...observation,
      status: observation.state,
    };
  }
  return fetchLatestObservation(locked.url, { apiUrl, apiKey, fetchImpl });
}

/**
 * Run baseline-anchored check across every lockfile endpoint.
 */
export async function runCheck(lockfile, options = {}) {
  const {
    mode = 'api',
    apiUrl,
    apiKey,
    fetchImpl = globalThis.fetch,
    failOnDrift = true,
    failOnStale = false,
    failOnIncomplete = true,
  } = options;

  const results = [];
  for (const locked of lockfile.endpoints) {
    let live;
    try {
      live = await loadLiveObservation(locked, {
        mode,
        apiUrl,
        apiKey,
        fetchImpl,
      });
    } catch (err) {
      return {
        status: STATUS.ERROR,
        exitCode: EXIT.ERROR,
        error: err.message,
        errorCode: err.code || 'LOAD_FAILED',
        results,
        driftCount: 0,
        diffSummary: '',
        policyFailures: [],
      };
    }
    results.push(compareEndpoint(locked, live));
  }

  // Live observation errors are hard failures, never match/drift against a baseline.
  const liveErrors = results.filter((r) => r.liveStatus === 'error');
  if (liveErrors.length) {
    const message = liveErrors
      .map((r) => `${r.url}: ${r.live?.error || r.live?.error_code || 'observation error'}`)
      .join(' | ');
    return {
      status: STATUS.ERROR,
      exitCode: EXIT.ERROR,
      error: message,
      errorCode: 'LIVE_ERROR',
      results,
      driftCount: 0,
      diffSummary: message,
      policyFailures: [],
    };
  }

  const drifted = results.filter((r) => r.drifted);
  const policyFailures = [];

  for (const r of results) {
    if (r.stale && failOnStale) {
      policyFailures.push({
        url: r.url,
        reason: 'stale observation',
        kind: 'stale',
      });
    }
    if (r.incomplete && failOnIncomplete) {
      policyFailures.push({
        url: r.url,
        reason: 'incomplete observation',
        kind: 'incomplete',
      });
    }
  }

  const diffSummary = results
    .filter((r) => r.drifted)
    .map((r) => `${r.url}: ${r.diff.summary}`)
    .join(' | ');

  if (drifted.length && failOnDrift) {
    return {
      status: STATUS.DRIFT,
      exitCode: EXIT.DRIFT,
      results,
      driftCount: drifted.length,
      diffSummary: diffSummary || 'drift detected',
      policyFailures,
    };
  }

  if (policyFailures.length) {
    return {
      status: STATUS.POLICY_FAILURE,
      exitCode: EXIT.POLICY,
      results,
      driftCount: drifted.length,
      diffSummary: diffSummary || policyFailures.map((p) => p.reason).join('; '),
      policyFailures,
    };
  }

  // Drift detected but failOnDrift=false: still report drift status for outputs.
  if (drifted.length) {
    return {
      status: STATUS.DRIFT,
      exitCode: EXIT.MATCH,
      results,
      driftCount: drifted.length,
      diffSummary: diffSummary || 'drift detected (non-fatal)',
      policyFailures,
    };
  }

  return {
    status: STATUS.MATCH,
    exitCode: EXIT.MATCH,
    results,
    driftCount: 0,
    diffSummary: 'no semantic change',
    policyFailures,
  };
}
