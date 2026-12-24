import {
  AUTH_CAPTURE_VERSION,
  hasFreshAuthCapture,
  isSha256Hex,
} from './canonical.mjs';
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

function statusOf(snapshot) {
  if (!snapshot || typeof snapshot !== 'object') return null;
  return snapshot.state || snapshot.status || null;
}

/** Underlying observation kind, ignoring display-only `stale`. */
function comparableKind(snapshot) {
  const raw = statusOf(snapshot);
  if (raw === 'stale') {
    const underlying =
      snapshot.stored_state
      || snapshot.observation_state
      || snapshot.underlying_state
      || null;
    if (underlying && underlying !== 'stale') return underlying;
    return null;
  }
  return raw;
}

const REPIN_HINT =
  'Re-pin with `pomble-watch init` (or approve a fresh observation via the API) so the lockfile carries a deterministic auth posture digest.';

/**
 * Detect comparisons that cannot be performed validly.
 * Returns a human-readable reason, or null when comparison may proceed.
 *
 * A valid 64-hex `full_digest` is enough for an auth_gated pin: mtb-io/pomble
 * lockfile export omits `auth_capture_version` on the pin itself.
 */
export function unsupportedComparisonReason(locked, live) {
  const lockedStatus = statusOf(locked);
  const liveStatus = statusOf(live);
  const lockedKind = comparableKind(locked);
  const liveKind = comparableKind(live);

  // `stale` is a freshness overlay, not an observation kind. Never treat it as
  // an auth_gated kind mismatch with a re-pin hint; stale handling is separate.
  if (lockedStatus === 'stale' || liveStatus === 'stale') {
    return null;
  }

  if (
    (lockedKind === 'auth_gated' || liveKind === 'auth_gated')
    && lockedKind
    && liveKind
    && lockedKind !== liveKind
  ) {
    return (
      `unsupported comparison: lockfile status is ${lockedKind} but live observation is ${liveKind} `
      + `(auth posture digests are not comparable with capability digests). ${REPIN_HINT}`
    );
  }

  if (lockedKind === 'auth_gated' && liveKind === 'auth_gated') {
    const lockedDigestOk = isSha256Hex(locked.full_digest);
    const liveDigestOk = isSha256Hex(live.full_digest);
    const liveFresh = hasFreshAuthCapture(live);

    if (!lockedDigestOk) {
      return (
        'unsupported comparison: lockfile auth_gated pin has null or invalid full_digest '
        + `(legacy pre-auth_capture_version baseline). ${REPIN_HINT}`
      );
    }
    // auth_capture_version is optional on lockfile pins (pomble export omits it).
    if (!liveDigestOk) {
      if (!liveFresh) {
        return (
          'unsupported comparison: live auth_gated observation has no full_digest and '
          + `lacks auth_capture_version ${AUTH_CAPTURE_VERSION}. ${REPIN_HINT}`
        );
      }
      return (
        'unsupported comparison: live auth_gated observation has no full_digest. '
        + REPIN_HINT
      );
    }
  }

  return null;
}

/**
 * Compare one lockfile endpoint against a live observation.
 * Never auto-approves. Drift is any digest / declared-status mismatch.
 * Unsupported comparisons (legacy null digests, kind mismatch) are explicit.
 */
export function compareEndpoint(locked, live) {
  const liveStatus = statusOf(live) || 'error';
  const lockedStatus = statusOf(locked);
  const unsupportedReason = unsupportedComparisonReason(locked, live);

  if (unsupportedReason) {
    return {
      url: locked.url,
      matched: false,
      drifted: false,
      unsupported: true,
      unsupportedReason,
      driftReasons: [],
      diff: {
        changed: false,
        summary: unsupportedReason,
        tools_added: [],
        tools_removed: [],
        descriptions_altered: [],
        schemas_changed: [],
        auth_changed: false,
        host_changed: false,
      },
      lockedStatus,
      liveStatus,
      stale: Boolean(live.stale) || liveStatus === 'stale',
      incomplete: liveStatus === 'incomplete',
      authGated: liveStatus === 'auth_gated' || lockedStatus === 'auth_gated',
      blind_spots: Array.isArray(live.blind_spots)
        ? live.blind_spots
        : locked.blind_spots || [],
      locked,
      live,
    };
  }

  const stale = Boolean(live.stale) || liveStatus === 'stale';
  const lockedKind = comparableKind(locked) || lockedStatus;
  const liveKind = comparableKind(live) || (stale ? lockedKind : liveStatus);
  const bothAuthGated = lockedKind === 'auth_gated' && liveKind === 'auth_gated';

  const diff = semanticDiff(
    { ...locked, state: lockedKind, status: lockedKind },
    { ...live, state: liveKind, status: liveKind },
  );
  const digestMatch = digestsEqual(locked.full_digest, live.full_digest);
  const toolsMatch = toolDigestsEqual(locked.tool_digests, live.tool_digests);
  const authMatch = digestsEqual(
    locked.oauth_metadata_digest,
    live.oauth_metadata_digest,
  );
  // `stale` is a freshness overlay: do not invent status drift or re-pin advice.
  const statusMatch = stale || String(lockedStatus) === String(liveStatus);
  const spotsMatch = blindSpotsEqual(locked.blind_spots, live.blind_spots);

  const driftReasons = [];
  if (!digestMatch) {
    // Auth-gated digests encode auth posture, not tool capability.
    driftReasons.push(
      bothAuthGated
        ? 'auth posture digest mismatch'
        : 'full_digest mismatch',
    );
  }
  if (!toolsMatch) driftReasons.push('tool_digests mismatch');
  if (!authMatch) driftReasons.push('oauth_metadata_digest mismatch');
  if (!statusMatch) {
    driftReasons.push(
      `status ${lockedStatus} -> ${liveStatus}`,
    );
  }
  if (!spotsMatch) driftReasons.push('blind_spots mismatch');
  if (diff.changed) {
    const digestReason = bothAuthGated
      ? 'auth posture digest mismatch'
      : 'full_digest mismatch';
    // When both sides are auth_gated and full_digest already matches, the
    // posture digest is authoritative; sparse API payloads must not invent
    // auth_changed from missing www_authenticate fields.
    const authGatedDigestAuthoritative = bothAuthGated && digestMatch;
    if (
      !driftReasons.includes(digestReason)
      && !driftReasons.includes('full_digest mismatch')
      && !authGatedDigestAuthoritative
    ) {
      // Semantic change without digest change is still reported for clarity.
      driftReasons.push(`semantic: ${diff.summary}`);
    }
  }

  const drifted = driftReasons.length > 0;
  const incomplete = liveStatus === 'incomplete' || liveKind === 'incomplete';
  const authGated = liveKind === 'auth_gated' || lockedKind === 'auth_gated';

  return {
    url: locked.url,
    matched: !drifted,
    drifted,
    unsupported: false,
    unsupportedReason: null,
    driftReasons,
    diff,
    lockedStatus,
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

  const unsupported = results.filter((r) => r.unsupported);
  if (unsupported.length) {
    const message = unsupported
      .map((r) => `${r.url}: ${r.unsupportedReason}`)
      .join(' | ');
    return {
      status: STATUS.UNSUPPORTED,
      exitCode: EXIT.ERROR,
      error: message,
      errorCode: 'UNSUPPORTED_COMPARISON',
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
