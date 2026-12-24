/**
 * Crisp GitHub Actions Job Summary markdown for Pomble Watch checks.
 * Always surfaces explicit blind_spots when an endpoint is auth_gated or incomplete.
 * Untrusted strings are escaped so they cannot break out of Markdown fences/headings.
 */

function escapeCell(value) {
  return String(value ?? '')
    .replace(/\|/g, '\\|')
    .replace(/\r?\n/g, ' ');
}

/** Flatten untrusted text for inline Markdown (no newlines / backticks). */
function escapeInline(value) {
  return String(value ?? '')
    .replace(/[`]/g, "'")
    .replace(/\r?\n/g, ' ')
    .replace(/#/g, '\\#');
}

/** Fence long enough that untrusted content cannot close it. */
function fencedBlock(value) {
  const text = String(value ?? '').replace(/\r\n/g, '\n');
  let ticks = '```';
  while (text.includes(ticks)) ticks += '`';
  return `${ticks}\n${text}\n${ticks}`;
}

function statusEmoji(status) {
  switch (status) {
    case 'match':
      return 'pass';
    case 'drift':
      return 'drift';
    case 'policy_failure':
      return 'policy';
    case 'unsupported':
      return 'unsupported';
    default:
      return 'error';
  }
}

export function formatJobSummary(checkResult, { lockfilePath = 'pomble.lock.json' } = {}) {
  const lines = [];
  lines.push('# Pomble Watch');
  lines.push('');
  lines.push(
    `**Result:** \`${escapeInline(checkResult.status)}\` (${statusEmoji(checkResult.status)}) | lockfile \`${escapeInline(lockfilePath)}\``,
  );
  lines.push('');
  lines.push(
    'Pomble Watch compares live observations **strictly** against the committed baseline. It never auto-updates or auto-trusts the latest upstream state.',
  );
  lines.push('');

  if (checkResult.error) {
    lines.push('## Error');
    lines.push('');
    lines.push(fencedBlock(checkResult.error));
    lines.push('');
  }

  lines.push('## Endpoints');
  lines.push('');
  lines.push('| URL | Locked | Live | Verdict | Blind spots |');
  lines.push('| --- | --- | --- | --- | --- |');

  for (const r of checkResult.results || []) {
    const verdict = r.drifted
      ? `drift (${(r.driftReasons || []).join('; ')})`
      : 'match';
    const spots = (r.blind_spots || []).length
      ? r.blind_spots.join(', ')
      : '(none)';
    lines.push(
      `| ${escapeCell(r.url)} | ${escapeCell(r.lockedStatus)} | ${escapeCell(r.liveStatus)} | ${escapeCell(verdict)} | ${escapeCell(spots)} |`,
    );
  }

  const gatedOrIncomplete = (checkResult.results || []).filter(
    (r) =>
      r.liveStatus === 'auth_gated' ||
      r.liveStatus === 'incomplete' ||
      r.lockedStatus === 'auth_gated' ||
      r.lockedStatus === 'incomplete' ||
      (r.blind_spots || []).length,
  );

  if (gatedOrIncomplete.length) {
    lines.push('');
    lines.push('## Explicit blind spots');
    lines.push('');
    lines.push(
      'These endpoints are `auth_gated` or `incomplete`, or declare blind spots. Pomble Watch does **not** invent coverage scores; missing capability surfaces are listed explicitly.',
    );
    lines.push('');
    for (const r of gatedOrIncomplete) {
      lines.push(`### ${escapeInline(r.url)}`);
      lines.push('');
      lines.push(`- live status: \`${escapeInline(r.liveStatus)}\``);
      lines.push(`- locked status: \`${escapeInline(r.lockedStatus)}\``);
      if ((r.blind_spots || []).length) {
        for (const spot of r.blind_spots) {
          lines.push(`- blind spot: \`${escapeInline(spot)}\``);
        }
      } else {
        lines.push('- blind spots: _(none declared)_');
      }
      lines.push('');
    }
  }

  if (checkResult.policyFailures?.length) {
    lines.push('## Policy failures');
    lines.push('');
    for (const p of checkResult.policyFailures) {
      lines.push(`- \`${escapeInline(p.url)}\`: ${escapeInline(p.reason)}`);
    }
    lines.push('');
  }

  if (checkResult.driftCount > 0) {
    lines.push('## Next step');
    lines.push('');
    lines.push(
      'Review the semantic diff, then regenerate and commit a new baseline only after human approval:',
    );
    lines.push('');
    lines.push('```bash');
    lines.push('npx pomble-watch init --endpoint <url> --out pomble.lock.json');
    lines.push('git add pomble.lock.json && git commit -m "Approve Pomble Watch baseline"');
    lines.push('```');
    lines.push('');
  }

  lines.push('---');
  lines.push('');
  lines.push(
    `_diff summary: ${escapeInline(checkResult.diffSummary || 'n/a')} | drift count: ${checkResult.driftCount ?? 0}_`,
  );
  lines.push('');

  return lines.join('\n');
}

export async function writeStepSummary(markdown, {
  summaryPath = process.env.GITHUB_STEP_SUMMARY,
  appendFile,
} = {}) {
  if (!summaryPath) return false;
  const { appendFile: fsAppend } = appendFile
    ? { appendFile }
    : await import('node:fs/promises');
  await fsAppend(summaryPath, markdown.endsWith('\n') ? markdown : `${markdown}\n`, 'utf8');
  return true;
}
