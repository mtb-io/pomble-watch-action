/**
 * Minimal argv parser (zero deps). Supports `--flag value`, `--flag=value`,
 * and boolean `--flag` / `--no-flag` forms.
 */

/** Flags that never consume the following positional as a value. */
export const BOOLEAN_FLAGS = new Set([
  'json',
  'direct',
  'help',
  'h',
  'fail-on-stale',
  'fail-on-incomplete',
  'fail-on-drift',
  'comment-summary',
]);

export function parseArgs(argv) {
  const args = Array.from(argv);
  const command = args[0] && !args[0].startsWith('-') ? args.shift() : null;
  const positionals = [];
  const flags = {};

  for (let i = 0; i < args.length; i++) {
    const token = args[i];
    if (token === '--') {
      positionals.push(...args.slice(i + 1));
      break;
    }
    if (!token.startsWith('-')) {
      positionals.push(token);
      continue;
    }

    if (token.startsWith('--')) {
      const body = token.slice(2);
      if (body.startsWith('no-') && !body.includes('=')) {
        flags[body.slice(3)] = false;
        continue;
      }
      const eq = body.indexOf('=');
      if (eq !== -1) {
        flags[body.slice(0, eq)] = body.slice(eq + 1);
        continue;
      }
      if (BOOLEAN_FLAGS.has(body)) {
        flags[body] = true;
        continue;
      }
      const next = args[i + 1];
      if (next != null && !next.startsWith('-')) {
        flags[body] = next;
        i += 1;
      } else {
        flags[body] = true;
      }
      continue;
    }

    // Short flags: -o value (except known boolean shorts)
    const body = token.slice(1);
    if (BOOLEAN_FLAGS.has(body)) {
      flags[body] = true;
      continue;
    }
    const next = args[i + 1];
    if (next != null && !next.startsWith('-')) {
      flags[body] = next;
      i += 1;
    } else {
      flags[body] = true;
    }
  }

  return { command, positionals, flags };
}

export function flagString(flags, name, fallback = undefined) {
  if (!(name in flags)) return fallback;
  const value = flags[name];
  if (value === true || value === false) return fallback;
  return String(value);
}

export function flagBool(flags, name, fallback = false) {
  if (!(name in flags)) return fallback;
  const value = flags[name];
  if (value === true) return true;
  if (value === false) return false;
  const s = String(value).toLowerCase();
  if (['1', 'true', 'yes', 'on'].includes(s)) return true;
  if (['0', 'false', 'no', 'off'].includes(s)) return false;
  return fallback;
}
