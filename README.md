# pomble-watch-action

Baseline-anchored CI checks for remote MCP (and compatible) capability contracts.

This package is staged under `packages/pomble-watch-action/` in [`mtb-io/pomble`](https://github.com/mtb-io/pomble) and is ready to mirror into the public MIT repo [`mtb-io/pomble-watch-action`](https://github.com/mtb-io/pomble-watch-action) once that repository is created.

Pomble Watch compares **live observations strictly against a committed `pomble.lock.json`**. It never auto-updates the lockfile and never auto-trusts the latest upstream state. A human must review and commit a new baseline after intentional change.

Maintained by **mtb labs**. Product surface: [pomblebot.com](https://pomblebot.com).

## Why this exists

Remote MCP servers can change tools, schemas, descriptions, OAuth metadata, or hosts **without** a package release. Dependabot-style monitors and HTTP uptime checks stay green while the capability contract drifts. Pomble Watch pins an approved digest and fails CI when reality diverges.

## Install / run

Requires **Node.js 22+**. Zero runtime dependencies.

```bash
# from this package directory
node ./bin/pomble-watch.mjs --help

# or once published (package name is `pomble-watch`)
npx pomble-watch --help
```

## CLI

### `pomble-watch init`

Probe an endpoint and write a human-reviewable lockfile:

```bash
pomble-watch init --endpoint https://mcp.example.com/mcp --out pomble.lock.json
```

The lockfile always includes:

| Field | Purpose |
| --- | --- |
| `lockfileVersion` | `1` |
| `canonical_schema_version` | `"v1-jcs-rfc8785"` (RFC 8785 JCS) |
| `approved_at` / `approved_by` | Explicit human approval metadata |
| `endpoints[].full_digest` | Full SHA-256 capability digest |
| `endpoints[].tool_digests` | Per-tool SHA-256 digests |
| `endpoints[].status` | `ok` \| `auth_gated` \| `incomplete` \| `error` |
| `endpoints[].blind_spots` | Explicit gaps (for example `AUTH_GATED_TOOLS_LIST`) |

### `pomble-watch check`

Baseline-anchored CI verification:

```bash
# Compare against Pomble Watch observations (default)
pomble-watch check --lockfile pomble.lock.json --api https://pomblebot.com

# Or probe endpoints directly (no Pomble API)
pomble-watch check --lockfile pomble.lock.json --direct

# Policy flags
pomble-watch check --fail-on-stale --fail-on-incomplete --json
```

Exit codes:

| Code | Meaning |
| ---: | --- |
| `0` | Match |
| `1` | Drift detected |
| `2` | Error / invalid lockfile / unsupported comparison |
| `3` | Stale / incomplete policy failure (`--fail-on-stale` / `--fail-on-incomplete`) |

### `pomble-watch diff`

Print a deterministic semantic diff (added/removed tools, schema changes, description changes, auth / RFC 9728 metadata changes, redirect / host changes):

```bash
pomble-watch diff --lockfile pomble.lock.json --api https://pomblebot.com
```

### `pomble-watch verify`

Print factual publisher verification state only (no arbitrary scores):

```bash
pomble-watch verify example.com
pomble-watch verify mtb-io/some-repo
```

Statuses: `verified` \| `unverified` \| `expired` \| `revoked`, plus proof method and revalidation / expiry dates.

## GitHub Action

Copy-paste workflow:

```yaml
name: Pomble Watch

on:
  pull_request:
  push:
    branches: [main]

jobs:
  pomble-watch:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      # While staged inside mtb-io/pomble:
      - name: Pomble Watch check
        id: watch
        uses: ./packages/pomble-watch-action
        with:
          lockfile: pomble.lock.json
          api-url: https://pomblebot.com
          api-key: ${{ secrets.POMBLE_WATCH_API_KEY }}
          fail-on-drift: true
          fail-on-stale: false
          fail-on-incomplete: true
          comment-summary: true

      # Once mirrored to the public repo, prefer:
      # - uses: mtb-io/pomble-watch-action@v1

      - name: Show outputs
        env:
          STATUS: ${{ steps.watch.outputs.status }}
          DRIFT_COUNT: ${{ steps.watch.outputs.drift-count }}
          DIFF_SUMMARY: ${{ steps.watch.outputs.diff-summary }}
        run: |
          printf 'status=%s\n' "$STATUS"
          printf 'drift-count=%s\n' "$DRIFT_COUNT"
          printf 'diff-summary=%s\n' "$DIFF_SUMMARY"
```

### Inputs

| Input | Default | Description |
| --- | --- | --- |
| `lockfile` | `pomble.lock.json` | Committed baseline path |
| `api-url` | `https://pomblebot.com` | Pomble Watch API origin |
| `api-key` | _(empty)_ | Optional API key |
| `fail-on-drift` | `true` | Fail when digests diverge |
| `fail-on-stale` | `false` | Fail on stale observations (otherwise warn) |
| `fail-on-incomplete` | `true` | Fail on incomplete observations |
| `comment-summary` | `true` | Write `GITHUB_STEP_SUMMARY` markdown |
| `mode` | `api` | `api` or `direct` |

### Outputs

| Output | Description |
| --- | --- |
| `status` | `match` \| `drift` \| `policy_failure` \| `unsupported` \| `error` |
| `drift-count` | Number of endpoints with unapproved drift |
| `diff-summary` | Short semantic summary |

When an endpoint is `auth_gated` or `incomplete`, the Job Summary lists **explicit `blind_spots`**. Pomble Watch does not invent 0-100 coverage or trust scores.

### Auth-gated endpoints and `--direct`

Pomble Watch does not collect production MCP access tokens. In `--direct` mode, HTTP 401/403 responses are recorded as `auth_gated` with a deterministic RFC 8785 JCS + SHA-256 `full_digest` over stable authentication posture (`auth_capture_version: 1`: lowercased WWW-Authenticate scheme, stable params such as `realm` / `scope` / `resource_metadata`, OAuth / RFC 9728 metadata, and sorted `blind_spots`). Volatile params (`error`, `nonce`, `state`, …) are ignored.

Legacy `auth_gated` lockfile pins with `full_digest: null` cannot be compared: the CLI reports an explicit unsupported comparison (exit `2`) and asks you to re-pin with `pomble-watch init`, rather than a misleading capability-drift warning. Pins exported from mtb-io/pomble with a valid 64-hex digest (even without `auth_capture_version` on the lockfile entry) are comparable. Prefer API mode when you want hosted observations for the same pin.

## How Pomble Watch complements free local tools

Pomble Watch is a **hosted + CI baseline watchtower** for live remote endpoints. It is designed to sit beside, not replace, excellent free local open-source tools:

| Tool | What it does well | What Pomble Watch adds |
| --- | --- | --- |
| **mcpward** | Local / offline policy and capability inspection for MCP servers you already run or vendor. | Continuous remote observation, developer-approved `pomble.lock.json` baselines, and CI exit codes tied to live drift. |
| **mcp-observatory** | Broad static grading and catalogue visibility across a huge open-source MCP package corpus. | Live endpoint digests and semantic diffs when the package version is unchanged but the server-side tool list is not. |
| **mcpwatch guard** | Local guardrails and runtime checks close to the agent process. | Shared published baselines, publisher Verify state, and PR Job Summaries that explain *what* drifted before merge. |
| **mcp-seatbelt** | Process / sandbox constraints that limit blast radius if a tool misbehaves. | Contract pinning and auth / RFC 9728 metadata drift detection *before* a changed tool reaches the sandbox. |

Use the local tools for developer laptops, sandboxes, and package-corpus research. Use Pomble Watch when you need an explicit, reviewable, CI-enforced baseline for a remote HTTPS MCP endpoint that can change underneath you.

## Canonicalisation

Digests use **`v1-jcs-rfc8785`**: RFC 8785 JSON Canonicalization Scheme, tools sorted by name, MCP envelope `_meta` stripped (SEP-1766). Schema property names such as `created_at` are **not** stripped; a recursive name-based strip would hide real drift.

Auth-gated digests use the same JCS + SHA-256 pipeline over authentication posture (aligned with mtb-io/pomble Watch), not over `tools/list`.

## Development

```bash
cd packages/pomble-watch-action
npm test
```

Tests use Node's built-in `node --test` runner with local mock HTTP fixtures only (zero live network calls).

## Licence

MIT © mtb labs
