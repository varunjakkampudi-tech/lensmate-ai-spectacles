# LensMate broker operations

Observability, alerting thresholds, backup/restore and the incident runbook
for the single-VPS broker. Deployment itself is in
[`../README.md`](../README.md); this doc assumes the broker is already
running behind Caddy/nginx, either via Docker Compose or systemd.

Design constraints that shape everything below: one process, one host, low
request volume (personal devices), no metrics endpoint, no database. Logs
are the metrics source. Alert on **absolute counts**, not just ratios — at
this volume a ratio over 3 requests is noise.

Production gate before deploy/config change: `node broker/scripts/preflight-production.mjs --domain <real-hostname>` with the server env loaded. It fails closed on placeholder domain/origin/tokens, non-loopback bind, mock provider and missing durable data dir, and never prints secrets. Static artifact consistency: `node broker/scripts/validate-deployment.mjs`.

## Structured logs

One JSON line per request on stdout, plus `listening` / `shutdown` events.
Fields are deliberately non-sensitive: never the question, image, answer,
device token, provider key or client IP. Do not add those fields to "help
debugging" — the privacy property is the point.

| Field           | Present when                        | Meaning                                             |
| --------------- | ----------------------------------- | --------------------------------------------------- |
| `ts`            | always                              | ISO timestamp                                       |
| `level`         | always                              | `error` for status ≥ 500, else `info`               |
| `event`         | always                              | `request`, `listening`, `shutdown`                  |
| `requestId`     | requests                            | Correlates client report ↔ log line (`x-request-id`)|
| `method`, `route` | requests                          | Matched route, or `unmatched` for 404s              |
| `status`        | requests                            | HTTP status returned                                |
| `durationMs`    | requests                            | Whole-request time, including provider call         |
| `tokenId`       | authenticated requests              | Device token id (not the token)                     |
| `model`         | provider requests                   | `mock` or the configured provider model             |
| `costUsd`       | successful provider requests        | Settled cost (provider-reported, or the estimate)   |
| `providerError` | provider failures                   | `timeout`, `rate_limited`, `auth`, `model_unavailable`, `unavailable`, `rejected`, `invalid_response`, `unreachable` |

Known blind spots in the current log schema (accepted for now, listed so
nobody builds alerts assuming otherwise):

- **No client error code.** Quota 429s (`daily_` / `minute_` /
  `monthly_spend_cap_reached`) are indistinguishable from each other in
  logs; provider 429s are identifiable via `providerError: "rate_limited"`.
  Use `GET /v1/usage` to see which quota is exhausted.
- **No provider-vs-local latency split.** `durationMs` is end to end.
- **Estimated vs reported cost is not flagged.** When the provider omits
  `usage.cost`, `costUsd` is the configured estimate.
- Failed attempts log no `costUsd` (reservation released, spend not charged;
  the daily attempt count still increments).

Reading logs:

```bash
docker logs lensmate-broker --since 24h            # Docker path
journalctl -u lensmate-broker -o cat --since today # systemd path (raw JSON)
```

Useful `jq` derivations (pipe either command above into these):

```bash
# Requests by route + status
jq -r 'select(.event=="request") | "\(.route) \(.status)"' | sort | uniq -c

# Provider failures by kind
jq -r 'select(.providerError) | .providerError' | sort | uniq -c

# Settled spend in the window (USD)
jq -s '[.[] | select(.event=="request" and .costUsd != null) | .costUsd] | add // 0'

# Approx p95 ask latency (ms); ignore when the window has <20 asks
jq -s '[.[] | select(.event=="request" and .route=="/v1/ask") | .durationMs]
       | sort | .[(length * 0.95 | floor)]'

# Auth failures (possible token misuse or a stale phone token)
jq -r 'select(.event=="request" and .status==401) | .ts' | wc -l
```

## Metrics to track

Derived from logs + the authenticated endpoints; no extra instrumentation
needed at this scale. A daily glance (or a cron job mailing the `jq`
summaries) is enough until volume grows.

| Metric                                   | Source                                   | Healthy looks like |
| ---------------------------------------- | ---------------------------------------- | ------------------ |
| Liveness                                 | `GET /health` (unauthenticated)          | 200                |
| Readiness                                | `GET /ready` (device token)              | 200, all checks true |
| Ask success rate                         | logs: 200 / all `/v1/ask` + `/v1/claim-check`, excluding 4xx client errors | ≥ 95% over ≥20 asks |
| Provider error mix                       | logs: `providerError` counts             | Occasional `timeout`/`unavailable` only |
| Ask latency p50/p95                      | logs: `durationMs`                       | p95 < 15 s (provider-bound) |
| Daily quota headroom                     | `GET /v1/usage`: `dailyUsed/dailyLimit`  | < 80% by evening   |
| Monthly spend vs cap                     | `GET /v1/usage`: `monthSpendTotalUsd/monthlySpendCapUsd`, `reservedUsd` | Burn rate reaches cap no earlier than month end; `reservedUsd` returns to 0 between asks |
| Auth failures                            | logs: 401 count                          | ~0; a burst means misuse or stale token |
| Backup age + verify                      | backup file mtime + `restore-quota.mjs --verify-only` | < 25 h old, verifies |
| Host disk / cert expiry                  | `df -h`, reverse-proxy logs              | Disk < 80%; cert > 14 days left (Caddy auto-renews; check it is succeeding) |
| Restart count                            | `docker inspect` / `systemctl show -p NRestarts` | Stable; growth = crash loop |

## Alert thresholds (starting points)

Wire these into whatever the host already has (cron + mail, Uptime Kuma,
healthchecks.io, …). This repo ships no alerting infrastructure. Tune after
a month of real traffic; the counts below assume personal-device volume.

| Signal | Threshold | Severity | First action |
| ------ | --------- | -------- | ------------ |
| `/health` unreachable or non-200 | 3 consecutive checks over ≥5 min | Page | [Broker down](#broker-down-or-unreachable) |
| `/ready` 503 | Any single check | Page | [Readiness failing](#ready-returns-503) |
| `providerError: "auth"` | ≥1 | Page | [Provider auth/model errors](#provider-auth-or-model-errors-502) — key or guardrail broke; every ask will fail |
| `quota_store_unavailable` (503 on ask) | ≥1 | Page | [Quota store unavailable](#quota-store-unavailable-or-corrupt-state) |
| 5xx responses (excluding provider-mapped 502/504) | ≥3 in 1 h | Page | Check logs by `requestId`; likely broker/host fault |
| Provider `timeout` + `unavailable` + `unreachable` | ≥5 in 1 h, or >25% of ≥20 asks in a day | Warn | [Provider timeouts](#provider-timeouts-504-and-unavailable-502) |
| Provider `rate_limited` | ≥5 in 1 h | Warn | Provider-side limit; check provider account, consider raising its limit — broker caps still protect spend |
| 401s | ≥10 in 1 h | Warn | Possible token probing or a phone with a revoked token; check `tokenId` absence pattern, rotate if unexplained |
| Quota 429s | ≥5 in a day | Warn | Check `/v1/usage`; raise limits deliberately or wait for reset — never raise the spend cap casually |
| Daily usage | ≥80% of `dailyLimit` | Warn | Expected heavy day or a retry loop on the phone |
| Monthly spend | ≥80% of cap, or projected to hit cap before month end | Warn | Review `costUsd` trend; cap is doing its job — raising it is a budget decision |
| Ask p95 latency | >20 s over ≥20 asks in a day | Warn | Provider slowness; check provider status before touching timeouts |
| Backup missing/stale/unverifiable | Age >25 h or `--verify-only` fails | Warn (page if >72 h) | [Backup and restore](#backup-and-restore) |
| Disk usage | >80% | Warn | Logs/backups growth; quota state itself is tiny |
| TLS cert expiry | <14 days | Warn | Check Caddy/nginx renewal logs |

## Backup and restore

Scripts (dependency-free Node, same as the broker):

- `broker/scripts/backup-quota.mjs` — validates the live
  `quota-state.json` (version, shape, no secret/user fields), writes a JSON
  envelope with a SHA-256 checksum over the state, atomically, mode `0600`.
  Refuses to overwrite the destination without `--force`. Safe to run while
  the broker is up: the state file is replaced atomically, so the backup is
  one consistent snapshot. Caveat: a request in flight during the backup
  may settle afterwards and be missing from the backup (bounded by one
  request's cost).
- `broker/scripts/restore-quota.mjs` — validates shape + checksum before
  writing anything (a bad backup never touches the target), refuses to
  overwrite an existing state file without `--force`, writes atomically
  mode `0600`, re-reads and re-verifies after writing.
  `--verify-only` checks a backup and writes nothing. Backups copied by
  hand before these scripts existed (raw `quota-state.json`, no checksum)
  need the explicit `--allow-raw-state` flag.
- **Stop the broker before restoring.** It holds authoritative state in
  memory and would overwrite the restored file on its next request. There
  is no lock file; the script prints this warning but cannot enforce it.
- **Ownership after restore matters.** The restored file is owned by
  whoever ran the script. The broker must be able to read/write it:
  Docker runs as the image's `node` user (uid 1000), systemd uses
  `DynamicUser`. Fix ownership as shown below, then confirm `/ready`.

The backup contains token ids, dates, counts and USD amounts only — no
secrets — but treat it as operational data (it reveals usage patterns).
Keep at least one copy off the VPS; a backup on the same disk does not
survive losing the VPS.

### Scheduled backup (systemd / host Node)

```bash
mkdir -p /root/backups
# root cron; the state dir is 0700 owned by the dynamic user, root can read it
0 3 * * * node /path/to/repo/broker/scripts/backup-quota.mjs \
  --data-dir /var/lib/lensmate-broker \
  --out /root/backups/quota-$(date +\%F).json
# retention: keep 14 days (review the path before enabling deletion)
30 3 * * * find /root/backups -name 'quota-*.json' -mtime +14 -delete
```

### Scheduled backup (Docker)

The scripts are copied into the broker image (`src/` and `scripts/`), and
the procedure below runs them from a host checkout of `broker/` in a
throwaway Node container with the data volume mounted (this also works
when the broker container itself is stopped or broken):

```bash
0 3 * * * docker run --rm \
  -v lensmate-broker-data:/data \
  -v /path/to/repo/broker:/broker:ro \
  -v /root/backups:/backup \
  node:24-bookworm-slim \
  node /broker/scripts/backup-quota.mjs \
    --data-dir /data --out /backup/quota-$(date +\%F).json
```

### Restore procedure

```bash
# 1. Verify the backup first (writes nothing)
node broker/scripts/restore-quota.mjs --backup /root/backups/quota-YYYY-MM-DD.json --verify-only

# 2. Stop the broker
docker compose -f broker/deploy/docker-compose.yml stop broker   # Docker
sudo systemctl stop lensmate-broker                               # systemd

# 3. Restore (overwrites live state, hence --force). Keep a copy of the
#    current state first if it might still be useful.
node broker/scripts/restore-quota.mjs \
  --backup /root/backups/quota-YYYY-MM-DD.json \
  --data-dir /var/lib/lensmate-broker --force        # systemd path
# Docker equivalent: same throwaway-container shape as the backup above,
# with --backup /backup/quota-YYYY-MM-DD.json --data-dir /data --force

# 4. Fix ownership so the broker user can read/write the restored file
sudo chown --reference=/var/lib/lensmate-broker \
  /var/lib/lensmate-broker/quota-state.json          # systemd
docker run --rm -v lensmate-broker-data:/data alpine \
  chown 1000:1000 /data/quota-state.json             # Docker (node uid;
                                                     # confirm with
                                                     # docker run --rm --entrypoint id lensmate-broker)

# 5. Start and verify
sudo systemctl start lensmate-broker                 # or: docker compose ... up -d
curl https://<domain>/health
curl https://<domain>/ready    -H 'authorization: Bearer <device-token>'
curl https://<domain>/v1/usage -H 'authorization: Bearer <device-token>'
```

### Restore drill

Monthly, and after any broker upgrade: take a backup, `--verify-only` it,
restore it into a scratch directory, and confirm the figures match
`/v1/usage`. An untested backup is a hope, not a backup.

```bash
node broker/scripts/backup-quota.mjs --data-dir <data-dir> --out /tmp/drill.json
node broker/scripts/restore-quota.mjs --backup /tmp/drill.json --verify-only
node broker/scripts/restore-quota.mjs --backup /tmp/drill.json --data-dir /tmp/drill-data
cat /tmp/drill-data/quota-state.json
```

## Runbook

General first moves for any incident: check `/health`, then `/ready` with a
device token, then the last hour of logs grouped by `status` /
`providerError`, then `/v1/usage`. Note the `requestId` from any client
error report and find that exact log line. Never paste tokens, the provider
key, questions or images into tickets/chat while debugging — the logs are
designed so you never need to.

### Broker down or unreachable

1. Is it the broker, the proxy, or the host? `curl http://127.0.0.1:8787/health`
   on the VPS bypasses DNS/TLS/proxy. If that works, debug Caddy/nginx and
   DNS, not the broker.
2. Container/unit state: `docker compose -f broker/deploy/docker-compose.yml ps`
   + `docker logs lensmate-broker --tail 100`, or
   `systemctl status lensmate-broker` + `journalctl -u lensmate-broker -n 100`.
3. Startup failures are deliberate and explicit: invalid config lists every
   problem; corrupt quota state refuses to start unaccounted (see
   [quota store](#quota-store-unavailable-or-corrupt-state)). Fix the named
   cause; do not bypass by deleting state or weakening production config.
4. Crash loop (`NRestarts` climbing): read the last `listening`/`shutdown`
   events and the error after them. Check disk space and that
   `BROKER_DATA_DIR` is writable by the broker user.

### `/ready` returns 503

The body names the failing check:

- `quotaStoreWritable: false` — data dir missing/unwritable or the store
  marked itself unhealthy after a failed persist. Check disk space,
  ownership (especially after a manual restore), then restart. If asks also
  return `quota_store_unavailable`, treat as the quota-store incident below.
- `providerConfigured: false` — provider key/model/allowlist config broke,
  usually after an env edit. Fix the env file (mode `600`), restart.
  `/ready` never pings the provider, so this is config, not provider uptime.

### Provider auth or model errors (502)

`provider_auth_error` / `provider_model_unavailable` mean the broker's
provider credentials, model allowlist or account guardrails are wrong —
every ask will fail until fixed, and no spend is being settled meanwhile.

1. Check the provider account: key still exists, spend limit not exhausted,
   zero-data-retention/privacy guardrails still allow the configured model
   (a model can become unavailable under those guardrails without notice).
2. Confirm `AI_PROVIDER_MODEL` is in `AI_ALLOWED_MODELS` and still offered
   by the provider. Change model + allowlist together; keep the paid-model
   and ZDR rules from the README.
3. If rotating the key: replace `AI_PROVIDER_API_KEY` in the server env
   only, restart, verify one ask, then revoke the old key at the provider.

### Provider timeouts (504) and unavailable (502)

`provider_timeout`, `provider_unavailable`, `provider_unreachable` are
usually provider/network transients. The broker never retries (a retry
could bill twice); the phone may retry deliberately and quota bounds it.

1. Check provider status and VPS egress (`curl` the provider base URL from
   the VPS; expect an auth error, not a connection failure).
2. If timeouts persist, compare `durationMs` distribution with
   `AI_PROVIDER_TIMEOUT_MS` (default 30 s) before raising it — raising the
   timeout also raises how long the phone waits. The proxy allows 75 s.
3. Daily count is not refunded for failed attempts. If a long provider
   outage burns the daily limit, that is the abuse guard working; raising
   `BROKER_DAILY_REQUEST_LIMIT` temporarily is an owner decision, recorded
   and reverted.

### Quota rejections (429 from the broker)

Check `/v1/usage` to see which limit: daily count, per-minute window
(in-memory; a restart resets it), or monthly spend cap (settled +
`reservedUsd`). `provider_rate_limited` is the provider's limit, not the
broker's — see the alert table.

- Spend cap reached mid-month: review the `costUsd` trend and provider
  billing first. The provider-side key limit should be at or below the
  broker cap; if provider billing disagrees with broker accounting, trust
  the higher figure and investigate before raising anything.
- Sudden quota burn with no matching user activity: treat as possible
  token compromise — revoke the token id (`LENSMATE_REVOKED_TOKEN_IDS`),
  restart, rotate (README "Token rotation"), then review logs by
  `tokenId`.

### Quota store unavailable or corrupt state

`503 quota_store_unavailable`, or the broker refusing to start over
`quota-state.json`, means accounting cannot be trusted and the broker is
failing closed on purpose. Do not delete the state file to "fix" it unless
resetting daily/spend accounting is a deliberate, recorded decision.

1. Check disk space and data-dir ownership/permissions first — the common
   causes. Fix, restart, verify `/ready` + `/v1/usage`.
2. If the file is genuinely corrupt: stop the broker, keep the corrupt
   file for inspection, restore the latest verified backup
   ([procedure](#restore-procedure)), fix ownership, start, verify usage
   figures are sane for the backup's age. Spend since the backup is
   understated by at most the gap; the provider-side key limit is the
   backstop.
3. If no backup exists: deleting `quota-state.json` resets accounting to
   zero. That is sometimes the only option, but say so explicitly, set a
   lower provider-side key limit until month end if spend was significant,
   and set up scheduled backups before closing the incident.

### Suspected device-token compromise

1. Add the token id to `LENSMATE_REVOKED_TOKEN_IDS`, restart — that id is
   refused immediately. (Lost phone = same procedure.)
2. Issue a new token under a new id (`openssl rand -hex 32`), update the
   phone, verify asks work, then remove the old id from
   `LENSMATE_DEVICE_TOKENS` entirely and restart again.
3. Review logs for the compromised `tokenId`: request volume, `costUsd`
   total, first/last `ts`. Quota state has counts only; there is no
   question/image history to leak.

### Upgrade and rollback

1. Take a quota backup and `--verify-only` it before upgrading.
2. Pull `develop`, rebuild/redeploy (README), check `/health`, `/ready`,
   one real ask, and `/v1/usage` continuity.
3. Quota state format is versioned (`version: 1`); a broker that does not
   recognise the state refuses to start. Rollback = redeploy the previous
   code; if the state format ever changes, restore the pre-upgrade backup
   with the matching tool version. Never hand-edit `quota-state.json` to
   force compatibility — the backup checksum exists to catch exactly that.

## Known gaps (not yet built)

- No `/metrics` endpoint and no shipped alerting; thresholds above need a
  cron/uptime tool on the host to enforce.
- Log schema blind spots listed under [Structured logs](#structured-logs)
  (no client error code, no latency split, no estimate flag).
- Restore cannot detect a running broker (no lock file) and does not set
  file ownership for the broker user; both are manual runbook steps.
- Backup/restore on the Docker path runs from a host checkout in a
  throwaway container (the scripts are also inside the image, but the
  host-checkout form works even when the broker container is broken).
- Single host, single process: host loss = downtime until restored
  elsewhere from backup + env secrets held by the owner. Per-minute limits
  reset on restart (daily/spend accounting is durable).
