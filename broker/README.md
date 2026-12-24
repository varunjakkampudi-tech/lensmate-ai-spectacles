# LensMate AI broker

Authenticated relay between the phone companion and a vision AI provider. Provider keys stay on the
broker server, never in the glasses or phone app. Dependency-free Node 24 (`node:http`, `node:crypto`,
`node:fs` only) — no npm installs, nothing to audit in `node_modules`.

```text
Glasses photo + question
  -> phone companion
  -> POST /v1/ask on this broker (HTTPS via reverse proxy)
  -> vision AI provider
  -> answer text
  -> phone companion (private-audio route only, never the phone speaker)
  -> glasses private speaker
```

## API

| Endpoint       | Auth         | Purpose                                                                 |
| -------------- | ------------ | ----------------------------------------------------------------------- |
| `GET /health`  | none         | Liveness only: `ok`, provider mode, and whether a model is configured. No secrets, tokens, or quota detail. Safe for load balancers. |
| `GET /ready`   | device token | Readiness: config valid, quota store writable, provider configured. Authenticated because it reveals operational state. No live provider ping (it would spend quota/money); provider failures surface as mapped errors on `/v1/ask`. |
| `POST /v1/ask` | device token | Ask about one deliberately captured image.                              |
| `POST /v1/claim-check` | device token | Check a claim against owner-supplied sources only. Text-only, no photo. |
| `GET /v1/usage`| device token | The calling token's own daily/minute usage and month spend vs the cap.  |
| `POST /v1/voice/session` | device token | Mint a short-lived ephemeral secret for a deliberate voice call. Audio flows phone to provider over WebRTC, never through the broker. See `docs/voice-call.md`. |

`POST /v1/ask` request (unchanged from the phone prototype):

```json
{ "question": "What does that sign say?", "imageDataUrl": "data:image/jpeg;base64,...", "consentToCloud": true }
```

Response keeps the prototype fields (`answer`, `provider`, `providerMode`, `model`, `stored: false`)
and adds `usage.costUsd` and `requestId`. Images are JPEG/PNG/WebP data URLs, checked by decoded-size
cap (default 6,000,000 bytes, sized so the base64 form fits the 8 MiB body cap) and magic bytes,
forwarded to the provider, and never stored by the broker. The phone PWA sends only its resized
1280px JPEG (quality 0.82) cloud copy, never the original photo.

`POST /v1/claim-check` request:

```json
{
  "claim": "The bus stand opens at 5 AM.",
  "sources": [
    { "title": "Depot notice", "url": "https://example.org/notice", "excerpt": "First bus departs 5:30 AM." }
  ],
  "consentToCloud": true
}
```

The broker never fetches source URLs and never searches the web (no SSRF surface, no invented
citations). Source URLs must be https without embedded credentials (they are forwarded to the
provider and echoed in citations). The model compares the claim only against the supplied sources and must answer with a
`VERDICT: supported|contradicted|uncertain` first line, cited support/contradiction, and what stays
uncertain. Response adds `verdict` and `citations` (index/title/url echo) to the standard fields.
Mock mode always returns `uncertain`. Claim errors: `claim_required`, `claim_too_long`,
`sources_required`, `too_many_sources`, `invalid_source`, `invalid_source_url`, `source_too_long`.

Stable client error codes: `unauthorised` (401), `cloud_consent_required`, `question_required`,
`question_too_long`, `valid_image_data_url_required`, `image_type_mismatch`, `invalid_json`,
`invalid_body` (400), `image_too_large` / `request_too_large` (413), `unsupported_media_type` (415),
`origin_not_allowed` (403), `daily_request_limit_reached` / `minute_request_limit_reached` /
`monthly_spend_cap_reached` / `provider_rate_limited` (429, with `Retry-After`),
`provider_timeout` (504), `provider_auth_error` / `provider_model_unavailable` /
`provider_unavailable` / `provider_unreachable` / `provider_rejected` /
`provider_invalid_response` (502), `quota_store_unavailable` (503). Provider error bodies are never
forwarded — they can carry account/policy internals.

There are **no automatic retries** to the provider: `POST /v1/ask` is not idempotent and a retry after
an ambiguous failure could bill twice for one question. The phone may retry deliberately; quota and
spend caps bound that.

## Run locally in mock mode

```bash
# Terminal 1: start the broker in mock mode (no provider call, no spend).
LENSMATE_DEVICE_TOKEN=dev-token node broker/src/server.mjs node broker/src/server.mjs
# Terminal 2:
curl http://127.0.0.1:8787/health
curl -X POST http://127.0.0.1:8787/v1/ask \
  -H 'authorization: Bearer dev-token' \
  -H 'content-type: application/json' \
  -d '{"question":"What does that sign say?","imageDataUrl":"data:image/jpeg;base64,...","consentToCloud":true}'
```

Tests: `node --test broker/src/*.test.mjs` (includes static deployment-artifact validation;
`node broker/scripts/validate-deployment.mjs` runs that check alone — consistency only, it does
not prove the Docker image builds or runs)

## Configuration

All configuration is environment-only; see [`.env.example`](.env.example) for every variable.
Invalid configuration fails fast at startup with **all** problems listed. With `BROKER_ENV=production`
the broker additionally requires: `openai-compatible` provider mode, device tokens of at least 32
random characters (placeholders refused), an HTTPS provider URL (http only for localhost), HTTPS
CORS origins (no wildcards, exact origins only), a model inside `AI_ALLOWED_MODELS`, a positive
`BROKER_ESTIMATED_COST_USD` (so a provider response without usage cost cannot settle at 0 and
bypass the spend cap), and a durable `BROKER_DATA_DIR`. Token ids must not be reserved names
(`__proto__`, `constructor`, `prototype`), and each id needs its own distinct token value so
revoking one id cannot be bypassed by the same secret under another id.

Device tokens support multiple ids for rotation/revocation:

```bash
LENSMATE_DEVICE_TOKENS=phone1:<token>,phone2:<token>   # openssl rand -hex 32
LENSMATE_REVOKED_TOKEN_IDS=phone2                       # refused immediately
# Legacy single token still works (id "default"): LENSMATE_DEVICE_TOKEN=<token>
```

Only SHA-256 digests of tokens are kept in memory, compared in constant time; tokens and the
provider key are never logged.

Default model `openai/gpt-4o-mini`, verified with a real OpenRouter sign-reading test on 2026-12-17.
`google/gemini-2.5-flash-lite` was blocked by the account zero-data-retention guardrail in that test,
so it is not allowlisted by default. Keep the provider account's zero-data-retention / privacy
guardrails **on** and use a paid model: free models may train on inputs. The system prompt forbids
person identification and lie-detection claims and refuses to confirm buses without reliable
route/location data.

## Quota and spend accounting

Single-process, single-VPS design (deliberately not a database):

- State file `quota-state.json` in `BROKER_DATA_DIR` (dir `0700`, file `0600`): per-token daily
  request counts and monthly USD spend. No tokens, questions, images or answers.
- Every mutation is persisted synchronously (temp file + fsync + atomic rename + directory fsync)
  **before** the request proceeds, so accounting survives restarts and crashes.
- Reserve/settle: before the provider call the broker reserves the daily count plus
  `BROKER_ESTIMATED_COST_USD` against `BROKER_MONTHLY_SPEND_CAP_USD`; after the call it settles with
  the provider-reported `usage.cost` (requested via `usage: { include: true }`), or charges the
  estimate if the provider reports none. Reservations are synchronous, so concurrent requests cannot
  overspend the cap. The daily count is not refunded when a provider call fails — it counts attempts.
- Per-minute limits are in-memory (a restart resets them; the money-protecting daily/monthly limits
  are durable).
- Corrupt or unwritable state **fails closed**: the broker refuses to start, or returns
  `503 quota_store_unavailable`, rather than serving unaccounted.

## Logging and privacy

One structured JSON line per request to stdout with only non-sensitive fields: request id, method,
matched route, status, duration, token id, provider model, settled cost. Never the question, image,
answer, device token, provider key, or client IP. Security headers (`nosniff`, `no-store`, frame
deny, `no-referrer`, `CSP: default-src 'none'`) are set on every response; CORS is a strict origin
allowlist with preflight enforcement.

## Deploy on a Hostinger VPS

Two supported shapes: Docker Compose (recommended) or systemd. Either way Caddy (or nginx)
terminates HTTPS and the broker binds `127.0.0.1:8787` only. Artifacts live in [`deploy/`](deploy/).

1. **DNS + firewall first.** Point the broker domain's A/AAAA record at the VPS. In the Hostinger
   panel / `ufw`, allow only SSH (22, ideally key-only and restricted), 80 and 443. Port 8787 must
   never be reachable from the internet:
   `ufw allow OpenSSH && ufw allow 80,443/tcp && ufw enable`
2. **Get the code** onto the VPS (git clone of this repo, `develop` branch) and create the real env
   file from the example — this is the only place the provider key and device tokens exist:
   ```bash
   cp broker/.env.example broker/.env
   chmod 600 broker/.env
   # edit: BROKER_ENV=production, real LENSMATE_DEVICE_TOKENS (openssl rand -hex 32),
   # AI_PROVIDER_API_KEY, real BROKER_ALLOWED_ORIGINS, spend cap
   ```
3. **Docker path:**
   ```bash
   cd broker
   docker compose -f deploy/docker-compose.yml up -d --build
   ```
   Quota state persists in the `lensmate-broker-data` volume; the container runs non-root,
   read-only rootfs, all capabilities dropped, `restart: unless-stopped`, JSON logs rotated at
   10 MB × 5.
4. **systemd path** (Node 24 on the host): follow the install steps in
   [`deploy/lensmate-broker.service`](deploy/lensmate-broker.service). It uses `DynamicUser`,
   `StateDirectory` for quota state, `EnvironmentFile=/etc/lensmate-broker/broker.env` (mode 600),
   and a hardened sandbox (`ProtectSystem=strict`, `NoNewPrivileges`, `PrivateTmp`, …). Logs go to
   the journal: `journalctl -u lensmate-broker` (journald handles rotation; set
   `SystemMaxUse=` in `journald.conf` if disk is tight).
5. **HTTPS reverse proxy:** install Caddy and use [`deploy/Caddyfile`](deploy/Caddyfile) (replace the
   domain; certificates are automatic), or nginx with
   [`deploy/nginx.conf.example`](deploy/nginx.conf.example) + certbot. Both cap request bodies at
   8 MiB (matching `BROKER_MAX_BODY_BYTES`) and allow 75 s for provider calls.
6. **Verify:**
   ```bash
   curl https://<domain>/health
   curl https://<domain>/ready -H 'authorization: Bearer <device-token>'
   curl https://<domain>/v1/usage -H 'authorization: Bearer <device-token>'
   ```
   Also confirm `curl http://<vps-ip>:8787/health` from outside **fails** (firewall + localhost bind).

### Operations

Full observability, alert thresholds, backup/restore procedures and the incident runbook:
[`docs/operations.md`](docs/operations.md).

- **Backups:** back up the quota state regularly with
  [`scripts/backup-quota.mjs`](scripts/backup-quota.mjs) (validated, SHA-256-checksummed,
  atomic, refuses to overwrite without `--force`) and restore with
  [`scripts/restore-quota.mjs`](scripts/restore-quota.mjs) (`--verify-only` checks a backup
  without writing; stop the broker before restoring). Losing the state resets daily/spend
  accounting. It contains no secrets, but treat it as operational data. Scheduled-backup
  examples for both Docker and systemd are in the operations doc.
- **Log rotation:** Docker path is configured in compose (10 MB × 5). systemd path uses journald.
  Caddy/nginx access logs rotate per their configs. Broker logs contain no personal data by design.
- **Token rotation:** add the new token under a new id (`phone2:...`) alongside the old, update the
  phone, restart/redeploy, then remove the old id (or add it to `LENSMATE_REVOKED_TOKEN_IDS` for an
  immediate cut-off) and restart again. A lost phone = revoke its id immediately, then rotate.
- **Provider key rotation:** replace `AI_PROVIDER_API_KEY` in the server env only, restart, then
  revoke the old key at the provider. Keep the provider-side key spend limit at or below
  `BROKER_MONTHLY_SPEND_CAP_USD` as a second line of defence.
- **Upgrades:** pull, rebuild/redeploy, check `/health` + `/ready`. Quota state format is versioned;
  a corrupt or unrecognised state file stops startup deliberately — restore from backup rather than
  deleting, unless resetting accounting is intended.

## Remaining deployment blockers (not code)

- A real host (Hostinger VPS) with Docker or Node 24, and a domain with DNS pointing at it for HTTPS.
- Real secrets generated on the server: device token(s) and the provider API key in the server env.
- Firewall + reverse proxy applied as above, and the phone companion pointed at the HTTPS URL with
  its device token.
- Provider account settings confirmed at deploy time: zero-data-retention guardrails on, key spend
  limit set, default model still available under those guardrails.
