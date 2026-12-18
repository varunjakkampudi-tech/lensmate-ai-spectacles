# LensMate broker deployment + TLS runbook

End-to-end procedure for putting the broker on a single VPS behind HTTPS.
Companion docs: [`../README.md`](../README.md) (API, config, deploy summary)
and [`operations.md`](operations.md) (logs, alerts, backup/restore detail,
incident runbook). This doc is the deployment/TLS checklist; where it
overlaps operations.md, operations.md wins for day-2 procedures.

Shape being deployed (do not improvise around it):

```text
phone --HTTPS--> Caddy or nginx (443, TLS termination, only public entry)
                     |  http://127.0.0.1:8787
                     v
                 broker (Docker Compose or systemd, localhost only)
                     |  HTTPS
                     v
                 vision AI provider
```

The broker itself never terminates TLS and must never be reachable from the
internet directly. Port 8787 open to the world = deployment failed, even if
everything "works".

## 1. Host prerequisites

- A VPS with a public IPv4 address (IPv6 optional; see DNS below), enough
  disk for the image + logs + backups (the broker and its quota state are
  tiny; 10 GB is plenty). Any current Ubuntu/Debian LTS.
- One of the two runtimes:
  - **Docker path (recommended):** Docker Engine + Compose v2 plugin
    (`docker compose version` works). Nothing else; Node is in the image.
  - **systemd path:** Node 24 on the host (`node --version` → v24.x) at
    `/usr/bin/node`, or adjust `ExecStart` in
    [`../deploy/lensmate-broker.service`](../deploy/lensmate-broker.service).
- A domain/subdomain dedicated to the broker, e.g. `broker.<domain>`, whose
  DNS you control.
- SSH key-only access; disable password login before anything else.
- Outbound HTTPS from the VPS to the AI provider (default
  `https://openrouter.ai/api/v1`). No inbound ports besides 22/80/443.
- Provider account ready: API key created, zero-data-retention/privacy
  guardrails on, provider-side key spend limit set at or below
  `BROKER_MONTHLY_SPEND_CAP_USD`, configured model available under those
  guardrails (see README).

## 2. DNS

1. Create an `A` record for the broker hostname pointing at the VPS IPv4.
2. Add an `AAAA` record **only if** the VPS actually has working public
   IPv6 and the proxy listens on it (Caddy does automatically; the nginx
   example now has explicit `[::]` listens). A published AAAA with no
   listener breaks clients that prefer IPv6 and also breaks Let's Encrypt
   validation when it tries IPv6 first.
3. Wait for propagation and verify from outside the VPS before starting the
   proxy — certificate issuance will fail (and burn Let's Encrypt rate
   limit) against stale DNS:

   ```bash
   dig +short broker.<domain> A
   dig +short broker.<domain> AAAA   # empty unless IPv6 is really live
   ```

4. If the domain is behind a CDN/proxy DNS (orange-cloud style), either set
   this hostname to DNS-only, or accept that TLS termination, client IPs
   and body-size limits are then the CDN's — that is a different deployment
   than this runbook and must be decided explicitly.

## 3. Firewall

Apply at **both** layers if the provider has a panel firewall (e.g.
Hostinger) and `ufw` on the host. Allow only:

| Port | Who | Why |
| ---- | --- | --- |
| 22/tcp (or your SSH port) | your IP if static, else anywhere + key-only | administration |
| 80/tcp | anywhere | ACME HTTP-01 challenge + redirect to HTTPS |
| 443/tcp | anywhere | the actual API |

```bash
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow OpenSSH          # restrict: ufw allow from <your-ip> to any port 22
sudo ufw allow 80,443/tcp
sudo ufw enable
sudo ufw status verbose
```

Warnings that matter:

- **8787 is never opened.** The broker binds `127.0.0.1` (systemd) or is
  published as `127.0.0.1:8787:8787` (Compose).
- **Docker bypasses ufw** for published ports (it writes its own iptables
  rules). The Compose file is safe because it binds localhost only; if
  anyone changes the mapping to `8787:8787`, ufw will *not* save you — the
  port becomes public. Treat that mapping as a security invariant and
  re-check it after any compose edit.
- Verify from outside after deployment (checklist in §9):
  `curl -m 5 http://<vps-ip>:8787/health` must fail to connect.

## 4. Secrets and env placement

All configuration is environment-only ([`../.env.example`](../.env.example)
is the annotated template). Rules:

- Generate each device token on the server: `openssl rand -hex 32`. One id
  per phone (`LENSMATE_DEVICE_TOKENS=phone1:<token>`), so a lost phone is
  revoked by id without touching others.
- The provider API key exists **only** in this server-side env file — never
  in the phone app, firmware, git, chat, or tickets.
- `BROKER_ENV=production` is mandatory on the VPS: it refuses mock mode,
  short/placeholder tokens, non-HTTPS provider URL/origins, and a missing
  `BROKER_DATA_DIR` at startup, listing every problem.
- Set `BROKER_ALLOWED_ORIGINS` to the real phone PWA origin(s), exact
  HTTPS origins, no wildcards.
- Keep a copy of the env file in the owner's password manager (not in the
  repo, not only on the VPS). Losing the VPS without it means re-issuing
  tokens and the provider key from scratch.

Placement per path:

| Path | File | Mode/owner | Notes |
| ---- | --- | --- | --- |
| Docker | `broker/.env` in the server checkout | `600`, deploy user | Compose reads it via `env_file: ../.env`; `broker/.dockerignore` keeps it out of the build context. Compose `environment:` overrides host/port/data-dir for the container — do not "fix" `BROKER_HOST=127.0.0.1` in `.env`, the container needs `0.0.0.0` internally and the localhost port mapping is the protection. |
| systemd | `/etc/lensmate-broker/broker.env` | `600`, root | Unit's `Environment=` lines override host/port/data-dir (`127.0.0.1`, `/var/lib/lensmate-broker`). |

Never commit the real file; root `.gitignore` already covers `.env*`
(except `.env.example`). After editing env, restart/redeploy — the broker
reads config only at startup, by design.

## 5. Deploy the broker

### 5a. Docker Compose (recommended)

```bash
git clone <repo> && cd <repo>/broker   # develop branch
node scripts/validate-deployment.mjs   # static artifact consistency; not a build proof
cp .env.example .env && chmod 600 .env # then edit in real values (§4)
docker compose -f deploy/docker-compose.yml config   # renders + validates; fails if .env missing
docker compose -f deploy/docker-compose.yml up -d --build
docker compose -f deploy/docker-compose.yml ps       # expect (healthy) after ~10-30s
curl http://127.0.0.1:8787/health
curl http://127.0.0.1:8787/ready -H 'authorization: Bearer <device-token>'
```

Notes: quota state persists in the `lensmate-broker-data` volume across
rebuilds; container runs non-root, read-only rootfs, all capabilities
dropped, logs rotated 10 MB × 5. `docker compose down` without `-v` keeps
the volume; `down -v` **destroys quota/spend accounting** — never use it
outside a deliberate reset.

### 5b. systemd (alternative)

Follow the install block at the top of
[`../deploy/lensmate-broker.service`](../deploy/lensmate-broker.service):
code in `/opt/lensmate-broker/`, env in `/etc/lensmate-broker/broker.env`
(mode 600), `StateDirectory` owns `/var/lib/lensmate-broker` quota state,
hardened sandbox (`DynamicUser`, `ProtectSystem=strict`, …).

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now lensmate-broker
systemctl status lensmate-broker
curl http://127.0.0.1:8787/health
journalctl -u lensmate-broker -n 50   # structured JSON logs
```

Pick **one** path. Running both against the same data dir/port is not
supported (single-process design; quota state has one writer).

## 6. TLS reverse proxy: Caddy vs nginx + certbot

Either is supported; both cap request bodies at 8 MiB (matching
`BROKER_MAX_BODY_BYTES`) and allow 75 s for provider calls. Pick one:

| | Caddy (default choice) | nginx + certbot |
| --- | --- | --- |
| Certificates | Automatic issuance + renewal (Let's Encrypt), zero cron | certbot + its systemd timer; you own renewal failures |
| Config | [`../deploy/Caddyfile`](../deploy/Caddyfile), replace domain | [`../deploy/nginx.conf.example`](../deploy/nginx.conf.example), replace domain + cert paths |
| HTTP→HTTPS | Automatic redirect | Explicit port-80 server block in the example |
| Failure modes | Needs 80+443 reachable and DNS correct at first start; retries with backoff | Certbot plugin edits your config (`--nginx`) or needs webroot/DNS-01; renewal silently breaks if port 80 gets blocked |
| Choose when | New deployment, no existing nginx | Host already runs nginx for other sites |

### 6a. Caddy

```bash
# install Caddy from its official apt repo (caddyserver.com/docs/install)
sudo cp broker/deploy/Caddyfile /etc/caddy/Caddyfile  # after replacing broker.example.com
sudo caddy validate --config /etc/caddy/Caddyfile
sudo systemctl reload caddy   # or: sudo systemctl enable --now caddy
journalctl -u caddy -f        # watch certificate issuance on first start
```

- Prerequisites before first start: DNS (§2) resolving to this host and
  80/443 open (§3). Caddy obtains the cert via ACME HTTP-01/TLS-ALPN-01
  automatically and renews it without operator action; certs/state live in
  `/var/lib/caddy` — back that up or accept re-issuance on rebuild
  (Let's Encrypt rate limits apply).
- Optional but recommended: add a global options block with an ACME email
  (`{ email you@<domain> }`) so expiry/problem notices reach a human.
- Access log goes to `/var/log/caddy/lensmate-broker.log` (rotated by
  Caddy per the Caddyfile). The directory must exist and be writable by
  the `caddy` user; the packaged install creates it.
- To rehearse without burning rate limits, temporarily point `acme_ca` at
  Let's Encrypt staging, verify, then remove it and reload.

### 6b. nginx + certbot

```bash
sudo apt install nginx certbot python3-certbot-nginx
sudo mkdir -p /var/www/certbot
# install the example as a site, replacing broker.example.com everywhere
sudo cp broker/deploy/nginx.conf.example /etc/nginx/sites-available/lensmate-broker
sudo ln -s /etc/nginx/sites-available/lensmate-broker /etc/nginx/sites-enabled/
```

Then obtain the certificate one of two ways:

1. **certbot --nginx** (simplest): `sudo certbot --nginx -d broker.<domain>`.
   It edits the site config to add cert paths/redirects. Afterwards diff
   the result against the example — keep the body-size cap, timeouts and
   security headers; certbot does not know about them.
2. **certbot certonly --webroot** (config stays exactly as reviewed):
   `sudo certbot certonly --webroot -w /var/www/certbot -d broker.<domain>`.
   The example's port-80 block already serves
   `/.well-known/acme-challenge/` from that root without redirecting it,
   which is what HTTP-01 renewal needs. (First issuance needs the port-80
   block live before the 443 block can pass `nginx -t` — comment the 443
   block out for the first run, or use a temporary self-signed cert, then
   restore it.)

```bash
sudo nginx -t && sudo systemctl reload nginx
sudo certbot renew --dry-run          # proves renewal works before it matters
systemctl status certbot.timer        # packaged renewal timer must be active
```

Renewal reloads nginx via certbot's deploy hook only if configured
(`--deploy-hook "systemctl reload nginx"` or the packaged hook); verify
with the dry-run output, otherwise nginx keeps serving the old cert until
restarted.

### 6c. TLS expectations (both proxies)

- TLS 1.2+ only (nginx example pins `TLSv1.2 TLSv1.3`; Caddy defaults are
  at least that strict).
- HSTS is set by both configs (`max-age=31536000; includeSubDomains`, no
  preload). Only ship it once HTTPS is confirmed working — HSTS makes
  browsers refuse plain HTTP for the hostname for a year. It does not
  affect the phone API client, but it affects any browser hitting the
  hostname.
- The phone companion must use the `https://broker.<domain>` base URL and
  validate certificates normally. No pinning is configured anywhere; do
  not add `rejectUnauthorized: false`-style workarounds on the client to
  "fix" a cert problem — fix the cert.

## 7. Quota backup and restore (deployment view)

Full procedures, scheduling examples and the restore drill:
[`operations.md`](operations.md#backup-and-restore). Deployment-time
requirements:

- Set up the scheduled backup (daily, off-VPS copy, 14-day retention)
  **before** real traffic, not after the first incident. Losing
  `quota-state.json` resets daily counts and monthly spend accounting; the
  provider-side key limit is the only backstop.
- Backup while running is safe (atomic snapshot, checksummed,
  [`../scripts/backup-quota.mjs`](../scripts/backup-quota.mjs)).
- Restore requires the broker **stopped** and ownership fixed afterwards
  (Docker `node` uid 1000 / systemd dynamic user), then `/ready` +
  `/v1/usage` verification. The script cannot detect a running broker.
- The backup contains token ids/counts/amounts only — no secrets — but
  treat it as operational data and keep the off-VPS copy somewhere private.
- Also back up, separately and securely: the env file (§4), the proxy
  config, and for Caddy `/var/lib/caddy`. A rebuild needs all of them.

## 8. Upgrade and rollback

Before upgrading, every time:

1. Quota backup + `--verify-only` it (operations.md).
2. Record the current commit (`git rev-parse HEAD`) and, on the Docker
   path, tag the running image:
   `docker tag lensmate-broker lensmate-broker:prev-$(date +%F)`.
3. Copy the env file aside securely if the upgrade changes config.

Upgrade: pull `develop`, rebuild/redeploy (§5), run the §9 checklist
including one real ask and `/v1/usage` continuity.

Rollback: redeploy the previous commit (systemd: restore previous
`/opt/lensmate-broker` code; Docker: point compose at the `prev-` image
tag or rebuild from the previous commit), restart, re-run §9. Caveats:

- Quota state format is versioned (`version: 1`); a broker that does not
  recognise the state refuses to start rather than guessing. If a future
  upgrade changes the format, rollback must also restore the pre-upgrade
  quota backup with the matching tool version. Never hand-edit
  `quota-state.json` to force compatibility.
- Rolling back code does not roll back spend already settled at the
  provider, token revocations, or env changes — re-check
  `LENSMATE_REVOKED_TOKEN_IDS` and the provider key state after rollback.
- TLS/proxy config rolls back independently; a broker rollback never needs
  a certificate change.

## 9. Verification checklist

Run after first deployment, every upgrade/rollback, and after any proxy or
firewall change. All boxes must pass; "mostly works" is a failed deploy.

Broker (on the VPS, bypassing TLS):

- [ ] `curl http://127.0.0.1:8787/health` → 200 `{"ok":true,...}`
- [ ] `curl http://127.0.0.1:8787/ready -H 'authorization: Bearer <token>'`
      → 200, all checks true
- [ ] `curl http://127.0.0.1:8787/v1/usage -H 'authorization: Bearer <token>'`
      → sane daily/month figures, `reservedUsd` back to 0 between asks
- [ ] Wrong/absent token → 401 `unauthorised`
- [ ] Startup log shows `"production":true`, `"durableQuota":true`, real
      model (not `mock`), expected `activeTokenIds`
- [ ] Docker: `docker compose ps` shows `(healthy)`; systemd:
      `systemctl status` active, `NRestarts` stable

TLS / proxy (from outside the VPS):

- [ ] `curl https://broker.<domain>/health` → 200, valid cert, no warnings
- [ ] `curl -I http://broker.<domain>/health` → 301/308 to `https://`
- [ ] Cert expiry > 14 days:
      `echo | openssl s_client -connect broker.<domain>:443 -servername broker.<domain> 2>/dev/null | openssl x509 -noout -dates`
- [ ] Security headers present on the HTTPS response (HSTS, `nosniff`,
      frame deny, `no-referrer`)
- [ ] `curl -m 5 http://<vps-ip>:8787/health` → connection fails (8787 not
      public). Also confirm no other unexpected listening ports:
      `ss -ltnp` on the VPS
- [ ] One real `POST /v1/ask` through HTTPS with a deliberate test photo →
      200, `stored:false`, plausible `usage.costUsd`; one
      `POST /v1/claim-check` → 200 with verdict + citations
- [ ] Proxy and broker logs contain no token, provider key, question or
      image data for those requests

Operations:

- [ ] Scheduled quota backup exists, is < 25 h old, `--verify-only` passes,
      and one copy is off the VPS
- [ ] Cert renewal proven: Caddy journal shows successful issuance/renewal,
      or `certbot renew --dry-run` passes and `certbot.timer` is active
- [ ] Firewall (§3) active at panel + host; SSH key-only
- [ ] Phone companion pointed at `https://broker.<domain>` with its device
      token; an end-to-end ask from the phone succeeds

## 10. Dry-run record (local, 2026-12-18)

What was actually verified locally, without a server, Docker, or real
secrets — and what was not. Do not read this as "deployment tested".

Verified:

- `node broker/scripts/validate-deployment.mjs` (zero-dependency, also run
  by `broker/src/deployment.test.mjs` under `npm run check`): 225 static
  checks over Dockerfile/Compose/systemd/Caddy/nginx/`.dockerignore`/
  `.env.example` cross-checked against `src/config.mjs` env names/defaults
  and `src/app.mjs` routes — referenced files exist, ports/env names/body
  caps/timeouts agree across artifacts, no secret values committed,
  `.dockerignore` excludes env/key material, healthcheck probes
  unauthenticated `/health`. Only warnings: placeholder domain/origin.
  Mutation tests prove the validator rejects a public port publish, a
  committed-looking key, a missing `.env` dockerignore rule, an
  authenticated healthcheck route, env-name typos, proxy drift and more.
- `deploy/docker-compose.yml` parses as YAML; localhost-only port mapping,
  read-only rootfs, `cap_drop: ALL`, `no-new-privileges`, log rotation and
  env overrides asserted programmatically.
- Dockerfile/compose/Caddyfile/nginx/systemd unit reviewed statically
  against `src/config.mjs` (env names, ports, body-size and timeout values
  cross-checked). `systemd-analyze verify` reported no problem with the
  unit (only unrelated host timer warnings). All broker JS passes
  `node --check`.
- Broker run locally in mock mode (Node 24, dummy token, temp data dir, no
  external calls): `GET /health` 200, `GET /ready` 200 all checks true,
  `POST /v1/ask` 200 (mock answer, `stored:false`, `costUsd:0`),
  `POST /v1/claim-check` 200 (`verdict:"uncertain"` + citations echo),
  `GET /v1/usage` 200 (dailyUsed 2 after the two calls), no-token request
  401. Quota state file written mode `0600`.
- Backup → `--verify-only` → restore into a scratch dir round-trip passed
  with matching checksum and figures.
- Production guard: `BROKER_ENV=production` with mock mode + dummy token
  refuses to start (exit 1) listing every problem.

Not verified (needs the real host/tooling):

- `docker build` / `docker compose up` — no Docker or Podman on the
  dry-run machine; image build, healthcheck, volume ownership and
  container networking are unproven.
- `caddy validate` / `nginx -t` — neither binary available locally; proxy
  configs are reviewed, not machine-validated.
- Real TLS issuance/renewal (Let's Encrypt), DNS, firewall behaviour, and
  the systemd unit running under a real systemd with `DynamicUser`.
- Any live provider call from a deployed broker (mock mode only here).

Defects found in this dry-run and fixed: missing `broker/.dockerignore`
(real `.env` would enter the build context), Dockerfile healthcheck
ignoring `BROKER_PORT`, Caddy `max_size 8MB` (8,000,000 bytes) not matching
the broker's 8 MiB cap, nginx example missing IPv6 listens and an ACME
challenge location (webroot renewal would have been redirected and
failed), systemd `RestrictAddressFamilies` missing `AF_UNIX` (DNS via
local resolver socket), and operations.md claiming backup scripts were
not in the Docker image (they are; Dockerfile copies `scripts/`).
Follow-up static validation (same date) also fixed: `.dockerignore`
`*.pem`/`*.key`/`*.log` matching the context root only (a key under `src/`
would have been COPYed into the image; nested `**/` patterns and
`credentials*.json`/`secrets*.json` added, tests and the host-side
validator excluded from the image), and the Compose header comment giving
a `cp ../.env.example` path inconsistent with its own
`docker compose -f deploy/...` working directory.
