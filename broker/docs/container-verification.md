# Broker container verification — proven without Docker, and the exact host steps left

Audit gap 6 ([`../../docs/internal-audit-2026-12-18.md`](../../docs/internal-audit-2026-12-18.md)):
the broker image has never been built, because this dev host has no
Docker. This doc records what is now proven without Docker, what is
still **not** proven, and the exact remaining steps on a real host.
Deployment procedure itself: [`deployment-tls.md`](deployment-tls.md);
day-2 operations: [`operations.md`](operations.md).

## Proven without Docker (run anytime, no daemon needed)

```bash
node broker/scripts/validate-deployment.mjs   # static cross-consistency
node broker/scripts/verify-container.mjs      # layout + runtime simulation
node --test broker/src/deployment.test.mjs broker/src/container.test.mjs
```

`validate-deployment.mjs` (247 checks at last run) cross-checks
Dockerfile, Compose, systemd unit, Caddyfile, nginx example,
`.dockerignore` and `.env.example` against the code: env contract,
localhost-only port publish, non-root `USER node`, read-only rootfs,
`cap_drop: [ALL]`, `no-new-privileges`, tmpfs, `pids_limit`, volume
and healthcheck shape — plus image hygiene: no `ADD`, no `ARG`, no
secret-named `ENV`/`ARG` in any form, no `RUN` beyond creating
`/data`, no `ENTRYPOINT` wrapper, `COPY` limited to `src/` and
`scripts/`, and no privileged/cap-add/host-network escape in Compose.
Every one of those has a mutation test that must fail.

`verify-container.mjs` (24 checks at last run) goes further and
simulates the container with host Node:

1. **Image layout.** Applies `.dockerignore` to the build context
   and the Dockerfile `COPY` instructions into a temp `/app`
   (10 files: runtime `src/` + quota backup/restore scripts), then
   scans that tree: no `.env`/key/credential/test/host-only files,
   no secret-shaped literals. This is the no-secret-in-image proof
   available before an image exists.
2. **Entrypoint + env.** Spawns the exact Dockerfile `CMD`
   (`node src/server.mjs`) from the simulated `/app`, made read-only
   to mirror the Compose rootfs, with production env shaped like the
   Compose `env_file` + `environment` (synthetic random device token
   and provider key generated at runtime, never committed or
   printed; provider URL is a non-routable example host and is never
   called). Asserts `/health` unauthenticated 200, `/ready` 401
   anonymous / 200 authenticated with quota store writable, quota
   state persisted in the data dir, listening log reports production
   + durable quota, and neither secret appears in logs.
3. **Healthcheck.** Runs the exact Dockerfile `HEALTHCHECK` command
   (`node -e "fetch(.../health...)"` honouring `BROKER_PORT`):
   exit 0 while up, exit 1 after stop.
4. **Lifecycle.** `SIGTERM` (what Docker/Compose sends) exits 0
   gracefully; the read-only app tree is byte-identical afterwards
   (no writes outside data/tmp); restart against the same data dir
   serves `/ready` (volume-persistence shape); a placeholder device
   token in production fails fast with exit 1 and never serves.

Honest limits of the simulation: the host process runs as the host
user (root in the dev VM, so read-only chmod is advisory — the tree
comparison is the evidence), binds loopback directly instead of
`0.0.0.0` + localhost publish, and enforces none of the Compose
runtime restrictions. Those are runtime properties; only Docker can
prove them.

## NOT verified until a Docker host runs it

- `docker build` succeeds and `node:24-bookworm-slim` resolves.
- Container actually runs as `USER node`; the named volume at
  `/data` is writable by that user on first start and after restore.
- Compose restrictions are enforced by the runtime: `read_only`
  rootfs, tmpfs `/tmp`, `cap_drop: [ALL]`, `no-new-privileges`,
  `pids_limit: 128`, log rotation.
- The published port answers on host `127.0.0.1:8787` and is
  unreachable from outside (Docker bypasses ufw for published ports;
  the localhost bind is the protection).
- Docker health status transitions `starting → healthy`, and
  `restart: unless-stopped` recovers the broker after a host reboot.
- Reverse-proxy TLS issuance/renewal and HTTPS end to end.
- Image history/layers contain no secrets (`docker history`,
  `docker inspect`, and a filesystem listing of the built image).

## Exact remaining host steps (first Docker deployment)

Prerequisites and secrets placement: [`deployment-tls.md`](deployment-tls.md)
§1–§4 (VPS, DNS, firewall, real `.env` on the server only,
`chmod 600`). Host/domain/secrets are the owner's spending decision;
nothing below runs until those exist. From the repo checkout on the
server, in `broker/`:

```bash
# 0. Re-run the no-Docker proof on the exact checkout being deployed.
node scripts/validate-deployment.mjs
node scripts/verify-container.mjs

# 1. Compose file parses and resolves as intended (env_file, ports,
#    volumes, read_only, cap_drop). Eyeball the resolved output:
#    port must be 127.0.0.1:8787:8787, no privileged/cap_add.
docker compose -f deploy/docker-compose.yml config

# 2. Build. Record the image id/size in the deployment notes.
docker compose -f deploy/docker-compose.yml build
docker images lensmate-broker

# 3. No-secret-in-image on the REAL image (the simulation proved the
#    layout; this proves the artifact): history must show no secret
#    ENV/ARG, and the filesystem must hold only /app/src + /app/scripts.
docker history --no-trunc lensmate-broker
docker run --rm --entrypoint /bin/sh lensmate-broker -c 'ls -la /app /app/src /app/scripts; id'

# 4. Start and watch health transition to healthy.
docker compose -f deploy/docker-compose.yml up -d
docker compose -f deploy/docker-compose.yml ps        # STATUS: (healthy)
docker inspect -f '{{.State.Health.Status}} {{.Config.User}} {{.HostConfig.ReadonlyRootfs}}' lensmate-broker
docker logs lensmate-broker --tail 20                  # listening, production:true

# 5. Local probes: health open, ready authenticated, data volume owned
#    by the node user and quota state present.
curl -fsS http://127.0.0.1:8787/health
curl -fsS -H "Authorization: Bearer <device-token>" http://127.0.0.1:8787/ready
docker exec lensmate-broker ls -la /data
docker volume inspect lensmate-broker-data

# 6. Outside-in check from a DIFFERENT machine: must fail to connect.
curl -m 5 http://<vps-ip>:8787/health                  # expect: connection refused/timeout

# 7. Restart persistence: quota state survives, health returns.
docker compose -f deploy/docker-compose.yml restart
docker compose -f deploy/docker-compose.yml ps        # (healthy) again

# 8. Reverse proxy + TLS per deployment-tls.md §6, then its §9
#    verification checklist end to end over HTTPS.
```

If any step fails, stop and fix forward from the logs
(`docker logs lensmate-broker`); do not loosen `read_only`,
`cap_drop`, the localhost publish, or `USER` to make it pass — those
are the invariants the static validator and simulation exist to
protect, and a failure there is a real deployment bug (most likely
volume ownership on first start), not a reason to run as root.

After the first successful run, record here: date, host, Docker and
Compose versions, image id/size, health transition time, and the
outside-in check result — that record is what closes audit gap 6.
Until then the gap stays open and this doc must not be quoted as
"container verified".
