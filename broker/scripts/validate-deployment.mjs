#!/usr/bin/env node
// Static (dry-run) validation of the broker deployment artifacts:
// Dockerfile, docker-compose.yml, systemd unit, Caddyfile, nginx example,
// .dockerignore and .env.example, cross-checked against src/config.mjs
// (env names/defaults) and src/app.mjs (routes).
//
//   node broker/scripts/validate-deployment.mjs [--root <broker-dir>]
//
// Zero dependencies and no Docker required. This is a consistency check,
// NOT a deployment proof: it cannot verify that the image builds, the
// container starts, the healthcheck passes, volumes get the right
// ownership, or TLS issuance works. Those need a real Docker host / VPS
// (`docker compose config`, `docker build`, `caddy validate`, `nginx -t`,
// `systemd-analyze verify` on the target). Exit 0 = no errors (warnings
// allowed), 1 = at least one error, 2 = usage error.
//
// The parsers below are deliberately small line/regex parsers for these
// specific artifacts, not general YAML/systemd/Caddy/nginx parsers.

import { existsSync, readFileSync, readdirSync } from "node:fs";
import { dirname, join, normalize, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const SECRET_PATTERNS = [
  { name: "OpenRouter-style key", pattern: /sk-or-v1-[A-Za-z0-9]{16,}/ },
  { name: "OpenAI-style key", pattern: /sk-(?!or-)[A-Za-z0-9]{32,}/ },
  { name: "GitHub token", pattern: /gh[pousr]_[A-Za-z0-9]{30,}/ },
  { name: "AWS access key", pattern: /AKIA[0-9A-Z]{16}/ },
  { name: "private key block", pattern: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/ },
  { name: "bearer token literal", pattern: /Bearer [A-Za-z0-9._-]{32,}/ },
];

// Same placeholder notion as src/config.mjs production validation.
const PLACEHOLDER_PATTERN =
  /(replace|placeholder|example|changeme|change-me|your[-_]|dev-token|test-token|dummy|sample|<[^>]+>)/i;
// AI_PROVIDER_MAX_TOKENS is a count, not a credential; numeric values are
// never secrets, so isPlaceholderSecret callers also skip pure numbers.
const SECRET_NAME_PATTERN = /(API_KEY|_TOKEN$|_TOKENS$|SECRET|PASSWORD|CREDENTIAL)/;
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"]);

export function validateDeployment(brokerRoot) {
  const errors = [];
  const warnings = [];
  let passed = 0;
  const check = (condition, message) => {
    if (condition) passed += 1;
    else errors.push(message);
    return Boolean(condition);
  };
  const warn = (condition, message) => {
    if (!condition) warnings.push(message);
  };

  const read = (relative) => {
    const path = join(brokerRoot, relative);
    if (!existsSync(path)) {
      errors.push(`${relative}: referenced file is missing`);
      return "";
    }
    return readFileSync(path, "utf8");
  };

  const dockerfile = read("deploy/Dockerfile");
  const compose = read("deploy/docker-compose.yml");
  const unit = read("deploy/lensmate-broker.service");
  const caddyfile = read("deploy/Caddyfile");
  const nginx = read("deploy/nginx.conf.example");
  const dockerignore = read(".dockerignore");
  const envExample = read(".env.example");
  const configSource = read("src/config.mjs");
  const appSource = read("src/app.mjs");
  read("src/server.mjs");
  read("scripts/backup-quota.mjs");
  read("scripts/restore-quota.mjs");
  if (errors.length > 0) return { errors, warnings, passed };

  // ---------------------------------------------------------- env contract
  // Env names the code actually reads (src/ + scripts/, tests excluded).
  // NODE_ENV is read via the config production check; PATH/HOME/TMPDIR
  // are process basics the host-side verifier passes through to its
  // simulated container, not broker configuration to document.
  const knownEnv = new Set(["NODE_ENV", "PATH", "HOME", "TMPDIR"]);
  for (const dir of ["src", "scripts"]) {
    for (const file of readdirSync(join(brokerRoot, dir))) {
      if (!file.endsWith(".mjs") || file.endsWith(".test.mjs")) continue;
      const source = readFileSync(join(brokerRoot, dir, file), "utf8");
      for (const match of source.matchAll(/\benv\.([A-Z][A-Z0-9_]*)/g)) knownEnv.add(match[1]);
      for (const match of source.matchAll(/\benv\[\s*["']([A-Z][A-Z0-9_]*)["']\s*\]/g)) knownEnv.add(match[1]);
    }
  }

  const exampleEnv = parseEnvFile(envExample); // active + commented entries
  for (const name of exampleEnv.duplicates ?? []) {
    errors.push(`.env.example: ${name} is set more than once; keep one active entry`);
  }
  for (const name of knownEnv) {
    if (["NODE_ENV", "PATH", "HOME", "TMPDIR"].includes(name)) continue;
    check(exampleEnv.has(name), `.env.example: ${name} is read by the code but not documented`);
  }
  for (const name of exampleEnv.keys()) {
    check(knownEnv.has(name), `.env.example: ${name} is documented but never read by the code`);
  }

  const port = exampleEnv.get("BROKER_PORT")?.value;
  check(/^\d+$/.test(port ?? ""), ".env.example: BROKER_PORT must be a fixed numeric port");
  const bodyBytes = Number(exampleEnv.get("BROKER_MAX_BODY_BYTES")?.value);
  const providerTimeoutSec = Number(exampleEnv.get("AI_PROVIDER_TIMEOUT_MS")?.value) / 1000;

  // Config defaults must agree with the documented example values.
  const defaultBody = evalProduct(configSource.match(/maxBodyBytes:[^?]*\?\?\s*([\d\s*]+)/)?.[1]);
  check(defaultBody === bodyBytes,
    `src/config.mjs: BROKER_MAX_BODY_BYTES default (${defaultBody}) != .env.example (${bodyBytes})`);
  const defaultModel = configSource.match(/DEFAULT_MODEL\s*=\s*"([^"]+)"/)?.[1];
  check(exampleEnv.get("AI_PROVIDER_MODEL")?.value === defaultModel,
    `.env.example: AI_PROVIDER_MODEL must match DEFAULT_MODEL (${defaultModel}) in src/config.mjs`);
  const allowedModels = (exampleEnv.get("AI_ALLOWED_MODELS")?.value ?? "").split(",").map((s) => s.trim());
  check(allowedModels.includes(defaultModel),
    ".env.example: AI_ALLOWED_MODELS must include AI_PROVIDER_MODEL or production startup fails");
  warn(!(exampleEnv.get("BROKER_ALLOWED_ORIGINS")?.value ?? "").includes("example."),
    ".env.example: BROKER_ALLOWED_ORIGINS is still the example origin; set the real PWA origin on the server");

  // --------------------------------------------------------------- secrets
  const artifacts = {
    "deploy/Dockerfile": dockerfile,
    "deploy/docker-compose.yml": compose,
    "deploy/lensmate-broker.service": unit,
    "deploy/Caddyfile": caddyfile,
    "deploy/nginx.conf.example": nginx,
    ".env.example": envExample,
  };
  for (const [name, content] of Object.entries(artifacts)) {
    for (const { name: kind, pattern } of SECRET_PATTERNS) {
      check(!pattern.test(content), `${name}: possible ${kind} committed`);
    }
  }
  for (const [name, entry] of exampleEnv) {
    if (SECRET_NAME_PATTERN.test(name) && entry.active) {
      check(isPlaceholderSecret(entry.value),
        `.env.example: ${name} must hold a placeholder, never a real value`);
    }
  }
  warn(!existsSync(join(brokerRoot, ".env")),
    "broker/.env exists in this checkout; expected on the server only, never commit it");

  // ------------------------------------------------------------ Dockerfile
  const fromMatch = dockerfile.match(/^FROM\s+node:(\d+)/m);
  check(Boolean(fromMatch), "deploy/Dockerfile: base image must pin a Node major (node:<major>)");
  const dockerEnv = parseDockerEnv(dockerfile);
  checkEnvNames("deploy/Dockerfile", dockerEnv, knownEnv, check);
  check(dockerEnv.get("BROKER_PORT") === port,
    `deploy/Dockerfile: ENV BROKER_PORT (${dockerEnv.get("BROKER_PORT")}) != .env.example (${port})`);
  check(dockerEnv.get("BROKER_HOST") === "0.0.0.0",
    "deploy/Dockerfile: container must bind 0.0.0.0 internally; the localhost port publish is the protection");
  check(dockerEnv.get("BROKER_ENV") === "production",
    "deploy/Dockerfile: ENV BROKER_ENV must be production");
  const dataDir = dockerEnv.get("BROKER_DATA_DIR");
  check(exampleEnv.get("BROKER_DATA_DIR")?.value === dataDir,
    `.env.example: BROKER_DATA_DIR must match the Docker data dir (${dataDir}); systemd overrides it in the unit`);
  const expose = dockerfile.match(/^EXPOSE\s+(\d+)/m)?.[1];
  check(expose === port, `deploy/Dockerfile: EXPOSE (${expose}) != BROKER_PORT (${port})`);
  const user = dockerfile.match(/^USER\s+(\S+)/m)?.[1];
  check(Boolean(user) && user !== "root" && user !== "0",
    "deploy/Dockerfile: must run as a non-root USER");
  check(new RegExp(`^VOLUME\\s+\\["${escapeRegExp(dataDir ?? "")}"\\]`, "m").test(dockerfile),
    `deploy/Dockerfile: VOLUME must cover BROKER_DATA_DIR (${dataDir}) so quota state survives rebuilds`);

  const copySources = [...dockerfile.matchAll(/^COPY\s+(\S+)\s+(\S+)/gm)]
    .map((m) => ({ source: m[1], dest: m[2] }));
  check(copySources.length > 0, "deploy/Dockerfile: no COPY instructions found");
  for (const { source } of copySources) {
    check(source !== "." && source !== "./",
      "deploy/Dockerfile: COPY of the whole context would risk baking .env into the image; copy named dirs only");
    check(existsSync(join(brokerRoot, source)),
      `deploy/Dockerfile: COPY source "${source}" does not exist in the build context (broker/)`);
  }
  const cmdTarget = dockerfile.match(/^CMD\s+\["node",\s*"([^"]+)"\]/m)?.[1];
  check(Boolean(cmdTarget) && existsSync(join(brokerRoot, cmdTarget ?? "")),
    `deploy/Dockerfile: CMD target "${cmdTarget}" does not exist in the build context`);

  // Health endpoint: must be a real route, and the unauthenticated one.
  const routes = [...appSource.matchAll(/"(\/[a-z0-9/-]+)":\s*\[/g)].map((m) => m[1]);
  const healthPath = dockerfile.match(/HEALTHCHECK[\s\S]*?\+\s*'(\/[^']+)'/)?.[1]
    ?? dockerfile.match(/HEALTHCHECK[\s\S]*?(\/health[a-z-]*)/)?.[1];
  check(routes.includes(healthPath),
    `deploy/Dockerfile: HEALTHCHECK path "${healthPath}" is not a route in src/app.mjs (${routes.join(", ")})`);
  check(healthPath === "/health",
    "deploy/Dockerfile: HEALTHCHECK must probe unauthenticated /health, not an authenticated route");
  check(dockerfile.includes("process.env.BROKER_PORT"),
    "deploy/Dockerfile: HEALTHCHECK must honour BROKER_PORT instead of hard-coding the port");

  // Image hygiene: this image is dependency-free Node plus two COPYed
  // dirs. Anything beyond that is a secret-leak or supply-chain risk
  // that must be reviewed, not slipped in: no ADD (can fetch URLs /
  // unpack archives), no ARG (build args end up in image history),
  // no secret-named ENV/ARG in any form (the space form
  // `ENV NAME value` evades the NAME=value parser above), and the
  // only RUN is creating the data volume dir owned by the runtime
  // user (no apt/curl/npm install in a dependency-free image).
  const dockerJoined = dockerfile.replace(/\\\n\s*/g, " ");
  check(!/^ADD\s/m.test(dockerJoined),
    "deploy/Dockerfile: ADD is forbidden (URL fetch/archive unpack); use COPY of named dirs");
  check(!/^ARG\s/m.test(dockerJoined),
    "deploy/Dockerfile: ARG is forbidden (build args leak into image history); config is runtime env only");
  check(!/^(?:ENV|ARG)\s+.*(?:API_KEY|_TOKENS?\b|SECRET|PASSWORD|CREDENTIAL)/m.test(dockerJoined),
    "deploy/Dockerfile: secret-named ENV/ARG must never be baked into the image; secrets arrive via env_file at runtime");
  const runLines = [...dockerJoined.matchAll(/^RUN\s+(.+)$/gm)].map((m) => m[1].trim());
  check(runLines.every((line) =>
    line === `mkdir -p ${dataDir} && chown ${user}:${user} ${dataDir}`),
    `deploy/Dockerfile: only RUN allowed is "mkdir -p ${dataDir} && chown ${user}:${user} ${dataDir}", found: ${runLines.join(" | ") || "(none)"}`);
  check(user === "node",
    "deploy/Dockerfile: USER must be the base image's node user (owns /data via the RUN chown)");
  check(/^WORKDIR\s+\/app\s*$/m.test(dockerJoined),
    "deploy/Dockerfile: WORKDIR must be /app (CMD and COPY dests are relative to it)");
  check(cmdTarget === "src/server.mjs",
    "deploy/Dockerfile: CMD must exec node src/server.mjs directly so SIGTERM reaches Node as PID 1");
  check(!/^ENTRYPOINT\s/m.test(dockerJoined),
    "deploy/Dockerfile: ENTRYPOINT wrapper is forbidden (shell wrapper would swallow SIGTERM); CMD is the entrypoint");
  for (const flag of ["--interval=", "--timeout=", "--retries="]) {
    check(new RegExp(`^HEALTHCHECK[^\\n]*${flag}`, "m").test(dockerJoined),
      `deploy/Dockerfile: HEALTHCHECK must set ${flag} explicitly`);
  }
  for (const { source } of copySources) {
    check(["src", "scripts"].includes(source),
      `deploy/Dockerfile: COPY source "${source}" is not src/ or scripts/; widening the image contents needs review (secret-in-image risk)`);
  }

  // Every runtime file reachable from the entry points must exist and must
  // not be dockerignored out of the image.
  const ignorePatterns = parseDockerignore(dockerignore);
  const reachable = reachableModules(brokerRoot,
    ["src/server.mjs", "scripts/backup-quota.mjs", "scripts/restore-quota.mjs"], errors);
  for (const file of reachable) {
    check(!isIgnored(ignorePatterns, file),
      `.dockerignore: ${file} is needed at runtime but excluded from the image`);
    check(copySources.some(({ source }) => file === source || file.startsWith(`${source}/`)),
      `deploy/Dockerfile: ${file} is needed at runtime but no COPY covers it`);
  }

  // ------------------------------------------------------------ .dockerignore
  for (const probe of [".env", ".env.local", "data/quota-state.json", "src/debug.pem",
    "src/debug.key", "credentials.json", "secrets.json",
    "scripts/validate-deployment.mjs", "scripts/verify-container.mjs",
    "src/server.test.mjs"]) {
    check(isIgnored(ignorePatterns, probe),
      `.dockerignore: ${probe} must be excluded from the build context`);
  }
  for (const probe of [".env.example", "src/server.mjs", "scripts/backup-quota.mjs"]) {
    check(!isIgnored(ignorePatterns, probe),
      `.dockerignore: ${probe} must stay in the build context`);
  }

  // --------------------------------------------------------------- Compose
  const composeEnv = parseComposeEnvironment(compose);
  checkEnvNames("deploy/docker-compose.yml", composeEnv, knownEnv, check);
  check(composeEnv.get("BROKER_PORT") === port,
    `deploy/docker-compose.yml: BROKER_PORT (${composeEnv.get("BROKER_PORT")}) != .env.example (${port})`);
  check(composeEnv.get("BROKER_HOST") === "0.0.0.0",
    "deploy/docker-compose.yml: container BROKER_HOST must be 0.0.0.0 (localhost publish protects it)");
  check(composeEnv.get("BROKER_DATA_DIR") === dataDir,
    `deploy/docker-compose.yml: BROKER_DATA_DIR must match the Dockerfile (${dataDir})`);
  check(composeEnv.get("BROKER_ENV") === "production",
    "deploy/docker-compose.yml: BROKER_ENV must be production");

  const buildContext = compose.match(/^\s+context:\s*(\S+)/m)?.[1];
  const buildDockerfile = compose.match(/^\s+dockerfile:\s*(\S+)/m)?.[1];
  // Compose resolves relative paths from the compose file's directory.
  const contextDir = resolve(brokerRoot, "deploy", buildContext ?? ".");
  check(Boolean(buildContext) && existsSync(contextDir),
    `deploy/docker-compose.yml: build context "${buildContext}" does not resolve to an existing directory`);
  check(Boolean(buildDockerfile) && existsSync(join(contextDir, buildDockerfile ?? "")),
    `deploy/docker-compose.yml: dockerfile "${buildDockerfile}" not found under the build context`);
  check(normalize(contextDir) === normalize(resolve(brokerRoot)),
    "deploy/docker-compose.yml: build context must be broker/ so .dockerignore and COPY paths line up");
  const envFile = compose.match(/env_file:\s*\n\s+-\s*(\S+)/)?.[1];
  check(Boolean(envFile) && existsSync(join(brokerRoot, "deploy", envFile ?? "", "..", ".env.example")),
    `deploy/docker-compose.yml: env_file "${envFile}" must point at broker/.env (sibling of .env.example)`);

  const portMappings = [...compose.matchAll(/-\s*"([^"]*:\d+:\d+|\d+:\d+)"/g)].map((m) => m[1]);
  check(portMappings.length === 1,
    `deploy/docker-compose.yml: expected exactly one published port, found ${portMappings.length}`);
  for (const mapping of portMappings) {
    const parts = mapping.split(":");
    const hostIp = parts.length === 3 ? parts[0] : null;
    const [hostPort, containerPort] = parts.slice(-2);
    check(hostIp !== null && LOOPBACK_HOSTS.has(hostIp),
      `deploy/docker-compose.yml: port "${mapping}" must publish on localhost only (127.0.0.1:${port}:${port}); Docker bypasses ufw for published ports`);
    check(hostPort === port && containerPort === port,
      `deploy/docker-compose.yml: port mapping "${mapping}" must be ${port}:${port} to match BROKER_PORT and the proxy upstream`);
  }
  const volumeMount = compose.match(/-\s*([\w-]+):(\/\S+)/)?.[2];
  check(volumeMount === dataDir,
    `deploy/docker-compose.yml: data volume must mount at BROKER_DATA_DIR (${dataDir}), found ${volumeMount}`);
  check(/read_only:\s*true/.test(compose), "deploy/docker-compose.yml: read_only rootfs must stay on");
  check(/cap_drop:\s*\n\s+-\s*ALL/.test(compose), "deploy/docker-compose.yml: cap_drop ALL must stay on");
  check(compose.includes("no-new-privileges:true"),
    "deploy/docker-compose.yml: no-new-privileges must stay on");
  check(/restart:\s*(unless-stopped|always)/.test(compose),
    "deploy/docker-compose.yml: restart policy must be unless-stopped or always");
  check(/max-size:/.test(compose) && /max-file:/.test(compose),
    "deploy/docker-compose.yml: json-file log rotation (max-size/max-file) must stay configured");
  // Least privilege: read_only/cap_drop/no-new-privileges above are
  // meaningless if a later edit re-grants privilege around them.
  check(!/privileged:\s*true/.test(compose),
    "deploy/docker-compose.yml: privileged must never be true");
  check(!/cap_add:/.test(compose),
    "deploy/docker-compose.yml: cap_add must stay absent (cap_drop ALL is the posture)");
  check(!/network_mode:\s*"?host"?/.test(compose),
    "deploy/docker-compose.yml: network_mode host would bypass the localhost-only port publish");
  check(/tmpfs:\s*\n\s+-\s*\/tmp\s*$/m.test(compose),
    "deploy/docker-compose.yml: tmpfs /tmp must stay (read_only rootfs still needs a writable /tmp)");
  check(/pids_limit:\s*\d+/.test(compose),
    "deploy/docker-compose.yml: pids_limit must stay set (fork-bomb bound)");
  const composeUser = compose.match(/^\s+user:\s*"?([^"\n]+)"?\s*$/m)?.[1]?.trim();
  check(composeUser === undefined ||
      (composeUser !== "root" && composeUser !== "0" && !composeUser.startsWith("0:")),
    "deploy/docker-compose.yml: user override must stay non-root (Dockerfile USER node otherwise)");
  const composeHealth = compose.match(/healthcheck:[\s\S]*?(\/[a-z-]+)/)?.[1];
  check(composeHealth === undefined || composeHealth === "/health",
    "deploy/docker-compose.yml: healthcheck override must probe /health like the Dockerfile");

  // --------------------------------------------------------------- systemd
  const unitEnv = new Map([...unit.matchAll(/^Environment=([A-Z][A-Z0-9_]*)=(.*)$/gm)]
    .map((m) => [m[1], m[2].trim()]));
  checkEnvNames("deploy/lensmate-broker.service", unitEnv, knownEnv, check);
  check(unitEnv.get("BROKER_PORT") === port,
    `deploy/lensmate-broker.service: BROKER_PORT (${unitEnv.get("BROKER_PORT")}) != .env.example (${port})`);
  check(LOOPBACK_HOSTS.has(unitEnv.get("BROKER_HOST") ?? ""),
    "deploy/lensmate-broker.service: BROKER_HOST must be loopback; the proxy is the public entry");
  check(unitEnv.get("BROKER_ENV") === "production",
    "deploy/lensmate-broker.service: BROKER_ENV must be production");
  const stateDirectory = unit.match(/^StateDirectory=(\S+)/m)?.[1];
  check(unitEnv.get("BROKER_DATA_DIR") === `/var/lib/${stateDirectory}`,
    `deploy/lensmate-broker.service: BROKER_DATA_DIR (${unitEnv.get("BROKER_DATA_DIR")}) must be /var/lib/<StateDirectory> (${stateDirectory})`);
  check(/^EnvironmentFile=\/\S+/m.test(unit),
    "deploy/lensmate-broker.service: EnvironmentFile must be an absolute path outside the repo");
  const execStart = unit.match(/^ExecStart=\S*node\s+(\S+)/m)?.[1];
  check(Boolean(execStart) && execStart.endsWith("src/server.mjs"),
    `deploy/lensmate-broker.service: ExecStart must run src/server.mjs, found ${execStart}`);
  check(/^DynamicUser=yes/m.test(unit) || /^User=\S+/m.test(unit),
    "deploy/lensmate-broker.service: must run as DynamicUser or a named non-root User");
  for (const directive of ["NoNewPrivileges=yes", "ProtectSystem=strict", "PrivateTmp=yes",
    "KillSignal=SIGTERM", "WantedBy=multi-user.target"]) {
    check(unit.includes(directive),
      `deploy/lensmate-broker.service: hardening/lifecycle directive ${directive} is missing`);
  }
  check(/^Restart=(on-failure|always)/m.test(unit),
    "deploy/lensmate-broker.service: Restart must be on-failure or always");
  // Install comment must reference files that exist in the repo.
  for (const ref of unit.matchAll(/(?<![\w/-])broker\/([\w./-]+)/g)) {
    check(existsSync(join(brokerRoot, ref[1])),
      `deploy/lensmate-broker.service: install step references broker/${ref[1]} which does not exist`);
  }

  // ------------------------------------------------------- reverse proxies
  const caddyUpstream = caddyfile.match(/reverse_proxy\s+([\d.]+):(\d+)/);
  check(caddyUpstream?.[1] === "127.0.0.1" && caddyUpstream?.[2] === port,
    `deploy/Caddyfile: reverse_proxy upstream must be 127.0.0.1:${port}`);
  const caddyBody = parseSize(caddyfile.match(/max_size\s+(\S+)/)?.[1], "caddy");
  check(caddyBody === bodyBytes,
    `deploy/Caddyfile: request_body max_size (${caddyBody} bytes) must equal BROKER_MAX_BODY_BYTES (${bodyBytes}); plain MB is decimal in Caddy`);
  for (const directive of ["response_header_timeout", "read_timeout", "write_timeout"]) {
    const seconds = parseDuration(caddyfile.match(new RegExp(`${directive}\\s+(\\S+)`))?.[1]);
    check(seconds >= providerTimeoutSec + 15,
      `deploy/Caddyfile: ${directive} (${seconds}s) must exceed AI_PROVIDER_TIMEOUT_MS + 15s request grace (${providerTimeoutSec + 15}s)`);
  }
  checkProxyHeaders("deploy/Caddyfile", caddyfile, check);
  const caddyDomain = caddyfile.match(/^([a-z0-9.-]+\.[a-z]{2,})\s*\{/m)?.[1];
  warn(!caddyDomain?.includes("example."),
    `deploy/Caddyfile: site address ${caddyDomain} is a placeholder; replace with the real domain before deploy`);

  const nginxUpstream = nginx.match(/proxy_pass\s+http:\/\/([\d.]+):(\d+)/);
  check(nginxUpstream?.[1] === "127.0.0.1" && nginxUpstream?.[2] === port,
    `deploy/nginx.conf.example: proxy_pass upstream must be 127.0.0.1:${port}`);
  const nginxBody = parseSize(nginx.match(/client_max_body_size\s+(\S+);/)?.[1], "nginx");
  check(nginxBody === bodyBytes,
    `deploy/nginx.conf.example: client_max_body_size (${nginxBody} bytes) must equal BROKER_MAX_BODY_BYTES (${bodyBytes})`);
  for (const directive of ["proxy_read_timeout", "proxy_send_timeout"]) {
    const seconds = parseDuration(nginx.match(new RegExp(`${directive}\\s+(\\S+);`))?.[1]);
    check(seconds >= providerTimeoutSec + 15,
      `deploy/nginx.conf.example: ${directive} (${seconds}s) must exceed AI_PROVIDER_TIMEOUT_MS + 15s request grace (${providerTimeoutSec + 15}s)`);
  }
  checkProxyHeaders("deploy/nginx.conf.example", nginx, check);
  check(/listen\s+443\s+ssl/.test(nginx), "deploy/nginx.conf.example: must listen on 443 ssl");
  check(/return\s+301\s+https:\/\//.test(nginx),
    "deploy/nginx.conf.example: port 80 must redirect to HTTPS");
  const serverNames = [...nginx.matchAll(/server_name\s+([^;]+);/g)].map((m) => m[1].trim());
  const certPaths = [...nginx.matchAll(/ssl_certificate(?:_key)?\s+([^;]+);/g)].map((m) => m[1].trim());
  check(serverNames.length > 0 && serverNames.every((name) => name === serverNames[0]),
    "deploy/nginx.conf.example: server_name must be identical in the HTTP and HTTPS blocks");
  check(certPaths.length === 2 && certPaths.every((path) => path.includes(serverNames[0] ?? "")),
    "deploy/nginx.conf.example: certificate paths must match server_name (certbot layout)");
  warn(!serverNames[0]?.includes("example."),
    `deploy/nginx.conf.example: server_name ${serverNames[0]} is a placeholder; replace with the real domain before deploy`);

  // ------------------------------------------------------------ docs links
  for (const doc of ["README.md", "docs/deployment-tls.md", "docs/operations.md"]) {
    const content = read(doc);
    for (const link of content.matchAll(/\]\(([^)#\s]+)(?:#[^)]*)?\)/g)) {
      const target = link[1];
      if (/^(https?:|mailto:)/.test(target)) continue;
      check(existsSync(join(brokerRoot, dirname(doc), target)),
        `${doc}: link target "${target}" does not exist`);
    }
  }
  const readme = readFileSync(join(brokerRoot, "README.md"), "utf8");
  const readmeNode = readme.match(/Node\s+(\d+)/)?.[1];
  check(readmeNode === fromMatch?.[1],
    `broker/README.md: documented Node ${readmeNode} != Dockerfile node:${fromMatch?.[1]}`);

  // Root package.json engines, when validating inside the repo checkout.
  const packageJsonPath = join(brokerRoot, "..", "package.json");
  if (existsSync(packageJsonPath)) {
    try {
      const engines = JSON.parse(readFileSync(packageJsonPath, "utf8")).engines?.node ?? "";
      const minimum = Number(engines.match(/>=\s*(\d+)/)?.[1]);
      if (minimum) {
        check(Number(fromMatch?.[1]) >= minimum,
          `deploy/Dockerfile: node:${fromMatch?.[1]} does not satisfy package.json engines "${engines}"`);
      }
    } catch {
      warnings.push("package.json could not be parsed; engines check skipped");
    }
  }

  return { errors, warnings, passed };
}

// ------------------------------------------------------------------ helpers

function parseEnvFile(content) {
  const entries = new Map();
  const duplicates = [];
  for (const line of content.split("\n")) {
    const match = line.match(/^(#\s*)?([A-Z][A-Z0-9_]*)=(.*)$/);
    if (!match) continue;
    const [, comment, name, value] = match;
    const existing = entries.get(name);
    if (!comment && existing?.active) duplicates.push(name);
    // An active entry always wins over a commented example of the same name,
    // wherever each appears; a commented line never masks the real value
    // (that would skip the placeholder/secret checks below).
    if (!existing || !comment || !existing.active) {
      entries.set(name, { value: value.trim(), active: !comment });
    }
  }
  entries.duplicates = duplicates;
  return entries;
}

function parseDockerEnv(dockerfile) {
  const env = new Map();
  const joined = dockerfile.replace(/\\\n\s*/g, " ");
  for (const line of joined.split("\n")) {
    const match = line.match(/^ENV\s+(.*)$/);
    if (!match) continue;
    for (const pair of match[1].matchAll(/([A-Z][A-Z0-9_]*)=(\S+)/g)) env.set(pair[1], pair[2]);
  }
  return env;
}

function parseComposeEnvironment(compose) {
  const env = new Map();
  let inEnvironment = false;
  for (const line of compose.split("\n")) {
    if (/^\s+environment:\s*$/.test(line)) { inEnvironment = true; continue; }
    if (inEnvironment) {
      const match = line.match(/^\s{6}([A-Z][A-Z0-9_]*):\s*"?([^"\n]*)"?\s*$/);
      if (match) { env.set(match[1], match[2].trim()); continue; }
      if (/^\s{0,4}\S/.test(line)) inEnvironment = false;
    }
  }
  return env;
}

function checkEnvNames(artifact, env, knownEnv, check) {
  for (const [name, value] of env) {
    check(knownEnv.has(name),
      `${artifact}: ${name} is set but never read by the broker code (typo?)`);
    if (SECRET_NAME_PATTERN.test(name)) {
      check(isPlaceholderSecret(value),
        `${artifact}: ${name} must never carry a literal secret value`);
    }
  }
}

function isPlaceholderSecret(value) {
  if (/^\d+(\.\d+)?$/.test(value)) return true; // a count/limit, not a secret
  // id:token pairs: every token part must be a placeholder.
  return value.split(",").every((part) => {
    const token = part.includes(":") ? part.slice(part.indexOf(":") + 1) : part;
    return token === "" || PLACEHOLDER_PATTERN.test(token);
  });
}

function parseDockerignore(content) {
  return content.split("\n")
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith("#"))
    .map((line) => line.startsWith("!")
      ? { pattern: line.slice(1), negate: true }
      : { pattern: line, negate: false });
}

function isIgnored(patterns, path) {
  let ignored = false;
  for (const { pattern, negate } of patterns) {
    if (dockerignoreMatch(pattern, path)) ignored = !negate;
  }
  return ignored;
}

function dockerignoreMatch(pattern, path) {
  const clean = pattern.replace(/^\//, "");
  if (clean.endsWith("/")) {
    const dir = clean.slice(0, -1);
    return path === dir || path.startsWith(`${dir}/`) || globToRegExp(dir).test(path.split("/")[0]);
  }
  if (globToRegExp(clean).test(path)) return true;
  // A pattern matching a parent directory excludes everything under it.
  const parts = path.split("/");
  for (let i = 1; i < parts.length; i += 1) {
    if (globToRegExp(clean).test(parts.slice(0, i).join("/"))) return true;
  }
  return false;
}

function globToRegExp(glob) {
  let source = "";
  for (let i = 0; i < glob.length; i += 1) {
    const char = glob[i];
    if (char === "*") {
      if (glob[i + 1] === "*") {
        if (glob[i + 2] === "/") { source += "(?:.*/)?"; i += 2; }
        else { source += ".*"; i += 1; }
      } else source += "[^/]*";
    } else if (char === "?") source += "[^/]";
    else source += escapeRegExp(char);
  }
  return new RegExp(`^${source}$`);
}

function reachableModules(brokerRoot, entries, errors) {
  const seen = new Set();
  const queue = [...entries];
  while (queue.length > 0) {
    const file = queue.pop();
    if (seen.has(file)) continue;
    seen.add(file);
    const path = join(brokerRoot, file);
    if (!existsSync(path)) {
      errors.push(`${file}: imported/referenced module is missing`);
      continue;
    }
    const source = readFileSync(path, "utf8");
    for (const match of source.matchAll(/(?:from\s+|import\s*\(\s*|import\s+)"(\.[^"]+)"/g)) {
      queue.push(normalize(join(dirname(file), match[1])));
    }
  }
  return seen;
}

function parseSize(value, flavour) {
  if (!value) return NaN;
  const match = value.match(/^([\d.]+)\s*([a-zA-Z]*)$/);
  if (!match) return NaN;
  const amount = Number(match[1]);
  const unit = match[2].toLowerCase();
  if (flavour === "caddy") {
    // Caddy: KB/MB/GB are decimal, KiB/MiB/GiB are binary.
    const units = { "": 1, b: 1, kb: 1000, mb: 1000 ** 2, gb: 1000 ** 3,
      kib: 1024, mib: 1024 ** 2, gib: 1024 ** 3 };
    return amount * (units[unit] ?? NaN);
  }
  // nginx: k/m/g are 1024-based.
  const units = { "": 1, k: 1024, m: 1024 ** 2, g: 1024 ** 3 };
  return amount * (units[unit] ?? NaN);
}

function parseDuration(value) {
  if (!value) return NaN;
  const match = value.match(/^([\d.]+)(ms|s|m|h)?$/);
  if (!match) return NaN;
  const factor = { ms: 0.001, s: 1, m: 60, h: 3600 }[match[2] ?? "s"];
  return Number(match[1]) * factor;
}

function evalProduct(expression) {
  if (!expression || !/^[\d\s*]+$/.test(expression)) return NaN;
  return expression.split("*").reduce((total, part) => total * Number(part.trim()), 1);
}

function checkProxyHeaders(artifact, content, check) {
  for (const header of ["Strict-Transport-Security", "X-Content-Type-Options",
    "X-Frame-Options", "Referrer-Policy"]) {
    check(content.includes(header), `${artifact}: security header ${header} is missing`);
  }
}

function escapeRegExp(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

// ---------------------------------------------------------------------- CLI

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const args = process.argv.slice(2);
  let root = join(dirname(fileURLToPath(import.meta.url)), "..");
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === "--root" && args[i + 1]) { root = resolve(args[i + 1]); i += 1; }
    else if (args[i] === "--help") {
      console.log("Usage: node broker/scripts/validate-deployment.mjs [--root <broker-dir>]");
      process.exit(0);
    } else {
      console.error(`Unknown argument: ${args[i]}`);
      process.exit(2);
    }
  }
  const { errors, warnings, passed } = validateDeployment(root);
  for (const warning of warnings) console.log(`warning: ${warning}`);
  for (const error of errors) console.error(`error: ${error}`);
  console.log(
    `Deployment static validation: ${passed} checks passed, ` +
    `${warnings.length} warning(s), ${errors.length} error(s).`,
  );
  console.log(
    "Static consistency only: image build, container start, healthcheck, " +
    "volume ownership and TLS issuance are NOT verified without Docker/a real host.",
  );
  process.exit(errors.length > 0 ? 1 : 0);
}
