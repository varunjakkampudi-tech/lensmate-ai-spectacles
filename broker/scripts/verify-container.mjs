#!/usr/bin/env node
// Container verification without Docker: everything about the broker
// image that can be proven on a host with only Node, proven; the rest
// named explicitly as still needing a Docker host.
//
//   node broker/scripts/verify-container.mjs [--root <broker-dir>]
//
// What it does:
//   1. Runs the static deployment validator (validate-deployment.mjs).
//   2. Simulates the image layout: applies .dockerignore to the build
//      context and the Dockerfile COPY instructions into a temp /app,
//      then scans that tree for secrets and host-only files. This is
//      the no-secret-in-image check: if a real .env, key, or test file
//      would be COPYed in, this fails before any image exists.
//   3. Simulates the container runtime: spawns the exact Dockerfile
//      CMD from the simulated /app (made read-only, mirroring the
//      Compose read_only rootfs) with production env shaped like the
//      Compose env_file + environment, a temp dir as the /data
//      volume, and synthetic random secrets generated at runtime
//      (never committed, never printed). Then it probes /health and
//      /ready, runs the exact Dockerfile HEALTHCHECK command, checks
//      logs carry no secrets, verifies the app tree is untouched and
//      quota state landed in the data dir, SIGTERMs the process
//      (graceful exit 0), confirms the healthcheck now fails,
//      restarts against the same data dir (volume persistence), and
//      confirms a placeholder-token production env fails fast.
//   4. Prints what is NOT verified without Docker/a real host
//      (docs/container-verification.md has the exact host steps).
//
// Host-only tool: excluded from the image via .dockerignore, like
// validate-deployment.mjs. Exit 0 = all checks passed, 1 = a check
// failed, 2 = usage error.

import { spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import {
  chmodSync, cpSync, existsSync, mkdtempSync, readdirSync, readFileSync,
  rmSync, statSync,
} from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { validateDeployment } from "./validate-deployment.mjs";

const SECRET_PATTERNS = [
  { name: "OpenRouter-style key", pattern: /sk-or-v1-[A-Za-z0-9]{16,}/ },
  { name: "OpenAI-style key", pattern: /sk-(?!or-)[A-Za-z0-9]{32,}/ },
  { name: "GitHub token", pattern: /gh[pousr]_[A-Za-z0-9]{30,}/ },
  { name: "AWS access key", pattern: /AKIA[0-9A-Z]{16}/ },
  { name: "private key block", pattern: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/ },
  { name: "bearer literal", pattern: /Bearer [A-Za-z0-9._-]{32,}/ },
];

const NOT_VERIFIED = [
  "docker build actually succeeds and the base image resolves (node:24-bookworm-slim)",
  "container starts as USER node with /data volume ownership writable by that user",
  "Compose read_only rootfs + tmpfs + cap_drop ALL + no-new-privileges + pids_limit enforced by the runtime",
  "published port is reachable only via 127.0.0.1 on the host and never from outside",
  "Docker HEALTHCHECK status transitions (starting -> healthy) under the daemon",
  "reverse proxy TLS issuance/renewal and HTTPS end-to-end",
];

export function parseDockerfile(text) {
  const joined = text.replace(/\\\n\s*/g, " ");
  const env = new Map();
  for (const line of joined.split("\n")) {
    const match = line.match(/^ENV\s+(.*)$/);
    if (!match) continue;
    for (const pair of match[1].matchAll(/([A-Z][A-Z0-9_]*)=(\S+)/g)) {
      env.set(pair[1], pair[2]);
    }
  }
  const cmdMatch = joined.match(/^CMD\s+(\[.*\])\s*$/m);
  let cmd = null;
  if (cmdMatch) {
    try { cmd = JSON.parse(cmdMatch[1]); } catch { cmd = null; }
  }
  const healthMatch = joined.match(
    /^HEALTHCHECK\s+((?:--\S+\s+)*)CMD\s+node\s+-e\s+"([^"]+)"/m,
  );
  return {
    from: joined.match(/^FROM\s+(\S+)/m)?.[1] ?? null,
    env,
    workdir: joined.match(/^WORKDIR\s+(\S+)/m)?.[1] ?? null,
    user: joined.match(/^USER\s+(\S+)/m)?.[1] ?? null,
    copies: [...joined.matchAll(/^COPY\s+(\S+)\s+(\S+)/gm)]
      .map((m) => ({ source: m[1], dest: m[2] })),
    expose: joined.match(/^EXPOSE\s+(\d+)/m)?.[1] ?? null,
    volume: joined.match(/^VOLUME\s+\["([^"]+)"\]/m)?.[1] ?? null,
    cmd,
    healthcheckScript: healthMatch?.[2] ?? null,
    healthcheckFlags: healthMatch?.[1]?.trim() ?? null,
  };
}

export function parseCompose(text) {
  const environment = new Map();
  let inEnvironment = false;
  for (const line of text.split("\n")) {
    if (/^\s+environment:\s*$/.test(line)) { inEnvironment = true; continue; }
    if (inEnvironment) {
      const match = line.match(/^\s{6}([A-Z][A-Z0-9_]*):\s*"?([^"\n]*)"?\s*$/);
      if (match) { environment.set(match[1], match[2].trim()); continue; }
      if (/^\s{0,4}\S/.test(line)) inEnvironment = false;
    }
  }
  return {
    environment,
    envFile: text.match(/env_file:\s*\n\s+-\s*(\S+)/)?.[1] ?? null,
    ports: [...text.matchAll(/-\s*"([^"]*:\d+:\d+|\d+:\d+)"/g)].map((m) => m[1]),
    readOnly: /read_only:\s*true/.test(text),
    capDropAll: /cap_drop:\s*\n\s+-\s*ALL/.test(text),
    capAdd: /cap_add:/.test(text),
    noNewPrivileges: text.includes("no-new-privileges:true"),
    privileged: /privileged:\s*true/.test(text),
    networkHost: /network_mode:\s*"?host"?/.test(text),
    tmpfs: [...text.matchAll(/tmpfs:\s*\n((?:\s+-\s*\S+\n?)+)/g)]
      .flatMap((m) => [...m[1].matchAll(/-\s*(\S+)/g)].map((x) => x[1])),
    pidsLimit: Number(text.match(/pids_limit:\s*(\d+)/)?.[1] ?? NaN),
    volumeMount: text.match(/-\s*[\w-]+:(\/\S+)/)?.[1] ?? null,
    restart: text.match(/restart:\s*(\S+)/)?.[1] ?? null,
  };
}

// .dockerignore matching with the same semantics as the validator:
// last matching pattern wins, `!` negates, a pattern matching a
// parent directory excludes everything under it.
function parseDockerignore(text) {
  return text.split("\n")
    .map((line) => line.trim())
    .filter((line) => line && !line.startsWith("#"))
    .map((line) => line.startsWith("!")
      ? { pattern: line.slice(1), negate: true }
      : { pattern: line, negate: false });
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
    else source += char.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  }
  return new RegExp(`^${source}$`);
}

function isIgnored(patterns, path) {
  let ignored = false;
  for (const { pattern, negate } of patterns) {
    const clean = pattern.replace(/^\//, "");
    let matched = false;
    if (clean.endsWith("/")) {
      const dir = clean.slice(0, -1);
      matched = path === dir || path.startsWith(`${dir}/`) ||
        globToRegExp(dir).test(path.split("/")[0]);
    } else {
      if (globToRegExp(clean).test(path)) matched = true;
      const parts = path.split("/");
      for (let i = 1; i < parts.length && !matched; i += 1) {
        if (globToRegExp(clean).test(parts.slice(0, i).join("/"))) {
          matched = true;
        }
      }
    }
    if (matched) ignored = !negate;
  }
  return ignored;
}

function walkFiles(root) {
  const files = [];
  const walk = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const path = join(dir, entry.name);
      if (entry.isDirectory()) walk(path);
      else if (entry.isFile()) files.push(relative(root, path).split(sep).join("/"));
    }
  };
  if (existsSync(root)) walk(root);
  return files.sort();
}

/**
 * Simulate `docker build`'s COPY step: apply .dockerignore to the
 * build context, then copy each Dockerfile COPY source into appDir.
 * Returns the image-relative file list.
 */
export function buildImageLayout(brokerRoot, appDir) {
  const dockerfile = parseDockerfile(
    readFileSync(join(brokerRoot, "deploy", "Dockerfile"), "utf8"),
  );
  const patterns = parseDockerignore(
    readFileSync(join(brokerRoot, ".dockerignore"), "utf8"),
  );
  for (const { source, dest } of dockerfile.copies) {
    const sourceDir = join(brokerRoot, source);
    const destDir = join(appDir, dest.replace(/^\.\//, ""));
    for (const file of walkFiles(sourceDir)) {
      const contextPath = `${source}/${file}`;
      if (isIgnored(patterns, contextPath)) continue;
      const target = join(destDir, file);
      cpSync(join(sourceDir, file), target, { recursive: false });
    }
  }
  return walkFiles(appDir);
}

function makeReadOnly(root) {
  for (const file of walkFiles(root)) chmodSync(join(root, file), 0o444);
  const dirs = [root];
  const collect = (dir) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      if (entry.isDirectory()) {
        const path = join(dir, entry.name);
        dirs.push(path);
        collect(path);
      }
    }
  };
  collect(root);
  for (const dir of dirs.reverse()) chmodSync(dir, 0o555);
}

function makeWritable(root) {
  const fix = (path) => {
    const stat = statSync(path);
    chmodSync(path, stat.isDirectory() ? 0o755 : 0o644);
    if (stat.isDirectory()) {
      for (const entry of readdirSync(path)) fix(join(path, entry));
    }
  };
  if (existsSync(root)) fix(root);
}

function freePort() {
  return new Promise((resolvePort, reject) => {
    const server = createServer();
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      server.close(() => resolvePort(port));
    });
  });
}

async function waitForHealth(port, child, timeoutMs = 10_000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) return false;
    try {
      const response = await fetch(`http://127.0.0.1:${port}/health`,
        { headers: { connection: "close" } });
      if (response.ok) return true;
    } catch { /* not up yet */ }
    await new Promise((r) => setTimeout(r, 100));
  }
  return false;
}

function runChild(command, args, options) {
  const child = spawn(command, args, options);
  let stdout = "";
  let stderr = "";
  child.stdout.on("data", (chunk) => { stdout += chunk; });
  child.stderr.on("data", (chunk) => { stderr += chunk; });
  const exited = new Promise((resolveExit) => {
    child.once("exit", (code, signal) => resolveExit({ code, signal }));
  });
  return { child, exited, output: () => ({ stdout, stderr }) };
}

export async function verifyContainer(brokerRoot) {
  const checks = [];
  const check = (name, ok, detail = "") => {
    checks.push({ name, ok: Boolean(ok), detail });
    return Boolean(ok);
  };

  // 1. Static deployment validation (Dockerfile/compose/systemd/proxy
  //    cross-consistency, secret patterns, env contract).
  const staticResult = validateDeployment(brokerRoot);
  check("static deployment validation passes",
    staticResult.errors.length === 0,
    staticResult.errors.join(" | ") ||
      `${staticResult.passed} checks, ${staticResult.warnings.length} warning(s)`);

  const dockerfile = parseDockerfile(
    readFileSync(join(brokerRoot, "deploy", "Dockerfile"), "utf8"),
  );
  const compose = parseCompose(
    readFileSync(join(brokerRoot, "deploy", "docker-compose.yml"), "utf8"),
  );

  // 2. Non-root / read-only / least-privilege shape, stated directly
  //    (the validator checks these too; here they gate the runtime
  //    simulation below, which mirrors them).
  check("Dockerfile runs as non-root USER",
    dockerfile.user && dockerfile.user !== "root" && dockerfile.user !== "0",
    `USER ${dockerfile.user}`);
  check("Dockerfile CMD is exec-form node entrypoint",
    Array.isArray(dockerfile.cmd) && dockerfile.cmd[0] === "node" &&
      typeof dockerfile.cmd[1] === "string",
    JSON.stringify(dockerfile.cmd));
  check("Dockerfile HEALTHCHECK probes /health honouring BROKER_PORT",
    Boolean(dockerfile.healthcheckScript) &&
      dockerfile.healthcheckScript.includes("/health") &&
      dockerfile.healthcheckScript.includes("BROKER_PORT"),
    dockerfile.healthcheckFlags ?? "no healthcheck");
  check("Compose read_only rootfs + tmpfs /tmp",
    compose.readOnly && compose.tmpfs.includes("/tmp"));
  check("Compose cap_drop ALL, no cap_add, no-new-privileges, not privileged, no host network",
    compose.capDropAll && !compose.capAdd && compose.noNewPrivileges &&
      !compose.privileged && !compose.networkHost);
  check("Compose publishes exactly one localhost-only port",
    compose.ports.length === 1 && compose.ports[0].startsWith("127.0.0.1:"),
    compose.ports.join(", "));
  check("Compose data volume + env_file + restart + pids_limit",
    compose.volumeMount === dockerfile.volume &&
      Boolean(compose.envFile) &&
      ["unless-stopped", "always"].includes(compose.restart) &&
      Number.isInteger(compose.pidsLimit) && compose.pidsLimit > 0,
    `volume ${compose.volumeMount}, pids_limit ${compose.pidsLimit}`);

  const work = mkdtempSync(join(tmpdir(), "lensmate-container-sim-"));
  const appDir = join(work, "app");
  const dataDir = join(work, "data");
  const simTmp = join(work, "tmp");
  let childHandle = null;
  try {
    // 3. Image layout simulation + no-secret-in-image scan.
    const imageFiles = buildImageLayout(brokerRoot, appDir);
    check("image layout contains the entrypoint and ops scripts",
      imageFiles.includes("src/server.mjs") &&
        imageFiles.includes("scripts/backup-quota.mjs") &&
        imageFiles.includes("scripts/restore-quota.mjs"),
      `${imageFiles.length} files`);
    const forbidden = imageFiles.filter((file) =>
      /(^|\/)\.env($|\.)/.test(file) || /\.(pem|key)$/.test(file) ||
      /(^|\/)(credentials|secrets)[^/]*\.json$/.test(file) ||
      file.endsWith(".test.mjs") ||
      file === "scripts/validate-deployment.mjs" ||
      file === "scripts/verify-container.mjs");
    check("no env/key/test/host-only files in image layout",
      forbidden.length === 0, forbidden.join(", "));
    const secretHits = [];
    for (const file of imageFiles) {
      const content = readFileSync(join(appDir, file), "utf8");
      for (const { name, pattern } of SECRET_PATTERNS) {
        if (pattern.test(content)) secretHits.push(`${file}: ${name}`);
      }
    }
    check("no secret-shaped literals in image layout",
      secretHits.length === 0, secretHits.join(", "));

    // 4. Runtime simulation. Synthetic secrets are generated here,
    //    used only in the child env, and never printed.
    const port = await freePort();
    const deviceToken = randomBytes(32).toString("hex");
    const providerKey = randomBytes(32).toString("hex");
    const childEnv = {
      PATH: process.env.PATH ?? "",
      HOME: simTmp,
      TMPDIR: simTmp,
      NODE_ENV: "production",
      BROKER_ENV: "production",
      // Compose binds 0.0.0.0 inside the container and publishes on
      // host loopback; the host simulation binds loopback directly.
      BROKER_HOST: "127.0.0.1",
      BROKER_PORT: String(port),
      BROKER_DATA_DIR: dataDir,
      LENSMATE_DEVICE_TOKENS: `phone1:${deviceToken}`,
      AI_PROVIDER_MODE: "openai-compatible",
      AI_PROVIDER_API_KEY: providerKey,
      AI_PROVIDER_BASE_URL: "https://provider.example.invalid/v1",
      AI_PROVIDER_MODEL: "openai/gpt-4o-mini",
      AI_ALLOWED_MODELS: "openai/gpt-4o-mini",
      BROKER_ALLOWED_ORIGINS: "https://app.example.invalid",
    };
    const appSnapshotBefore = walkFiles(appDir)
      .map((file) => `${file}:${statSync(join(appDir, file)).size}`)
      .join("\n");
    makeReadOnly(appDir);

    const startBroker = () => runChild(
      process.execPath, [dockerfile.cmd[1]],
      { cwd: appDir, env: childEnv },
    );

    childHandle = startBroker();
    const up = await waitForHealth(port, childHandle.child);
    check("entrypoint starts under production env and answers /health", up,
      up ? "" : JSON.stringify(childHandle.output()));

    if (up) {
      const health = await fetch(`http://127.0.0.1:${port}/health`,
        { headers: { connection: "close" } });
      const healthBody = await health.json();
      check("/health is unauthenticated liveness only",
        health.status === 200 && healthBody.ok === true &&
          healthBody.service === "lensmate-broker");

      const readyAnon = await fetch(`http://127.0.0.1:${port}/ready`,
        { headers: { connection: "close" } });
      check("/ready refuses unauthenticated probes", readyAnon.status === 401);
      const ready = await fetch(`http://127.0.0.1:${port}/ready`, {
        headers: { authorization: `Bearer ${deviceToken}`, connection: "close" },
      });
      const readyBody = await ready.json();
      check("/ready authenticated: config + quota store writable + provider configured",
        ready.status === 200 && readyBody.ok === true &&
          readyBody.checks?.quotaStoreWritable === true);

      const healthcheck = spawnSync(
        process.execPath, ["-e", dockerfile.healthcheckScript],
        { env: { ...childEnv }, encoding: "utf8", timeout: 10_000 },
      );
      check("exact Dockerfile HEALTHCHECK command exits 0 while up",
        healthcheck.status === 0, healthcheck.stderr ?? "");

      check("quota state persisted in data dir (the /data volume)",
        existsSync(join(dataDir, "quota-state.json")));

      const { stdout, stderr } = childHandle.output();
      const listening = stdout.split("\n")
        .map((line) => { try { return JSON.parse(line); } catch { return null; } })
        .find((entry) => entry?.event === "listening");
      check("listening log reports production + durable quota",
        listening?.production === true && listening?.durableQuota === true &&
          listening?.port === port);
      check("logs contain neither synthetic secret",
        !stdout.includes(deviceToken) && !stdout.includes(providerKey) &&
          !stderr.includes(deviceToken) && !stderr.includes(providerKey));
    }

    // SIGTERM: the signal Compose/Docker sends on stop.
    childHandle.child.kill("SIGTERM");
    const exit = await Promise.race([
      childHandle.exited,
      new Promise((r) => setTimeout(() => r({ code: null, signal: "timeout" }), 15_000)),
    ]);
    check("SIGTERM graceful shutdown exits 0", exit.code === 0,
      `code ${exit.code} signal ${exit.signal}`);
    childHandle = null;

    const healthcheckDown = spawnSync(
      process.execPath, ["-e", dockerfile.healthcheckScript],
      { env: { ...childEnv }, encoding: "utf8", timeout: 10_000 },
    );
    check("exact Dockerfile HEALTHCHECK command exits 1 while down",
      healthcheckDown.status === 1);

    const appSnapshotAfter = walkFiles(appDir)
      .map((file) => `${file}:${statSync(join(appDir, file)).size}`)
      .join("\n");
    check("read-only app tree untouched by runtime (no writes outside data/tmp)",
      appSnapshotBefore === appSnapshotAfter,
      process.getuid?.() === 0
        ? "host sim runs as root, so chmod read-only is advisory; tree comparison is the evidence"
        : "");

    // Restart against the same data dir: volume persistence shape.
    childHandle = startBroker();
    const upAgain = await waitForHealth(port, childHandle.child);
    let readyAgain = false;
    if (upAgain) {
      const ready = await fetch(`http://127.0.0.1:${port}/ready`, {
        headers: { authorization: `Bearer ${deviceToken}`, connection: "close" },
      });
      readyAgain = ready.status === 200;
    }
    check("restart against same data dir serves /ready (volume persistence)",
      upAgain && readyAgain);
    childHandle.child.kill("SIGTERM");
    await childHandle.exited;
    childHandle = null;

    // Bad env_file shape: placeholder token in production must fail
    // fast at startup, never serve.
    const bad = runChild(process.execPath, [dockerfile.cmd[1]], {
      cwd: appDir,
      env: {
        ...childEnv,
        LENSMATE_DEVICE_TOKENS: "phone1:replace-with-a-long-random-device-token",
      },
    });
    const badExit = await Promise.race([
      bad.exited,
      new Promise((r) => setTimeout(() => r({ code: null }), 10_000)),
    ]);
    if (badExit.code === null) bad.child.kill("SIGKILL");
    check("placeholder device token in production fails fast (exit 1, no serve)",
      badExit.code === 1 &&
        !bad.output().stdout.includes('"event":"listening"'));
  } finally {
    if (childHandle) childHandle.child.kill("SIGKILL");
    makeWritable(work);
    rmSync(work, { recursive: true, force: true });
  }

  const errors = checks.filter((entry) => !entry.ok)
    .map((entry) => `${entry.name}${entry.detail ? `: ${entry.detail}` : ""}`);
  return {
    checks,
    errors,
    passed: checks.filter((entry) => entry.ok).length,
    notVerified: NOT_VERIFIED,
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const args = process.argv.slice(2);
  let root = join(dirname(fileURLToPath(import.meta.url)), "..");
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === "--root" && args[i + 1]) { root = resolve(args[i + 1]); i += 1; }
    else if (args[i] === "--help") {
      console.log("Usage: node broker/scripts/verify-container.mjs [--root <broker-dir>]");
      process.exit(0);
    } else {
      console.error(`Unknown argument: ${args[i]}`);
      process.exit(2);
    }
  }
  const { checks, errors, passed, notVerified } = await verifyContainer(root);
  for (const entry of checks) {
    console.log(`${entry.ok ? "ok" : "FAIL"} - ${entry.name}` +
      (entry.detail ? ` (${entry.detail})` : ""));
  }
  console.log(
    `Container verification without Docker: ${passed}/${checks.length} ` +
    `checks passed, ${errors.length} error(s).`,
  );
  console.log("NOT verified without Docker/a real host:");
  for (const item of notVerified) console.log(`  - ${item}`);
  console.log("Exact remaining host steps: broker/docs/container-verification.md");
  process.exit(errors.length > 0 ? 1 : 0);
}
