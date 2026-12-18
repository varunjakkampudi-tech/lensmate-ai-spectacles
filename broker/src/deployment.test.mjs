// Deployment artifact tests: the static validator in
// broker/scripts/validate-deployment.mjs must pass on the real tree and
// must fail on each deliberately broken copy. This proves artifact
// consistency only; the Docker image build/run is NOT verified here
// (no Docker in CI/dev) and still needs a real host.

import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { validateDeployment } from "../scripts/validate-deployment.mjs";

const BROKER_ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), "lensmate-deploy-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const root = join(dir, "broker");
  cpSync(BROKER_ROOT, root, {
    recursive: true,
    filter: (source) => !source.endsWith(".env") && !source.endsWith(".test.mjs"),
  });
  return root;
}

function mutate(root, relative, from, to) {
  const path = join(root, relative);
  const content = readFileSync(path, "utf8");
  assert.ok(content.includes(from), `fixture mutation target missing in ${relative}: ${from}`);
  writeFileSync(path, content.replace(from, to));
}

function expectError(t, relative, from, to, pattern) {
  const root = fixture(t);
  mutate(root, relative, from, to);
  const { errors } = validateDeployment(root);
  assert.ok(
    errors.some((error) => pattern.test(error)),
    `expected an error matching ${pattern}, got: ${errors.join(" | ") || "(none)"}`,
  );
}

test("real deployment artifacts are statically consistent", () => {
  const { errors, warnings, passed } = validateDeployment(BROKER_ROOT);
  assert.deepEqual(errors, []);
  assert.ok(passed > 100, `expected a substantive check count, got ${passed}`);
  // Placeholder domain/origin warnings are expected until real deployment.
  assert.ok(warnings.every((warning) => /placeholder|example/.test(warning)), warnings.join(" | "));
});

test("CLI exits 0 on the real tree and states the Docker gap honestly", () => {
  const run = spawnSync(process.execPath,
    [join(BROKER_ROOT, "scripts", "validate-deployment.mjs")], { encoding: "utf8" });
  assert.equal(run.status, 0, run.stderr);
  assert.match(run.stdout, /0 error\(s\)/);
  assert.match(run.stdout, /NOT verified without Docker/);
});

test("publishing the broker port publicly is rejected", (t) => {
  expectError(t, "deploy/docker-compose.yml",
    '"127.0.0.1:8787:8787"', '"8787:8787"', /localhost only/);
});

test("a real-looking provider key in .env.example is rejected", (t) => {
  const fakeKey = `sk-${"or-v1-"}${"A".repeat(24)}`;
  const root = fixture(t);
  const path = join(root, ".env.example");
  const content = readFileSync(path, "utf8")
    .replace(/^AI_PROVIDER_API_KEY=.*$/m, `AI_PROVIDER_API_KEY=${fakeKey}`);
  writeFileSync(path, content);
  const { errors } = validateDeployment(root);
  assert.ok(errors.some((error) => /possible .* key committed|placeholder/.test(error)),
    errors.join(" | "));
});

test("dropping .env from .dockerignore is rejected", (t) => {
  const root = fixture(t);
  const path = join(root, ".dockerignore");
  const content = readFileSync(path, "utf8")
    .split("\n")
    .filter((line) => line !== ".env" && line !== "**/.env")
    .join("\n");
  writeFileSync(path, content);
  const { errors } = validateDeployment(root);
  assert.ok(errors.some((error) => /\.dockerignore: \.env must be excluded/.test(error)),
    errors.join(" | "));
});

test("a healthcheck probing an authenticated route is rejected", (t) => {
  expectError(t, "deploy/Dockerfile", "+ '/health'", "+ '/ready'", /unauthenticated \/health/);
});

test("an env-name typo in compose is rejected", (t) => {
  expectError(t, "deploy/docker-compose.yml",
    "BROKER_PORT:", "BROKER_PORTT:", /BROKER_PORTT is set but never read/);
});

test("a proxy upstream port drift is rejected", (t) => {
  expectError(t, "deploy/Caddyfile",
    "reverse_proxy 127.0.0.1:8787", "reverse_proxy 127.0.0.1:8788", /Caddyfile: reverse_proxy/);
});

test("a decimal-MB Caddy body cap is rejected", (t) => {
  expectError(t, "deploy/Caddyfile", "max_size 8MiB", "max_size 8MB", /max_size/);
});

test("a COPY of a missing directory is rejected", (t) => {
  expectError(t, "deploy/Dockerfile", "COPY src ./src", "COPY source ./src", /COPY source/);
});

test("a systemd data dir outside StateDirectory is rejected", (t) => {
  expectError(t, "deploy/lensmate-broker.service",
    "Environment=BROKER_DATA_DIR=/var/lib/lensmate-broker",
    "Environment=BROKER_DATA_DIR=/data", /StateDirectory/);
});

test("a broken docs link is rejected", (t) => {
  expectError(t, "README.md", "[`deploy/`](deploy/)", "[`deploy/`](deployment/)", /link target/);
});

test("a commented env example never masks the active secret value", (t) => {
  const root = fixture(t);
  const path = join(root, ".env.example");
  const content = readFileSync(path, "utf8")
    .replace(/^AI_PROVIDER_API_KEY=.*$/m, "AI_PROVIDER_API_KEY=realvalue123456789")
    + "\n# AI_PROVIDER_API_KEY=replace-me\n";
  writeFileSync(path, content);
  const { errors } = validateDeployment(root);
  assert.ok(
    errors.some((error) => /AI_PROVIDER_API_KEY must hold a placeholder/.test(error)),
    errors.join(" | "),
  );
});

test("duplicate active env entries are rejected", (t) => {
  const root = fixture(t);
  const path = join(root, ".env.example");
  writeFileSync(path, `${readFileSync(path, "utf8")}\nBROKER_PORT=9999\n`);
  const { errors } = validateDeployment(root);
  assert.ok(errors.some((error) => /BROKER_PORT is set more than once/.test(error)), errors.join(" | "));
});
