// Container simulation tests: broker/scripts/verify-container.mjs
// must pass on the real tree (image-layout simulation, entrypoint
// spawn under production env, exact HEALTHCHECK command, SIGTERM,
// restart persistence, placeholder fail-fast) and must fail on
// deliberately broken copies. This proves everything provable
// without Docker; the image build/run itself is NOT verified here
// and still needs a real Docker host
// (broker/docs/container-verification.md).

import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import {
  buildImageLayout, parseCompose, parseDockerfile, verifyContainer,
} from "../scripts/verify-container.mjs";

const BROKER_ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");

function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), "lensmate-container-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const root = join(dir, "broker");
  cpSync(BROKER_ROOT, root, {
    recursive: true,
    filter: (source) => !source.endsWith(".env") && !source.endsWith(".test.mjs"),
  });
  return { dir, root };
}

function mutate(root, relative, from, to) {
  const path = join(root, relative);
  const content = readFileSync(path, "utf8");
  assert.ok(content.includes(from), `fixture mutation target missing in ${relative}: ${from}`);
  writeFileSync(path, content.replace(from, to));
}

test("Dockerfile and Compose parse into the expected container shape", () => {
  const dockerfile = parseDockerfile(
    readFileSync(join(BROKER_ROOT, "deploy", "Dockerfile"), "utf8"),
  );
  assert.equal(dockerfile.user, "node");
  assert.equal(dockerfile.workdir, "/app");
  assert.deepEqual(dockerfile.cmd, ["node", "src/server.mjs"]);
  assert.deepEqual(dockerfile.copies, [
    { source: "src", dest: "./src" },
    { source: "scripts", dest: "./scripts" },
  ]);
  assert.equal(dockerfile.volume, "/data");
  assert.ok(dockerfile.healthcheckScript.includes("/health"));

  const compose = parseCompose(
    readFileSync(join(BROKER_ROOT, "deploy", "docker-compose.yml"), "utf8"),
  );
  assert.equal(compose.readOnly, true);
  assert.equal(compose.capDropAll, true);
  assert.equal(compose.capAdd, false);
  assert.equal(compose.noNewPrivileges, true);
  assert.equal(compose.privileged, false);
  assert.equal(compose.networkHost, false);
  assert.deepEqual(compose.tmpfs, ["/tmp"]);
  assert.equal(compose.pidsLimit, 128);
  assert.deepEqual(compose.ports, ["127.0.0.1:8787:8787"]);
  assert.equal(compose.volumeMount, "/data");
});

test("image layout simulation excludes env, keys, tests and host-only scripts", (t) => {
  const { dir, root } = fixture(t);
  // Plant the exact accidents .dockerignore exists for: a real env
  // file and a key dropped under a COPYed directory.
  writeFileSync(join(root, ".env"), "AI_PROVIDER_API_KEY=planted-not-real\n");
  writeFileSync(join(root, "src", ".env"), "planted\n");
  writeFileSync(join(root, "src", "debug.pem"), "planted\n");
  writeFileSync(join(root, "scripts", "credentials.json"), "{}\n");
  const appDir = join(dir, "app");
  const files = buildImageLayout(root, appDir);
  assert.ok(files.includes("src/server.mjs"));
  assert.ok(files.includes("scripts/backup-quota.mjs"));
  for (const forbidden of [
    ".env", "src/.env", "src/debug.pem", "scripts/credentials.json",
    "scripts/validate-deployment.mjs", "scripts/verify-container.mjs",
  ]) {
    assert.ok(!files.includes(forbidden), `${forbidden} leaked into image layout`);
  }
  assert.ok(files.every((file) => !file.endsWith(".test.mjs")));
});

test("full container simulation passes on the real tree", async () => {
  const { checks, errors, passed, notVerified } =
    await verifyContainer(BROKER_ROOT);
  assert.deepEqual(errors, []);
  assert.equal(passed, checks.length);
  assert.ok(checks.length >= 20, `expected a substantive check count, got ${checks.length}`);
  // The Docker gap is stated, never hidden.
  assert.ok(notVerified.some((item) => /docker build/.test(item)));
  assert.ok(notVerified.some((item) => /USER node/.test(item)));
});

test("CLI exits 0 on the real tree and states the Docker gap honestly", () => {
  const run = spawnSync(process.execPath,
    [join(BROKER_ROOT, "scripts", "verify-container.mjs")],
    { encoding: "utf8", timeout: 60_000 });
  assert.equal(run.status, 0, run.stderr);
  assert.match(run.stdout, /checks passed, 0 error\(s\)/);
  assert.match(run.stdout, /NOT verified without Docker/);
});

test("a secret literal planted in runtime code fails the image scan", async (t) => {
  const { root } = fixture(t);
  const fakeKey = `sk-${"or-v1-"}${"A".repeat(24)}`;
  mutate(root, "src/server.mjs", "// LensMate broker entry point",
    `// LensMate broker entry point ${fakeKey}`);
  const { errors } = await verifyContainer(root);
  assert.ok(
    errors.some((error) => /no secret-shaped literals in image layout/.test(error)),
    errors.join(" | "),
  );
});

test("root USER fails verification before any runtime claim", async (t) => {
  const { root } = fixture(t);
  mutate(root, "deploy/Dockerfile", "USER node", "USER root");
  const { errors } = await verifyContainer(root);
  assert.ok(
    errors.some((error) => /non-root USER/.test(error)),
    errors.join(" | "),
  );
});

test("public port publish fails verification", async (t) => {
  const { root } = fixture(t);
  mutate(root, "deploy/docker-compose.yml",
    '"127.0.0.1:8787:8787"', '"8787:8787"');
  const { errors } = await verifyContainer(root);
  assert.ok(
    errors.some((error) => /localhost-only port/.test(error)),
    errors.join(" | "),
  );
});
