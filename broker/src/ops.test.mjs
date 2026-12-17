// Operations tests: quota backup/restore CLI, plus load/chaos gaps not
// covered by server.test.mjs / quota.test.mjs (which already cover basic
// concurrent spend-cap behaviour, provider status mapping, a fake immediate
// AbortError, daily/minute limits, restart persistence and corrupt state).
//
// Gaps added here:
// - backup/restore round trip, overwrite refusal, checksum tamper evidence,
//   strict shape/secret-field validation, raw-state handling, CLI exit codes
// - concurrent asks against a *durable* store: exact daily/spend accounting
//   on disk and after restart, unauthenticated load consuming no quota
// - mixed provider chaos in one concurrent batch (success / 429 / 5xx /
//   auth / real timer-driven timeout), reservation release, log integrity,
//   and recovery on the next request
// - provider Retry-After clamping and garbage handling

import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { createBrokerServer } from "./app.mjs";
import { QuotaStore } from "./quota.mjs";
import {
  QuotaOpsError, backupQuota, checksumQuotaState, createBackupEnvelope, parseBackupText,
  parseCliArgs, restoreQuota, runCli, validateQuotaState,
} from "./quota-ops.mjs";

// Fake credentials only — never real tokens or keys in tests.
const TOKEN = "fake-device-token-0123456789abcdef0123456789";
const PROVIDER_KEY = "sk-fake-provider-key-0123456789abcdef";
const SCRIPTS_DIR = join(dirname(fileURLToPath(import.meta.url)), "..", "scripts");

const JPEG = `data:image/jpeg;base64,${Buffer.concat([
  Buffer.from([0xff, 0xd8, 0xff, 0xe0]), Buffer.alloc(64, 0x61),
]).toString("base64")}`;
const validAsk = { question: "What does that sign say?", imageDataUrl: JPEG, consentToCloud: true };

function tempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), "lensmate-ops-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

function runScript(name, args) {
  return spawnSync(process.execPath, [join(SCRIPTS_DIR, name), ...args], {
    encoding: "utf8",
    env: { ...process.env, BROKER_DATA_DIR: "" },
  });
}

function todayKeys() {
  const now = new Date();
  return { day: now.toISOString().slice(0, 10), month: now.toISOString().slice(0, 7) };
}

function sampleState() {
  const { day, month } = todayKeys();
  return { version: 1, tokens: { phone1: { days: { [day]: 3 }, months: { [month]: 0.012 } } } };
}

// ---------------------------------------------------------- backup/restore

test("backup -> verify -> restore round trip preserves quota accounting", (t) => {
  const dir = tempDir(t);
  const dataDir = join(dir, "data");
  const state = sampleState();
  // Seed through the real store so the fixture is broker-shaped, then set
  // known figures directly for exact assertions.
  const seed = new QuotaStore({
    dataDir, dailyRequestLimit: 100, minuteRequestLimit: 10, monthlySpendCapUsd: 5,
  });
  seed.settle(seed.reserve("phone1", 0.01).reservation, 0.012);
  writeFileSync(join(dataDir, "quota-state.json"), `${JSON.stringify(state)}\n`, { mode: 0o600 });

  const backupPath = join(dir, "backups", "quota-1.json");
  const backup = runScript("backup-quota.mjs", ["--data-dir", dataDir, "--out", backupPath]);
  assert.equal(backup.status, 0, backup.stderr);
  const backupSummary = JSON.parse(backup.stdout);
  assert.equal(backupSummary.ok, true);
  assert.equal(backupSummary.checksum, checksumQuotaState(state));
  assert.equal(backupSummary.tokenCount, 1);
  assert.equal(statSync(backupPath).mode & 0o777, 0o600);
  assert.equal(statSync(join(dir, "backups")).mode & 0o777, 0o700);

  const verify = runScript("restore-quota.mjs", ["--backup", backupPath, "--verify-only"]);
  assert.equal(verify.status, 0, verify.stderr);
  assert.equal(JSON.parse(verify.stdout).checksum, backupSummary.checksum);
  assert.equal(existsSync(join(dir, "restored")), false, "verify-only writes nothing");

  const restoredDir = join(dir, "restored");
  const restore = runScript("restore-quota.mjs", ["--backup", backupPath, "--data-dir", restoredDir]);
  assert.equal(restore.status, 0, restore.stderr);
  assert.match(JSON.parse(restore.stdout).warning, /broker is stopped/);
  assert.equal(statSync(join(restoredDir, "quota-state.json")).mode & 0o777, 0o600);
  assert.deepEqual(JSON.parse(readFileSync(join(restoredDir, "quota-state.json"), "utf8")), state);

  const reopened = new QuotaStore({
    dataDir: restoredDir, dailyRequestLimit: 100, minuteRequestLimit: 10, monthlySpendCapUsd: 5,
  });
  assert.equal(reopened.usageFor("phone1").dailyUsed, 3);
  assert.equal(reopened.usageFor("phone1").monthSpendUsd, 0.012);
});

test("backup and restore refuse to overwrite without --force, succeed with it", (t) => {
  const dir = tempDir(t);
  const dataDir = join(dir, "data");
  new QuotaStore({ dataDir, dailyRequestLimit: 100, minuteRequestLimit: 10, monthlySpendCapUsd: 5 });
  const backupPath = join(dir, "backup.json");

  assert.equal(runScript("backup-quota.mjs", ["--data-dir", dataDir, "--out", backupPath]).status, 0);
  const originalBackup = readFileSync(backupPath, "utf8");
  const refused = runScript("backup-quota.mjs", ["--data-dir", dataDir, "--out", backupPath]);
  assert.equal(refused.status, 1);
  assert.match(refused.stderr, /already exists; refusing to overwrite/);
  assert.equal(readFileSync(backupPath, "utf8"), originalBackup, "existing backup untouched");
  // Remaining permutations run in-process (same code path, no process spawn).
  backupQuota({ statePath: join(dataDir, "quota-state.json"), outPath: backupPath, force: true });

  // Restore over the live state file: refused without --force, byte-identical.
  const liveBefore = readFileSync(join(dataDir, "quota-state.json"), "utf8");
  assert.throws(
    () => restoreQuota({ backupPath, targetPath: join(dataDir, "quota-state.json") }),
    (error) => error instanceof QuotaOpsError && error.code === "already_exists",
  );
  assert.equal(readFileSync(join(dataDir, "quota-state.json"), "utf8"), liveBefore);
  restoreQuota({ backupPath, targetPath: join(dataDir, "quota-state.json"), force: true });
});

test("tampered or corrupt backups are refused and never touch the target", (t) => {
  const dir = tempDir(t);
  const envelope = createBackupEnvelope(sampleState(), new Date("2026-12-17T00:00:00Z"));
  const { day } = todayKeys();
  envelope.state.tokens.phone1.days[day] = 0; // quietly reset the daily count
  const tamperedPath = join(dir, "tampered.json");
  writeFileSync(tamperedPath, JSON.stringify(envelope));

  const targetDir = join(dir, "target");
  const result = runScript("restore-quota.mjs", ["--backup", tamperedPath, "--data-dir", targetDir]);
  assert.equal(result.status, 1);
  assert.match(result.stderr, /checksum mismatch/);
  assert.equal(existsSync(join(targetDir, "quota-state.json")), false, "target never created");

  const corruptPath = join(dir, "corrupt.json");
  writeFileSync(corruptPath, "{not json");
  assert.throws(
    () => restoreQuota({ backupPath: corruptPath, verifyOnly: true }),
    /not valid JSON/,
  );

  // Reformatting a genuine backup (key order/whitespace) still verifies:
  // the checksum is over canonical JSON, not raw bytes.
  const genuine = createBackupEnvelope(sampleState(), new Date("2026-12-17T00:00:00Z"));
  const reordered = JSON.stringify({
    state: genuine.state, checksum: genuine.checksum,
    createdAt: genuine.createdAt, backupVersion: 1, format: genuine.format,
  });
  assert.equal(parseBackupText(reordered).checksum, genuine.checksum.value);
});

test("state validation rejects wrong version, secret/user fields and bad shapes", () => {
  const { day, month } = todayKeys();
  const good = () => ({ version: 1, tokens: { phone1: { days: { [day]: 1 }, months: { [month]: 0.01 } } } });
  const cases = [
    [{ ...good(), version: 2 }, /only handles version 1/],
    [{ ...good(), apiKey: PROVIDER_KEY }, /forbidden field "apiKey"/],
    [{ version: 1, tokens: { phone1: { days: {}, months: {}, question: "private?" } } }, /forbidden field "question"/],
    [{ version: 1, tokens: { phone1: { days: {}, months: {}, note: "x" } } }, /unexpected field "note"/],
    [{ version: 1, tokens: { phone1: { days: { [day]: -1 }, months: {} } } }, /integer between 0/],
    [{ version: 1, tokens: { phone1: { days: { [day]: 1.5 }, months: {} } } }, /integer between 0/],
    [{ version: 1, tokens: { phone1: { days: { "2026-02-30": 1 }, months: {} } } }, /invalid period key/],
    [{ version: 1, tokens: { phone1: { days: {}, months: { "2026-13": 1 } } } }, /invalid period key/],
    [{ version: 1, tokens: { phone1: { days: {}, months: { [month]: "0.01" } } } }, /must be a number/],
    [{ version: 1, tokens: { phone1: { days: {}, months: { [month]: -0.01 } } } }, /must be a number/],
    [{ version: 1, tokens: [] }, /tokens must be an object/],
    [{ version: 1 }, /missing required field "tokens"/],
    [JSON.parse('{"version":1,"tokens":{"__proto__":{"days":{},"months":{}}}}'), /invalid token id/],
    [{ version: 1, tokens: { "bad id!": { days: {}, months: {} } } }, /invalid token id/],
  ];
  for (const [state, pattern] of cases) {
    assert.throws(
      () => validateQuotaState(state),
      (error) => error instanceof QuotaOpsError && pattern.test(error.message)
        && !error.message.includes(PROVIDER_KEY),
      `expected refusal matching ${pattern}`,
    );
  }
  assert.equal(validateQuotaState(good()).version, 1);
  // Envelope-level refusals: wrong backupVersion, bad checksum shape.
  const envelope = createBackupEnvelope(good());
  assert.throws(
    () => parseBackupText(JSON.stringify({ ...envelope, backupVersion: 99 })),
    /only handles backupVersion 1/,
  );
  assert.throws(
    () => parseBackupText(JSON.stringify({
      ...envelope, checksum: { algorithm: "sha256", value: "xyz" },
    })),
    /64 lowercase hex/,
  );
});

test("raw state files need --allow-raw-state; backup of bad source writes nothing", (t) => {
  const dir = tempDir(t);
  const rawPath = join(dir, "old-cp-backup.json");
  writeFileSync(rawPath, JSON.stringify(sampleState()));

  const refused = runScript("restore-quota.mjs", ["--backup", rawPath, "--data-dir", join(dir, "a")]);
  assert.equal(refused.status, 1);
  assert.match(refused.stderr, /no checksum/);
  assert.equal(existsSync(join(dir, "a", "quota-state.json")), false);

  const allowed = restoreQuota({
    backupPath: rawPath, targetPath: join(dir, "a", "quota-state.json"), allowRawState: true,
  });
  assert.equal(allowed.rawStateWithoutChecksum, true);

  // Missing and corrupt sources: failure, and no output file is created.
  const outPath = join(dir, "should-not-exist.json");
  assert.throws(
    () => backupQuota({ statePath: join(dir, "nope", "quota-state.json"), outPath }),
    /cannot read quota state file/,
  );
  assert.equal(existsSync(outPath), false);

  const corruptDir = join(dir, "corrupt-data");
  new QuotaStore({ dataDir: corruptDir, dailyRequestLimit: 1, minuteRequestLimit: 1, monthlySpendCapUsd: 1 });
  writeFileSync(join(corruptDir, "quota-state.json"), JSON.stringify({ version: 1, tokens: {}, extra: true }));
  assert.throws(
    () => backupQuota({ statePath: join(corruptDir, "quota-state.json"), outPath }),
    /unexpected field "extra"/,
  );
  assert.equal(existsSync(outPath), false);
});

test("CLI usage errors exit 2 and --help exits 0", () => {
  const help = runScript("backup-quota.mjs", ["--help"]);
  assert.equal(help.status, 0);
  assert.match(help.stdout, /--out <backup-file>/);
  assert.equal(runScript("backup-quota.mjs", ["--bogus"]).status, 2, "unknown flag");

  // Same exit-code mapping in-process for the remaining usage shapes.
  const captured = { stdout: "", stderr: "" };
  const originalStdout = process.stdout.write;
  const originalStderr = process.stderr.write;
  process.stdout.write = (chunk) => { captured.stdout += chunk; return true; };
  process.stderr.write = (chunk) => { captured.stderr += chunk; return true; };
  try {
    const spec = {
      usage: "Usage: test", valueFlags: ["--out"], booleanFlags: ["--force"],
      run: () => { throw new QuotaOpsError("--out is required.", "usage"); },
    };
    assert.equal(runCli({ argv: [], ...spec }), 2, "missing required flag");
    assert.equal(runCli({ argv: ["--help"], ...spec }), 0);
    assert.equal(
      runCli({ argv: ["--force"], ...spec, run: () => ({ action: "x" }) }), 0,
    );
  } finally {
    process.stdout.write = originalStdout;
    process.stderr.write = originalStderr;
  }
  assert.match(captured.stderr, /--out is required/);
  assert.throws(
    () => parseCliArgs(["--out", "a", "--out", "b"], { valueFlags: ["--out"] }),
    /more than once/,
  );
  assert.throws(
    () => parseCliArgs(["--out"], { valueFlags: ["--out"] }),
    /requires a value/,
  );
  assert.throws(
    () => parseCliArgs(["positional"], { valueFlags: ["--out"] }),
    /unknown argument/,
  );
});

// ------------------------------------------------------------- load / chaos

function providerConfig(overrides = {}) {
  return {
    host: "127.0.0.1",
    port: 0,
    deviceTokens: [{ id: "phone1", token: TOKEN }],
    providerMode: "openai-compatible",
    providerBaseUrl: "https://provider.example/v1",
    providerApiKey: PROVIDER_KEY,
    providerModel: "openai/gpt-4o-mini",
    allowedModels: ["openai/gpt-4o-mini"],
    allowedOrigins: ["http://localhost:4173"],
    dailyRequestLimit: 100,
    minuteRequestLimit: 100,
    monthlySpendCapUsd: 5,
    estimatedCostUsd: 0.01,
    providerTimeoutMs: 1000, // config minimum; timeouts below are real timers
    ...overrides,
  };
}

async function withServer(config, deps, run) {
  const logs = [];
  const server = createBrokerServer(config, { logger: (entry) => logs.push(entry), ...deps });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    await run({ server, logs, baseUrl: `http://127.0.0.1:${server.address().port}` });
  } finally {
    await server.broker.shutdown(500);
    server.closeAllConnections?.();
  }
}

function ask(baseUrl, token = TOKEN) {
  return fetch(`${baseUrl}/v1/ask`, {
    method: "POST",
    headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
    body: JSON.stringify(validAsk),
  });
}

async function usage(baseUrl) {
  return (await fetch(`${baseUrl}/v1/usage`, {
    headers: { authorization: `Bearer ${TOKEN}` },
  })).json();
}

function providerOk(cost = 0.01) {
  return {
    ok: true,
    status: 200,
    headers: new Headers(),
    text: async () => JSON.stringify({
      choices: [{ message: { content: "The sign says Bus Stand." } }],
      usage: { prompt_tokens: 100, completion_tokens: 10, cost },
    }),
  };
}

test("concurrent asks keep exact durable quota/spend accounting", async (t) => {
  const dataDir = join(tempDir(t), "data");
  const config = providerConfig({ dataDir, dailyRequestLimit: 15 });
  let calls = 0;
  const jitteredProvider = async () => {
    const n = calls;
    calls += 1;
    await new Promise((resolve) => setTimeout(resolve, (n % 5) * 10));
    return providerOk(0.01);
  };

  await withServer(config, { fetchImpl: jitteredProvider }, async ({ baseUrl, logs }) => {
    const [valid, unauthenticated] = await Promise.all([
      Promise.all(Array.from({ length: 30 }, () => ask(baseUrl))),
      Promise.all(Array.from({ length: 6 }, () => ask(baseUrl, "wrong-token"))),
    ]);
    const bodies = await Promise.all(valid.map((response) => response.json()));
    const ok = valid.filter((response) => response.status === 200);
    const limited = valid.filter((response) => response.status === 429);
    assert.equal(ok.length, 15, "exactly the daily limit succeeds");
    assert.equal(limited.length, 15);
    assert.ok(bodies.filter((body) => body.error).every(
      (body) => body.error === "daily_request_limit_reached",
    ));
    assert.ok(unauthenticated.every((response) => response.status === 401));
    await Promise.all(unauthenticated.map((response) => response.text()));
    assert.equal(calls, 15, "provider is never called for rejected requests");

    const after = await usage(baseUrl);
    assert.equal(after.dailyUsed, 15, "unauthenticated load consumed no quota");
    assert.equal(after.monthSpendUsd, 0.15);
    assert.equal(after.reservedUsd, 0);

    const { day, month } = todayKeys();
    const onDisk = JSON.parse(readFileSync(join(dataDir, "quota-state.json"), "utf8"));
    assert.equal(onDisk.tokens.phone1.days[day], 15, "disk count matches memory");
    assert.equal(onDisk.tokens.phone1.months[month], 0.15, "disk spend matches memory");

    const askLogs = logs.filter((entry) => entry.route === "/v1/ask");
    assert.equal(askLogs.length, 36, "one structured log line per request");
    assert.equal(askLogs.filter((entry) => entry.status === 200).length, 15);
    assert.equal(
      askLogs.filter((entry) => entry.status === 200)
        .reduce((sum, entry) => sum + entry.costUsd, 0).toFixed(8),
      "0.15000000",
      "logged settled cost sums to the accounted spend",
    );
  });

  // Restart over the same durable directory: limits still enforced exactly.
  await withServer(config, { fetchImpl: async () => providerOk() }, async ({ baseUrl }) => {
    assert.equal((await usage(baseUrl)).dailyUsed, 15);
    const blocked = await ask(baseUrl);
    assert.equal(blocked.status, 429);
    assert.equal((await blocked.json()).error, "daily_request_limit_reached");
  });
});

test("mixed provider chaos: mapping, reservation release, recovery", async () => {
  // Deterministic outcome plan assigned in provider-call order; arrival
  // order of the concurrent batch does not change the counts.
  const plan = [
    "ok", "ok", "ok", "ok",
    "rate_limited", "rate_limited", "rate_limited",
    "unavailable", "unavailable",
    "auth",
    "timeout", "timeout",
  ];
  let calls = 0;
  const chaosProvider = async (url, options) => {
    const kind = plan[calls] ?? "ok"; // recovery request after the batch
    calls += 1;
    if (kind === "ok") return providerOk(0.01);
    if (kind === "timeout") {
      // Hang until the broker's own AbortController fires (real timer).
      return new Promise((resolve, reject) => {
        options.signal.addEventListener("abort", () => {
          const error = new Error("aborted");
          error.name = "AbortError";
          reject(error);
        });
      });
    }
    const status = { rate_limited: 429, unavailable: 500, auth: 401 }[kind];
    return {
      ok: false,
      status,
      headers: new Headers(kind === "rate_limited" ? { "retry-after": "7" } : {}),
      text: async () => JSON.stringify({ error: { message: `internal ${PROVIDER_KEY}` } }),
    };
  };

  await withServer(providerConfig(), { fetchImpl: chaosProvider }, async ({ baseUrl, logs }) => {
    const started = Date.now();
    const responses = await Promise.all(plan.map(() => ask(baseUrl)));
    const elapsedMs = Date.now() - started;
    const texts = await Promise.all(responses.map((response) => response.text()));
    const bodies = texts.map((text) => JSON.parse(text));

    const countBy = (values) => values.reduce(
      (acc, value) => ({ ...acc, [value]: (acc[value] ?? 0) + 1 }), {},
    );
    assert.deepEqual(countBy(responses.map((r) => r.status)), { 200: 4, 429: 3, 502: 3, 504: 2 });
    assert.deepEqual(countBy(bodies.map((body) => body.error ?? "ok")), {
      ok: 4,
      provider_rate_limited: 3,
      provider_unavailable: 2,
      provider_auth_error: 1,
      provider_timeout: 2,
    });
    assert.ok(elapsedMs >= 900, `timeouts waited for the real 1s provider timer (${elapsedMs}ms)`);
    assert.ok(texts.every((text) => !text.includes(PROVIDER_KEY)), "no provider internals leak");
    const rateLimited = responses.filter((r) => r.status === 429);
    assert.ok(rateLimited.every((r) => r.headers.get("retry-after") === "7"));

    const after = await usage(baseUrl);
    assert.equal(after.dailyUsed, plan.length, "every attempt counts toward the daily limit");
    assert.equal(after.monthSpendUsd, 0.04, "only successful calls settle spend");
    assert.equal(after.reservedUsd, 0, "all failed reservations were released");

    const askLogs = logs.filter((entry) => entry.route === "/v1/ask");
    assert.equal(askLogs.length, plan.length);
    assert.deepEqual(countBy(askLogs.map((entry) => entry.providerError ?? "ok")), {
      ok: 4, rate_limited: 3, unavailable: 2, auth: 1, timeout: 2,
    });
    assert.equal(JSON.stringify(logs).includes(PROVIDER_KEY), false);

    // The broker recovers immediately after the chaos batch.
    const recovery = await ask(baseUrl);
    assert.equal(recovery.status, 200);
    assert.equal((await usage(baseUrl)).monthSpendUsd, 0.05);
  });
});

test("provider Retry-After is clamped and garbage values are dropped", async () => {
  const retryAfters = ["99999", "tomorrow", "-5"];
  let calls = 0;
  const fetchImpl = async () => {
    const retryAfter = retryAfters[calls];
    calls += 1;
    return {
      ok: false,
      status: 429,
      headers: new Headers({ "retry-after": retryAfter }),
      text: async () => "{}",
    };
  };
  await withServer(providerConfig(), { fetchImpl }, async ({ baseUrl }) => {
    const clamped = await ask(baseUrl);
    assert.equal(clamped.status, 429);
    assert.equal(clamped.headers.get("retry-after"), "3600", "absurd values clamp to one hour");
    for (let i = 0; i < 2; i += 1) {
      const response = await ask(baseUrl);
      assert.equal(response.status, 429);
      assert.equal((await response.json()).error, "provider_rate_limited");
      assert.equal(response.headers.get("retry-after"), null, "unparseable values are not forwarded");
    }
    assert.equal((await usage(baseUrl)).reservedUsd, 0);
  });
});
