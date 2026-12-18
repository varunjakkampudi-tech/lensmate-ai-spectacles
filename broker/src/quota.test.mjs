import test from "node:test";
import assert from "node:assert/strict";
import { chmodSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { QuotaStore, QuotaStoreError } from "./quota.mjs";

function tempDir(t) {
  const dir = mkdtempSync(join(tmpdir(), "lensmate-quota-"));
  t.after(() => {
    chmodSync(dir, 0o700);
    rmSync(dir, { recursive: true, force: true });
  });
  return dir;
}

function store(overrides = {}) {
  return new QuotaStore({
    dailyRequestLimit: 100,
    minuteRequestLimit: 10,
    monthlySpendCapUsd: 5,
    ...overrides,
  });
}

test("reserve/settle/release accounting", () => {
  const quota = store();
  const first = quota.reserve("phone1", 0.01);
  assert.equal(first.ok, true);
  assert.equal(quota.usageFor("phone1").dailyUsed, 1);
  assert.equal(quota.usageFor("phone1").reservedUsd, 0.01);

  quota.settle(first.reservation, 0.004);
  assert.equal(quota.usageFor("phone1").monthSpendUsd, 0.004);
  assert.equal(quota.usageFor("phone1").reservedUsd, 0);

  const second = quota.reserve("phone1", 0.01);
  quota.release(second.reservation);
  assert.equal(quota.usageFor("phone1").monthSpendUsd, 0.004);
  assert.equal(quota.usageFor("phone1").dailyUsed, 2, "daily count is not refunded on release");
});

test("settle without a reported cost charges the estimate", () => {
  const quota = store();
  const { reservation } = quota.reserve("phone1", 0.01);
  quota.settle(reservation, null);
  assert.equal(quota.usageFor("phone1").monthSpendUsd, 0.01);
});

test("daily and minute limits are per-token", () => {
  const quota = store({ dailyRequestLimit: 2, minuteRequestLimit: 1 });
  assert.equal(quota.reserve("phone1", 0).ok, true);
  const minuteBlocked = quota.reserve("phone1", 0);
  assert.equal(minuteBlocked.ok, false);
  assert.equal(minuteBlocked.error, "minute_request_limit_reached");
  assert.ok(minuteBlocked.retryAfterSeconds >= 1);
  assert.equal(quota.reserve("phone2", 0).ok, true, "other token unaffected");
});

test("minute window expires and day rolls over (injected clock)", () => {
  let now = new Date("2026-12-17T23:59:30Z");
  const quota = store({ dailyRequestLimit: 1, minuteRequestLimit: 10, now: () => now });
  assert.equal(quota.reserve("phone1", 0).ok, true);
  assert.equal(quota.reserve("phone1", 0).error, "daily_request_limit_reached");
  now = new Date("2026-12-18T00:00:10Z");
  assert.equal(quota.reserve("phone1", 0).ok, true, "new UTC day resets the daily count");
});

test("monthly spend cap counts settled spend plus in-flight reservations", () => {
  const quota = store({ monthlySpendCapUsd: 1 });
  const a = quota.reserve("phone1", 0.4);
  const b = quota.reserve("phone1", 0.4);
  assert.equal(a.ok && b.ok, true);
  const blocked = quota.reserve("phone1", 0.4);
  assert.equal(blocked.ok, false);
  assert.equal(blocked.error, "monthly_spend_cap_reached");
  quota.release(a.reservation);
  assert.equal(quota.reserve("phone1", 0.4).ok, true, "released reservation frees cap room");
});

test("state persists across restart with 0600 permissions", (t) => {
  const dir = tempDir(t);
  const first = store({ dataDir: dir });
  const { reservation } = first.reserve("phone1", 0.01);
  first.settle(reservation, 0.007);

  const statePath = join(dir, "quota-state.json");
  assert.equal(statSync(statePath).mode & 0o777, 0o600);
  const onDisk = readFileSync(statePath, "utf8");
  assert.equal(onDisk.includes("phone1"), true);
  assert.doesNotMatch(onDisk, /question|image|bearer|secret/i);

  const restarted = store({ dataDir: dir });
  const usage = restarted.usageFor("phone1");
  assert.equal(usage.dailyUsed, 1);
  assert.equal(usage.monthSpendUsd, 0.007);
  assert.equal(usage.monthSpendTotalUsd, 0.007);
});

test("corrupt state file fails closed at startup", (t) => {
  const dir = tempDir(t);
  writeFileSync(join(dir, "quota-state.json"), "{not json");
  assert.throws(() => store({ dataDir: dir }), QuotaStoreError);

  writeFileSync(join(dir, "quota-state.json"), JSON.stringify({ version: 99, tokens: {} }));
  assert.throws(() => store({ dataDir: dir }), /unrecognised shape/);

  writeFileSync(
    join(dir, "quota-state.json"),
    JSON.stringify({ version: 1, tokens: { phone1: { days: { "2026-12-17": -5 }, months: {} } } }),
  );
  assert.throws(() => store({ dataDir: dir }), /corrupt/);
});

test("unwritable state directory fails closed instead of running unaccounted", (t) => {
  const dir = tempDir(t);
  const quota = store({ dataDir: dir });
  assert.equal(quota.reserve("phone1", 0).ok, true);
  // Simulate a broken state location (works even as root, unlike chmod):
  // replace the directory with a regular file so persists fail.
  rmSync(dir, { recursive: true, force: true });
  writeFileSync(dir, "not a directory");
  const blocked = quota.reserve("phone1", 0);
  assert.equal(blocked.ok, false);
  assert.equal(blocked.error, "quota_store_unavailable");
  assert.equal(quota.checkWritable(), false);
  assert.equal(quota.usageFor("phone1").dailyUsed, 1, "failed reservation rolled back");
});

test("strict state validation: arrays, bad period keys, reserved ids fail closed", (t) => {
  const dir = tempDir(t);
  const write = (value) => writeFileSync(join(dir, "quota-state.json"), JSON.stringify(value));
  write({ version: 1, tokens: [] });
  assert.throws(() => store({ dataDir: dir }), QuotaStoreError);
  write({ version: 1, tokens: { phone1: { days: { "2026-13-40": 1 }, months: {} } } });
  assert.throws(() => store({ dataDir: dir }), QuotaStoreError);
  write(JSON.parse('{"version":1,"tokens":{"__proto__":{"days":{},"months":{}}}}'));
  assert.throws(() => store({ dataDir: dir }), QuotaStoreError);
  write({ version: 1, tokens: { phone1: { days: {}, months: {}, extra: 1 } } });
  assert.throws(() => store({ dataDir: dir }), QuotaStoreError);
});

test("a reserved token id in memory cannot pollute the prototype chain", () => {
  const quota = store();
  assert.equal(quota.reserve("__proto__", 0).ok, true);
  assert.equal(quota.usageFor("__proto__").dailyUsed, 1);
  assert.equal({}.dailyUsed, undefined);
  assert.equal(Object.prototype.days, undefined);
});
