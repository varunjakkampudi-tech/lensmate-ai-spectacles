// Durable quota and spend accounting for a single self-hosted broker.
//
// Design (single process, single VPS — deliberately not a database):
// - Authoritative state lives in memory; every mutation is persisted
//   synchronously before the request proceeds, via write-to-temp + fsync +
//   atomic rename + directory fsync. A crash therefore loses at most the
//   in-flight request, never committed accounting.
// - Reserve/settle: reserve() checks daily + per-minute + monthly-spend
//   limits and records the daily count plus a spend reservation of the
//   estimated cost, atomically (synchronous, so concurrent requests in this
//   process cannot interleave). settle() replaces the reservation with the
//   provider-reported actual cost; release() drops the reservation when the
//   provider call never happened or failed. The daily count is NOT refunded
//   once reserved: it counts attempts that reached the provider stage, which
//   is the abuse-relevant number.
// - If the provider returns no usage cost, settle() charges the estimate,
//   so spend accounting stays conservative rather than optimistic.
// - Per-minute windows are in-memory only (a restart resets them; daily and
//   monthly accounting, the limits that protect money, are durable).
// - Corrupt or unwritable state fails closed: construction throws on a
//   corrupt file, and a failed persist marks the store unhealthy so further
//   asks are refused (503) instead of running unaccounted.
// - State file holds only token ids, dates, counts and USD amounts — no
//   tokens, questions, images or answers. Written mode 0600 in a 0700 dir.

import { accessSync, constants, existsSync, fsyncSync, mkdirSync, openSync, closeSync, readFileSync, renameSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { randomBytes } from "node:crypto";
import { validateQuotaState } from "./quota-ops.mjs";

export class QuotaStoreError extends Error {
  constructor(message) {
    super(message);
    this.name = "QuotaStoreError";
  }
}

const STATE_VERSION = 1;

export class QuotaStore {
  /**
   * @param {object} options
   * @param {string} [options.dataDir] directory for quota-state.json; omit for in-memory only (dev/tests)
   * @param {number} options.dailyRequestLimit per-token daily request cap
   * @param {number} options.minuteRequestLimit per-token per-minute request cap
   * @param {number} options.monthlySpendCapUsd global monthly spend cap (all tokens)
   * @param {() => Date} [options.now] clock injection for tests
   */
  constructor({ dataDir = "", dailyRequestLimit, minuteRequestLimit, monthlySpendCapUsd, now = () => new Date() }) {
    this.dataDir = dataDir || "";
    this.statePath = this.dataDir ? join(this.dataDir, "quota-state.json") : "";
    this.dailyRequestLimit = dailyRequestLimit;
    this.minuteRequestLimit = minuteRequestLimit;
    this.monthlySpendCapUsd = monthlySpendCapUsd;
    this.now = now;
    this.minuteWindows = new Map(); // tokenId -> number[] timestamps (ms)
    this.reservedUsd = 0; // in-flight reservations for the current month
    this.healthy = true;
    this.state = { version: STATE_VERSION, tokens: {} };

    if (this.dataDir) {
      mkdirSync(this.dataDir, { recursive: true, mode: 0o700 });
      if (existsSync(this.statePath)) {
        this.state = this.#load();
      } else {
        this.#persist(); // prove writability at startup, fail fast otherwise
      }
    }
  }

  /**
   * Attempt to reserve one request for a token.
   * Returns { ok: true, reservation } or
   * { ok: false, error, retryAfterSeconds? } where error is one of
   * daily_request_limit_reached | minute_request_limit_reached |
   * monthly_spend_cap_reached | quota_store_unavailable.
   */
  reserve(tokenId, estimatedCostUsd) {
    if (!this.healthy) return { ok: false, error: "quota_store_unavailable" };
    const now = this.now();
    const day = dayKey(now);
    const month = monthKey(now);
    const tokenState = this.#tokenState(tokenId);

    if ((tokenState.days[day] ?? 0) >= this.dailyRequestLimit) {
      return { ok: false, error: "daily_request_limit_reached", retryAfterSeconds: secondsToNextUtcDay(now) };
    }
    const window = this.#prunedMinuteWindow(tokenId, now.getTime());
    if (window.length >= this.minuteRequestLimit) {
      const retryAfterSeconds = Math.max(1, Math.ceil((window[0] + 60_000 - now.getTime()) / 1000));
      return { ok: false, error: "minute_request_limit_reached", retryAfterSeconds };
    }
    const monthSpend = this.#totalMonthSpend(month);
    if (monthSpend + this.reservedUsd + estimatedCostUsd > this.monthlySpendCapUsd) {
      return { ok: false, error: "monthly_spend_cap_reached", retryAfterSeconds: secondsToNextUtcMonth(now) };
    }

    tokenState.days[day] = (tokenState.days[day] ?? 0) + 1;
    this.#pruneOldPeriods(tokenState, day, month);
    try {
      this.#persist();
    } catch {
      // Roll back the in-memory count so memory and disk stay consistent,
      // and fail closed from now on.
      tokenState.days[day] -= 1;
      this.healthy = false;
      return { ok: false, error: "quota_store_unavailable" };
    }
    window.push(now.getTime());
    this.reservedUsd = roundUsd(this.reservedUsd + estimatedCostUsd);
    return {
      ok: true,
      reservation: { tokenId, month, estimatedCostUsd, settled: false },
    };
  }

  /** Settle a reservation with the actual provider cost (or the estimate). */
  settle(reservation, actualCostUsd) {
    if (!reservation || reservation.settled) return;
    reservation.settled = true;
    this.reservedUsd = roundUsd(Math.max(0, this.reservedUsd - reservation.estimatedCostUsd));
    const cost = Number.isFinite(actualCostUsd) && actualCostUsd >= 0
      ? actualCostUsd
      : reservation.estimatedCostUsd;
    if (cost === 0) return;
    const tokenState = this.#tokenState(reservation.tokenId);
    tokenState.months[reservation.month] = roundUsd((tokenState.months[reservation.month] ?? 0) + cost);
    try {
      this.#persist();
    } catch {
      // The provider already charged us; keep the in-memory figure (it is
      // the conservative one) and fail closed for subsequent requests.
      this.healthy = false;
    }
  }

  /** Drop a reservation without charging spend (provider call failed). */
  release(reservation) {
    if (!reservation || reservation.settled) return;
    reservation.settled = true;
    this.reservedUsd = roundUsd(Math.max(0, this.reservedUsd - reservation.estimatedCostUsd));
  }

  /** Snapshot for GET /v1/usage (own token) and readiness checks. */
  usageFor(tokenId) {
    const now = this.now();
    const day = dayKey(now);
    const month = monthKey(now);
    const tokenState = Object.hasOwn(this.state.tokens, tokenId)
      ? this.state.tokens[tokenId]
      : { days: {}, months: {} };
    return {
      tokenId,
      day,
      dailyUsed: tokenState.days[day] ?? 0,
      dailyLimit: this.dailyRequestLimit,
      minuteUsed: this.#prunedMinuteWindow(tokenId, now.getTime()).length,
      minuteLimit: this.minuteRequestLimit,
      month,
      monthSpendUsd: roundUsd(tokenState.months[month] ?? 0),
      monthSpendTotalUsd: roundUsd(this.#totalMonthSpend(month)),
      monthlySpendCapUsd: this.monthlySpendCapUsd,
      reservedUsd: roundUsd(this.reservedUsd),
    };
  }

  /** Readiness: healthy and (if durable) the state directory is writable. */
  checkWritable() {
    if (!this.healthy) return false;
    if (!this.dataDir) return true;
    try {
      if (!statSync(this.dataDir).isDirectory()) return false;
      accessSync(this.dataDir, constants.W_OK);
      return true;
    } catch {
      return false;
    }
  }

  #tokenState(tokenId) {
    if (!Object.hasOwn(this.state.tokens, tokenId)) {
      // defineProperty so even a reserved id cannot hit the prototype chain.
      Object.defineProperty(this.state.tokens, tokenId, {
        value: { days: {}, months: {} }, enumerable: true, writable: true, configurable: true,
      });
    }
    return this.state.tokens[tokenId];
  }

  #totalMonthSpend(month) {
    let total = 0;
    for (const tokenState of Object.values(this.state.tokens)) total += tokenState.months[month] ?? 0;
    return roundUsd(total);
  }

  #prunedMinuteWindow(tokenId, nowMs) {
    const window = (this.minuteWindows.get(tokenId) ?? []).filter((time) => nowMs - time < 60_000);
    this.minuteWindows.set(tokenId, window);
    return window;
  }

  #pruneOldPeriods(tokenState, currentDay, currentMonth) {
    for (const day of Object.keys(tokenState.days)) {
      if (day < addDays(currentDay, -2)) delete tokenState.days[day];
    }
    for (const month of Object.keys(tokenState.months)) {
      if (month < addMonths(currentMonth, -2)) delete tokenState.months[month];
    }
  }

  #load() {
    let parsed;
    try {
      parsed = JSON.parse(readFileSync(this.statePath, "utf8"));
    } catch (error) {
      throw new QuotaStoreError(
        `quota state file ${this.statePath} is corrupt or has an unrecognised shape (${error.message}); refusing to start unaccounted. ` +
          "Restore it from backup or delete it to reset accounting deliberately.",
      );
    }
    // Same strict validation as backup/restore (shape, token ids, real
    // date/month keys, numeric ranges, no extra/secret-shaped fields), so
    // state the broker accepts is always state the ops tools accept.
    try {
      validateQuotaState(parsed, "quota state file");
    } catch (error) {
      throw new QuotaStoreError(
        `quota state file ${this.statePath} is corrupt or has an unrecognised shape (${error.message}); refusing to start unaccounted. ` +
          "Restore it from backup or delete it to reset accounting deliberately.",
      );
    }
    return parsed;
  }

  #persist() {
    if (!this.dataDir) return;
    const tmpPath = `${this.statePath}.tmp-${process.pid}-${randomBytes(6).toString("hex")}`;
    // "wx": never follow a pre-planted symlink at the temp path.
    writeFileSync(tmpPath, `${JSON.stringify(this.state)}\n`, { mode: 0o600, flag: "wx" });
    const fileFd = openSync(tmpPath, "r");
    try {
      fsyncSync(fileFd);
    } finally {
      closeSync(fileFd);
    }
    renameSync(tmpPath, this.statePath);
    const dirFd = openSync(this.dataDir, "r");
    try {
      fsyncSync(dirFd);
    } finally {
      closeSync(dirFd);
    }
  }
}

function roundUsd(value) {
  return Math.round(value * 1e8) / 1e8;
}

export function dayKey(date) {
  return date.toISOString().slice(0, 10);
}

export function monthKey(date) {
  return date.toISOString().slice(0, 7);
}

function addDays(day, delta) {
  const date = new Date(`${day}T00:00:00Z`);
  date.setUTCDate(date.getUTCDate() + delta);
  return dayKey(date);
}

function addMonths(month, delta) {
  const [year, monthNumber] = month.split("-").map(Number);
  const date = new Date(Date.UTC(year, monthNumber - 1 + delta, 1));
  return monthKey(date);
}

function secondsToNextUtcDay(now) {
  const next = new Date(now);
  next.setUTCHours(24, 0, 0, 0);
  return Math.max(1, Math.ceil((next.getTime() - now.getTime()) / 1000));
}

function secondsToNextUtcMonth(now) {
  const next = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() + 1, 1));
  return Math.max(1, Math.ceil((next.getTime() - now.getTime()) / 1000));
}
