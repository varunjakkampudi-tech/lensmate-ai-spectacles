// Quota-state backup/restore primitives (used by broker/scripts/*.mjs).
//
// A backup is a small JSON envelope around the exact quota state the broker
// persists (see quota.mjs):
//
//   {
//     "format": "lensmate-broker-quota-backup",
//     "backupVersion": 1,
//     "createdAt": "<ISO timestamp>",
//     "checksum": { "algorithm": "sha256", "value": "<hex>" },
//     "state": { "version": 1, "tokens": { ... } }
//   }
//
// The checksum covers the canonical JSON of `state` (object keys sorted
// recursively), so reformatting a backup does not break verification but
// changing any count or amount does. Restore writes only `state` back to
// quota-state.json, so the broker needs no backup-format knowledge.
//
// Safety rules enforced here:
// - Strict shape validation (version, token ids, date/month keys, numeric
//   ranges, entry caps). Any extra field is refused; fields that look like
//   secrets or user content get a specific refusal. A valid state contains
//   no string values at all, so there is nowhere for a token, provider key,
//   question, image or answer to hide. Error messages never echo values.
// - Atomic writes: temp file in the destination directory (mode 0600),
//   fsync, then publish, then directory fsync. Without `force`, publishing
//   uses link(2), which fails if the destination exists — so "refuse to
//   overwrite" holds even against a racing writer. With `force`, rename(2)
//   replaces the destination atomically (a symlink destination is replaced,
//   never followed).
// - Everything is validated before anything is written, and the written
//   file is re-read and re-validated before success is reported.
//
// Operational caveats (see broker/docs/operations.md):
// - Backup may run while the broker is up: quota-state.json is replaced
//   atomically by the broker, so a backup reads one consistent snapshot.
//   A request in flight at that moment may settle after the snapshot, so
//   the backup can understate spend by that one request's cost.
// - Restore must run with the broker stopped: the running broker keeps
//   authoritative state in memory and would overwrite the restored file
//   on its next mutation. There is no lock file to detect this; the CLI
//   prints a warning instead.

import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import {
  closeSync, fsyncSync, linkSync, mkdirSync, openSync, readFileSync,
  renameSync, statSync, unlinkSync, writeSync,
} from "node:fs";
import { basename, dirname, join } from "node:path";

// Keep in sync with STATE_VERSION in quota.mjs (not exported there).
export const QUOTA_STATE_VERSION = 1;
export const BACKUP_FORMAT = "lensmate-broker-quota-backup";
export const BACKUP_VERSION = 1;

// Real state is tiny (a few pruned day/month entries per token). Caps exist
// so a wrong or hostile file is refused before it is parsed into memory.
export const MAX_STATE_FILE_BYTES = 10 * 1024 * 1024;
const MAX_TOKENS = 1000;
const MAX_PERIOD_ENTRIES_PER_TOKEN = 1000;
const MAX_DAILY_COUNT = 1_000_000;
const MAX_MONTH_SPEND_USD = 100_000;

const TOKEN_ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/; // same as config.mjs
const RESERVED_TOKEN_IDS = new Set(["__proto__", "constructor", "prototype"]);
const DAY_KEY_PATTERN = /^\d{4}-\d{2}-\d{2}$/;
const MONTH_KEY_PATTERN = /^\d{4}-\d{2}$/;
const CHECKSUM_PATTERN = /^[0-9a-f]{64}$/;
// Extra fields matching this are called out as possible secrets/user content.
const FORBIDDEN_FIELD_PATTERN =
  /^(api[-_]?key|authorization|auth|bearer|password|passwd|secret|token|access[-_]?token|refresh[-_]?token|private[-_]?key|question|image|imageDataUrl|answer|claim|sources?)$/i;

export class QuotaOpsError extends Error {
  constructor(message, code = "quota_ops_error") {
    super(message);
    this.name = "QuotaOpsError";
    this.code = code; // "usage" | "already_exists" | "validation" | "io" | ...
  }
}

function fail(message, code = "validation") {
  throw new QuotaOpsError(message, code);
}

// ---------------------------------------------------------------- validation

function isPlainObject(value) {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function checkKeys(object, allowed, label) {
  for (const key of Object.keys(object)) {
    if (allowed.includes(key)) continue;
    if (FORBIDDEN_FIELD_PATTERN.test(key)) {
      fail(
        `${label} contains forbidden field "${key}"; quota state must never contain ` +
          "secrets or user content (value not shown). Refusing.",
      );
    }
    fail(`${label} contains unexpected field "${key}"; refusing.`);
  }
  for (const key of allowed) {
    if (!Object.hasOwn(object, key)) fail(`${label} is missing required field "${key}".`);
  }
}

function isRealDayKey(key) {
  if (!DAY_KEY_PATTERN.test(key)) return false;
  const [year, month, day] = key.split("-").map(Number);
  if (year < 2000 || year > 2100) return false;
  const date = new Date(Date.UTC(year, month - 1, day));
  return date.getUTCFullYear() === year && date.getUTCMonth() === month - 1 && date.getUTCDate() === day;
}

function isRealMonthKey(key) {
  if (!MONTH_KEY_PATTERN.test(key)) return false;
  const [year, month] = key.split("-").map(Number);
  return year >= 2000 && year <= 2100 && month >= 1 && month <= 12;
}

/**
 * Validate a parsed quota state object exactly as the broker writes it.
 * Throws QuotaOpsError on any problem; returns the state unchanged.
 */
export function validateQuotaState(state, label = "quota state") {
  if (!isPlainObject(state)) fail(`${label} must be a JSON object.`);
  checkKeys(state, ["version", "tokens"], label);
  if (state.version !== QUOTA_STATE_VERSION) {
    fail(
      `${label} has version ${JSON.stringify(state.version) ?? "unknown"}; ` +
        `this tool only handles version ${QUOTA_STATE_VERSION}. ` +
        "Upgrade the tool/broker together rather than editing the file by hand.",
    );
  }
  if (!isPlainObject(state.tokens)) fail(`${label}.tokens must be an object keyed by token id.`);
  const tokenIds = Object.keys(state.tokens);
  if (tokenIds.length > MAX_TOKENS) {
    fail(`${label} has ${tokenIds.length} token entries; the sanity cap is ${MAX_TOKENS}. Refusing.`);
  }
  for (const tokenId of tokenIds) {
    if (!TOKEN_ID_PATTERN.test(tokenId) || RESERVED_TOKEN_IDS.has(tokenId)) {
      fail(`${label} has an invalid token id (value not shown); refusing.`);
    }
    const tokenState = state.tokens[tokenId];
    const tokenLabel = `${label}.tokens["${tokenId}"]`;
    if (!isPlainObject(tokenState)) fail(`${tokenLabel} must be an object.`);
    checkKeys(tokenState, ["days", "months"], tokenLabel);
    validatePeriods(tokenState.days, `${tokenLabel}.days`, isRealDayKey, "YYYY-MM-DD", (value, key) => {
      if (!Number.isInteger(value) || value < 0 || value > MAX_DAILY_COUNT) {
        fail(`${tokenLabel}.days["${key}"] must be an integer between 0 and ${MAX_DAILY_COUNT}.`);
      }
    });
    validatePeriods(tokenState.months, `${tokenLabel}.months`, isRealMonthKey, "YYYY-MM", (value, key) => {
      if (typeof value !== "number" || !Number.isFinite(value) || value < 0 || value > MAX_MONTH_SPEND_USD) {
        fail(`${tokenLabel}.months["${key}"] must be a number between 0 and ${MAX_MONTH_SPEND_USD}.`);
      }
    });
  }
  return state;
}

function validatePeriods(periods, label, isValidKey, keyFormat, validateValue) {
  if (!isPlainObject(periods)) fail(`${label} must be an object keyed by ${keyFormat}.`);
  const keys = Object.keys(periods);
  if (keys.length > MAX_PERIOD_ENTRIES_PER_TOKEN) {
    fail(`${label} has ${keys.length} entries; the sanity cap is ${MAX_PERIOD_ENTRIES_PER_TOKEN}. Refusing.`);
  }
  for (const key of keys) {
    if (!isValidKey(key)) fail(`${label} has an invalid period key (expected ${keyFormat}); refusing.`);
    validateValue(periods[key], key);
  }
}

// ------------------------------------------------------------------ checksum

/** Canonical JSON: object keys sorted recursively, no whitespace. */
export function canonicalJson(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const entries = Object.keys(value)
    .sort()
    .map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`);
  return `{${entries.join(",")}}`;
}

/** SHA-256 (hex) of the canonical JSON of a quota state. */
export function checksumQuotaState(state) {
  return createHash("sha256").update(canonicalJson(state), "utf8").digest("hex");
}

// ------------------------------------------------------------------- parsing

function parseJsonText(text, label) {
  if (typeof text !== "string" || text.trim() === "") fail(`${label} is empty.`);
  if (Buffer.byteLength(text, "utf8") > MAX_STATE_FILE_BYTES) {
    fail(`${label} is larger than ${MAX_STATE_FILE_BYTES} bytes; refusing.`);
  }
  try {
    return JSON.parse(text);
  } catch {
    fail(`${label} is not valid JSON; refusing. (Contents not shown.)`);
  }
}

/** Parse and validate raw quota-state.json text. */
export function parseQuotaStateText(text, label = "quota state file") {
  const parsed = parseJsonText(text, label);
  if (isPlainObject(parsed) && parsed.format === BACKUP_FORMAT) {
    fail(
      `${label} is a backup envelope, not a raw quota-state.json. ` +
        "Use restore-quota.mjs to restore it, or point this tool at the live state file.",
    );
  }
  return validateQuotaState(parsed, label);
}

/**
 * Parse and validate a backup file's text.
 * Returns { state, checksum, createdAt, raw }.
 * A raw quota-state.json (e.g. copied by an old cron `cp`) is refused unless
 * allowRawState is set, because it carries no checksum to verify.
 */
export function parseBackupText(text, { allowRawState = false } = {}, label = "backup file") {
  const parsed = parseJsonText(text, label);
  if (!isPlainObject(parsed)) fail(`${label} must contain a JSON object.`);
  if (parsed.format !== BACKUP_FORMAT) {
    // Maybe a raw state file from before this tool existed.
    if (Object.hasOwn(parsed, "version") && Object.hasOwn(parsed, "tokens") && !Object.hasOwn(parsed, "format")) {
      if (!allowRawState) {
        fail(
          `${label} looks like a raw quota-state.json with no checksum. ` +
            "Refusing by default; re-run with --allow-raw-state only if you trust its origin, " +
            "or take a fresh backup with backup-quota.mjs.",
        );
      }
      const state = validateQuotaState(parsed, label);
      return { state, checksum: checksumQuotaState(state), createdAt: null, raw: true };
    }
    fail(`${label} is not a ${BACKUP_FORMAT} file; refusing.`);
  }
  checkKeys(parsed, ["format", "backupVersion", "createdAt", "checksum", "state"], label);
  if (parsed.backupVersion !== BACKUP_VERSION) {
    fail(
      `${label} has backupVersion ${JSON.stringify(parsed.backupVersion) ?? "unknown"}; ` +
        `this tool only handles backupVersion ${BACKUP_VERSION}.`,
    );
  }
  if (
    typeof parsed.createdAt !== "string" ||
    Number.isNaN(Date.parse(parsed.createdAt)) ||
    !/^\d{4}-\d{2}-\d{2}T/.test(parsed.createdAt)
  ) {
    fail(`${label}.createdAt must be an ISO timestamp string.`);
  }
  if (!isPlainObject(parsed.checksum)) fail(`${label}.checksum must be an object.`);
  checkKeys(parsed.checksum, ["algorithm", "value"], `${label}.checksum`);
  if (parsed.checksum.algorithm !== "sha256") {
    fail(`${label}.checksum.algorithm must be "sha256".`);
  }
  if (typeof parsed.checksum.value !== "string" || !CHECKSUM_PATTERN.test(parsed.checksum.value)) {
    fail(`${label}.checksum.value must be 64 lowercase hex characters.`);
  }
  const state = validateQuotaState(parsed.state, `${label}.state`);
  const actual = checksumQuotaState(state);
  const matches = timingSafeEqual(Buffer.from(actual, "hex"), Buffer.from(parsed.checksum.value, "hex"));
  if (!matches) {
    fail(
      `${label} checksum mismatch: the state does not match its recorded SHA-256. ` +
        "The file is corrupt or was edited. Refusing; restore from another backup.",
      "checksum_mismatch",
    );
  }
  return { state, checksum: actual, createdAt: parsed.createdAt, raw: false };
}

/** Build a backup envelope for a validated state. */
export function createBackupEnvelope(state, createdAt = new Date()) {
  validateQuotaState(state);
  return {
    format: BACKUP_FORMAT,
    backupVersion: BACKUP_VERSION,
    createdAt: createdAt.toISOString(),
    checksum: { algorithm: "sha256", value: checksumQuotaState(state) },
    state,
  };
}

// ------------------------------------------------------------------ file I/O

function readCappedFile(path, label) {
  let stats;
  try {
    stats = statSync(path);
  } catch (error) {
    fail(`cannot read ${label} at ${path}: ${error.code ?? error.message}`, "io");
  }
  if (!stats.isFile()) fail(`${label} at ${path} is not a regular file.`, "io");
  if (stats.size > MAX_STATE_FILE_BYTES) {
    fail(`${label} at ${path} is ${stats.size} bytes; the sanity cap is ${MAX_STATE_FILE_BYTES}. Refusing.`);
  }
  try {
    return readFileSync(path, "utf8");
  } catch (error) {
    fail(`cannot read ${label} at ${path}: ${error.code ?? error.message}`, "io");
  }
}

function fsyncDirectory(dir) {
  const fd = openSync(dir, "r");
  try {
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

/**
 * Atomically write `contents` to `path` with mode 0600.
 * Creates the parent directory (0700) if missing; never chmods an existing
 * directory. Refuses to overwrite an existing destination unless force.
 */
export function atomicWriteFile(path, contents, { force = false } = {}) {
  const dir = dirname(path);
  try {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
  } catch (error) {
    fail(`cannot create directory ${dir}: ${error.code ?? error.message}`, "io");
  }
  const tmpPath = join(dir, `.${basename(path)}.tmp-${process.pid}-${randomBytes(6).toString("hex")}`);
  let fd;
  try {
    fd = openSync(tmpPath, "wx", 0o600);
    writeSync(fd, contents, null, "utf8");
    fsyncSync(fd);
    closeSync(fd);
    fd = undefined;
    if (force) {
      renameSync(tmpPath, path); // atomic replace; replaces a symlink itself
    } else {
      try {
        linkSync(tmpPath, path); // atomic publish that fails if path exists
      } catch (error) {
        if (error.code === "EEXIST") {
          fail(
            `${path} already exists; refusing to overwrite. ` +
              "Choose another destination or re-run with --force if replacing it is intended.",
            "already_exists",
          );
        }
        throw error;
      }
      unlinkSync(tmpPath);
    }
    fsyncDirectory(dir);
  } catch (error) {
    if (fd !== undefined) {
      try { closeSync(fd); } catch { /* already failing */ }
    }
    try { unlinkSync(tmpPath); } catch { /* temp may already be published/gone */ }
    if (error instanceof QuotaOpsError) throw error;
    fail(`cannot write ${path}: ${error.code ?? error.message}`, "io");
  }
}

// ---------------------------------------------------------------- operations

/**
 * Back up the quota state at statePath to outPath (backup envelope JSON).
 * Validates the source first, so a corrupt/missing source creates no output.
 */
export function backupQuota({ statePath, outPath, force = false, now = new Date() }) {
  const state = parseQuotaStateText(readCappedFile(statePath, "quota state file"), "quota state file");
  const envelope = createBackupEnvelope(state, now);
  atomicWriteFile(outPath, `${JSON.stringify(envelope, null, 2)}\n`, { force });
  // Re-read what actually landed on disk before claiming success.
  const verified = parseBackupText(readCappedFile(outPath, "written backup"), {}, "written backup");
  if (verified.checksum !== envelope.checksum.value) {
    fail(`written backup at ${outPath} failed post-write verification; do not rely on it.`, "io");
  }
  return {
    action: "backup",
    source: statePath,
    destination: outPath,
    checksum: envelope.checksum.value,
    createdAt: envelope.createdAt,
    tokenCount: Object.keys(state.tokens).length,
    warning:
      "Snapshot is consistent, but a request in flight during the backup may settle afterwards " +
      "and be missing from this backup (bounded by one request's cost).",
  };
}

/**
 * Restore a backup to targetPath (a quota-state.json location), or only
 * verify it when verifyOnly is set. Validates fully before writing, so a
 * bad backup never touches an existing target.
 */
export function restoreQuota({ backupPath, targetPath, force = false, allowRawState = false, verifyOnly = false }) {
  const parsed = parseBackupText(
    readCappedFile(backupPath, "backup file"),
    { allowRawState },
    "backup file",
  );
  const summary = {
    action: verifyOnly ? "verify" : "restore",
    source: backupPath,
    checksum: parsed.checksum,
    backupCreatedAt: parsed.createdAt,
    rawStateWithoutChecksum: parsed.raw,
    tokenCount: Object.keys(parsed.state.tokens).length,
  };
  if (verifyOnly) return summary;
  atomicWriteFile(targetPath, `${JSON.stringify(parsed.state)}\n`, { force });
  const written = parseQuotaStateText(readCappedFile(targetPath, "restored quota state"), "restored quota state");
  if (checksumQuotaState(written) !== parsed.checksum) {
    fail(`restored state at ${targetPath} failed post-write verification; do not start the broker on it.`, "io");
  }
  return {
    ...summary,
    destination: targetPath,
    warning:
      "Restore assumes the broker is stopped. A running broker holds state in memory and will " +
      "overwrite this file on its next request. Start/restart the broker, then check /ready and /v1/usage.",
  };
}

// ------------------------------------------------------------------ CLI help

/**
 * Minimal strict flag parser for the two CLIs.
 * spec: { valueFlags: ["--out"], booleanFlags: ["--force"] }
 * Supports --flag value and --flag=value. Unknown/repeated flags are usage
 * errors. Returns a Map of flag -> string|true.
 */
export function parseCliArgs(argv, { valueFlags = [], booleanFlags = [] } = {}) {
  const parsed = new Map();
  const set = (flag, value) => {
    if (parsed.has(flag)) fail(`flag ${flag} was given more than once.`, "usage");
    parsed.set(flag, value);
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const eq = arg.indexOf("=");
    const flag = eq === -1 ? arg : arg.slice(0, eq);
    const inlineValue = eq === -1 ? undefined : arg.slice(eq + 1);
    if (booleanFlags.includes(flag)) {
      if (inlineValue !== undefined) fail(`flag ${flag} does not take a value.`, "usage");
      set(flag, true);
    } else if (valueFlags.includes(flag)) {
      const value = inlineValue ?? argv[i + 1];
      if (value === undefined || value === "" || (inlineValue === undefined && value.startsWith("--"))) {
        fail(`flag ${flag} requires a value.`, "usage");
      }
      if (inlineValue === undefined) i += 1;
      set(flag, value);
    } else {
      fail(`unknown argument "${arg}".`, "usage");
    }
  }
  return parsed;
}

/**
 * Resolve the quota-state.json path from --state, else --data-dir, else
 * BROKER_DATA_DIR. Never guesses a working-directory default.
 */
export function resolveStatePath(args, env = process.env) {
  if (args.has("--state")) return args.get("--state");
  const dataDir = args.get("--data-dir") ?? env.BROKER_DATA_DIR;
  if (dataDir) return join(dataDir, "quota-state.json");
  fail("specify --data-dir <dir> (or --state <path>, or set BROKER_DATA_DIR).", "usage");
}

/** Shared CLI runner: JSON summary on stdout, error on stderr, exit codes. */
export function runCli({ argv, usage, valueFlags, booleanFlags, run }) {
  if (argv.includes("--help") || argv.includes("-h")) {
    process.stdout.write(`${usage}\n`);
    return 0;
  }
  try {
    const args = parseCliArgs(argv, { valueFlags, booleanFlags });
    const summary = run(args);
    process.stdout.write(`${JSON.stringify({ ok: true, ...summary })}\n`);
    return 0;
  } catch (error) {
    if (error instanceof QuotaOpsError) {
      process.stderr.write(`error: ${error.message}\n`);
      if (error.code === "usage") process.stderr.write(`\n${usage}\n`);
      return error.code === "usage" ? 2 : 1;
    }
    process.stderr.write(`error: ${error?.message ?? "unexpected failure"}\n`);
    return 1;
  }
}
