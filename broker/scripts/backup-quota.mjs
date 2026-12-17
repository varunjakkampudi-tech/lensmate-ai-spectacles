#!/usr/bin/env node
// Back up the broker quota state with validation + SHA-256 checksum.
//
//   node broker/scripts/backup-quota.mjs --data-dir /var/lib/lensmate-broker \
//     --out /root/backups/quota-state-2026-12-17.json
//
// Safe to run while the broker is up (the state file is replaced atomically;
// an in-flight request may settle after the snapshot — see
// broker/docs/operations.md). Refuses to overwrite --out without --force.
// Prints one JSON summary line; exit 0 ok, 1 validation/IO failure, 2 usage.

import { QuotaOpsError, backupQuota, resolveStatePath, runCli } from "../src/quota-ops.mjs";

const usage = `Usage: node broker/scripts/backup-quota.mjs --out <backup-file> [options]

Options:
  --data-dir <dir>   Directory holding quota-state.json
                     (default: $BROKER_DATA_DIR)
  --state <path>     Explicit quota-state.json path (overrides --data-dir)
  --out <path>       Backup file to create (required; parent dir is
                     created mode 0700 if missing, file mode 0600)
  --force            Overwrite --out if it already exists
  --help             Show this help

The source state is strictly validated (version, shape, no secret/user
fields) before anything is written. The backup is a JSON envelope with a
SHA-256 checksum over the state; restore it with restore-quota.mjs.`;

process.exitCode = runCli({
  argv: process.argv.slice(2),
  usage,
  valueFlags: ["--data-dir", "--state", "--out"],
  booleanFlags: ["--force"],
  run(args) {
    if (!args.has("--out")) {
      throw new QuotaOpsError("--out <backup-file> is required.", "usage");
    }
    return backupQuota({
      statePath: resolveStatePath(args),
      outPath: args.get("--out"),
      force: args.has("--force"),
    });
  },
});
