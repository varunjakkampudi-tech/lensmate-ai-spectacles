#!/usr/bin/env node
// Restore (or verify) a quota-state backup made by backup-quota.mjs.
//
//   # Verify only — writes nothing:
//   node broker/scripts/restore-quota.mjs --backup <file> --verify-only
//
//   # Restore — STOP THE BROKER FIRST (it holds state in memory and would
//   # overwrite the restored file on its next request):
//   node broker/scripts/restore-quota.mjs --backup <file> \
//     --data-dir /var/lib/lensmate-broker --force
//
// Refuses to overwrite an existing quota-state.json without --force, and
// refuses checksum-less raw state files without --allow-raw-state.
// Prints one JSON summary line; exit 0 ok, 1 validation/IO failure, 2 usage.

import { QuotaOpsError, resolveStatePath, restoreQuota, runCli } from "../src/quota-ops.mjs";

const usage = `Usage: node broker/scripts/restore-quota.mjs --backup <backup-file> [options]

Options:
  --backup <path>       Backup file from backup-quota.mjs (required)
  --data-dir <dir>      Directory to restore quota-state.json into
                        (default: $BROKER_DATA_DIR; created mode 0700 if
                        missing, restored file mode 0600)
  --state <path>        Explicit target quota-state.json path
                        (overrides --data-dir)
  --force               Overwrite an existing quota-state.json
  --allow-raw-state     Accept a raw quota-state.json with no checksum
                        (only for backups copied before this tool existed,
                        and only if you trust the file's origin)
  --verify-only         Validate shape + checksum and report; write nothing
  --help                Show this help

STOP THE BROKER before restoring. Validation (version, shape, no
secret/user fields, SHA-256 checksum) completes before anything is
written, so a bad backup never touches the live state file.`;

process.exitCode = runCli({
  argv: process.argv.slice(2),
  usage,
  valueFlags: ["--backup", "--data-dir", "--state"],
  booleanFlags: ["--force", "--allow-raw-state", "--verify-only"],
  run(args) {
    if (!args.has("--backup")) {
      throw new QuotaOpsError("--backup <backup-file> is required.", "usage");
    }
    const verifyOnly = args.has("--verify-only");
    return restoreQuota({
      backupPath: args.get("--backup"),
      targetPath: verifyOnly ? undefined : resolveStatePath(args),
      force: args.has("--force"),
      allowRawState: args.has("--allow-raw-state"),
      verifyOnly,
    });
  },
});
