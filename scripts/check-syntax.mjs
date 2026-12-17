/* global console, process */
// Syntax-check every JavaScript module in the repo with node's own parser.
import { execFileSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

const files = execFileSync("git", ["ls-files", "--cached", "--others", "--exclude-standard"], {
  cwd: root,
  encoding: "utf8",
})
  .split("\n")
  .filter((file) => /\.(mjs|js)$/.test(file));

const failures = [];
for (const file of files) {
  try {
    execFileSync(process.execPath, ["--check", join(root, file)], { encoding: "utf8" });
  } catch (error) {
    failures.push(`${file}: ${String(error.stderr || error.message).trim()}`);
  }
}

if (failures.length > 0) {
  console.error(`LensMate syntax check failed (${failures.length} file(s)):`);
  for (const failure of failures) console.error(`  - ${failure}`);
  process.exit(1);
}

console.log(`LensMate syntax check OK: ${files.length} files`);
