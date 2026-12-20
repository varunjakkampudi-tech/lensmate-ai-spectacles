/* global console, process */
// Repository hygiene checks: secret-shaped strings, formatting basics, and
// product-rule tripwires. This is a safety net, not proof of security.
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

const tracked = execFileSync("git", ["ls-files", "--cached", "--others", "--exclude-standard"], {
  cwd: root,
  encoding: "utf8",
})
  .split("\n")
  .filter(Boolean)
  .filter((file) => !file.endsWith(".muse-github-snapshot-sync.json"));

const secretPatterns = [
  { name: "OpenRouter-style key", pattern: /sk-or-v1-[A-Za-z0-9]{16,}/ },
  { name: "OpenAI-style key", pattern: /sk-(?!or-)[A-Za-z0-9]{32,}/ },
  { name: "GitHub token", pattern: /gh[pousr]_[A-Za-z0-9]{30,}/ },
  { name: "AWS access key", pattern: /AKIA[0-9A-Z]{16}/ },
  { name: "private key block", pattern: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/ },
  { name: "bearer token literal", pattern: /Bearer [A-Za-z0-9._-]{32,}/ },
];

const binaryExtensions = new Set([".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bin", ".elf", ".pcm"]);
const errors = [];

for (const file of tracked) {
  const dot = file.lastIndexOf(".");
  const extension = dot === -1 ? "" : file.slice(dot).toLowerCase();
  if (binaryExtensions.has(extension)) continue;

  let content;
  try {
    content = readFileSync(join(root, file), "utf8");
  } catch {
    continue; // Deleted tracked file; git status reports it separately.
  }

  for (const { name, pattern } of secretPatterns) {
    if (pattern.test(content)) errors.push(`${file}: possible ${name} committed`);
  }

  if (content.length > 0 && !content.endsWith("\n")) {
    errors.push(`${file}: missing final newline`);
  }
  if (content.includes("\r\n")) errors.push(`${file}: CRLF line endings`);

  if (/\.(mjs|js|json|html|css|yml|yaml)$/.test(file)) {
    const lines = content.split("\n");
    lines.forEach((line, index) => {
      if (/[ \t]$/.test(line)) errors.push(`${file}:${index + 1}: trailing whitespace`);
      if (line.includes("\t")) errors.push(`${file}:${index + 1}: tab indentation`);
    });
  }
}

// Product-rule tripwires: these phrases must never appear as features.
// (Docs may mention them only in "no/never/forbidden" form, checked by review.)
const forbiddenFeaturePhrases = ["capture light on", "enable capture light", "lie detector mode"];
for (const file of tracked) {
  if (file === "scripts/check-repo.mjs") continue; // defines the phrases
  if (!/\.(mjs|js|html)$/.test(file)) continue;
  let content;
  try {
    content = readFileSync(join(root, file), "utf8").toLowerCase();
  } catch {
    continue;
  }
  for (const phrase of forbiddenFeaturePhrases) {
    if (content.includes(phrase)) errors.push(`${file}: forbidden feature phrase "${phrase}"`);
  }
}

if (errors.length > 0) {
  console.error(`LensMate repo check failed (${errors.length} problem(s)):`);
  for (const error of errors) console.error(`  - ${error}`);
  process.exit(1);
}

console.log(`LensMate repo check OK: ${tracked.length} files scanned`);
