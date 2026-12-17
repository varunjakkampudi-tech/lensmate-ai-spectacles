/* global console, process */
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const requiredFiles = [
  "README.md",
  "AGENTS.md",
  "docs/product.md",
  "docs/architecture.md",
  "docs/hardware.md",
  "docs/acceptance.md",
  "docs/roadmap.md",
  "docs/security.md",
  "docs/testing.md",
  "docs/release-checklist.md",
  ".github/workflows/ci.yml",
  "firmware/README.md",
  "mobile/README.md",
  "broker/README.md",
  "protocol/README.md",
  "hardware/README.md",
];

const errors = [];
for (const file of requiredFiles) {
  if (!existsSync(join(root, file))) errors.push(`missing ${file}`);
}

const product = readFileSync(join(root, "docs/product.md"), "utf8");
for (const text of [
  "Ask about what I see",
  "Read or explain",
  "Photo and video",
  "Remember this",
  "Is that my bus?",
  "Check a claim",
  "No always-on recording",
  "Physical microphone mute",
  "never falls back to the phone speaker",
]) {
  if (!product.includes(text)) errors.push(`docs/product.md must contain "${text}"`);
}

const agents = readFileSync(join(root, "AGENTS.md"), "utf8");
if (!agents.includes("Work directly on `develop` only")) {
  errors.push("AGENTS.md must require develop-only work");
}

if (errors.length > 0) {
  console.error(`LensMate foundation check failed (${errors.length} problem(s)):`);
  for (const error of errors) console.error(`  - ${error}`);
  process.exit(1);
}

console.log(`LensMate foundation OK: ${requiredFiles.length} required files`);
