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

// Native full-screen guard: an empty/missing launch screen makes iOS
// letterbox the app with black bars no SwiftUI background can fill.
const infoPlist = readFileSync(join(root, "mobile/ios/App/Info.plist"), "utf8");
if (!infoPlist.includes("<key>UILaunchScreen</key>")) {
  errors.push("Info.plist must declare UILaunchScreen (full-screen native resolution)");
}
if (infoPlist.includes("<key>UILaunchStoryboardName</key>")) {
  errors.push("Info.plist must not declare UILaunchStoryboardName (empty value letterboxes)");
}
if (!infoPlist.includes("<key>UIUserInterfaceStyle</key>")) {
  errors.push("Info.plist must pin UIUserInterfaceStyle (Theme A light paper)");
}
if (!existsSync(join(root, "mobile/ios/App/Assets.xcassets/LaunchBackground.colorset/Contents.json"))) {
  errors.push("missing LaunchBackground colorset referenced by UILaunchScreen");
}
// XcodeGen `info:`/`entitlements:` blocks with only `path:` and no
// `properties:` regenerate those files from empty properties on every
// generate, discarding UILaunchScreen and re-introducing letterbox bars.
const projectYml = readFileSync(join(root, "mobile/ios/project.yml"), "utf8");
if (/^\s+(info|entitlements):\s*$/m.test(projectYml)) {
  errors.push("project.yml must not use XcodeGen info:/entitlements: generation (rewrites Info.plist, drops UILaunchScreen)");
}
if (!projectYml.includes("INFOPLIST_FILE: App/Info.plist")) {
  errors.push("project.yml must reference hand-maintained App/Info.plist via INFOPLIST_FILE");
}

if (errors.length > 0) {
  console.error(`LensMate foundation check failed (${errors.length} problem(s)):`);
  for (const error of errors) console.error(`  - ${error}`);
  process.exit(1);
}

console.log(`LensMate foundation OK: ${requiredFiles.length} required files`);
