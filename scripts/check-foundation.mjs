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

// XcodeGen regenerates Info.plist and the entitlements file from the
// properties in project.yml on every generate, so project.yml — not
// just the committed plists — must carry the same declarations. A
// properties block that drifts from Info.plist silently changes the
// built app: dropping UILaunchScreen letterboxes it, and adding
// microphone/speech usage strings or bluetooth-peripheral would claim
// capabilities the phone deliberately does not have.
const projectYml = readFileSync(join(root, "mobile/ios/project.yml"), "utf8");
for (const text of [
  "UILaunchScreen:",
  "UIColorName: LaunchBackground",
  "UIUserInterfaceStyle: Light",
  "- bluetooth-central",
  "com.apple.developer.default-data-protection: NSFileProtectionComplete",
]) {
  if (!projectYml.includes(text)) {
    errors.push(`mobile/ios/project.yml must declare "${text}" (XcodeGen regenerates plists from it)`);
  }
}
for (const text of [
  "NSMicrophoneUsageDescription",
  "NSSpeechRecognitionUsageDescription",
  "bluetooth-peripheral",
  "UILaunchStoryboardName",
]) {
  if (projectYml.includes(text)) {
    errors.push(`mobile/ios/project.yml must not declare ${text} (deliberately absent from the app)`);
  }
}

if (errors.length > 0) {
  console.error(`LensMate foundation check failed (${errors.length} problem(s)):`);
  for (const error of errors) console.error(`  - ${error}`);
  process.exit(1);
}

console.log(`LensMate foundation OK: ${requiredFiles.length} required files`);
