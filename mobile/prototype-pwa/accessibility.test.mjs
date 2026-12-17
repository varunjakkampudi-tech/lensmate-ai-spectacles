// Static accessibility / PWA audit. Runs everywhere (no browser needed)
// and complements e2e.test.mjs, which verifies the same rules in a real
// Chromium when one is available. Source-level checks are tripwires, not
// proof of screen-reader behaviour; README.md keeps that gap explicit.

import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const dir = dirname(fileURLToPath(import.meta.url));
const read = (name) => readFileSync(join(dir, name), "utf8");
const html = read("index.html");
const css = read("styles.css");
const appJs = read("app.js");
const sw = read("service-worker.js");
const manifest = JSON.parse(read("manifest.webmanifest"));

const stripComments = (source) =>
  source.replace(/\/\*[\s\S]*?\*\//g, "").replace(/^\s*\/\/.*$/gm, "");

test("document basics: lang, title, zoom allowed, skip link to main", () => {
  assert.match(html, /<html lang="en">/);
  assert.match(html, /<title>[^<]*LensMate[^<]*<\/title>/);
  assert.doesNotMatch(html, /user-scalable\s*=\s*no|maximum-scale/);
  const skip = html.indexOf('class="skip-link" href="#main"');
  assert.ok(skip > -1 && skip < html.indexOf("<header>"), "skip link is the first focusable element");
  assert.match(html, /<main id="main" tabindex="-1">/);
  assert.equal((html.match(/<main[\s>]/g) || []).length, 1);
  assert.equal((html.match(/<h1[\s>]/g) || []).length, 1);
  assert.doesNotMatch(html, /tabindex="[1-9]/, "no positive tabindex");
});

test("heading order never skips a level", () => {
  const levels = [...html.matchAll(/<h([1-6])[\s>]/g)].map((match) => Number(match[1]));
  for (let i = 1; i < levels.length; i += 1) {
    assert.ok(levels[i] <= levels[i - 1] + 1, `h${levels[i - 1]} -> h${levels[i]}`);
  }
});

test("every form control is labelled; ids unique; aria references resolve", () => {
  const ids = [...html.matchAll(/ id="([^"]+)"/g)].map((match) => match[1]);
  assert.equal(new Set(ids).size, ids.length, "duplicate ids");
  const idSet = new Set(ids);
  for (const match of html.matchAll(/<label[^>]* for="([^"]+)"/g)) {
    assert.ok(idSet.has(match[1]), `label for missing #${match[1]}`);
  }
  for (const match of html.matchAll(/aria-(?:describedby|labelledby)="([^"]+)"/g)) {
    for (const ref of match[1].split(/\s+/)) assert.ok(idSet.has(ref), `aria ref #${ref} missing`);
  }
  const labelled = new Set([...html.matchAll(/<label[^>]* for="([^"]+)"/g)].map((m) => m[1]));
  for (const match of html.matchAll(/<(?:input|select|textarea)[^>]* id="([^"]+)"[^>]*>/g)) {
    const tag = match[0];
    assert.ok(
      labelled.has(match[1]) || /aria-label="/.test(tag),
      `#${match[1]} has no label or aria-label`,
    );
  }
  for (const match of html.matchAll(/<img[^>]*>/g)) {
    assert.match(match[0], / alt="[^"]+"/, "images need alt text");
  }
  for (const match of html.matchAll(/<button[^>]*>([^<]*)<\/button>/g)) {
    assert.ok(match[1].trim().length > 0, "buttons need visible text");
  }
});

test("live regions exist from load and are not hidden", () => {
  for (const id of ["statusText", "photoMeta", "busResult", "claimResult", "healthResult", "memoryCount"]) {
    const tag = html.match(new RegExp(`<[^>]* id="${id}"[^>]*>`))?.[0] || "";
    assert.match(tag, /aria-live="polite"/, `#${id} is a polite live region`);
    assert.doesNotMatch(tag, /\shidden(?=[\s>])/, `#${id} must not start with the hidden attribute`);
  }
  // The answer heading receives focus instead of a live region, so the
  // answer is not announced twice.
  assert.doesNotMatch(html.match(/<p id="answerText"[^>]*>/)[0], /aria-live/);
  assert.match(html, /<div id="batteryBadge"[^>]*role="img"[^>]*aria-label="[^"]+"/);
});

test("focus, reduced motion, forced colors, target size in CSS", () => {
  assert.match(css, /:focus-visible\s*\{[^}]*outline: 3px solid var\(--focus\)/);
  assert.match(css, /\.skip-link:focus\s*\{[^}]*top:/);
  // Visually-hidden file inputs must show their ring on the visible label.
  assert.match(css, /\.photo-box:has\(\+ #photoInput:focus-visible\)/);
  assert.match(css, /\.button-like:has\(\+ #importInput:focus-visible\)/);
  assert.match(css, /@media \(prefers-reduced-motion: reduce\)/);
  assert.match(css, /@media \(forced-colors: active\)/);
  assert.match(css, /button, \.button-like \{[^}]*min-height: 48px/);
  assert.match(css, /::placeholder \{ color: var\(--muted\); opacity: 1; \}/);
});

// WCAG contrast for the colour tokens as actually composited: card and
// control backgrounds are translucent over the page background, so blend
// them first, then apply the relative-luminance formula.
function luminance([r, g, b]) {
  const channel = (value) => {
    const srgb = value / 255;
    return srgb <= 0.03928 ? srgb / 12.92 : ((srgb + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b);
}
const hex = (value) => [1, 3, 5].map((i) => parseInt(value.slice(i, i + 2), 16));
const blend = (fg, alpha, bg) => fg.map((value, i) => Math.round(alpha * value + (1 - alpha) * bg[i]));
function contrast(fg, bg) {
  const [lighter, darker] = [luminance(fg), luminance(bg)].sort((a, b) => b - a);
  return (lighter + 0.05) / (darker + 0.05);
}

test("contrast tokens pass WCAG AA for normal text (>= 4.5:1)", () => {
  const token = (name) => hex(css.match(new RegExp(`--${name}:\\s*(#[0-9a-f]{6})`, "i"))[1]);
  const page = hex("#070b16");
  const card = blend(hex("#0d1426"), 0.88, page);
  const pairs = [
    ["body text on card", hex("#f4f7ff"), card],
    ["muted on card", token("muted"), card],
    ["accent on card", token("accent"), card],
    ["danger on card", token("danger"), card],
    ["danger on error summary", token("danger"), blend(hex("#ff5c5c"), 0.1, card)],
    ["warn pill", hex("#ffd166"), blend(hex("#ffd166"), 0.16, card)],
    ["ok pill", token("accent"), blend(hex("#00c2a8"), 0.18, card)],
    ["button text", hex("#eef3ff"), blend(hex("#ffffff"), 0.12, card)],
    ["primary text on gradient start", hex("#04121a"), hex("#6677ff")],
    ["primary text on gradient end", hex("#04121a"), hex("#00bfa6")],
    ["muted on header gradient", token("muted"), blend(hex("#5865f2"), 0.35, page)],
    ["focus ring on card (non-text, >= 3:1)", token("focus"), card],
  ];
  for (const [name, fg, bg] of pairs) {
    const minimum = name.includes("non-text") ? 3 : 4.5;
    assert.ok(contrast(fg, bg) >= minimum, `${name}: ${contrast(fg, bg).toFixed(2)}:1`);
  }
});

test("manifest is complete and icons match their declared sizes", () => {
  for (const field of ["name", "short_name", "start_url", "scope", "display", "lang"]) {
    assert.ok(manifest[field], `manifest.${field}`);
  }
  assert.equal(manifest.display, "standalone");
  const themeMeta = html.match(/<meta name="theme-color" content="([^"]+)"/)[1];
  assert.equal(manifest.theme_color, themeMeta);
  assert.ok(manifest.icons.some((icon) => icon.purpose === "maskable"));
  for (const icon of manifest.icons) {
    const path = join(dir, icon.src);
    assert.ok(existsSync(path), `${icon.src} exists`);
    const png = readFileSync(path);
    assert.equal(png.toString("ascii", 1, 4), "PNG");
    const [width, height] = [png.readUInt32BE(16), png.readUInt32BE(20)];
    assert.equal(`${width}x${height}`, icon.sizes, `${icon.src} real size`);
  }
});

test("service worker caches the whole shell and never broker traffic", () => {
  const assets = [...sw.matchAll(/"([^"]+\.(?:html|css|js|mjs|webmanifest|png))"/g)].map((m) => m[1]);
  for (const asset of assets) assert.ok(existsSync(join(dir, asset)), `cached asset ${asset} exists`);
  const imported = [...appJs.matchAll(/from "\.\/([^"]+)"/g)].map((m) => m[1]);
  for (const module of imported) assert.ok(assets.includes(module), `${module} is in the offline shell`);
  assert.match(sw, /request\.method !== "GET"/);
  assert.match(sw, /url\.origin !== self\.location\.origin/);
  assert.match(sw, /\/health/, "same-origin broker health is never cached");
  assert.match(sw, /\/v1\//, "same-origin broker API is never cached");
  assert.match(sw, /if \(response\.ok\)/, "error responses are not cached as the shell");
});

test("no real audio, no capture light feature, no personal names in UI copy", () => {
  const code = stripComments(appJs) + stripComments(read("state.mjs")) + stripComments(read("device.mjs"));
  assert.doesNotMatch(code, /speechSynthesis|new Audio|AudioContext|getUserMedia|\.play\(\)/);
  assert.doesNotMatch(html + appJs, /capture light (on|enabled)|enabl\w+ capture light/i);
  assert.match(html, /No capture light\. Deliberate capture only\./);
  // Placeholders/examples use generic text, never a person's name
  // (route codes like "e.g. 12A" and lower-case tag examples are fine).
  assert.doesNotMatch(html, /placeholder="e\.g\. [A-Z][a-z]+/);
  assert.match(html, /simulated/i, "simulated boundaries are labelled in the UI");
});
