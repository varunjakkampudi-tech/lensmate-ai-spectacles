// POST /v1/ask payload validation, including image data-URL checks:
// declared type, strict base64, decoded-size cap and magic-byte sniffing so
// a mislabelled or non-image payload never reaches the provider.

const IMAGE_DATA_URL = /^data:image\/(jpeg|jpg|png|webp);base64,([A-Za-z0-9+/]+={0,2})$/;

const MAGIC_CHECKS = {
  jpeg: (bytes) => bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff,
  png: (bytes) =>
    bytes.length >= 8 &&
    bytes[0] === 0x89 && bytes[1] === 0x50 && bytes[2] === 0x4e && bytes[3] === 0x47 &&
    bytes[4] === 0x0d && bytes[5] === 0x0a && bytes[6] === 0x1a && bytes[7] === 0x0a,
  webp: (bytes) =>
    bytes.length >= 12 &&
    bytes.toString("ascii", 0, 4) === "RIFF" &&
    bytes.toString("ascii", 8, 12) === "WEBP",
};

/**
 * Returns { error } with a stable client error code, or
 * { question, imageDataUrl } with the trimmed question.
 */
export function validateAsk(body, config) {
  if (!body || typeof body !== "object" || Array.isArray(body)) return { error: "invalid_body" };
  if (body.consentToCloud !== true) return { error: "cloud_consent_required" };
  if (typeof body.question !== "string" || !body.question.trim()) return { error: "question_required" };
  if (body.question.length > config.maxQuestionChars) return { error: "question_too_long" };

  const imageError = validateImageDataUrl(body.imageDataUrl, config.maxImageBytes);
  if (imageError) return { error: imageError };

  return { question: body.question.trim(), imageDataUrl: body.imageDataUrl };
}

export function validateImageDataUrl(value, maxImageBytes) {
  if (typeof value !== "string") return "valid_image_data_url_required";
  const match = IMAGE_DATA_URL.exec(value);
  if (!match) return "valid_image_data_url_required";
  const type = match[1].toLowerCase() === "jpg" ? "jpeg" : match[1].toLowerCase();
  const base64 = match[2];
  if (base64.length % 4 !== 0) return "valid_image_data_url_required";

  // Decoded size without allocating the whole buffer first.
  const padding = base64.endsWith("==") ? 2 : base64.endsWith("=") ? 1 : 0;
  const decodedBytes = (base64.length / 4) * 3 - padding;
  if (decodedBytes <= 0) return "valid_image_data_url_required";
  if (decodedBytes > maxImageBytes) return "image_too_large";

  // Sniff magic bytes from the first chunk only.
  const head = Buffer.from(base64.slice(0, 64), "base64");
  if (!MAGIC_CHECKS[type](head)) return "image_type_mismatch";
  return null;
}

const MAX_CLAIM_CHARS = 1000;
const MAX_SOURCES = 8;
const MAX_SOURCE_TITLE_CHARS = 200;
const MAX_SOURCE_URL_CHARS = 500;
const MAX_SOURCE_EXCERPT_CHARS = 2000;

/**
 * POST /v1/claim-check validation. Sources are owner-supplied; the broker
 * never fetches URLs (no SSRF surface) and never searches the web, so a
 * source needs an excerpt to be checkable content, a URL for citation, or
 * both. Returns { error } or { claim, sources } with trimmed fields.
 */
export function validateClaimCheck(body) {
  if (!body || typeof body !== "object" || Array.isArray(body)) return { error: "invalid_body" };
  if (body.consentToCloud !== true) return { error: "cloud_consent_required" };
  if (typeof body.claim !== "string" || !body.claim.trim()) return { error: "claim_required" };
  if (body.claim.length > MAX_CLAIM_CHARS) return { error: "claim_too_long" };
  if (!Array.isArray(body.sources) || body.sources.length === 0) {
    return { error: "sources_required" };
  }
  if (body.sources.length > MAX_SOURCES) return { error: "too_many_sources" };

  const sources = [];
  for (const raw of body.sources) {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) return { error: "invalid_source" };
    const source = {};
    for (const [field, cap] of [
      ["title", MAX_SOURCE_TITLE_CHARS],
      ["url", MAX_SOURCE_URL_CHARS],
      ["excerpt", MAX_SOURCE_EXCERPT_CHARS],
    ]) {
      if (raw[field] === undefined || raw[field] === null || raw[field] === "") continue;
      if (typeof raw[field] !== "string") return { error: "invalid_source" };
      if (raw[field].length > cap) return { error: "source_too_long" };
      source[field] = raw[field].trim();
    }
    if (!source.url && !source.excerpt) return { error: "invalid_source" };
    if (source.url) {
      let parsed;
      try {
        parsed = new URL(source.url);
      } catch {
        return { error: "invalid_source_url" };
      }
      if (parsed.protocol !== "https:") return { error: "invalid_source_url" };
      // Credentials in a source URL would be forwarded to the provider and
      // echoed back in citations; never accept them.
      if (parsed.username || parsed.password) return { error: "invalid_source_url" };
    }
    sources.push(source);
  }

  return { claim: body.claim.trim(), sources };
}
