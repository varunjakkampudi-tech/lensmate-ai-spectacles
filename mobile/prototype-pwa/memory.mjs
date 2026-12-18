// Encrypted memory records: structured plaintext, AES-GCM ciphertext at rest.
//
// Real here: AES-256-GCM encryption/decryption via WebCrypto, random IV per
// record, ciphertext-only storage envelope.
// Prototype-only: the key is a raw key kept in browser local storage so the
// flow survives reloads. Anyone with access to this browser profile can read
// both key and ciphertext, so this is NOT production key storage. Production
// must use Keychain (iOS) / Keystore (Android) backed, non-exportable keys.
// There is deliberately no key-export feature; the supported portability
// path is the explicit, warned, decrypted JSON export below.

export const MEMORY_KINDS = ["photo", "note", "answer"];
export const EXPORT_FORMAT = "lensmate-memory-export";
export const EXPORT_VERSION = 1;
export const MAX_IMPORT_RECORDS = 1000;
// A single imported photo/note is bounded so a hostile or corrupt export
// cannot exhaust storage in one import; oversize entries are skipped.
const MAX_IMPORT_PHOTO_CHARS = 16 * 1024 * 1024;
const MAX_IMPORT_TEXT_CHARS = 100_000;

const subtle = () => globalThis.crypto.subtle;

// ------------------------------------------------------------ record schema

export function normalizeTags(tags) {
  const list = Array.isArray(tags) ? tags : String(tags ?? "").split(",");
  const seen = new Set();
  const out = [];
  for (const raw of list) {
    const tag = String(raw).trim().toLowerCase().replace(/\s+/g, "-").slice(0, 40);
    if (tag && !seen.has(tag)) {
      seen.add(tag);
      out.push(tag);
    }
    if (out.length >= 12) break;
  }
  return out;
}

export function createMemoryRecord(
  { kind, title = "", note = "", tags = [], photoDataUrl = "", answer = "" },
  now = new Date(),
  id = globalThis.crypto.randomUUID(),
) {
  const resolvedKind = MEMORY_KINDS.includes(kind)
    ? kind
    : photoDataUrl
      ? "photo"
      : answer
        ? "answer"
        : "note";
  const iso = now.toISOString();
  return {
    id,
    kind: resolvedKind,
    title: String(title).trim().slice(0, 120),
    note: String(note).trim(),
    tags: normalizeTags(tags),
    photoDataUrl: photoDataUrl || "",
    answer: String(answer).trim(),
    createdAt: iso,
    updatedAt: iso,
  };
}

// Accept both the current structured record and the legacy prototype shape
// ({ photoDataUrl, note, createdAt }) so older saved memories still open.
const validIsoOrEpoch = (value) => {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? new Date(0).toISOString() : date.toISOString();
};

export function normalizeMemoryRecord(raw, fallbackId) {
  if (!raw || typeof raw !== "object") throw new Error("Memory record is not an object.");
  const createdAt = validIsoOrEpoch(raw.createdAt);
  return {
    id: raw.id || fallbackId || globalThis.crypto.randomUUID(),
    kind: MEMORY_KINDS.includes(raw.kind)
      ? raw.kind
      : raw.photoDataUrl
        ? "photo"
        : raw.answer
          ? "answer"
          : "note",
    title: String(raw.title ?? "").trim().slice(0, 120),
    note: String(raw.note ?? ""),
    tags: normalizeTags(raw.tags ?? []),
    photoDataUrl: raw.photoDataUrl || "",
    answer: String(raw.answer ?? ""),
    createdAt,
    updatedAt: raw.updatedAt ? validIsoOrEpoch(raw.updatedAt) : createdAt,
  };
}

export function editMemoryRecord(record, { title, note, tags } = {}, now = new Date()) {
  return {
    ...record,
    title: title === undefined ? record.title : String(title).trim().slice(0, 120),
    note: note === undefined ? record.note : String(note).trim(),
    tags: tags === undefined ? record.tags : normalizeTags(tags),
    updatedAt: now.toISOString(),
  };
}

export function validateMemoryDraft({ photoDataUrl = "", note = "", title = "", answer = "" } = {}) {
  if (!photoDataUrl && !String(note).trim() && !String(title).trim() && !String(answer).trim()) {
    return "Add a photo, title, note, or answer before saving.";
  }
  return "";
}

// ------------------------------------------------------------- search/filter

export function searchMemories(records, { query = "", kind = "all", tag = "" } = {}) {
  const q = String(query).trim().toLowerCase();
  const wantedTag = String(tag).trim().toLowerCase();
  return records.filter((record) => {
    if (kind !== "all" && record.kind !== kind) return false;
    if (wantedTag && !record.tags.includes(wantedTag)) return false;
    if (!q) return true;
    const haystack = [record.title, record.note, record.answer, record.tags.join(" ")]
      .join(" ")
      .toLowerCase();
    return q.split(/\s+/).every((word) => haystack.includes(word));
  });
}

export function allTags(records) {
  return [...new Set(records.flatMap((record) => record.tags))].sort();
}

// ------------------------------------------------------------ export/import

// Decrypted export. Callers must get explicit user confirmation first and
// warn that the file is plaintext. Shape is versioned for future import.
export function buildExport(records, now = new Date()) {
  return {
    format: EXPORT_FORMAT,
    version: EXPORT_VERSION,
    exportedAt: now.toISOString(),
    warning: "Plaintext export: anyone with this file can read these memories.",
    records: records.map((record) => ({
      id: record.id,
      kind: record.kind,
      title: record.title,
      note: record.note,
      tags: [...record.tags],
      photoDataUrl: record.photoDataUrl,
      answer: record.answer,
      createdAt: record.createdAt,
      updatedAt: record.updatedAt,
    })),
  };
}

// Parse an export file back into records with fresh ids (import never
// overwrites an existing memory). Invalid entries are skipped and counted.
export function parseImport(text, now = new Date()) {
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new Error("Import file is not valid JSON.");
  }
  if (!parsed || parsed.format !== EXPORT_FORMAT || !Array.isArray(parsed.records)) {
    throw new Error("Import file is not a LensMate memory export.");
  }
  if (parsed.version !== undefined && parsed.version !== EXPORT_VERSION) {
    throw new Error(`Import file version ${parsed.version} is not supported by this prototype.`);
  }
  if (parsed.records.length > MAX_IMPORT_RECORDS) {
    throw new Error(`Import file has more than ${MAX_IMPORT_RECORDS} records; refusing.`);
  }
  const records = [];
  let skipped = 0;
  for (const raw of parsed.records) {
    try {
      if (!raw || typeof raw !== "object") throw new Error("bad record");
      if (raw.photoDataUrl && !/^data:image\/(jpeg|png|webp);base64,/.test(String(raw.photoDataUrl))) {
        throw new Error("bad photo");
      }
      if (String(raw.photoDataUrl ?? "").length > MAX_IMPORT_PHOTO_CHARS) throw new Error("photo too large");
      if (String(raw.note ?? "").length > MAX_IMPORT_TEXT_CHARS) throw new Error("note too large");
      if (String(raw.answer ?? "").length > MAX_IMPORT_TEXT_CHARS) throw new Error("answer too large");
      const record = normalizeMemoryRecord(raw, globalThis.crypto.randomUUID());
      record.id = globalThis.crypto.randomUUID();
      record.updatedAt = now.toISOString();
      if (validateMemoryDraft(record)) throw new Error("empty record");
      records.push(record);
    } catch {
      skipped += 1;
    }
  }
  return { records, skipped };
}

// ------------------------------------------------------------------- crypto

export function bytesToBase64(bytes) {
  let binary = "";
  bytes.forEach((byte) => {
    binary += String.fromCharCode(byte);
  });
  return btoa(binary);
}

export function base64ToBytes(base64) {
  return Uint8Array.from(atob(base64), (char) => char.charCodeAt(0));
}

export async function generateMemoryKey() {
  return subtle().generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
}

export async function exportRawKey(key) {
  return bytesToBase64(new Uint8Array(await subtle().exportKey("raw", key)));
}

export async function importRawKey(base64) {
  return subtle().importKey("raw", base64ToBytes(base64), "AES-GCM", false, ["encrypt", "decrypt"]);
}

// Stored envelope: id + version + IV + ciphertext only. Title, note, tags,
// photo, and timestamps all live inside the ciphertext.
export async function encryptRecord(key, record) {
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const plaintext = new TextEncoder().encode(JSON.stringify(record));
  const ciphertext = await subtle().encrypt({ name: "AES-GCM", iv }, key, plaintext);
  const ciphertextBase64 = bytesToBase64(new Uint8Array(ciphertext));
  return {
    id: record.id,
    v: 2,
    iv: bytesToBase64(iv),
    ciphertext: ciphertextBase64,
    byteSize: ciphertextBase64.length,
  };
}

export async function decryptRecord(key, envelope) {
  const plaintext = await subtle().decrypt(
    { name: "AES-GCM", iv: base64ToBytes(envelope.iv) },
    key,
    base64ToBytes(envelope.ciphertext),
  );
  const raw = JSON.parse(new TextDecoder().decode(plaintext));
  return normalizeMemoryRecord(raw, envelope.id);
}

// ------------------------------------------------------------------ storage

export function ciphertextBytes(envelopes) {
  return envelopes.reduce(
    (sum, envelope) => sum + (envelope.byteSize || envelope.ciphertext?.length || 0),
    0,
  );
}

export function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes < 0) return "unknown";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}
