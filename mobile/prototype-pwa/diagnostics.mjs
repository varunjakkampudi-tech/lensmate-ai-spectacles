// Redacted diagnostics event log.
//
// Rules: never record tokens, image data, question/answer text, memory
// notes, or any other user content. Callers log short generic messages
// ("Broker ask succeeded"); redact() below is a defence-in-depth net for
// anything that slips through, and the export shape is tested for leaks.

export const APP_VERSION = "0.2.0-prototype";
export const MAX_LOG_ENTRIES = 200;

const CATEGORIES = new Set(["system", "device", "ask", "broker", "memory", "error"]);

export function redact(value) {
  let text = String(value ?? "");
  // Bearer tokens and anything token-shaped after common key names.
  text = text.replace(/bearer\s+\S+/gi, "Bearer [redacted]");
  text = text.replace(
    /\b(token|authorization|api[_-]?key|password|secret)\b\s*[:=]\s*\S+/gi,
    "$1=[redacted]",
  );
  // Data URLs (photos) and long base64-looking blobs.
  text = text.replace(/data:[^\s"']+/gi, "[redacted data URL]");
  text = text.replace(/[A-Za-z0-9+/=_-]{40,}/g, "[redacted]");
  // Hard cap so a stray payload cannot bloat the log.
  if (text.length > 240) text = `${text.slice(0, 240)}…`;
  return text;
}

export function createLogEntry(category, message, now = new Date()) {
  return {
    at: now.toISOString(),
    category: CATEGORIES.has(category) ? category : "system",
    message: redact(message),
  };
}

export function appendLog(entries, category, message, now = new Date()) {
  const next = [...entries, createLogEntry(category, message, now)];
  return next.length > MAX_LOG_ENTRIES ? next.slice(next.length - MAX_LOG_ENTRIES) : next;
}

// Export shape: app version + timestamps + redacted messages only. No
// settings, no token, no content fields exist here by construction.
export function buildDiagnosticsExport({ entries, brokerHealth, storage, now = new Date() }) {
  return {
    format: "lensmate-diagnostics",
    version: 1,
    appVersion: APP_VERSION,
    exportedAt: now.toISOString(),
    simulatedGlassesLink: true,
    brokerHealth: brokerHealth
      ? {
          ok: Boolean(brokerHealth.ok),
          providerMode: brokerHealth.providerMode || "unknown",
          checkedAt: brokerHealth.checkedAt || null,
          errorKind: brokerHealth.errorKind || null,
        }
      : null,
    storage: storage
      ? {
          memoryCount: storage.memoryCount ?? null,
          ciphertextBytes: storage.ciphertextBytes ?? null,
          usageBytes: storage.usageBytes ?? null,
          quotaBytes: storage.quotaBytes ?? null,
        }
      : null,
    entries: entries.map((entry) => ({
      at: entry.at,
      category: entry.category,
      message: redact(entry.message),
    })),
  };
}
