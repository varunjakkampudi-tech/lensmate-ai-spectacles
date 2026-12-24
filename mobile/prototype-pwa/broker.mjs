// Broker client: settings validation, health check, and the ask request.
//
// Real here: plain HTTPS/HTTP fetch to the LensMate broker (GET /health,
// POST /v1/ask) with timeout/abort and typed errors. The device token is
// held by the caller in session storage only — this module never persists
// anything. Provider credentials never reach this app; only the broker's
// device token does, and it is sent only to the configured broker URL.

export const BROKER_TIMEOUT_MS = 30_000;
export const HEALTH_TIMEOUT_MS = 8_000;

export class BrokerError extends Error {
  constructor(kind, message, status = null) {
    super(message);
    this.name = "BrokerError";
    this.kind = kind; // validation|auth|quota|provider|offline|timeout|server|bad-response
    this.status = status;
  }
}

const LOCAL_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]", "::1"]);

// Broker URL must be https, except http on localhost for local development.
// Returns { ok, url } with trailing slashes stripped, or { ok:false, error }.
export function validateBrokerUrl(raw) {
  const value = String(raw ?? "").trim();
  if (!value) return { ok: false, error: "Enter the broker URL." };
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    return { ok: false, error: "Broker URL is not a valid URL." };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, error: "Broker URL must not contain a username or password." };
  }
  if (parsed.search || parsed.hash) {
    // Never silently drop part of the URL the user typed: the token would
    // go to a different endpoint than the one shown.
    return { ok: false, error: "Broker URL must not contain a query string or fragment." };
  }
  if (parsed.protocol === "https:") {
    // ok anywhere
  } else if (parsed.protocol === "http:" && LOCAL_HOSTS.has(parsed.hostname)) {
    // ok for local development only
  } else if (parsed.protocol === "http:") {
    return { ok: false, error: "Broker URL must use https (http is allowed only on localhost)." };
  } else {
    return { ok: false, error: "Broker URL must start with https:// (or http://localhost for development)." };
  }
  const path = parsed.pathname.replace(/\/+$/, "");
  return { ok: true, url: `${parsed.origin}${path}` };
}

export function validateBrokerSettings({ url, token } = {}) {
  const errors = {};
  const urlResult = validateBrokerUrl(url);
  if (!urlResult.ok) errors.url = urlResult.error;
  if (!String(token ?? "").trim()) errors.token = "Enter the device token (kept for this session only).";
  return { errors, url: urlResult.ok ? urlResult.url : null };
}

export function mapBrokerHttpError(status, payloadError) {
  if (status === 401 || status === 403) {
    return new BrokerError("auth", "Broker rejected the device token. Check the token and try again.", status);
  }
  if (status === 429) {
    return new BrokerError("quota", "Broker rate limit or daily quota reached. Wait and try again later.", status);
  }
  if (status === 502 || payloadError === "provider_error") {
    return new BrokerError("provider", "The AI provider failed behind the broker. Try again in a moment.", status);
  }
  if (status === 413) {
    return new BrokerError("validation", "Broker rejected the request as too large. Try a smaller photo or shorter text.", status);
  }
  if (status === 503) {
    return new BrokerError("server", "Broker is temporarily unavailable (its quota store is not writable). Try again later.", status);
  }
  if (status === 400) {
    return new BrokerError("validation", `Broker rejected the request (${payloadError || "invalid"}).`, status);
  }
  return new BrokerError("server", `Broker returned an unexpected error (HTTP ${status}).`, status);
}

// Fetch + JSON body read under one timeout/abort umbrella: a broker (or
// proxy) that sends headers then stalls the body must still time out, and
// cancelling must work while the body is streaming, not just until headers.
async function fetchJsonWithTimeout(fetchImpl, url, options, timeoutMs, externalSignal) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(new Error("timeout")), timeoutMs);
  const onExternalAbort = () => controller.abort(externalSignal.reason);
  if (externalSignal) {
    if (externalSignal.aborted) controller.abort(externalSignal.reason);
    else externalSignal.addEventListener("abort", onExternalAbort, { once: true });
  }
  try {
    const response = await fetchImpl(url, { ...options, signal: controller.signal });
    // Race the body read against abort: a cancel/timeout landing between
    // headers and body must settle even if json() never does.
    const payload = await Promise.race([
      response.json(),
      new Promise((resolve, reject) => {
        if (controller.signal.aborted) reject(new Error("aborted"));
        else controller.signal.addEventListener("abort", () => reject(new Error("aborted")), { once: true });
      }),
    ]).catch((error) => {
      if (controller.signal.aborted) throw error; // timeout/cancel, mapped below
      return null; // non-JSON body: handled by status/payload checks
    });
    return { response, payload };
  } catch (error) {
    if (controller.signal.aborted && controller.signal.reason?.message === "timeout") {
      throw new BrokerError("timeout", `Broker did not respond within ${Math.round(timeoutMs / 1000)} seconds.`);
    }
    if (externalSignal?.aborted) {
      throw new BrokerError("offline", "Request cancelled.");
    }
    throw new BrokerError("offline", "Could not reach the broker. Check the URL and your connection.");
  } finally {
    clearTimeout(timer);
    externalSignal?.removeEventListener?.("abort", onExternalAbort);
  }
}

// Health check sends no token, no photo, and no question.
export async function checkBrokerHealth({ url, fetchImpl = fetch, timeoutMs = HEALTH_TIMEOUT_MS } = {}) {
  const validated = validateBrokerUrl(url);
  if (!validated.ok) throw new BrokerError("validation", validated.error);
  const { response, payload } = await fetchJsonWithTimeout(
    fetchImpl, `${validated.url}/health`, { method: "GET" }, timeoutMs,
  );
  if (!response.ok) throw mapBrokerHttpError(response.status, payload?.error);
  if (!payload || payload.ok !== true) {
    throw new BrokerError("bad-response", "Broker health check returned an unexpected response.", response.status);
  }
  return {
    ok: true,
    providerMode: payload.providerMode || "unknown",
    modelConfigured: Boolean(payload.modelConfigured),
    checkedAt: new Date().toISOString(),
  };
}

// One ask = one explicit consent. consentToCloud must be true; the caller
// resets its consent toggle after every send so consent is per-send.
export async function askBroker({
  url,
  token,
  question,
  imageDataUrl,
  consentToCloud,
  fetchImpl = fetch,
  timeoutMs = BROKER_TIMEOUT_MS,
  signal,
} = {}) {
  const { errors, url: baseUrl } = validateBrokerSettings({ url, token });
  if (errors.url) throw new BrokerError("validation", errors.url);
  if (errors.token) throw new BrokerError("validation", errors.token);
  if (consentToCloud !== true) {
    throw new BrokerError("validation", "Cloud sending needs explicit consent for this ask.");
  }
  if (!String(question ?? "").trim()) throw new BrokerError("validation", "Ask a question first.");
  // Cloud-copy contract: only the resized JPEG copy (1280px cap, quality
  // 0.82, metadata stripped by re-encode) may be sent — never the original
  // in another format that could carry camera metadata.
  if (!/^data:image\/jpeg;base64,[A-Za-z0-9+/]+={0,2}$/.test(String(imageDataUrl ?? ""))) {
    throw new BrokerError("validation", "A resized JPEG cloud copy is required for a broker ask.");
  }
  const { response, payload } = await fetchJsonWithTimeout(
    fetchImpl,
    `${baseUrl}/v1/ask`,
    {
      method: "POST",
      headers: {
        authorization: `Bearer ${String(token).trim()}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        question: String(question).trim(),
        imageDataUrl,
        consentToCloud: true,
      }),
    },
    timeoutMs,
    signal,
  );
  if (!response.ok) throw mapBrokerHttpError(response.status, payload?.error);
  if (!payload || typeof payload.answer !== "string" || !payload.answer.trim()) {
    throw new BrokerError("bad-response", "Broker returned no answer text.", response.status);
  }
  return {
    answer: payload.answer,
    providerMode: payload.providerMode || "unknown",
    model: payload.model || "unknown",
  };
}

// Claim check: text-only, no photo. Sources are owner-supplied excerpts/URLs;
// the broker never fetches URLs or searches the web. Same per-send consent.
export async function checkClaimBroker({
  url,
  token,
  claim,
  sources,
  consentToCloud,
  fetchImpl = fetch,
  timeoutMs = BROKER_TIMEOUT_MS,
  signal,
} = {}) {
  const { errors, url: baseUrl } = validateBrokerSettings({ url, token });
  if (errors.url) throw new BrokerError("validation", errors.url);
  if (errors.token) throw new BrokerError("validation", errors.token);
  if (consentToCloud !== true) {
    throw new BrokerError("validation", "Cloud sending needs explicit consent for this claim check.");
  }
  if (!String(claim ?? "").trim()) throw new BrokerError("validation", "Enter the claim first.");
  if (!Array.isArray(sources) || sources.length === 0) {
    throw new BrokerError("validation", "Add at least one source to check against.");
  }
  if (sources.length > 8) {
    throw new BrokerError("validation", "Use at most 8 sources for one claim check.");
  }
  for (const source of sources) {
    const url = typeof source?.url === "string" ? source.url : "";
    if (url) {
      let parsed = null;
      try { parsed = new URL(url); } catch { /* rejected below */ }
      if (!parsed || parsed.protocol !== "https:" || parsed.username || parsed.password) {
        throw new BrokerError(
          "validation",
          "Source URLs must be https without a username or password.",
        );
      }
    }
  }
  const { response, payload } = await fetchJsonWithTimeout(
    fetchImpl,
    `${baseUrl}/v1/claim-check`,
    {
      method: "POST",
      headers: {
        authorization: `Bearer ${String(token).trim()}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({ claim: String(claim).trim(), sources, consentToCloud: true }),
    },
    timeoutMs,
    signal,
  );
  if (!response.ok) throw mapBrokerHttpError(response.status, payload?.error);
  if (!payload || typeof payload.answer !== "string" || !payload.answer.trim()) {
    throw new BrokerError("bad-response", "Broker returned no claim-check answer.", response.status);
  }
  const verdict = ["supported", "contradicted", "uncertain"].includes(payload.verdict)
    ? payload.verdict
    : "uncertain";
  return {
    answer: payload.answer,
    verdict,
    citations: Array.isArray(payload.citations) ? payload.citations : [],
    providerMode: payload.providerMode || "unknown",
    model: payload.model || "unknown",
  };
}

// Voice call: ask the broker to mint a short-lived ephemeral secret.
// Consent is per call; private-audio and mute attestations are required
// by the broker as a fail-closed mirror of the glasses hardware gates.
// The provider key never reaches this app — only the ephemeral secret.
export async function startVoiceSessionBroker({
  url,
  token,
  consentToVoiceCall,
  privateAudioVerified,
  microphoneMuted,
  fetchImpl = fetch,
  timeoutMs = HEALTH_TIMEOUT_MS,
  signal,
} = {}) {
  const { errors, url: baseUrl } = validateBrokerSettings({ url, token });
  if (errors.url) throw new BrokerError("validation", errors.url);
  if (errors.token) throw new BrokerError("validation", errors.token);
  if (consentToVoiceCall !== true) {
    throw new BrokerError("validation", "Consent is required for this voice call.");
  }
  if (privateAudioVerified !== true) {
    throw new BrokerError("validation", "Private audio must be connected for a voice call.");
  }
  if (microphoneMuted !== false) {
    throw new BrokerError("validation", "Microphone is muted.");
  }
  const { response, payload } = await fetchJsonWithTimeout(
    fetchImpl,
    `${baseUrl}/v1/voice/session`,
    {
      method: "POST",
      headers: {
        authorization: `Bearer ${String(token).trim()}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        consentToVoiceCall: true,
        privateAudioVerified: true,
        microphoneMuted: false,
      }),
    },
    timeoutMs,
    signal,
  );
  if (!response.ok) throw mapBrokerHttpError(response.status, payload?.error);
  if (!payload || typeof payload.maxSessionSeconds !== "number") {
    throw new BrokerError("bad-response", "Broker returned an unexpected voice session.", response.status);
  }
  if (payload.providerMode !== "mock" && !payload.clientSecret) {
    throw new BrokerError("bad-response", "Broker returned no voice session secret.", response.status);
  }
  return {
    clientSecret: payload.clientSecret ?? null,
    expiresAt: payload.expiresAt ?? null,
    model: payload.model || "unknown",
    maxSessionSeconds: payload.maxSessionSeconds,
    providerMode: payload.providerMode || "unknown",
  };
}
