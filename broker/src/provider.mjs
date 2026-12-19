// Vision provider client (OpenAI-compatible chat completions, e.g. OpenRouter).
//
// - No automatic retries: POST /v1/ask is not idempotent and a retry after
//   an ambiguous failure could bill the provider twice for one question.
//   The phone may retry deliberately; quota/spend accounting bounds that.
// - Provider error bodies are never forwarded to the client (they can carry
//   account/model/policy internals). Errors map to a small stable taxonomy.
// - Response bodies are size-capped before parsing.
// - `usage: { include: true }` asks OpenRouter to return usage.cost so the
//   broker can settle spend accounting with the real charged amount.
//   Providers that ignore the field simply omit cost; the broker then
//   settles at its configured estimate.

export const SYSTEM_PROMPT =
  "You are LensMate, private AI spectacles. Answer briefly and accurately from the image. " +
  "If text or details are unclear, say so instead of guessing. Never identify a person or guess who someone is. " +
  "Never claim lie detection or infer intent. " +
  "For bus questions, do not confirm it is the user's bus unless route and location data in the prompt are reliable.";

const MAX_PROVIDER_RESPONSE_BYTES = 1024 * 1024;

export class ProviderError extends Error {
  constructor(kind, clientStatus, clientError, retryAfterSeconds = null) {
    super(clientError);
    this.name = "ProviderError";
    this.kind = kind; // internal/log classification, no provider internals
    this.clientStatus = clientStatus;
    this.clientError = clientError;
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

export const CLAIM_SYSTEM_PROMPT =
  "You are LensMate claim checking. Compare the claim ONLY against the numbered sources supplied. " +
  "Do not use outside knowledge and do not invent citations. " +
  "Start with exactly one line: VERDICT: supported, VERDICT: contradicted, or VERDICT: uncertain. " +
  "Then give three short parts: what the sources support (cite like [1]), what they contradict (cite), " +
  "and what remains uncertain. Separate uncertainty from contradiction. " +
  "Never claim lie detection, never judge whether a person is lying, and never infer intent.";

/**
 * Ask the provider about an image. Returns { answer, costUsd|null,
 * promptTokens|null, completionTokens|null }. Throws ProviderError.
 */
export async function askProvider(config, { question, imageDataUrl }, fetchImpl = fetch) {
  return callChat(
    config,
    [
      { role: "system", content: SYSTEM_PROMPT },
      {
        role: "user",
        content: [
          { type: "text", text: question },
          { type: "image_url", image_url: { url: imageDataUrl } },
        ],
      },
    ],
    fetchImpl,
  );
}

/**
 * Check a claim against owner-supplied sources only. The broker does not
 * fetch URLs or search the web: sources arrive as excerpts/URLs the owner
 * chose, and the model must cite them by number or say uncertain.
 */
export async function checkClaimProvider(config, { claim, sources }, fetchImpl = fetch) {
  const sourceList = sources
    .map((source, index) => {
      const parts = [`[${index + 1}]`];
      if (source.title) parts.push(source.title);
      if (source.url) parts.push(source.url);
      if (source.excerpt) parts.push(`Excerpt: ${source.excerpt}`);
      return parts.join("\n");
    })
    .join("\n\n");
  const result = await callChat(
    config,
    [
      { role: "system", content: CLAIM_SYSTEM_PROMPT },
      { role: "user", content: `Claim: "${claim}"\n\nSources:\n${sourceList}` },
    ],
    fetchImpl,
  );
  return { ...result, verdict: parseClaimVerdict(result.answer) };
}

export function parseClaimVerdict(answer) {
  const match = /^\s*VERDICT:\s*(supported|contradicted|uncertain)\b/i.exec(String(answer ?? ""));
  return match ? match[1].toLowerCase() : "uncertain";
}

async function callChat(config, messages, fetchImpl) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), config.providerTimeoutMs);
  let response;
  try {
    response = await fetchImpl(`${config.providerBaseUrl}/chat/completions`, {
      method: "POST",
      signal: controller.signal,
      headers: {
        authorization: `Bearer ${config.providerApiKey}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        model: config.providerModel,
        temperature: 0.2,
        max_tokens: config.providerMaxTokens,
        usage: { include: true },
        // Per-request privacy routing: never rely only on account
        // guardrails. OpenRouter honours these provider preferences;
        // zero-data-retention + no training collection on every call.
        provider: { data_collection: "deny", zdr: true },
        messages,
      }),
    });
  } catch (error) {
    clearTimeout(timeout);
    if (error?.name === "AbortError" || controller.signal.aborted) {
      throw new ProviderError("timeout", 504, "provider_timeout");
    }
    throw new ProviderError("unreachable", 502, "provider_unreachable");
  }

  // The timeout stays armed while the body is read: a provider that sends
  // headers then stalls must still fail as provider_timeout, not hang the
  // request (and its quota reservation) until the server request timeout.
  let payload;
  try {
    payload = await readProviderJson(response);
  } catch (error) {
    if (controller.signal.aborted) throw new ProviderError("timeout", 504, "provider_timeout");
    throw error;
  } finally {
    clearTimeout(timeout);
  }

  if (!response.ok) throw mapProviderStatus(response);

  const answer = payload?.choices?.[0]?.message?.content;
  if (typeof answer !== "string" || !answer.trim()) {
    throw new ProviderError("invalid_response", 502, "provider_invalid_response");
  }
  const usage = payload?.usage ?? {};
  return {
    answer: answer.trim(),
    costUsd: isNonNegativeNumber(usage.cost) ? usage.cost : null,
    promptTokens: isNonNegativeNumber(usage.prompt_tokens) ? usage.prompt_tokens : null,
    completionTokens: isNonNegativeNumber(usage.completion_tokens) ? usage.completion_tokens : null,
  };
}

export function mockAnswer(question) {
  return `Mock broker answer to “${question}”. Configure a vision provider for a real image answer.`;
}

export function mockClaimAnswer() {
  return (
    "VERDICT: uncertain\n" +
    "Mock mode cannot check claims against sources. Configure a provider for a real source comparison."
  );
}

function mapProviderStatus(response) {
  const status = response.status;
  if (status === 401 || status === 403) {
    // Broker-side credential/policy problem; do not leak which one.
    return new ProviderError("auth", 502, "provider_auth_error");
  }
  if (status === 404) {
    return new ProviderError("model_unavailable", 502, "provider_model_unavailable");
  }
  if (status === 429) {
    return new ProviderError("rate_limited", 429, "provider_rate_limited", parseRetryAfter(response));
  }
  if (status >= 500) {
    return new ProviderError("unavailable", 502, "provider_unavailable");
  }
  return new ProviderError("rejected", 502, "provider_rejected");
}

function parseRetryAfter(response) {
  const raw = response.headers?.get?.("retry-after");
  const seconds = Number(raw);
  if (Number.isFinite(seconds) && seconds > 0) return Math.min(Math.ceil(seconds), 3600);
  return null;
}

async function readProviderJson(response) {
  let text;
  try {
    text = await readCappedText(response, MAX_PROVIDER_RESPONSE_BYTES);
  } catch (error) {
    if (error?.name === "AbortError") throw error; // caller maps to provider_timeout
    if (response.ok) throw new ProviderError("invalid_response", 502, "provider_invalid_response");
    return {};
  }
  if (!text) return {};
  try {
    return JSON.parse(text);
  } catch {
    if (response.ok) throw new ProviderError("invalid_response", 502, "provider_invalid_response");
    return {}; // error status mapping does not need the body
  }
}

async function readCappedText(response, capBytes) {
  const body = response.body;
  if (body && typeof body.getReader === "function") {
    const reader = body.getReader();
    const chunks = [];
    let size = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > capBytes) {
        await reader.cancel().catch(() => {});
        throw new Error("provider response too large");
      }
      chunks.push(Buffer.from(value));
    }
    return Buffer.concat(chunks).toString("utf8");
  }
  if (typeof response.text === "function") {
    const text = await response.text();
    if (Buffer.byteLength(text, "utf8") > capBytes) throw new Error("provider response too large");
    return text;
  }
  if (typeof response.json === "function") {
    const payload = await response.json();
    const text = JSON.stringify(payload ?? {});
    if (Buffer.byteLength(text, "utf8") > capBytes) throw new Error("provider response too large");
    return text;
  }
  return "";
}

function isNonNegativeNumber(value) {
  return typeof value === "number" && Number.isFinite(value) && value >= 0;
}
