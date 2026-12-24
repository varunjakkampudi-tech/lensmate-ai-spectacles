// Broker configuration: parsing, normalisation and fail-fast validation.
//
// Raw device tokens are hashed (SHA-256) during normalisation and never
// retained in the config object, so they cannot leak via logs or dumps.

import { createHash } from "node:crypto";

export const DEFAULT_MODEL = "openai/gpt-4o-mini";

export class ConfigError extends Error {
  constructor(problems) {
    super(`Invalid broker configuration:\n- ${problems.join("\n- ")}`);
    this.name = "ConfigError";
    this.problems = problems;
  }
}

export function hashToken(token) {
  return createHash("sha256").update(String(token), "utf8").digest("hex");
}

const TOKEN_ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/;
// Reserved ids would collide with Object prototype keys in quota state and
// are refused by the quota backup validator; refuse them at config time too.
const RESERVED_TOKEN_IDS = new Set(["__proto__", "constructor", "prototype"]);
const PLACEHOLDER_PATTERN =
  /(replace|placeholder|example|changeme|change-me|your[-_]|dev-token|test-token|dummy|sample)/i;

/**
 * Parse environment variables into a validated config.
 * Throws ConfigError listing every problem found.
 *
 * Device tokens:
 *   LENSMATE_DEVICE_TOKENS=id1:token1,id2:token2   (preferred, rotatable)
 *   LENSMATE_DEVICE_TOKEN=token                    (legacy, id "default")
 *   LENSMATE_REVOKED_TOKEN_IDS=id1,id2            (revoked ids are refused)
 */
export function loadConfig(env = process.env) {
  return normalizeConfig({
    production: env.BROKER_ENV === "production" || env.NODE_ENV === "production",
    host: env.BROKER_HOST || "127.0.0.1",
    port: env.BROKER_PORT ?? 8787,
    deviceTokens: env.LENSMATE_DEVICE_TOKENS || "",
    deviceToken: env.LENSMATE_DEVICE_TOKEN || "",
    revokedTokenIds: splitList(env.LENSMATE_REVOKED_TOKEN_IDS),
    allowedOrigins: env.BROKER_ALLOWED_ORIGINS
      ? splitList(env.BROKER_ALLOWED_ORIGINS)
      : ["http://localhost:4173", "http://127.0.0.1:4173"],
    dataDir: env.BROKER_DATA_DIR || "",
    dailyRequestLimit: env.BROKER_DAILY_REQUEST_LIMIT ?? 100,
    minuteRequestLimit: env.BROKER_MINUTE_REQUEST_LIMIT ?? 10,
    monthlySpendCapUsd: env.BROKER_MONTHLY_SPEND_CAP_USD ?? 5,
    estimatedCostUsd: env.BROKER_ESTIMATED_COST_USD ?? 0.005,
    maxBodyBytes: env.BROKER_MAX_BODY_BYTES ?? 8 * 1024 * 1024,
    maxImageBytes: env.BROKER_MAX_IMAGE_BYTES ?? 6_000_000,
    maxQuestionChars: env.BROKER_MAX_QUESTION_CHARS ?? 1000,
    maxConnections: env.BROKER_MAX_CONNECTIONS ?? 100,
    providerMode: env.AI_PROVIDER_MODE || "mock",
    providerBaseUrl: env.AI_PROVIDER_BASE_URL || "https://openrouter.ai/api/v1",
    providerApiKey: env.AI_PROVIDER_API_KEY || "",
    providerModel: env.AI_PROVIDER_MODEL || DEFAULT_MODEL,
    allowedModels: env.AI_ALLOWED_MODELS ? splitList(env.AI_ALLOWED_MODELS) : [DEFAULT_MODEL],
    providerTimeoutMs: env.AI_PROVIDER_TIMEOUT_MS ?? 30000,
    providerMaxTokens: env.AI_PROVIDER_MAX_TOKENS ?? 300,
    voiceMode: env.VOICE_PROVIDER_MODE || "disabled",
    voiceBaseUrl: env.VOICE_PROVIDER_BASE_URL || "https://api.openai.com/v1",
    voiceApiKey: env.VOICE_PROVIDER_API_KEY || "",
    voiceModel: env.VOICE_MODEL || "gpt-realtime-2.1-mini",
    voiceAllowedModels: env.VOICE_ALLOWED_MODELS ? splitList(env.VOICE_ALLOWED_MODELS) : ["gpt-realtime-2.1-mini"],
    voiceName: env.VOICE_NAME || "marin",
    voiceMaxSessionSeconds: env.VOICE_MAX_SESSION_SECONDS ?? 300,
    voiceEstimatedCostUsd: env.VOICE_ESTIMATED_COST_USD ?? 0.25,
  });
}

/**
 * Normalise a plain config object (from loadConfig or directly from tests /
 * embedders) and validate it. Throws ConfigError on any problem.
 */
export function normalizeConfig(input = {}) {
  const problems = [];
  const production = input.production === true;

  const config = {
    production,
    host: typeof input.host === "string" && input.host ? input.host : "127.0.0.1",
    port: toNumber(input.port ?? 8787),
    tokens: [], // [{ id, digestHex }] active tokens only
    revokedTokenIds: toStringArray(input.revokedTokenIds),
    allowedOrigins: toStringArray(input.allowedOrigins),
    dataDir: typeof input.dataDir === "string" ? input.dataDir : "",
    dailyRequestLimit: toNumber(input.dailyRequestLimit ?? 100),
    minuteRequestLimit: toNumber(input.minuteRequestLimit ?? 10),
    monthlySpendCapUsd: toNumber(input.monthlySpendCapUsd ?? 5),
    estimatedCostUsd: toNumber(input.estimatedCostUsd ?? 0.005),
    maxBodyBytes: toNumber(input.maxBodyBytes ?? 8 * 1024 * 1024),
    maxImageBytes: toNumber(input.maxImageBytes ?? 6_000_000),
    maxQuestionChars: toNumber(input.maxQuestionChars ?? 1000),
    maxConnections: toNumber(input.maxConnections ?? 100),
    providerMode: input.providerMode || "mock",
    providerBaseUrl: String(input.providerBaseUrl || "https://openrouter.ai/api/v1").replace(/\/+$/, ""),
    providerApiKey: typeof input.providerApiKey === "string" ? input.providerApiKey.trim() : "",
    providerModel: typeof input.providerModel === "string" && input.providerModel.trim() ? input.providerModel.trim() : DEFAULT_MODEL,
    allowedModels: toStringArray(input.allowedModels),
    providerTimeoutMs: toNumber(input.providerTimeoutMs ?? 30000),
    providerMaxTokens: toNumber(input.providerMaxTokens ?? 300),
    voiceMode: input.voiceMode || "disabled",
    voiceBaseUrl: String(input.voiceBaseUrl || "https://api.openai.com/v1").replace(/\/+$/, ""),
    voiceApiKey: typeof input.voiceApiKey === "string" ? input.voiceApiKey.trim() : "",
    voiceModel: typeof input.voiceModel === "string" && input.voiceModel.trim() ? input.voiceModel.trim() : "gpt-realtime-2.1-mini",
    voiceAllowedModels: toStringArray(input.voiceAllowedModels),
    voiceName: typeof input.voiceName === "string" && input.voiceName.trim() ? input.voiceName.trim() : "marin",
    voiceMaxSessionSeconds: toNumber(input.voiceMaxSessionSeconds ?? 300),
    voiceEstimatedCostUsd: toNumber(input.voiceEstimatedCostUsd ?? 0.25),
  };
  if (config.allowedModels.length === 0) config.allowedModels = [DEFAULT_MODEL];
  if (config.voiceAllowedModels.length === 0) config.voiceAllowedModels = ["gpt-realtime-2.1-mini"];

  // --- device tokens -------------------------------------------------------
  const rawTokens = collectRawTokens(input, problems);
  const seenIds = new Set();
  const seenTokenDigests = new Set();
  const revoked = new Set(config.revokedTokenIds);
  for (const id of revoked) {
    if (!TOKEN_ID_PATTERN.test(id)) problems.push(`revoked token id "${id}" is not a valid token id`);
  }
  for (const { id, token } of rawTokens) {
    if (!TOKEN_ID_PATTERN.test(id) || RESERVED_TOKEN_IDS.has(id)) {
      problems.push(`device token id "${id}" must match ${TOKEN_ID_PATTERN} and not be a reserved name`);
      continue;
    }
    if (seenIds.has(id)) {
      problems.push(`duplicate device token id "${id}"`);
      continue;
    }
    seenIds.add(id);
    if (!token) {
      problems.push(`device token "${id}" is empty`);
      continue;
    }
    if (production) {
      if (token.length < 32) {
        problems.push(`device token "${id}" must be at least 32 characters in production`);
      }
      if (PLACEHOLDER_PATTERN.test(token)) {
        problems.push(`device token "${id}" looks like a placeholder; generate a random token`);
      }
      if (new Set(token).size < 8) {
        problems.push(`device token "${id}" has too little variety; generate a random token`);
      }
    }
    // The same secret under two ids would defeat revoking one id.
    const digestHex = hashToken(token);
    if (seenTokenDigests.has(digestHex)) {
      problems.push(`device token "${id}" duplicates another token value; each id needs its own token`);
      continue;
    }
    seenTokenDigests.add(digestHex);
    if (!revoked.has(id)) config.tokens.push({ id, digestHex });
  }
  if (rawTokens.length === 0) {
    problems.push("at least one device token is required (LENSMATE_DEVICE_TOKENS or LENSMATE_DEVICE_TOKEN)");
  } else if (config.tokens.length === 0 && problems.length === 0) {
    problems.push("all device tokens are revoked; at least one active token is required");
  }

  // --- network -------------------------------------------------------------
  if (!Number.isInteger(config.port) || config.port < 0 || config.port > 65535) {
    problems.push("BROKER_PORT must be an integer between 0 and 65535");
  } else if (production && config.port === 0) {
    problems.push("BROKER_PORT must be a fixed port in production");
  }
  if (!config.host || /\s/.test(config.host)) problems.push("BROKER_HOST must be a hostname or IP without spaces");

  // --- provider ------------------------------------------------------------
  if (!["mock", "openai-compatible"].includes(config.providerMode)) {
    problems.push('AI_PROVIDER_MODE must be "mock" or "openai-compatible"');
  }
  if (production && config.providerMode !== "openai-compatible") {
    problems.push('AI_PROVIDER_MODE must be "openai-compatible" in production (mock must not serve real traffic)');
  }
  if (config.providerMode === "openai-compatible") {
    if (!config.providerApiKey) {
      problems.push("AI_PROVIDER_API_KEY is required when AI_PROVIDER_MODE=openai-compatible");
    } else if (production && (config.providerApiKey.length < 20 || PLACEHOLDER_PATTERN.test(config.providerApiKey))) {
      problems.push("AI_PROVIDER_API_KEY looks like a placeholder or is too short for production");
    }
    if (!config.allowedModels.includes(config.providerModel)) {
      problems.push(
        `AI_PROVIDER_MODEL "${config.providerModel}" is not in AI_ALLOWED_MODELS (${config.allowedModels.join(", ")})`,
      );
    }
    const urlProblem = validateProviderBaseUrl(config.providerBaseUrl);
    if (urlProblem) problems.push(urlProblem);
  }

  // --- voice call ----------------------------------------------------------
  if (!["disabled", "mock", "openai-realtime"].includes(config.voiceMode)) {
    problems.push('VOICE_PROVIDER_MODE must be "disabled", "mock", or "openai-realtime"');
  }
  if (production && config.voiceMode === "mock") {
    problems.push('VOICE_PROVIDER_MODE must not be "mock" in production');
  }
  if (config.voiceMode === "openai-realtime") {
    if (!config.voiceApiKey) {
      problems.push("VOICE_PROVIDER_API_KEY is required when VOICE_PROVIDER_MODE=openai-realtime");
    } else if (production && (config.voiceApiKey.length < 20 || PLACEHOLDER_PATTERN.test(config.voiceApiKey))) {
      problems.push("VOICE_PROVIDER_API_KEY looks like a placeholder or is too short for production");
    }
    if (!config.voiceAllowedModels.includes(config.voiceModel)) {
      problems.push(`VOICE_MODEL "${config.voiceModel}" is not in VOICE_ALLOWED_MODELS (${config.voiceAllowedModels.join(", ")})`);
    }
    const voiceUrlProblem = validateProviderBaseUrl(config.voiceBaseUrl);
    if (voiceUrlProblem) problems.push(voiceUrlProblem.replace("AI_PROVIDER_BASE_URL", "VOICE_PROVIDER_BASE_URL"));
  }
  checkInt(problems, "VOICE_MAX_SESSION_SECONDS", config.voiceMaxSessionSeconds, 30, 1800);
  checkNumber(problems, "VOICE_ESTIMATED_COST_USD", config.voiceEstimatedCostUsd, 0, 5);
  if (config.voiceMode === "openai-realtime" && config.voiceEstimatedCostUsd === 0) {
    problems.push("VOICE_ESTIMATED_COST_USD must be greater than 0 with a real voice provider, or calls would bypass the spend cap");
  }
  if (Number.isFinite(config.voiceEstimatedCostUsd) && Number.isFinite(config.monthlySpendCapUsd) && config.voiceEstimatedCostUsd > config.monthlySpendCapUsd) {
    problems.push("VOICE_ESTIMATED_COST_USD must not exceed BROKER_MONTHLY_SPEND_CAP_USD");
  }

  // --- origins -------------------------------------------------------------
  for (const origin of config.allowedOrigins) {
    const problem = validateOrigin(origin, production);
    if (problem) problems.push(problem);
  }

  // --- numeric bounds --------------------------------------------------------
  checkInt(problems, "BROKER_DAILY_REQUEST_LIMIT", config.dailyRequestLimit, 1, 100_000);
  checkInt(problems, "BROKER_MINUTE_REQUEST_LIMIT", config.minuteRequestLimit, 1, 1_000);
  checkNumber(problems, "BROKER_MONTHLY_SPEND_CAP_USD", config.monthlySpendCapUsd, 0.01, 10_000);
  checkNumber(problems, "BROKER_ESTIMATED_COST_USD", config.estimatedCostUsd, 0, 1);
  if (config.providerMode === "openai-compatible" && config.estimatedCostUsd === 0) {
    problems.push(
      "BROKER_ESTIMATED_COST_USD must be greater than 0 with a real provider, " +
        "or requests that report no usage cost would settle at 0 and bypass the spend cap",
    );
  }
  if (
    Number.isFinite(config.estimatedCostUsd) &&
    Number.isFinite(config.monthlySpendCapUsd) &&
    config.estimatedCostUsd > config.monthlySpendCapUsd
  ) {
    problems.push("BROKER_ESTIMATED_COST_USD must not exceed BROKER_MONTHLY_SPEND_CAP_USD");
  }
  checkInt(problems, "BROKER_MAX_BODY_BYTES", config.maxBodyBytes, 1024, 32 * 1024 * 1024);
  checkInt(problems, "BROKER_MAX_IMAGE_BYTES", config.maxImageBytes, 1024, 32 * 1024 * 1024);
  // The image travels base64-encoded inside the JSON body (+~33%, plus the
  // question and field overhead), so an image cap that merely equals the
  // body cap could never actually be sent.
  const encodedImageBytes = Math.ceil(config.maxImageBytes / 3) * 4;
  if (encodedImageBytes + 512 > config.maxBodyBytes) {
    problems.push(
      "BROKER_MAX_IMAGE_BYTES must not exceed BROKER_MAX_BODY_BYTES once base64-encoded " +
        "(allow ~33% encoding overhead plus JSON/question space)",
    );
  }
  checkInt(problems, "BROKER_MAX_QUESTION_CHARS", config.maxQuestionChars, 1, 4000);
  checkInt(problems, "BROKER_MAX_CONNECTIONS", config.maxConnections, 1, 10_000);
  checkInt(problems, "AI_PROVIDER_TIMEOUT_MS", config.providerTimeoutMs, 1000, 120_000);
  checkInt(problems, "AI_PROVIDER_MAX_TOKENS", config.providerMaxTokens, 16, 2000);

  // --- durable state ---------------------------------------------------------
  if (production && !config.dataDir) {
    problems.push(
      "BROKER_DATA_DIR is required in production so quota/spend accounting survives restarts",
    );
  }

  if (problems.length) throw new ConfigError(problems);
  return config;
}

function collectRawTokens(input, problems) {
  const raw = [];
  const list = input.deviceTokens;
  if (typeof list === "string" && list.trim()) {
    for (const entry of splitList(list)) {
      const sep = entry.indexOf(":");
      if (sep <= 0) {
        problems.push('LENSMATE_DEVICE_TOKENS entries must be "id:token" pairs');
        continue;
      }
      raw.push({ id: entry.slice(0, sep).trim(), token: entry.slice(sep + 1).trim() });
    }
  } else if (Array.isArray(list)) {
    for (const entry of list) {
      if (entry && typeof entry === "object") raw.push({ id: String(entry.id ?? ""), token: String(entry.token ?? "").trim() });
    }
  }
  if (typeof input.deviceToken === "string" && input.deviceToken) {
    raw.push({ id: "default", token: input.deviceToken.trim() });
  }
  return raw;
}

function validateProviderBaseUrl(value) {
  let url;
  try {
    url = new URL(value);
  } catch {
    return `AI_PROVIDER_BASE_URL "${value}" is not a valid URL`;
  }
  if (url.username || url.password) return "AI_PROVIDER_BASE_URL must not contain credentials";
  if (url.search || url.hash) return "AI_PROVIDER_BASE_URL must not contain a query string or fragment";
  if (url.protocol === "https:") return null;
  if (url.protocol === "http:" && isLocalHostname(url.hostname)) return null;
  return "AI_PROVIDER_BASE_URL must use https (http is allowed only for localhost)";
}

function validateOrigin(origin, production) {
  if (origin === "*") return 'BROKER_ALLOWED_ORIGINS must not contain "*" (list exact origins)';
  let url;
  try {
    url = new URL(origin);
  } catch {
    return `allowed origin "${origin}" is not a valid URL`;
  }
  if (!["http:", "https:"].includes(url.protocol)) return `allowed origin "${origin}" must use http or https`;
  if (url.pathname !== "/" || url.search || url.hash || url.username || url.password) {
    return `allowed origin "${origin}" must be a bare origin like https://app.example.com`;
  }
  if (production && url.protocol === "http:" && !isLocalHostname(url.hostname)) {
    return `allowed origin "${origin}" must use https in production (http is allowed only for localhost)`;
  }
  return null;
}

function isLocalHostname(hostname) {
  return hostname === "localhost" || hostname === "127.0.0.1" || hostname === "::1" || hostname === "[::1]";
}

function checkInt(problems, name, value, min, max) {
  if (!Number.isInteger(value) || value < min || value > max) {
    problems.push(`${name} must be an integer between ${min} and ${max}`);
  }
}

function checkNumber(problems, name, value, min, max) {
  if (!Number.isFinite(value) || value < min || value > max) {
    problems.push(`${name} must be a number between ${min} and ${max}`);
  }
}

function toNumber(value) {
  return typeof value === "number" ? value : Number(value);
}

function toStringArray(value) {
  if (Array.isArray(value)) return value.map((item) => String(item).trim()).filter(Boolean);
  if (typeof value === "string") return splitList(value);
  return [];
}

export function splitList(value = "") {
  return String(value).split(",").map((item) => item.trim()).filter(Boolean);
}
