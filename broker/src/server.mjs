import { createServer } from "node:http";
import { timingSafeEqual } from "node:crypto";
import { pathToFileURL } from "node:url";

const MAX_BODY_BYTES = 8 * 1024 * 1024;
const MAX_QUESTION_CHARS = 1000;
const IMAGE_DATA_URL = /^data:image\/(jpeg|jpg|png|webp);base64,[a-z0-9+/=]+$/i;

export function loadConfig(env = process.env) {
  return {
    host: env.BROKER_HOST || "127.0.0.1",
    port: Number(env.BROKER_PORT || 8787),
    deviceToken: env.LENSMATE_DEVICE_TOKEN || "",
    providerMode: env.AI_PROVIDER_MODE || "mock",
    providerBaseUrl: (env.AI_PROVIDER_BASE_URL || "https://openrouter.ai/api/v1").replace(/\/$/, ""),
    providerApiKey: env.AI_PROVIDER_API_KEY || "",
    providerModel: env.AI_PROVIDER_MODEL || "",
    allowedModels: splitList(env.AI_ALLOWED_MODELS),
    allowedOrigins: splitList(env.BROKER_ALLOWED_ORIGINS || "http://localhost:4173,http://127.0.0.1:4173"),
    dailyRequestLimit: Number(env.BROKER_DAILY_REQUEST_LIMIT || 100),
    minuteRequestLimit: Number(env.BROKER_MINUTE_REQUEST_LIMIT || 10),
    providerTimeoutMs: Number(env.AI_PROVIDER_TIMEOUT_MS || 30000),
  };
}

export function createBrokerServer(config = loadConfig(), fetchImpl = fetch) {
  const usage = { day: today(), count: 0, minuteWindow: [] };

  return createServer(async (req, res) => {
    setCors(req, res, config);
    if (req.method === "OPTIONS") return sendJson(res, 204, null);
    if (req.method === "GET" && req.url === "/health") {
      return sendJson(res, 200, {
        ok: true,
        service: "lensmate-broker",
        providerMode: config.providerMode,
        modelConfigured: Boolean(config.providerModel),
      });
    }
    if (req.method !== "POST" || req.url !== "/v1/ask") {
      return sendJson(res, 404, { error: "not_found" });
    }
    if (!isAuthorised(req, config.deviceToken)) {
      return sendJson(res, 401, { error: "unauthorised" });
    }

    const limitError = checkLimits(usage, config);
    if (limitError) return sendJson(res, 429, { error: limitError });

    let body;
    try {
      body = JSON.parse(await readBody(req));
    } catch (error) {
      return sendJson(res, error.statusCode || 400, { error: error.message });
    }

    const validationError = validateAsk(body);
    if (validationError) return sendJson(res, 400, { error: validationError });

    try {
      const answer = config.providerMode === "mock"
        ? mockAnswer(body.question)
        : await askProvider(config, body, fetchImpl);
      usage.count += 1;
      return sendJson(res, 200, {
        answer,
        providerMode: config.providerMode,
        model: config.providerMode === "mock" ? "mock" : config.providerModel,
        stored: false,
      });
    } catch (error) {
      return sendJson(res, 502, { error: "provider_error", message: safeMessage(error) });
    }
  });
}

function validateAsk(body) {
  if (!body || typeof body !== "object") return "invalid_body";
  if (body.consentToCloud !== true) return "cloud_consent_required";
  if (typeof body.question !== "string" || !body.question.trim()) return "question_required";
  if (body.question.length > MAX_QUESTION_CHARS) return "question_too_long";
  if (typeof body.imageDataUrl !== "string" || !IMAGE_DATA_URL.test(body.imageDataUrl)) {
    return "valid_image_data_url_required";
  }
  return null;
}

async function askProvider(config, body, fetchImpl) {
  if (config.providerMode !== "openai-compatible") {
    throw new Error("Unsupported AI_PROVIDER_MODE");
  }
  if (!config.providerApiKey) throw new Error("AI provider key is not configured");
  if (!config.providerModel) throw new Error("AI provider model is not configured");
  if (config.allowedModels.length && !config.allowedModels.includes(config.providerModel)) {
    throw new Error("Configured model is not allowlisted");
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), config.providerTimeoutMs);
  try {
    const response = await fetchImpl(`${config.providerBaseUrl}/chat/completions`, {
      method: "POST",
      signal: controller.signal,
      headers: {
        authorization: `Bearer ${config.providerApiKey}`,
        "content-type": "application/json",
      },
      body: JSON.stringify({
        model: config.providerModel,
        temperature: 0.2,
        max_tokens: 300,
        messages: [
          {
            role: "system",
            content:
              "You are LensMate, private AI spectacles. Answer briefly and accurately from the image. " +
              "If text or details are unclear, say so. Never identify a person. Never claim lie detection. " +
              "For bus questions, do not confirm unless route and location data in the prompt are reliable.",
          },
          {
            role: "user",
            content: [
              { type: "text", text: body.question.trim() },
              { type: "image_url", image_url: { url: body.imageDataUrl } },
            ],
          },
        ],
      }),
    });
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new Error(payload?.error?.message || `Provider returned ${response.status}`);
    }
    const answer = payload?.choices?.[0]?.message?.content;
    if (typeof answer !== "string" || !answer.trim()) throw new Error("Provider returned no answer");
    return answer.trim();
  } finally {
    clearTimeout(timeout);
  }
}

function mockAnswer(question) {
  return `Mock broker answer to “${question.trim()}”. Configure a vision provider for a real image answer.`;
}

function isAuthorised(req, expectedToken) {
  if (!expectedToken) return false;
  const header = req.headers.authorization || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";
  const expected = Buffer.from(expectedToken);
  const actual = Buffer.from(token);
  return expected.length === actual.length && timingSafeEqual(expected, actual);
}

function checkLimits(usage, config) {
  const currentDay = today();
  if (usage.day !== currentDay) {
    usage.day = currentDay;
    usage.count = 0;
  }
  if (usage.count >= config.dailyRequestLimit) return "daily_request_limit_reached";
  const now = Date.now();
  usage.minuteWindow = usage.minuteWindow.filter((time) => now - time < 60_000);
  if (usage.minuteWindow.length >= config.minuteRequestLimit) return "minute_request_limit_reached";
  usage.minuteWindow.push(now);
  return null;
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on("data", (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        const error = new Error("request_too_large");
        error.statusCode = 413;
        reject(error);
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

function setCors(req, res, config) {
  const origin = req.headers.origin;
  if (origin && config.allowedOrigins.includes(origin)) {
    res.setHeader("access-control-allow-origin", origin);
    res.setHeader("vary", "Origin");
  }
  res.setHeader("access-control-allow-methods", "GET,POST,OPTIONS");
  res.setHeader("access-control-allow-headers", "authorization,content-type");
  res.setHeader("cache-control", "no-store");
  res.setHeader("x-content-type-options", "nosniff");
}

function sendJson(res, status, payload) {
  res.statusCode = status;
  if (payload === null) return res.end();
  res.setHeader("content-type", "application/json; charset=utf-8");
  return res.end(JSON.stringify(payload));
}

function splitList(value = "") {
  return value.split(",").map((item) => item.trim()).filter(Boolean);
}

function today() {
  return new Date().toISOString().slice(0, 10);
}

function safeMessage(error) {
  return String(error?.message || "Provider request failed").slice(0, 300);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const config = loadConfig();
  if (!config.deviceToken) {
    console.error("LENSMATE_DEVICE_TOKEN is required");
    process.exit(1);
  }
  createBrokerServer(config).listen(config.port, config.host, () => {
    console.log(`LensMate broker listening on http://${config.host}:${config.port} (${config.providerMode})`);
  });
}
