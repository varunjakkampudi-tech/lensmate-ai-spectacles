// HTTP application: routing, security headers, strict CORS, structured
// redacted logging, quota enforcement and provider dispatch.
//
// Logging contract: one JSON line per request to stdout (injectable logger)
// with ONLY non-sensitive fields — request id, method, matched route,
// status, duration, token id, provider model, settled cost. Never the
// question, image, answer, device token, provider key, or client IP.

import { createServer } from "node:http";
import { randomUUID } from "node:crypto";
import { normalizeConfig } from "./config.mjs";
import { authenticate } from "./auth.mjs";
import { QuotaStore } from "./quota.mjs";
import { askProvider, checkClaimProvider, mockAnswer, mockClaimAnswer, ProviderError } from "./provider.mjs";
import { validateAsk, validateClaimCheck } from "./validate.mjs";
import { mintVoiceSession, validateVoiceSessionRequest, VoiceError } from "./voice.mjs";

const ROUTES = {
  "/health": ["GET"],
  "/ready": ["GET"],
  "/v1/ask": ["POST"],
  "/v1/claim-check": ["POST"],
  "/v1/usage": ["GET"],
  "/v1/voice/session": ["POST"],
};

const REQUEST_ID_PATTERN = /^[A-Za-z0-9_-]{8,128}$/;

/**
 * Create the broker HTTP server (not yet listening).
 * @param {object} configInput plain config or loadConfig() output
 * @param {object} [deps]
 * @param {Function} [deps.fetchImpl] provider fetch (tests)
 * @param {(entry: object) => void} [deps.logger] structured log sink
 * @param {QuotaStore} [deps.quotaStore] pre-built store (tests)
 * @param {() => Date} [deps.now] clock injection (tests)
 * The returned server has `.broker = { config, quotaStore, shutdown }`.
 */
export function createBrokerServer(configInput = {}, deps = {}) {
  const config = isNormalized(configInput) ? configInput : normalizeConfig(configInput);
  const fetchImpl = deps.fetchImpl ?? fetch;
  const logger = deps.logger ?? defaultLogger;
  const quotaStore = deps.quotaStore ?? new QuotaStore({
    dataDir: config.dataDir,
    dailyRequestLimit: config.dailyRequestLimit,
    minuteRequestLimit: config.minuteRequestLimit,
    monthlySpendCapUsd: config.monthlySpendCapUsd,
    now: deps.now,
  });

  // Per-IP unauthenticated flood guard (health + failed auth). IPs are
  // counted in memory only and never logged (logging contract above).
  const ipHits = new Map();
  const server = createServer((req, res) => {
    handleRequest(req, res, { config, fetchImpl, logger, quotaStore, ipHits }).catch(() => {
      // Last-resort guard: never leak internals, never hang the socket.
      if (!res.headersSent) sendJson(res, 500, { error: "internal_error" });
      else res.end();
    });
  });

  server.headersTimeout = 10_000;
  server.requestTimeout = config.providerTimeoutMs + 15_000;
  server.keepAliveTimeout = 5_000;
  server.maxConnections = config.maxConnections;

  server.broker = {
    config,
    quotaStore,
    /** Stop accepting, drain in-flight requests, force-close after grace. */
    shutdown(graceMs = 10_000) {
      return new Promise((resolve) => {
        const force = setTimeout(() => server.closeAllConnections?.(), graceMs);
        force.unref?.();
        server.close(() => {
          clearTimeout(force);
          resolve();
        });
        server.closeIdleConnections?.();
      });
    },
  };
  return server;
}

const IP_LIMIT_PER_MINUTE = 120;
function allowIp(ipHits, ip) {
  if (!ipHits || !ip) return true;
  const now = Date.now();
  const windowStart = now - 60_000;
  let hits = ipHits.get(ip);
  if (!hits) { hits = []; ipHits.set(ip, hits); }
  while (hits.length && hits[0] <= windowStart) hits.shift();
  if (hits.length >= IP_LIMIT_PER_MINUTE) return false;
  hits.push(now);
  if (ipHits.size > 10_000) { // bound memory under address churn
    for (const [key, value] of ipHits) if (!value.length || value[value.length - 1] <= windowStart) ipHits.delete(key);
  }
  return true;
}

function isNormalized(config) {
  return Array.isArray(config?.tokens) && config.tokens.every((t) => typeof t?.digestHex === "string");
}

async function handleRequest(req, res, ctx) {
  const { config, logger } = ctx;
  const startedAt = process.hrtime.bigint();
  const requestId = pickRequestId(req);
  const logFields = { requestId, method: req.method, route: "unmatched" };
  res.setHeader("x-request-id", requestId);
  setSecurityHeaders(res);
  const corsAllowed = setCors(req, res, config);

  res.on("finish", () => {
    logger({
      ts: new Date().toISOString(),
      level: res.statusCode >= 500 ? "error" : "info",
      event: "request",
      ...logFields,
      status: res.statusCode,
      durationMs: Math.round(Number(process.hrtime.bigint() - startedAt) / 1e6),
    });
  });

  let pathname;
  try {
    pathname = new URL(req.url, "http://broker.invalid").pathname;
  } catch {
    return sendJson(res, 400, { error: "bad_request" });
  }
  if (!allowIp(ctx.ipHits, req.socket?.remoteAddress)) {
    res.setHeader("retry-after", "60");
    return sendJson(res, 429, { error: "rate_limited" });
  }
  const allowedMethods = ROUTES[pathname];
  if (!allowedMethods) return sendJson(res, 404, { error: "not_found" });
  logFields.route = pathname;

  if (req.method === "OPTIONS") {
    if (req.headers.origin && !corsAllowed) {
      return sendJson(res, 403, { error: "origin_not_allowed" });
    }
    res.statusCode = 204;
    return res.end();
  }
  if (!allowedMethods.includes(req.method)) {
    res.setHeader("allow", [...allowedMethods, "OPTIONS"].join(", "));
    return sendJson(res, 405, { error: "method_not_allowed" });
  }

  if (pathname === "/health") {
    // Liveness only: no auth, no secrets, no quota/config detail.
    return sendJson(res, 200, {
      ok: true,
      service: "lensmate-broker",
      providerMode: config.providerMode,
      modelConfigured: Boolean(config.providerModel),
      voiceConfigured: config.voiceMode !== "disabled",
    });
  }

  // Everything below requires a device token. /ready is authenticated
  // because it reveals config/quota-store state; load balancers that cannot
  // send a token should probe /health instead.
  const auth = authenticate(req, config);
  if (!auth) {
    res.setHeader("www-authenticate", "Bearer");
    return sendJson(res, 401, { error: "unauthorised" });
  }
  logFields.tokenId = auth.tokenId;

  if (pathname === "/ready") return handleReady(res, ctx);
  if (pathname === "/v1/voice/session") return handleVoiceSession(req, res, ctx, auth, logFields);
  if (pathname === "/v1/usage") return sendJson(res, 200, ctx.quotaStore.usageFor(auth.tokenId));
  return handleProviderRequest(req, res, ctx, auth, logFields, pathname);
}

function handleReady(res, { config, quotaStore }) {
  const checks = {
    config: true, // validated at startup; reaching here means it passed
    quotaStoreWritable: quotaStore.checkWritable(),
    providerConfigured:
      config.providerMode === "mock" ||
      Boolean(config.providerApiKey && config.providerModel && config.allowedModels.includes(config.providerModel)),
    voiceConfigured:
      config.voiceMode === "disabled" ||
      config.voiceMode === "mock" ||
      Boolean(config.voiceApiKey && config.voiceAllowedModels.includes(config.voiceModel)),
    // Deliberately no live provider ping: it would spend quota/money and
    // couple readiness to provider uptime. Provider failures surface as
    // mapped errors on /v1/ask instead.
  };
  const ok = Object.values(checks).every(Boolean);
  return sendJson(res, ok ? 200 : 503, { ok, checks });
}

async function handleProviderRequest(req, res, ctx, auth, logFields, pathname) {
  const isClaimCheck = pathname === "/v1/claim-check";
  const { config, fetchImpl, quotaStore } = ctx;

  const contentType = String(req.headers["content-type"] ?? "").split(";")[0].trim().toLowerCase();
  if (contentType !== "application/json") {
    return sendJson(res, 415, { error: "unsupported_media_type" });
  }

  let rawBody;
  try {
    rawBody = await readBody(req, config.maxBodyBytes);
  } catch (error) {
    if (error.code === "request_too_large") {
      res.on("finish", () => req.socket?.destroy());
      return sendJson(res, 413, { error: "request_too_large" });
    }
    return sendJson(res, 400, { error: "invalid_body" });
  }

  let body;
  try {
    body = JSON.parse(rawBody);
  } catch {
    return sendJson(res, 400, { error: "invalid_json" });
  }

  const validated = isClaimCheck ? validateClaimCheck(body) : validateAsk(body, config);
  if (validated.error) {
    const status = validated.error === "image_too_large" ? 413 : 400;
    return sendJson(res, status, { error: validated.error });
  }

  // Reserve only after validation, immediately before the provider call,
  // so malformed requests never consume quota and concurrent requests
  // cannot overspend (reserve is synchronous and durable).
  const estimatedCostUsd = config.providerMode === "mock" ? 0 : config.estimatedCostUsd;
  const reservation = quotaStore.reserve(auth.tokenId, estimatedCostUsd);
  if (!reservation.ok) {
    if (reservation.error === "quota_store_unavailable") {
      return sendJson(res, 503, { error: "quota_store_unavailable" });
    }
    if (reservation.retryAfterSeconds) res.setHeader("retry-after", String(reservation.retryAfterSeconds));
    return sendJson(res, 429, { error: reservation.error });
  }

  logFields.model = config.providerMode === "mock" ? "mock" : config.providerModel;
  try {
    let answer;
    let costUsd = 0;
    let extra = {};
    if (config.providerMode === "mock") {
      answer = isClaimCheck ? mockClaimAnswer() : mockAnswer(validated.question);
      if (isClaimCheck) extra = { verdict: "uncertain", citations: citationList(validated.sources) };
      quotaStore.settle(reservation.reservation, 0);
    } else {
      const result = isClaimCheck
        ? await checkClaimProvider(config, validated, fetchImpl)
        : await askProvider(config, validated, fetchImpl);
      answer = result.answer;
      if (isClaimCheck) {
        extra = { verdict: result.verdict, citations: citationList(validated.sources) };
      }
      costUsd = result.costUsd ?? estimatedCostUsd; // no reported cost -> charge the estimate
      quotaStore.settle(reservation.reservation, costUsd);
    }
    logFields.costUsd = costUsd;
    return sendJson(res, 200, {
      answer,
      provider: config.providerMode,
      providerMode: config.providerMode,
      model: logFields.model,
      stored: false,
      usage: { costUsd },
      requestId: logFields.requestId,
      ...extra,
    });
  } catch (error) {
    quotaStore.release(reservation.reservation);
    if (error instanceof ProviderError) {
      logFields.providerError = error.kind;
      if (error.retryAfterSeconds) res.setHeader("retry-after", String(error.retryAfterSeconds));
      return sendJson(res, error.clientStatus, { error: error.clientError });
    }
    return sendJson(res, 502, { error: "provider_unavailable" });
  }
}

// Voice call: mint a short-lived ephemeral secret only. Audio flows
// phone <-> provider over WebRTC and never passes through the broker.
// Quota is reserved for the whole capped session before minting and
// settled at the estimate, because the broker cannot observe call usage;
// the estimate must stay conservative (see docs/voice-call.md).
async function handleVoiceSession(req, res, ctx, auth, logFields) {
  const { config, fetchImpl, quotaStore } = ctx;
  if (config.voiceMode === "disabled") {
    return sendJson(res, 503, { error: "voice_not_configured" });
  }
  const contentType = String(req.headers["content-type"] ?? "").split(";")[0].trim().toLowerCase();
  if (contentType !== "application/json") {
    return sendJson(res, 415, { error: "unsupported_media_type" });
  }
  let body;
  try {
    body = JSON.parse(await readBody(req, 16 * 1024));
  } catch (error) {
    if (error.code === "request_too_large") return sendJson(res, 413, { error: "request_too_large" });
    return sendJson(res, 400, { error: "invalid_json" });
  }
  const validated = validateVoiceSessionRequest(body);
  if (validated.error) return sendJson(res, 400, { error: validated.error });

  const estimatedCostUsd = config.voiceMode === "mock" ? 0 : config.voiceEstimatedCostUsd;
  const reservation = quotaStore.reserve(auth.tokenId, estimatedCostUsd);
  if (!reservation.ok) {
    if (reservation.error === "quota_store_unavailable") {
      return sendJson(res, 503, { error: "quota_store_unavailable" });
    }
    if (reservation.retryAfterSeconds) res.setHeader("retry-after", String(reservation.retryAfterSeconds));
    return sendJson(res, 429, { error: reservation.error });
  }
  logFields.model = config.voiceMode === "mock" ? "mock" : config.voiceModel;
  try {
    const session = await mintVoiceSession(config, fetchImpl);
    quotaStore.settle(reservation.reservation, estimatedCostUsd);
    logFields.costUsd = estimatedCostUsd;
    return sendJson(res, 200, {
      ...session,
      stored: false,
      usage: { costUsd: estimatedCostUsd, estimated: true },
      requestId: logFields.requestId,
    });
  } catch (error) {
    quotaStore.release(reservation.reservation);
    if (error instanceof VoiceError) {
      logFields.providerError = error.kind;
      return sendJson(res, error.clientStatus, { error: error.clientError });
    }
    return sendJson(res, 502, { error: "voice_provider_unavailable" });
  }
}

function citationList(sources) {
  return sources.map((source, index) => ({
    index: index + 1,
    title: source.title ?? null,
    url: source.url ?? null,
  }));
}

function readBody(req, maxBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    let settled = false;
    req.on("data", (chunk) => {
      if (settled) return;
      size += chunk.length;
      if (size > maxBytes) {
        settled = true;
        req.pause(); // stop streaming; handler responds 413 then destroys socket
        const error = new Error("request_too_large");
        error.code = "request_too_large";
        reject(error);
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (!settled) resolve(Buffer.concat(chunks).toString("utf8"));
    });
    req.on("error", (error) => {
      if (!settled) reject(error);
    });
  });
}

function setSecurityHeaders(res) {
  res.setHeader("x-content-type-options", "nosniff");
  res.setHeader("cache-control", "no-store");
  res.setHeader("x-frame-options", "DENY");
  res.setHeader("referrer-policy", "no-referrer");
  res.setHeader("content-security-policy", "default-src 'none'; frame-ancestors 'none'");
  res.setHeader("cross-origin-resource-policy", "same-origin");
}

function setCors(req, res, config) {
  const origin = req.headers.origin;
  const allowed = Boolean(origin) && config.allowedOrigins.includes(origin);
  if (allowed) {
    res.setHeader("access-control-allow-origin", origin);
    res.setHeader("vary", "Origin");
    res.setHeader("access-control-allow-methods", "GET, POST, OPTIONS");
    res.setHeader("access-control-allow-headers", "authorization, content-type");
    res.setHeader("access-control-max-age", "600");
  }
  return allowed;
}

function pickRequestId(req) {
  const incoming = req.headers["x-request-id"];
  if (typeof incoming === "string" && REQUEST_ID_PATTERN.test(incoming)) return incoming;
  return randomUUID();
}

function sendJson(res, status, payload) {
  res.statusCode = status;
  res.setHeader("content-type", "application/json; charset=utf-8");
  return res.end(JSON.stringify(payload));
}

function defaultLogger(entry) {
  process.stdout.write(`${JSON.stringify(entry)}\n`);
}
