import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createBrokerServer } from "./server.mjs";
import { QuotaStoreError } from "./quota.mjs";

// Fake credentials only — never real tokens or keys in tests.
const TOKEN = "fake-device-token-0123456789abcdef0123456789";
const TOKEN_2 = "fake-device-token-fedcba9876543210fedcba98";
const PROVIDER_KEY = "sk-fake-provider-key-0123456789abcdef";

function imageDataUrl(type, payloadBytes = 64) {
  const heads = {
    jpeg: Buffer.from([0xff, 0xd8, 0xff, 0xe0]),
    png: Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    webp: Buffer.concat([Buffer.from("RIFF"), Buffer.from([0x24, 0, 0, 0]), Buffer.from("WEBP")]),
  };
  const bytes = Buffer.concat([heads[type], Buffer.alloc(payloadBytes, 0x61)]);
  return `data:image/${type};base64,${bytes.toString("base64")}`;
}
const JPEG = imageDataUrl("jpeg");

function baseConfig(overrides = {}) {
  return {
    host: "127.0.0.1",
    port: 0,
    deviceTokens: [{ id: "phone1", token: TOKEN }],
    providerMode: "mock",
    providerBaseUrl: "https://provider.example/v1",
    providerApiKey: "",
    providerModel: "openai/gpt-4o-mini",
    allowedModels: ["openai/gpt-4o-mini"],
    allowedOrigins: ["http://localhost:4173"],
    dailyRequestLimit: 100,
    minuteRequestLimit: 10,
    monthlySpendCapUsd: 5,
    estimatedCostUsd: 0.01,
    providerTimeoutMs: 1000,
    ...overrides,
  };
}

function providerConfig(overrides = {}) {
  return baseConfig({
    providerMode: "openai-compatible",
    providerApiKey: PROVIDER_KEY,
    ...overrides,
  });
}

async function startServer(config, deps = {}) {
  const logs = [];
  const server = createBrokerServer(config, { logger: (entry) => logs.push(entry), ...deps });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  return { server, logs, baseUrl: `http://127.0.0.1:${server.address().port}` };
}

async function withServer(config, deps, run) {
  if (typeof deps === "function") {
    run = deps;
    deps = {};
  }
  const ctx = await startServer(config, deps);
  try {
    await run(ctx);
  } finally {
    await ctx.server.broker.shutdown(500);
    ctx.server.closeAllConnections?.();
  }
}

function ask(baseUrl, body, token = TOKEN, headers = {}) {
  return fetch(`${baseUrl}/v1/ask`, {
    method: "POST",
    headers: { authorization: `Bearer ${token}`, "content-type": "application/json", ...headers },
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
}

const validAsk = { question: "What does that sign say?", imageDataUrl: JPEG, consentToCloud: true };

function providerOk({ answer = "The sign says Bus Stand.", cost = 0.004 } = {}) {
  return async () => ({
    ok: true,
    status: 200,
    headers: new Headers(),
    text: async () => JSON.stringify({
      choices: [{ message: { content: answer } }],
      usage: { prompt_tokens: 100, completion_tokens: 10, cost },
    }),
  });
}

// ---------------------------------------------------------------- health/routes

test("health is public, exposes no secrets, and carries security headers", async () => {
  await withServer(baseConfig(), async ({ baseUrl }) => {
    const response = await fetch(`${baseUrl}/health`);
    const body = await response.json();
    assert.equal(response.status, 200);
    assert.equal(body.ok, true);
    assert.equal(body.service, "lensmate-broker");
    assert.equal(JSON.stringify(body).includes(TOKEN), false);
    assert.equal(response.headers.get("x-content-type-options"), "nosniff");
    assert.equal(response.headers.get("cache-control"), "no-store");
    assert.equal(response.headers.get("x-frame-options"), "DENY");
    assert.equal(response.headers.get("referrer-policy"), "no-referrer");
    assert.match(response.headers.get("content-security-policy"), /default-src 'none'/);
    assert.ok(response.headers.get("x-request-id"));
  });
});

test("unknown route 404, known route wrong method 405 with Allow", async () => {
  await withServer(baseConfig(), async ({ baseUrl }) => {
    assert.equal((await fetch(`${baseUrl}/nope`)).status, 404);
    const wrong = await fetch(`${baseUrl}/v1/ask`);
    assert.equal(wrong.status, 405);
    assert.match(wrong.headers.get("allow"), /POST/);
    assert.equal((await wrong.json()).error, "method_not_allowed");
    const wrongHealth = await fetch(`${baseUrl}/health`, { method: "POST" });
    assert.equal(wrongHealth.status, 405);
  });
});

test("request id is echoed when sane and replaced when not", async () => {
  await withServer(baseConfig(), async ({ baseUrl }) => {
    const echoed = await fetch(`${baseUrl}/health`, { headers: { "x-request-id": "test-request-123" } });
    assert.equal(echoed.headers.get("x-request-id"), "test-request-123");
    const replaced = await fetch(`${baseUrl}/health`, { headers: { "x-request-id": "bad id with spaces!!" } });
    assert.notEqual(replaced.headers.get("x-request-id"), "bad id with spaces!!");
  });
});

// ---------------------------------------------------------------- auth

test("ask requires a valid device token", async () => {
  await withServer(baseConfig(), async ({ baseUrl }) => {
    const missing = await fetch(`${baseUrl}/v1/ask`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(validAsk),
    });
    assert.equal(missing.status, 401);
    assert.equal(missing.headers.get("www-authenticate"), "Bearer");

    const wrong = await ask(baseUrl, validAsk, "wrong-token");
    assert.equal(wrong.status, 401);
    assert.equal((await wrong.json()).error, "unauthorised");
  });
});

test("multiple tokens work independently; revoked token is refused", async () => {
  const config = baseConfig({
    deviceTokens: [
      { id: "phone1", token: TOKEN },
      { id: "phone2", token: TOKEN_2 },
    ],
    revokedTokenIds: ["phone2"],
  });
  await withServer(config, async ({ baseUrl }) => {
    assert.equal((await ask(baseUrl, validAsk, TOKEN)).status, 200);
    assert.equal((await ask(baseUrl, validAsk, TOKEN_2)).status, 401);
  });
});

// ---------------------------------------------------------------- validation

test("consent, question bounds, content type and JSON are validated", async () => {
  await withServer(baseConfig(), async ({ baseUrl }) => {
    const noConsent = await ask(baseUrl, { ...validAsk, consentToCloud: false });
    assert.equal(noConsent.status, 400);
    assert.equal((await noConsent.json()).error, "cloud_consent_required");

    const noQuestion = await ask(baseUrl, { ...validAsk, question: "  " });
    assert.equal((await noQuestion.json()).error, "question_required");

    const longQuestion = await ask(baseUrl, { ...validAsk, question: "x".repeat(1001) });
    assert.equal((await longQuestion.json()).error, "question_too_long");

    const badJson = await ask(baseUrl, "{not json");
    assert.equal(badJson.status, 400);
    assert.equal((await badJson.json()).error, "invalid_json");

    const wrongType = await fetch(`${baseUrl}/v1/ask`, {
      method: "POST",
      headers: { authorization: `Bearer ${TOKEN}`, "content-type": "text/plain" },
      body: JSON.stringify(validAsk),
    });
    assert.equal(wrongType.status, 415);
  });
});

test("image validation: magic bytes, type mismatch, garbage, oversize", async () => {
  await withServer(baseConfig({ maxImageBytes: 2048, maxBodyBytes: 8192 }), async ({ baseUrl }) => {
    for (const type of ["jpeg", "png", "webp"]) {
      const ok = await ask(baseUrl, { ...validAsk, imageDataUrl: imageDataUrl(type) });
      assert.equal(ok.status, 200, `${type} should be accepted`);
    }
    // PNG bytes declared as JPEG
    const mismatch = await ask(baseUrl, {
      ...validAsk,
      imageDataUrl: imageDataUrl("png").replace("image/png", "image/jpeg"),
    });
    assert.equal(mismatch.status, 400);
    assert.equal((await mismatch.json()).error, "image_type_mismatch");

    // "hello" is valid base64 but not an image
    const notImage = await ask(baseUrl, { ...validAsk, imageDataUrl: "data:image/jpeg;base64,aGVsbG8=" });
    assert.equal((await notImage.json()).error, "image_type_mismatch");

    const garbage = await ask(baseUrl, { ...validAsk, imageDataUrl: "data:image/jpeg;base64,!!!" });
    assert.equal((await garbage.json()).error, "valid_image_data_url_required");

    const gif = await ask(baseUrl, { ...validAsk, imageDataUrl: "data:image/gif;base64,R0lGODlh" });
    assert.equal((await gif.json()).error, "valid_image_data_url_required");

    const oversize = await ask(baseUrl, { ...validAsk, imageDataUrl: imageDataUrl("jpeg", 4096) });
    assert.equal(oversize.status, 413);
    assert.equal((await oversize.json()).error, "image_too_large");
  });
});

test("oversize request body is aborted with 413", async () => {
  await withServer(baseConfig({ maxBodyBytes: 2048, maxImageBytes: 1024 }), async ({ baseUrl }) => {
    const response = await ask(baseUrl, { ...validAsk, padding: "x".repeat(8192) });
    assert.equal(response.status, 413);
    assert.equal((await response.json()).error, "request_too_large");
  });
});

test("mock answer keeps phone-prototype response fields", async () => {
  await withServer(baseConfig(), async ({ baseUrl }) => {
    const response = await ask(baseUrl, validAsk);
    const body = await response.json();
    assert.equal(response.status, 200);
    assert.match(body.answer, /Mock broker answer/);
    assert.equal(body.provider, "mock");
    assert.equal(body.providerMode, "mock");
    assert.equal(body.model, "mock");
    assert.equal(body.stored, false);
  });
});

// ---------------------------------------------------------------- CORS

test("CORS: allowlisted origin gets headers, others get none; preflight enforced", async () => {
  await withServer(baseConfig(), async ({ baseUrl }) => {
    const allowed = await fetch(`${baseUrl}/health`, { headers: { origin: "http://localhost:4173" } });
    assert.equal(allowed.headers.get("access-control-allow-origin"), "http://localhost:4173");

    const denied = await fetch(`${baseUrl}/health`, { headers: { origin: "https://evil.example" } });
    assert.equal(denied.headers.get("access-control-allow-origin"), null);

    const preflight = await fetch(`${baseUrl}/v1/ask`, {
      method: "OPTIONS",
      headers: {
        origin: "http://localhost:4173",
        "access-control-request-method": "POST",
        "access-control-request-headers": "authorization,content-type",
      },
    });
    assert.equal(preflight.status, 204);
    assert.equal(preflight.headers.get("access-control-allow-origin"), "http://localhost:4173");
    assert.match(preflight.headers.get("access-control-allow-headers"), /authorization/);

    const badPreflight = await fetch(`${baseUrl}/v1/ask`, {
      method: "OPTIONS",
      headers: { origin: "https://evil.example", "access-control-request-method": "POST" },
    });
    assert.equal(badPreflight.status, 403);
    assert.equal(badPreflight.headers.get("access-control-allow-origin"), null);
  });
});

// ---------------------------------------------------------------- provider

test("provider receives image/question with safety system prompt; cost is settled", async () => {
  let providerUrl;
  let providerOptions;
  const fakeFetch = async (url, options) => {
    providerUrl = url;
    providerOptions = options;
    return providerOk()();
  };
  await withServer(providerConfig(), { fetchImpl: fakeFetch }, async ({ baseUrl }) => {
    const response = await ask(baseUrl, validAsk);
    const body = await response.json();
    assert.equal(response.status, 200);
    assert.equal(body.answer, "The sign says Bus Stand.");
    assert.equal(body.provider, "openai-compatible");
    assert.equal(body.model, "openai/gpt-4o-mini");
    assert.equal(body.stored, false);
    assert.equal(body.usage.costUsd, 0.004);

    assert.equal(providerUrl, "https://provider.example/v1/chat/completions");
    assert.equal(providerOptions.headers.authorization, `Bearer ${PROVIDER_KEY}`);
    const sent = JSON.parse(providerOptions.body);
    assert.equal(sent.model, "openai/gpt-4o-mini");
    assert.deepEqual(sent.usage, { include: true });
    const system = sent.messages[0].content;
    assert.match(system, /Never identify a person/);
    assert.match(system, /Never claim lie detection/);
    assert.match(system, /bus/i);
    assert.equal(sent.messages[1].content[0].text, validAsk.question);
    assert.equal(sent.messages[1].content[1].image_url.url, JPEG);

    const usage = await (await fetch(`${baseUrl}/v1/usage`, {
      headers: { authorization: `Bearer ${TOKEN}` },
    })).json();
    assert.equal(usage.dailyUsed, 1);
    assert.equal(usage.monthSpendUsd, 0.004);
    assert.equal(usage.monthlySpendCapUsd, 5);
  });
});

test("provider without reported cost settles at the estimate", async () => {
  const fakeFetch = async () => ({
    ok: true,
    status: 200,
    headers: new Headers(),
    text: async () => JSON.stringify({ choices: [{ message: { content: "Answer." } }] }),
  });
  await withServer(providerConfig({ estimatedCostUsd: 0.01 }), { fetchImpl: fakeFetch }, async ({ baseUrl }) => {
    const body = await (await ask(baseUrl, validAsk)).json();
    assert.equal(body.usage.costUsd, 0.01);
  });
});

test("provider errors map to clean client errors without leaking internals", async () => {
  const cases = [
    { status: 401, expectStatus: 502, expectError: "provider_auth_error" },
    { status: 403, expectStatus: 502, expectError: "provider_auth_error" },
    { status: 404, expectStatus: 502, expectError: "provider_model_unavailable" },
    { status: 429, expectStatus: 429, expectError: "provider_rate_limited", retryAfter: "30" },
    { status: 500, expectStatus: 502, expectError: "provider_unavailable" },
    { status: 503, expectStatus: 502, expectError: "provider_unavailable" },
    { status: 400, expectStatus: 502, expectError: "provider_rejected" },
  ];
  for (const { status, expectStatus, expectError, retryAfter } of cases) {
    const fakeFetch = async () => ({
      ok: false,
      status,
      headers: new Headers(retryAfter ? { "retry-after": retryAfter } : {}),
      text: async () => JSON.stringify({
        error: { message: `internal detail with key ${PROVIDER_KEY} and account info` },
      }),
    });
    await withServer(providerConfig(), { fetchImpl: fakeFetch }, async ({ baseUrl }) => {
      const response = await ask(baseUrl, validAsk);
      const text = await response.text();
      assert.equal(response.status, expectStatus, `provider ${status}`);
      assert.equal(JSON.parse(text).error, expectError);
      assert.equal(text.includes(PROVIDER_KEY), false, "must not leak provider internals");
      assert.equal(text.includes("internal detail"), false);
      if (retryAfter) assert.equal(response.headers.get("retry-after"), retryAfter);
    });
  }
});

test("provider timeout, network failure, malformed and empty responses map cleanly", async () => {
  const scenarios = [
    {
      name: "timeout",
      fetchImpl: async () => {
        const error = new Error("aborted");
        error.name = "AbortError";
        throw error;
      },
      expectStatus: 504,
      expectError: "provider_timeout",
    },
    {
      name: "network",
      fetchImpl: async () => { throw new Error("ECONNREFUSED 10.0.0.1"); },
      expectStatus: 502,
      expectError: "provider_unreachable",
    },
    {
      name: "malformed json",
      fetchImpl: async () => ({ ok: true, status: 200, headers: new Headers(), text: async () => "{oops" }),
      expectStatus: 502,
      expectError: "provider_invalid_response",
    },
    {
      name: "empty answer",
      fetchImpl: async () => ({
        ok: true, status: 200, headers: new Headers(),
        text: async () => JSON.stringify({ choices: [{ message: { content: "  " } }] }),
      }),
      expectStatus: 502,
      expectError: "provider_invalid_response",
    },
    {
      name: "oversize response",
      fetchImpl: async () => ({
        ok: true, status: 200, headers: new Headers(),
        text: async () => "x".repeat(2 * 1024 * 1024),
      }),
      expectStatus: 502,
      expectError: "provider_invalid_response",
    },
  ];
  for (const { name, fetchImpl, expectStatus, expectError } of scenarios) {
    await withServer(providerConfig(), { fetchImpl }, async ({ baseUrl }) => {
      const response = await ask(baseUrl, validAsk);
      assert.equal(response.status, expectStatus, name);
      assert.equal((await response.json()).error, expectError, name);
    });
  }
});

test("failed provider call releases the spend reservation", async () => {
  const fakeFetch = async () => ({
    ok: false, status: 500, headers: new Headers(), text: async () => "{}",
  });
  await withServer(providerConfig(), { fetchImpl: fakeFetch }, async ({ baseUrl }) => {
    await ask(baseUrl, validAsk);
    const usage = await (await fetch(`${baseUrl}/v1/usage`, {
      headers: { authorization: `Bearer ${TOKEN}` },
    })).json();
    assert.equal(usage.reservedUsd, 0);
    assert.equal(usage.monthSpendUsd, 0);
    assert.equal(usage.dailyUsed, 1, "attempt still counts toward the daily limit");
  });
});

// ---------------------------------------------------------------- quota over HTTP

test("daily and minute limits return 429 with Retry-After", async () => {
  await withServer(baseConfig({ dailyRequestLimit: 2, minuteRequestLimit: 10 }), async ({ baseUrl }) => {
    assert.equal((await ask(baseUrl, validAsk)).status, 200);
    assert.equal((await ask(baseUrl, validAsk)).status, 200);
    const blocked = await ask(baseUrl, validAsk);
    assert.equal(blocked.status, 429);
    assert.equal((await blocked.json()).error, "daily_request_limit_reached");
    assert.ok(Number(blocked.headers.get("retry-after")) >= 1);
  });
  await withServer(baseConfig({ dailyRequestLimit: 100, minuteRequestLimit: 1 }), async ({ baseUrl }) => {
    assert.equal((await ask(baseUrl, validAsk)).status, 200);
    const blocked = await ask(baseUrl, validAsk);
    assert.equal(blocked.status, 429);
    assert.equal((await blocked.json()).error, "minute_request_limit_reached");
  });
});

test("invalid requests do not consume quota", async () => {
  await withServer(baseConfig({ dailyRequestLimit: 1 }), async ({ baseUrl }) => {
    assert.equal((await ask(baseUrl, { ...validAsk, consentToCloud: false })).status, 400);
    assert.equal((await ask(baseUrl, validAsk)).status, 200);
  });
});

test("monthly spend cap blocks asks once reached", async () => {
  const config = providerConfig({ monthlySpendCapUsd: 1, estimatedCostUsd: 0.4 });
  await withServer(config, { fetchImpl: providerOk({ cost: 0.4 }) }, async ({ baseUrl }) => {
    assert.equal((await ask(baseUrl, validAsk)).status, 200);
    assert.equal((await ask(baseUrl, validAsk)).status, 200);
    const blocked = await ask(baseUrl, validAsk);
    assert.equal(blocked.status, 429);
    assert.equal((await blocked.json()).error, "monthly_spend_cap_reached");
  });
});

test("concurrent asks cannot overspend the monthly cap", async () => {
  const config = providerConfig({
    monthlySpendCapUsd: 1,
    estimatedCostUsd: 0.3,
    dailyRequestLimit: 100,
    minuteRequestLimit: 100,
  });
  const slowProvider = async () => {
    await new Promise((resolve) => setTimeout(resolve, 50));
    return providerOk({ cost: 0.3 })();
  };
  await withServer(config, { fetchImpl: slowProvider }, async ({ baseUrl }) => {
    const responses = await Promise.all(
      Array.from({ length: 10 }, () => ask(baseUrl, validAsk)),
    );
    const statuses = responses.map((r) => r.status).sort();
    assert.deepEqual(statuses, [200, 200, 200, 429, 429, 429, 429, 429, 429, 429]);
    const usage = await (await fetch(`${baseUrl}/v1/usage`, {
      headers: { authorization: `Bearer ${TOKEN}` },
    })).json();
    assert.equal(usage.monthSpendTotalUsd, 0.9);
    assert.equal(usage.reservedUsd, 0);
  });
});

test("quota and spend survive a server restart (durable state dir)", async (t) => {
  const dataDir = mkdtempSync(join(tmpdir(), "lensmate-broker-"));
  t.after(() => rmSync(dataDir, { recursive: true, force: true }));
  const config = providerConfig({ dataDir, dailyRequestLimit: 2 });

  await withServer(config, { fetchImpl: providerOk({ cost: 0.02 }) }, async ({ baseUrl }) => {
    assert.equal((await ask(baseUrl, validAsk)).status, 200);
    assert.equal((await ask(baseUrl, validAsk)).status, 200);
  });
  // "Restart": a brand-new server over the same data directory.
  await withServer(config, { fetchImpl: providerOk({ cost: 0.02 }) }, async ({ baseUrl }) => {
    const usage = await (await fetch(`${baseUrl}/v1/usage`, {
      headers: { authorization: `Bearer ${TOKEN}` },
    })).json();
    assert.equal(usage.dailyUsed, 2);
    assert.equal(usage.monthSpendUsd, 0.04);
    const blocked = await ask(baseUrl, validAsk);
    assert.equal(blocked.status, 429);
    assert.equal((await blocked.json()).error, "daily_request_limit_reached");
  });
});

test("corrupt quota state prevents startup (fail closed)", async (t) => {
  const dataDir = mkdtempSync(join(tmpdir(), "lensmate-broker-"));
  t.after(() => rmSync(dataDir, { recursive: true, force: true }));
  writeFileSync(join(dataDir, "quota-state.json"), "garbage{");
  assert.throws(() => createBrokerServer(baseConfig({ dataDir })), QuotaStoreError);
});

// ---------------------------------------------------------------- ready/usage/logging

test("/ready requires auth and reports checks; /v1/usage is per-token", async () => {
  const config = baseConfig({
    deviceTokens: [
      { id: "phone1", token: TOKEN },
      { id: "phone2", token: TOKEN_2 },
    ],
  });
  await withServer(config, async ({ baseUrl }) => {
    assert.equal((await fetch(`${baseUrl}/ready`)).status, 401);
    assert.equal((await fetch(`${baseUrl}/v1/usage`)).status, 401);

    const ready = await fetch(`${baseUrl}/ready`, { headers: { authorization: `Bearer ${TOKEN}` } });
    assert.equal(ready.status, 200);
    const readyBody = await ready.json();
    assert.equal(readyBody.ok, true);
    assert.equal(readyBody.checks.quotaStoreWritable, true);
    assert.equal(readyBody.checks.providerConfigured, true);

    await ask(baseUrl, validAsk, TOKEN);
    const usage1 = await (await fetch(`${baseUrl}/v1/usage`, {
      headers: { authorization: `Bearer ${TOKEN}` },
    })).json();
    const usage2 = await (await fetch(`${baseUrl}/v1/usage`, {
      headers: { authorization: `Bearer ${TOKEN_2}` },
    })).json();
    assert.equal(usage1.tokenId, "phone1");
    assert.equal(usage1.dailyUsed, 1);
    assert.equal(usage2.tokenId, "phone2");
    assert.equal(usage2.dailyUsed, 0);
  });
});

test("logs contain only non-sensitive fields (no question, answer, token, key, image)", async () => {
  const secretQuestion = "What is written on this private letter XYZSECRET?";
  await withServer(providerConfig(), { fetchImpl: providerOk({ answer: "Private answer ABCSECRET" }) },
    async ({ baseUrl, logs }) => {
      await ask(baseUrl, { question: secretQuestion, imageDataUrl: JPEG, consentToCloud: true });
      await ask(baseUrl, validAsk, "wrong-token");
      const serialised = JSON.stringify(logs);
      assert.equal(serialised.includes("XYZSECRET"), false);
      assert.equal(serialised.includes("ABCSECRET"), false);
      assert.equal(serialised.includes(TOKEN), false);
      assert.equal(serialised.includes(PROVIDER_KEY), false);
      assert.equal(serialised.includes(JPEG.slice(30, 80)), false);
      const askLog = logs.find((entry) => entry.route === "/v1/ask" && entry.status === 200);
      assert.ok(askLog, "expected a structured ask log line");
      assert.equal(askLog.tokenId, "phone1");
      assert.equal(askLog.model, "openai/gpt-4o-mini");
      assert.equal(askLog.costUsd, 0.004);
      assert.ok(askLog.requestId && askLog.durationMs >= 0);
    });
});

test("graceful shutdown drains an in-flight ask", async () => {
  let providerStarted;
  const inFlight = new Promise((resolve) => { providerStarted = resolve; });
  const slowProvider = async () => {
    providerStarted();
    await new Promise((resolve) => setTimeout(resolve, 100));
    return providerOk()();
  };
  const { server, baseUrl } = await startServer(providerConfig(), { fetchImpl: slowProvider });
  const pending = ask(baseUrl, validAsk);
  // Wait until the ask is provably in flight; a fixed sleep races shutdown
  // ahead of the connection under load and resets it (ECONNRESET flake).
  await inFlight;
  const shutdown = server.broker.shutdown(2000);
  const response = await pending;
  assert.equal(response.status, 200);
  await shutdown;
  server.closeAllConnections?.();
});

function claimCheck(baseUrl, body, token = TOKEN) {
  return fetch(`${baseUrl}/v1/claim-check`, {
    method: "POST",
    headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
    body: JSON.stringify(body),
  });
}

const validClaim = {
  claim: "The bus stand opens at 5 AM.",
  sources: [
    { title: "Depot notice", url: "https://example.org/notice", excerpt: "First bus departs 5:30 AM." },
  ],
  consentToCloud: true,
};

test("claim check validates consent, claim, and sources", async () => {
  await withServer(baseConfig(), async ({ baseUrl }) => {
    const cases = [
      [{ ...validClaim, consentToCloud: false }, "cloud_consent_required"],
      [{ ...validClaim, claim: "  " }, "claim_required"],
      [{ ...validClaim, claim: "x".repeat(1001) }, "claim_too_long"],
      [{ ...validClaim, sources: [] }, "sources_required"],
      [{ ...validClaim, sources: Array(9).fill(validClaim.sources[0]) }, "too_many_sources"],
      [{ ...validClaim, sources: [{ title: "No content" }] }, "invalid_source"],
      [{ ...validClaim, sources: [{ url: "http://example.org/x" }] }, "invalid_source_url"],
      [{ ...validClaim, sources: [{ excerpt: "x".repeat(2001) }] }, "source_too_long"],
    ];
    for (const [body, error] of cases) {
      const response = await claimCheck(baseUrl, body);
      assert.equal(response.status, 400, error);
      assert.equal((await response.json()).error, error);
    }
    const unauthenticated = await claimCheck(baseUrl, validClaim, "wrong-token");
    assert.equal(unauthenticated.status, 401);
  });
});

test("claim check in mock mode is honestly uncertain with citations", async () => {
  await withServer(baseConfig(), async ({ baseUrl }) => {
    const response = await claimCheck(baseUrl, validClaim);
    assert.equal(response.status, 200);
    const payload = await response.json();
    assert.equal(payload.verdict, "uncertain");
    assert.match(payload.answer, /Mock mode cannot check claims/);
    assert.deepEqual(payload.citations, [
      { index: 1, title: "Depot notice", url: "https://example.org/notice" },
    ]);
    assert.equal(payload.stored, false);
  });
});

test("claim check sends only supplied sources and parses the verdict", async () => {
  let sentBody = null;
  const fetchImpl = async (url, options) => {
    sentBody = JSON.parse(options.body);
    return providerOk({
      answer: "VERDICT: contradicted\nSources say first bus is 5:30 AM [1].",
      cost: 0.002,
    })();
  };
  await withServer(providerConfig(), { fetchImpl }, async ({ baseUrl, logs }) => {
    const response = await claimCheck(baseUrl, validClaim);
    assert.equal(response.status, 200);
    const payload = await response.json();
    assert.equal(payload.verdict, "contradicted");
    assert.equal(payload.usage.costUsd, 0.002);
    const prompt = JSON.stringify(sentBody.messages);
    assert.match(prompt, /ONLY against the numbered sources/);
    assert.match(prompt, /First bus departs 5:30 AM/);
    assert.doesNotMatch(prompt, /image_url/);
    const logText = JSON.stringify(logs);
    assert.doesNotMatch(logText, /bus stand opens|First bus departs/);
  });
});

test("auth scheme is case-insensitive; token with internal space is refused", async () => {
  await withServer(baseConfig(), async ({ baseUrl }) => {
    const lower = await fetch(`${baseUrl}/v1/usage`, {
      headers: { authorization: `bearer ${TOKEN}` },
    });
    assert.equal(lower.status, 200);
    const spaced = await fetch(`${baseUrl}/v1/usage`, {
      headers: { authorization: `Bearer ${TOKEN} extra` },
    });
    assert.equal(spaced.status, 401);
  });
});

test("claim source URL with embedded credentials is refused, never forwarded", async () => {
  await withServer(baseConfig(), async ({ baseUrl }) => {
    const response = await claimCheck(baseUrl, {
      ...validClaim,
      sources: [{ url: "https://user:secretpass@example.org/notice", excerpt: "Text." }],
    });
    assert.equal(response.status, 400);
    assert.equal((await response.json()).error, "invalid_source_url");
  });
});

test("provider that stalls after headers still times out and releases quota", async () => {
  const fetchImpl = async (url, options) => {
    const stream = new ReadableStream({
      start(controller) {
        options.signal.addEventListener("abort", () => {
          controller.error(new DOMException("aborted", "AbortError"));
        });
      },
    });
    return new Response(stream, { status: 200, headers: { "content-type": "application/json" } });
  };
  await withServer(
    providerConfig({ providerTimeoutMs: 1000 }),
    { fetchImpl },
    async ({ baseUrl }) => {
      const started = Date.now();
      const response = await ask(baseUrl, validAsk);
      assert.equal(response.status, 504);
      assert.equal((await response.json()).error, "provider_timeout");
      assert.ok(Date.now() - started < 5000, "timeout must cover the body read");
      const usage = await fetch(`${baseUrl}/v1/usage`, {
        headers: { authorization: `Bearer ${TOKEN}` },
      });
      assert.equal((await usage.json()).reservedUsd, 0, "reservation released");
    },
  );
});

test("per-IP flood guard rate-limits unauthenticated traffic", async () => {
  await withServer(baseConfig(), async ({ baseUrl, logs }) => {
    let last;
    for (let i = 0; i < 121; i += 1) last = await fetch(`${baseUrl}/health`);
    assert.equal(last.status, 429);
    assert.equal((await last.json()).error, "rate_limited");
    assert.equal(JSON.stringify(logs).includes("127.0.0.1"), false, "IP never logged");
  });
});
