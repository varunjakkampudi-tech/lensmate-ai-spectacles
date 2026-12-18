import test from "node:test";
import assert from "node:assert/strict";
import {
  askBroker,
  BrokerError,
  checkBrokerHealth,
  checkClaimBroker,
  validateBrokerSettings,
  validateBrokerUrl,
} from "./broker.mjs";

const IMAGE = "data:image/jpeg;base64,AAAA";

function stubFetch(handler) {
  const calls = [];
  const fetchImpl = async (url, options) => {
    calls.push({ url, options });
    return handler(url, options);
  };
  return { fetchImpl, calls };
}

const jsonResponse = (status, body) => ({
  ok: status >= 200 && status < 300,
  status,
  json: async () => body,
});

test("URL validation: https anywhere, http only on localhost, no credentials", () => {
  assert.deepEqual(validateBrokerUrl("https://broker.example.com/"), {
    ok: true,
    url: "https://broker.example.com",
  });
  assert.equal(validateBrokerUrl("http://127.0.0.1:8787").ok, true);
  assert.equal(validateBrokerUrl("http://localhost:8787").ok, true);
  assert.match(validateBrokerUrl("http://broker.example.com").error, /https/);
  assert.match(validateBrokerUrl("https://user:pass@broker.example.com").error, /username/);
  assert.equal(validateBrokerUrl("not a url").ok, false);
  assert.equal(validateBrokerUrl("").ok, false);
});

test("settings validation requires a token", () => {
  const { errors } = validateBrokerSettings({ url: "https://b.example.com", token: " " });
  assert.match(errors.token, /session only/);
});

test("health check sends no token and parses provider mode", async () => {
  const { fetchImpl, calls } = stubFetch(async () =>
    jsonResponse(200, { ok: true, providerMode: "mock", modelConfigured: false }),
  );
  const health = await checkBrokerHealth({ url: "http://127.0.0.1:8787", fetchImpl });
  assert.equal(health.providerMode, "mock");
  assert.equal(calls[0].url, "http://127.0.0.1:8787/health");
  assert.equal(calls[0].options.headers, undefined);
});

test("ask sends consent, bearer token, and returns the answer", async () => {
  const { fetchImpl, calls } = stubFetch(async () =>
    jsonResponse(200, { answer: "Exit sign", providerMode: "mock", model: "mock" }),
  );
  const result = await askBroker({
    url: "https://b.example.com",
    token: "tok",
    question: "Read this",
    imageDataUrl: IMAGE,
    consentToCloud: true,
    fetchImpl,
  });
  assert.equal(result.answer, "Exit sign");
  assert.equal(calls[0].options.headers.authorization, "Bearer tok");
  assert.equal(JSON.parse(calls[0].options.body).consentToCloud, true);
});

test("ask without explicit consent never reaches the network", async () => {
  const { fetchImpl, calls } = stubFetch(async () => jsonResponse(200, { answer: "x" }));
  await assert.rejects(
    askBroker({
      url: "https://b.example.com", token: "tok", question: "q",
      imageDataUrl: IMAGE, consentToCloud: false, fetchImpl,
    }),
    (error) => error instanceof BrokerError && error.kind === "validation",
  );
  assert.equal(calls.length, 0);
});

test("typed errors: auth, quota, provider, offline, bad response", async () => {
  const base = {
    url: "https://b.example.com", token: "tok", question: "q",
    imageDataUrl: IMAGE, consentToCloud: true,
  };
  const cases = [
    [401, { error: "unauthorised" }, "auth"],
    [429, { error: "daily_limit" }, "quota"],
    [502, { error: "provider_error" }, "provider"],
    [400, { error: "question_required" }, "validation"],
    [500, {}, "server"],
    [200, { nope: true }, "bad-response"],
  ];
  for (const [status, body, kind] of cases) {
    const { fetchImpl } = stubFetch(async () => jsonResponse(status, body));
    await assert.rejects(askBroker({ ...base, fetchImpl }), (error) => error.kind === kind);
  }
  const { fetchImpl } = stubFetch(async () => {
    throw new TypeError("fetch failed");
  });
  await assert.rejects(askBroker({ ...base, fetchImpl }), (error) => error.kind === "offline");
});

test("timeout aborts and maps to a timeout error", async () => {
  const fetchImpl = (url, options) =>
    new Promise((resolve, reject) => {
      options.signal.addEventListener("abort", () => reject(options.signal.reason));
    });
  await assert.rejects(
    checkBrokerHealth({ url: "https://b.example.com", fetchImpl, timeoutMs: 20 }),
    (error) => error.kind === "timeout",
  );
});

test("claim check sends claim+sources only, returns verdict, needs consent", async () => {
  const { fetchImpl, calls } = stubFetch(async () =>
    jsonResponse(200, {
      answer: "VERDICT: uncertain\nSources do not settle it.",
      verdict: "uncertain",
      citations: [{ index: 1, title: null, url: "https://example.org/notice" }],
      providerMode: "mock",
      model: "mock",
    }),
  );
  const result = await checkClaimBroker({
    url: "https://b.example.com",
    token: "fake-token",
    claim: "The stand opens at 5 AM.",
    sources: [{ url: "https://example.org/notice" }],
    consentToCloud: true,
    fetchImpl,
  });
  assert.equal(result.verdict, "uncertain");
  assert.equal(calls[0].url, "https://b.example.com/v1/claim-check");
  const sent = JSON.parse(calls[0].options.body);
  assert.equal(sent.consentToCloud, true);
  assert.equal(sent.imageDataUrl, undefined);
  await assert.rejects(
    checkClaimBroker({
      url: "https://b.example.com",
      token: "fake-token",
      claim: "x",
      sources: [{ excerpt: "y" }],
      consentToCloud: false,
      fetchImpl,
    }),
    (error) => error.kind === "validation",
  );
});

test("broker URL query/fragment is refused, not silently dropped", () => {
  assert.equal(validateBrokerUrl("https://broker.example.com/?x=1").ok, false);
  assert.equal(validateBrokerUrl("https://broker.example.com/#frag").ok, false);
});

test("ask refuses a non-JPEG cloud copy before the network", async () => {
  const { fetchImpl, calls } = stubFetch(async () => jsonResponse(200, { answer: "x" }));
  await assert.rejects(
    askBroker({
      url: "https://broker.example.com", token: "t", question: "What?",
      imageDataUrl: "data:image/png;base64,AAAA", consentToCloud: true, fetchImpl,
    }),
    (error) => error instanceof BrokerError && /JPEG cloud copy/.test(error.message),
  );
  assert.equal(calls.length, 0);
});

test("timeout and cancel cover a stalled response body, not just headers", async () => {
  const stalled = (url, options) => ({
    ok: true,
    status: 200,
    json: () => new Promise((resolve, reject) => {
      options.signal.addEventListener("abort", () => reject(new Error("aborted")));
    }),
  });
  const { fetchImpl } = stubFetch(stalled);
  await assert.rejects(
    askBroker({
      url: "https://broker.example.com", token: "t", question: "What?",
      imageDataUrl: IMAGE, consentToCloud: true, fetchImpl, timeoutMs: 50,
    }),
    (error) => error instanceof BrokerError && error.kind === "timeout",
  );
  const controller = new AbortController();
  const pending = askBroker({
    url: "https://broker.example.com", token: "t", question: "What?",
    imageDataUrl: IMAGE, consentToCloud: true, fetchImpl, signal: controller.signal,
  });
  controller.abort();
  await assert.rejects(pending,
    (error) => error instanceof BrokerError && /cancelled/.test(error.message));
});

test("claim check refuses credential URLs and more than 8 sources client-side", async () => {
  const { fetchImpl, calls } = stubFetch(async () => jsonResponse(200, { answer: "x" }));
  await assert.rejects(
    checkClaimBroker({
      url: "https://broker.example.com", token: "t", claim: "C",
      sources: [{ url: "https://user:pass@example.org/x" }],
      consentToCloud: true, fetchImpl,
    }),
    /without a username or password/,
  );
  await assert.rejects(
    checkClaimBroker({
      url: "https://broker.example.com", token: "t", claim: "C",
      sources: Array(9).fill({ excerpt: "x" }),
      consentToCloud: true, fetchImpl,
    }),
    /at most 8 sources/,
  );
  assert.equal(calls.length, 0);
});
