import test from "node:test";
import assert from "node:assert/strict";
import { createBrokerServer } from "./server.mjs";

const imageDataUrl = "data:image/jpeg;base64,aGVsbG8=";

async function withServer(config, fetchImpl, run) {
  const server = createBrokerServer({
    host: "127.0.0.1",
    port: 0,
    deviceToken: "test-device-token",
    providerMode: "mock",
    providerBaseUrl: "https://provider.example/v1",
    providerApiKey: "",
    providerModel: "",
    allowedModels: [],
    allowedOrigins: ["http://localhost:4173"],
    dailyRequestLimit: 100,
    minuteRequestLimit: 10,
    providerTimeoutMs: 1000,
    ...config,
  }, fetchImpl);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    await run(`http://127.0.0.1:${server.address().port}`);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
}

function ask(baseUrl, body, token = "test-device-token") {
  return fetch(`${baseUrl}/v1/ask`, {
    method: "POST",
    headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
    body: JSON.stringify(body),
  });
}

test("broker health does not expose secrets", async () => {
  await withServer({}, fetch, async (baseUrl) => {
    const response = await fetch(`${baseUrl}/health`);
    const body = await response.json();
    assert.equal(response.status, 200);
    assert.equal(body.ok, true);
    assert.equal(JSON.stringify(body).includes("test-device-token"), false);
  });
});

test("broker requires device token and cloud consent", async () => {
  await withServer({}, fetch, async (baseUrl) => {
    const unauthorised = await ask(baseUrl, { question: "Read this", imageDataUrl, consentToCloud: true }, "wrong");
    assert.equal(unauthorised.status, 401);

    const noConsent = await ask(baseUrl, { question: "Read this", imageDataUrl, consentToCloud: false });
    assert.equal(noConsent.status, 400);
    assert.equal((await noConsent.json()).error, "cloud_consent_required");
  });
});

test("mock broker answers without storing the request", async () => {
  await withServer({}, fetch, async (baseUrl) => {
    const response = await ask(baseUrl, {
      question: "What does that sign say?",
      imageDataUrl,
      consentToCloud: true,
    });
    const body = await response.json();
    assert.equal(response.status, 200);
    assert.match(body.answer, /Mock broker answer/);
    assert.equal(body.stored, false);
  });
});

test("openai-compatible provider receives image and question", async () => {
  let providerBody;
  const fakeFetch = async (_url, options) => {
    providerBody = JSON.parse(options.body);
    return {
      ok: true,
      status: 200,
      json: async () => ({ choices: [{ message: { content: "The sign says Bus Stand." } }] }),
    };
  };

  await withServer({
    providerMode: "openai-compatible",
    providerApiKey: "provider-secret",
    providerModel: "vision-model",
    allowedModels: ["vision-model"],
  }, fakeFetch, async (baseUrl) => {
    const response = await ask(baseUrl, {
      question: "What does that sign say?",
      imageDataUrl,
      consentToCloud: true,
    });
    const body = await response.json();
    assert.equal(body.answer, "The sign says Bus Stand.");
    assert.equal(providerBody.model, "vision-model");
    assert.equal(providerBody.messages[1].content[1].image_url.url, imageDataUrl);
  });
});
