import assert from "node:assert/strict";
import test from "node:test";
import { normalizeConfig } from "./config.mjs";
import { createBrokerServer } from "./app.mjs";
import { buildVoiceSessionConfig, mintVoiceSession, validateVoiceSessionRequest } from "./voice.mjs";

const TOKEN = "voice-test-token-0123456789abcdef";

function config(extra = {}) {
  return normalizeConfig({
    deviceTokens: [{ id: "owner", token: TOKEN }],
    allowedOrigins: ["https://app.example.com"],
    voiceMode: "mock",
    ...extra,
  });
}

async function withServer(cfg, deps, run) {
  const server = createBrokerServer(cfg, { logger: () => {}, ...deps });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    await run(`http://127.0.0.1:${server.address().port}`);
  } finally {
    await server.broker.shutdown(100);
  }
}

function postVoice(base, body, token = TOKEN) {
  return fetch(`${base}/v1/voice/session`, {
    method: "POST",
    headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
    body: JSON.stringify(body),
  });
}

const GOOD = { consentToVoiceCall: true, privateAudioVerified: true, microphoneMuted: false };

test("voice request requires consent, private audio, and unmuted mic", () => {
  assert.deepEqual(validateVoiceSessionRequest(GOOD), { ok: true });
  assert.equal(validateVoiceSessionRequest({ ...GOOD, consentToVoiceCall: false }).error, "voice_consent_required");
  assert.equal(validateVoiceSessionRequest({ ...GOOD, privateAudioVerified: false }).error, "private_audio_required");
  assert.equal(validateVoiceSessionRequest({ ...GOOD, microphoneMuted: true }).error, "microphone_muted");
  assert.equal(validateVoiceSessionRequest(null).error, "invalid_voice_request");
});

test("session config: mini model, server VAD interruption, no tools", () => {
  const session = buildVoiceSessionConfig(config());
  assert.equal(session.model, "gpt-realtime-2.1-mini");
  assert.equal(session.audio.input.turn_detection.type, "server_vad");
  assert.equal(session.audio.input.turn_detection.interrupt_response, true);
  assert.equal(session.tool_choice, "none");
  assert.match(session.instructions, /Never identify people/);
});

test("mock mint makes no network call and returns no secret", async () => {
  const session = await mintVoiceSession(config(), () => { throw new Error("must not fetch"); });
  assert.equal(session.providerMode, "mock");
  assert.equal(session.clientSecret, null);
  assert.equal(session.maxSessionSeconds, 300);
});

test("openai-realtime mint sends key only to provider and returns ephemeral secret", async () => {
  let seen;
  const cfg = config({ voiceMode: "openai-realtime", voiceApiKey: "test-voice-key-0123456789" });
  const session = await mintVoiceSession(cfg, async (url, options) => {
    seen = { url, options };
    return { ok: true, json: async () => ({ value: "ek_test", expires_at: 123 }) };
  });
  assert.equal(seen.url, "https://api.openai.com/v1/realtime/client_secrets");
  assert.equal(seen.options.headers.authorization, "Bearer test-voice-key-0123456789");
  const body = JSON.parse(seen.options.body);
  assert.equal(body.expires_after.seconds, 60);
  assert.equal(body.session.model, "gpt-realtime-2.1-mini");
  assert.equal(session.clientSecret, "ek_test");
});

test("provider failure never leaks provider body or key", async () => {
  const cfg = config({ voiceMode: "openai-realtime", voiceApiKey: "test-voice-key-0123456789" });
  await assert.rejects(
    mintVoiceSession(cfg, async () => ({ ok: false, status: 500, json: async () => ({ error: "secret detail" }) })),
    (error) => error.clientError === "voice_provider_unavailable" && !error.message.includes("secret"),
  );
});

test("config rejects mock voice in production and unlisted voice model", () => {
  assert.throws(() => normalizeConfig({
    production: true,
    deviceTokens: [{ id: "owner", token: "a-very-long-random-token-0123456789" }],
    allowedOrigins: ["https://app.example.com"],
    dataDir: "/tmp/lensmate-test",
    providerMode: "openai-compatible",
    providerApiKey: "test-provider-key-0123456789",
    voiceMode: "mock",
  }), /VOICE_PROVIDER_MODE must not be "mock" in production/);
  assert.throws(() => config({ voiceMode: "openai-realtime", voiceApiKey: "k".repeat(24), voiceModel: "other" }),
    /not in VOICE_ALLOWED_MODELS/);
});

test("route: disabled by default, auth required, consent gates enforced", async () => {
  await withServer(config({ voiceMode: "disabled" }), {}, async (base) => {
    assert.equal((await postVoice(base, GOOD)).status, 503);
  });
  await withServer(config(), {}, async (base) => {
    assert.equal((await postVoice(base, GOOD, "wrong")).status, 401);
    const noConsent = await postVoice(base, { ...GOOD, consentToVoiceCall: false });
    assert.equal(noConsent.status, 400);
    assert.equal((await noConsent.json()).error, "voice_consent_required");
    const ok = await postVoice(base, GOOD);
    assert.equal(ok.status, 200);
    const payload = await ok.json();
    assert.equal(payload.providerMode, "mock");
    assert.equal(payload.clientSecret, null);
    assert.equal(payload.stored, false);
    assert.equal(payload.maxSessionSeconds, 300);
  });
});
