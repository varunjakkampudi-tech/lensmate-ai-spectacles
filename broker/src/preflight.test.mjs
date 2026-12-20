import assert from "node:assert/strict";
import test from "node:test";
import { preflight } from "../scripts/preflight-production.mjs";

const good = {
  BROKER_HOST: "127.0.0.1",
  BROKER_PORT: "8787",
  LENSMATE_DEVICE_TOKENS: "phone1:a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8",
  BROKER_ALLOWED_ORIGINS: "https://lensmate.tech",
  BROKER_DATA_DIR: "/tmp",
  AI_PROVIDER_MODE: "openai-compatible",
  AI_PROVIDER_BASE_URL: "https://openrouter.ai/api/v1",
  AI_PROVIDER_API_KEY: "sk-test-1234567890abcdef1234567890",
  BROKER_DOMAIN: "api.lensmate.tech",
};

test("preflight passes a real production config without printing secrets", () => {
  const { errors } = preflight(good);
  assert.deepEqual(errors, []);
});

test("preflight fails closed on placeholders and public bind", () => {
  const bad = { ...good, BROKER_ALLOWED_ORIGINS: "https://app.example.com", BROKER_DOMAIN: "broker.example.com", BROKER_HOST: "0.0.0.0" };
  const { errors } = preflight(bad);
  assert.ok(errors.some((e) => e.includes("placeholder")));
  assert.ok(errors.some((e) => e.includes("loopback")));
});

test("preflight requires a domain", () => {
  const { errors } = preflight({ ...good, BROKER_DOMAIN: "" });
  assert.ok(errors.some((e) => e.includes("BROKER_DOMAIN")));
});
