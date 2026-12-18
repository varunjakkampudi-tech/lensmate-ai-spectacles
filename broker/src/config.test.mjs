import test from "node:test";
import assert from "node:assert/strict";
import { loadConfig, normalizeConfig, ConfigError, DEFAULT_MODEL } from "./config.mjs";

// Fake credentials only — never real tokens or keys in tests.
const STRONG_TOKEN = "fake-device-token-0123456789abcdef0123456789";
const STRONG_TOKEN_2 = "fake-device-token-fedcba9876543210fedcba98";
const FAKE_KEY = "sk-fake-provider-key-0123456789abcdef";

function productionEnv(overrides = {}) {
  return {
    BROKER_ENV: "production",
    BROKER_HOST: "127.0.0.1",
    BROKER_PORT: "8787",
    BROKER_DATA_DIR: "/var/lib/lensmate-broker",
    LENSMATE_DEVICE_TOKENS: `phone1:${STRONG_TOKEN}`,
    BROKER_ALLOWED_ORIGINS: "https://app.example.com",
    AI_PROVIDER_MODE: "openai-compatible",
    AI_PROVIDER_BASE_URL: "https://openrouter.ai/api/v1",
    AI_PROVIDER_API_KEY: FAKE_KEY,
    AI_PROVIDER_MODEL: DEFAULT_MODEL,
    AI_ALLOWED_MODELS: DEFAULT_MODEL,
    ...overrides,
  };
}

function assertConfigError(env, pattern) {
  assert.throws(
    () => loadConfig(env),
    (error) => error instanceof ConfigError && pattern.test(error.message),
  );
}

test("defaults: mock mode, default model allowlisted, localhost origins", () => {
  const config = loadConfig({ LENSMATE_DEVICE_TOKEN: "dev-token" });
  assert.equal(config.providerMode, "mock");
  assert.equal(config.providerModel, DEFAULT_MODEL);
  assert.deepEqual(config.allowedModels, [DEFAULT_MODEL]);
  assert.equal(config.monthlySpendCapUsd, 5);
  assert.equal(config.tokens.length, 1);
  assert.equal(config.tokens[0].id, "default");
});

test("raw device tokens are never retained in config, only SHA-256 digests", () => {
  const config = loadConfig(productionEnv());
  assert.equal(JSON.stringify(config).includes(STRONG_TOKEN), false);
  assert.match(config.tokens[0].digestHex, /^[0-9a-f]{64}$/);
});

test("multiple tokens with ids parse; revoked ids are dropped", () => {
  const config = loadConfig(productionEnv({
    LENSMATE_DEVICE_TOKENS: `phone1:${STRONG_TOKEN},phone2:${STRONG_TOKEN_2}`,
    LENSMATE_REVOKED_TOKEN_IDS: "phone2",
  }));
  assert.deepEqual(config.tokens.map((t) => t.id), ["phone1"]);
});

test("valid production config passes", () => {
  const config = loadConfig(productionEnv());
  assert.equal(config.production, true);
  assert.equal(config.providerModel, "openai/gpt-4o-mini");
});

test("production rejects short and placeholder device tokens", () => {
  assertConfigError(productionEnv({ LENSMATE_DEVICE_TOKENS: "phone1:short" }), /at least 32 characters/);
  assertConfigError(
    productionEnv({ LENSMATE_DEVICE_TOKENS: "phone1:replace-with-a-long-random-device-token" }),
    /placeholder/,
  );
  assertConfigError(
    productionEnv({ LENSMATE_DEVICE_TOKENS: `phone1:${"a".repeat(40)}` }),
    /too little variety/,
  );
});

test("production rejects mock mode, missing data dir, missing key, placeholder key", () => {
  assertConfigError(productionEnv({ AI_PROVIDER_MODE: "mock" }), /must be "openai-compatible" in production/);
  assertConfigError(productionEnv({ BROKER_DATA_DIR: "" }), /BROKER_DATA_DIR is required/);
  assertConfigError(productionEnv({ AI_PROVIDER_API_KEY: "" }), /AI_PROVIDER_API_KEY is required/);
  assertConfigError(productionEnv({ AI_PROVIDER_API_KEY: "replace-me-please-0123456789" }), /placeholder/);
});

test("model must be in the allowlist", () => {
  assertConfigError(
    productionEnv({ AI_PROVIDER_MODEL: "some/other-model" }),
    /is not in AI_ALLOWED_MODELS/,
  );
});

test("provider base URL must be https except localhost, without credentials", () => {
  assertConfigError(
    productionEnv({ AI_PROVIDER_BASE_URL: "http://provider.example.com/v1" }),
    /must use https/,
  );
  assertConfigError(
    productionEnv({ AI_PROVIDER_BASE_URL: "https://user:pass@provider.example.com/v1" }),
    /must not contain credentials/,
  );
  const local = loadConfig(productionEnv({ AI_PROVIDER_BASE_URL: "http://127.0.0.1:9999/v1" }));
  assert.equal(local.providerBaseUrl, "http://127.0.0.1:9999/v1");
});

test("origins: wildcard, paths and production http are rejected", () => {
  assertConfigError(productionEnv({ BROKER_ALLOWED_ORIGINS: "*" }), /must not contain "\*"/);
  assertConfigError(productionEnv({ BROKER_ALLOWED_ORIGINS: "https://app.example.com/path" }), /bare origin/);
  assertConfigError(productionEnv({ BROKER_ALLOWED_ORIGINS: "http://app.example.com" }), /must use https in production/);
  const local = loadConfig(productionEnv({ BROKER_ALLOWED_ORIGINS: "http://localhost:4173" }));
  assert.deepEqual(local.allowedOrigins, ["http://localhost:4173"]);
});

test("numeric bounds are enforced", () => {
  assertConfigError(productionEnv({ BROKER_PORT: "70000" }), /BROKER_PORT/);
  assertConfigError(productionEnv({ BROKER_PORT: "0" }), /fixed port in production/);
  assertConfigError(productionEnv({ BROKER_DAILY_REQUEST_LIMIT: "0" }), /BROKER_DAILY_REQUEST_LIMIT/);
  assertConfigError(productionEnv({ BROKER_MINUTE_REQUEST_LIMIT: "-1" }), /BROKER_MINUTE_REQUEST_LIMIT/);
  assertConfigError(productionEnv({ BROKER_MONTHLY_SPEND_CAP_USD: "0" }), /BROKER_MONTHLY_SPEND_CAP_USD/);
  assertConfigError(
    productionEnv({ BROKER_MONTHLY_SPEND_CAP_USD: "1", BROKER_ESTIMATED_COST_USD: "2" }),
    /BROKER_ESTIMATED_COST_USD/,
  );
  assertConfigError(
    productionEnv({ BROKER_MAX_BODY_BYTES: "2048", BROKER_MAX_IMAGE_BYTES: "4096" }),
    /must not exceed BROKER_MAX_BODY_BYTES/,
  );
  assertConfigError(productionEnv({ AI_PROVIDER_TIMEOUT_MS: "10" }), /AI_PROVIDER_TIMEOUT_MS/);
  assertConfigError(productionEnv({ BROKER_DAILY_REQUEST_LIMIT: "not-a-number" }), /BROKER_DAILY_REQUEST_LIMIT/);
});

test("token list problems: missing, duplicate ids, malformed entries, all revoked", () => {
  assertConfigError({}, /at least one device token is required/);
  assertConfigError(
    productionEnv({ LENSMATE_DEVICE_TOKENS: `phone1:${STRONG_TOKEN},phone1:${STRONG_TOKEN_2}` }),
    /duplicate device token id/,
  );
  assertConfigError(
    productionEnv({ LENSMATE_DEVICE_TOKENS: STRONG_TOKEN }),
    /"id:token" pairs/,
  );
  assertConfigError(
    productionEnv({ LENSMATE_REVOKED_TOKEN_IDS: "phone1" }),
    /all device tokens are revoked/,
  );
});

test("normalizeConfig accepts a plain object (embedders/tests) and validates it", () => {
  const config = normalizeConfig({ deviceToken: "dev-token", providerMode: "mock" });
  assert.equal(config.tokens[0].id, "default");
  assert.throws(() => normalizeConfig({ providerMode: "mock" }), ConfigError);
  assert.throws(
    () => normalizeConfig({ deviceToken: "dev-token", providerMode: "bogus" }),
    /AI_PROVIDER_MODE/,
  );
});

test("all problems are reported together, not one at a time", () => {
  try {
    loadConfig(productionEnv({ AI_PROVIDER_MODE: "mock", BROKER_DATA_DIR: "", BROKER_PORT: "0" }));
    assert.fail("should have thrown");
  } catch (error) {
    assert.ok(error instanceof ConfigError);
    assert.ok(error.problems.length >= 3, error.message);
  }
});

test("reserved token ids and duplicate token values are refused", () => {
  for (const id of ["__proto__", "constructor", "prototype"]) {
    assertConfigError(
      productionEnv({ LENSMATE_DEVICE_TOKENS: `${id}:${STRONG_TOKEN}` }),
      /reserved name/,
    );
  }
  // Same secret under two ids would defeat revoking one of them.
  assertConfigError(
    productionEnv({ LENSMATE_DEVICE_TOKENS: `phone1:${STRONG_TOKEN},phone2:${STRONG_TOKEN}` }),
    /duplicates another token value/,
  );
});

test("zero estimated cost with a real provider is refused (spend-cap bypass)", () => {
  assertConfigError(
    productionEnv({ BROKER_ESTIMATED_COST_USD: "0" }),
    /BROKER_ESTIMATED_COST_USD must be greater than 0/,
  );
});

test("image cap must fit the body cap once base64-encoded", () => {
  // 6000 decoded bytes -> 8000 base64 chars, over an 8192 body with overhead.
  assertConfigError(
    productionEnv({ BROKER_MAX_BODY_BYTES: "8192", BROKER_MAX_IMAGE_BYTES: "6000" }),
    /base64-encoded/,
  );
  const ok = loadConfig(productionEnv());
  assert.equal(ok.maxImageBytes, 6_000_000);
  assert.ok(Math.ceil(ok.maxImageBytes / 3) * 4 + 512 <= ok.maxBodyBytes);
});

test("surrounding whitespace in token entries is trimmed, not baked in", () => {
  const config = loadConfig(productionEnv({
    LENSMATE_DEVICE_TOKENS: `phone1: ${STRONG_TOKEN} `,
  }));
  assert.equal(config.tokens.length, 1);
});
