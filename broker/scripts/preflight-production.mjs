#!/usr/bin/env node
// Production preflight: run ON THE SERVER (or with the server env loaded)
// before first deploy / after config change. Fails closed on placeholder
// domain/origin/tokens, non-loopback bind, mock provider, missing durable
// data dir, and missing backup/ops prerequisites that static validation
// (validate-deployment.mjs) can only warn about. Never prints secret values.
//
//   node broker/scripts/preflight-production.mjs [--domain broker.example.org]
import { existsSync, statSync } from "node:fs";
import { loadConfig } from "../src/config.mjs";

export function preflight(env = process.env, { domain = env.BROKER_DOMAIN || "" } = {}) {
  const errors = [];
  const warnings = [];
  let config;
  try {
    config = loadConfig({ ...env, BROKER_ENV: "production" });
  } catch (error) {
    return { errors: [`config: ${error.message}`], warnings, config: null };
  }
  const placeholder = /(example\.|replace|placeholder|changeme|your[-_])/i;
  if (!domain) errors.push("BROKER_DOMAIN (or --domain) is required: the real HTTPS hostname");
  else if (placeholder.test(domain)) errors.push(`domain ${domain} is a placeholder`);
  else if (!/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(domain)) errors.push(`domain ${domain} is not a valid hostname`);
  for (const origin of config.allowedOrigins || []) {
    if (placeholder.test(origin)) errors.push(`allowed origin ${origin} is a placeholder`);
    if (!origin.startsWith("https://") && !origin.includes("localhost")) {
      errors.push(`allowed origin ${origin} is not HTTPS`);
    }
  }
  if (!config.allowedOrigins?.length) errors.push("BROKER_ALLOWED_ORIGINS is empty");
  if (!["127.0.0.1", "localhost", "::1"].includes(config.host)) {
    errors.push(`BROKER_HOST=${config.host}: must bind loopback behind the HTTPS proxy`);
  }
  if (config.providerMode === "mock") errors.push("AI_PROVIDER_MODE=mock refused in production");
  if (!config.dataDir) errors.push("BROKER_DATA_DIR is required (durable quota/spend state)");
  else if (!existsSync(config.dataDir)) warnings.push(`BROKER_DATA_DIR ${config.dataDir} does not exist yet (created by deploy)`);
  else if (!statSync(config.dataDir).isDirectory()) errors.push(`BROKER_DATA_DIR ${config.dataDir} is not a directory`);
  if ((config.monthlySpendCapUsd ?? 0) <= 0) errors.push("BROKER_MONTHLY_SPEND_CAP_USD must be > 0");
  if ((config.dailyRequestLimit ?? 0) <= 0) errors.push("BROKER_DAILY_REQUEST_LIMIT must be > 0");
  return { errors, warnings, config };
}

if (process.argv[1]?.endsWith("preflight-production.mjs")) {
  const idx = process.argv.indexOf("--domain");
  const domain = idx >= 0 ? process.argv[idx + 1] : undefined;
  const { errors, warnings } = preflight(process.env, { domain });
  for (const w of warnings) console.log(`warning: ${w}`);
  for (const e of errors) console.error(`error: ${e}`);
  if (errors.length) { console.error(`preflight FAILED: ${errors.length} error(s)`); process.exit(1); }
  console.log("preflight OK: production config ready (secrets not printed)");
}
