// LensMate broker entry point: `node broker/src/server.mjs`
//
// Configuration comes from the environment only (see broker/.env.example).
// Invalid configuration fails fast with every problem listed. SIGTERM /
// SIGINT trigger a graceful shutdown that drains in-flight requests.

import { pathToFileURL } from "node:url";
import { loadConfig, ConfigError } from "./config.mjs";
import { createBrokerServer } from "./app.mjs";

export { createBrokerServer } from "./app.mjs";
export { loadConfig, normalizeConfig, ConfigError } from "./config.mjs";

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  let config;
  try {
    config = loadConfig();
  } catch (error) {
    if (error instanceof ConfigError) {
      console.error(error.message);
      console.error("See broker/.env.example for the expected variables.");
      process.exit(1);
    }
    throw error;
  }

  let server;
  try {
    server = createBrokerServer(config);
  } catch (error) {
    // e.g. corrupt/unwritable quota state: fail closed, never serve unaccounted.
    console.error(`Broker startup failed: ${error.message}`);
    process.exit(1);
  }

  server.on("error", (error) => {
    console.error(`Broker server error: ${error.message}`);
    process.exit(1);
  });

  server.listen(config.port, config.host, () => {
    process.stdout.write(`${JSON.stringify({
      ts: new Date().toISOString(),
      level: "info",
      event: "listening",
      host: config.host,
      port: config.port,
      providerMode: config.providerMode,
      model: config.providerMode === "mock" ? "mock" : config.providerModel,
      production: config.production,
      durableQuota: Boolean(config.dataDir),
      activeTokenIds: config.tokens.map((token) => token.id),
    })}\n`);
    if (!config.production) {
      console.error("WARNING: not in production mode (set BROKER_ENV=production for deployment).");
    }
    if (!config.dataDir) {
      console.error("WARNING: BROKER_DATA_DIR unset; quota/spend accounting is in-memory only.");
    }
  });

  let shuttingDown = false;
  for (const signal of ["SIGTERM", "SIGINT"]) {
    process.on(signal, async () => {
      if (shuttingDown) return;
      shuttingDown = true;
      process.stdout.write(`${JSON.stringify({
        ts: new Date().toISOString(), level: "info", event: "shutdown", signal,
      })}\n`);
      await server.broker.shutdown(10_000);
      process.exit(0);
    });
  }
}
