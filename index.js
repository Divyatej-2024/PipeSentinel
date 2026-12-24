const http = require("node:http");
const { loadConfig } = require("./server/config");
const { createService } = require("./server/service");
const { buildApp } = require("./server/app");
const { createAccounts } = require("./server/accounts");
const { attachRealtime } = require("./server/realtime");
const { memoryStorage } = require("./server/storage/memory");
const { postgresStorage } = require("./server/storage/postgres");
const { logger } = require("./server/logger");

const main = async () => {
  const config = loadConfig(process.env);
  const storage = config.databaseUrl ? await postgresStorage(config) : memoryStorage();
  const service = await createService({ storage });
  const accounts = await createAccounts({ storage });
  if (config.demoData) await service.startDemo();

  const server = http.createServer(buildApp({ config, service, accounts }));
  const io = attachRealtime(server, { config, service, accounts });
  server.listen(config.port, config.host, () => {
    logger.info("started", { host: config.host, port: config.port, storage: storage.kind, demoData: config.demoData });
    if (config.analystToken && !accounts.any()) logger.info("No accounts yet. Open the dashboard and use ANALYST_TOKEN to create the first one");
    if (!config.analystToken) logger.warn("Sign-in is off, so the server only accepts connections from this computer");
  });

  const stop = async () => {
    service.stopDemo();
    await io.close();
    await service.close();
    process.exit(0);
  };
  process.once("SIGTERM", stop);
  process.once("SIGINT", stop);
};

main().catch((error) => {
  logger.error("Could not start", { reason: error.message });
  process.exit(1);
});
