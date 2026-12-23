require("dotenv").config({ quiet: true });

const MIN_SECRET = 24;

const number = (value, fallback) => {
  const parsed = Number(value ?? fallback);
  if (!Number.isFinite(parsed) || parsed <= 0) throw new Error(`Expected a positive number, got "${value}"`);
  return parsed;
};

const loadConfig = (env) => {
  const production = env.NODE_ENV === "production";
  const config = {
    production,
    port: number(env.PORT, 3000),
    databaseUrl: env.DATABASE_URL || "",
    databaseCa: env.DATABASE_CA_CERT || "",
    databaseSsl: env.DATABASE_SSL !== "off",
    ingestionApiKey: env.INGESTION_API_KEY || "",
    analystToken: env.ANALYST_TOKEN || "",
    corsOrigin: env.CORS_ORIGIN || "",
    rateLimitMax: number(env.RATE_LIMIT_MAX, 240),
    rateLimitWindowMs: number(env.RATE_LIMIT_WINDOW_MS, 60_000),
    signInMax: number(env.SIGN_IN_MAX, 10),
    trustProxy: Number(env.TRUST_PROXY || 0),
    demoData: env.DEMO_DATA === "true",
  };

  const secrets = { INGESTION_API_KEY: config.ingestionApiKey, ANALYST_TOKEN: config.analystToken };
  for (const [name, value] of Object.entries(secrets)) {
    if (production && !value) throw new Error(`${name} must be set in production`);
    if (value && value.length < MIN_SECRET) throw new Error(`${name} must be at least ${MIN_SECRET} characters`);
  }
  if (config.corsOrigin === "*") throw new Error("CORS_ORIGIN must be an exact address, not *");

  // Without both secrets the API is open, so it must not be reachable from other machines.
  config.host = config.ingestionApiKey && config.analystToken ? env.HOST || "0.0.0.0" : "127.0.0.1";
  return config;
};

module.exports = { loadConfig };
