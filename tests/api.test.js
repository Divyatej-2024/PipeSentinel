const test = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const { loadConfig } = require("../server/config");
const { createService } = require("../server/service");
const { buildApp } = require("../server/app");
const { createAccounts } = require("../server/accounts");
const { memoryStorage } = require("../server/storage/memory");

process.env.LOG_LEVEL = "silent";
const KEY = "test-ingestion-key-0123456789";
const TOKEN = "test-analyst-token-0123456789";
const analyst = { authorization: `Bearer ${TOKEN}` };

const start = async (t, env = {}) => {
  const config = loadConfig({ INGESTION_API_KEY: KEY, ANALYST_TOKEN: TOKEN, ...env });
  const service = await createService({ storage: memoryStorage() });
  const accounts = await createAccounts({ storage: memoryStorage() });
  const server = http.createServer(buildApp({ config, service, accounts })).listen(0, "127.0.0.1");
  await new Promise((r) => server.once("listening", r));
  t.after(() => server.close());
  const base = `http://127.0.0.1:${server.address().port}`;
  return (path, { json, ...options } = {}) =>
    fetch(base + path, {
      ...options,
      headers: { ...(json && { "content-type": "application/json" }), ...options.headers },
      body: json ? JSON.stringify(json) : options.body,
    });
};
const event = (extra = {}) => ({ sourceIp: "203.0.113.5", assetId: "web-01", eventType: "failed_login", user: "root", ...extra });

test("production will not start without strong secrets", () => {
  assert.throws(() => loadConfig({ NODE_ENV: "production" }), /INGESTION_API_KEY/);
  assert.throws(() => loadConfig({ NODE_ENV: "production", INGESTION_API_KEY: KEY }), /ANALYST_TOKEN/);
  assert.throws(() => loadConfig({ ANALYST_TOKEN: "short" }), /at least/);
  assert.throws(() => loadConfig({ CORS_ORIGIN: "*" }), /exact address/);
});

test("without secrets the server only listens on this computer", () => {
  assert.equal(loadConfig({ HOST: "0.0.0.0" }).host, "127.0.0.1");
  assert.equal(loadConfig({ INGESTION_API_KEY: KEY, ANALYST_TOKEN: TOKEN }).host, "0.0.0.0");
});

test("each secret opens only its own door", async (t) => {
  const call = await start(t);
  for (const path of ["/api/snapshot", "/api/rules", "/api/alerts/1", "/api/alerts/1/report"]) {
    assert.equal((await call(path)).status, 401, path);
    assert.equal((await call(path, { headers: { authorization: `Bearer ${KEY}` } })).status, 401, path);
  }
  assert.equal((await call("/api/alerts/1", { method: "PATCH", json: { status: "closed" } })).status, 401);
  assert.equal((await call("/api/logs", { method: "POST", body: "x" })).status, 401);
  assert.equal((await call("/api/ingest", { method: "POST", json: event() })).status, 401);
  assert.equal((await call("/api/ingest", { method: "POST", json: event(), headers: { "x-api-key": TOKEN } })).status, 401);
  assert.equal((await call("/health")).status, 200);
});

test("ingest, triage and report work end to end", async (t) => {
  const call = await start(t);
  const events = Array.from({ length: 6 }, () => event());
  const res = await call("/api/ingest", { method: "POST", json: { events }, headers: { "x-api-key": KEY } });
  assert.equal(res.status, 201);
  const [id] = (await res.json()).alertIds;

  const snapshot = await (await call("/api/snapshot", { headers: analyst })).json();
  assert.equal(snapshot.metrics.active, 1);
  assert.equal(snapshot.alerts[0].eventIds, undefined);

  const patch = (json, target = id) => call(`/api/alerts/${target}`, { method: "PATCH", json, headers: analyst });
  assert.equal((await patch({ status: "closed" })).status, 400);
  assert.equal((await patch({ status: "closed", verdict: "true_positive" }, 999)).status, 404);
  assert.equal((await patch({ status: "closed", verdict: "true_positive", note: "Blocked" })).status, 200);

  const report = await call(`/api/alerts/${id}/report`, { headers: analyst });
  assert.match(report.headers.get("content-type"), /text\/markdown/);
  assert.match(await report.text(), /Blocked/);
});

test("bad requests get a clear 4xx, never a 500", async (t) => {
  const call = await start(t);
  const headers = { "x-api-key": KEY };
  assert.equal((await call("/api/ingest", { method: "POST", json: event({ sourceIp: "nope" }), headers })).status, 400);
  assert.equal((await call("/api/ingest", { method: "POST", json: { events: [] }, headers })).status, 400);
  assert.equal((await call("/api/ingest", { method: "POST", headers })).status, 400);
  assert.equal((await call("/api/ingest", { method: "POST", body: "{bad", headers: { ...headers, "content-type": "application/json" } })).status, 400);
  assert.equal((await call("/api/alerts/abc", { headers: analyst })).status, 404);
  assert.equal((await call("/api/nothing", { headers: analyst })).status, 404);
});

test("a log can be imported as plain text", async (t) => {
  const call = await start(t);
  const body = require("node:fs").readFileSync(require("node:path").join(__dirname, "../frontend/src/engine/sample-auth.txt"), "utf8");
  const res = await call("/api/logs", { method: "POST", body, headers: { ...analyst, "content-type": "text/plain" } });
  const result = await res.json();
  assert.equal(res.status, 200);
  assert.equal(result.accepted, 13);
  assert.equal(result.ignored, 2);
  const snapshot = await (await call("/api/snapshot", { headers: analyst })).json();
  assert.deepEqual(snapshot.alerts.map((a) => a.ruleId).sort(), ["PS-001", "PS-002", "PS-003", "PS-006"]);
});

test("the rate limit applies", async (t) => {
  const call = await start(t, { RATE_LIMIT_MAX: "3" });
  const codes = [];
  for (let i = 0; i < 4; i += 1) codes.push((await call("/api/rules", { headers: analyst })).status);
  assert.deepEqual(codes, [200, 200, 200, 429]);
});

test("incidents and approvals work over the API and need the analyst token", async (t) => {
  const call = await start(t);
  const at = (eventType, extra) => event({ eventType, ...extra });
  const ports = Array.from({ length: 12 }, (_, i) => at("port_scan", { sourceIp: "198.51.100.9", port: i + 1 }));
  const events = [at("malware_download"), at("anomalous_login"), ...ports];
  await call("/api/ingest", { method: "POST", json: { events }, headers: { "x-api-key": KEY } });
  const snapshot = async () => (await call("/api/snapshot", { headers: analyst })).json();
  const before = await snapshot();
  const incident = before.incidents[0].id;
  const scan = before.alerts.find((a) => a.ruleId === "PS-004").id;

  assert.equal((await call(`/api/incidents/${incident}/report`)).status, 401);
  assert.equal((await call(`/api/incidents/${incident}/close`, { method: "POST", json: { verdict: "benign" } })).status, 401);
  assert.equal((await call(`/api/alerts/${scan}/approve`, { method: "POST", json: { reason: "Scanner", days: 7 } })).status, 401);
  assert.equal((await call("/api/approvals/x", { method: "DELETE" })).status, 401);

  const post = (path, json) => call(path, { method: "POST", json, headers: analyst });
  assert.match(await (await call(`/api/incidents/${incident}/report`, { headers: analyst })).text(), /# Incident report/);
  assert.equal((await post(`/api/incidents/${incident}/close`, {})).status, 400);
  assert.equal((await post("/api/incidents/999/close", { verdict: "benign" })).status, 404);
  assert.equal((await post(`/api/incidents/${incident}/close`, { verdict: "true_positive" })).status, 200);
  assert.equal((await post(`/api/alerts/${scan}/approve`, { days: 7 })).status, 400);
  assert.equal((await post(`/api/alerts/${scan}/approve`, { reason: "Our scanner", days: 7 })).status, 201);

  const after = await snapshot();
  assert.equal(after.metrics.active, 0);
  const remove = () => call(`/api/approvals/${encodeURIComponent(after.approvals[0].id)}`, { method: "DELETE", headers: analyst });
  assert.equal((await remove()).status, 200);
  assert.equal((await remove()).status, 404);
});

test("accounts over the API: setup, roles, names in the history, and sign-in limits", async (t) => {
  const call = await start(t, { SIGN_IN_MAX: "5" });
  const post = (path, json, headers = analyst) => call(path, { method: "POST", json, headers });
  const password = "correct horse battery";
  assert.deepEqual(await (await call("/api/session")).json(), { accounts: false, user: null });
  assert.equal((await post("/api/users", { username: "divya", name: "Divya", password, role: "admin" }, {})).status, 401);
  assert.equal((await post("/api/users", { username: "divya", name: "Divya", password, role: "admin" })).status, 201);
  assert.equal((await post("/api/users", { username: "sam", name: "Sam", password })).status, 201);

  const session = await (await post("/api/session", { username: "sam", password }, {})).json();
  const sam = { authorization: `Bearer ${session.token}` };
  for (const [method, path] of [["GET", "/api/users"], ["POST", "/api/users"], ["PATCH", "/api/users/sam"]]) {
    assert.equal((await call(path, { method, headers: sam, ...(method !== "GET" && { json: { role: "admin" } }) })).status, 403, path);
  }

  await call("/api/ingest", { method: "POST", json: event({ eventType: "malware_download" }), headers: { "x-api-key": KEY } });
  await call("/api/alerts/1", { method: "PATCH", json: { status: "investigating", note: "On it", by: "Someone else" }, headers: sam });
  const alert = await (await call("/api/alerts/1", { headers: sam })).json();
  assert.deepEqual(alert.history.slice(1).map((h) => h.by), ["Sam", "Sam"]);

  assert.equal((await call("/api/session", { method: "DELETE", headers: sam })).status, 204);
  assert.equal((await call("/api/snapshot", { headers: sam })).status, 401);

  const codes = [];
  for (let i = 0; i < 5; i += 1) codes.push((await post("/api/session", { username: "sam", password: "guess number one" }, {})).status);
  assert.deepEqual(codes, [401, 401, 401, 401, 429]);
});

test("creating a local account turns sign-in on", async (t) => {
  const call = await start(t, { ANALYST_TOKEN: "", INGESTION_API_KEY: "" });
  assert.equal((await call("/api/snapshot")).status, 200);
  assert.equal((await call("/api/users", { method: "POST", json: { username: "me1", name: "Me", password: "correct horse battery", role: "admin" } })).status, 201);
  assert.equal((await call("/api/snapshot")).status, 401);
});
