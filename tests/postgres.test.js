// Runs only when TEST_DATABASE_URL points at an empty, disposable database.
const test = require("node:test");
const assert = require("node:assert/strict");
const { createService } = require("../server/service");
const { postgresStorage } = require("../server/storage/postgres");

const databaseUrl = process.env.TEST_DATABASE_URL;

test("alerts, notes and ids survive a restart", { skip: !databaseUrl && "TEST_DATABASE_URL is not set" }, async () => {
  const event = () => ({ sourceIp: "203.0.113.5", assetId: "web-01", eventType: "failed_login", user: "root" });
  const open = async () => createService({ storage: await postgresStorage({ databaseUrl }) });

  const first = await open();
  const { alerts } = await first.ingest(Array.from({ length: 6 }, event));
  await first.triage(alerts[0].id, { status: "investigating", note: "It's \"quoted\"" });
  await first.close();

  const second = await open();
  const saved = second.getAlert(alerts[0].id);
  assert.equal(saved.status, "investigating");
  assert.equal(saved.notes[0].text, "It's \"quoted\"");
  await second.ingest([event()]);
  assert.equal(second.snapshot().alerts.length, 1);
  assert.equal(second.getAlert(alerts[0].id).eventCount, 7);
  await second.close();
});
