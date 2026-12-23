const test = require("node:test");
const assert = require("node:assert/strict");
const { Soc, parseLog, buildReport, buildIncidentReport, buildScenario, RULES } = require("../frontend/src/engine/index.js");

const NOW = Date.UTC(2026, 11, 23, 12, 0, 0);
const MIN = 60_000;
const makeSoc = () => new Soc({ now: () => NOW });
const failed = (secondsAgo, extra = {}) => ({
  eventType: "failed_login", sourceIp: "203.0.113.5", assetId: "web-01", user: "root", occurredAt: NOW - secondsAgo * 1000, ...extra,
});
const many = (n, make) => Array.from({ length: n }, (_, i) => make(i));
const ids = (soc) => soc.listAlerts().map((a) => a.ruleId).sort();

test("brute force fires on the 6th failure, not the 5th", () => {
  const soc = makeSoc();
  soc.ingest(many(5, (i) => failed(100 - i)));
  assert.deepEqual(ids(soc), []);
  soc.ingest([failed(1)]);
  assert.deepEqual(ids(soc), ["PS-001"]);
});

test("failures spread beyond the window do not count together", () => {
  const soc = makeSoc();
  soc.ingest(many(12, (i) => failed(12 * 130 - i * 130)));
  assert.deepEqual(ids(soc), []);
});

test("event time is used, so an old log is judged the same way as live data", () => {
  const soc = makeSoc();
  soc.ingest(many(6, (i) => failed(30 * 24 * 3600 - i)));
  assert.deepEqual(ids(soc), ["PS-001"]);
});

test("failures against different assets are not one brute force", () => {
  const soc = makeSoc();
  soc.ingest(many(8, (i) => failed(100 - i, { assetId: `host-${i}` })));
  assert.deepEqual(ids(soc), []);
});

test("spraying needs 5 different usernames", () => {
  const soc = makeSoc();
  soc.ingest(many(4, (i) => failed(100 - i, { user: `u${i}`, assetId: `h${i}` })));
  assert.deepEqual(ids(soc), []);
  soc.ingest([failed(1, { user: "u9", assetId: "h9" })]);
  assert.deepEqual(ids(soc), ["PS-002"]);
});

test("spraying one asset is not also reported as brute force", () => {
  const soc = makeSoc();
  soc.ingest(many(12, (i) => failed(100 - i, { user: `u${i}` })));
  assert.deepEqual(ids(soc), ["PS-002"]);
});

test("a login after repeated failures is critical; an ordinary login is silent", () => {
  const soc = makeSoc();
  soc.ingest([failed(50, { eventType: "successful_login", sourceIp: "192.0.2.1" })]);
  assert.deepEqual(ids(soc), []);
  soc.ingest([...many(5, (i) => failed(100 - i)), failed(10, { eventType: "successful_login" })]);
  const [alert] = soc.listAlerts();
  assert.equal(alert.ruleId, "PS-003");
  assert.equal(alert.severity, "critical");
});

test("a port scan needs 12 different ports", () => {
  const scan = (i, port) => failed(100 - i, { eventType: "port_scan", port });
  const same = makeSoc();
  same.ingest(many(30, (i) => scan(i, 443)));
  assert.deepEqual(ids(same), []);
  const wide = makeSoc();
  wide.ingest(many(12, (i) => scan(i, 1000 + i)));
  assert.deepEqual(ids(wide), ["PS-004"]);
});

test("one attack makes one alert, however many events it has", () => {
  const soc = makeSoc();
  soc.ingest(many(300, (i) => failed(400 - i)));
  assert.equal(soc.listAlerts().length, 1);
  const [alert] = soc.listAlerts();
  assert.equal(alert.eventCount, 300);
  assert.equal(alert.evidence.length, 50);
});

test("every single-event rule fires, and a policy violation alone does not", () => {
  const soc = makeSoc();
  soc.ingest(["malware_download", "account_created", "anomalous_login", "policy_violation"].map((eventType) => failed(5, { eventType })));
  assert.deepEqual(ids(soc), ["PS-005", "PS-006", "PS-008"]);
});

test("suspicious traffic fires on the 4th event", () => {
  const soc = makeSoc();
  soc.ingest(many(4, (i) => failed(100 - i, { eventType: "suspicious_traffic" })));
  assert.deepEqual(ids(soc), ["PS-007"]);
});

test("score is the sum of its stated reasons and stays within 100", () => {
  const soc = makeSoc();
  soc.ingest(buildScenario(NOW));
  for (const a of soc.listAlerts()) {
    assert.equal(a.score, Math.min(100, a.reasons.reduce((s, r) => s + r.points, 0)));
    assert.ok(a.score > 0 && a.score <= 100);
  }
});

test("scores of related alerts rise when the same source sets off another rule", () => {
  const soc = makeSoc();
  soc.ingest(many(6, (i) => failed(100 - i)));
  assert.equal(soc.listAlerts()[0].score, 65);
  const { alerts } = soc.ingest([failed(1, { eventType: "malware_download" })]);
  assert.deepEqual(alerts.map((a) => a.score), [70, 70]);
});

test("closing needs a verdict, and reviewed evidence does not raise the alert again", () => {
  const soc = makeSoc();
  soc.ingest(many(6, (i) => failed(100 - i)));
  const [{ id }] = soc.listAlerts();
  assert.throws(() => soc.triage(id, { status: "closed" }), /verdict/);
  assert.throws(() => soc.triage(id, { status: "open", verdict: "benign" }), /verdict/);
  soc.triage(id, { status: "investigating", note: "Looking" });
  const closed = soc.triage(id, { status: "closed", verdict: "false_positive" });
  assert.deepEqual(closed.history.map((h) => h.action), ["Raised by PS-001", "Investigation started", "Note added", "Closed as false positive"]);

  soc.ingest([failed(1)]);
  assert.equal(soc.listAlerts().length, 1);
  soc.ingest(many(5, () => failed(0)));
  assert.equal(soc.listAlerts().filter((a) => a.status === "open").length, 1);
});

test("bad events are rejected with a reason and good ones still go in", () => {
  const soc = makeSoc();
  const result = soc.ingest([failed(1), null, failed(1, { sourceIp: "999.1.1.1" }), failed(1, { eventType: "nope" }), failed(-3600), failed(1, { port: 70000 }), failed(1, { assetId: "" }), failed(1, { sourceIp: "2001:db8::1" })]);
  assert.equal(result.events.length, 2);
  assert.deepEqual(result.rejected.map((r) => r.index), [1, 2, 3, 4, 5, 6]);
});

test("v1 payloads with the port in metadata still work", () => {
  const { events } = makeSoc().ingest([{ sourceIp: "203.0.113.5", assetId: "a", eventType: "port_scan", metadata: { port: 22 } }]);
  assert.equal(events[0].port, 22);
});

test("restoring saved state keeps alerts and continues the ids", () => {
  const first = makeSoc();
  first.ingest(many(6, (i) => failed(100 - i)));
  const second = makeSoc();
  second.restore(structuredClone({ events: first.events, alerts: [...first.alerts.values()], lastEventId: 40, lastAlertId: 9 }));
  second.ingest([failed(1)]);
  assert.equal(second.listAlerts().length, 1);
  assert.equal(second.listAlerts()[0].eventCount, 7);
  assert.equal(second.events.at(-1).id, 41);
});

test("the log parser reads sshd, useradd and UFW lines and counts the rest", () => {
  const log = [
    "Dec 23 10:00:00 web-01 sshd[1]: Failed password for invalid user admin from 203.0.113.5 port 50000 ssh2",
    "Dec 23 10:00:01 web-01 sshd[1]: message repeated 4 times: [ Failed password for root from 203.0.113.5 port 50000 ssh2]",
    "2026-12-23T10:00:02.123456+00:00 web-01 sshd-session[2]: Accepted publickey for asha from 2001:db8::7 port 50001 ssh2: ED25519 SHA256:x",
    "Dec 23 10:00:03 web-01 useradd[3]: new user: name=eve, UID=1002, GID=1002",
    "Dec 23 10:00:04 web-01 kernel: [12.3] [UFW BLOCK] IN=eth0 OUT= SRC=203.0.113.5 DST=192.0.2.1 PROTO=TCP SPT=1 DPT=3306 WINDOW=1",
    "Dec 23 10:00:05 web-01 CRON[4]: session opened",
    "not a log line",
  ].join("\n");
  const parsed = parseLog(log, NOW);
  assert.equal(parsed.ignored, 2);
  assert.equal(parsed.events.length, 8);
  const result = makeSoc().ingest(parsed.events);
  assert.equal(result.rejected.length, 0);
  assert.equal(result.events[0].time, Date.UTC(2026, 11, 23, 10));
});

test("a username cannot fake the source address", () => {
  const { events } = parseLog("Dec 23 10:00:00 h sshd[1]: Failed password for invalid user x from 192.0.2.1 port 1 ssh2 from 203.0.113.5 port 2 ssh2", NOW);
  assert.equal(events[0].sourceIp, "203.0.113.5");
});

test("syslog dates that would be in the future belong to last year", () => {
  const { events } = parseLog("Dec 31 23:00:00 h sshd[1]: Failed password for a from 192.0.2.1 port 1 ssh2", Date.UTC(2027, 0, 2));
  assert.equal(new Date(events[0].occurredAt).getUTCFullYear(), 2026);
});

test("log content cannot inject Markdown into a report", () => {
  const soc = makeSoc();
  soc.ingest([failed(1, { eventType: "malware_download", user: "`|\n# Owned" })]);
  const [alert] = soc.listAlerts();
  const report = buildReport(alert, RULES.find((r) => r.id === alert.ruleId));
  assert.ok(!/^# Owned/m.test(report));
  assert.ok(report.split("\n").filter((l) => l.startsWith("| 2026")).every((l) => l.split("|").length === 8));
});

test("the demo story raises exactly the alerts it was written to raise", () => {
  const soc = makeSoc();
  const { rejected } = soc.ingest(buildScenario(NOW));
  assert.equal(rejected.length, 0);
  assert.deepEqual(ids(soc), ["PS-001", "PS-001", "PS-002", "PS-003", "PS-004", "PS-005", "PS-006", "PS-007", "PS-009", "PS-010"]);
  assert.equal(soc.snapshot().metrics.active, 10);
});

test("a large hostile log is processed in reasonable time", () => {
  const soc = makeSoc();
  const start = performance.now();
  soc.ingest(many(20_000, (i) => failed(600 - i * 0.03, { user: `u${i % 300}` })));
  assert.ok(performance.now() - start < 5_000, `took ${Math.round(performance.now() - start)} ms`);
});
