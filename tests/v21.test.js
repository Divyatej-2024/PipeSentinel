const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { Soc, parseLog, buildIncidentReport, buildScenario, RULES } = require("../frontend/src/engine/index.js");

const NOW = Date.UTC(2026, 11, 23, 12);
const DAY = 24 * 3_600_000;
const make = (clock = { now: NOW }) => new Soc({ now: () => clock.now });
const ev = (eventType, minutesAgo, extra = {}) => ({ eventType, sourceIp: "203.0.113.5", assetId: "web-01", user: "root", occurredAt: NOW - minutesAgo * 60_000, ...extra });
const scan = (sourceIp, minutesAgo, at = NOW) => Array.from({ length: 12 }, (_, i) => ev("port_scan", 0, { sourceIp, port: i + 1, occurredAt: at - minutesAgo * 60_000 }));
const winEvent = (id, data, extra = "") =>
  `<Event xmlns="x"><System><EventID Qualifiers="0">${id}</EventID><TimeCreated SystemTime="2026-12-22T10:00:00.123Z"/><Channel>Security</Channel><Computer>PC1</Computer></System><EventData>${Object.entries(data).map(([k, v]) => `<Data Name="${k}">${v}</Data>`).join("")}</EventData>${extra}</Event>`;

test("the Windows sample raises the whole attack as one incident", () => {
  const xml = fs.readFileSync(path.join(__dirname, "../frontend/src/engine/sample-windows.xml"), "utf8");
  const parsed = parseLog(xml, NOW);
  assert.equal(parsed.lines, 13);
  assert.equal(parsed.ignored, 1);
  const soc = make();
  assert.deepEqual(soc.ingest(parsed.events).rejected, []);
  assert.deepEqual(soc.listAlerts().map((a) => a.ruleId).sort(), ["PS-001", "PS-003", "PS-006", "PS-009", "PS-010"]);
  const [incident, ...others] = soc.incidents();
  assert.equal(others.length, 0);
  assert.equal(incident.steps.length, 5);
  assert.equal(incident.title, "Likely break-in on FIN-PC-07");
});

test("Windows noise is skipped: local logons, computers, other groups and other logs", () => {
  const xml = [
    winEvent(4625, { TargetUserName: "a", LogonType: 2, IpAddress: "-" }),
    winEvent(4624, { TargetUserName: "a", LogonType: 3, IpAddress: "::1" }),
    winEvent(4624, { TargetUserName: "DC1$", LogonType: 3, IpAddress: "192.0.2.1" }),
    winEvent(4732, { TargetUserName: "Users", TargetSid: "S-1-5-32-545", MemberSid: "S-1" }),
    winEvent(4688, {}),
    winEvent(4720, { TargetUserName: "x" }).replace("Security", "Application"),
  ].join("\n");
  assert.deepEqual(parseLog(xml, NOW), { events: [], lines: 6, ignored: 6 });
});

test("Windows values are decoded once, and mapped IPv4 addresses are unwrapped", () => {
  const { events } = parseLog("\uFEFF<?xml version='1.0'?><Events>" + winEvent(4625, { TargetUserName: "R&amp;D &amp;lt;b&amp;gt;", LogonType: 3, IpAddress: "::ffff:192.0.2.7" }) + "</Events>", NOW);
  assert.equal(events[0].user, "R&D &lt;b&gt;");
  assert.equal(events[0].sourceIp, "192.0.2.7");
});

test("a broken Windows event is rejected without losing the others", () => {
  const good = winEvent(4720, { TargetUserName: "x" });
  const { events } = parseLog(good.replace(/<TimeCreated[^>]*>/, "") + good, NOW);
  const result = make().ingest(events);
  assert.equal(result.events.length, 1);
  assert.equal(result.rejected.length, 1);
});

test("sudo group changes on Linux are detected", () => {
  const { events } = parseLog("Dec 23 10:00:00 h usermod[1]: add 'eve' to group 'sudo'\nDec 23 10:00:00 h usermod[1]: add 'eve' to group 'video'", NOW);
  assert.deepEqual(events.map((e) => [e.eventType, e.user]), [["admin_added", "eve"]]);
});

test("the demo break-in is one incident in time order, and strangers stay out of it", () => {
  const soc = make();
  soc.ingest(buildScenario(NOW));
  const incidents = soc.incidents();
  assert.equal(incidents.length, 1);
  assert.equal(incidents[0].sourceIp, "203.0.113.45");
  assert.deepEqual(incidents[0].steps.map((s) => soc.getAlert(s.alertId).ruleId), ["PS-001", "PS-003", "PS-006", "PS-010", "PS-005", "PS-007", "PS-009"]);
});

test("alerts far apart in time are not linked", () => {
  const soc = make();
  soc.ingest([ev("malware_download", 600), ev("anomalous_login", 10)]);
  assert.equal(soc.incidents().length, 0);
});

test("a new account before the attacker arrived is not blamed on them", () => {
  const soc = make();
  soc.ingest([ev("account_created", 30, { sourceIp: null }), ev("malware_download", 20), ev("anomalous_login", 10)]);
  assert.equal(soc.incidents()[0].steps.length, 2);
});

test("a false positive drops out of its incident", () => {
  const soc = make();
  soc.ingest([ev("malware_download", 20), ev("anomalous_login", 10)]);
  soc.triage(1, { status: "closed", verdict: "false_positive" });
  assert.equal(soc.incidents().length, 0);
});

test("closing an incident closes what is waiting and keeps earlier decisions", () => {
  const soc = make();
  soc.ingest([ev("malware_download", 20), ev("anomalous_login", 10), ev("suspicious_traffic", 9), ev("suspicious_traffic", 9), ev("suspicious_traffic", 9), ev("suspicious_traffic", 9)]);
  const [{ id }] = soc.incidents();
  assert.throws(() => soc.closeIncident(id, { verdict: "maybe" }), /verdict/);
  assert.equal(soc.closeIncident(id, { verdict: "true_positive", note: "Isolated\n# not a heading" }).length, 3);
  const incident = soc.getIncident(id);
  assert.equal(incident.closed, true);
  const report = buildIncidentReport(incident, incident.steps.map((s) => soc.getAlert(s.alertId)), RULES);
  assert.equal(report.match(/Isolated/g).length, 1);
  assert.ok(!/^# not/m.test(report));
});

test("an approval silences one rule for one source until it expires", () => {
  const clock = { now: NOW };
  const soc = make(clock);
  soc.ingest(scan("198.51.100.9", 5));
  const { approval, alerts } = soc.approve(1, { reason: "Our weekly scanner", days: 7 });
  assert.equal(alerts[0].verdict, "benign");

  clock.now = NOW + DAY;
  assert.equal(soc.ingest(scan("198.51.100.9", 0, clock.now)).alerts.length, 0);
  assert.equal(approval.held, 1);
  assert.equal(soc.ingest(scan("198.51.100.10", 0, clock.now)).alerts.length, 1, "another source");
  assert.equal(soc.ingest([ev("malware_download", 0, { sourceIp: "198.51.100.9" })]).alerts.length, 1, "another rule");

  clock.now = NOW + 8 * DAY;
  assert.equal(soc.snapshot().approvals.length, 0);
  assert.equal(soc.ingest(scan("198.51.100.9", 0, clock.now)).alerts.some((a) => a.ruleId === "PS-004"), true);
});

test("signs of a break-in can never be approved, and approvals need a reason and an end", () => {
  const soc = make();
  soc.ingest([ev("malware_download", 5), ...scan("198.51.100.9", 5)]);
  const id = (rule) => soc.listAlerts().find((a) => a.ruleId === rule).id;
  assert.throws(() => soc.approve(id("PS-005"), { reason: "Trust me please", days: 7 }), /can't be approved/);
  assert.throws(() => soc.approve(id("PS-004"), { reason: " ", days: 7 }), /reason/);
  for (const days of [0, 91, 1.5, "7", undefined]) assert.throws(() => soc.approve(id("PS-004"), { reason: "Scanner", days }), /days/);
  assert.deepEqual(RULES.filter((r) => r.canApprove).map((r) => r.id), ["PS-001", "PS-002", "PS-004", "PS-007"]);
});
