// A made-up two-hour attack story. Addresses come from the ranges reserved for
// documentation (RFC 5737), so they never point at a real machine.

const MIN = 60_000;
const ATTACKER = "203.0.113.45";
const SPRAYER = "198.51.100.23";
const SCANNER = "198.51.100.77";
const OFFICE = "192.0.2.14";
const STAFF = ["asha", "tom", "li.wei", "maria", "deploy"];
const HOSTS = ["web-01", "web-02", "db-01", "files-01"];

const pick = (list, i) => list[i % list.length];

export const backgroundEvent = (i, time) => ({
  eventType: i % 9 === 4 ? "failed_login" : i % 13 === 7 ? "policy_violation" : "successful_login",
  sourceIp: `192.0.2.${20 + ((i * 7) % 60)}`,
  assetId: pick(HOSTS, i * 3),
  user: pick(STAFF, i),
  occurredAt: time,
});

export const buildScenario = (now) => {
  const at = (minutesAgo, seconds = 0) => now - minutesAgo * MIN + seconds * 1000;
  const events = [];
  const add = (time, eventType, sourceIp, assetId, extra = {}) => events.push({ eventType, sourceIp, assetId, occurredAt: time, ...extra });

  for (let i = 0; i < 90; i += 1) events.push(backgroundEvent(i, at(118 - i * 1.3, (i * 17) % 50)));

  // An outside host maps the web server, then moves on.
  [21, 22, 23, 25, 80, 110, 143, 443, 445, 3306, 3389, 5432, 5900, 6379, 8080, 8443].forEach((port, i) =>
    add(at(96, i * 7), "port_scan", SCANNER, "web-01", { port }));

  // One password tried against many accounts.
  ["admin", "root", "test", "asha", "tom", "maria", "backup", "oracle"].forEach((user, i) =>
    add(at(71, i * 21), "failed_login", SPRAYER, "files-01", { user }));

  // Someone at the office with an expired saved password: a false positive to find.
  for (let i = 0; i < 7; i += 1) add(at(52, i * 60), "failed_login", OFFICE, "files-01", { user: "maria" });

  // The real incident: guessing, a way in, a new administrator, a download, then the log is wiped.
  for (let i = 0; i < 23; i += 1) add(at(34, i * 11), "failed_login", ATTACKER, "db-01", { user: "deploy" });
  add(at(29, 20), "successful_login", ATTACKER, "db-01", { user: "deploy" });
  add(at(26), "account_created", null, "db-01", { user: "svc-update" });
  add(at(25, 30), "admin_added", null, "db-01", { user: "svc-update" });
  add(at(24, 10), "malware_download", ATTACKER, "db-01", { user: "svc-update", detail: "kworkerd.sh" });
  for (let i = 0; i < 5; i += 1) add(at(20, i * 40), "suspicious_traffic", ATTACKER, "db-01", { port: 443 });
  add(at(15), "log_cleared", null, "db-01", { user: "svc-update" });

  return events;
};
