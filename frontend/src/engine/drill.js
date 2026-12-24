// Builds a live practice attack. Every seed gives a different one: who attacks,
// how, which server, and which harmless activity looks just as alarming.
// All addresses are reserved for documentation (RFC 5737).
import { createRandom } from "./random.js";

export const MAX_LEVEL = 5;
const SEC = 1_000;
const HOSTS = ["web-01", "web-02", "db-01", "files-01", "mail-01", "pay-01"];
const STAFF = ["asha", "tom", "li.wei", "maria", "deploy", "samir", "grace"];
const ATTACK_ACCOUNTS = ["svc-update", "support2", "sysadm", "backup-tmp"];
const PLANNED_ACCOUNTS = ["svc-reports", "svc-backup", "n.okafor", "print-svc"];
const FILES = ["kworkerd.sh", "update.bin", "sync-agent.elf", "patch-7.ps1"];
const PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 1433, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200];

export const createDrill = ({ seed, level }) => {
  const r = createRandom(seed);
  const hard = Math.min(MAX_LEVEL, Math.max(1, Math.round(level)));
  const hosts = r.shuffle(HOSTS);
  const staff = r.shuffle(STAFF);
  const outside = r.shuffle(Array.from({ length: 200 }, (_, i) => i + 20)).map((n, i) => `${i % 2 ? "198.51.100" : "203.0.113"}.${n}`);
  const steps = [];
  const facts = [];
  const truth = new Map(); // source address or account name -> what it really was
  const at = (seconds, eventType, sourceIp, assetId, extra = {}) => steps.push({ delay: Math.round(seconds * SEC), event: { eventType, sourceIp, assetId, ...extra } });
  const failures = (start, count, gap, ip, host, user) => {
    for (let i = 0; i < count; i += 1) at(start + i * gap, "failed_login", ip, host, { user: typeof user === "function" ? user(i) : user });
  };
  const scan = (start, ip, host) => r.shuffle(PORTS).slice(0, r.int(13, 18)).forEach((port, i) => at(start + i * 0.6, "port_scan", ip, host, { port }));

  // The break-in.
  const attacker = outside[0];
  const target = hosts[0];
  const victim = staff[0];
  let clock = r.int(6, 14);
  const opening = r.pick(["scan", "spray", "none"]);
  if (opening === "scan") {
    scan(clock, attacker, target);
    clock += 14;
  } else if (opening === "spray") {
    failures(clock, 7, 1.2, attacker, target, (i) => r.shuffle(["admin", "root", "test", "oracle", "guest", "backup", "ftp"])[i] + i);
    clock += 12;
  }
  failures(clock, r.int(7, 14), 0.9, attacker, target, victim);
  clock += 16;
  at(clock, "successful_login", attacker, target, { user: victim });
  const newAccount = r.pick(ATTACK_ACCOUNTS);
  const after = r.shuffle(["account", "download", "traffic"]).slice(0, r.int(2, 3));
  for (const move of after) {
    clock += r.int(6, 11);
    if (move === "account") {
      at(clock, "account_created", null, target, { user: newAccount });
      if (r.next() < 0.6) at(clock + 3, "admin_added", null, target, { user: newAccount });
    }
    if (move === "download") at(clock, "malware_download", attacker, target, { user: victim, detail: r.pick(FILES) });
    if (move === "traffic") for (let i = 0; i < 5; i += 1) at(clock + i * 1.1, "suspicious_traffic", attacker, target, { port: 443 });
  }
  if (r.next() < 0.5) at(clock + r.int(6, 10), "log_cleared", null, target, { user: victim });
  truth.set(attacker, { attack: true, why: `${attacker} guessed ${victim}'s password on ${target} and got in.` });
  truth.set(newAccount, { attack: true, why: `No change request covers ${newAccount}. It appeared right after the break-in.` });
  truth.set(`log|${target}`, { attack: true, why: "Wiping the log straight after a break-in is an attempt to hide it." });

  // Harmless activity that looks alarming. The briefing holds the facts needed to tell.
  const harmless = [
    () => {
      const ip = "192.0.2.14";
      facts.push(`${ip} is the office network. ${staff[1]} changed their password this morning.`);
      failures(r.int(4, 40), r.int(6, 8), 1.6, ip, hosts[1], staff[1]);
      truth.set(ip, { attack: false, why: `${ip} is the office, and ${staff[1]}'s device still had the old password.` });
    },
    () => {
      const ip = "192.0.2.50";
      facts.push(`${ip} is our own vulnerability scanner. It is due to run today.`);
      scan(r.int(4, 40), ip, hosts[2]);
      truth.set(ip, { attack: false, why: `${ip} is the approved scanner, and today's scan was planned.` });
    },
    () => {
      const user = r.pick(PLANNED_ACCOUNTS);
      facts.push(`Change request ${r.int(2000, 7999)}: add the account ${user} on ${hosts[3]} today.`);
      at(r.int(10, 50), "account_created", null, hosts[3], { user });
      truth.set(user, { attack: false, why: `The change request names ${user} on ${hosts[3]}.` });
    },
  ];
  r.shuffle(harmless).slice(0, Math.min(3, 1 + Math.floor(hard / 2))).forEach((add) => add());

  // From level 3, other attackers join in. From level 4, one hides behind a familiar number.
  if (hard >= 3) {
    const ip = outside[1];
    failures(r.int(15, 50), 8, 1.3, ip, hosts[4], (i) => `${r.pick(["info", "sales", "admin", "hr"])}${i}`);
    truth.set(ip, { attack: true, why: `${ip} tried many usernames on ${hosts[4]}. It failed, but it was still an attack.` });
  }
  if (hard >= 4) {
    const ip = "198.51.100.50";
    if (!facts.some((f) => f.includes("192.0.2.50"))) facts.push("192.0.2.50 is our own vulnerability scanner. It is due to run today.");
    scan(r.int(20, 55), ip, hosts[5]);
    truth.set(ip, { attack: true, why: `${ip} ends in 50 like our scanner, but it is a different, outside network.` });
  }

  const end = Math.max(...steps.map((s) => s.delay)) / SEC;
  for (let t = 1; t < end; t += 6 - hard * 0.8) {
    at(t + r.next(), r.next() < 0.15 ? "policy_violation" : "successful_login", `192.0.2.${r.int(60, 120)}`, r.pick(HOSTS), { user: r.pick(STAFF) });
  }
  steps.sort((a, b) => a.delay - b.delay);
  return { seed, level: hard, facts: r.shuffle(facts), steps, durationMs: steps.at(-1).delay, truth };
};

const lookUp = (drill, alert) => {
  if (alert.sourceIp) return drill.truth.get(alert.sourceIp);
  if (alert.ruleId === "PS-009") return drill.truth.get(`log|${alert.assets[0]}`);
  return alert.users.map((u) => drill.truth.get(u)).find(Boolean);
};

/** Marks every decision. "False positive" and "expected activity" both count as harmless. */
export const markDrill = (drill, alerts) => {
  const results = alerts.map((alert) => {
    const { attack, why } = lookUp(drill, alert);
    return { alertId: alert.id, name: alert.name, attack, why, saidAttack: alert.verdict === "true_positive", correct: (alert.verdict === "true_positive") === attack };
  });
  const correct = results.filter((x) => x.correct).length;
  const share = results.length ? correct / results.length : 0;
  const nextLevel = Math.min(MAX_LEVEL, Math.max(1, drill.level + (share >= 0.85 ? 1 : share < 0.6 ? -1 : 0)));
  return { results, correct, total: results.length, nextLevel };
};
