// Reads Linux authentication and firewall logs, Windows Security XML, or JSON
// events (one per line).
// Classic syslog lines carry no year or time zone: UTC and the most recent
// matching year are assumed.
import { looksLikeWindowsXml, parseWindowsXml } from "./windows.js";

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const HEADER = /^(?:([A-Z][a-z]{2})\s+(\d{1,2}) (\d{2}):(\d{2}):(\d{2})|(\d{4}-\d{2}-\d{2}T\S+))\s+(\S+)\s+([\w./-]+)(?:\[\d+\])?:\s+(.*)$/;
const REPEATED = /^message repeated (\d+) times: \[\s*(.*)\]$/;
// The greedy username means the last " from " wins, so a username that contains
// " from 10.0.0.1" cannot fake the source address.
const FAILED = /^Failed \S+ for (?:invalid user )?(.*) from (\S+) port \d+(?: ssh2.*)?$/;
const ACCEPTED = /^Accepted \S+ for (.*) from (\S+) port \d+(?: ssh2.*)?$/;
const NEW_USER = /^new user: name=([^,]+),/;
const ADDED_TO_ADMIN = /^add '([^']+)' to group '(?:sudo|wheel|root)'/;
const MAX_REPEAT = 1000;

export const MAX_LINES = 50_000;

const parseTime = (m, now) => {
  if (m[6]) return new Date(m[6]).getTime();
  const month = MONTHS.indexOf(m[1]);
  if (month < 0) return NaN;
  const at = (year) => Date.UTC(year, month, Number(m[2]), Number(m[3]), Number(m[4]), Number(m[5]));
  const year = new Date(now).getUTCFullYear();
  return at(year) > now + 24 * 3_600_000 ? at(year - 1) : at(year);
};

const parseMessage = (program, message) => {
  if (program.startsWith("sshd")) {
    let m = message.match(FAILED);
    if (m) return { eventType: "failed_login", user: m[1], sourceIp: m[2] };
    m = message.match(ACCEPTED);
    if (m) return { eventType: "successful_login", user: m[1], sourceIp: m[2] };
  }
  if (program === "useradd") {
    const m = message.match(NEW_USER);
    if (m) return { eventType: "account_created", user: m[1] };
  }
  if (program === "usermod") {
    const m = message.match(ADDED_TO_ADMIN);
    if (m) return { eventType: "admin_added", user: m[1] };
  }
  if (program === "kernel" && message.includes("[UFW BLOCK]")) {
    const src = message.match(/\bSRC=(\S+)/);
    const port = message.match(/\bDPT=(\d+)/);
    if (src && port) return { eventType: "port_scan", sourceIp: src[1], port: Number(port[1]) };
  }
  return null;
};

/** Returns raw events plus a count of lines that were read but not security relevant. */
export const parseLog = (content, now = Date.now()) => {
  const text = String(content).replace(/^\uFEFF/, "");
  if (looksLikeWindowsXml(text)) return parseWindowsXml(text, MAX_LINES);

  const lines = text.split(/\r?\n/).filter((l) => l.trim());
  if (lines.length > MAX_LINES) throw new Error(`Log has ${lines.length} lines; the limit is ${MAX_LINES}`);

  const events = [];
  let ignored = 0;
  for (const line of lines) {
    if (line.trimStart().startsWith("{")) {
      try {
        events.push(JSON.parse(line));
      } catch {
        ignored += 1;
      }
      continue;
    }
    const header = line.match(HEADER);
    if (!header) {
      ignored += 1;
      continue;
    }
    const time = parseTime(header, now);
    let message = header[9];
    let copies = 1;
    const repeated = message.match(REPEATED);
    if (repeated) {
      copies = Math.min(Number(repeated[1]), MAX_REPEAT);
      message = repeated[2];
    }
    const parsed = Number.isFinite(time) ? parseMessage(header[8], message) : null;
    if (!parsed) {
      ignored += 1;
      continue;
    }
    for (let i = 0; i < copies; i += 1) events.push({ ...parsed, assetId: header[7], occurredAt: time });
  }
  return { events, lines: lines.length, ignored };
};
