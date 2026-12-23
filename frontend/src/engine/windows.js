// Reads Windows Security events saved as XML, from Event Viewer ("Save as XML")
// or `wevtutil qe Security /f:xml`. Only the fields needed are picked out, and
// no entities or external references are ever loaded.

const EVENT = /<Event[\s>][\s\S]*?<\/Event>/g;
const ENTITIES = { lt: "<", gt: ">", amp: "&", quot: '"', apos: "'" };
const ADMINISTRATORS_SID = "S-1-5-32-544"; // the same in every display language
const REMOTE_LOGON = new Set(["3", "8", "10"]); // network, network cleartext, remote desktop

const decode = (value) =>
  value.replace(/&(?:#(\d{1,7})|#x([0-9a-f]{1,6})|(lt|gt|amp|quot|apos));/gi, (all, dec, hex, name) => {
    if (name) return ENTITIES[name.toLowerCase()];
    const point = dec ? Number(dec) : parseInt(hex, 16);
    return point <= 0x10ffff ? String.fromCodePoint(point) : all;
  });

const element = (xml, name) => {
  const m = xml.match(new RegExp(`<${name}(?:\\s[^>]*)?>([^<]*)</${name}>`));
  return m ? decode(m[1]).trim() : "";
};

const eventData = (xml) => {
  const fields = {};
  for (const m of xml.matchAll(/<Data Name=(["'])(\w+)\1>([^<]*)<\/Data>/g)) fields[m[2]] = decode(m[3]).trim();
  return fields;
};

const remoteAddress = (value = "") => {
  const ip = value.replace(/^::ffff:/i, "");
  return !ip || ip === "-" || ip === "::1" || ip.startsWith("127.") ? null : ip;
};
const known = (value) => (value && value !== "-" ? value : null);

const parseEvent = (xml) => {
  if (element(xml, "Channel") !== "Security") return null;
  const data = eventData(xml);
  const base = {
    assetId: element(xml, "Computer"),
    occurredAt: xml.match(/<TimeCreated\s[^>]*SystemTime=(["'])([^"']+)\1/)?.[2] ?? "missing",
  };

  switch (element(xml, "EventID")) {
    case "4624":
    case "4625": {
      const sourceIp = remoteAddress(data.IpAddress);
      // Names ending in $ are computers signing in to each other.
      if (!sourceIp || !REMOTE_LOGON.has(data.LogonType) || data.TargetUserName?.endsWith("$")) return null;
      const eventType = element(xml, "EventID") === "4625" ? "failed_login" : "successful_login";
      return { ...base, eventType, sourceIp, user: known(data.TargetUserName) };
    }
    case "4720":
      return { ...base, eventType: "account_created", user: known(data.TargetUserName) };
    case "4732":
      if (data.TargetSid !== ADMINISTRATORS_SID) return null;
      return { ...base, eventType: "admin_added", user: known(data.MemberName) ?? known(data.MemberSid) };
    case "1102":
      return { ...base, eventType: "log_cleared", user: known(element(xml, "SubjectUserName")) };
    default:
      return null;
  }
};

export const looksLikeWindowsXml = (content) => /^\s*(?:<\?xml[^>]*>\s*)?<Events?[\s>]/.test(content);

export const parseWindowsXml = (content, maxEvents) => {
  const blocks = content.match(EVENT) ?? [];
  if (blocks.length > maxEvents) throw new Error(`Log has ${blocks.length} events; the limit is ${maxEvents}`);
  const events = blocks.map(parseEvent).filter(Boolean);
  return { events, lines: blocks.length, ignored: blocks.length - events.length };
};
