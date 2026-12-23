// Turns untrusted input into the one event shape the rest of the system uses.

export const EVENT_TYPES = [
  "failed_login",
  "successful_login",
  "port_scan",
  "suspicious_traffic",
  "malware_download",
  "policy_violation",
  "anomalous_login",
  "account_created",
  "admin_added",
  "log_cleared",
];
// These happen on the asset itself, so there may be no source address.
const LOCAL_EVENTS = ["account_created", "admin_added", "log_cleared"];

const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const FUTURE_TOLERANCE_MS = 5 * 60_000;

export const isIp = (value) => {
  if (IPV4.test(value)) return true;
  if (!value.includes(":") || !/^[0-9a-f:]{2,39}$/i.test(value)) return false;
  try {
    return new URL(`http://[${value}]/`).hostname.length > 2;
  } catch {
    return false;
  }
};

export class EventError extends Error {}

// Control characters are removed so a crafted username cannot break logs or reports.
const text = (value, max) => String(value).replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, " ").trim().slice(0, max);

export const normaliseEvent = (input, now = Date.now()) => {
  if (!input || typeof input !== "object" || Array.isArray(input)) throw new EventError("Event must be an object");

  const eventType = input.eventType;
  if (!EVENT_TYPES.includes(eventType)) throw new EventError(`eventType must be one of: ${EVENT_TYPES.join(", ")}`);

  const sourceIp = input.sourceIp ? String(input.sourceIp).trim() : null;
  if (sourceIp ? !isIp(sourceIp) : !LOCAL_EVENTS.includes(eventType)) {
    throw new EventError("sourceIp must be a valid IP address");
  }

  if (typeof input.assetId !== "string" || !text(input.assetId, 100)) throw new EventError("assetId is required");

  const time = input.occurredAt === undefined || input.occurredAt === null ? now : new Date(input.occurredAt).getTime();
  if (!Number.isFinite(time)) throw new EventError("occurredAt must be a valid timestamp");
  if (time > now + FUTURE_TOLERANCE_MS) throw new EventError("occurredAt is in the future");

  // v1 clients sent the port inside `metadata`; both forms are accepted.
  const rawPort = input.port ?? input.metadata?.port ?? null;
  const port = rawPort === null ? null : Number(rawPort);
  if (port !== null && !(Number.isInteger(port) && port >= 0 && port <= 65535)) {
    throw new EventError("port must be a whole number from 0 to 65535");
  }

  const user = input.user ?? input.metadata?.user;
  return {
    eventType,
    sourceIp,
    assetId: text(input.assetId, 100),
    user: user ? text(user, 100) : null,
    port,
    detail: input.detail ? text(input.detail, 300) : null,
    time,
  };
};
