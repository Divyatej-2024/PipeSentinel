// The monitoring core: takes events in, keeps alerts, and records triage.
// It has no I/O, so the server and the browser demo run exactly the same code.
import { RULES } from "./rules.js";
import { normaliseEvent, EventError } from "./events.js";
import { scoreAlert } from "./scoring.js";
import { buildIncidents } from "./incidents.js";

const GROUP_GAP_MS = 60 * 60_000;
const MAX_EVIDENCE = 50;
// Each rule keeps at most this many recent events per source or asset. Without a
// limit, one flood of failed logins makes every new event slower than the last.
export const MAX_WINDOW_EVENTS = 500;
const MAX_WINDOWS = 20_000;
const DAY_MS = 24 * 60 * 60_000;
export const MAX_APPROVAL_DAYS = 90;
const TREND_BUCKETS = 24;
const TREND_BUCKET_MS = 5 * 60_000;

export const VERDICTS = ["true_positive", "false_positive", "benign"];
export const formatMeasure = (alert) => `${alert.measure}${alert.measure >= MAX_WINDOW_EVENTS ? "+" : ""} ${alert.unit}`;
export class TriageError extends Error {}

const SCOPE = {
  source: (e) => e.sourceIp,
  asset: (e) => e.assetId,
  "source+asset": (e) => (e.sourceIp ? `${e.sourceIp}|${e.assetId}` : null),
};

const lowerBound = (events, time) => {
  let lo = 0;
  let hi = events.length;
  while (lo < hi) {
    const mid = (lo + hi) >> 1;
    if (events[mid].time < time) lo = mid + 1;
    else hi = mid;
  }
  return lo;
};

export class Soc {
  constructor({ now = () => Date.now(), maxEvents = 20_000, maxAlerts = 2_000 } = {}) {
    this.now = now;
    this.maxEvents = maxEvents;
    this.maxAlerts = maxAlerts;
    this.events = []; // ordered by event time
    this.alerts = new Map();
    this.byKey = new Map(); // rule and scope -> its alerts
    this.windows = new Map(); // rule and scope -> recent events, ordered by time
    this.approvals = new Map(); // "rule|address" -> why and until when it is trusted
    this.nextEvent = 1;
    this.nextAlert = 1;
  }

  /** Reload saved state after a restart. No rules run here. */
  restore({ events = [], alerts = [], approvals = [], lastEventId = 0, lastAlertId = 0 }) {
    this.events = [...events].sort((a, b) => a.time - b.time || a.id - b.id);
    this.alerts = new Map([...alerts].sort((a, b) => a.id - b.id).map((a) => [a.id, a]));
    this.approvals = new Map(approvals.map((a) => [a.id, a]));
    this.byKey.clear();
    this.windows.clear();
    for (const alert of this.alerts.values()) this.#index(alert);
    for (const event of this.events) for (const rule of RULES) this.#remember(rule, event);
    // Ids continue from everything stored, including rows too old to be loaded.
    this.nextEvent = events.reduce((max, e) => Math.max(max, e.id), lastEventId) + 1;
    this.nextAlert = alerts.reduce((max, a) => Math.max(max, a.id), lastAlertId) + 1;
  }

  /** Validates and processes events. Bad ones are reported, not thrown. */
  ingest(inputs) {
    const now = this.now();
    const rejected = [];
    const accepted = [];
    inputs.forEach((input, index) => {
      try {
        accepted.push(normaliseEvent(input, now));
      } catch (error) {
        if (!(error instanceof EventError)) throw error;
        rejected.push({ index, reason: error.message });
      }
    });
    accepted.sort((a, b) => a.time - b.time);

    const changed = new Map();
    const used = new Set();
    for (const event of accepted) {
      event.id = this.nextEvent++;
      this.events.splice(lowerBound(this.events, event.time + 1), 0, event);
      for (const alert of this.#detect(event, used)) changed.set(alert.id, alert);
    }
    if (this.events.length > this.maxEvents) this.events.splice(0, this.events.length - this.maxEvents);
    this.#trimAlerts();
    return { events: accepted, alerts: [...changed.values()], approvals: [...used], rejected };
  }

  #index(alert) {
    if (!this.byKey.has(alert.key)) this.byKey.set(alert.key, []);
    this.byKey.get(alert.key).push(alert);
  }

  /** Adds an event to a rule's window and returns that window's key. */
  #remember(rule, event) {
    if (!rule.uses.includes(event.eventType)) return null;
    const scope = SCOPE[rule.scope](event);
    if (!scope) return null;
    const key = `${rule.id}|${scope}`;
    const window = this.windows.get(key) ?? [];
    window.splice(lowerBound(window, event.time + 1), 0, event);
    const expired = lowerBound(window, window.at(-1).time - rule.windowMs);
    window.splice(0, Math.max(expired, window.length - MAX_WINDOW_EVENTS));
    // Moving the key to the end keeps the least recently used one first.
    this.windows.delete(key);
    this.windows.set(key, window);
    if (this.windows.size > MAX_WINDOWS) this.windows.delete(this.windows.keys().next().value);
    return key;
  }

  #detect(event, used) {
    const changed = [];

    for (const rule of RULES) {
      const key = this.#remember(rule, event);
      if (!key || !rule.trigger.includes(event.eventType)) continue;
      const history = this.byKey.get(key) ?? [];
      const closed = history.filter((a) => a.status === "closed");
      // Evidence already reviewed in a closed alert must not raise it again.
      const reviewed = Math.max(-1, ...closed.map((a) => a.lastEventId));

      const inWindow = this.windows
        .get(key)
        .filter((e) => e.id > reviewed && e.time >= event.time - rule.windowMs && e.time <= event.time);
      const found = inWindow.length ? rule.match(inWindow) : null;
      if (!found) continue;
      const approval = this.#approvalFor(rule.id, event.sourceIp);
      if (approval) {
        approval.held += 1;
        used.add(approval);
        continue;
      }

      const open = history.find((a) => a.status !== "closed" && event.time - a.lastSeen <= GROUP_GAP_MS && a.firstSeen - event.time <= GROUP_GAP_MS);
      if (open) {
        changed.push(this.#extend(open, found));
      } else {
        const raised = this.#raise(key, rule, event, found);
        changed.push(raised);
        // A new alert can raise the score of the others from the same source.
        for (const a of this.alerts.values()) {
          if (a !== raised && a.sourceIp && a.sourceIp === raised.sourceIp && a.status !== "closed") changed.push(this.#rescore(a));
        }
      }
    }
    return changed;
  }

  #approvalFor(ruleId, sourceIp) {
    const approval = sourceIp ? this.approvals.get(`${ruleId}|${sourceIp}`) : null;
    return approval && approval.expiresAt > this.now() ? approval : null;
  }

  /** Trusts this alert's source for this one rule, for a limited time, and closes what it covers. */
  approve(id, { reason, days }, by = null) {
    const alert = this.getAlert(id);
    if (!alert) return null;
    const rule = RULES.find((r) => r.id === alert.ruleId);
    if (!rule.canApprove || !alert.sourceIp) throw new TriageError("Alerts from this rule can't be approved in advance");
    const cleanReason = typeof reason === "string" ? reason.trim().slice(0, 500) : "";
    if (cleanReason.length < 5) throw new TriageError("Give a reason, so others can check it later");
    if (!Number.isInteger(days) || days < 1 || days > MAX_APPROVAL_DAYS) {
      throw new TriageError(`days must be a whole number from 1 to ${MAX_APPROVAL_DAYS}`);
    }

    const at = this.now();
    const approval = {
      id: `${rule.id}|${alert.sourceIp}`,
      ruleId: rule.id,
      ruleName: rule.name,
      sourceIp: alert.sourceIp,
      reason: cleanReason,
      createdAt: at,
      expiresAt: at + days * DAY_MS,
      held: 0,
      by,
    };
    this.approvals.set(approval.id, approval);
    const covered = [...this.alerts.values()].filter((a) => a.ruleId === rule.id && a.sourceIp === alert.sourceIp && a.status !== "closed");
    for (const a of covered) this.triage(a.id, { status: "closed", verdict: "benign", note: `Source approved for ${days} days: ${cleanReason}` }, by);
    return { approval, alerts: covered };
  }

  /** Ends an approval. New activity from the source raises alerts again. */
  revoke(id) {
    const approval = this.approvals.get(id) ?? null;
    this.approvals.delete(id);
    return approval;
  }

  incidents() {
    return buildIncidents([...this.alerts.values()]);
  }

  getIncident(id) {
    return this.incidents().find((i) => i.id === id) ?? null;
  }

  /** Closes every alert in an incident that is still waiting. */
  closeIncident(id, { verdict, note }, by = null) {
    const incident = this.getIncident(id);
    if (!incident) return null;
    const waiting = incident.steps.map((s) => this.getAlert(s.alertId)).filter((a) => a.status !== "closed");
    for (const a of waiting) this.triage(a.id, { status: "closed", verdict, note }, by);
    return waiting;
  }

  #raise(key, rule, event, found) {
    const alert = {
      id: this.nextAlert++,
      key,
      ruleId: rule.id,
      name: rule.name,
      severity: rule.severity,
      sourceIp: rule.scope === "asset" ? null : event.sourceIp,
      assets: [],
      users: [],
      firstSeen: event.time,
      lastSeen: event.time,
      lastEventId: 0,
      eventIds: [],
      evidence: [],
      eventCount: 0,
      measure: 0,
      unit: found.unit,
      status: "open",
      verdict: null,
      notes: [],
      history: [{ at: this.now(), action: `Raised by ${rule.id}` }],
    };
    this.alerts.set(alert.id, alert);
    this.#index(alert);
    return this.#extend(alert, found);
  }

  #extend(alert, found) {
    const known = new Set(alert.eventIds);
    for (const e of found.hits) {
      if (known.has(e.id)) continue;
      alert.eventIds.push(e.id);
      alert.eventCount += 1;
      alert.evidence.push(e);
      alert.firstSeen = Math.min(alert.firstSeen, e.time);
      alert.lastSeen = Math.max(alert.lastSeen, e.time);
      alert.lastEventId = Math.max(alert.lastEventId, e.id);
      if (!alert.assets.includes(e.assetId)) alert.assets.push(e.assetId);
      if (e.user && !alert.users.includes(e.user) && alert.users.length < 50) alert.users.push(e.user);
    }
    // Only ids still inside the rule's window can be seen again, so the list stays short.
    alert.eventIds = alert.eventIds.slice(-2 * MAX_WINDOW_EVENTS);
    alert.evidence = alert.evidence.sort((a, b) => a.time - b.time || a.id - b.id).slice(-MAX_EVIDENCE);
    alert.measure = Math.max(alert.measure, found.measure);

    return this.#rescore(alert);
  }

  #rescore(alert) {
    const rule = RULES.find((r) => r.id === alert.ruleId);
    const others = new Set();
    if (alert.sourceIp) {
      for (const a of this.alerts.values()) {
        if (a.sourceIp === alert.sourceIp && a.ruleId !== alert.ruleId) others.add(a.ruleId);
      }
    }
    Object.assign(alert, scoreAlert({ rule, measure: alert.measure, relatedRules: others.size }));
    return alert;
  }

  #trimAlerts() {
    if (this.alerts.size <= this.maxAlerts) return;
    // Closed alerts go first, then the oldest.
    const order = [...this.alerts.values()].sort((a, b) => (b.status === "closed") - (a.status === "closed") || a.lastSeen - b.lastSeen);
    for (const a of order.slice(0, this.alerts.size - this.maxAlerts)) {
      this.alerts.delete(a.id);
      const rest = this.byKey.get(a.key).filter((other) => other !== a);
      if (rest.length) this.byKey.set(a.key, rest);
      else this.byKey.delete(a.key);
    }
  }

  getAlert(id) {
    return this.alerts.get(id) ?? null;
  }

  /** Applies one triage step: { status, verdict, note }. */
  triage(id, { status, verdict, note }, by = null) {
    const alert = this.getAlert(id);
    if (!alert) return null;
    const cleanNote = typeof note === "string" ? note.trim().slice(0, 2_000) : "";

    if (status !== undefined && !["open", "investigating", "closed"].includes(status)) {
      throw new TriageError("status must be open, investigating or closed");
    }
    if (status === "closed" && !VERDICTS.includes(verdict)) {
      throw new TriageError(`Closing an alert needs a verdict: ${VERDICTS.join(", ")}`);
    }
    if (status !== "closed" && verdict) throw new TriageError("A verdict can only be set when closing an alert");
    if (status === undefined && !cleanNote) throw new TriageError("Nothing to change");

    const at = this.now();
    if (status !== undefined && status !== alert.status) {
      const action = { open: "Reopened", investigating: "Investigation started", closed: `Closed as ${verdict?.replace("_", " ")}` }[status];
      alert.status = status;
      alert.verdict = status === "closed" ? verdict : null;
      alert.history.push({ at, action, by });
    }
    if (cleanNote) {
      alert.notes.push({ at, text: cleanNote, by });
      alert.history.push({ at, action: "Note added", by });
    }
    return alert;
  }

  listAlerts() {
    return [...this.alerts.values()].sort(
      (a, b) => (a.status === "closed") - (b.status === "closed") || b.score - a.score || b.lastSeen - a.lastSeen,
    );
  }

  /** `since` zooms the trend in to a recent start time, for short live drills. */
  snapshot({ since } = {}) {
    const now = this.now();
    const alerts = this.listAlerts();
    const active = alerts.filter((a) => a.status !== "closed");
    const closed = alerts.filter((a) => a.status === "closed");

    const size = since === undefined ? TREND_BUCKET_MS : Math.max(5_000, Math.ceil((now - since + 1) / TREND_BUCKETS / 5_000) * 5_000);
    const start = since ?? Math.floor(now / size) * size - (TREND_BUCKETS - 1) * size;
    const trend = Array.from({ length: TREND_BUCKETS }, (_, i) => ({ time: start + i * size, count: 0 }));
    for (let i = lowerBound(this.events, start); i < this.events.length; i += 1) {
      const bucket = trend[Math.floor((this.events[i].time - start) / size)];
      if (bucket) bucket.count += 1;
    }

    return {
      generatedAt: now,
      metrics: {
        events: this.events.length,
        active: active.length,
        urgent: active.filter((a) => a.severity === "critical" || a.severity === "high").length,
        closed: closed.length,
        falsePositives: closed.filter((a) => a.verdict === "false_positive").length,
      },
      alerts: alerts.map(({ key, eventIds, ...rest }) => rest),
      trend,
      incidents: this.incidents(),
      approvals: [...this.approvals.values()].filter((a) => a.expiresAt > now).sort((a, b) => a.expiresAt - b.expiresAt),
    };
  }
}
