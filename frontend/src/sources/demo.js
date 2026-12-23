// Runs the whole console in the browser on made-up data. Nothing is sent anywhere.
import { deviceStorage } from "../saved.js";
import { Soc, RULES, describeRules, parseLog, buildReport, buildIncidentReport, buildScenario, backgroundEvent, createDrill, markDrill, MAX_LEVEL } from "../engine/index.js";

const TICK_MS = 8_000;
const DRILL_TICK_MS = 400;
const LEVEL_KEY = "pipesentinel.drill-level";

const savedLevel = () => {
  const level = Number(deviceStorage.get(LEVEL_KEY));
  return Number.isInteger(level) && level >= 1 && level <= MAX_LEVEL ? level : 1;
};

export const createDemoSource = () => {
  const listeners = new Set();
  const notify = () => listeners.forEach((fn) => fn());
  let soc;
  let ticks = 0;
  let drill = null; // the running drill, with how far it has played
  let drillTimer;

  const reset = () => {
    clearInterval(drillTimer);
    drill = null;
    soc = new Soc();
    soc.ingest(buildScenario(Date.now()));
  };
  reset();

  const playDue = () => {
    const now = Date.now();
    const due = [];
    while (drill.played < drill.steps.length && drill.startedAt + drill.steps[drill.played].delay <= now) {
      const { delay, event } = drill.steps[drill.played];
      due.push({ ...event, occurredAt: drill.startedAt + delay });
      drill.played += 1;
    }
    if (due.length) soc.ingest(due);
    if (drill.played === drill.steps.length) clearInterval(drillTimer);
    if (due.length) notify();
  };
  const startDrill = () => {
    clearInterval(drillTimer);
    soc = new Soc();
    const plan = createDrill({ seed: Math.floor(Math.random() * 2 ** 32), level: savedLevel() });
    drill = { ...plan, startedAt: Date.now(), played: 0, marks: null };
    drillTimer = setInterval(playDue, DRILL_TICK_MS);
    notify();
  };
  const drillView = (alerts) => {
    const waiting = alerts.filter((a) => a.status !== "closed").length;
    if (!drill.marks && drill.played === drill.steps.length && !waiting) {
      drill.marks = markDrill(drill, alerts);
      deviceStorage.set(LEVEL_KEY, String(drill.marks.nextLevel));
    }
    const { seed, level, facts, startedAt, durationMs, marks } = drill;
    return { seed, level, facts, startedAt, endsAt: startedAt + durationMs, waiting, marks };
  };

  return {
    kind: "demo",
    session: async () => ({ user: null }),
    async snapshot() {
      if (!drill) return { ...soc.snapshot(), drill: null, level: savedLevel() };
      const view = soc.snapshot({ since: drill.startedAt });
      return { ...view, drill: drillView(view.alerts), level: savedLevel() };
    },
    startDrill: async () => startDrill(),
    rules: async () => describeRules(),
    async triage(id, change) {
      soc.triage(id, change, "You");
      notify();
    },
    async approve(id, terms) {
      soc.approve(id, terms, "You");
      notify();
    },
    async revoke(id) {
      soc.revoke(id);
      notify();
    },
    async closeIncident(id, change) {
      soc.closeIncident(id, change, "You");
      notify();
    },
    async incidentReport(id) {
      const incident = soc.getIncident(id);
      return buildIncidentReport(incident, incident.steps.map((s) => soc.getAlert(s.alertId)), RULES);
    },
    async importLog(content) {
      const parsed = parseLog(content);
      const result = soc.ingest(parsed.events);
      notify();
      return {
        lines: parsed.lines,
        ignored: parsed.ignored,
        accepted: result.events.length,
        rejected: result.rejected.length,
        alertIds: result.alerts.map((a) => a.id),
      };
    },
    async report(id) {
      const alert = soc.getAlert(id);
      return buildReport(alert, RULES.find((r) => r.id === alert.ruleId));
    },
    async reset() {
      reset();
      notify();
    },
    subscribe(fn) {
      listeners.add(fn);
      const timer = setInterval(() => {
        if (drill) return;
        soc.ingest([backgroundEvent((ticks += 1), Date.now())]);
        fn();
      }, TICK_MS);
      return () => {
        clearInterval(timer);
        listeners.delete(fn);
      };
    },
  };
};
