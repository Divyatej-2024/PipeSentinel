// Runs the whole console in the browser on made-up data. Nothing is sent anywhere.
import { Soc, RULES, describeRules, parseLog, buildReport, buildIncidentReport, buildScenario, backgroundEvent } from "../engine/index.js";

const TICK_MS = 8_000;

export const createDemoSource = () => {
  const listeners = new Set();
  const notify = () => listeners.forEach((fn) => fn());
  let soc;
  let ticks = 0;

  const reset = () => {
    soc = new Soc();
    soc.ingest(buildScenario(Date.now()));
  };
  reset();

  return {
    kind: "demo",
    snapshot: async () => soc.snapshot(),
    rules: async () => describeRules(),
    async triage(id, change) {
      soc.triage(id, change);
      notify();
    },
    async approve(id, terms) {
      soc.approve(id, terms);
      notify();
    },
    async revoke(id) {
      soc.revoke(id);
      notify();
    },
    async closeIncident(id, change) {
      soc.closeIncident(id, change);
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
