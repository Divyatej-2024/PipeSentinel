// Joins the monitoring core to storage and tells listeners when something changed.
const { EventEmitter } = require("node:events");
const { Soc, RULES, parseLog, buildReport, buildScenario, backgroundEvent } = require("../frontend/src/engine/index.js");
const { logger } = require("./logger");

const DEMO_INTERVAL_MS = 8_000;

const createService = async ({ storage, now = () => Date.now() }) => {
  const soc = new Soc({ now });
  const saved = await storage.load({ maxEvents: soc.maxEvents, maxAlerts: soc.maxAlerts });
  soc.restore(saved);
  const changes = new EventEmitter();
  let demoTimer;

  // Writes run one at a time so an older alert can never overwrite a newer one.
  let queue = Promise.resolve();
  const persist = (batch) => {
    const copy = structuredClone(batch);
    const result = queue.then(() => storage.save(copy));
    queue = result.catch(() => {});
    return result;
  };

  const ingest = async (inputs) => {
    const result = soc.ingest(inputs);
    if (result.events.length) {
      await persist({ events: result.events, alerts: result.alerts });
      changes.emit("change");
    }
    return result;
  };

  const service = {
    changes,
    ingest,
    snapshot: () => soc.snapshot(),
    getAlert: (id) => soc.getAlert(id),

    async importLog(content) {
      const parsed = parseLog(content, now());
      const result = await ingest(parsed.events);
      return {
        lines: parsed.lines,
        ignored: parsed.ignored,
        accepted: result.events.length,
        rejected: result.rejected.length,
        alertIds: result.alerts.map((a) => a.id),
      };
    },

    async triage(id, change) {
      const alert = soc.triage(id, change);
      if (!alert) return null;
      await persist({ alerts: [alert] });
      changes.emit("change");
      return alert;
    },

    report(id) {
      const alert = soc.getAlert(id);
      return alert && buildReport(alert, RULES.find((r) => r.id === alert.ruleId));
    },

    async startDemo() {
      if (!soc.events.length) await ingest(buildScenario(now()));
      let i = 0;
      demoTimer = setInterval(() => {
        ingest([backgroundEvent((i += 1), now())]).catch((error) => logger.error("Demo event failed", { reason: error.message }));
      }, DEMO_INTERVAL_MS);
      demoTimer.unref();
    },
    stopDemo: () => clearInterval(demoTimer),

    check: () => storage.check(),
    async close() {
      await queue;
      await storage.close();
    },
  };
  return service;
};

module.exports = { createService };
