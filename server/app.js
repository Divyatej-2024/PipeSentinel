const path = require("node:path");
const express = require("express");
const cors = require("cors");
const { TriageError, describeRules } = require("../frontend/src/engine/index.js");
const { requireApiKey, requireAnalyst, securityHeaders, rateLimiter } = require("./security");
const { logger } = require("./logger");

const DIST = path.join(__dirname, "../frontend/dist");
const MAX_BATCH = 1_000;

const buildApp = ({ config, service }) => {
  const app = express();
  app.disable("x-powered-by");
  app.set("trust proxy", config.trustProxy);
  app.use(securityHeaders);
  if (config.corsOrigin) app.use(cors({ origin: config.corsOrigin }));

  app.get("/health", async (req, res) => {
    try {
      await service.check();
      res.json({ status: "ok" });
    } catch {
      res.status(503).json({ status: "storage unavailable" });
    }
  });

  const api = express.Router();
  api.use(rateLimiter({ max: config.rateLimitMax, windowMs: config.rateLimitWindowMs }));

  // Sensors send one event, or up to 1,000 as { "events": [...] }.
  api.post("/ingest", requireApiKey(config.ingestionApiKey), express.json({ limit: "1mb" }), async (req, res) => {
    const batch = Array.isArray(req.body?.events) ? req.body.events : null;
    if (batch && (!batch.length || batch.length > MAX_BATCH)) {
      return res.status(400).json({ error: `events must contain 1 to ${MAX_BATCH} items` });
    }
    const result = await service.ingest(batch ?? [req.body]);
    const summary = { accepted: result.events.length, alertIds: result.alerts.map((a) => a.id), rejected: result.rejected };
    if (!result.events.length) return res.status(400).json({ error: result.rejected[0].reason, ...summary });
    return res.status(201).json(summary);
  });

  api.use(requireAnalyst(config.analystToken));
  api.get("/snapshot", (req, res) => res.json(service.snapshot()));
  api.get("/rules", (req, res) => res.json(describeRules()));

  api.post("/logs", express.text({ type: "text/plain", limit: "8mb" }), async (req, res) => {
    if (typeof req.body !== "string" || !req.body.trim()) return res.status(400).json({ error: "Send the log as text/plain" });
    try {
      return res.json(await service.importLog(req.body));
    } catch (error) {
      if (/^Log has/.test(error.message)) return res.status(413).json({ error: error.message });
      throw error;
    }
  });

  api.param("id", (req, res, next, id) => {
    req.alertId = /^\d{1,15}$/.test(id) ? Number(id) : -1;
    return service.getAlert(req.alertId) ? next() : res.status(404).json({ error: "Alert not found" });
  });
  api.get("/alerts/:id", (req, res) => {
    const { key, eventIds, ...alert } = service.getAlert(req.alertId);
    res.json(alert);
  });
  api.patch("/alerts/:id", express.json({ limit: "16kb" }), async (req, res) => {
    const { status, verdict, note } = req.body ?? {};
    const { key, eventIds, ...alert } = await service.triage(req.alertId, { status, verdict, note });
    res.json(alert);
  });
  api.get("/alerts/:id/report", (req, res) => {
    res.type("text/markdown").attachment(`alert-${req.alertId}.md`).send(service.report(req.alertId));
  });
  api.post("/alerts/:id/approve", express.json({ limit: "16kb" }), async (req, res) => {
    const { reason, days } = req.body ?? {};
    res.status(201).json(await service.approve(req.alertId, { reason, days }));
  });
  api.delete("/approvals/:approval", async (req, res) => {
    const revoked = await service.revoke(req.params.approval);
    return revoked ? res.json(revoked) : res.status(404).json({ error: "Approval not found" });
  });

  api.param("incident", (req, res, next, id) => {
    req.incidentId = /^\d{1,15}$/.test(id) ? Number(id) : -1;
    next();
  });
  api.post("/incidents/:incident/close", express.json({ limit: "16kb" }), async (req, res) => {
    const { verdict, note } = req.body ?? {};
    const result = await service.closeIncident(req.incidentId, { verdict, note });
    return result ? res.json(result) : res.status(404).json({ error: "Incident not found" });
  });
  api.get("/incidents/:incident/report", (req, res) => {
    const report = service.incidentReport(req.incidentId);
    if (!report) return res.status(404).json({ error: "Incident not found" });
    return res.type("text/markdown").attachment(`incident-${req.incidentId}.md`).send(report);
  });
  api.use((req, res) => res.status(404).json({ error: "Not found" }));

  app.use("/api", api);
  app.use(express.static(DIST));
  app.use((req, res) => res.status(404).json({ error: "Not found" }));

  // Express recognises an error handler by its four arguments.
  app.use((error, req, res, next) => {
    if (error instanceof TriageError) return res.status(400).json({ error: error.message });
    if (error.status >= 400 && error.status < 500) return res.status(error.status).json({ error: "The request could not be read" });
    logger.error("Request failed", { path: req.path, reason: error.message });
    return res.status(500).json({ error: "Something went wrong on the server" });
  });
  return app;
};

module.exports = { buildApp };
