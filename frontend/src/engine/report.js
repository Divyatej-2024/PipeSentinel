// Builds Markdown reports, for one alert or for a whole incident.
import { formatMeasure } from "./soc.js";

const when = (ms) => new Date(ms).toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC");
// Log content is attacker controlled, so it only ever appears inside code spans.
const code = (value) => `\`${String(value ?? "none").replace(/[`|\r\n]/g, " ")}\``;
const signed = (entry) => (entry.by ? `, ${code(entry.by)}` : "");
const label = (value) => value.replaceAll("_", " ");

export const buildReport = (alert, rule) => {
  const lines = [
    `# Alert report: ${alert.name}`,
    "",
    `- Alert: ${alert.id} (${alert.ruleId})`,
    `- Severity: ${alert.severity}, score ${alert.score} of 100`,
    `- Status: ${alert.status}${alert.verdict ? `, ${label(alert.verdict)}` : ""}`,
    `- Source: ${code(alert.sourceIp)}`,
    `- Assets: ${alert.assets.map(code).join(", ")}`,
    `- Accounts: ${alert.users.length ? alert.users.map(code).join(", ") : "none recorded"}`,
    `- First seen: ${when(alert.firstSeen)}`,
    `- Last seen: ${when(alert.lastSeen)}`,
    `- MITRE ATT&CK: ${rule.technique.id} ${rule.technique.name} (${rule.technique.tactic})`,
    "",
    "## Why it was raised",
    "",
    `${rule.logic}. Observed: ${formatMeasure(alert)}, ${alert.eventCount} events in total.`,
    "",
    ...alert.reasons.map((r) => `- +${r.points}: ${r.text}`),
    "",
    "## Evidence",
    "",
  ];
  if (alert.eventCount > alert.evidence.length) lines.push(`Latest ${alert.evidence.length} of ${alert.eventCount} events.`, "");
  lines.push("| Time | Event | Source | Asset | Account | Port |", "| --- | --- | --- | --- | --- | --- |");
  for (const e of alert.evidence) {
    lines.push(`| ${when(e.time)} | ${label(e.eventType)} | ${code(e.sourceIp)} | ${code(e.assetId)} | ${code(e.user)} | ${e.port ?? ""} |`);
  }
  lines.push("", "## Analyst notes", "");
  if (alert.notes.length) for (const n of alert.notes) lines.push(`- ${when(n.at)}${signed(n)}: ${n.text.replace(/\s*\n\s*/g, " ")}`);
  else lines.push("No notes yet.");
  lines.push("", "## Recommended response", "", ...rule.response.map((s) => `- [ ] ${s}`));
  lines.push("", "## Possible false positive", "", rule.falsePositives);
  lines.push("", "## Audit trail", "", ...alert.history.map((h) => `- ${when(h.at)}${signed(h)}: ${h.action}`), "");
  return lines.join("\n");
};

export const buildIncidentReport = (incident, alerts, rules) => {
  const ruleFor = (alert) => rules.find((r) => r.id === alert.ruleId);
  const accounts = [...new Set(alerts.flatMap((a) => a.users))];
  const steps = [...new Set(alerts.flatMap((a) => ruleFor(a).response))];
  const waiting = alerts.filter((a) => a.status !== "closed").length;
  const notes = alerts.flatMap((a) => a.notes.map((n) => ({ ...n, alert: a.id }))).sort((a, b) => a.at - b.at);
  // Closing a whole incident puts the same note on every alert, so show it once.
  const seen = new Set();
  const uniqueNotes = notes.filter((n) => !seen.has(n.text) && seen.add(n.text));

  return [
    `# Incident report: ${incident.likelyBreakIn ? "likely break-in" : "linked activity"}`,
    "",
    `- Severity: ${incident.severity}, highest score ${incident.score} of 100`,
    `- Source: ${code(incident.sourceIp)}`,
    `- Assets: ${incident.assets.map(code).join(", ")}`,
    `- Accounts: ${accounts.length ? accounts.slice(0, 20).map(code).join(", ") : "none recorded"}`,
    `- Started: ${when(incident.firstSeen)}`,
    `- Last activity: ${when(incident.lastSeen)}`,
    `- Alerts: ${alerts.length}, ${waiting} still waiting for a decision`,
    "",
    "## What happened",
    "",
    "| Time | Alert | Stage | Detail | ATT&CK | Decision |",
    "| --- | --- | --- | --- | --- | --- |",
    ...alerts.map((a) => {
      const rule = ruleFor(a);
      return `| ${when(a.firstSeen)} | ${a.name} (${a.id}) | ${rule.technique.tactic} | ${formatMeasure(a)} | ${rule.technique.id} | ${a.verdict ? label(a.verdict) : a.status} |`;
    }),
    "",
    "## Why these are linked",
    "",
    "Alerts are linked when they share a source address and are close in time. Alerts with no source are linked by asset. This is a lead to check, not proof that one person did all of it.",
    "",
    "## Analyst notes",
    "",
    ...(uniqueNotes.length ? uniqueNotes.map((n) => `- ${when(n.at)}${signed(n)}: ${n.text.replace(/\s*\n\s*/g, " ")}`) : ["No notes yet."]),
    "",
    "## Recommended response",
    "",
    ...steps.map((s) => `- [ ] ${s}`),
    "",
  ].join("\n");
};
