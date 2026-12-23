// Builds a Markdown incident report from one alert.
import { formatMeasure } from "./soc.js";

const when = (ms) => new Date(ms).toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC");
// Log content is attacker controlled, so it only ever appears inside code spans.
const code = (value) => `\`${String(value ?? "none").replace(/[`|\r\n]/g, " ")}\``;
const label = (value) => value.replaceAll("_", " ");

export const buildReport = (alert, rule) => {
  const lines = [
    `# Incident report: ${alert.name}`,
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
  if (alert.notes.length) for (const n of alert.notes) lines.push(`- ${when(n.at)}: ${n.text.replace(/\s*\n\s*/g, " ")}`);
  else lines.push("No notes yet.");
  lines.push("", "## Recommended response", "", ...rule.response.map((s) => `- [ ] ${s}`));
  lines.push("", "## Possible false positive", "", rule.falsePositives);
  lines.push("", "## Audit trail", "", ...alert.history.map((h) => `- ${when(h.at)}: ${h.action}`), "");
  return lines.join("\n");
};
