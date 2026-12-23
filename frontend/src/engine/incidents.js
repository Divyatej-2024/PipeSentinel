// Links related alerts into one incident. Incidents are worked out from the alerts
// each time, so they can never disagree with them.
//
// Two alerts are linked when they share a source address and are close in time.
// Alerts with no source (a new account, a cleared log) join the most recent
// activity on the same asset. Different sources are never merged: two strangers
// probing one server are not evidence of one attack.
import { RULES } from "./rules.js";

const SOURCE_GAP_MS = 2 * 60 * 60_000;
const ASSET_GAP_MS = 60 * 60_000;
const RANK = { low: 0, medium: 1, high: 2, critical: 3 };
const rules = new Map(RULES.map((r) => [r.id, r]));

export const buildIncidents = (alerts) => {
  const relevant = alerts
    .filter((a) => a.verdict !== "false_positive" && a.verdict !== "benign")
    .sort((a, b) => a.firstSeen - b.firstSeen || a.id - b.id);

  const groups = [];
  const latestBySource = new Map();
  const add = (group, alert) => {
    group.alerts.push(alert);
    group.lastSeen = Math.max(group.lastSeen, alert.lastSeen);
    for (const asset of alert.assets) group.assets.add(asset);
  };

  for (const alert of relevant.filter((a) => a.sourceIp)) {
    let group = latestBySource.get(alert.sourceIp);
    if (!group || alert.firstSeen - group.lastSeen > SOURCE_GAP_MS) {
      group = { sourceIp: alert.sourceIp, alerts: [], assets: new Set(), lastSeen: 0 };
      groups.push(group);
      latestBySource.set(alert.sourceIp, group);
    }
    add(group, alert);
  }

  const byAsset = new Map();
  for (const group of groups) {
    for (const asset of group.assets) byAsset.set(asset, [...(byAsset.get(asset) ?? []), group]);
  }
  for (const alert of relevant.filter((a) => !a.sourceIp)) {
    let best = null;
    let bestTime = -Infinity;
    for (const group of byAsset.get(alert.assets[0]) ?? []) {
      // The latest thing this source did on the asset before the alert.
      for (const other of group.alerts) {
        if (!other.sourceIp || !other.assets.includes(alert.assets[0]) || other.firstSeen > alert.firstSeen) continue;
        const seen = Math.min(other.lastSeen, alert.firstSeen);
        if (alert.firstSeen - seen <= ASSET_GAP_MS && seen > bestTime) {
          best = group;
          bestTime = seen;
        }
      }
    }
    if (best) add(best, alert);
  }

  return groups
    .filter((g) => g.alerts.length > 1)
    .map((g) => {
      const members = g.alerts.sort((a, b) => a.firstSeen - b.firstSeen || a.id - b.id);
      const entry = members.find((a) => a.ruleId === "PS-003");
      const worst = members.reduce((max, a) => (RANK[a.severity] > RANK[max.severity] ? a : max));
      return {
        id: Math.min(...members.map((a) => a.id)),
        title: entry ? `Likely break-in on ${entry.assets.join(", ")}` : `Linked activity from ${g.sourceIp}`,
        likelyBreakIn: Boolean(entry),
        severity: worst.severity,
        score: Math.max(...members.map((a) => a.score)),
        sourceIp: g.sourceIp,
        assets: [...g.assets],
        firstSeen: members[0].firstSeen,
        lastSeen: g.lastSeen,
        closed: members.every((a) => a.status === "closed"),
        steps: members.map((a) => ({
          alertId: a.id,
          name: a.name,
          severity: a.severity,
          status: a.status,
          tactic: rules.get(a.ruleId).technique.tactic,
          time: a.firstSeen,
        })),
      };
    })
    .sort((a, b) => a.closed - b.closed || RANK[b.severity] - RANK[a.severity] || b.score - a.score || b.lastSeen - a.lastSeen);
};
