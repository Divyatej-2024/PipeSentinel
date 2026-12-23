// Every score comes with the reasons behind it, so an analyst can challenge it.

const BASE = { low: 25, medium: 45, high: 65, critical: 85 };

export const scoreAlert = ({ rule, measure, relatedRules }) => {
  const reasons = [{ points: BASE[rule.severity], text: `${rule.severity} severity rule` }];

  if (rule.threshold > 1 && measure > rule.threshold) {
    const points = Math.min(10, Math.round(5 * Math.log2(measure / rule.threshold)));
    if (points) reasons.push({ points, text: `${measure} seen against a threshold of ${rule.threshold}` });
  }
  if (relatedRules > 0) {
    const plural = relatedRules === 1 ? "rule" : "rules";
    reasons.push({ points: 5, text: `the same source also set off ${relatedRules} other ${plural}` });
  }
  return { score: Math.min(100, reasons.reduce((sum, r) => sum + r.points, 0)), reasons };
};
