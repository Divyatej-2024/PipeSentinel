import { useState } from "react";

export function ApproveForm({ alert, rule, busy, onApprove }) {
  const [reason, setReason] = useState("");
  const [days, setDays] = useState("30");
  return (
    <details>
      <summary>This source is known and safe</summary>
      <form
        className="approve"
        onSubmit={(e) => {
          e.preventDefault();
          onApprove({ reason, days: Number(days) });
        }}
      >
        <p>Closes this alert and stops the {rule.name.toLowerCase()} rule for {alert.sourceIp} only. Every other rule still applies.</p>
        <label><span>Reason</span><input required minLength={5} maxLength={500} value={reason} onChange={(e) => setReason(e.target.value)} /></label>
        <label>
          <span>For</span>
          <select value={days} onChange={(e) => setDays(e.target.value)}>
            <option value="1">1 day</option><option value="7">7 days</option><option value="30">30 days</option><option value="90">90 days</option>
          </select>
        </label>
        <button type="submit" disabled={busy}>Approve source</button>
      </form>
    </details>
  );
}
