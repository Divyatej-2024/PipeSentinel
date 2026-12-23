import { useState } from "react";
import { dateTime, plural } from "../format.js";

export function ApprovedSources({ approvals, onRevoke }) {
  const [message, setMessage] = useState("");
  return (
    <section className="approved" aria-labelledby="approved-title">
      <h2 id="approved-title">Approved sources</h2>
      {approvals.length ? (
        <ul>
          {approvals.map((a) => (
            <li key={a.id}>
              <div>
                <strong>{a.sourceIp}</strong> for {a.ruleName.toLowerCase()}, until {dateTime(a.expiresAt)}
                <p>{a.reason}. {plural(a.held, "event")} would have raised an alert since.</p>
              </div>
              <button type="button" onClick={() => onRevoke(a.id).then(() => setMessage(`Approval ended for ${a.sourceIp}`), (e) => setMessage(e.message))}>End approval</button>
            </li>
          ))}
        </ul>
      ) : (
        <p className="empty">None. You can approve a known scanner or service from its alert, for up to 90 days.</p>
      )}
      <p className="status" role="status">{message}</p>
    </section>
  );
}
