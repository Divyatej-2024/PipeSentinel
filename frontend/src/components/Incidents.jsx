import { useState } from "react";
import { canDownload, copyText, downloadText } from "../report-actions.js";
import { dateTime, plural, time } from "../format.js";

const SHOWN = 3;

function Incident({ incident, selectedId, onSelect, onClose, getReport }) {
  const [confirming, setConfirming] = useState(false);
  const [note, setNote] = useState("");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  const waiting = incident.steps.filter((s) => s.status !== "closed").length;

  const run = async (action, done) => {
    setBusy(true);
    try {
      await action();
      setMessage(done);
    } catch (e) {
      setMessage(e.message || "That didn't work. Try again.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <li className={`incident ${incident.severity}`}>
      <h3>{incident.title}</h3>
      <p>
        {plural(incident.steps.length, "linked alert")} from {incident.sourceIp}, {dateTime(incident.firstSeen)} to {time(incident.lastSeen)}.{" "}
        {waiting ? `${waiting} waiting for a decision.` : "All closed."}
      </p>
      <ol className="chain">
        {incident.steps.map((s) => (
          <li key={s.alertId}>
            <button type="button" className={s.severity} aria-current={s.alertId === selectedId} onClick={() => onSelect(s.alertId)}>
              <span>{time(s.time)}</span>
              <strong>{s.name}</strong>
              <span>{s.status === "closed" ? `${s.tactic}, closed` : s.tactic}</span>
            </button>
          </li>
        ))}
      </ol>
      {confirming ? (
        <form
          onSubmit={(e) => {
            e.preventDefault();
            run(async () => {
              await onClose(incident.id, { verdict: "true_positive", ...(note.trim() && { note }) });
              setConfirming(false);
            }, "Incident closed as a real attack");
          }}
        >
          <label className="note">
            <span>What did you find, and what was done about it?</span>
            <textarea rows={2} maxLength={2000} value={note} onChange={(e) => setNote(e.target.value)} />
          </label>
          <div className="actions">
            <button type="submit" className="primary" disabled={busy}>Close {plural(waiting, "alert")} as a real attack</button>
            <button type="button" onClick={() => setConfirming(false)}>Cancel</button>
          </div>
        </form>
      ) : (
        <div className="actions">
          <button type="button" disabled={busy} onClick={() => run(async () => copyText(await getReport(incident.id)), "Incident report copied")}>Copy incident report</button>
          {canDownload && <button type="button" disabled={busy} onClick={() => run(async () => downloadText(await getReport(incident.id), `incident-${incident.id}.md`), "Incident report downloaded")}>Download incident report</button>}
          {waiting > 0 && <button type="button" onClick={() => setConfirming(true)}>Close whole incident</button>}
        </div>
      )}
      <p className="status" role="status">{message}</p>
    </li>
  );
}

export function Incidents({ incidents, ...actions }) {
  const [all, setAll] = useState(false);
  if (!incidents.length) return null;
  return (
    <section className="incidents" aria-labelledby="incidents-title">
      <h2 id="incidents-title">{plural(incidents.length, "incident")}</h2>
      <ul>{(all ? incidents : incidents.slice(0, SHOWN)).map((i) => <Incident key={i.id} incident={i} {...actions} />)}</ul>
      {incidents.length > SHOWN && !all && <button type="button" onClick={() => setAll(true)}>Show {incidents.length - SHOWN} more</button>}
    </section>
  );
}
