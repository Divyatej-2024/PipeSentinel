import { useState } from "react";
import { formatMeasure } from "../engine/soc.js";
import { canDownload, copyText, downloadText } from "../report-actions.js";
import { ApproveForm } from "./ApproveForm.jsx";
import { dateTime, plural, sentence, timeSeconds, words } from "../format.js";

const VERDICTS = [
  ["true_positive", "Real attack"],
  ["false_positive", "False positive"],
  ["benign", "Expected activity"],
];

export function Investigation({ alert, next, rule, related, onTriage, onApprove, onSelect, getReport }) {
  const [note, setNote] = useState("");
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);

  const run = async (action, done) => {
    setBusy(true);
    setMessage("");
    try {
      await action();
      setMessage(done);
    } catch (e) {
      setMessage(e.message || "That didn't work. Try again.");
    } finally {
      setBusy(false);
    }
  };
  const change = (update, done) =>
    run(async () => {
      await onTriage(alert.id, { ...update, ...(note.trim() && { note }) });
      setNote("");
    }, done);

  const copyReport = () => run(async () => copyText(await getReport(alert.id)), "Report copied");
  const downloadReport = () => run(async () => downloadText(await getReport(alert.id), `alert-${alert.id}.md`), "Report downloaded");

  return (
    <article className="investigation" aria-labelledby="case-title">
      <header className={alert.severity}>
        <h2 id="case-title">{alert.name}</h2>
        <p>
          {sentence(alert.severity)}, score {alert.score} of 100. {alert.verdict ? `Closed: ${words(alert.verdict)}` : sentence(alert.status)}.
        </p>
      </header>

      <dl className="facts">
        <div><dt>Source</dt><dd>{alert.sourceIp ?? "Not recorded"}</dd></div>
        <div><dt>{alert.assets.length === 1 ? "Asset" : "Assets"}</dt><dd>{alert.assets.join(", ")}</dd></div>
        <div><dt>{alert.users.length === 1 ? "Account" : "Accounts"}</dt><dd>{alert.users.join(", ") || "None"}</dd></div>
        <div><dt>Seen</dt><dd>{dateTime(alert.firstSeen)} to {dateTime(alert.lastSeen)}</dd></div>
      </dl>

      {rule && (
        <>
          <h3>Why it was raised</h3>
          <p>{rule.logic}. This one had {formatMeasure(alert)}.</p>
          <ul className="reasons">
            {alert.reasons.map((r) => <li key={r.text}><b>+{r.points}</b> {r.text}</li>)}
          </ul>
          <p>
            MITRE ATT&amp;CK:{" "}
            <a href={`https://attack.mitre.org/techniques/${rule.technique.id.replace(".", "/")}/`} target="_blank" rel="noreferrer">
              {rule.technique.id} {rule.technique.name}
            </a>
            , {rule.technique.tactic}
          </p>
          <h3>What to check</h3>
          <ol className="steps">{rule.response.map((s) => <li key={s}>{s}</li>)}</ol>
          <p><b>Could be harmless if:</b> {rule.falsePositives}</p>
        </>
      )}

      {related.length > 0 && (
        <>
          <h3>Also on {alert.assets.length === 1 ? alert.assets[0] : "these assets"}</h3>
          <ul className="related">
            {related.slice(0, 6).map((a) => (
              <li key={a.id}><button type="button" onClick={() => onSelect(a.id)}>{a.name}</button> {timeSeconds(a.firstSeen)}</li>
            ))}
          </ul>
        </>
      )}

      <h3>Evidence</h3>
      <p>{alert.eventCount > alert.evidence.length ? `Latest ${alert.evidence.length} of ${plural(alert.eventCount, "event")}` : plural(alert.eventCount, "event")}</p>
      <div className="evidence" tabIndex={0} role="region" aria-label="Evidence">
        <table>
          <thead><tr><th>Time</th><th>Event</th><th>Asset</th><th>Account</th><th>Port</th></tr></thead>
          <tbody>
            {alert.evidence.map((e) => (
              <tr key={e.id}>
                <td>{timeSeconds(e.time)}</td><td>{sentence(e.eventType)}{e.detail && `: ${e.detail}`}</td><td>{e.assetId}</td><td>{e.user}</td><td>{e.port}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <h3>Your decision</h3>
      <label className="note">
        <span>Note (saved with your next action)</span>
        <textarea id="triage-note" rows={3} maxLength={2000} value={note} onChange={(e) => setNote(e.target.value)} />
      </label>
      <div className="actions">
        {alert.status === "open" && <button type="button" className="primary" disabled={busy} onClick={() => change({ status: "investigating" }, "Investigation started")}>Start investigating</button>}
        {alert.status === "closed" ? (
          <button type="button" disabled={busy} onClick={() => change({ status: "open" }, "Alert reopened")}>Reopen</button>
        ) : (
          VERDICTS.map(([verdict, name]) => (
            <button type="button" key={verdict} disabled={busy} onClick={() => change({ status: "closed", verdict }, `Closed as ${name.toLowerCase()}`)}>Close: {name.toLowerCase()}</button>
          ))
        )}
        <button type="button" disabled={busy || !note.trim()} onClick={() => change({}, "Note saved")}>Save note only</button>
      </div>
      <p className="status" role="status">{message}</p>
      {alert.status === "closed" && next && <button type="button" className="primary" onClick={() => onSelect(next.id)}>Next alert: {next.name.toLowerCase()}</button>}

      {rule?.canApprove && alert.sourceIp && alert.status !== "closed" && (
        <ApproveForm alert={alert} rule={rule} busy={busy} onApprove={(terms) => run(() => onApprove(alert.id, terms), "Source approved and alert closed")} />
      )}

      {alert.notes.length > 0 && (
        <ul className="notes">{alert.notes.map((n, i) => <li key={i}><time>{dateTime(n.at)}{n.by && `, ${n.by}`}</time> {n.text}</li>)}</ul>
      )}
      <details>
        <summary>History</summary>
        <ul className="notes">{alert.history.map((h, i) => <li key={i}><time>{dateTime(h.at)}{h.by && `, ${h.by}`}</time> {h.action}</li>)}</ul>
      </details>
      <div className="actions">
        <button type="button" disabled={busy} onClick={copyReport}>Copy alert report</button>
        {canDownload && <button type="button" disabled={busy} onClick={downloadReport}>Download alert report</button>}
      </div>
    </article>
  );
}
