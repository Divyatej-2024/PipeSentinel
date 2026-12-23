import { useState } from "react";
import { dateTime, origin, sentence, time } from "../format.js";

const FILTERS = [
  ["active", "Waiting", (a) => a.status !== "closed"],
  ["urgent", "Urgent", (a) => a.status !== "closed" && ["critical", "high"].includes(a.severity)],
  ["closed", "Closed", (a) => a.status === "closed"],
];
const PAGE = 50;

export function AlertQueue({ alerts, fresh, selectedId, onSelect }) {
  const [filter, setFilter] = useState("active");
  const [search, setSearch] = useState("");
  const [limit, setLimit] = useState(PAGE);
  const term = search.trim().toLowerCase();
  const test = FILTERS.find(([id]) => id === filter)[2];
  const matching = alerts.filter(
    (a) => test(a) && (!term || [a.name, a.ruleId, a.sourceIp ?? "", ...a.assets, ...a.users].some((v) => v.toLowerCase().includes(term))),
  );
  const today = new Date().toDateString();

  return (
    <section className="queue" aria-labelledby="queue-title">
      <h2 id="queue-title">Alerts</h2>
      <div className="filters" role="group" aria-label="Show">
        {FILTERS.map(([id, name, match]) => (
          <button type="button" key={id} aria-pressed={filter === id} onClick={() => setFilter(id)}>
            {name} {alerts.filter(match).length}
          </button>
        ))}
      </div>
      <label className="search">
        <span>Search by address, asset or account</span>
        <input type="search" value={search} onChange={(e) => setSearch(e.target.value)} />
      </label>
      <ol>
        {matching.slice(0, limit).map((a) => (
          <li key={a.id} className={fresh.has(a.id) ? "fresh" : undefined}>
            <button type="button" className={`row ${a.severity}`} aria-current={a.id === selectedId} onClick={() => onSelect(a.id)}>
              <span className="score">{a.score}</span>
              <span className="row-main">
                <strong>{a.name}</strong>
                <span>{a.sourceIp ? `${origin(a)} to ${a.assets.join(", ")}` : a.assets.join(", ")}</span>
              </span>
              <span className="row-side">
                <span>{new Date(a.lastSeen).toDateString() === today ? time(a.lastSeen) : dateTime(a.lastSeen)}</span>
                <span>{a.verdict ? sentence(a.verdict) : sentence(a.status)}</span>
              </span>
            </button>
          </li>
        ))}
      </ol>
      {!matching.length && <p className="empty">{term ? "No alerts match that search." : "No alerts here."}</p>}
      {matching.length > limit && <button type="button" onClick={() => setLimit(limit + PAGE)}>Show more</button>}
    </section>
  );
}
