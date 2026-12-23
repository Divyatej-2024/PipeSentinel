import { origin, plural, time as minutes, timeSeconds } from "../format.js";

const MAX_LANES = 6;
const RANK = { critical: 3, high: 2, medium: 1, low: 0 };

// One lane per source, so the order of an attack reads from left to right.
export function AttackTimeline({ data, selectedId, onSelect }) {
  const start = data.trend[0].time;
  // A drill covers a few minutes, so its labels need seconds.
  const time = data.drill ? timeSeconds : minutes;
  // The axis ends where the last event bar ends, so bars and alerts line up.
  const end = data.trend.at(-1).time + (data.trend[1].time - start);
  const position = (ms) => (100 * (Math.min(end, Math.max(start, ms)) - start)) / (end - start);

  const lanes = new Map();
  for (const alert of data.alerts) {
    if (alert.lastSeen < start) continue;
    const name = origin(alert);
    if (!lanes.has(name)) lanes.set(name, []);
    lanes.get(name).push(alert);
  }
  const order = [...lanes.entries()]
    .map(([name, alerts]) => ({ name, alerts: alerts.sort((a, b) => a.firstSeen - b.firstSeen), rank: Math.max(...alerts.map((a) => RANK[a.severity])) }))
    .sort((a, b) => b.rank - a.rank || a.alerts[0].firstSeen - b.alerts[0].firstSeen);
  const shown = order.slice(0, MAX_LANES);
  const peak = Math.max(1, ...data.trend.map((b) => b.count));
  const ticks = [0, 0.25, 0.5, 0.75, 1].map((f) => start + f * (end - start));

  return (
    <section className="timeline" aria-labelledby="timeline-title">
      <h2 id="timeline-title">{data.drill ? "This drill, by source" : "Last two hours, by source"}</h2>
      <div className="lanes">
        {shown.map(({ name, alerts }) => (
          <div className="lane" key={name}>
            <span className="lane-name">{name}</span>
            <div className="track">
              {alerts.map((a, i) => {
                const left = position(a.firstSeen);
                // Alerts that overlap in time share the lane, one above the other.
                const below = i > 0 && a.firstSeen <= alerts[i - 1].lastSeen;
                const above = i + 1 < alerts.length && alerts[i + 1].firstSeen <= a.lastSeen;
                return (
                  <button
                    type="button"
                    key={a.id}
                    className={`mark ${a.severity} ${a.status === "closed" ? "closed" : ""} ${below ? "below" : above ? "above" : ""}`}
                    style={{ left: `min(${left}%, calc(100% - 14px))`, width: `max(14px, ${position(a.lastSeen) - left}%)` }}
                    aria-pressed={a.id === selectedId}
                    aria-label={`${a.name}, ${a.severity}, ${time(a.firstSeen)} to ${time(a.lastSeen)}`}
                    title={`${a.name}, ${time(a.firstSeen)}`}
                    onClick={() => onSelect(a.id)}
                  />
                );
              })}
            </div>
          </div>
        ))}
        {!shown.length && <p className="empty">{data.drill ? "No alerts yet." : "No alerts in the last two hours."}</p>}
        <div className="lane">
          <span className="lane-name">All events</span>
          <div className="volume" role="img" aria-label={`Events over time, peaking at ${peak}`}>
            {data.trend.map((b) => <i key={b.time} style={{ height: `${(100 * b.count) / peak}%` }} title={`${time(b.time)}: ${plural(b.count, "event")}`} />)}
          </div>
        </div>
        <div className="lane" aria-hidden="true">
          <span className="lane-name" />
          <div className="axis">{ticks.map((t) => <span key={t}>{time(t)}</span>)}</div>
        </div>
      </div>
      {order.length > MAX_LANES && <p className="hint">{plural(order.length - MAX_LANES, "more source")} in the alert list below.</p>}
    </section>
  );
}
