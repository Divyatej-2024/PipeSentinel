import { useEffect, useState } from "react";
import { plural } from "../format.js";

export function DrillInvite({ level, onStart }) {
  return (
    <section className="drill invite" aria-labelledby="drill-title">
      <div>
        <h2 id="drill-title">Handle a live attack</h2>
        <p>Alerts arrive as it happens. Work out which are real, and close each one. Every drill is different, and gets harder as you improve.</p>
      </div>
      <button type="button" className="primary" onClick={onStart}>Start a level {level} drill</button>
    </section>
  );
}

export function DrillPanel({ drill, onStart, onLeave, onSelect }) {
  const [now, setNow] = useState(Date.now());
  const playing = now < drill.endsAt;
  useEffect(() => {
    if (!playing) return undefined;
    const timer = setInterval(() => setNow(Date.now()), 500);
    return () => clearInterval(timer);
  }, [playing]);

  const { marks } = drill;
  return (
    <section className="drill" aria-labelledby="drill-title">
      <h2 id="drill-title">{marks ? `${marks.correct} of ${marks.total} decisions right` : `Level ${drill.level} drill`}</h2>
      {marks ? (
        <>
          <p>{marks.nextLevel > drill.level ? `Good work. Next up is level ${marks.nextLevel}.` : marks.nextLevel < drill.level ? `Level ${marks.nextLevel} next, to build up again.` : `Staying at level ${marks.nextLevel}. Get 85% right to move up.`}</p>
          <ul className="marks">
            {marks.results.map((m) => (
              <li key={m.alertId} className={m.correct ? "right" : "wrong"}>
                <button type="button" onClick={() => onSelect(m.alertId)}>{m.name}</button>
                <p><b>{m.correct ? "Right" : "Wrong"}: {m.attack ? "real attack" : "harmless"}.</b> {m.why}</p>
              </li>
            ))}
          </ul>
        </>
      ) : (
        <>
          <h3>What you know</h3>
          <ul className="facts-list">{drill.facts.map((f) => <li key={f}>{f}</li>)}</ul>
          <progress max={drill.endsAt - drill.startedAt} value={Math.min(now, drill.endsAt) - drill.startedAt} aria-label="Drill progress" />
          <p>{playing ? "Events are still arriving." : drill.waiting ? `The attack is over. ${plural(drill.waiting, "alert")} left to close.` : "Marking your decisions."}</p>
        </>
      )}
      <div className="actions">
        {marks && <button type="button" className="primary" onClick={onStart}>Start a level {marks.nextLevel} drill</button>}
        <button type="button" onClick={onLeave}>{marks ? "Back to the example" : "Leave this drill"}</button>
      </div>
    </section>
  );
}
