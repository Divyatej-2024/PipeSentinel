export function RuleTable({ rules, alerts }) {
  return (
    <section className="rules" aria-labelledby="rules-title">
      <h2 id="rules-title">Detection rules</h2>
      <ul>
        {rules.map((r) => (
          <li key={r.id}>
            <div><strong>{r.name}</strong><span>{r.id}, {r.severity}</span></div>
            <p>{r.logic}.</p>
            <div><span>{r.technique.id} {r.technique.name}</span><span>{alerts.filter((a) => a.ruleId === r.id).length} raised</span></div>
          </li>
        ))}
      </ul>
    </section>
  );
}
