import { useCallback, useEffect, useRef, useState } from "react";
import { chooseSource } from "./sources/index.js";
import { SignInError } from "./sources/live.js";
import { plural } from "./format.js";
import { AttackTimeline } from "./components/AttackTimeline.jsx";
import { AlertQueue } from "./components/AlertQueue.jsx";
import { Investigation } from "./components/Investigation.jsx";
import { Incidents } from "./components/Incidents.jsx";
import { ApprovedSources } from "./components/ApprovedSources.jsx";
import { LogImport } from "./components/LogImport.jsx";
import { RuleTable } from "./components/RuleTable.jsx";
import { SignIn } from "./components/SignIn.jsx";

const headline = ({ active, urgent }) => {
  if (!active) return "No alerts are waiting";
  const waiting = `${plural(active, "alert")} ${active === 1 ? "is" : "are"} waiting`;
  return urgent ? `${waiting}, ${urgent} urgent` : waiting;
};

export default function App() {
  const [source, setSource] = useState(null);
  const [data, setData] = useState(null);
  const [rules, setRules] = useState([]);
  const [selectedId, setSelectedId] = useState(null);
  const [needsSignIn, setNeedsSignIn] = useState(false);
  const [error, setError] = useState("");
  const investigation = useRef(null);

  const refresh = useCallback(async () => {
    if (!source) return;
    try {
      setData(await source.snapshot());
      setError("");
    } catch (e) {
      if (e instanceof SignInError) setNeedsSignIn(true);
      else setError("Can't reach the PipeSentinel server. What you see may be out of date.");
    }
  }, [source]);

  const connect = useCallback(async () => {
    const [snapshot, ruleList] = await Promise.all([source.snapshot(), source.rules()]);
    setData(snapshot);
    setRules(ruleList);
    setNeedsSignIn(false);
    setError("");
  }, [source]);

  useEffect(() => {
    chooseSource().then(setSource);
  }, []);

  useEffect(() => {
    if (!source) return;
    connect().catch((e) => {
      if (e instanceof SignInError) setNeedsSignIn(true);
      else setError("Can't reach the PipeSentinel server. Check that it is running, then try again.");
    });
  }, [source, connect]);

  const ready = Boolean(data) && !needsSignIn;
  useEffect(() => (ready ? source.subscribe(refresh) : undefined), [ready, source, refresh]);

  if (needsSignIn) {
    return (
      <SignIn
        onSubmit={async (token) => {
          source.signIn(token);
          await connect();
        }}
      />
    );
  }

  const retry = error && (
    <p className="notice" role="alert">
      {error} <button type="button" onClick={() => connect().catch(() => {})}>Try again</button>
    </p>
  );
  if (!data) return <main className="page">{retry || <p role="status">Loading alerts</p>}</main>;

  const selected = data.alerts.find((a) => a.id === selectedId) ?? data.alerts[0] ?? null;
  const select = (id) => {
    setSelectedId(id);
    // On a narrow screen the investigation sits below the list, so bring it into view.
    if (window.matchMedia("(max-width: 899px)").matches) investigation.current?.scrollIntoView({ block: "start" });
  };
  const act = (action) => async (id, change) => {
    await action(id, change);
    await refresh();
  };
  // Closing an alert moves it down the list, so keep it selected.
  const actOnAlert = (action) => (id, change) => {
    setSelectedId(id);
    return act(action)(id, change);
  };

  return (
    <>
      <header className="bar">
        <strong>PipeSentinel</strong>
        {source.kind === "demo" ? (
          <span>
            Demo with made-up data{" "}
            <button type="button" onClick={() => { setSelectedId(null); source.reset(); }}>Start again</button>
          </span>
        ) : (
          <span>Connected to server</span>
        )}
      </header>
      <main className="page">
        {retry}
        <div className="summary">
          <h1>{headline(data.metrics)}</h1>
          <p>
            {plural(data.metrics.events, "event")} checked. {plural(data.metrics.closed, "alert")} closed
            {data.metrics.closed > 0 && `, ${plural(data.metrics.falsePositives, "false positive")}`}.
          </p>
        </div>
        <AttackTimeline data={data} selectedId={selected?.id} onSelect={select} />
        <Incidents incidents={data.incidents} selectedId={selected?.id} onSelect={select} onClose={act(source.closeIncident)} getReport={source.incidentReport} />
        <div className="workspace">
          <AlertQueue alerts={data.alerts} selectedId={selected?.id} onSelect={select} />
          <div ref={investigation} className="investigation-slot">
            {selected ? (
              <Investigation key={selected.id} alert={selected} rule={rules.find((r) => r.id === selected.ruleId)} related={data.alerts.filter((a) => a.id !== selected.id && a.assets.some((x) => selected.assets.includes(x)))} onTriage={actOnAlert(source.triage)} onApprove={actOnAlert(source.approve)} onSelect={select} getReport={source.report} />
            ) : (
              <p className="empty">Nothing to investigate. Import a log below to check it against the rules.</p>
            )}
          </div>
        </div>
        <LogImport onImport={source.importLog} onDone={async (result) => { await refresh(); if (result.alertIds.length) setSelectedId(result.alertIds[0]); }} local={source.kind === "demo"} />
        <ApprovedSources approvals={data.approvals} onRevoke={act(source.revoke)} />
        <RuleTable rules={rules} alerts={data.alerts} />
      </main>
    </>
  );
}
