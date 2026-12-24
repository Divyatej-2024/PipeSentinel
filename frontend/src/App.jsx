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
import { DrillInvite, DrillPanel } from "./components/Drill.jsx";
import { Team } from "./components/Team.jsx";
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
  const [user, setUser] = useState(null);
  const [arrival, setArrival] = useState("");
  const known = useRef({ run: null, ids: new Set() });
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
    const [snapshot, ruleList, session] = await Promise.all([source.snapshot(), source.rules(), source.session()]);
    setUser(session.user);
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

  // Alerts that were not there last time are announced and highlighted once.
  const run = data?.drill?.seed ?? "main";
  const [fresh, setFresh] = useState(new Set());
  useEffect(() => {
    if (!data) return;
    const first = known.current.run === null || (known.current.run !== run && run === "main");
    if (known.current.run !== run) known.current = { run, ids: new Set() };
    const added = data.alerts.filter((a) => !known.current.ids.has(a.id));
    added.forEach((a) => known.current.ids.add(a.id));
    if (first || !added.length) return;
    setFresh(new Set(added.map((a) => a.id)));
    setArrival(added.length === 1 ? `New alert: ${added[0].name}` : `${added.length} new alerts`);
  }, [data, run]);
  // Hold on to the alert being read, so new arrivals never swap it out.
  useEffect(() => {
    if (data?.alerts.length && !data.alerts.some((a) => a.id === selectedId)) setSelectedId(data.alerts[0].id);
  }, [data, selectedId]);

  if (needsSignIn) {
    return (
      <SignIn source={source} onDone={connect} />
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

  const { drill } = data;
  const switchTo = (action) => async () => {
    setSelectedId(null);
    setArrival("");
    await action();
    await refresh();
    window.scrollTo(0, 0);
  };
  const nextWaiting = data.alerts.find((a) => a.status !== "closed" && a.id !== selected?.id);

  return (
    <>
      <header className="bar">
        <strong>PipeSentinel</strong>
        {source.kind === "demo" ? (
          <span>
            {drill ? "Live drill, made-up data" : <>Demo with made-up data <button type="button" onClick={switchTo(source.reset)}>Start again</button></>}
          </span>
        ) : (
          <span>
            {user?.name ?? "Connected to server"}
            {user && user.username !== "local" && <> <button type="button" onClick={async () => { await source.signOut(); setData(null); setNeedsSignIn(true); }}>Sign out</button></>}
          </span>
        )}
      </header>
      <main className="page">
        {retry}
        {drill && <DrillPanel key={drill.seed} drill={drill} onStart={switchTo(source.startDrill)} onLeave={switchTo(source.reset)} onSelect={select} />}
        <div className="summary">
          <h1>{headline(data.metrics)}</h1>
          <p>
            {plural(data.metrics.events, "event")} checked. {plural(data.metrics.closed, "alert")} closed
            {data.metrics.closed > 0 && `, ${plural(data.metrics.falsePositives, "false positive")}`}.
          </p>
        </div>
        <p className="arrival" role="status" key={arrival + data.alerts.length}>{arrival}</p>
        {source.kind === "demo" && !drill && <DrillInvite level={data.level} onStart={switchTo(source.startDrill)} />}
        <AttackTimeline data={data} selectedId={selected?.id} onSelect={select} />
        <Incidents incidents={data.incidents} selectedId={selected?.id} onSelect={select} onClose={act(source.closeIncident)} getReport={source.incidentReport} />
        <div className="workspace">
          <AlertQueue key={run} fresh={fresh} alerts={data.alerts} selectedId={selected?.id} onSelect={select} />
          <div ref={investigation} className="investigation-slot">
            {selected ? (
              <Investigation key={`${run}-${selected.id}`} next={nextWaiting} alert={selected} rule={rules.find((r) => r.id === selected.ruleId)} related={data.alerts.filter((a) => a.id !== selected.id && a.assets.some((x) => selected.assets.includes(x)))} onTriage={actOnAlert(source.triage)} onApprove={actOnAlert(source.approve)} onSelect={select} getReport={source.report} />
            ) : (
              <p className="empty">{drill ? "Quiet so far. Alerts will appear here as the attack starts." : "Nothing to investigate. Import a log below to check it against the rules."}</p>
            )}
          </div>
        </div>
        {!drill && <LogImport onImport={source.importLog} onDone={async (result) => { await refresh(); if (result.alertIds.length) setSelectedId(result.alertIds[0]); }} local={source.kind === "demo"} />}
        <ApprovedSources approvals={data.approvals} onRevoke={act(source.revoke)} />
        {source.kind === "live" && user && user.username !== "local" && <Team source={source} user={user} />}
        <RuleTable rules={rules} alerts={data.alerts} />
      </main>
    </>
  );
}
