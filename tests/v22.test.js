const test = require("node:test");
const assert = require("node:assert/strict");
const { Soc, createDrill, markDrill, MAX_LEVEL } = require("../frontend/src/engine/index.js");
const { createAccounts, AccountError } = require("../server/accounts");

const PASSWORD = "correct horse battery";
const memory = () => ({ loadUsers: async () => [], saveUser: async () => {} });
const play = (drill) => {
  const start = Date.UTC(2026, 11, 24, 9);
  const clock = { now: start };
  const soc = new Soc({ now: () => clock.now });
  for (const { delay, event } of drill.steps) {
    clock.now = start + delay;
    const { rejected } = soc.ingest([{ ...event, occurredAt: clock.now }]);
    assert.deepEqual(rejected, []);
  }
  return { soc, start };
};

test("300 drills at every level: solvable, marked fairly, and never silent", () => {
  const rulesSeen = new Set();
  for (let seed = 1; seed <= 300; seed += 1) {
    const drill = createDrill({ seed: seed * 7919, level: (seed % MAX_LEVEL) + 1 });
    const { soc } = play(drill);
    const alerts = soc.listAlerts();
    alerts.forEach((a) => rulesSeen.add(a.ruleId));
    assert.ok(alerts.some((a) => a.ruleId === "PS-003"), `seed ${seed} has a break-in`);
    assert.ok(drill.facts.length >= 1);
    // markDrill throws if any alert has no known truth.
    const truth = markDrill(drill, alerts).results;
    assert.ok(truth.some((t) => t.attack) && truth.some((t) => !t.attack), `seed ${seed} has both kinds`);
    for (const t of truth) soc.triage(t.alertId, { status: "closed", verdict: t.attack ? "true_positive" : "benign" });
    const perfect = markDrill(drill, soc.listAlerts());
    assert.equal(perfect.correct, perfect.total);
    assert.equal(perfect.nextLevel, Math.min(MAX_LEVEL, drill.level + 1));
    assert.ok(drill.durationMs > 20_000 && drill.durationMs < 120_000, `seed ${seed} lasts ${drill.durationMs}`);
  }
  assert.ok(rulesSeen.size >= 9);
});

test("a seed always gives the same drill, and different seeds differ", () => {
  const steps = (seed) => JSON.stringify(createDrill({ seed, level: 3 }).steps);
  assert.equal(steps(5), steps(5));
  assert.equal(new Set(Array.from({ length: 50 }, (_, i) => steps(i))).size, 50);
});

test("calling everything an attack does not raise the level", () => {
  const drill = createDrill({ seed: 11, level: 2 });
  const { soc } = play(drill);
  for (const a of soc.listAlerts()) soc.triage(a.id, { status: "closed", verdict: "true_positive" });
  const marks = markDrill(drill, soc.listAlerts());
  assert.ok(marks.correct < marks.total);
  assert.ok(marks.nextLevel <= 2);
});

test("a zoomed snapshot counts every event since the start", () => {
  const drill = createDrill({ seed: 3, level: 5 });
  const { soc, start } = play(drill);
  const { trend } = soc.snapshot({ since: start });
  assert.equal(trend[0].time, start);
  assert.equal(trend.reduce((n, b) => n + b.count, 0), drill.steps.length);
});

test("accounts: passwords are hashed and rules are enforced", async () => {
  const saved = [];
  const accounts = await createAccounts({ storage: { ...memory(), saveUser: async (u) => saved.push(u) } });
  const make = (extra) => accounts.create({ username: "divya", name: "Divya", password: PASSWORD, role: "admin", ...extra });
  await assert.rejects(make({ role: "analyst" }), /first account/);
  await assert.rejects(make({ password: "short" }), AccountError);
  await assert.rejects(make({ password: "my-divya-password" }), /username/);
  await assert.rejects(make({ username: "a b" }), AccountError);
  await assert.rejects(make({ name: " " }), AccountError);
  const view = await make();
  assert.equal(view.hash, undefined);
  assert.ok(!JSON.stringify(saved).includes(PASSWORD));
  await assert.rejects(make({ username: "DIVYA" }), /taken/);
});

test("accounts: sessions end on sign-out, expiry, disabling and password reset", async () => {
  const clock = { now: 0 };
  const accounts = await createAccounts({ storage: memory(), now: () => clock.now });
  await accounts.create({ username: "boss", name: "Boss", password: PASSWORD, role: "admin" });
  await accounts.create({ username: "sam", name: "Sam", password: PASSWORD });
  const signIn = async (password = PASSWORD) => (await accounts.signIn({ username: "Sam", password }))?.token;

  assert.equal(await signIn("wrong password here"), undefined);
  assert.equal(await accounts.signIn({ username: "nobody", password: PASSWORD }), null);
  let token = await signIn();
  assert.equal(accounts.find(token).name, "Sam");
  accounts.signOut(token);
  assert.equal(accounts.find(token), null);

  token = await signIn();
  clock.now += 13 * 3_600_000;
  assert.equal(accounts.find(token), null);

  token = await signIn();
  await accounts.update("sam", { password: "another long password" });
  assert.equal(accounts.find(token), null);

  token = await signIn("another long password");
  const other = await signIn("another long password");
  await accounts.changePassword("sam", { current: "another long password", password: PASSWORD }, token);
  assert.ok(accounts.find(token));
  assert.equal(accounts.find(other), null);

  await accounts.update("sam", { disabled: true });
  assert.equal(accounts.find(token), null);
  assert.equal(await signIn(), undefined);
});

test("accounts: the last administrator can't be removed, even by two requests at once", async () => {
  const accounts = await createAccounts({ storage: memory() });
  await accounts.create({ username: "one", name: "One", password: PASSWORD, role: "admin" });
  await accounts.create({ username: "two", name: "Two", password: PASSWORD, role: "admin" });
  const outcomes = await Promise.allSettled([accounts.update("one", { disabled: true }), accounts.update("two", { role: "analyst" })]);
  assert.deepEqual(outcomes.map((o) => o.status).sort(), ["fulfilled", "rejected"]);
});
