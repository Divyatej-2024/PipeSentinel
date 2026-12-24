import { useCallback, useEffect, useState } from "react";

const EMPTY = { username: "", name: "", password: "", role: "analyst" };

function PasswordForm({ label, withCurrent, onSave }) {
  const [current, setCurrent] = useState("");
  const [password, setPassword] = useState("");
  return (
    <form className="inline-form" onSubmit={async (e) => { e.preventDefault(); if (await onSave({ current, password })) { setCurrent(""); setPassword(""); } }}>
      {withCurrent && <label><span>Current password</span><input type="password" required autoComplete="current-password" value={current} onChange={(e) => setCurrent(e.target.value)} /></label>}
      <label><span>New password (12 characters or more)</span><input type="password" required minLength={12} autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} /></label>
      <button type="submit">{label}</button>
    </form>
  );
}

export function Team({ source, user }) {
  const [people, setPeople] = useState([]);
  const [form, setForm] = useState(EMPTY);
  const [message, setMessage] = useState("");
  const admin = user.role === "admin";
  const load = useCallback(async () => { if (admin) setPeople(await source.users()); }, [admin, source]);
  useEffect(() => { load().catch((e) => setMessage(e.message)); }, [load]);

  const run = async (action, done) => {
    try {
      await action();
      setMessage(done);
      await load();
      return true;
    } catch (e) {
      setMessage(e.message);
      return false;
    }
  };
  const bind = (key) => ({ value: form[key], onChange: (e) => setForm({ ...form, [key]: e.target.value }) });

  return (
    <section className="team" aria-labelledby="team-title">
      <h2 id="team-title">{admin ? "Accounts" : "Your account"}</h2>
      {admin && (
        <ul>
          {people.map((p) => (
            <li key={p.username}>
              <div><strong>{p.name}</strong> ({p.username}), {p.role === "admin" ? "administrator" : "analyst"}{p.disabled && ", disabled"}</div>
              {p.username !== user.username && (
                <div>
                  <button type="button" onClick={() => run(() => source.updateUser(p.username, { disabled: !p.disabled }), p.disabled ? `${p.name} can sign in again` : `${p.name} can no longer sign in`)}>{p.disabled ? "Enable" : "Disable"}</button>
                  <details><summary>Reset password</summary><PasswordForm label="Reset password" onSave={({ password }) => run(() => source.updateUser(p.username, { password }), `Password reset for ${p.name}`)} /></details>
                </div>
              )}
            </li>
          ))}
        </ul>
      )}
      {admin && (
        <details>
          <summary>Add an account</summary>
          <form className="inline-form" onSubmit={async (e) => { e.preventDefault(); if (await run(() => source.addUser(form), `Account created for ${form.name}`)) setForm(EMPTY); }}>
            <label><span>Name</span><input required maxLength={60} autoComplete="off" {...bind("name")} /></label>
            <label><span>Username</span><input required autoCapitalize="none" autoComplete="off" {...bind("username")} /></label>
            <label><span>First password (12 characters or more)</span><input type="password" required minLength={12} autoComplete="new-password" {...bind("password")} /></label>
            <label><span>Role</span><select {...bind("role")}><option value="analyst">Analyst</option><option value="admin">Administrator</option></select></label>
            <button type="submit">Create account</button>
          </form>
        </details>
      )}
      <details><summary>Change your password</summary><PasswordForm label="Change password" withCurrent onSave={(v) => run(() => source.changePassword(v), "Password changed. Your other sessions were signed out.")} /></details>
      <p className="status" role="status">{message}</p>
    </section>
  );
}
