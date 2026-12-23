import { useEffect, useState } from "react";

const Field = ({ id, label, ...props }) => (
  <>
    <label htmlFor={id}>{label}</label>
    <input id={id} required {...props} />
  </>
);

export function SignIn({ source, onDone }) {
  const [hasAccounts, setHasAccounts] = useState(true);
  const [form, setForm] = useState({ token: "", username: "", name: "", password: "" });
  const [message, setMessage] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    source.session().then((s) => setHasAccounts(s.accounts), () => {});
  }, [source]);

  const bind = (key) => ({ id: key, value: form[key], onChange: (e) => setForm({ ...form, [key]: e.target.value }) });
  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setMessage("");
    try {
      if (!hasAccounts) await source.setUp(form);
      await source.signIn(form);
      await onDone();
    } catch (error) {
      setMessage(error.message);
      setBusy(false);
    }
  };

  return (
    <main className="page sign-in">
      <h1>{hasAccounts ? "Sign in to PipeSentinel" : "Set up PipeSentinel"}</h1>
      {!hasAccounts && <p>Create the first administrator. The setup token is the ANALYST_TOKEN value on your server.</p>}
      <form onSubmit={submit}>
        {!hasAccounts && <Field label="Setup token" type="password" autoComplete="off" {...bind("token")} />}
        {!hasAccounts && <Field label="Your name" autoComplete="name" {...bind("name")} />}
        <Field label="Username" autoComplete="username" autoCapitalize="none" {...bind("username")} />
        <Field label={hasAccounts ? "Password" : "Password (12 characters or more)"} type="password" minLength={hasAccounts ? undefined : 12} autoComplete={hasAccounts ? "current-password" : "new-password"} {...bind("password")} />
        <button type="submit" className="primary" disabled={busy}>{busy ? "Checking" : hasAccounts ? "Sign in" : "Create account"}</button>
        <p role="alert">{message}</p>
      </form>
    </main>
  );
}
