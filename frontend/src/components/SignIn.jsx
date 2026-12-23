import { useState } from "react";

export function SignIn({ onSubmit }) {
  const [token, setToken] = useState("");
  const [message, setMessage] = useState("");
  return (
    <main className="page sign-in">
      <h1>PipeSentinel</h1>
      <form
        onSubmit={async (e) => {
          e.preventDefault();
          try {
            await onSubmit(token);
          } catch (error) {
            setMessage(error.message);
          }
        }}
      >
        <label htmlFor="token">Analyst token</label>
        <input id="token" type="password" autoComplete="off" required value={token} onChange={(e) => setToken(e.target.value)} />
        <button type="submit" className="primary">Sign in</button>
        <p role="alert">{message}</p>
      </form>
    </main>
  );
}
