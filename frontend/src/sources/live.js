import { io } from "socket.io-client";

export class SignInError extends Error {}
const FALLBACK_REFRESH_MS = 30_000;

export const createLiveSource = (base) => {
  let token = ""; // kept in memory only, so it is gone when the tab closes

  const request = async (path, options = {}) => {
    const headers = { ...options.headers, ...(token && { authorization: `Bearer ${token}` }) };
    const res = await fetch(`${base}/api${path}`, { ...options, headers });
    if (res.status === 401) throw new SignInError("That token was not accepted");
    if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || `The server answered ${res.status}`);
    return res;
  };
  const json = async (...args) => (await request(...args)).json();

  return {
    kind: "live",
    signIn: (value) => {
      token = value;
    },
    snapshot: () => json("/snapshot"),
    rules: () => json("/rules"),
    triage: (id, change) =>
      json(`/alerts/${id}`, { method: "PATCH", headers: { "content-type": "application/json" }, body: JSON.stringify(change) }),
    importLog: (content) => json("/logs", { method: "POST", headers: { "content-type": "text/plain" }, body: content }),
    report: async (id) => (await request(`/alerts/${id}/report`)).text(),
    subscribe(fn) {
      const socket = io(base || undefined, { auth: { token } });
      socket.on("changed", fn);
      const timer = setInterval(fn, FALLBACK_REFRESH_MS);
      return () => {
        clearInterval(timer);
        socket.disconnect();
      };
    },
  };
};
