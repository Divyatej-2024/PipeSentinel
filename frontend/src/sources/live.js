import { io } from "socket.io-client";
import { tabStorage } from "../saved.js";

export class SignInError extends Error {}
const FALLBACK_REFRESH_MS = 30_000;
const TOKEN_KEY = "pipesentinel.session";

export const createLiveSource = (base) => {
  let token = tabStorage.get(TOKEN_KEY) ?? ""; // forgotten when the tab closes
  const remember = (value) => {
    token = value;
    tabStorage.set(TOKEN_KEY, value || null);
  };

  const request = async (path, options = {}) => {
    const headers = { ...options.headers, ...(token && { authorization: `Bearer ${token}` }) };
    const res = await fetch(`${base}/api${path}`, { ...options, headers });
    if (res.status === 401) {
      const { error } = await res.json().catch(() => ({}));
      throw new SignInError(error || "Sign in to continue");
    }
    if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || `The server answered ${res.status}`);
    return res;
  };
  const json = async (...args) => {
    const res = await request(...args);
    return res.status === 204 ? null : res.json();
  };

  const send = (method, path, body) => json(path, { method, headers: { "content-type": "application/json" }, body: JSON.stringify(body) });

  return {
    kind: "live",
    session: () => json("/session"),
    async signIn({ username, password }) {
      remember("");
      remember((await send("POST", "/session", { username, password })).token);
    },
    /** Creates the first administrator, using the server's setup token once. */
    async setUp({ token: setupToken, username, name, password }) {
      token = setupToken.trim();
      try {
        await send("POST", "/users", { username, name, password, role: "admin" });
      } finally {
        token = "";
      }
    },
    async signOut() {
      await json("/session", { method: "DELETE" }).catch(() => {});
      remember("");
    },
    users: () => json("/users"),
    addUser: (user) => send("POST", "/users", user),
    updateUser: (username, change) => send("PATCH", `/users/${encodeURIComponent(username)}`, change),
    changePassword: (change) => send("POST", "/session/password", change),
    snapshot: () => json("/snapshot"),
    rules: () => json("/rules"),
    triage: (id, change) => send("PATCH", `/alerts/${id}`, change),
    approve: (id, terms) => send("POST", `/alerts/${id}/approve`, terms),
    revoke: (id) => json(`/approvals/${encodeURIComponent(id)}`, { method: "DELETE" }),
    closeIncident: (id, change) => send("POST", `/incidents/${id}/close`, change),
    incidentReport: async (id) => (await request(`/incidents/${id}/report`)).text(),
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
