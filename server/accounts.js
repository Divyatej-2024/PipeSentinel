// Analyst accounts and sessions. Sessions are held in memory, so a restart signs everyone out.
const crypto = require("node:crypto");
const { promisify } = require("node:util");

const scrypt = promisify(crypto.scrypt);
const COST = { N: 2 ** 15, r: 8, p: 3, maxmem: 64 * 1024 * 1024 };
const SESSION_MS = 12 * 60 * 60_000;
const MIN_PASSWORD = 12;
const MAX_PASSWORD = 200;
const ROLES = ["admin", "analyst"];

class AccountError extends Error {}

const hash = async (password, salt = crypto.randomBytes(16)) => {
  const key = await scrypt(password, salt, 32, COST);
  return `${salt.toString("base64")}:${key.toString("base64")}`;
};
const matches = async (password, stored) => {
  const [salt, key] = stored.split(":").map((part) => Buffer.from(part, "base64"));
  return crypto.timingSafeEqual(await scrypt(password, salt, 32, COST), key);
};
const digest = (token) => crypto.createHash("sha256").update(token).digest("hex");

const checkPassword = (password, username) => {
  if (typeof password !== "string" || password.length < MIN_PASSWORD) throw new AccountError(`Use a password of at least ${MIN_PASSWORD} characters`);
  if (password.length > MAX_PASSWORD) throw new AccountError(`Use a password of at most ${MAX_PASSWORD} characters`);
  if (password.toLowerCase().includes(username)) throw new AccountError("The password can't contain the username");
};
const publicView = ({ username, name, role, disabled }) => ({ username, name, role, disabled });

const createAccounts = async ({ storage, now = () => Date.now() }) => {
  const users = new Map((await storage.loadUsers()).map((u) => [u.username, u]));
  const sessions = new Map(); // digest of the token -> who and until when
  // Checked when the username is unknown, so a reply takes the same time either way.
  const decoy = await hash(crypto.randomBytes(16).toString("hex"));

  const endSessions = (username, exceptToken) => {
    const keep = exceptToken && digest(exceptToken);
    for (const [key, s] of sessions) if (s.username === username && key !== keep) sessions.delete(key);
  };
  const save = async (user) => {
    await storage.saveUser(user);
    users.set(user.username, user);
    return publicView(user);
  };
  const otherAdmins = (username) => [...users.values()].some((u) => u.username !== username && u.role === "admin" && !u.disabled);

  // Changes run one at a time, so two requests can't both remove the "last" administrator.
  let queue = Promise.resolve();
  const inTurn = (work) => (...args) => {
    const result = queue.then(() => work(...args));
    queue = result.catch(() => {});
    return result;
  };

  return {
    any: () => users.size > 0,
    list: () => [...users.values()].map(publicView),

    create: inTurn(async ({ username, name, password, role = "analyst" }) => {
      const id = typeof username === "string" ? username.trim().toLowerCase() : "";
      if (!/^[a-z0-9][a-z0-9._-]{2,31}$/.test(id)) throw new AccountError("Use 3 to 32 letters, numbers, dots, dashes or underscores for the username");
      if (["api-token", "local"].includes(id) || users.has(id)) throw new AccountError("That username is taken");
      const label = typeof name === "string" ? name.replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, 60) : "";
      if (!label) throw new AccountError("Enter a name, so others can see who made each decision");
      if (!ROLES.includes(role)) throw new AccountError("role must be admin or analyst");
      if (!users.size && role !== "admin") throw new AccountError("The first account must be an administrator");
      checkPassword(password, id);
      return save({ username: id, name: label, role, disabled: false, hash: await hash(password), createdAt: now() });
    }),

    update: inTurn(async (username, { role, disabled, password }) => {
      const user = users.get(username);
      if (!user) return null;
      const next = { ...user };
      if (role !== undefined) {
        if (!ROLES.includes(role)) throw new AccountError("role must be admin or analyst");
        next.role = role;
      }
      if (disabled !== undefined) {
        if (typeof disabled !== "boolean") throw new AccountError("disabled must be true or false");
        next.disabled = disabled;
      }
      if ((next.disabled || next.role !== "admin") && user.role === "admin" && !otherAdmins(username)) {
        throw new AccountError("Keep at least one working administrator account");
      }
      if (password !== undefined) {
        checkPassword(password, username);
        next.hash = await hash(password);
      }
      const view = await save(next);
      if (next.disabled || password !== undefined) endSessions(username);
      return view;
    }),

    changePassword: inTurn(async (username, { current, password }, token) => {
      const user = users.get(username);
      if (!user) throw new AccountError("Only a signed-in account has a password");
      if (typeof current !== "string" || current.length > MAX_PASSWORD || !(await matches(current, user.hash))) throw new AccountError("Your current password is wrong");
      checkPassword(password, username);
      await save({ ...user, hash: await hash(password) });
      endSessions(username, token);
    }),

    async signIn({ username, password }) {
      if (typeof username !== "string" || typeof password !== "string" || password.length > MAX_PASSWORD) return null;
      const id = username.trim().toLowerCase();
      const user = users.get(id);
      const ok = await matches(password, user?.hash ?? decoy);
      // Read again: the account may have been disabled while the password was being checked.
      const current = users.get(id);
      if (!ok || !current || current.disabled || current.hash !== user?.hash) return null;
      for (const [key, s] of sessions) if (s.expiresAt <= now()) sessions.delete(key);
      const token = crypto.randomBytes(32).toString("base64url");
      sessions.set(digest(token), { username: id, expiresAt: now() + SESSION_MS });
      return { token, user: publicView(current) };
    },

    find(token) {
      const session = typeof token === "string" ? sessions.get(digest(token)) : null;
      if (!session || session.expiresAt <= now()) return null;
      const user = users.get(session.username);
      return user && !user.disabled ? publicView(user) : null;
    },
    signOut: (token) => sessions.delete(digest(String(token))),
  };
};

module.exports = { createAccounts, AccountError };
