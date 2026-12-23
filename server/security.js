const crypto = require("node:crypto");

const digest = (value) => crypto.createHash("sha256").update(String(value)).digest();
// Comparing digests takes the same time wherever the first wrong character is.
const sameSecret = (given, expected) => crypto.timingSafeEqual(digest(given ?? ""), digest(expected));

const requireApiKey = (expected) => (req, res, next) =>
  !expected || sameSecret(req.get("x-api-key"), expected) ? next() : res.status(401).json({ error: "Invalid API key" });

/** Works out who is calling: a signed-in analyst, a script using the analyst token, or nobody. */
const identify = ({ token, config, accounts }) => {
  if (config.analystToken && token && sameSecret(token, config.analystToken)) return { username: "api-token", name: "API token", role: "admin" };
  const user = accounts.find(token);
  if (user) return user;
  // With no token and no accounts the server only listens on this computer (see config.js).
  return !config.analystToken && !accounts.any() ? { username: "local", name: "Local user", role: "admin" } : null;
};

const bearer = (req) => /^Bearer (.+)$/.exec(req.get("authorization") || "")?.[1];

const requireAnalyst = (context) => (req, res, next) => {
  req.user = identify({ token: bearer(req), ...context });
  return req.user ? next() : res.status(401).json({ error: "Sign in to continue" });
};

const requireAdmin = (req, res, next) => (req.user.role === "admin" ? next() : res.status(403).json({ error: "Only an administrator can do that" }));

const securityHeaders = (req, res, next) => {
  res.set({
    "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
  });
  next();
};

const rateLimiter = ({ max, windowMs }) => {
  let counts = new Map();
  let resetAt = Date.now() + windowMs;
  return (req, res, next) => {
    const now = Date.now();
    if (now >= resetAt) {
      counts = new Map(); // dropping the whole map keeps memory bounded
      resetAt = now + windowMs;
    }
    const count = (counts.get(req.ip) || 0) + 1;
    counts.set(req.ip, count);
    if (count <= max) return next();
    res.set("Retry-After", String(Math.ceil((resetAt - now) / 1000)));
    return res.status(429).json({ error: "Too many requests. Try again shortly." });
  };
};

module.exports = { sameSecret, requireApiKey, identify, bearer, requireAnalyst, requireAdmin, securityHeaders, rateLimiter };
