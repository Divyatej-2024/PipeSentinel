const crypto = require("node:crypto");

const digest = (value) => crypto.createHash("sha256").update(String(value)).digest();
// Comparing digests takes the same time wherever the first wrong character is.
const sameSecret = (given, expected) => crypto.timingSafeEqual(digest(given ?? ""), digest(expected));

const requireApiKey = (expected) => (req, res, next) =>
  !expected || sameSecret(req.get("x-api-key"), expected) ? next() : res.status(401).json({ error: "Invalid API key" });

const requireAnalyst = (expected) => (req, res, next) => {
  const token = /^Bearer (.+)$/.exec(req.get("authorization") || "")?.[1];
  return !expected || sameSecret(token, expected) ? next() : res.status(401).json({ error: "Sign in to continue" });
};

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

module.exports = { sameSecret, requireApiKey, requireAnalyst, securityHeaders, rateLimiter };
