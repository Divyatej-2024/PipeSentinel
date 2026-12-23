-- PipeSentinel v2. Applied automatically at start-up and safe to run again.
-- The v1 tables (users, assets, events, alerts) are not read or changed.

CREATE TABLE IF NOT EXISTS soc_events (
  id BIGINT PRIMARY KEY,
  occurred_at TIMESTAMPTZ NOT NULL,
  data JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_soc_events_occurred_at ON soc_events (occurred_at DESC);

CREATE TABLE IF NOT EXISTS soc_alerts (
  id BIGINT PRIMARY KEY,
  status TEXT NOT NULL CHECK (status IN ('open', 'investigating', 'closed')),
  data JSONB NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Added in 2.1.
CREATE TABLE IF NOT EXISTS soc_approvals (
  id TEXT PRIMARY KEY,
  data JSONB NOT NULL
);

-- Added in 2.2. Passwords are stored as salted scrypt hashes inside data.
CREATE TABLE IF NOT EXISTS soc_users (
  username TEXT PRIMARY KEY,
  data JSONB NOT NULL
);
