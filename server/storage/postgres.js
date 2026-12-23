const fs = require("node:fs");
const path = require("node:path");
const { Pool } = require("pg");

const SCHEMA = fs.readFileSync(path.join(__dirname, "../../db/schema.sql"), "utf8");

const postgresStorage = async ({ databaseUrl, databaseSsl, databaseCa, production }) => {
  const pool = new Pool({
    connectionString: databaseUrl,
    // Certificates are always verified. Set DATABASE_CA_CERT if your provider uses its own authority.
    ssl: production && databaseSsl ? { rejectUnauthorized: true, ...(databaseCa && { ca: databaseCa }) } : false,
  });
  pool.on("error", () => {}); // a dropped idle connection is replaced on the next query
  await pool.query(SCHEMA);

  return {
    kind: "postgres",

    async load({ maxEvents, maxAlerts }) {
      const events = await pool.query("SELECT data FROM soc_events ORDER BY occurred_at DESC, id DESC LIMIT $1", [maxEvents]);
      const alerts = await pool.query("SELECT data FROM soc_alerts ORDER BY (status = 'closed'), id DESC LIMIT $1", [maxAlerts]);
      const approvals = await pool.query("SELECT data FROM soc_approvals");
      const ids = await pool.query(
        "SELECT (SELECT COALESCE(MAX(id), 0) FROM soc_events) AS event, (SELECT COALESCE(MAX(id), 0) FROM soc_alerts) AS alert",
      );
      return {
        events: events.rows.map((r) => r.data),
        alerts: alerts.rows.map((r) => r.data),
        approvals: approvals.rows.map((r) => r.data),
        lastEventId: Number(ids.rows[0].event),
        lastAlertId: Number(ids.rows[0].alert),
      };
    },

    // One transaction, so an alert is never stored without the events behind it.
    async save({ events = [], alerts = [], approvals = [], revoked = [] }) {
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        if (events.length) {
          await client.query(
            `INSERT INTO soc_events (id, occurred_at, data)
             SELECT (e->>'id')::bigint, to_timestamp((e->>'time')::double precision / 1000), e
             FROM jsonb_array_elements($1::jsonb) e
             ON CONFLICT (id) DO NOTHING`,
            [JSON.stringify(events)],
          );
        }
        if (alerts.length) {
          await client.query(
            `INSERT INTO soc_alerts (id, status, data)
             SELECT (a->>'id')::bigint, a->>'status', a FROM jsonb_array_elements($1::jsonb) a
             ON CONFLICT (id) DO UPDATE SET status = EXCLUDED.status, data = EXCLUDED.data, updated_at = NOW()`,
            [JSON.stringify(alerts)],
          );
        }
        if (approvals.length) {
          await client.query(
            `INSERT INTO soc_approvals (id, data) SELECT a->>'id', a FROM jsonb_array_elements($1::jsonb) a
             ON CONFLICT (id) DO UPDATE SET data = EXCLUDED.data`,
            [JSON.stringify(approvals)],
          );
        }
        if (revoked.length) await client.query("DELETE FROM soc_approvals WHERE id = ANY($1)", [revoked]);
        await client.query("COMMIT");
      } catch (error) {
        await client.query("ROLLBACK").catch(() => {});
        throw error;
      } finally {
        client.release();
      }
    },

    loadUsers: async () => (await pool.query("SELECT data FROM soc_users ORDER BY username")).rows.map((r) => r.data),
    saveUser: (user) =>
      pool.query(
        "INSERT INTO soc_users (username, data) VALUES ($1, $2) ON CONFLICT (username) DO UPDATE SET data = EXCLUDED.data",
        [user.username, JSON.stringify(user)],
      ),

    check: () => pool.query("SELECT 1"),
    close: () => pool.end(),
  };
};

module.exports = { postgresStorage };
