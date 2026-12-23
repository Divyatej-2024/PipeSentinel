# PipeSentinel

A small security operations console. It reads login, firewall and sensor events, applies detection rules mapped to MITRE ATT&CK, and links related alerts into incidents, and gives an analyst one place to investigate, record a decision and export a report.

It is a learning and portfolio project. It is not a replacement for a SIEM and has not been used to protect a real network.

## Try it

```sh
cd frontend
npm ci
npm run dev
```

Open http://localhost:5173. With no server running, the whole console works in the browser on made-up data. A good first exercise: seven alerts are urgent, and one of them is a false positive. Find it, and explain why.

You can also import your own Linux or Windows log. In demo mode they stay in the browser tab.

## What it detects

| Rule | Fires when | ATT&CK |
| --- | --- | --- |
| PS-001 Brute force login | 6+ failures for one account, one source to one asset, in 10 minutes | T1110.001 |
| PS-002 Password spraying | 5+ usernames from one source in 10 minutes | T1110.003 |
| PS-003 Login after repeated failures | A success after 5+ failures in 15 minutes | T1078 |
| PS-004 Port scan | 12+ different ports from one source in 5 minutes | T1046 |
| PS-005 Malware download | The sensor reports one | T1105 |
| PS-006 Local account created | Any new local account | T1136.001 |
| PS-007 Suspicious traffic cluster | 4+ events in 5 minutes | T1071 |
| PS-008 Anomalous login | The sensor reports one | T1078 |
| PS-009 Security log cleared | Any clearing of the security log | T1070.001 |
| PS-010 Account given administrator rights | Any account added to administrators or sudo | T1098 |

The thresholds are starting points, not tuned values. Rules are in `frontend/src/engine/rules.js`.

## How it works

```
sensor events ─┐
               ├─> check and clean ─> rules ─> group into alerts ─> score ─> console
log import ────┘                                      │
                                                      └─> memory or PostgreSQL
```

- **One engine, two places.** `frontend/src/engine` has no network or storage code, so the server and the browser demo run the same rules.
- **Grouping.** Repeated activity updates one alert instead of raising hundreds.
- **Event time.** Rules use when an event happened, not when it arrived, so an old log gives the same result as live data.
- **Incidents.** Alerts that share a source and are close in time are linked into one timeline. Alerts with no source, such as a new account, are linked by asset. Different sources are never merged.
- **Approved sources.** A known scanner can be silenced for one noisy rule, with a reason and an end date of 90 days at most. Rules that point to a break-in cannot be silenced.
- **Explained scores.** Each score lists the points that make it up.
- **Decisions stick.** Closing an alert needs a verdict, and evidence already reviewed cannot raise it again.

## Import a Windows log

In Event Viewer, open the Security log and choose "Save all events as", then XML. Or run this in an administrator Command Prompt:

```
wevtutil qe Security /f:xml /c:5000 /rd:true > security.xml
```

It reads events 4624 and 4625 (remote logins), 4720 (new account), 4732 (added to Administrators) and 1102 (log cleared). A log holds real names and addresses, so only import one you are allowed to use.

## Run the server

Needs Node.js 22.12 or newer.

```sh
npm ci
npm ci --prefix frontend
npm run frontend:build
cp .env.example .env
npm start
```

Open http://localhost:3000. Set `DATABASE_URL` to keep data in PostgreSQL; the tables are created at start-up.

Send an event:

```sh
curl -X POST http://localhost:3000/api/ingest \
  -H "content-type: application/json" -H "x-api-key: $INGESTION_API_KEY" \
  -d '{"sourceIp":"203.0.113.5","assetId":"web-01","eventType":"failed_login","user":"root"}'
```

| Endpoint | Access | Purpose |
| --- | --- | --- |
| `GET /health` | Open | Is the server and its storage working |
| `POST /api/ingest` | `x-api-key` | One event, or up to 1,000 in `events` |
| `GET /api/snapshot` | Analyst token | Counts, alerts and trend |
| `GET /api/rules` | Analyst token | Rule descriptions |
| `POST /api/logs` | Analyst token | Import a log as `text/plain` |
| `GET /api/alerts/:id` | Analyst token | One alert |
| `PATCH /api/alerts/:id` | Analyst token | Change `status`, `verdict` or add a `note` |
| `GET /api/alerts/:id/report` | Analyst token | Alert report in Markdown |
| `POST /api/alerts/:id/approve` | Analyst token | Approve the source, with `reason` and `days` |
| `DELETE /api/approvals/:id` | Analyst token | End an approval |
| `GET /api/incidents/:id/report` | Analyst token | Incident report in Markdown |
| `POST /api/incidents/:id/close` | Analyst token | Close every waiting alert, with `verdict` and `note` |

The analyst token is sent as `Authorization: Bearer <token>`.

## Deploy

- **Demo only (Vercel):** use `frontend` as the root directory. No settings are needed.
- **With a server:** run `npm start` on a host with Node.js, set `NODE_ENV=production`, both secrets and `DATABASE_URL`. The server also serves the built dashboard. To host the dashboard elsewhere, build it with `VITE_API_BASE_URL` and set `CORS_ORIGIN`.

## Tests

```sh
npm test
npm run frontend:build
npm --prefix frontend run preview -- --port 4173 &
pip install -r tests/browser/requirements.txt && playwright install chromium
pytest tests/browser
```

Set `TEST_DATABASE_URL` to an empty database to include the PostgreSQL test. GitHub Actions runs everything.

## Limits

- All analysts share one token, so the history shows what was done and when, but not by whom.
- Run one server at a time. Rule windows are held in memory.
- It holds the latest 20,000 events and 2,000 alerts. Older rows stay in PostgreSQL but are not shown, and nothing deletes them.
- Each rule looks at up to 500 recent events per source or asset.
- Linking is a lead, not proof. An attacker who changes address shows up as separate activity.
- Approvals cover single addresses, not ranges.
- Log import covers OpenSSH, `useradd`, `usermod` and UFW lines, and the Windows events listed above. The rest is counted and skipped. The Windows reader is tested on made-up samples, not yet on a real export.
