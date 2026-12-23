# Changelog

## 2.0.0

### Added
- Browser demo that needs no server or database.
- Eight rules with ATT&CK mapping, response steps and false positive guidance. New: password spraying, login after repeated failures, local account created.
- Log import for OpenSSH, `useradd`, UFW and JSON lines.
- Investigation view with evidence, related alerts, notes, verdicts and history.
- Incident reports in Markdown.
- Analyst sign-in, and tests for the rules, API, PostgreSQL storage and browser.

### Fixed
- Every event raised its own alert, whether or not a rule matched. Alerts now need a rule and are grouped.
- Without a database, every dashboard request failed.
- Acknowledging an alert sent a message that cleared the counts in every open dashboard.
- Rules left out the event being processed, so they fired one event late, and used arrival time instead of event time.
- Alert data and the acknowledge action were open to anyone who could reach the server.
- A default ingestion key was built into the code. Production now refuses to start without strong secrets.
- Database certificates were not verified in production.
- Dependencies with known vulnerabilities were updated.

### Changed
- Needs Node.js 22.12 or newer.
- `GET /api/snapshot` replaces `/metrics`, `/alerts`, `/events/trend`, `/threats/breakdown` and `/assets/top-risks`. `PATCH /api/alerts/:id` replaces `/alerts/:id/acknowledge`.
- Version 2 uses its own tables. Version 1 tables are left alone and their data is not carried over.

### Removed
- The unused second server, old static page, demo app, webhook and secret-scanning stubs, and the Render blueprint.
- The version 1 audit and commercial readiness notes, which described code that is gone.
