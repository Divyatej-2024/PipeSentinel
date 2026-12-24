# Changelog

## 2.2.0

### Added
- Live drills: a newly generated attack plays out in real time, your decisions are marked with reasons, and the level adapts.
- Analyst accounts with administrator and analyst roles. History, notes and reports show who did what.
- New alerts are announced and highlighted, and the timeline moves as events arrive. Motion is off for people who ask their device for less.
- A button to go to the next waiting alert.

### Changed
- The dashboard now asks for a username and password instead of the analyst token. The token still works for scripts, and creates the first account.
- One new database table, `soc_users`, is created at start-up. Data from 2.1 is kept.

### Fixed
- A new alert could replace the one being read.
- Event bars in the timeline did not line up exactly with the alerts above them.
- The browser tests failed on GitHub, because the demo preview passed its requests to the server running beside it.

## 2.1.0

### Added
- Incidents: related alerts are linked into one timeline, with a combined report and one action to close them all.
- Windows Security log import (XML), including files saved as UTF-16.
- Two rules: security log cleared, and account given administrator rights on Windows or Linux.
- Approved sources: silence one noisy rule for one address, with a reason and an end date.

### Changed
- The report for a single alert is now called an alert report.
- One new database table, `soc_approvals`, is created at start-up. Data from 2.0 is kept.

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
