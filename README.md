# Blue Peak Holding LLC — Carrier Finder

A Node.js/Express + PostgreSQL carrier lead dashboard. The app serves the dashboard from `index.html`; server source and project files are not exposed as public static files.

## Implemented application features

- Admin account bootstrap through Railway environment variables.
- Individual team member accounts with 30-day access periods and one-time access keys.
- Admin can create/renew, disable, and remove team accounts.
- Per-user lead status: marking a carrier Called affects only that team member.
- Carrier search by company name, MC, DOT, phone, state, MC-authority date range, and lead status.
- New Leads, Already Called, and All Leads views.
- Copy controls for company name, phone, and email.
- Admin activity and search audit views.
- FMCSA import from the official public DOT data portal, using the Company Census, active property authority, and authority history datasets.
- FMCSA scan requires exactly one valid US state. All-state scans are disabled. A scan updates/deactivates records only for the selected state; empty census results do not deactivate existing records.
- Daily automatic scan is skipped unless `FMCSA_SCHEDULED_STATE` is configured to one valid state code.

## Carrier eligibility logic

The FMCSA scan joins the active Company Census records to active Motor Carrier of Property authority records, uses authority-history grant events for the original property-authority grant date, and filters for general freight and 1–2 truck units. The dashboard's default MC-age filter uses the authority grant date from the last five calendar months, not the census/import date. Reactivating an old authority does not reset its earliest grant date.

FMCSA public records may not include an email or equipment subtype for every carrier. The current import does not infer trailer/equipment types such as Dry Van, Reefer, Hotshot, Flatbed, Power Only, or Step Deck from the number of trucks. The equipment filter is therefore only useful where a verified equipment value has been supplied; it must not be treated as a reliable FMCSA-derived equipment classification.

## Railway environment

Required for a working production deployment:

- `DATABASE_URL`: Railway PostgreSQL connection string.
- `NODE_ENV=production`.
- `ADMIN_EMAIL`: initial administrator email.
- `ADMIN_PASSWORD`: strong private password used only for first admin bootstrap.
- `SESSION_SECRET`: long random secret used to sign sessions.

Optional FMCSA scheduling:

- `FMCSA_SYNC_ENABLED=false` disables scheduled scanning.
- `FMCSA_SCHEDULED_STATE=AL` runs only that single state at the scheduled time. Use one valid two-letter US state code; do not set a list.
- `FMCSA_CRON=0 5 * * *` (default).
- `FMCSA_TIMEZONE=America/New_York` (default).

If `FMCSA_SCHEDULED_STATE` is absent or invalid, the scheduled task safely skips. Manual scanning also requires selecting one state in the dashboard.

## Deploy and verify

1. Connect this GitHub repository to Railway.
2. Add a Railway PostgreSQL service and set `DATABASE_URL` on the web service.
3. Set the required environment variables above. Keep secrets private; do not paste them into chat or commit them to GitHub.
4. Deploy the `main` branch.
5. Confirm `/api/health` returns `{"ok":true}`.
6. Sign in as admin, create a test member, and verify its access expiry.
7. Run a manual FMCSA scan for one test state only after confirming the deployment and database are healthy. Check the scan result and a few carrier records before operational use.

## Known limitations requiring external verification

- Live Railway deployment, environment variables, database health, and production logs cannot be confirmed from GitHub alone.
- Payment methods shown in the dashboard are informational; there is no connected checkout or automatic payment reconciliation.
- FMCSA data is a daily public snapshot, not a real-time guarantee. Contact fields and some carrier-provided attributes can be missing.
- Equipment subtype data (for example dry van vs. reefer) is not reliably present in the current import.
- A production security review, backups, monitoring, and operational testing should be completed before relying on the service for business-critical workflows.

## Development checks

GitHub Actions runs `node --check server.js` and extracts/checks the inline dashboard JavaScript on pushes and pull requests to `main`.
