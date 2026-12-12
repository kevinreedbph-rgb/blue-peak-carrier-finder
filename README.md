# Blue Peak Holding LLC — Carrier Finder starter

Deployable starter project; it is not yet a live FMCSA-connected service.

## Included
- Responsive English Carrier Finder interface.
- PostgreSQL tables for users, carriers, access keys and audit logs.
- Permanent admin bootstrap using Railway environment variables.
- Admin-created 30-day team access keys; disable, remove and renew controls.
- Login activity and carrier-search audit history.
- Carrier CSV import with unique MC upsert to prevent duplicate MC rows.
- Scheduled FMCSA source-fetch hook, disabled until verified source configuration.

## Important before production
- `FMCSA_CSV_URL` is blank. Verify the official current FMCSA/MOTUS download URL, schema and column names before enabling automated ingestion. The scheduled task intentionally downloads but does not import unknown data schemas, to avoid false Active-authority classifications.
- The search currently treats status text containing ACTIVE as active. Confirm the official status field's exact meaning and authority rules before operational use.
- FMCSA may not provide every carrier's email or equipment data. Missing values are left blank, never fabricated.
- Admin copies a one-time access key and sends it privately; no automatic email/WhatsApp delivery is configured.
- Expired member access blocks login but retains saved data. Renewing access keeps the same account and data. Expiry count is tracked; accounts are not automatically erased after three expirations.
- USD price conversion is not wired to an FX API yet.
- Add rate limiting, backups, monitoring and a security review before production use.

## Railway deployment
1. Create a PostgreSQL database in the Railway project.
2. Upload this folder to a private GitHub repository.
3. Railway: New Project → Deploy from GitHub Repo → select the repository.
4. Set `DATABASE_URL` using the Railway Postgres service reference (select the actual database service variable).
5. Set `ADMIN_EMAIL=kevinreed.bph@gmail.com`, `ADMIN_PASSWORD` to a strong private password, and `SESSION_SECRET` to a long random secret.
6. Set `NODE_ENV=production`. Leave `FMCSA_CSV_URL` blank until the official source and column mapping are verified.
7. Deploy and open the generated public domain.

Never send passwords, OTPs, database credentials or secret keys in chat.
