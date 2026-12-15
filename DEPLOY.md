# Deployment — 0.6.1

## Upgrading to 0.6.1

0.6.1 restores the `Referrer-Policy: same-origin` header and changes nothing that is stored. Deploy the rebuilt `dist/worker.js` over 0.6.0 with the same database and settings. A page left open from 0.6.0 refuses its next form once; reloading the page fixes that. When upgrading from an earlier version, the notes below still apply.

## Upgrading from 0.5.0 to 0.6.0

Back up and restore into a separate test database before switching traffic. Keep the original origin, `AUTH_PEPPER` and provider identity. First use applies schema 7. Roll back code and database together and reconcile later reservations and external calendar events. Earlier migrations below still apply where relevant.

- Public links now lead to the waitlist. Replace public upgrade promotions and old saved reply texts with the new **Missed booking** workflow. Existing confirmed visits and their private status pages remain available. No invitation or cooldown is inferred from earlier bookings.
- Configure `RRN_CONNECTORS` and `GOOGLE_SERVICE_ACCOUNT_JSON` only when needed. See [INTEGRATION.md](INTEGRATION.md). Pre-existing bookings are not copied into Google on migration. Reconcile these once and avoid re-importing the salon feed into the same resource calendar. The automated production checks do not exercise live calendars.
- Keep maintenance enabled. Review pending changes and unresolved calendar references with the front desk. Verify cancellation, duplicate submission and a late calendar conflict on a spare test resource. Confirm personal-data retention, integration access and log redaction at the deployment boundary.
- Earlier Relay links retain their paired service terms. Legacy zero-fee Nexus connections cannot accept new referrals. Remove and invite again with a mutually approved rate. Existing visits do not acquire a fee retroactively. Verify the owner balances before enabling new routing.

## Historical upgrade from 0.4.2 to 0.5.0

Take a verified backup and use a separate copy first. Keep the existing origin and `AUTH_PEPPER`. The application migrates schema 5 to 6 on first use. For rollback, restore the prior database and code together. Do not open the migrated database with the older app.

- Existing service-specific extras keep their scope. An all-service extra is assigned automatically only when the salon has exactly one service. Otherwise it is excluded from new offers until the owner edits it, chooses its scope and saves. Review every old treatment before opening the link. Combining treatments is off by default. Enable it individually after checking the full combination.
- Existing weekly hours initially apply to every service. Replace entries with service-specific hours where the staff or room is limited. Recheck the hourly value and the full interval for each service.
- Appointments retain their captured details. For historic bookings without a per-booking cancellation policy, the migration records the salon policy available at migration. New requests capture notice at submission. Existing routes start with the originally matched service name at both ends.
- Check a current private link, a pending decision, a waitlist entry and the audit chain. Reload old setup forms before editing. Deployment should include the rebuilt `dist` assets.
- Update consumers of the operator salon CSV. The value column uses the current salon currency and the final JSON field gives totals in cents by original currency. No exchange rate is applied. The owner request CSV is separate.

## Configuration

Use `.env.example` as the inventory. `APP_ENV=production` returns 503 until required configuration passes.

| Variable | Requirement |
|---|---|
| PUBLIC_ORIGIN | Exact public HTTPS origin, e.g. https://app.example.com |
| ADMIN_KEY | Independent random secret, at least 32 characters |
| AUTH_PEPPER | Independent random secret, at least 32 characters; back up separately from the database. It protects passwords and signs the audit chain |
| PBKDF2_ITERATIONS | 100000 |
| REQUIRE_EMAIL_VERIFICATION | on; production enables it automatically |
| MAIL_PROVIDER / MAIL_FROM | resend with a verified sender and RESEND_API_KEY, or supported Cloudflare EMAIL binding |
| OPERATOR_NAME / CONTACT_EMAIL | Actual operator and support address |
| PRODUCT_NAME | Name shown to salons and clients; `RRN` when unset |
| Billing | Full settings below when subscriptions are enabled |

Run `node --env-file=.env doctor.js` to check equivalent settings without exposing secrets. Readiness also appears after operator login. Passing it does not test provider delivery or legal sufficiency. Review privacy/terms and any required business notice for your operation before launch.

Passwords use PBKDF2-SHA256 at 100,000 iterations by default with an HMAC pepper required by the production gate. Old hashes upgrade on successful login. This Workers-compatible compromise is below OWASP's published 600,000-iteration PBKDF2-SHA256 recommendation; do not describe it as meeting that recommendation. Preserve AUTH_PEPPER during deployment/transfer: losing or changing it invalidates peppered passwords and requires a reset process, and audit entries signed with the old value can no longer be checked. Size Workers CPU allowance from real signup/login load; do not assume the free plan is sufficient.

## Cloudflare Workers and D1

1. Create a D1 database and a Worker; bind the database as DB.
2. Run `npm run build` and deploy dist/worker.js. Alternatively configure the real database ID in wrangler.toml and use your Wrangler deployment workflow.
3. Set variables/secrets and configure the exact public HTTPS domain. Other origins are rejected.
4. Set cron to `*/15 * * * *` for retries, reminders, hold expiry and retention. Traffic also triggers maintenance periodically.
5. Set APP_ENV=production, verify /healthz, then test signup, verification, owner login and staff invitation.

The application applies migrations on startup. Take a database export before upgrade and first upgrade a separate copy. No live Cloudflare deployment or remote D1 test was performed here; the local D1-compatible SQLite adapter and Worker bundle were tested.

## Node / Docker

Run `node --env-file=.env local.js` under a process supervisor behind an HTTPS reverse proxy. Preserve the public Host header. The server uses PUBLIC_ORIGIN for the request scheme and rejects mismatched hosts; it does not trust arbitrary forwarded headers. Restrict direct backend access. Persist DB_PATH and monitor disk space. Rate limiting sees the backend peer IP, so a proxy can group users under one limit: tune the deployment before growing traffic.

The supplied Dockerfile runs as non-root node. Build with `docker build -t rrn:0.6.1 .`; provide an env file, persistent volume at /app/data and appropriate network/proxy settings. The Docker build was not executed here.

## Subscriptions

Set all of BILLING_PROVIDER (stripe or lemonsqueezy), CHECKOUT_URL, BILLING_WEBHOOK_SECRET (at least 24 characters for production), BILLING_API_KEY (secret with subscription-read permissions), BILLING_PRICE_ID (Stripe recurring Price ID or Lemon Squeezy variant ID), BILLING_MODE (test on staging; live in production) and a usable BILLING_PORTAL_URL. Also set PRICE_LABEL, PRICE_MONTHLY_CENTS and BILLING_CURRENCY to match the provider; optionally configure TRIAL_DAYS and BILLING_GRACE_DAYS.

Blank billing settings mean free beta. Existing beta salons receive a trial on their next public/private visit when billing is enabled. Mixed modes, products or accounts prevent activation. The operator MRR figure is an estimate from active salon count and configured monthly price, not reconciled revenue.

Stripe: use a recurring Payment Link. Set webhook URL /billing/webhook for checkout.session.completed, checkout.session.async_payment_succeeded, checkout.session.async_payment_failed, customer.subscription.created, customer.subscription.updated and customer.subscription.deleted. Checkout adds a salon reference. Completion alone does not prove payment; production retrieves the subscription before granting access. Configure the customer portal for cancellations.

Lemon Squeezy: use a subscription checkout URL, exact variant ID and signed /billing/webhook. Enable subscription create/update/cancel/resume/expire/pause/unpause events. Checkout adds salon_id custom data; production retrieves the subscription through its API.

Provider lookup failures or temporarily missing ownership return 503 for retry. Duplicate events are acknowledged. Older events cannot revive a terminated subscription. A linked subscription moved to another plan loses access. Configure provider delivery alerts and periodically reconcile with the provider: a background reconciliation job is not included.

## Launch and recovery

On staging test subscription success, delayed/failed payment, cancellation, renewal, wrong product, duplicate delivery and API outage. Then test one authorized live purchase and cancel/refund it as appropriate. Verify signup/reset/invite/booking/cancellation/reminder mail in real inboxes and inspect /admin failures.

For SQLite, stop the app before copying the database, or use SQLite online backup/VACUUM INTO. Never copy only the main file during WAL writes. Encrypt backups, restrict access, keep the pepper separately and test restoration in isolation. For D1 use supported export/backup facilities and restore into a new database first. Local tests restored both a version 3 backup and a version 4 booking database. A target-provider restoration remains part of deployment acceptance. Retain the old deployment and pre-upgrade backup until validation finishes.

Email uses retries and stable provider idempotency keys; obsolete reservation revisions are suppressed. Exactly-once delivery is not guaranteed across provider timeouts/retention. Reminders are eligible 2–24 hours before an appointment after at least 2 hours of confirmed status; cron must run. Downloaded ICS files do not update automatically after rescheduling; replace them. Salon feed refresh depends on the calendar client.

## Upgrading from 0.4.0

Take a database export first. On the first request 0.4.1 applies schema 5: a `route_blocks` table, an index for waiting invitations and an `alg` column on audit events. No new variable is required.

- From the upgrade on, audit entries are signed with a key derived from AUTH_PEPPER. Older entries stay valid; the first signed entry of each salon seals them. Keep AUTH_PEPPER unchanged and backed up: a server without it reports signed chains as uncheckable.
- `PRODUCT_NAME` now defaults to `RRN`. Set `PRODUCT_NAME=Reflow` to keep the earlier name on pages and in email sender names.
- Waiting invitations no longer count against a destination’s 100 connections. Senders are limited to ten unanswered invitations, three to the same salon. Existing invitations and connections are kept as they are.
- Lemon Squeezy lookups now send the media type the API requires. On staging, repeat one subscription event with `BILLING_API_KEY` set and check that the salon becomes active.

## Upgrading from 0.3.1

Keep a version 3 backup before opening the database with 0.4.0. The automatic schema 4 migration adds routes, request attribution, waitlist recovery and repeat-submission handling. Historical requests remain assigned to Reflow. Existing booking links continue to work. Clients with a pre-upgrade offer form should reload it to get the new quote. To roll back after migration, restore the pre-upgrade backup into a new database and reconcile intervening bookings.

The Node listener defaults to 127.0.0.1. Set HOST explicitly for a container or reverse proxy that needs another bind address. The Dockerfile sets its internal listener to 0.0.0.0.

NETWORK_MODE=on enables bilateral referrals. Production enables the pilot only when explicitly configured. NETWORK_MODE=off pauses new referrals. Keep each location on its own account and verify both partners' permission to route that service.

For local SQLite run the two commands below with fresh destination paths in a private directory. The first makes a consistent backup while the app is running. The second restores that backup into another file. The utility checks database integrity, foreign keys, schema compatibility and record counts. It refuses an existing destination or sidecar file.

```sh
node scripts/snapshot.js data/local.sqlite backup.sqlite
node scripts/snapshot.js backup.sqlite restored.sqlite
```

Start the restored instance in a separate environment with DB_PATH pointing to the restored file. For a D1 deployment, use its own export and restore facilities.

## Historical upgrade from 0.4.1 to 0.4.2

Both releases use schema 5. Keep the existing database, origin and AUTH_PEPPER. The Worker bundle includes the partner demo. A source-based Node installation also needs the generated dist/network-demo-assets.js, which ships in this package and is regenerated by npm run build. With DEMO_MODE=off the demo page and its assets are disabled.
