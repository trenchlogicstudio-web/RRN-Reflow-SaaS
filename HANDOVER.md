# RRN 0.6.1 handover

The release contains application and engine sources, tests, the Worker build, the offline demo and its source, configuration, Dockerfile, CI workflow and deployment notes. The owner can run the package locally without installing npm dependencies.

For a running installation, transfer a verified database backup, configuration inventory and operational ownership of the domain and providers. Transfer secrets separately. Preserve AUTH_PEPPER for existing passwords and for checking the signed audit chain, and rotate operator and provider credentials through the agreed process. Ownership, payments, licenses, service commitments and any exclusivity terms belong in the transfer agreement.

Restore to a new SQLite file or staging D1 instance first. Keep live email, billing and production callbacks disconnected during a restore test. Confirm one normal booking, a cross-location referral and a waitlist recovery before switching traffic. Keep the old environment available through acceptance.

Each location has its own owner, staff and records. Partner links cover specific services. The source sees aggregate referral counts, and the destination manages individual requests. Owner transfer, shared corporate administration and automated money transfers would require additional workflows. Review outstanding partner balances and calendar markers before any cutover. Follow INTEGRATION.md for a test of both booking directions and keep production credentials out of the deliverable.

Run npm run build and npm test from the project root. Use QA_REPORT.md to distinguish locally verified behavior from live-provider and field validation.

Check the legacy upgrade review queue and the schema 7 connection changes and the operator CSV columns described in DEPLOY.md. For a commercial evaluation use PILOT.md. Results in the interactive demo are fictional.
