# RRN 0.6.1 | SAAS verification

13 December 2026 · Linux · Node.js 22.23.5 · Chrome 158

0.6.1 corrects one regression from 0.6.0. Every page was served with `Referrer-Policy: no-referrer`. Under that policy a browser sends `Origin: null` with a form post, and the cross-site guard refused every form with 403. Pages use `same-origin` again, as in 0.4.2 and earlier. Nothing stored, no engine and no part of the offline demo changed.

## Executed checks

- **180 of 180 automated tests passed**, none skipped. See `TEST_RESULTS.txt`. Two consecutive `npm run build` runs produced identical `dist/` files. Apart from its copyright lines, the offline HTML is the file in the RRN Demo 0.6.0 package.
- The 0.6.0 package was first checked in headless Chrome 158. The live demo button and the login form sent `Origin: null` and received 403. The packaged `scripts/browser_check.py` stopped with 403 at the first form.
- A new test, `same-site forms work in a browser`, derives the Origin a browser would send from each page's policy and posts the login form with it. It fails on 0.6.0 and passes on 0.6.1.
- On 0.6.1 `scripts/browser_check.py` passed in Chrome 158: the offline tour, then owner review, approval, referral, request, confirmation and reschedule, and 200 viewport checks at 320, 390, 768 and 1280 CSS pixels with no page errors.
- A separate walkthrough in Chrome 158 used only real forms: sign-up, guided setup, a missed booking with a private link, the client's request on a phone-sized screen, the owner's confirmation, the client's confirmed status page, a wrong password and the live demo. Each post carried the page origin. None received 403.
- Open-source edition, checked on 15 December 2026. Apart from the copyright lines, the licence notes in `README.md`, `CHANGELOG.md` and `package.json`, the `HANDOVER.md` reference to `LISTING.md` and the repository's CI workflow, every file equals the private 0.6.1 package, which also carries `LISTING.md` and `SHA256SUMS.txt`. The suite passed again, 180 of 180, two builds matched byte for byte, and `scripts/browser_check.py` and the walkthrough passed again in Chrome 158. GitHub Actions repeats the suite and the byte-for-byte build on Node.js 22.13.0, 22.x, 24.x and 26.x.

Live configuration, providers, deployment and physical devices remain unverified, as recorded below for 0.6.0.

## Verification recorded for 0.6.0

12 December 2026 · Linux · Node.js 24.24.0

The local build completed and **179 of 179 automated tests passed**. No tests were skipped. That run’s `TEST_RESULTS.txt` and `SHA256SUMS.txt` shipped in the 0.6.0 package. Tests use local data. They establish behavior under the stated scenarios, without evidence of customer retention or commercial results.

### Workflows and migration

- Real application routes with a local SQLite database were used for public waitlist access, staff-attested refusals, private invitations, contact mismatch, invalid or revoked invitations, simultaneous claims and event replay. The same contact in different telephone formats at a 28-day interval was blocked. Separate legacy regression fixtures supply a known invitation when exercising unrelated booking logic.
- Calendar tests sign a service-account assertion using an ephemeral RSA key and verify it against the matching public key. A simulated provider exercises full-interval busy checks, all-day and transparent events, free-slot rejection, late conflicts, missing bindings, outages, an accepted write with a lost response, retry without a duplicate, cancellation cleanup and manual edits.
- Separate upgrades from version 0.5.0 tested MVP to MVP, SaaS to SaaS and MVP to SaaS. The original private receipt, confirmed status, existing request fields, owner access, a saved upgrade and the audit check survived the schema 6 to 7 migration.
- Additional checks cover rescheduling and calendar release, the public waitlist shortcut, partner terms, owner approval, one-use introductions, completion after disconnection, rejection of invalid settlement acknowledgements, no fees on no-shows or cancellations, and customer detail separation. The partner example uses a €38 destination price and a €1.90 fee.

### Live configuration still required

`npm run doctor` was run with no production credentials. It correctly flagged the missing public origin, admin secret, password pepper, live sender, email verification and operator identity. The release was not deployed. No live Google account, booking provider, payment, email delivery, D1 database or remote CI was tested. See `INTEGRATION.md` and `DEPLOY.md`. A connected location supports one resource. An external provider can introduce delays or require a separate record.


### Interface checks

The included offline demo was loaded locally in Qt WebEngine on Linux at widths of 320, 390, 768 and 1280 pixels. The client, front desk and economics views fit the viewport without horizontal page scrolling at these widths. The walkthrough checked all four blocked entry cases, the private invitation, conflict and release, a completed referral and the 5% economics calculation. The standalone HTML is identical in the SaaS and demo packages.

The hosted application was tested through HTTP handlers and local data. A full interactive production browser walkthrough is still required.

Physical Android and iOS devices, desktop Chrome, Safari, Firefox, Windows and macOS were not tested in this run.
