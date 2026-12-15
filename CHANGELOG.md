# Changelog

## 0.6.1 — 2026-12-13

- Fix every form in a real browser. 0.6.0 served `Referrer-Policy: no-referrer`. Under that policy browsers send `Origin: null` with a form post, so the cross-site guard answered 403 to log-in, sign-up, the live demo, client requests and every dashboard action. Pages use `same-origin` again, as in 0.4.2. Other sites still receive no referrer.
- Add a test that posts a form with the Origin a browser derives from the served policy. It fails on 0.6.0. 180 tests.
- No schema, engine or offline demo change. The offline demo remains 0.6.0.
- Open-source edition, as since 0.3.2: MIT `LICENSE`, a copyright and `SPDX-License-Identifier: MIT` line in every source file, the Worker bundle and the offline demo, licence and author in `package.json`, and no `LISTING.md` or `SHA256SUMS.txt`. CI keeps the 0.3.2 workflow on Node.js 22.13.0, 22.x, 24.x and 26.x.

## 0.6.0 — 2026-12-12

- Restrict public pages to the waitlist. Issue a private, contact-bound request after a missed booking, with a 24-hour expiry and a 30-day reuse limit.
- Accept authenticated unavailability events, check one Google Calendar resource, write a block on confirmation and reconcile failed releases.
- Apply schema 7 on first use. Preserve existing visits and management links. See DEPLOY.md and INTEGRATION.md.
- Add single-use salon introductions, approved Nexus pairings, completion-based referral balances and direct settlement acknowledgement. Require fresh approval of legacy zero-fee partner routes. The offline demo includes conflict and fee scenarios.

## 0.5.0 — 2026-12-12

- Pair each template service with relevant extra care. Explicitly choose scope and whether treatments can combine. Exclude duplicate names from a bundle.
- Check full visit duration and eligible hours. Show effective listed value per hour and provide a service-specific reply for a missed booking.
- Offer the waitlist as a client choice, recheck menu terms, cap new holds at the visit start and request review before a currency change.
- Apply schema 6 automatically. Owners must review ambiguous extras from older menus. See DEPLOY.md for upgrade and export details.
- Filter by latest finish across searches, referrals and changes. Require explicit review on both sides for different service names.
- Apply the quoted cancellation notice and stop post-start cancellations. Separate currencies in the operator summary and exclude no-shows from booked amounts.

## 0.4.2 — 2026-12-05

- Return a receipt for a repeated booking or waitlist form, including the last chair and simultaneous submissions. The private management link is issued only on the original successful submission.
- Show labeled view and event counts for the last 30 days on the salon and operator dashboards.
- Link the public landing page to the English partner-booking walkthrough. The hosted page, same-origin assets and standalone HTML download ship inside the Worker.
- Offer the Central waitlist alongside partner availability, reopen only Central, and identify break-even above 100% at the selected volume.
- Database schema 5. Existing requests, signed audit records and links continue to work.


## 0.4.1 — 2026-12-04

- **Invitations can no longer block a salon.** In 0.4.0 any account could fill another salon's 100 connection places with waiting invitations, so real partners were refused for as long as the sender kept re-inviting. Waiting invitations now count against the sender: at most ten unanswered invitations per salon and three to the same salon. The 100 limit counts confirmed connections only and is checked again at approval. The receiving owner can block a salon, which removes its waiting invitations and stops new ones until it is unblocked.
- **Signed audit chain.** Fingerprints are now HMAC-SHA256 with a key derived from `AUTH_PEPPER`, which the database does not hold. In 0.4.0 anyone able to write to the database could change an old entry and recompute the plain SHA-256 chain. Entries written before 0.4.1 stay valid as the start of a chain; the first signed entry seals them and a plain entry after a signed one is reported. The audit page says whether the chain is signed. Removing the newest entries still needs an outside copy of the latest fingerprint to be noticed.
- **Lemon Squeezy verification.** Subscription lookups now send `Accept: application/vnd.api+json`, as the Lemon Squeezy API requires. 0.4.0 sent `application/json`; production billing re-reads every subscription before changing access, so a refused lookup would have left paying salons inactive.
- **One access guard.** Every dashboard route goes through `protectedRoute` in `src/routes/util.js`: owner-only unless opened to staff with `{ staff: true }`. 0.4.0 had two wrappers with different rules (a path pattern in one, a flag in the other). Staff access is unchanged; `test/access.test.js` pins it for every route.
- **Product name.** `PRODUCT_NAME` defaults to `RRN`. Set `PRODUCT_NAME=Reflow` to keep the previous name.
- **One house style.** The files written densely in 0.3 and 0.4 now follow the formatting of the rest of the code. `test/style.test.js` checks spacing and one statement per line without any package.
- Schema 5: `route_blocks` table, an index for waiting invitations and `events.alg`. 144 tests.

## 0.4.0 — 2026-12-03

- Implemented Relay and Nexus with explicit bilateral service approval, live availability, one-hop routing, ranking and destination-only client details.
- Added day and start-time filtering, private waitlist conversion, channel reporting and repeat-submission handling.
- Fixed pooled-chair overcounting, full-catalog bundle selection and daylight-saving search. Extended quoted terms to currency, upgrades, location and policy.
- Added an offline demonstration, a contribution calculator and a tested SQLite snapshot and restore utility.
- Migrates schema 3 to 4. See README.md, DEPLOY.md and QA_REPORT.md.

## 0.3.2 — 2026-11-20

- Open-source release under the MIT License (`LICENSE`). Every source file and the Worker bundle carry a copyright and `SPDX-License-Identifier: MIT` line; `package.json` names the licence and the author.
- Removed the draft marketplace listing (`LISTING.md`) and the paragraph about a sale from `HANDOVER.md`. `SHA256SUMS.txt` is no longer shipped: in a git repository every file is already identified by its content.
- `QA_REPORT.md` is in English.
- CI on `actions/checkout@v7` and `actions/setup-node@v7`, Node.js 22.13.0, 22.x, 24.x and 26.x.
- No change to behaviour, schema or translations. Rebuilt Worker; `TEST_RESULTS.txt` regenerated.
- Verified: 105 of 105 tests pass on Node.js 22.13.0, 22.23.4, 24 and 26, and the bundle builds byte for byte the same on all of them; see `QA_REPORT.md`.

## 0.3.1 — 2026-11-16

- A request now carries the price and the total duration the client was shown (`src/quote.js`). Before, a request sent from a page that had since changed was stored at the new terms: a client who saw €40 was recorded at €80 when the salon raised the price in between. Such a request is now refused with the existing "That time was just taken or has changed" answer and the current offers; rescheduling follows the same rule.
- The two invariants were never broken by this: the stored price was always the standard price and the added time always at least 30%. What changed is that the stored terms are now the terms the client chose.
- Added 4 regression tests (`test/quote.test.js`): changed price, changed duration, a choice without its quote, and rescheduling from a stale page. 105 tests in total.
- Rebuilt Worker; `SHA256SUMS.txt` and `TEST_RESULTS.txt` regenerated.

## 0.3.0 — 2026-10-27

- Added searchable appointments, completed/no-show outcomes, client cancellation/rescheduling, time blocks and booking policy.
- Added owner/staff permissions, single-use invitations, email verification and account management.
- Enforced capacity atomically during creation, confirmation and rescheduling; added revision guards and temporary hold expiry.
- Added provider verification, price/mode checks, subscription ownership and event ordering; unpaid checkout no longer activates access and past-due access is bounded.
- Raised password cost to 100,000; added pepper, legacy upgrade and concurrency-safe password change/reset handling.
- Added revision-aware mail, retry keys, cancellation notifications and reminders.
- Distinguished booked/completed service values from collected revenue and added production readiness checks.
- Added 22 regression tests, updated six dictionaries to 617 keys, refreshed deployment/handover docs and supplied env example, Dockerfile and CI.
- Rebuilt Worker. See QA_REPORT.md for results and limitations.

## 0.2.1 baseline

Supplied baseline: Reflow engine, salon setup, translated public/dashboard pages, webhook handlers, mail outbox, QR/calendar/export utilities, operator console and dependency-free build. Earlier verification claims are not carried forward as evidence for this release.
