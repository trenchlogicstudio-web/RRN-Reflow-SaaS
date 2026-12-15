# RRN 0.6.1 · Reflow, Relay and Nexus

RRN helps salons offer a longer appointment at the usual price when a client cannot get the time they wanted. A 45-minute €40 cut can become a 60-minute €40 appointment with a conditioning treatment. The receiving salon chooses the upgrade and confirms the request. Each offer adds at least 30% to the standard service time.

Reflow, Relay and Nexus are the three modules of RRN. The name shown to salons and clients comes from `PRODUCT_NAME` and is `RRN` unless you set another.

This is a tested source-code release, open source under the [MIT License](LICENSE). No operated business, customers, revenue, domain, hosting or provider account is included or implied.

## When someone cannot book

Use the existing booking process for every ordinary appointment. Configure a meaningful service upgrade and a window that tends to go unused. The public menu and QR code can take a waitlist enquiry. Only a private invitation unlocks upgraded times for a real salon.

1. Ask for the customer's preferred time. If it is free, offer the regular appointment. If it is taken, open **Missed booking**. Enter the original service, time and contact. A connected calendar checks occupancy. A desk without a connection must verify the refusal. A participating booking platform can instead request a link from `POST /api/unavailable`.
2. Give the private reply only to that person. It expires in 24 hours. One submitted upgraded request consumes the invitation and starts a 30-day limit per contact at both locations. The limit still applies after cancellation. Copying the public URL or changing the contact cannot redeem a new offer.
3. The receiving salon checks skills, equipment and the entire visit. On confirmation, RRN writes a private busy event to its connected Google Calendar. Without a connection, the desk still reconciles the appointment with its main diary. A calendar error blocks a connected confirmation.

Read [INTEGRATION.md](INTEGRATION.md) for provisioning, an example request, restrictions and acceptance tests. The optional Google connection supports one bookable resource per location. The booking system must send a refusal or the desk must record it. There is no built-in vendor-specific access to Fresha, Booksy or Treatwell. A public demo uses fictional accounts to illustrate the process.

Each template row pairs one service with a specific treatment. Edit these examples to match actual work and enter your own prices. Hiding the parent in setup drops its treatment. For a manual upgrade, select the service it belongs to. Use all services only for care you can deliver on every item in the catalog. Allow combinations only for extras that can all be delivered in one visit. Matching labels cannot be counted twice. RRN chooses the shortest qualifying combination, then the fewest items and a stable ID order.

Check the service preview for total duration, a matching weekly window and the change in listed value per chair-hour. A weekly match is a planning check. Actual offers still need free capacity and notice. In manual mode a service window restricts eligibility while chairs are pooled. Overlapping entries are not separate staff rosters. Leave time for cleanup and confirm the therapist, equipment and main calendar for the full interval before accepting. If a request expires, remove any tentative external entry.

A hold ends at the earlier of the configured deadline and the appointment start. The waitlist reserves no time or price. Old all-service extras can require review after an upgrade. Read `DEPLOY.md` before using an existing database.

## Try it

**On a phone** open `dist/RRN_Demo_EN.html` in a browser with JavaScript enabled. Under **Who has space?** choose **Only partners have space**. Select a visit, confirm it at the front desk, then record its completion. **Economics** lets you change the proportion of genuinely additional visits, upgrade costs, displaced margin and fixed costs. The English demo runs offline with fictional salons and resets on reload. The same demo also ships as its own project with its own build.

**For the complete application** use Node.js 22.13 or newer and run the following in the extracted project directory. The application has zero external npm dependencies.

```sh
npm start
```

Open http://127.0.0.1:8787. Persistent local data is stored in `data/local.sqlite`. The landing page offers a live single-salon demo and an English partner-booking walkthrough under **Connections**. The walkthrough opens at `/demo/network` with two partners and the waitlist at the original salon. `/dist/RRN_Demo_EN.html` downloads the same offline file supplied in the ZIP. Create separate ordinary test accounts to exercise bilateral invitations. Use a different browser profile for each owner.

## What each module does

| Module | When a client uses it | Where the request goes |
|---|---|---|
| Reflow | The original salon has a suitable quiet window | Its own owner or staff |
| Relay | A sister location has an approved matching service | The chosen sister location |
| Nexus | An independent partner can take the appointment | The chosen partner, ordered by recorded reliability among eligible partners |

Clients can filter the next 14 local dates and specify the earliest start and latest finish. The default search shows up to three different dates. Selecting a date shows up to three starts on that day. Clients can see eligible partners or choose the local waitlist even when local slots exist. Clients who waitlisted through a valid invitation can use their private status link to request a newly free local time. Public waitlist enquiries require ordinary staff follow-up. The app keeps the same reference, asks for renewed consent and sends the new request to the salon for confirmation.

## Connect two locations

Start with Reflow at one salon. For a group, trial Relay with another location that has spare staff time. Offer independent Nexus referrals only with a named partner and a reason for both owners to participate. RRN can be used with an empty network. An owner can use **Connections → Invite a new location** to create a private introduction. A second owner can sign up or sign in, return to that link and introduce the location once within seven days. Creating the link sends nothing. An introduction does not authorize referrals.

1. Give each location a public address and use the same currency and time zone. Set the destination upgrade and quiet hours. Choose equivalent services explicitly when names differ. Both owners must check that the work is comparable.
2. In **Connections** select the service, the receiving salon’s code and a route. Relay requires equal base price and duration, with no commission. For Nexus the destination can have a lower or equal price and equal or longer base duration. It charges its own published price, with at least 30% additional care on its own base duration.
3. Nexus proposes a 5% referral fee. Choose an integer from 1% to 25%. Review the receiving price, service, duration and fee at both locations. The second owner must approve before any new referral. Verify the agreement using a new **Missed booking** invitation at the source.
4. The client chooses the location. The destination handles consent, confirmation and completion. The referring owner sees aggregate results and an amount due only after the receiving salon marks the visit completed. At €38, 5% is €1.90. A cancellation or no-show earns zero. Disconnecting preserves existing obligations.
5. Settle directly between the salons. Only the referring owner can acknowledge the outstanding balance for that pair and currency after receiving payment. A changed balance requires a fresh review. This release cannot collect money, verify that the destination reported attendance honestly, or resolve refunds and disputes. Agree on evidence and settlement timing in advance.

Each service supports up to three destinations. A salon can have up to ten unanswered invitations out at a time, and up to three to the same salon. A destination can hold up to 100 confirmed connections; waiting invitations do not use that capacity. Invitations expire after seven days. Either owner can remove a connection. The receiving owner can **Block salon** on an invitation: its waiting invitations disappear and it cannot invite again until the owner selects **Unblock**. Price, name, duration, currency, time zone or address changes suspend incompatible listings. Existing holds and confirmed appointments have their own lifecycle. To route in both directions, the owners approve a second connection. Relay uses the relationship chosen by the two owners. Each location has its own account, catalog, calendar and billing status.

Local development enables connections by default. Production requires `NETWORK_MODE=on` for new referrals. Setting it to `off` disables discovery and new referred bookings. Local reservations and existing clients’ management links continue to operate. Relay and Nexus use the existing salon subscription eligibility. The pilot adds no separate tier charge.

## How priority and value are measured

Eligible sister locations are ordered by their earliest offer. Nexus uses requests created in the last 90 days. Completed visits count positively. Declines, expirations and salon cancellations count negatively. Client cancellations and no-shows are excluded from priority. The score is `(completions + 2) / (completions + misses + 4)`. New partners start at 50%. Ties use time and connection ID. Operators record outcomes, so the score depends on consistent reporting.

Each receiving owner sees requests, waitlist conversions, completions, no-shows, completed service value, delivered extra minutes and value per completed hour by channel and currency. Value per hour divides completed service value by total delivered time, including upgrades. The payment ledger covers referral balances only. Confirm actual customer receipts and refunds in the point of sale. The calendar connection checks one resource per salon. See INTEGRATION.md for limitations.

## Included operations

Weekly pooled-chair capacity, external-booking blocks, expiring holds, cancellation, rescheduling, owner and staff roles, single-use team invitations, verification and password reset, email outbox and reminders, QR sharing, calendar downloads and feeds, CSV export, billing integrations, operator diagnostics, a signed audit chain and personal-data retention. The web application supports English, German, French, Spanish, Italian, Brazilian Portuguese and Dutch.

Every dashboard page belongs to the owner unless it is opened to staff on purpose; `test/access.test.js` lists who may open each address. The audit chain is signed with a key derived from `AUTH_PEPPER`, so database access alone cannot rewrite it. Removing the newest entries can only be noticed against a copy of the latest fingerprint, which the audit page shows.

```sh
npm run build
npm test
node scripts/snapshot.js data/local.sqlite backup.sqlite
```

`DEPLOY.md` covers configuration, deployment and restoration. `QA_REPORT.md` describes the executed checks. `PILOT.md` gives a field measurement plan. `CHANGELOG.md` records compatibility changes. Keep `src/`, the three `engines/`, the demo sources and `dist/` together. Schema version 7 applies automatically to existing files. The standalone SQL export in `dist/schema.sql` contains the original base schema only.

`npm test` also runs `test/style.test.js`, a dependency-free check that the application code keeps one house style.

Reopening a salon or offer page adds another page view. The owner and operator dashboards show these as counts alongside requests and confirmations. Repeating a submitted form returns a receipt while keeping the original booking status link private.

## License

[MIT](LICENSE) — Copyright (c) 2026 Miloš Petrović (Trench Logic Studio). Provided as is, without warranty, support or maintenance commitments. Reflow, Relay and Nexus are the names of the three engines in `engines/`.

**Trench Logic Studio** — Miloš Petrović · milos@trench-logic.com · trenchlogicstudio.com
