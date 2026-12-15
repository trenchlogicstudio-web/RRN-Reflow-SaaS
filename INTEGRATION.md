# RRN 0.6.1 | Connecting the front desk and the calendar

Use one service at one location for the first trial. Configure who can provide the care, a weekly window for quiet time and an upgrade that fits. These are business rules. The connected calendar supplies changing busy times. Keep the main booking process for ordinary appointments.

## Pick a source for missed requests

| What staff have | What creates the invitation | What remains manual |
|---|---|---|
| Booking software with a server integration | Its backend calls `POST /api/unavailable` after a specific time is refused. It receives the link for the existing conversation. | A provider or operator must wire the event and decide how to deliver the reply. |
| A phone enquiry and a connected calendar | In **Missed booking**, choose the service, date and time, enter the phone or email, then create the link. RRN requires a busy overlap. | Copy the private reply to this client. |
| A phone enquiry without a compatible calendar | Check the main diary, enter the same details and explicitly attest to unavailability. | Check and record appointments and changes in that diary. |

A calendar shows occupancy. It cannot say who asked, whether the client was refused or why. RRN does not monitor calls, scrape an inbox or infer an enquiry from a busy day. With a connected calendar, a free requested interval rejects the upgrade even if a check box or an upstream event says otherwise. Use the normal booking process. If the calendar is genuinely unavailable, resolve the connection before making commitments.

## Configure an installation

1. Sign in as the owner of an ordinary test salon. Open **Missed booking** at `/app/recovery`. Copy the 27-character **Connection ID**. Use the service ID from the salon's own service URL. Demo salons are isolated and skip external connections.
2. For busy-time checks, enable the Google Calendar API for a project you control. Create a service account. Give its email permission to change events on one dedicated calendar in the salon's time zone. Use a different calendar for every connection. Synchronize the actual staffed resource, including its other reservations and blocked time. Never connect a calendar with unrelated personal events. Keep internal preparation and cleanup buffers outside the advertised service.
3. Set `GOOGLE_SERVICE_ACCOUNT_JSON` to the service account JSON, including `client_email` and the PEM `private_key`. Set `RRN_CONNECTORS` to a JSON object with the connection ID as key. Use a secret store in production. Do not put credentials in source, browser code, logs or a downloadable package. Restart the application after provisioning.
4. Each entry accepts `calendar`, `secret` or both. Omit `secret` for front desk operation only. Omit `calendar` for a trusted upstream event without automatic calendar writes. Use an independent random secret of at least 32 characters per salon. Never reuse an admin password, application pepper or calendar credential.
5. Run the acceptance checks below before serving customers. The first use pins the calendar ID by hash. Removing or replacing the mapping then blocks affected checks. To rotate credentials keep the same calendar. For a calendar change stop new requests, reconcile all outstanding events, back up and plan a controlled migration. Removing a mapping alone does not migrate any appointments.

Example structure with placeholders only

```json
{
  "REPLACE_WITH_CONNECTION_ID": {
    "calendar": "resource@example.invalid",
    "secret": "REPLACE_WITH_A_UNIQUE_RANDOM_SECRET"
  }
}
```

## Connect the booking system

Use HTTPS from a trusted server. The event identifier must be unique per salon and enquiry. Use 6–120 ASCII letters, numbers, dots, colons, underscores or hyphens. Use a future local date within 180 days and a 24-hour local start. Supply the same email or full international phone number the customer will enter. Replace the illustrative date with a future busy interval. The body limit is 4 KiB.

```http
POST /api/unavailable HTTP/1.1
Authorization: Bearer <per-salon secret>
X-RRN-Connection: <owner connection ID>
Content-Type: application/json

{"type":"slot.unavailable","event_id":"refusal-000117","service":1,"date":"2027-01-09","start":"11:00","contact":"visitor@example.org"}
```

HTTP 201 returns an object with `url`, `expires`, `proof` and `service`. Display the URL only in the customer's existing conversation. RRN creates the link. Delivery is up to the caller. Prevent URL logging in proxies and analytics. Store the response securely until delivered. Do not send the address book, full calendar or unnecessary client details.

- `proof` is `calendar` for a checked overlap, `booking_system` for an authenticated event alone or `front_desk` for a manual attestation.
- HTTP 400 indicates invalid input, 401 failed integration authentication and 403 lack of access. HTTP 409 includes free time, active or recent invitations and duplicate event IDs. HTTP 429 limits traffic. HTTP 503 indicates an unavailable calendar. Never convert an error into a booking.
- Duplicate event IDs are rejected while retained. A lost response does not return the original private link. Check active invitations and revoke an unused one before manually reissuing to the verified contact. Do not synthesize another event to override a refusal.
- The public service page and QR code offer only the waitlist. A private invitation is valid for 24 hours and bound to the source salon, service terms and normalized phone or email. A successful upgraded request consumes it even if later canceled. A failed slot acquisition does not. Use the same browser with first-party cookies enabled.
- A new benefit is restricted for 30 days for that contact at both the referring and receiving salon. Invitation identifiers are hashed. Matching uses a keyed digest. The underlying appointment still has ordinary client data. Invitation records are pruned during maintenance after the retention window. Keep `AUTH_PEPPER` stable. Pre-0.6 visits are not retroactively matched.
- This gate checks a supplied contact, without SMS verification or a cross-provider identity register. Different addresses or numbers, inconsistent phone formats, staff misuse and an ordinary booking elsewhere can still affect measured results. A busy time can be requested by an existing client. Exclude routine renewals and changes to an existing reservation when issuing invitations.

## Calendar behavior and limits

One linked location reserves **one exclusive resource**. A higher pooled capacity is capped at one in connected mode. Do not attach a pooled multi-stylist diary. Unconnected locations use the configured windows and local capacity. Confirm staffing, room and equipment separately.

RRN queries the full interval, including the upgrade, during search, submission and confirmation. Busy all-day and recurring events block availability. Free events do not. A pending request holds local capacity. Confirmation writes a private busy event containing only a reference, times and technical identifiers. A stable ID allows the same confirmation to be retried after a missing response. Never add a second manual block to that same calendar.

A cancellation releases the corresponding event. In SaaS, a reschedule releases the old event and needs fresh confirmation before the replacement is written. Deletion uses the event version. Failed operations can require a retry. Run scheduled maintenance and check **Missed booking → Check calendar**. Reconciliation processes up to 12 entries per pass. Compare flagged references to the source diary. If somebody moves an event externally, resolve the discrepancy with the desk. RRN will not silently move the client's appointment or delete a mismatched event. Verify that the old block is gone after any cancellation.

Two independent booking systems cannot commit a reservation in a single transaction here. An outside edit can still race a check. An external provider may delay propagation. Check its actual diary before confirmation when using an indirect link. An event on Google blocks time. A provider can still require a native client record, payment or check-in.

## Provider boundaries

- [Fresha calendar setup](https://www.fresha.com/help-center/knowledge-base/calendar/101373-link-an-external-calendar-to-fresha) describes Google two-way sync, imported blocked time and up to 15 minutes for syncing. Check that both directions reach the selected resource and avoid a feed loop. This route depends on the salon's configuration.
- [Booksy calendar import](https://support.booksy.com/hc/en-ie/articles/17499276381458-Can-I-import-my-external-calendar-to-Booksy) describes importing a calendar. An imported file alone cannot support current occupancy checks. The package includes no direct Fresha, Booksy or Treatwell adapter. For any unsupported system, use the manual path until its integration is verified.
- Google references for [service account authorization](https://developers.google.com/identity/protocols/oauth2/service-account), [reading events](https://developers.google.com/workspace/calendar/api/v3/reference/events/list), [inserting events](https://developers.google.com/workspace/calendar/api/v3/reference/events/insert) and [deletion](https://developers.google.com/workspace/calendar/api/v3/reference/events/delete).

## Acceptance before a pilot

Use only dedicated test data. Verify a free time produces no upgrade, a busy one accepts a private invitation and a public link offers only waiting. Try reusing the link and changing the contact. Create a conflict after submission and check that confirmation fails. Remove the conflict, retry, and check there is exactly one matching block in Google and the primary diary. Cancel, verify release in both systems and time the delay. Simulate an outage before taking real requests. If the provider cannot keep availability current, retain manual checks or pause this route.
