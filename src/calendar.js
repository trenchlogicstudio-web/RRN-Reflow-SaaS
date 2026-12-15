// Copyright (c) 2026 Miloš Petrović (Trench Logic Studio) · SPDX-License-Identifier: MIT
// One shared resource calendar per connected location. External busy periods
// block this resource in full. Never take a calendar id or URL from a form.
import { sha256Hex, bytesToB64url, b64urlToBytes } from './crypto.js';
import { HttpError } from './http.js';
import { localToUtc, localNow, addDays } from './time.js';
import { salonById } from './repo.js';

const auth = 'https://oauth2.googleapis.com/token';
const api = 'https://www.googleapis.com/calendar/v3/calendars/';
const bytes = s => new TextEncoder().encode(s);
const encode = obj => bytesToB64url(bytes(JSON.stringify(obj)));

function offline() {
  return new HttpError(503, 'Calendar unavailable. No time was confirmed. Please try again.');
}

function conflict() {
  return new HttpError(409, 'The calendar has changed. Check this time before confirming.');
}

export function mapping(env, salon) {
  if (salon.is_demo) return {};
  try {
    const all = JSON.parse(env.RRN_CONNECTORS || '{}');
    const cfg = salon.connector_id && all[salon.connector_id] || {};
    if (salon.calendar_bound && !cfg.calendar) throw offline();
    if (cfg.calendar && Object.values(all).filter(v => v.calendar === cfg.calendar).length !== 1) throw offline();
    if (cfg.secret && Object.values(all).filter(v => v.secret === cfg.secret).length !== 1) throw offline();
    return cfg;
  } catch {
    throw offline();
  }
}

async function access(c) {
  // Cache only in this invocation, never across operators or deployments.
  if (c.calendarAccess) return c.calendarAccess;
  c.calendarAccess = (async () => {
    try {
      const account = JSON.parse(c.env.GOOGLE_SERVICE_ACCOUNT_JSON);
      const now = Math.floor(+c.now / 1000);
      const head = encode({ alg: 'RS256', typ: 'JWT' });
      const claim = encode({ iss: account.client_email, scope: 'https://www.googleapis.com/auth/calendar.events',
        aud: auth, iat: now, exp: now + 1800 });
      const message = head + '.' + claim;
      const raw = account.private_key.replace(/-----[^-]+-----|\s/g, '');
      const key = await crypto.subtle.importKey('pkcs8', b64urlToBytes(raw.replace(/=+$/, '')),
        { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']);
      const signature = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, bytes(message));
      const assertion = message + '.' + bytesToB64url(new Uint8Array(signature));
      const res = await c.fetch(auth, { method: 'POST', redirect: 'error', signal: AbortSignal.timeout(7000),
        body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion }) });
      if (!res.ok) throw offline();
      const data = await res.json();
      if (!data.access_token) throw offline();
      return data.access_token;
    } catch {
      throw offline();
    }
  })();
  return c.calendarAccess;
}

async function call(c, calendar, path, method = 'GET', body, etag) {
  try {
    const headers = { authorization: 'Bearer ' + await access(c), 'content-type': 'application/json' };
    if (etag) headers['if-match'] = etag;
    const reply = await c.fetch(api + encodeURIComponent(calendar) + '/events' + path, {
      method, headers, body: body ? JSON.stringify(body) : undefined, redirect: 'error', signal: AbortSignal.timeout(7000),
    });
    if (method === 'POST' && reply.status === 409) return null;
    if (path.startsWith('/') && [404, 410].includes(reply.status)) return null;
    if (!reply.ok) throw offline();
    return reply.status === 204 ? {} : await reply.json();
  } catch {
    throw offline();
  }
}

async function calendarFor(c, salon) {
  const { calendar } = mapping(c.env, salon);
  if (!calendar) return null;
  const hash = await sha256Hex(calendar);
  if (salon.calendar_bound !== hash) {
    if (salon.calendar_bound) throw offline();
    const saved = await c.db.prepare('UPDATE salons SET calendar_bound = ? WHERE id = ? AND (calendar_bound IS NULL OR calendar_bound = ?)')
      .bind(hash, salon.id, hash).run();
    if (!saved.meta.changes) throw offline();
    salon.calendar_bound = hash;
  }
  return calendar;
}

function instant(value, zone) {
  if (value?.date) return +localToUtc(value.date, 0, zone);
  if (value?.dateTime && /(?:Z|[+-]\d\d:\d\d)$/i.test(value.dateTime)) return Date.parse(value.dateTime);
  return NaN;
}

function range(salon, slot) {
  return [+localToUtc(slot.slot_date, slot.start_min, salon.timezone), +localToUtc(slot.slot_date, slot.end_min, salon.timezone)];
}

async function list(c, salon, calendar, from, until) {
  const query = new URLSearchParams({
    singleEvents: 'true', showDeleted: 'false', maxResults: '500', timeZone: salon.timezone,
    timeMin: new Date(from).toISOString(), timeMax: new Date(until).toISOString(),
    fields: 'nextPageToken,items(id,status,start,end,transparency,extendedProperties/private)',
  });
  const periods = [];
  for (let i = 0; i < 6; i++) {
    const page = await call(c, calendar, '?' + query);
    if (!Array.isArray(page?.items)) throw offline();
    for (const event of page.items) {
      if (event.status === 'cancelled' || event.transparency === 'transparent') continue;
      const start = instant(event.start, salon.timezone), end = instant(event.end, salon.timezone);
      if (!Number.isFinite(start) || !Number.isFinite(end) || end <= start) throw offline();
      if (start < until && end > from) periods.push({ start, end, id: event.id, marker: event.extendedProperties?.private?.rrn });
    }
    if (!page.nextPageToken) return periods;
    query.set('pageToken', page.nextPageToken);
  }
  throw offline();
}

export async function missedSlot(c, salon, slot) {
  const calendar = await calendarFor(c, salon);
  if (!calendar) return null;
  const [start, end] = range(salon, slot);
  return (await list(c, salon, calendar, start, end)).length > 0;
}

export async function calendarWindows(c, salon, windows, busy, date, days, exclude = null) {
  const calendar = await calendarFor(c, salon);
  if (!calendar) return windows;
  const start = +localToUtc(date, 0, salon.timezone);
  const finish = +localToUtc(addDays(date, days), 0, salon.timezone);
  const own = exclude && await c.db.prepare("SELECT event_id FROM calendar_entries WHERE request_id = ? AND revision = ? AND state = 'active'")
    .bind(exclude.id, exclude.revision).first('event_id');
  for (const period of await list(c, salon, calendar, start, finish)) {
    if (own && period.id === own && period.marker === own) continue;
    const first = localNow(salon.timezone, new Date(Math.max(start, period.start)));
    const last = localNow(salon.timezone, new Date(Math.min(finish, period.end) - 1));
    for (let day = first.date; day <= last.date; day = addDays(day, 1)) {
      const lo = day === first.date ? first.min : 0, hi = day === last.date ? last.min + 1 : 1440;
      busy.push({ slot_date: day, start_min: hi > lo ? lo : 0, end_min: hi > lo ? hi : 1440, units: 50 });
    }
  }
  return windows.map(row => ({ ...row, capacity: 1 }));
}

function matches(event, row) {
  return event?.id === row.event_id && event.extendedProperties?.private?.rrn === row.event_id &&
    event.status !== 'cancelled' && event.transparency !== 'transparent' &&
    Date.parse(event.start?.dateTime) === Date.parse(row.start_at) && Date.parse(event.end?.dateTime) === Date.parse(row.end_at);
}

// Reserve remotely before confirming locally. The durable intent also covers
// an accepted remote write followed by a lost response or a worker crash.
export async function reserveCalendar(c, salon, r) {
  const calendar = await calendarFor(c, salon);
  if (!calendar) return null;
  const [start, end] = range(salon, r);
  const id = await sha256Hex('rrn-event-' + r.token + '-' + (r.revision + 1));
  const row = { event_id: id, start_at: new Date(start).toISOString(), end_at: new Date(end).toISOString() };
  const periods = await list(c, salon, calendar, start, end);
  if (periods.some(x => x.id !== id || x.marker !== id)) throw conflict();
  const stamp = c.now.toISOString();
  const inserted = await c.db.prepare(`INSERT INTO calendar_entries(event_id,salon_id,request_id,revision,calendar_hash,start_at,end_at,state,touched)
    SELECT ?,?,?,?,?,?,?,'writing',? WHERE EXISTS(SELECT 1 FROM requests WHERE id = ? AND revision = ? AND status = 'pending')
    ON CONFLICT(event_id) DO UPDATE SET state = 'writing', touched = excluded.touched
      WHERE calendar_entries.state IN ('retry','writing') AND (calendar_entries.state = 'retry' OR calendar_entries.touched < ?)`)
    .bind(id, salon.id, r.id, r.revision + 1, salon.calendar_bound, row.start_at, row.end_at, stamp, r.id, r.revision,
      new Date(+c.now - 120000).toISOString()).run();
  if (!inserted.meta.changes) throw conflict();
  try {
    const resource = { id, summary: 'RRN ' + r.ref, visibility: 'private', transparency: 'opaque',
      start: { dateTime: row.start_at }, end: { dateTime: row.end_at }, extendedProperties: { private: { rrn: id } },
      reminders: { useDefault: false } };
    const event = await call(c, calendar, '?sendUpdates=none', 'POST', resource) || await call(c, calendar, '/' + id);
    if (!matches(event, row)) throw conflict();
    const verify = await list(c, salon, calendar, start, end);
    if (verify.some(p => p.id !== id || p.marker !== id)) throw conflict();
    return id;
  } catch (err) {
    await c.db.prepare("UPDATE calendar_entries SET state = 'retry' WHERE event_id = ? AND state = 'writing'").bind(id).run();
    throw err;
  }
}

// Resolve abandoned writes and release canceled or moved appointments.
// Confirmed appointments are never silently changed by a third-party edit.
export async function reconcileCalendar(c, salonId = null, inspect = false) {
  const stamp = c.now.toISOString();
  const rows = await c.db.prepare(`SELECT j.*,r.status,r.revision AS current_revision,r.outcome FROM calendar_entries j
    JOIN requests r ON r.id = j.request_id
    WHERE (? IS NULL OR j.salon_id = ?) AND j.end_at > ? AND
      (j.state <> 'writing' OR j.touched < ?) AND
      (j.state <> 'active' OR r.status <> 'confirmed' OR r.revision <> j.revision OR ? = 1)
    ORDER BY j.touched LIMIT 12`).bind(salonId, salonId, stamp, new Date(+c.now - 120000).toISOString(), inspect ? 1 : 0).all();
  for (const row of rows.results) {
    const live = row.status === 'confirmed' && row.current_revision === row.revision;
    try {
      const salon = await salonById(c.db, row.salon_id);
      const calendar = await calendarFor(c, salon);
      if (!calendar || salon.calendar_bound !== row.calendar_hash) throw offline();
      const event = await call(c, calendar, '/' + row.event_id);
      if (live) {
        if (!matches(event, row)) throw conflict();
        await c.db.prepare("UPDATE calendar_entries SET state = 'active', touched = ? WHERE event_id = ?").bind(stamp, row.event_id).run();
        continue;
      }
      if (row.status === 'pending' && row.current_revision + 1 === row.revision) {
        // A retry uses the same id. Keep its intent until decline or hold expiry.
        await c.db.prepare("UPDATE calendar_entries SET state = 'retry', touched = ? WHERE event_id = ? AND touched = ?")
          .bind(stamp, row.event_id, row.touched).run();
        continue;
      }
      if (event && event.status !== 'cancelled') {
        if (!matches(event, row) || !event.etag) throw conflict();
        await call(c, calendar, '/' + row.event_id + '?sendUpdates=none', 'DELETE', undefined, event.etag);
      }
      await c.db.prepare('DELETE FROM calendar_entries WHERE event_id = ?').bind(row.event_id).run();
    } catch {
      await c.db.prepare("UPDATE calendar_entries SET state = 'review', touched = ? WHERE event_id = ?").bind(stamp, row.event_id).run();
    }
  }
}

