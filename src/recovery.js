// Copyright (c) 2026 Miloš Petrović (Trench Logic Studio) · SPDX-License-Identifier: MIT
// A public service URL is never proof that the requested time was unavailable.
import { sha256Hex, randomToken, bytesToB64url } from './crypto.js';
import { cookieName } from './auth.js';
import { HttpError, parseCookies } from './http.js';
import { contactKind } from './validate.js';
import { validSlotInstant } from './availability.js';
import { addDays, localNow, parseTime } from './time.js';
import { getService } from './repo.js';
import { missedSlot } from './calendar.js';
import { writeWithEvent } from './events.js';

const DAY = 86400000;
const enc = new TextEncoder();

export function denied() {
  return new HttpError(403, 'Use the private link and the same phone or email you gave the salon.');
}

export async function contactKey(c, value) {
  const text = String(value || '').trim().normalize('NFKC').toLowerCase();
  if (!contactKind(text) || text.length > 120) throw denied();
  const normal = text.includes('@') ? text : text.replace(/\D/g, '').replace(/^00/, '');
  let pepper = c.config.authPepper;
  if (!pepper) {
    await c.db.prepare("INSERT OR IGNORE INTO meta(key,value) VALUES ('local_recovery_key',?)").bind(randomToken(32)).run();
    pepper = await c.db.prepare("SELECT value FROM meta WHERE key = 'local_recovery_key'").first('value');
  }
  const key = await crypto.subtle.importKey('raw', enc.encode(pepper), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const signed = await crypto.subtle.sign('HMAC', key, enc.encode('rrn-contact-v1:' + normal));
  return bytesToB64url(new Uint8Array(signed));
}

export function serviceTerms(salon, item) {
  return JSON.stringify([item.name, item.price_cents, item.duration_min, salon.currency, salon.timezone]);
}

export async function issue(c, salon, input, event = null) {
  if (!/^[1-9]\d{0,14}$/.test(String(input.service))) throw new HttpError(400, 'Choose a valid option.');
  const item = await getService(c.db, salon.id, Number(input.service));
  const start = parseTime(input.start), day = String(input.date || '');
  const today = localNow(salon.timezone, c.now).date;
  if (!item?.active || start === null || !/^\d{4}-\d\d-\d\d$/.test(day) || day < today || day > addDays(today, 180) ||
      !Number.isFinite(Date.parse(day)) || addDays(day, 0) !== day || start + item.duration_min > 1440) {
    throw new HttpError(400, 'Choose a valid option.');
  }
  const slot = { slot_date: day, start_min: start, end_min: start + item.duration_min };
  if (!validSlotInstant(slot, salon.timezone, +c.now + 1)) throw new HttpError(400, 'Choose a valid option.');
  if (typeof input.contact !== 'string' || !contactKind(input.contact.trim())) throw new HttpError(400, 'Enter a phone number or an email address.');
  const contact = await contactKey(c, input.contact);
  const occupied = await missedSlot(c, salon, slot);
  if (occupied === false) throw new HttpError(409, 'This time is free. Use the regular booking process.');
  if (occupied === null && !event && input.checked !== 'on') throw new HttpError(400, 'Confirm that the requested time is unavailable.');
  const token = randomToken(32);
  const digest = await sha256Hex(token);
  const proof = occupied ? 'calendar' : event ? 'booking_system' : 'front_desk';
  const key = event && await sha256Hex(event);
  const stamp = c.now.toISOString();
  const expires = new Date(+c.now + DAY).toISOString();
  const [stored] = await writeWithEvent(c.db, salon.id, 'recovery.issued', {
    service_id: item.id, proof, by: c.user?.id || null,
  }, () => [c.db.prepare(`INSERT INTO rescue_passes(digest,salon_id,service_id,terms,contact_key,issued_at,
    requested_date,requested_start,proof,event_key,expires_at)
    SELECT ?,?,?,?,?,?,?,?,?,?,? WHERE NOT EXISTS (
      SELECT 1 FROM rescue_passes WHERE (salon_id = ? OR destination = ?) AND contact_key = ?
        AND ((used_at IS NULL AND expires_at > ?) OR used_at > ?))
      AND NOT EXISTS (SELECT 1 FROM rescue_passes WHERE salon_id = ? AND event_key = ?)
      AND EXISTS (SELECT 1 FROM services WHERE id = ? AND salon_id = ? AND active = 1 AND name = ? AND price_cents = ? AND duration_min = ?)`)
    .bind(digest, salon.id, item.id, serviceTerms(salon, item), contact, stamp, day, start, proof, key, expires,
      salon.id, salon.id, contact, stamp, new Date(+c.now - 30 * DAY).toISOString(), salon.id, key,
      item.id, salon.id, item.name, item.price_cents, item.duration_min)],
  { condition: 'changes() = 1', at: () => c.now });
  if (stored.meta.changes !== 1) throw new HttpError(409, 'An invitation is active, recently used, or already issued for this enquiry.');
  return { url: c.url.origin + '/claim/' + token, expires, proof, service: item.name };
}

export async function invitation(c, salon, item, route = null) {
  if (salon.is_demo) return null;
  const token = parseCookies(c.request.headers.get('cookie')).get(cookieName('visit', c.secure));
  if (!token || !/^[A-Za-z0-9_-]{43}$/.test(token)) return null;
  const digest = await sha256Hex(token);
  const row = await c.db.prepare(`SELECT * FROM rescue_passes
    WHERE digest = ? AND salon_id = ? AND service_id = ? AND used_at IS NULL AND expires_at > ?`)
    .bind(digest, route?.source_id || salon.id, route?.source_service || item.id, c.now.toISOString()).first();
  if (!row) return null;
  const terms = route ? JSON.stringify([route.service_name, route.price_cents, route.base_min, route.currency, route.timezone]) : serviceTerms(salon, item);
  return row.terms === terms ? row : null;
}

// The INSERT and pass consumption share a transaction. A failed quote or a
// lost chair leaves the pass intact. A concurrent submission cannot win twice.
export async function passGuard(c, pass, salon, contact) {
  if (!pass) return { digest: null, sql: '1', params: [], consume: () => [] };
  const key = await contactKey(c, contact);
  if (key !== pass.contact_key) throw denied();
  const stamp = c.now.toISOString();
  return {
    digest: pass.digest,
    sql: `EXISTS (SELECT 1 FROM rescue_passes p WHERE p.digest = ? AND p.contact_key = ? AND p.expires_at > ? AND p.used_at IS NULL
      AND NOT EXISTS (SELECT 1 FROM rescue_passes old WHERE old.contact_key = p.contact_key AND old.used_at > ?
        AND (old.salon_id IN (p.salon_id, ?) OR old.destination IN (p.salon_id, ?))))`,
    params: [pass.digest, key, stamp, new Date(+c.now - 30 * DAY).toISOString(), salon.id, salon.id],
    consume: token => [c.db.prepare(`UPDATE rescue_passes SET used_at = ?, destination = ?
      WHERE digest = ? AND used_at IS NULL AND EXISTS(SELECT 1 FROM requests WHERE token = ? AND pass_digest = ?)`)
      .bind(stamp, salon.id, pass.digest, token, pass.digest)],
  };
}

