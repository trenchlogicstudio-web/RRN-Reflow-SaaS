// Copyright (c) 2026 Miloš Petrović (Trench Logic Studio) · SPDX-License-Identifier: MIT
import { html } from '../html.js';
import { appPage, notice } from '../views/layout.js';
import { HttpError, jsonResponse, readForm, readLimited, redirect, serializeCookie } from '../http.js';
import { page, protectedRoute, nowSec } from './util.js';
import { randomToken, sha256Hex, timingSafeEqual } from '../crypto.js';
import { cookieName } from '../auth.js';
import { listServices, salonById } from '../repo.js';
import { localNow, addDays, fmtTime } from '../time.js';
import { hit, limiterKey } from '../ratelimit.js';
import { hasAccess } from '../billing.js';
import { mapping, reconcileCalendar } from '../calendar.js';
import { issue, denied } from '../recovery.js';

async function desk(c, salon, issued = null, error = null) {
  const t = c.t;
  const title = t('Missed booking');
  const services = await listServices(c.db, salon.id, { activeOnly: true });
  if (!salon.connector_id) {
    await c.db.prepare('UPDATE salons SET connector_id = ? WHERE id = ? AND connector_id IS NULL').bind(randomToken(20), salon.id).run();
    salon = await salonById(c.db, salon.id);
  }
  const cfg = mapping(c.env, salon);
  const today = localNow(salon.timezone, c.now).date;
  const rows = await c.db.prepare(`SELECT p.digest,p.requested_date,p.requested_start,p.expires_at,s.name FROM rescue_passes p
    JOIN services s ON s.id = p.service_id WHERE p.salon_id = ? AND p.used_at IS NULL AND p.expires_at > ?
    ORDER BY p.issued_at DESC LIMIT 40`).bind(salon.id, c.now.toISOString()).all();
  const issues = await c.db.prepare(`SELECT r.ref FROM calendar_entries j JOIN requests r ON r.id = j.request_id
    WHERE j.salon_id = ? AND j.end_at > ? AND j.state IN ('review','retry') LIMIT 30`).bind(salon.id, c.now.toISOString()).all();
  const body = html`<div class="page-head"><h1>${title}</h1></div>
    ${error ? notice('error', t(error.message)) : ''}
    ${issued ? html`<section class="panel share">
      <h2>${issued.service} · ${t('Private invitation')}</h2>
      <p>${t('Send only to this client. One request within 24 hours. Use the same phone or email.')}</p>
      <textarea readonly rows="4" aria-label="${t('Private invitation')}" id="private-reply">${t('Your requested time was taken. See other times with extra care at the listed price. {url}', { url: issued.url })}</textarea>
      <button type="button" class="btn btn-primary" data-copy="#private-reply">${t('Copy text')}</button>
      <p class="small">${t.instant(issued.expires, salon.timezone)} · ${salon.timezone}</p></section>` : ''}
    <section class="panel"><h2>${t('Requested time')}</h2>
    <p>${t('Offer extra care only after a missed booking. The same contact can use one invitation per salon in 30 days.')}</p>
    <p class="small muted">${salon.timezone} · ${cfg.calendar ? t('Google Calendar checks this time and records confirmed visits.') : t('Check your main calendar first.')}</p>
    ${services.length ? html`<form method="post" action="/app/recovery">
      <div class="row row-3"><div class="field"><label for="item">${t('Service')}</label><select name="service" id="item">
        ${services.map(s => html`<option value="${s.id}">${s.name} · ${t.money(s.price_cents, salon.currency)}</option>`)}</select></div>
        <div class="field"><label for="day">${t('Date')}</label><input type="date" name="date" id="day" min="${today}" max="${addDays(today, 180)}" required></div>
        <div class="field"><label for="time">${t('From')}</label><input type="time" name="start" id="time" required></div></div>
      <div class="field"><label for="contact">${t('Phone or email')}</label><input maxlength="120" autocomplete="off" name="contact" id="contact" required></div>
      ${cfg.calendar ? '' : html`<label class="check"><input type="checkbox" required name="checked">${t('Confirm that the requested time is unavailable.')}</label>`}
      <button class="btn btn-primary">${t('Create private link')}</button></form>` : html`<a href="/app/services">${t('Services')}</a>`}</section>
    ${rows.results.length ? html`<section class="panel"><h2>${t('Private invitation')}</h2>
      ${rows.results.map(p => html`<form class="actions" method="post" action="/app/recovery/revoke">
        <input type="hidden" name="digest" value="${p.digest}">${p.name} · ${t.date(p.requested_date)} · ${fmtTime(p.requested_start)}
        <button class="btn btn-link">${t('Cancel')}</button></form>`)}</section>` : ''}
    <section class="panel"><h2>Google Calendar</h2>
      <p>${cfg.calendar ? t('One connected calendar reserves one resource. Confirm in RRN. Check external changes here.') : t('Check your main calendar first.')}</p>
      ${issues.results.length ? notice('error', t('The calendar has changed. Check this time before confirming.') + ' ' + issues.results.map(r => r.ref).join(', ')) : ''}
      ${cfg.calendar ? html`<form method="post" action="/app/recovery/check"><button class="btn btn-outline">${t('Check calendar')}</button></form>` : ''}
      ${c.user.role === 'staff' ? '' : html`<p class="small">${t('Connection ID')} · <code id="connection-id">${salon.connector_id}</code></p>
      <p class="small muted">API · ${cfg.secret ? t('Active') : '—'} · INTEGRATION.md</p>`}
    </section>`;
  return page(appPage(c, { title, body, current: '/app/recovery' }), error?.status || 200);
}

async function create(c, salon) {
  if (!hasAccess(salon, c.billing, c.now)) throw denied();
  if (!await hit(c.db, 'miss:' + salon.id, 120, 3600, nowSec(c))) throw new HttpError(429, 'Too many attempts. Please try again in an hour.');
  try {
    const input = Object.fromEntries(await readForm(c.request));
    const issued = await issue(c, salon, input);
    return desk(c, salon, issued);
  } catch (error) {
    if (!(error instanceof HttpError)) throw error;
    return desk(c, salon, null, error);
  }
}

async function hook(c) {
  const fail = status => jsonResponse({ error: 'unavailable' }, { status });
  if (!await hit(c.db, await limiterKey('recovery-api', c.ip), 240, 3600, nowSec(c))) return fail(429);
  const id = c.request.headers.get('x-rrn-connection') || '';
  if (!/^[A-Za-z0-9_-]{27}$/.test(id)) return fail(401);
  const salonId = await c.db.prepare('SELECT id FROM salons WHERE connector_id = ?').bind(id).first('id');
  if (!salonId) return fail(401);
  const salon = await salonById(c.db, salonId);
  const { secret } = mapping(c.env, salon);
  if (!secret || secret.length < 32 || !timingSafeEqual(c.request.headers.get('authorization') || '', 'Bearer ' + secret)) return fail(401);
  if (!hasAccess(salon, c.billing, c.now)) return fail(403);
  let input;
  try {
    input = JSON.parse(await readLimited(c.request, 4096));
  } catch {
    return fail(400);
  }
  if (input?.type !== 'slot.unavailable' || typeof input.event_id !== 'string' || !/^[A-Za-z0-9._:-]{6,120}$/.test(input.event_id || '')) return fail(400);
  try {
    const pass = await issue(c, salon, input, String(input.event_id));
    return jsonResponse(pass, { status: 201 });
  } catch (err) {
    if (err instanceof HttpError) return jsonResponse({ error: err.message }, { status: err.status });
    throw err;
  }
}

async function claim(c) {
  const token = c.params.token;
  if (!/^[\w-]{43}$/.test(token)) throw denied();
  const row = await c.db.prepare(`SELECT p.service_id,s.slug FROM rescue_passes p JOIN salons s ON s.id = p.salon_id
    WHERE p.digest = ? AND p.expires_at > ? AND p.used_at IS NULL`).bind(await sha256Hex(token), c.now.toISOString()).first();
  if (!row) throw denied();
  return redirect(c.link(`/s/${row.slug}/offers?service=${row.service_id}`), {
    cookies: [serializeCookie(cookieName('visit', c.secure), token, { secure: c.secure, maxAge: 86400 })],
  });
}

export function registerRecovery(router) {
  router.get('/claim/:token', claim);
  router.post('/api/unavailable', hook);
  router.get('/app/recovery', protectedRoute((c, s) => desk(c, s), { staff: true }));
  router.post('/app/recovery', protectedRoute(create, { staff: true }));
  router.post('/app/recovery/revoke', protectedRoute(async (c, s) => {
    const form = await readForm(c.request);
    await c.db.prepare('UPDATE rescue_passes SET expires_at = ? WHERE digest = ? AND salon_id = ? AND used_at IS NULL')
      .bind(c.now.toISOString(), form.get('digest') || '', s.id).run();
    return redirect('/app/recovery');
  }, { staff: true }));
  router.post('/app/recovery/check', protectedRoute(async (c, s) => {
    await reconcileCalendar(c, s.id, true);
    return redirect('/app/recovery');
  }, { staff: true }));
}
