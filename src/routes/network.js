// Copyright (c) 2026 Miloš Petrović (Trench Logic Studio) · SPDX-License-Identifier: MIT
// Connections between salons: invitations, approval, removal, blocking and the
// owner's 90-day report. Only owners reach these pages (see protectedRoute).

import { html } from '../html.js';
import { appPage, notice } from '../views/layout.js';
import { page, toId, nowSec, protectedRoute } from './util.js';
import { HttpError, redirect, readForm } from '../http.js';
import { listServices, salonBySlug, getService, salonById } from '../repo.js';
import { hasAccess } from '../billing.js';
import { registerPartners, partnerPanel } from './partners.js';
import { compatible, sameTerms, partnerTerms } from '../../engines/relay/engine.js';
import { reliability, referralFee } from '../../engines/nexus/engine.js';
import { writeWithEvent } from '../events.js';
import { sha256Hex } from '../crypto.js';
import { hit } from '../ratelimit.js';
import { expireForSalon } from '../maintenance.js';
import { channelName, matchingRoutes, trackRecord, since, LIMITS, INVITATION_DAYS } from '../network.js';
import { tk } from '../i18n/index.js';

const base = '/app/network';
const REFUSED = tk('Check service terms, existing connections and limits.');

function allowed(c, salon) {
  return c.config.networkEnabled && salon && !salon.is_demo && hasAccess(salon, c.billing, c.now);
}

function render(c, body, status = 200) {
  return page(appPage(c, { title: c.t('Connections'), current: base, body }), status);
}

function identity(t, n) {
  return html`<span class="badge">${channelName(n.channel)}</span>
    <h3>${n.service_name}${n.target_service_name && n.target_service_name !== n.service_name ? html` → ${n.target_service_name}` : ''} · ${t.money(n.price_cents, n.currency)} · ${t.duration(n.base_min)}</h3>
    ${n.channel === 'nexus' ? html`<p>${n.target_name} · ${t.money(n.target_cents, n.currency)} · ${t.duration(n.target_min)}</p>
      <p>${t('Referral fees')} · ${n.fee_percent}% · ${t.money(referralFee(n.target_cents, n.fee_percent, n.currency), n.currency)} → ${n.source_name}</p>
      <p class="small">${t('Only completed Nexus visits earn a fee. Pay the other salon directly. Only the referring owner can acknowledge receipt.')}</p>` : ''}
    <p><strong>${n.source_name} → ${n.target_name}</strong><br>
    /s/${n.source_slug} · ${n.source_address}<br>/s/${n.target_slug} · ${n.target_address} · ${n.timezone}</p>`;
}

async function performance(c, salon) {
  const t = c.t;
  const args = [salon.id, since(c)];
  const { results: received } = await c.db
    .prepare(
      `SELECT channel, currency, COUNT(*) AS n,
         SUM(recovered_at IS NOT NULL) AS recovered, SUM(outcome IS 'completed') AS done, SUM(outcome IS 'no_show') AS absent,
         SUM(CASE WHEN outcome = 'completed' THEN price_cents ELSE 0 END) AS value,
         SUM(CASE WHEN outcome = 'completed' THEN added_min ELSE 0 END) AS extra,
         SUM(CASE WHEN outcome = 'completed' THEN total_min ELSE 0 END) AS served
       FROM requests WHERE salon_id = ? AND created_at >= ? AND kind = 'offer' GROUP BY channel, currency`,
    )
    .bind(...args)
    .all();
  // No other salon's client, time, price, service or request ID leaves this query.
  const { results: sent } = await c.db
    .prepare(
      `SELECT channel, COUNT(*) AS n, SUM(outcome IS 'completed') AS done
       FROM requests WHERE source_id = ? AND created_at >= ? GROUP BY channel`,
    )
    .bind(...args)
    .all();
  const { completed, missed } = await trackRecord(c, salon.id);
  const card = (r) => html`<article class="net-card"><h3>${channelName(r.channel)} · ${r.currency}</h3>
    <dl class="kpis"><dt>${t('Requests')}</dt><dd>${r.n}</dd><dt>${t('Completed')}</dt><dd>${r.done}</dd>
      <dt>${t('From waitlist')}</dt><dd>${r.recovered}</dd>
      <dt>${t('No-show')}</dt><dd>${r.absent}</dd>
      <dt>${t('Completed service value')}</dt><dd>${t.money(r.value, r.currency)}</dd>
      <dt>${t('Value per completed hour')}</dt><dd>${r.served ? t.money(Math.round((60 * r.value) / r.served), r.currency) : '—'}</dd>
      <dt>${t('Extra minutes delivered')}</dt><dd>${r.extra}</dd></dl></article>`;
  return html`<section class="panel"><h2>${t('Requests from the last 90 days')}</h2>
    <p class="muted">${t('Completed service value excludes cancellations and no-shows. Payments are not tracked.')}</p>
    <h3>${t('Received')}</h3><div class="net-grid">${received.length ? received.map(card) : t('No appointments found.')}</div>
    <h3>${t('Referred elsewhere')}</h3>
    ${sent.length ? sent.map((r) => html`<p>${channelName(r.channel)} · ${t('Requests')} ${r.n} · ${t('Completed')} ${r.done}</p>`) : html`<p>—</p>`}
    <details><summary>Nexus · ${t('Ranking')} · ${Math.round(100 * reliability(completed, missed))}/100</summary>
      <p>${t('Completions raise priority. Declines, expirations and salon cancellations lower it. Client cancellations and no-shows are excluded.')}</p>
      <p>${t('Completed')} ${completed} · ${t('Missed')} ${missed}</p>
      <code>100 × (${completed} + 2) / (${completed} + ${missed} + 4)</code>
    </details>
  </section>`;
}

function inviteForm(c, salon, services) {
  const t = c.t;
  if (!allowed(c, salon)) return notice('info', t('Connection unavailable.'));
  if (!salon.address || !services.length) return html`<a href="/app/settings">${t('Address')}</a> · <a href="/app/services">${t('Services')}</a>`;
  return html`<form method="post" action="${base}/invite">
    <div class="row row-3">
      <div class="field"><label for="channel">${t('Type')}</label><select id="channel" name="channel">
        <option value="relay">Relay</option><option value="nexus">Nexus</option></select></div>
      <div class="field"><label for="local">${t('Service')}</label><select id="local" name="service">${services.map(
        (s) => html`<option value="${s.id}">${s.name} · ${t.money(s.price_cents, salon.currency)}</option>`,
      )}</select></div>
      <div class="field"><label for="peer">${t('Salon code after /s/')}</label>
        <input id="peer" name="peer" maxlength="40" placeholder="studio-east" required></div>
    </div>
    <div class="field"><label for="fee">Nexus · ${t('Referral fees')} (%)</label>
      <input type="number" name="fee" id="fee" min="1" max="25" step="1" value="5">
      <span class="hint">Relay · 0%</span></div>
    <button class="btn btn-primary">${t('Review connection')}</button>
  </form>`;
}

function connectionCard(c, salon, r, open) {
  const t = c.t;
  const valid = open && r.compatible && allowed(c, r);
  const incoming = !r.approved_at && r.target_id === salon.id;
  const state = !valid ? t('Connection unavailable.') : r.approved_at ? t('Confirmed') : t('Awaiting approval');
  return html`<article class="panel"><p class="eyebrow">${state}</p>
    ${identity(t, r)}
    ${incoming ? html`<p>${t('Check that both services include the same work. Each salon chooses its own extra care.')}</p>` : ''}
    <div class="actions">
      ${valid && incoming
        ? html`<form method="post" action="${base}/${r.id}/approve"><button class="btn btn-confirm">${t('Confirm')}</button></form>`
        : ''}
      <form method="post" action="${base}/${r.id}/remove"><button class="btn btn-outline">${t('Remove')}</button></form>
      ${incoming
        ? html`<form method="post" action="${base}/${r.id}/block" data-confirm="${t('Block this salon? Its invitations are removed and it cannot invite you again until you unblock it.')}">
          <button class="btn btn-link">${t('Block salon')}</button></form>`
        : ''}
    </div></article>`;
}

function blockedList(c, blocked) {
  const t = c.t;
  if (!blocked.length) return '';
  return html`<section class="panel"><h2>${t('Blocked salons')}</h2><ul class="requests">${blocked.map(
    (b) => html`<li class="request"><div class="request-top"><span>${b.name} · /s/${b.slug}</span>
      <form method="post" action="${base}/unblock"><input type="hidden" name="salon" value="${b.source_id}">
        <button class="btn btn-outline">${t('Unblock')}</button></form>
    </div></li>`,
  )}</ul></section>`;
}

async function overview(c, salon, error = '') {
  const t = c.t;
  await expireForSalon(c.db, salon, c.now);
  const services = await listServices(c.db, salon.id, { activeOnly: true });
  const { results: rows } = await c.db
    .prepare(
      `SELECT r.*, EXISTS (${matchingRoutes} AND n.id = r.id) AS compatible,
         b.billing_status, b.billing_period_end, b.trial_ends_at, b.is_demo
       FROM routes r JOIN salons b ON b.id = CASE WHEN r.source_id = ? THEN r.target_id ELSE r.source_id END
       WHERE (r.source_id = ? OR r.target_id = ?) AND (r.approved_at IS NOT NULL OR r.expires_at > ?)
       ORDER BY r.approved_at IS NOT NULL, r.id DESC`,
    )
    .bind(salon.id, salon.id, salon.id, c.now.toISOString())
    .all();
  const { results: blocked } = await c.db
    .prepare('SELECT k.source_id, s.name, s.slug FROM route_blocks k JOIN salons s ON s.id = k.source_id WHERE k.target_id = ? ORDER BY k.created_at DESC')
    .bind(salon.id)
    .all();
  const open = allowed(c, salon);
  const flash = error ? notice('error', error) : c.url.searchParams.has('ok') ? notice('ok', t('Settings saved.')) : '';
  const body = html`<div class="page-head"><div><span class="eyebrow">Reflow / Relay / Nexus</span><h1>${t('Connections')}</h1></div>
      <a class="btn btn-outline" href="/s/${salon.slug}">/s/${salon.slug} ↗</a></div>
    ${flash}
    <p class="lead">${t('Relay connects sister locations. Nexus connects independent salons. Each connection works in one direction.')}</p>
    <section class="panel"><h2>${t('Invite a salon')}</h2>
      <p>${t('Relay matches price and duration. Nexus can offer a longer service or a lower listed price. Verify the work, currency and time zone.')}</p>
      <p class="small muted">${t('Up to three destinations per service and ten unanswered invitations at a time. Invitations expire after seven days. Either owner can disconnect without canceling existing appointments.')}</p>
      ${inviteForm(c, salon, services)}
    </section>
    <div class="net-grid">${rows.map((r) => connectionCard(c, salon, r, open))}</div>
    ${blockedList(c, blocked)}
    ${await partnerPanel(c, salon)}
    ${await performance(c, salon)}`;
  return render(c, body, error ? 409 : 200);
}

/** Runs the statements with their audit event; the last statement must change exactly one row. */
async function change(c, salon, type, payload, statements) {
  const results = await writeWithEvent(c.db, salon.id, type, payload, () => statements, { condition: 'changes() = 1', at: () => c.now });
  const decisive = results.at(-2); // the last statement before the audit event
  if (decisive.meta.changes !== 1) return overview(c, salon, c.t(REFUSED));
  return redirect(base + '?ok=saved');
}

/** The insert that creates an invitation only while every limit and block allows it. */
function invitationInsert(c, terms, now) {
  const values = [...Object.values(terms), now, new Date(c.now.getTime() + INVITATION_DAYS * 86400000).toISOString()];
  // Column names come only from the fixed terms object built in invite().
  return c.db
    .prepare(
      `INSERT OR IGNORE INTO routes (${Object.keys(terms).join(', ')}, created_at, expires_at)
       SELECT ${values.map(() => '?').join(', ')}
        WHERE (SELECT COUNT(*) FROM routes WHERE source_service = ?) < ?
          AND (SELECT COUNT(*) FROM routes WHERE target_id = ? AND approved_at IS NOT NULL) < ?
          AND (SELECT COUNT(*) FROM routes WHERE source_id = ? AND approved_at IS NULL) < ?
          AND (SELECT COUNT(*) FROM routes WHERE source_id = ? AND target_id = ? AND approved_at IS NULL) < ?
          AND NOT EXISTS (SELECT 1 FROM route_blocks WHERE target_id = ? AND source_id = ?)
          AND EXISTS (SELECT 1 FROM services WHERE id = ? AND salon_id = ?)
          AND EXISTS (SELECT 1 FROM services WHERE id = ? AND salon_id = ?)`,
    )
    .bind(
      ...values,
      terms.source_service, LIMITS.destinationsPerService,
      terms.target_id, LIMITS.approvedPerDestination,
      terms.source_id, LIMITS.waitingPerSender,
      terms.source_id, terms.target_id, LIMITS.waitingPerPair,
      terms.target_id, terms.source_id,
      terms.source_service, terms.source_id,
      terms.target_service, terms.target_id,
    );
}

async function invite(c, salon) {
  if (!allowed(c, salon)) throw new HttpError(403, 'Connection unavailable.');
  if (!(await hit(c.db, 'invite-route:' + salon.id, 60, 3600, nowSec(c)))) throw new HttpError(429, 'Too many attempts. Please try again in an hour.');
  const form = await readForm(c.request);
  const channel = form.get('channel');
  if (!['relay', 'nexus'].includes(channel)) throw new HttpError(400, 'Choose a valid option.');
  const service = await getService(c.db, salon.id, toId(form.get('service')));
  const target = await salonBySlug(c.db, String(form.get('peer') || '').trim().toLowerCase());
  if (!allowed(c, target) || !service?.active || !salon.address || !target.address) return overview(c, salon, c.t(REFUSED));
  const fee = channel === 'nexus' ? Number(form.get('fee') ?? 5) : 0;
  if (channel === 'nexus' && (!Number.isInteger(fee) || fee < 1 || fee > 25)) return overview(c, salon, c.t(REFUSED));
  // Only the two owners can assert equivalence. Never infer it from cost.
  const candidates = (await listServices(c.db, target.id, { activeOnly: true }))
    .filter(item => channel === 'nexus'
      ? partnerTerms(salon, service, target, item) && referralFee(item.price_cents, fee, salon.currency) > 0
      : sameTerms(salon, service, target, item));
  if (!candidates.length) return overview(c, salon, c.t(REFUSED));
  const exact = candidates.filter(item => item.name === service.name);
  const chosen = form.has('target_service')
    ? candidates.find(item => String(item.id) === form.get('target_service'))
    : exact.length === 1 ? exact[0] : null;
  if (!chosen) {
    if (form.has('review') || form.has('target_service')) return overview(c, salon, c.t(REFUSED));
    const t = c.t;
    return render(c, html`<section class="panel">
      <h1>${t('Review connection')}</h1>
      <p>${salon.name} → ${target.name} · ${target.address}</p>
      <p><strong>${service.name}</strong> · ${t.duration(service.duration_min)} · ${t.money(service.price_cents, salon.currency)}</p>
      <p>${t('Choose only the same treatment under a different name. Check what is included before approving.')}</p>
      <form method="post" action="${base}/invite">
        <input type="hidden" name="service" value="${service.id}">
        <input type="hidden" name="fee" value="${fee}"><input type="hidden" name="channel" value="${channel}"><input type="hidden" name="peer" value="${target.slug}">
        <div class="field"><label for="dest">${target.name} · ${t('Service')}</label>
        <select required id="dest" name="target_service"><option value="">${t('Choose a service from the list.')}</option>
        ${candidates.map(s => html`<option value="${s.id}">${s.name} · ${t.money(s.price_cents, target.currency)} · ${t.duration(s.duration_min)} · #${s.id}</option>`)}</select></div>
        <button class="btn btn-primary">${t('Review connection')}</button> <a href="${base}">${t('Cancel')}</a>
      </form>
    </section>`);
  }
  const terms = {
    source_id: salon.id,
    target_id: target.id,
    source_service: service.id,
    target_service: chosen.id,
    target_service_name: chosen.name,
    target_min: chosen.duration_min,
    target_cents: chosen.price_cents,
    fee_percent: fee,
    channel,
    service_name: service.name,
    currency: salon.currency,
    timezone: salon.timezone,
    base_min: service.duration_min,
    price_cents: service.price_cents,
    source_slug: salon.slug,
    target_slug: target.slug,
    source_name: salon.name,
    target_name: target.name,
    source_address: salon.address,
    target_address: target.address,
  };
  if (!compatible(salon, service, target, chosen, terms)) return overview(c, salon, c.t(REFUSED));
  const review = await sha256Hex(JSON.stringify(terms));
  if (!form.has('review')) {
    return render(c, html`<section class="panel"><h1>${c.t('Review connection')}</h1>
      ${identity(c.t, terms)}
      <p>${c.t('Check that both services include the same work. Each salon chooses its own extra care.')}</p>
      <form method="post" action="${base}/invite">
        <input type="hidden" name="target_service" value="${chosen.id}">
        <input type="hidden" name="review" value="${review}"><input type="hidden" name="service" value="${service.id}">
        <input type="hidden" name="fee" value="${fee}"><input type="hidden" name="channel" value="${channel}"><input type="hidden" name="peer" value="${target.slug}">
        <button class="btn btn-primary">${c.t('Invite a salon')}</button> <a href="${base}">${c.t('Cancel')}</a>
      </form></section>`);
  }
  if (form.get('review') !== review) throw new HttpError(409, 'Connection unavailable.');
  const now = c.now.toISOString();
  await c.db
    .prepare('DELETE FROM routes WHERE approved_at IS NULL AND expires_at <= ? AND (source_id = ? OR target_id = ?)')
    .bind(now, salon.id, target.id)
    .run();
  return change(c, salon, 'connection.invited', { channel, service: service.id, target: target.id, target_service: chosen.id, review }, [invitationInsert(c, terms, now)]);
}

async function approve(c, salon) {
  const id = toId(c.params.id);
  const r = await c.db.prepare('SELECT source_id FROM routes WHERE id = ? AND target_id = ?').bind(id, salon.id).first();
  if (!r || !allowed(c, salon) || !allowed(c, await salonById(c.db, r.source_id))) throw new HttpError(403, 'Connection unavailable.');
  const now = c.now.toISOString();
  const approval = c.db
    .prepare(
      `UPDATE routes SET approved_at = ? WHERE id = ? AND target_id = ? AND approved_at IS NULL AND expires_at > ?
         AND id IN (${matchingRoutes} AND n.id = ?)
         AND (SELECT COUNT(*) FROM routes WHERE target_id = ? AND approved_at IS NOT NULL) < ?`,
    )
    .bind(now, id, salon.id, now, id, salon.id, LIMITS.approvedPerDestination);
  return change(c, salon, 'connection.approved', { id, target: salon.id }, [approval]);
}

async function removeConnection(c, salon) {
  const id = toId(c.params.id);
  const removal = c.db.prepare('DELETE FROM routes WHERE id = ? AND (source_id = ? OR target_id = ?)').bind(id, salon.id, salon.id);
  return change(c, salon, 'connection.removed', { id }, [removal]);
}

/** The receiving owner refuses a salon: its waiting invitations go, and it cannot invite again. */
async function block(c, salon) {
  const id = toId(c.params.id);
  const r = await c.db.prepare('SELECT source_id FROM routes WHERE id = ? AND target_id = ? AND approved_at IS NULL').bind(id, salon.id).first();
  if (!r) return overview(c, salon, c.t(REFUSED));
  return change(c, salon, 'connection.blocked', { source: r.source_id }, [
    c.db.prepare('DELETE FROM routes WHERE target_id = ? AND source_id = ? AND approved_at IS NULL').bind(salon.id, r.source_id),
    c.db.prepare('INSERT OR IGNORE INTO route_blocks (target_id, source_id, created_at) VALUES (?, ?, ?)').bind(salon.id, r.source_id, c.now.toISOString()),
  ]);
}

async function unblock(c, salon) {
  const form = await readForm(c.request);
  const source = toId(form.get('salon'));
  const removal = c.db.prepare('DELETE FROM route_blocks WHERE target_id = ? AND source_id = ?').bind(salon.id, source);
  return change(c, salon, 'connection.unblocked', { source }, [removal]);
}

export function registerNetwork(router) {
  registerPartners(router);
  router.get(base, protectedRoute(overview));
  router.post(base + '/invite', protectedRoute(invite));
  router.post(base + '/unblock', protectedRoute(unblock));
  router.post(base + '/:id/approve', protectedRoute(approve));
  router.post(base + '/:id/remove', protectedRoute(removeConnection));
  router.post(base + '/:id/block', protectedRoute(block));
}
