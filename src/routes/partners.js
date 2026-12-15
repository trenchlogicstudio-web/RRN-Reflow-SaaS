// Copyright (c) 2026 Miloš Petrović (Trench Logic Studio) · SPDX-License-Identifier: MIT
import { html } from '../html.js';
import { appPage, sitePage } from '../views/layout.js';
import { page, protectedRoute } from './util.js';
import { HttpError, redirect, readForm } from '../http.js';
import { randomToken, sha256Hex } from '../crypto.js';
import { writeWithEvent } from '../events.js';
import { hasAccess } from '../billing.js';

const base = '/app/network';

function unavailable() {
  return new HttpError(409, 'Connection unavailable.');
}

async function balances(c, salon) {
  const { results } = await c.db.prepare(`SELECT r.source_id,r.salon_id,r.currency,COUNT(*) AS n,
    SUM(r.referral_cents) AS total,MAX(r.id) AS last_id,MAX(r.token) AS nonce,a.name AS sender,b.name AS recipient
    FROM requests r JOIN salons a ON a.id = r.source_id JOIN salons b ON b.id = r.salon_id
    WHERE r.channel = 'nexus' AND r.outcome = 'completed' AND r.referral_cents > 0 AND r.settled_at IS NULL
      AND (r.source_id = ? OR r.salon_id = ?) GROUP BY r.source_id,r.salon_id,r.currency ORDER BY r.currency, r.salon_id`)
    .bind(salon.id, salon.id).all();
  // Opaque receipt for the displayed balance, without sharing a booking id.
  return Promise.all(results.map(async row => ({
    ...row, receipt: await sha256Hex(JSON.stringify([row.source_id, row.salon_id, row.currency, row.n, row.total, row.last_id, row.nonce])),
  })));
}

export async function partnerPanel(c, salon) {
  const t = c.t;
  const rows = await balances(c, salon);
  const joined = await c.db.prepare(`SELECT s.name,s.slug FROM partner_intros i JOIN salons s ON s.id = i.peer_id
    WHERE i.salon_id = ? AND i.expires_at > ? ORDER BY i.expires_at DESC`).bind(salon.id, c.now.toISOString()).all();
  return html`<section class="panel"><h2>${t('Referral fees')}</h2>
    <p>${t('Only completed Nexus visits earn a fee. Pay the other salon directly. Only the referring owner can acknowledge receipt.')}</p>
    ${rows.length ? rows.map(b => html`<article class="net-card"><h3>${b.recipient} → ${b.sender}</h3>
      <p>${b.source_id === salon.id ? t('Due to you') : t('You owe')} · <strong>${t.money(b.total, b.currency)}</strong> · ${t('Completed')} ${b.n}</p>
      ${b.source_id !== salon.id ? '' : html`<form action="${base}/paid" method="post">
        <input type="hidden" name="peer" value="${b.salon_id}"><input type="hidden" name="currency" value="${b.currency}">
        <input type="hidden" name="total" value="${b.total}"><input type="hidden" name="n" value="${b.n}">
        <input type="hidden" name="receipt" value="${b.receipt}">
        <label class="check"><input type="checkbox" name="received" required>${t('I received this payment.')}</label>
        <button class="btn btn-outline">${t('Confirm')}</button></form>`}</article>`) : html`<p>—</p>`}
    </section>
    ${c.config.networkEnabled && !salon.is_demo ? html`<section class="panel">
      <h2>${t('Invite a new location')}</h2><p>${t('Share a private introduction with one owner. Both owners must still approve each service.')}</p>
      <form method="post" action="${base}/introduce"><button class="btn btn-outline">${t('Create private link')}</button></form>
      ${joined.results.map(row => html`<p>${row.name} · <code>${row.slug}</code></p>`)}
    </section>` : ''}`;
}

async function paid(c, salon) {
  const form = await readForm(c.request);
  const row = (await balances(c, salon)).find(b => b.source_id === salon.id && String(b.salon_id) === form.get('peer') &&
    b.currency === form.get('currency') && String(b.total) === form.get('total') && String(b.n) === form.get('n') &&
    b.receipt === form.get('receipt'));
  if (!row || form.get('received') !== 'on') throw unavailable();
  const clause = `source_id = ? AND salon_id = ? AND channel = 'nexus' AND currency = ?
    AND outcome = 'completed' AND referral_cents > 0 AND settled_at IS NULL`;
  const args = [salon.id, row.salon_id, row.currency];
  const [result] = await writeWithEvent(c.db, salon.id, 'nexus.received',
    { payer: row.salon_id, currency: row.currency, cents: row.total, count: row.n }, () => [
      c.db.prepare(`UPDATE requests SET settled_at = ? WHERE ${clause}
        AND (SELECT COUNT(*) = ? AND SUM(referral_cents) = ? AND MAX(id) = ? FROM requests WHERE ${clause})`)
        .bind(c.now.toISOString(), ...args, row.n, row.total, row.last_id, ...args),
    ], { condition: 'changes() > 0', at: () => c.now });
  if (!result.meta.changes) throw unavailable();
  return redirect(base + '?ok=saved');
}

async function introduce(c, salon) {
  if (!c.config.networkEnabled || salon.is_demo || !hasAccess(salon, c.billing, c.now)) throw unavailable();
  const t = c.t, token = randomToken(32);
  const expires = new Date(+c.now + 7 * 86400000).toISOString();
  const inserted = await c.db.prepare(`INSERT INTO partner_intros(digest,salon_id,expires_at)
    SELECT ?,?,? WHERE (SELECT COUNT(*) FROM partner_intros WHERE salon_id = ? AND expires_at > ?) < 20`)
    .bind(await sha256Hex(token), salon.id, expires, salon.id, c.now.toISOString()).run();
  if (!inserted.meta.changes) throw unavailable();
  const title = t('Invite a new location');
  return page(appPage(c, { title, current: base, body: html`<section class="panel share"><h1>${title}</h1>
    <p>${t('Share a private introduction with one owner. Both owners must still approve each service.')}</p>
    <textarea id="intro" rows="3" readonly aria-label="${title}">${c.url.origin}/connect/${token}</textarea>
    <p>${t.instant(expires, salon.timezone)}</p><button class="btn btn-primary" data-copy="#intro">${t('Copy link')}</button>
    <a class="btn" href="${base}">${t('Connections')}</a></section>` }));
}

async function introduction(c) {
  const digest = await sha256Hex(c.params.token);
  const from = await c.db.prepare(`SELECT s.name,s.slug,s.id FROM partner_intros i JOIN salons s ON i.salon_id = s.id
    WHERE i.digest = ? AND i.peer_id IS NULL AND i.expires_at > ?`).bind(digest, c.now.toISOString()).first();
  if (!from || !c.config.networkEnabled) throw unavailable();
  const t = c.t;
  const title = t('Connections');
  return page(sitePage(c, { title, body: html`<div class="wrap narrow"><section class="panel">
    <h1>${from.name} · ${from.slug}</h1>
    <p>${t('Introduce your salon to this owner. No services or client details are shared automatically.')}</p>
    <p><a href="/signup" target="_blank" rel="noopener noreferrer">${t('Create account')}</a> ·
      <a href="/login" target="_blank" rel="noopener noreferrer">${t('Log in')}</a></p>
    <form method="post" action="/connect/${c.params.token}">
      <button class="btn btn-primary">${t('Introduce my salon')}</button>
    </form></section></div>` }));
}

async function accept(c, salon) {
  if (!c.config.networkEnabled || salon.is_demo || !hasAccess(salon, c.billing, c.now)) throw unavailable();
  const result = await c.db.prepare(`UPDATE OR IGNORE partner_intros SET peer_id = ? WHERE digest = ? AND salon_id <> ?
    AND expires_at > ? AND peer_id IS NULL AND NOT EXISTS (SELECT 1 FROM route_blocks WHERE
     (target_id = ? AND source_id = partner_intros.salon_id) OR (source_id = ? AND target_id = partner_intros.salon_id))`)
    .bind(salon.id, await sha256Hex(c.params.token), salon.id, c.now.toISOString(), salon.id, salon.id).run();
  if (!result.meta.changes) throw unavailable();
  return redirect(base + '?ok=saved');
}

export function registerPartners(router) {
  router.post(base + '/paid', protectedRoute(paid));
  router.post(base + '/introduce', protectedRoute(introduce));
  router.get('/connect/:token', introduction);
  router.post('/connect/:token', protectedRoute(accept));
}
