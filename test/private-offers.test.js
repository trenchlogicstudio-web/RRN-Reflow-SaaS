// Copyright (c) 2026 Miloš Petrović (Trench Logic Studio) · SPDX-License-Identifier: MIT
// No upstream fixture here. Both issuance paths, competing tabs and the
// unauthenticated public page go through the actual application.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { makeApp, Browser, setupSalon, offerKeys, ORIGIN } from './helpers.js';
import { verifyChain } from '../src/events.js';

const enquiry = { service: 1, date: '2026-11-07', start: '11:00', contact: 'customer@example.org', checked: 'on' };
const booking = { service: 1, name: 'Example Client', contact: enquiry.contact, consent: 'on' };
const path = '/s/studio-lumen';
const menu = path + '/offers?service=1';

async function grant(owner, c, extra = {}) {
  const res = await owner.post('/app/recovery', { ...enquiry, ...extra });
  assert.equal(res.status, 200);
  const link = res.text.match(/\/claim\/[\w-]{43}/)[0];
  const claim = await c.get(link);
  assert.equal(claim.status, 303);
  const page = await c.get(claim.location);
  return { link, page, offers: offerKeys(page.text) };
}

test('public visitors have the waitlist only, even with a copied quote or changed service', async () => {
  const t = makeApp();
  const { owner } = await setupSalon(t);
  const guest = new Browser(t.app);
  assert.equal(offerKeys((await guest.get(menu)).text).length, 0);
  assert.match((await guest.get(menu)).text, /public page is for the waitlist/i);
  const invited = new Browser(t.app);
  const { offers } = await grant(owner, invited);
  assert.ok(offers.length);
  assert.equal((await guest.post(path + '/request', { ...booking, offer: offers[0] })).status, 403);
  await owner.post('/app/services', { name: 'Styling', duration: 45, price: '40' });
  assert.equal(offerKeys((await invited.get(path + '/offers?service=2')).text).length, 0);
  assert.equal((await invited.post(path + '/request', { ...booking, contact: 'else@example.org', offer: offers[0] })).status, 403);
  assert.equal((await invited.post(path + '/request', { ...booking, contact: 'Customer@Example.org', offer: offers[0] })).status, 303);
  assert.equal((await invited.post(path + '/request', { ...booking, offer: offers[0] })).status, 403);
  assert.equal(await t.db.prepare('SELECT COUNT(*) AS n FROM requests').first('n'), 1);
});

test('one private invitation, two independent clients, two different slots and exactly one success', async () => {
  const t = makeApp();
  const { owner } = await setupSalon(t, { capacity: 2 });
  const first = new Browser(t.app), second = new Browser(t.app);
  const { link, offers } = await grant(owner, first);
  await second.get(link);
  const responses = await Promise.all([first, second].map((client, i) => client.post(path + '/request', {
    ...booking, offer: offers[i], submission: String(i).repeat(24),
  })));
  assert.equal(responses.filter(r => r.status === 303).length, 1);
  assert.ok(responses.every(r => [303, 409, 403].includes(r.status)));
  assert.equal((await second.get(link)).status, 403);
  assert.equal(await t.db.prepare('SELECT COUNT(*) AS n FROM requests').first('n'), 1);
  assert.equal(await t.db.prepare("SELECT COUNT(*) AS n FROM events WHERE type = 'request.offer'").first('n'), 1);
  assert.ok((await verifyChain(t.db, 1)).ok);
});

test('exact reproduction of the four-week return is blocked, and an unused grant expires after 24 hours', async () => {
  const t = makeApp();
  const { owner } = await setupSalon(t);
  const client = new Browser(t.app);
  const { link, offers } = await grant(owner, client, { contact: '+44 7700 900123' });
  const input = { ...booking, contact: '0044-7700-900123', offer: offers[0] };
  assert.equal((await client.post(path + '/request', input)).status, 303);
  assert.equal((await owner.post('/app/requests/1/confirm', {})).status, 303);
  const pending = await grant(owner, new Browser(t.app), { contact: 'expires@example.org' });
  t.advance(86400000);
  assert.equal((await new Browser(t.app).get(pending.link)).status, 403);
  t.setNow('2026-11-30T08:00:00Z');
  assert.equal((await client.get(link)).status, 403);
  assert.equal(offerKeys((await client.get(menu)).text).length, 0);
  assert.equal((await owner.post('/app/recovery', { ...enquiry, date: '2026-12-05', contact: '+447700900123' })).status, 409);
  assert.equal(await t.db.prepare('SELECT COUNT(*) AS n FROM requests').first('n'), 1);
});

test('unconfirmed phone rejection, revoked invite and a failed insert cannot consume a usable pass', async () => {
  const t = makeApp();
  const { owner } = await setupSalon(t);
  const client = new Browser(t.app);
  assert.equal((await owner.post('/app/recovery', { ...enquiry, checked: '' })).status, 400);
  const { link, offers } = await grant(owner, client);
  const before = await t.db.prepare('SELECT * FROM rescue_passes').first();
  assert.ok(!JSON.stringify(before).includes(enquiry.contact));
  assert.ok(!link.includes(before.digest));
  assert.equal((await client.post(path + '/request', { ...booking, offer: offers[0] + 'x' })).status, 409);
  assert.equal(await t.db.prepare('SELECT used_at FROM rescue_passes').first('used_at'), null);
  await owner.post('/app/recovery/revoke', { digest: before.digest });
  assert.equal((await client.get(link)).status, 403);
  assert.equal((await client.post(path + '/request', { ...booking, offer: offers[0] })).status, 403);
});

test('the booking system must authenticate with its location secret and cannot replay an upstream event', async () => {
  const env = {};
  const t = makeApp({ env });
  const { owner } = await setupSalon(t);
  const id = (await owner.get('/app/recovery')).text.match(/id="connection-id">([\w-]+)/)[1];
  const key = 'synthetic-api-key-only-for-tests'.repeat(2);
  const app = (await import('../src/app.js')).createApp({ db: t.db, clock: () => t.now,
    env: { RRN_CONNECTORS: JSON.stringify({ [id]: { secret: key } }) } });
  const post = (secret, extra) => app.fetch(new Request(ORIGIN + '/api/unavailable', { method: 'POST',
    headers: { 'content-type': 'application/json', 'x-rrn-connection': id, authorization: 'Bearer ' + secret },
    body: JSON.stringify({ ...enquiry, checked: '', type: 'slot.unavailable', event_id: 'shift-113', ...extra }),
  }));
  assert.equal((await post('unknown')).status, 401);
  assert.equal((await post(key, { type: 'slot.confirmed' })).status, 400);
  const response = await post(key);
  assert.equal(response.status, 201);
  const body = await response.json();
  assert.equal(body.proof, 'booking_system');
  const client = new Browser(app);
  const claim = await client.get(new URL(body.url).pathname);
  assert.ok(offerKeys((await client.get(claim.location)).text).length);
  assert.equal((await post(key, { contact: 'another@example.org' })).status, 409);
});
