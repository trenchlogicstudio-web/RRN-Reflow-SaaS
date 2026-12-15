// Copyright (c) 2026 Miloš Petrović (Trench Logic Studio) · SPDX-License-Identifier: MIT
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { makeInvitedApp as makeApp, Browser, setupSalon, offerKeys, mailEnv } from './helpers.js';
import { verifyChain } from '../src/events.js';
import { trackRecord } from '../src/network.js';
import { rankAlternatives, reliability } from '../engines/nexus/engine.js';
import { createApp } from '../src/app.js';

const net = '/app/network';
const url = (salon, via = '') => `/s/${salon.slug}/offers?service=${salon.serviceId}${via ? '&via=' + via : ''}`;
const submit = (visitor, shop, offer, via, fields = {}) => visitor.post(`/s/${shop.slug}/request`,
  { service: shop.serviceId, name: 'Private Test', contact: 'visitor@example.org', consent: 'on', offer, via, ...fields });

async function accounts(options = {}) {
  const t = makeApp(options);
  const a = await setupSalon(t, { windows: [] });
  const b = await setupSalon(t, { name: 'East', email: 'east@example.org' });
  await t.db.prepare("UPDATE salons SET address = name || ' Street'").run();
  return { t, a, b, visitor: new Browser(t.app) };
}

async function invite(a, b, channel) {
  const params = { service: a.serviceId, peer: b.slug, channel };
  const preview = await a.owner.post(net + '/invite', params);
  assert.equal(preview.status, 200);
  const review = /name="review" value="([^"]+)"/.exec(preview.text)[1];
  return a.owner.post(net + '/invite', { ...params, review });
}

async function pair(a, b, channel = 'nexus', id = 1) {
  assert.equal((await invite(a, b, channel)).status, 303);
  assert.equal((await b.owner.post(net + '/' + id + '/approve', {})).status, 303);
}

test('Relay requires service review and both owners, has no reverse hop and works without local slots', async () => {
  const { a, b, visitor, t } = await accounts();
  assert.match((await a.owner.get('/app/plan')).text, /Pilot/);
  assert.equal((await invite(a, b, 'relay')).status, 303);
  assert.doesNotMatch((await visitor.get(url(a))).text, /East Street/);
  assert.match((await b.owner.get(net)).text, /Awaiting approval/);
  assert.equal((await visitor.get(url(b, 1))).status, 409);
  assert.equal((await a.owner.post(net + '/1/approve', {})).status, 403);
  assert.equal((await b.owner.post(net + '/1/approve', {})).status, 303);
  assert.equal((await b.owner.post(net + '/1/approve', {})).status, 409);
  const origin = await visitor.get(url(a));
  assert.match(origin.text, /East Street/);
  assert.match(origin.text, /via=1/);
  assert.match(origin.text, /waitlist/);
  const destination = await visitor.get(url(b, 1));
  assert.match(destination.text, /receiving salon/);
  assert.doesNotMatch((await visitor.get(url(b))).text, /via=/);
  assert.equal((await submit(visitor, b, offerKeys(destination.text)[0], 1)).status, 303);
  assert.equal(await t.db.prepare('SELECT channel FROM requests').first('channel'), 'relay');
});

test('Nexus: only destination gets personal details, email, status and appointment value', async () => {
  const env = mailEnv();
  const { a, b, t, visitor } = await accounts({ env });
  await pair(a, b);
  env.MAIL_SINK.length = 0;
  const key = offerKeys((await visitor.get(url(b, 1))).text)[0];
  const { status, location } = await submit(visitor, b, key, 1);
  assert.equal(status, 303);
  const r = await t.db.prepare('SELECT * FROM requests').first();
  assert.equal(r.channel, 'nexus');
  assert.equal(r.salon_id, 2);
  assert.equal(r.source_id, 1);
  assert.equal(r.total_min, 60);
  assert.equal(r.price_cents, 4000);
  assert.ok(!JSON.stringify(env.MAIL_SINK).includes('owner@lumen.test'));
  assert.match((await b.owner.get('/app')).text, /Private Test/);
  assert.equal((await a.owner.post('/app/requests/' + r.id + '/confirm', {})).status, 404);
  assert.equal((await b.owner.post('/app/requests/' + r.id + '/confirm', {})).status, 303);
  assert.match((await visitor.get(location)).text, /East Street/);
  t.setNow('2026-11-03T14:00:00Z');
  assert.equal((await b.owner.post('/app/appointments/' + r.id + '/completed', { revision: '1' })).status, 303);
  assert.match((await b.owner.get(net)).text, /€40\.00/);
  assert.match((await a.owner.get(net)).text, /Nexus · Requests 1 · Completed 1/);
  for (const path of [net, '/app', '/app/appointments', '/app/export/requests.csv', '/app/audit']) {
    const res = await a.owner.get(path);
    for (const secret of [r.token, r.ref, 'Private Test', 'visitor@example.org']) assert.ok(!res.text.includes(secret));
  }
  assert.deepEqual(await trackRecord(t, 2), { completed: 1, missed: 0 });
  for (const id of [1, 2]) assert.ok((await verifyChain(t.db, id)).ok);
});

test('revocation after display stops new holds, and does not disturb existing reservations', async () => {
  const { a, b, t, visitor } = await accounts();
  await pair(a, b);
  const [key, second] = offerKeys((await visitor.get(url(b, 1))).text);
  assert.equal((await submit(visitor, b, key, 1)).status, 303);
  assert.equal((await a.owner.post(net + '/1/remove', {})).status, 303);
  assert.equal((await submit(visitor, b, second, 1)).status, 409);
  assert.equal((await b.owner.post('/app/requests/1/confirm', {})).status, 303);
  await pair(a, b, 'relay', 2);
  assert.equal((await submit(visitor, b, second, 2)).status, 409);
  assert.equal(await t.db.prepare('SELECT COUNT(*) AS n FROM requests').first('n'), 1);
  await t.db.prepare("DELETE FROM salons WHERE id=1").run();
  const r = await t.db.prepare('SELECT source_id, route_id, channel, status FROM requests').first();
  assert.deepEqual(r, { source_id: null, route_id: null, channel: 'nexus', status: 'confirmed' });
});

test('race between last read and write: link removal or upgrade edit leaves neither hold nor audit event', async () => {
  for (const update of ['DELETE FROM routes', "UPDATE upgrades SET name='New treatment' WHERE salon_id=2"]) {
    const { a, b, t, visitor } = await accounts();
    await pair(a, b);
    const [key] = offerKeys((await visitor.get(url(b, 1))).text);
    const original = t.db.batch.bind(t.db);
    t.db.batch = async (stmts) => {
      if (stmts[0].sql.includes('INSERT INTO requests')) await t.db.prepare(update).run();
      return original(stmts);
    };
    assert.equal((await submit(visitor, b, key, 1)).status, 409);
    assert.equal(await t.db.prepare('SELECT COUNT(*) AS n FROM requests').first('n'), 0);
    assert.equal(await t.db.prepare("SELECT COUNT(*) AS n FROM events WHERE type='request.offer'").first('n'), 0);
  }
});

test('local and partner requests compete for one real chair', async () => {
  const { a, b, visitor, t } = await accounts();
  await pair(a, b);
  const local = offerKeys((await visitor.get(url(b))).text)[0];
  const partner = offerKeys((await visitor.get(url(b, 1))).text)[0];
  assert.notEqual(local, partner);
  assert.equal((await submit(visitor, b, local, 1)).status, 409);
  assert.equal((await submit(visitor, b, partner)).status, 409);
  const result = await Promise.all([submit(visitor, b, partner, 1), submit(visitor, b, local)]);
  assert.deepEqual(result.map(r => r.status).sort(), [303, 409]);
  assert.ok((await verifyChain(t.db, 2)).ok);
});

test('terms or identity drift suspend the connection even when both prices change together', async () => {
  for (const sql of [
    "UPDATE salons SET currency='GBP' WHERE id=2", "UPDATE salons SET timezone='UTC' WHERE id=1",
    "UPDATE salons SET address='New street' WHERE id=2", "UPDATE services SET price_cents=5000",
    "UPDATE services SET duration_min=50 WHERE salon_id=1", "UPDATE services SET active=0 WHERE salon_id=1",
    "UPDATE salons SET name='New location' WHERE id=2",
  ]) {
    const { a, b, t, visitor } = await accounts();
    await pair(a, b);
    const key = offerKeys((await visitor.get(url(b, 1))).text)[0];
    await t.db.prepare(sql).run();
    assert.equal((await submit(visitor, b, key, 1)).status, 409, sql);
  }
});

test('one direction, explicit price match, self, expired and demo invitation checks', async () => {
  const { a, b, t, visitor } = await accounts();
  assert.equal((await a.owner.post(net + '/invite', { peer: a.slug, channel: 'relay', service: a.serviceId })).status, 409);
  await t.db.prepare('UPDATE services SET price_cents=4500 WHERE salon_id=2').run();
  assert.equal((await a.owner.post(net + '/invite', { peer: b.slug, channel: 'relay', service: a.serviceId })).status, 409);
  await t.db.prepare('UPDATE services SET price_cents=4000 WHERE salon_id=2').run();
  await invite(a, b, 'relay');
  assert.equal((await invite(a, b, 'nexus')).status, 409);
  t.advance(7 * 86400000);
  assert.notEqual((await b.owner.post(net + '/1/approve', {})).status, 303);
  await visitor.post('/demo', {});
  assert.equal((await visitor.post(net + '/invite', {})).status, 403);
});

test('operator switch stops even existing links; local bookings still work', async () => {
  const { a, b, t } = await accounts();
  await pair(a, b);
  const off = new Browser(createApp({ db: t.db, env: { NETWORK_MODE: 'off' }, clock: () => t.now }));
  assert.doesNotMatch((await off.get(url(a))).text, /via=1/);
  assert.equal((await off.get(url(b, 1))).status, 409);
  const issued = await b.owner.post('/app/recovery', { service: b.serviceId, start: '11:00', date: '2026-11-07',
    checked: 'on', contact: 'local@example.org' });
  await off.get(issued.text.match(/\/claim\/[\w-]{43}/)[0]);
  assert.ok(offerKeys((await off.get(url(b))).text).length);
});

test('higher source uplift is required; day and time filters follow the client', async () => {
  const { a, b, t, visitor } = await accounts();
  await pair(a, b, 'relay');
  const prefs = '&day=2026-11-03&after=14%3A00';
  const choices = offerKeys((await visitor.get(url(b, 1) + prefs)).text);
  assert.equal(choices.length, 3);
  assert.match(choices[0], /^2026-11-03@840/);
  assert.match((await visitor.get(url(a) + prefs)).text, /after=14%3A00/);
  assert.equal((await visitor.get(url(b) + '&day=2040-01-01')).status, 400);
  await t.db.prepare('UPDATE salons SET min_uplift_pct=50 WHERE id=1').run();
  assert.equal(offerKeys((await visitor.get(url(b, 1))).text).length, 0);
  assert.equal((await submit(visitor, b, choices[0], 1, { day: '2026-11-03', after: '14:00' })).status, 409);
});

test('Nexus order uses recorded outcomes, neutral prior, time and stable ties', () => {
  const row = (id, channel, completed, missed, start_min) => ({ route: { id, channel }, completed, missed, offer: { slot_date: '2027-01-01', start_min } });
  const candidates = [row(1, 'nexus', 2, 0, 800), row(2, 'nexus', 0, 0, 700), row(3, 'nexus', 2, 0, 700), row(4, 'relay', 0, 9, 1000), row(5, 'nexus', 2, 0, 700)];
  assert.equal(reliability(0, 0), .5);
  assert.throws(() => reliability(-1, 2));
  assert.deepEqual(rankAlternatives(candidates).map(r => r.route.id), [4, 3, 5, 1, 2]);
});

test('client cancellation is neutral, unconfirmed expiry lowers score and ages out', async () => {
  const { a, b, t, visitor } = await accounts();
  await pair(a, b);
  const [key] = offerKeys((await visitor.get(url(b, 1))).text);
  const booked = await submit(visitor, b, key, 1);
  assert.equal((await visitor.post(booked.location + '/cancel', { revision: 0 })).status, 303);
  assert.equal((await submit(visitor, b, key, 1, { contact: 'second@example.org' })).status, 303);
  t.advance(25 * 3600000);
  await visitor.get(url(a));
  assert.deepEqual(await trackRecord(t, 2), { completed: 0, missed: 1 });
  t.advance(90 * 86400000);
  assert.deepEqual(await trackRecord(t, 2), { completed: 0, missed: 0 });
});

/* ------------------------------ invitation limits ----------------------------- */

const salonId = async (t, email) => t.db.prepare('SELECT salon_id FROM users WHERE email = ?').bind(email).first('salon_id');

async function inviteService(owner, serviceId, peer, channel = 'nexus') {
  const params = { service: serviceId, peer, channel };
  const preview = await owner.post(net + '/invite', params);
  const review = /name="review" value="([^"]+)"/.exec(preview.text);
  return review ? owner.post(net + '/invite', { ...params, review: review[1] }) : preview;
}

async function matchingServices(t, owner, email, count) {
  for (let k = 0; k < count; k++) await owner.post('/app/services', { name: 'Cut & finish', duration: '45', price: '40' });
  const { results } = await t.db.prepare('SELECT id FROM services WHERE salon_id = ? ORDER BY id').bind(await salonId(t, email)).all();
  return results.map((r) => r.id);
}

test('two throwaway salons cannot fill a destination: a real partner still connects', async () => {
  const t = makeApp();
  const target = await setupSalon(t, { name: 'Target', email: 'target@example.org' });
  const spam = [];
  for (const email of ['spam1@example.org', 'spam2@example.org']) spam.push({ ...(await setupSalon(t, { name: email, email, windows: [] })), email });
  const real = await setupSalon(t, { name: 'Real Partner', email: 'real@example.org', windows: [] });
  await t.db.prepare("UPDATE salons SET address = name || ' Street'").run();
  for (const s of spam) {
    for (const id of await matchingServices(t, s.owner, s.email, 49)) {
      t.advance(120000); // stay inside the 60-per-hour form limit
      await inviteService(s.owner, id, target.slug);
    }
  }
  const targetId = await salonId(t, 'target@example.org');
  const waiting = await t.db.prepare('SELECT COUNT(*) AS n FROM routes WHERE target_id = ? AND approved_at IS NULL').bind(targetId).first('n');
  assert.equal(waiting, 6, 'three waiting invitations per sending salon');
  assert.equal((await inviteService(real.owner, real.serviceId, target.slug)).status, 303);
  const id = await t.db.prepare('SELECT id FROM routes WHERE source_id = ?').bind(await salonId(t, 'real@example.org')).first('id');
  assert.equal((await target.owner.post(`${net}/${id}/approve`, {})).status, 303);
});

test('a salon has at most ten unanswered invitations out at a time', async () => {
  const t = makeApp();
  const source = await setupSalon(t, { name: 'Sender', email: 'sender@example.org', windows: [] });
  const targets = [];
  for (let k = 0; k < 11; k++) {
    t.advance(15 * 60000); // stay inside the sign-up limit of five per hour from one address
    targets.push(await setupSalon(t, { name: `Target ${k}`, email: `target${k}@example.org` }));
  }
  await t.db.prepare("UPDATE salons SET address = name || ' Street'").run();
  const ids = await matchingServices(t, source.owner, 'sender@example.org', 3); // four services: room for twelve destinations
  const send = async (k) => {
    t.advance(120000);
    return inviteService(source.owner, ids[k % ids.length], targets[k].slug);
  };
  for (let k = 0; k < 10; k++) assert.equal((await send(k)).status, 303, `invitation ${k + 1}`);
  const refused = await send(10);
  assert.equal(refused.status, 409);
  assert.match(refused.text, /Check service terms, existing connections and limits/);
  const first = await t.db.prepare('SELECT id FROM routes WHERE target_id = ?').bind(await salonId(t, 'target0@example.org')).first('id');
  assert.equal((await targets[0].owner.post(`${net}/${first}/approve`, {})).status, 303);
  assert.equal((await send(10)).status, 303, 'an answered invitation frees its place');
});

test('the destination blocks a salon: its invitations go, it cannot invite again until unblocked', async () => {
  const { t, a, b } = await accounts();
  const more = await matchingServices(t, a.owner, 'owner@lumen.test', 1);
  assert.equal((await inviteService(a.owner, a.serviceId, b.slug)).status, 303);
  assert.equal((await inviteService(a.owner, more.at(-1), b.slug)).status, 303);
  const page = await b.owner.get(net);
  assert.match(page.text, /Block salon/);
  const id = Number(/\/app\/network\/(\d+)\/block/.exec(page.text)[1]);
  assert.equal((await b.owner.post(`${net}/${id}/block`, {})).status, 303);
  assert.equal(await t.db.prepare('SELECT COUNT(*) AS n FROM routes').first('n'), 0);
  const blockedPage = await b.owner.get(net);
  assert.match(blockedPage.text, /Blocked salons/);
  assert.match(blockedPage.text, /Studio Lumen/);
  assert.equal((await inviteService(a.owner, a.serviceId, b.slug)).status, 409);
  assert.equal((await a.owner.post(`${net}/1/block`, {})).status, 409, 'only the receiving owner can block');
  const sourceId = await salonId(t, 'owner@lumen.test');
  assert.equal((await b.owner.post(`${net}/unblock`, { salon: sourceId })).status, 303);
  assert.equal((await inviteService(a.owner, a.serviceId, b.slug)).status, 303);
  const types = (await t.db.prepare('SELECT type FROM events WHERE salon_id = ? ORDER BY id').bind(await salonId(t, 'east@example.org')).all()).results.map((e) => e.type);
  assert.ok(types.includes('connection.blocked') && types.includes('connection.unblocked'));
  assert.ok((await verifyChain(t.db, await salonId(t, 'east@example.org'))).ok);
});

test('waiting invitations leave room; approval stops at one hundred confirmed connections', async () => {
  const { t, a, b } = await accounts();
  const targetId = await salonId(t, 'east@example.org');
  const targetService = await t.db.prepare('SELECT id FROM services WHERE salon_id = ?').bind(targetId).first('id');
  await t.db.prepare("INSERT INTO salons (slug, name, timezone, currency, created_at, address) VALUES ('filler', 'Filler', 'Europe/Berlin', 'EUR', 'x', 'F')").run();
  const fillerId = await t.db.prepare("SELECT id FROM salons WHERE slug = 'filler'").first('id');
  const connect = async () => {
    const service = await t.db
      .prepare("INSERT INTO services (salon_id, name, duration_min, price_cents, created_at) VALUES (?, 'Cut & finish', 45, 4000, 'x') RETURNING id")
      .bind(fillerId)
      .first('id');
    await t.db
      .prepare(
        `INSERT INTO routes (source_id, target_id, source_service, target_service, channel, service_name, currency, timezone, base_min, price_cents,
           source_slug, target_slug, source_name, target_name, source_address, target_address, created_at, expires_at, approved_at)
         VALUES (?, ?, ?, ?, 'nexus', 'Cut & finish', 'EUR', 'Europe/Berlin', 45, 4000, 'filler', 'east', 'Filler', 'East', 'F', 'East Street', 'x', 'x', 'x')`,
      )
      .bind(fillerId, targetId, service, targetService)
      .run();
  };
  for (let k = 0; k < 99; k++) await connect();
  assert.equal((await inviteService(a.owner, a.serviceId, b.slug)).status, 303, 'ninety-nine confirmed: an invitation can wait');
  await connect();
  const waiting = await t.db.prepare('SELECT id FROM routes WHERE approved_at IS NULL').first('id');
  const refused = await b.owner.post(`${net}/${waiting}/approve`, {});
  assert.equal(refused.status, 409);
  assert.match(refused.text, /Check service terms, existing connections and limits/);
  await t.db.prepare('DELETE FROM routes WHERE source_id = ? AND id = (SELECT MAX(id) FROM routes WHERE source_id = ?)').bind(fillerId, fillerId).run();
  assert.equal((await b.owner.post(`${net}/${waiting}/approve`, {})).status, 303);
});

test('different names need an explicit pair, two approvals and matching terms on every visit', async () => {
  const { a, b, t, visitor } = await accounts();
  await t.db.prepare("UPDATE services SET name = 'Cut and style' WHERE salon_id = 2").run();
  const params = { service: a.serviceId, peer: b.slug, channel: 'nexus' };
  const pick = await a.owner.post(net + '/invite', params);
  assert.match(pick.text, /name="target_service"/);
  assert.doesNotMatch(pick.text, /name="review"/);
  const choice = { ...params, target_service: b.serviceId };
  const preview = await a.owner.post(net + '/invite', choice);
  const review = /name="review" value="([^"]+)"/.exec(preview.text)[1];
  assert.equal((await a.owner.post(net + '/invite', { ...choice, review })).status, 303);
  assert.doesNotMatch((await visitor.get(url(a))).text, /via=1/);
  assert.match((await b.owner.get(net)).text, /Cut and style/);
  assert.equal((await b.owner.post(net + '/1/approve', {})).status, 303);
  const page = await visitor.get(url(a));
  assert.match(page.text, /Cut and style/);
  assert.match(page.text, /via=1/);
  const [key] = offerKeys((await visitor.get(url(b, 1))).text);
  assert.ok(key);
  await t.db.prepare('UPDATE services SET duration_min = 50 WHERE salon_id = 2').run();
  assert.doesNotMatch((await visitor.get(url(a))).text, /via=1/);
  assert.equal((await submit(visitor, b, key, 1)).status, 409);
});

test('finish-by is inclusive and survives the handoff to the sister location', async () => {
  const { a, b, visitor } = await accounts();
  await pair(a, b, 'relay');
  const path = url(a) + '&day=2026-11-03&until=';
  assert.doesNotMatch((await visitor.get(path + '13:59')).text, /via=1/);
  const page = await visitor.get(path + '14:00');
  assert.match(page.text, /via=1/);
  assert.match(page.text, /until=14(?:%3A|:)00/);
  const query = '&day=2026-11-03&until=14:00';
  const keys = offerKeys((await visitor.get(url(b, 1) + query)).text);
  assert.equal(keys.length, 1);
  assert.equal((await submit(visitor, b, keys[0], 1, { day: '2026-11-03', until: '13:59' })).status, 409);
  assert.equal((await submit(visitor, b, keys[0], 1, { day: '2026-11-03', until: '14:00' })).status, 303);
});

test('confirmation respects the quoted notice even if the salon later extends it', async () => {
  const { b, visitor, t } = await accounts();
  await t.db.prepare('UPDATE salons SET cancel_notice_min = 0').run();
  const [offer] = offerKeys((await visitor.get(url(b))).text);
  const booked = await submit(visitor, b, offer, undefined);
  assert.equal((await b.owner.post('/app/requests/1/confirm', {})).status, 303);
  await t.db.prepare('UPDATE salons SET cancel_notice_min = 10080').run();
  t.setNow('2026-11-03T11:59:00Z');
  assert.equal((await visitor.post(booked.location + '/cancel', { revision: 1 })).status, 303);
  assert.equal(await t.db.prepare('SELECT canceled_by FROM requests').first('canceled_by'), 'client');
});

test('a salon cannot turn an appointment into a cancellation after its start', async () => {
  const { b, visitor, t } = await accounts();
  const [offer] = offerKeys((await visitor.get(url(b))).text);
  await submit(visitor, b, offer, undefined);
  assert.equal((await b.owner.post('/app/requests/1/confirm', {})).status, 303);
  t.setNow('2026-11-03T12:01:00Z');
  assert.equal((await b.owner.post('/app/appointments/1/canceled', { revision: 1 })).status, 409);
  t.setNow('2026-11-03T14:00:00Z');
  assert.equal((await b.owner.post('/app/appointments/1/no_show', { revision: 1 })).status, 303);
});
