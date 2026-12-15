// Copyright (c) 2026 Miloš Petrović (Trench Logic Studio) · SPDX-License-Identifier: MIT
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, verify } from 'node:crypto';
import { makeApp, setupSalon, Browser, offerKeys } from './helpers.js';
import { createApp } from '../src/app.js';
import { dailyMaintenance } from '../src/maintenance.js';

const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const account = { client_email: 'example@invalid.test', private_key: privateKey.export({ type: 'pkcs8', format: 'pem' }) };
const input = { service: 1, start: '11:00', date: '2026-11-07', contact: 'local@example.org' };
const appt = { ...input, name: 'Private Customer', consent: 'on' };
const time = dateTime => ({ dateTime: dateTime + ':00Z' });
const full = { id: 'busy', start: time('2026-11-07T10:00'), end: time('2026-11-07T10:45') };

async function linked() {
  const t = makeApp();
  const { owner, slug } = await setupSalon(t, { capacity: 3 });
  const id = (await owner.get('/app/recovery')).text.match(/id="connection-id">([\w-]+)/)[1];
  const env = { GOOGLE_SERVICE_ACCOUNT_JSON: JSON.stringify(account), RRN_CONNECTORS: JSON.stringify({ [id]: { calendar: 'room@test.invalid' } }) };
  const fake = { events: [full], posts: 0, deletes: 0 };
  async function fetchImpl(url, init) {
    const u = new URL(url);
    if (u.hostname === 'oauth2.googleapis.com') {
      const [head, payload, signature] = init.body.get('assertion').split('.');
      assert.ok(verify('RSA-SHA256', Buffer.from(head + '.' + payload), publicKey, Buffer.from(signature, 'base64url')));
      return Response.json({ access_token: 'offline' });
    }
    assert.equal(u.hostname, 'www.googleapis.com');
    assert.equal(init.headers.authorization, 'Bearer offline');
    assert.ok(u.pathname.startsWith('/calendar/v3/calendars/room%40test.invalid/events'));
    if (fake.offline) throw new Error('Provider unavailable');
    const eventId = u.pathname.split('/').at(-1);
    const event = fake.events.find(e => e.id === eventId);
    if (init.method === 'DELETE') {
      assert.equal(init.headers['if-match'], event.etag);
      if (fake.failDelete) return Response.json({}, { status: 503 });
      fake.deletes++;
      fake.events = fake.events.filter(e => e !== event);
      return new Response(null, { status: 204 });
    }
    if (init.method === 'POST') {
      const record = JSON.parse(init.body);
      assert.ok(!init.body.includes(appt.contact) && !init.body.includes(appt.name));
      assert.equal(record.transparency, 'opaque');
      if (fake.events.some(e => e.id === record.id)) return Response.json({}, { status: 409 });
      record.etag = '"v1"';
      fake.posts++;
      fake.events.push(record);
      if (fake.timeout) throw new Error('Response lost');
      return Response.json(record);
    }
    if (eventId === 'events') {
      assert.equal(u.searchParams.get('singleEvents'), 'true');
      return Response.json({ items: fake.events });
    }
    return Response.json(event || {}, { status: event ? 200 : 404 });
  }
  const app = createApp({ db: t.db, env, clock: () => t.now, fetchImpl });
  owner.app = app;
  const client = new Browser(app);
  async function invite() {
    const issued = await owner.post('/app/recovery', input);
    assert.equal(issued.status, 200);
    const claim = await client.get(issued.text.match(/\/claim\/[\w-]{43}/)[0]);
    const offers = offerKeys((await client.get(claim.location)).text);
    assert.ok(offers.length);
    return offers;
  }
  const reserve = offer => client.post('/s/' + slug + '/request', { ...appt, offer });
  const confirm = () => owner.post('/app/requests/1/confirm', {});
  const cancel = () => owner.post('/app/appointments/1/canceled', { revision: 1 });
  return { t, env, fetchImpl, owner, client, fake, invite, reserve, confirm, cancel };
}

test('calendar denies an available original time and rechecks real capacity at submit and confirm', async () => {
  const { fake, owner, t, reserve, invite, confirm } = await linked();
  assert.equal((await owner.post('/app/recovery', { ...input, start: '14:00', checked: 'on' })).status, 409);
  fake.events.push({ id: 'transparent', transparency: 'transparent', start: { date: '2026-11-03' }, end: { date: '2026-11-04' } });
  const [choice] = await invite();
  fake.events.push({ id: 'external', start: time('2026-11-03T12:20'), end: time('2026-11-03T12:40') });
  assert.equal((await reserve(choice)).status, 409);
  const taken = fake.events.pop();
  assert.equal((await reserve(choice)).status, 303);
  fake.events.push(taken);
  assert.equal((await confirm()).status, 409);
  assert.equal(fake.posts, 0);
  fake.events.pop();
  fake.offline = true;
  assert.equal((await confirm()).status, 503);
  assert.equal(await t.db.prepare('SELECT status FROM requests').first('status'), 'pending');
});

test('a lost calendar reply is retried once without a duplicate, and cancellation deletion retries on maintenance', async () => {
  const { fake, t, env, fetchImpl, reserve, invite, confirm, cancel } = await linked();
  const [choice] = await invite();
  assert.equal((await reserve(choice)).status, 303);
  fake.timeout = true;
  assert.equal((await confirm()).status, 503);
  fake.timeout = false;
  assert.equal((await confirm()).status, 303);
  assert.equal(fake.posts, 1);
  assert.equal(fake.events.at(-1).start.dateTime, '2026-11-03T12:00:00.000Z');
  assert.equal(fake.events.at(-1).end.dateTime, '2026-11-03T13:00:00.000Z');
  assert.equal(await t.db.prepare('SELECT state FROM calendar_entries').first('state'), 'active');
  fake.failDelete = true;
  assert.equal((await cancel()).status, 303);
  assert.equal(await t.db.prepare('SELECT state FROM calendar_entries').first('state'), 'review');
  fake.failDelete = false;
  await dailyMaintenance(t.db, t.now, { env, fetchImpl });
  assert.equal(fake.deletes, 1);
  assert.deepEqual(fake.events, [full]);
});

test('manually moved external events are flagged and never deleted automatically', async () => {
  const { fake, t, reserve, invite, confirm, cancel, owner } = await linked();
  const [choice] = await invite();
  await reserve(choice);
  await confirm();
  fake.events.at(-1).start = time('2026-11-03T12:10');
  await owner.post('/app/recovery/check', {});
  assert.equal(await t.db.prepare('SELECT state FROM calendar_entries').first('state'), 'review');
  await cancel();
  assert.equal(fake.deletes, 0);
});

test('all-day busy time hides the entire day, and removing a configured binding fails closed', async () => {
  const { fake, env, reserve, invite, t, confirm } = await linked();
  fake.events.push({ id: 'holiday', start: { date: '2026-11-03' }, end: { date: '2026-11-04' } });
  const [choice] = await invite();
  assert.equal((await reserve(choice)).status, 303);
  assert.equal(await t.db.prepare('SELECT slot_date FROM requests').first('slot_date'), '2026-11-10');
  env.RRN_CONNECTORS = '{}';
  assert.equal((await confirm()).status, 503);
  assert.equal((await reserve(choice)).status, 403);
});

test('rescheduling releases the old event and a fresh confirmation reserves the new time once', async () => {
  const { invite, reserve, confirm, client, fake, owner } = await linked();
  const booked = await reserve((await invite())[0]);
  assert.equal((await confirm()).status, 303);
  const previous = fake.events.at(-1);
  const route = booked.location + '/reschedule';
  const [offer] = offerKeys((await client.get(route)).text);
  assert.ok(offer);
  assert.equal((await client.post(route, { offer, revision: 1 })).status, 303);
  assert.equal(fake.deletes, 1);
  assert.deepEqual(fake.events, [full]);
  assert.equal((await owner.post('/app/requests/1/confirm', { revision: 2 })).status, 303);
  assert.equal(fake.posts, 2);
  assert.notEqual(previous.id, fake.events.at(-1).id);
  assert.notEqual(previous.start.dateTime, fake.events.at(-1).start.dateTime);
});
