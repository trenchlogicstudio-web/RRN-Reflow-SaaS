// Copyright (c) 2026 Miloš Petrović (Trench Logic Studio) · SPDX-License-Identifier: MIT
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { snapshot } from '../scripts/snapshot.js';
import { createD1 } from '../src/db/node-d1.js';
import { ensureSchema, SCHEMA_SQL, MIGRATIONS } from '../src/db/schema.js';
import { verifyChain } from '../src/events.js';
import { makeInvitedApp as makeApp, Browser, setupSalon, offerKeys, clientRequests } from './helpers.js';
import { createApp } from '../src/app.js';
import { selectBundle, computeOffers } from '../engines/reflow/engine.js';
import { validSlotInstant } from '../src/availability.js';

test('snapshot of an open version 3 WAL database restores and migrates without replacing existing files', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'rrn-test-'));
  const orig = join(dir, 'local.sqlite'), copy = join(dir, 'copy.sqlite'), dest = join(dir, 'restore.sqlite');
  const db = createD1(orig);
  let restored;
  try {
    await db.exec(SCHEMA_SQL + MIGRATIONS[2] + MIGRATIONS[3] + "UPDATE meta SET value='3' WHERE key='schema_version';");
    await db.exec("INSERT INTO salons(slug,name,timezone,currency,created_at) VALUES('sample','Sample','UTC','EUR','2026-11-01')");
    assert.deepEqual(snapshot(orig, copy), { schema: 3, salons: 1, requests: 0 });
    assert.throws(() => snapshot(orig, copy), /exists/);
    await db.exec('DELETE FROM salons');
    snapshot(copy, dest);
    restored = createD1(dest);
    await ensureSchema(restored);
    assert.equal(await restored.prepare('SELECT COUNT(*) AS n FROM routes').first('n'), 0);
    assert.equal(await restored.prepare('SELECT slug FROM salons').first('slug'), 'sample');
    writeFileSync(join(dir, 'bad.sqlite'), 'corrupt');
    assert.throws(() => snapshot(join(dir, 'bad.sqlite'), join(dir, 'fresh.sqlite')));
  } finally {
    db.close();
    restored?.close();
    rmSync(dir, { force: true, recursive: true });
  }
});

test('newer schema versions are refused', async () => {
  const db = createD1();
  await db.exec(SCHEMA_SQL + "UPDATE meta SET value='100' WHERE key='schema_version';");
  await assert.rejects(() => ensureSchema(db), /Incompatible/);
  db.close();
});

test('version 4 recovery preserves a real booking, private link, audit chain and capacity', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'rrn-test-'));
  const orig = join(dir, 'main.sqlite'), dest = join(dir, 'backup.sqlite');
  const db = createD1(orig);
  const clock = () => new Date('2026-11-02T08:00:00Z');
  let restored;
  try {
    const t = { db, app: createApp({ db, clock, env: { PBKDF2_ITERATIONS: '10000' } }) };
    const a = await setupSalon(t);
    const issued = await a.owner.post('/app/recovery', { service: a.serviceId, start: '11:00', date: '2026-11-07',
      checked: 'on', contact: 'nora@example.org' });
    const visitor = new Browser(t.app);
    const claim = await visitor.get(issued.text.match(/\/claim\/[\w-]{43}/)[0]);
    const [key] = offerKeys((await visitor.get(claim.location)).text);
    const res = await visitor.post('/s/' + a.slug + '/request', {
      name: 'Nora', contact: 'nora@example.org', service: a.serviceId, consent: 'on', offer: key,
    });
    assert.equal(res.status, 303);
    snapshot(orig, dest);
    restored = createD1(dest);
    const client = new Browser(createApp({ db: restored, clock }));
    assert.match((await client.get(res.location)).text, /Request sent/);
    const page = await client.get('/s/' + a.slug + '/offers?service=' + a.serviceId);
    assert.ok(!offerKeys(page.text).includes(key));
    assert.ok((await verifyChain(restored, 1)).ok);
  } finally {
    db.close();
    restored?.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

test('a waitlist client can recover a slot exactly once with fresh consent and personal confirmation', async () => {
  const t = makeApp(), a = await setupSalon(t, { windows: [] }), client = new Browser(t.app);
  const initial = await client.post('/s/' + a.slug + '/waitlist', { name: 'Nora', contact: 'test@example.org', service: a.serviceId, note: 'Tuesday', consent: 'on' });
  const path = initial.location + '/reschedule';
  assert.equal(offerKeys((await client.get(path)).text).length, 0);
  await a.owner.post('/app/hours', { day: '2', start: '13:00', end: '16:00', capacity: '1' });
  const [offer] = offerKeys((await client.get(path)).text);
  assert.equal((await client.post(path, { offer })).status, 400);
  const res = await Promise.all([0, 1].map(() => client.post(path, { offer, consent: 'on' })));
  assert.deepEqual(res.map(r => r.status).sort(), [303, 409]);
  const r = await t.db.prepare('SELECT * FROM requests').first();
  assert.equal(r.kind, 'offer');
  assert.equal(r.note, null);
  assert.equal(r.status, 'pending');
  assert.equal(r.recovered_at, t.now.toISOString());
  assert.equal((await a.owner.post('/app/requests/1/confirm', { revision: 0 })).status, 409);
  assert.equal((await a.owner.post('/app/requests/1/confirm', { revision: 1 })).status, 303);
  assert.equal((await client.post(initial.location + '/cancel', { revision: 0 })).status, 409);
  assert.match((await a.owner.get('/app/network')).text, /From waitlist<\/dt><dd>1/);
});

test('waitlist withdrawal works and removes access to recovery', async () => {
  const t = makeApp(), a = await setupSalon(t), client = new Browser(t.app);
  const r = await client.post('/s/' + a.slug + '/waitlist', { name: 'C', contact: 'test@example.org', service: a.serviceId, consent: 'on' });
  assert.equal((await client.post(r.location + '/cancel', { revision: '0' })).status, 303);
  assert.equal((await client.get(r.location + '/reschedule')).status, 409);
});

test('adjacent blocks share a chair in search, reservation and confirmation', async () => {
  const t = makeApp(), a = await setupSalon(t, { capacity: 2 });
  for (const [start, end] of [['13:00', '13:30'], ['13:30', '14:00']]) {
    assert.equal((await a.owner.post('/app/availability', { date: '2026-11-03', start, end, capacity: '1' })).status, 303);
  }
  const r = await clientRequests(t, a.slug, a.serviceId);
  assert.match(r.key, /@780#/);
  assert.equal(r.res.status, 303);
  assert.equal((await a.owner.post('/app/requests/1/confirm', {})).status, 303);
  assert.equal(await t.db.prepare('SELECT status FROM requests').first('status'), 'confirmed');
  const second = await clientRequests(t, a.slug, a.serviceId);
  assert.match(second.key, /@840#/);
});

test('bundle sees all 50 upgrades and finds the best late entry', () => {
  const upgrades = Array.from({ length: 50 }, (_, id) => ({ id, added_min: id === 49 ? 14 : 5 }));
  assert.deepEqual(selectBundle({ id: 1, duration_min: 45 }, upgrades).items.map(u => u.id), [49]);
});

test('bundle dynamic programming agrees with an independent exhaustive oracle on 100 seeded catalogs', () => {
  let seed = 42;
  function next() {
    seed = (seed * 16807) % 2147483647;
    return seed;
  }
  for (let k = 0; k < 100; k++) {
    const need = 1 + next() % 120;
    const pool = Array.from({ length: 9 }, (_, id) => ({ id, added_min: 1 + next() % 25 }));
    const choices = [];
    for (let mask = 1; mask < 512; mask++) {
      const picked = pool.filter(p => mask & (1 << p.id));
      const sum = picked.reduce((acc, p) => acc + p.added_min, 0);
      if (sum >= need) choices.push([sum, picked.length, picked.map(p => p.id).join('')]);
    }
    choices.sort((a, b) => a[0] - b[0] || a[1] - b[1] || a[2].localeCompare(b[2]));
    const value = selectBundle({ id: 1, duration_min: need }, pool, 100);
    assert.equal(value?.items.map(p => p.id).join(''), choices[0]?.[2]);
  }
});

test('DST gaps, repeated times and half-hour transitions are skipped before truncating the day', () => {
  for (const [zone, slot_date, start_min] of [['Europe/Berlin', '2026-10-25', 135], ['Europe/Berlin', '2026-03-29', 135], ['Australia/Lord_Howe', '2026-04-05', 100]]) {
    assert.equal(validSlotInstant({ slot_date, start_min, end_min: start_min + 5 }, zone), false);
  }
  const result = computeOffers({ service: { id: 1, duration_min: 45, price_cents: 4000 }, upgrades: [{ id: 1, added_min: 15 }],
    windows: [{ weekday: 7, start_min: 120, end_min: 300, capacity: 1 }], now: { date: '2026-03-29', min: 0 },
    acceptSlot: o => validSlotInstant(o, 'Europe/Berlin') });
  assert.equal(result.offers[0].start_min, 180);
});

test('same numeric price in another currency, renamed upgrades, changed policy and moved address invalidate old quotes', async () => {
  const t = makeApp(), a = await setupSalon(t), client = new Browser(t.app);
  for (const sql of ["UPDATE salons SET currency='USD'", "UPDATE upgrades SET name='Another upgrade'",
    "UPDATE salons SET hold_hours=2", "UPDATE salons SET address='New street'"]) {
    const [offer] = offerKeys((await client.get('/s/' + a.slug + '/offers?service=' + a.serviceId)).text);
    await t.db.exec(sql);
    const r = await client.post('/s/' + a.slug + '/request', { service: a.serviceId, name: 'Test', contact: 'test@example.org', consent: 'on', offer });
    assert.equal(r.status, 409);
  }
});

test('retrying the same browser form cannot take two chairs or create two waitlist records', async () => {
  const t = makeApp(), a = await setupSalon(t, { capacity: 2 }), v = new Browser(t.app);
  const url = '/s/' + a.slug;
  const page = await v.get(url + '/offers?service=' + a.serviceId);
  const submission = page.text.match(/name="submission" value="([^"]+)"/)[1];
  const fields = { service: a.serviceId, name: 'Visitor', contact: 'v@example.org', consent: 'on', submission, offer: offerKeys(page.text)[0] };
  for (const endpoint of ['/request', '/waitlist']) {
    if (endpoint === '/waitlist') {
      fields.contact = 'waiting@example.org';
      fields.submission = 'w'.repeat(24);
    }
    const responses = await Promise.all([v.post(url + endpoint, fields), v.post(url + endpoint, fields)]);
    assert.deepEqual(responses.map(x => x.status).sort(), [200, 303]);
    const receipt = responses.find(x => x.status === 200);
    assert.match(receipt.text, /Request already received/);
    assert.doesNotMatch(receipt.text, /href="\/r\/|v@example\.org/);
    assert.equal(receipt.location, null);
  }
  assert.equal(await t.db.prepare('SELECT COUNT(*) AS n FROM requests').first('n'), 2);
  assert.ok((await verifyChain(t.db, 1)).ok);
});

test('a retry after the last chair has gone acknowledges the original form once', async () => {
  const t = makeApp(), a = await setupSalon(t, { capacity: 1 }), v = new Browser(t.app);
  const url = '/s/' + a.slug;
  const page = await v.get(url + '/offers?service=' + a.serviceId);
  const fields = { service: a.serviceId, name: 'Visitor', contact: 'v@example.org', consent: 'on',
    submission: page.text.match(/name="submission" value="([^"]+)"/)[1], offer: offerKeys(page.text)[0] };
  const first = await v.post(url + '/request', fields);
  assert.equal(first.status, 303);
  const retry = await v.post(url + '/request', fields);
  assert.equal(retry.status, 200);
  assert.match(retry.text, /The salon received your earlier request/);
  assert.ok(!retry.text.includes(first.location));
  assert.equal(await t.db.prepare("SELECT COUNT(*) AS n FROM events WHERE type='request.offer'").first('n'), 1);
  assert.equal(await t.db.prepare("SELECT n FROM stats_daily WHERE metric='request'").first('n'), 1);
  const other = await v.post(url + '/request', { ...fields, submission: 'n'.repeat(24) });
  assert.equal(other.status, 409);
});
