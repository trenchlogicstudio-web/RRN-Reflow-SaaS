// Copyright (c) 2026 Miloš Petrović (Trench Logic Studio) · SPDX-License-Identifier: MIT
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { makeInvitedApp as makeApp, Browser, setupSalon, offerKeys, PASSWORD, clientRequests } from './helpers.js';
import { TEMPLATES } from '../src/templates.js';
import { ensureSchema, SCHEMA_SQL, MIGRATIONS } from '../src/db/schema.js';
import { menuTerms } from '../src/quote.js';

const visit = { name: 'Ada', contact: 'ada@example.org', consent: 'on', service: 1 };
const url = (slug, id = 1) => `/s/${slug}/offers?service=${id}`;

async function preset(t, tpl, overrides = {}) {
  const owner = new Browser(t.app);
  const signup = await owner.post('/signup', {
    salon: 'Studio', email: 'owner@example.org', password: PASSWORD, timezone: 'Europe/Berlin', currency: 'EUR', terms: 'on',
  });
  assert.equal(signup.status, 303);
  const form = { template: tpl.id, pairs: '1', day: ['2', '3'], start: '13:00', end: '16:00', capacity: 1 };
  tpl.services.forEach(([name, minutes], i) => Object.assign(form, {
    [`s${i}_on`]: 'on', [`s${i}_name`]: name, [`s${i}_minutes`]: minutes, [`s${i}_price`]: '40',
    [`u${i}_on`]: 'on', [`u${i}_name`]: tpl.upgrades[i][0], [`u${i}_minutes`]: tpl.upgrades[i][1],
  }));
  assert.equal((await owner.post('/app/setup', { ...form, ...overrides })).status, 303);
  return (await t.db.prepare('SELECT s.id, s.name, u.name AS extra, u.stackable FROM services s JOIN upgrades u ON u.service_id = s.id ORDER BY s.id').all()).results;
}

for (const tpl of TEMPLATES) {
  test(`${tpl.id}: every included treatment belongs to its service and fits a real visit`, async () => {
    const t = makeApp();
    const rows = await preset(t, tpl);
    assert.equal(rows.length, tpl.services.length);
    for (const [i, row] of rows.entries()) {
      assert.equal(row.name, tpl.services[i][0]);
      assert.equal(row.extra, tpl.upgrades[i][0]);
      assert.equal(row.stackable, 0);
      const page = await new Browser(t.app).get(url('studio', row.id));
      assert.ok(offerKeys(page.text).length > 0, row.name);
    }
  });
}

test('a skipped parent drops its treatment even when selected names repeat', async () => {
  const t = makeApp();
  const tpl = TEMPLATES[0];
  const rows = await preset(t, tpl, { s0_on: null, s2_name: tpl.services[1][0] });
  assert.deepEqual(rows.map(r => r.extra), tpl.upgrades.slice(1).map(u => u[0]));
  assert.equal(await t.db.prepare('SELECT COUNT(*) FROM upgrades').first('COUNT(*)'), rows.length);
});

test('the full duration and service scope must fit, including at the moment of writing', async () => {
  const t = makeApp();
  const { owner, slug } = await setupSalon(t, { windows: [['2', '13:00', '13:45']] });
  const client = new Browser(t.app);
  assert.match((await owner.get('/app/services')).text, /No matching window/);
  assert.equal(offerKeys((await client.get(url(slug))).text).length, 0);
  await owner.post('/app/services', { name: 'Styling', duration: 45, price: '40' });
  assert.equal((await owner.post('/app/hours', { day: 3, start: '13:00', end: '14:00', capacity: 1, service: 1 })).status, 303);
  assert.equal(offerKeys((await client.get(url(slug, 2))).text).length, 0);
  const [offer] = offerKeys((await client.get(url(slug))).text);
  assert.ok(offer);
  const batch = t.db.batch.bind(t.db);
  t.db.batch = async stmts => {
    if (stmts.some(s => s.sql.includes('INSERT INTO requests'))) await t.db.prepare('UPDATE windows SET service_id = 2').run();
    return batch(stmts);
  };
  assert.equal((await client.post(`/s/${slug}/request`, { ...visit, offer })).status, 409);
  assert.equal(await t.db.prepare('SELECT COUNT(*) AS n FROM requests').first('n'), 0);
});

test('only distinct, explicitly combinable upgrades can together qualify', async () => {
  const t = makeApp();
  const { owner, slug } = await setupSalon(t);
  const client = new Browser(t.app);
  const count = async () => offerKeys((await client.get(url(slug))).text).length;
  const item = { name: 'Massage', action: 'save', minutes: 10, service: 1 };
  await owner.post('/app/upgrades/1', item);
  await owner.post('/app/upgrades', { ...item, name: 'Treatment', stackable: 'on' });
  assert.equal(await count(), 0);
  await owner.post('/app/upgrades/1', { ...item, stackable: 'on' });
  assert.ok(await count());
  await owner.post('/app/upgrades/2', { ...item, name: '  MASSAGE ', stackable: 'on' });
  assert.equal(await count(), 0);
});

test('waitlisting is available by choice, with renewed consent after a price change', async () => {
  const t = makeApp();
  const { slug } = await setupSalon(t);
  const client = new Browser(t.app);
  assert.ok(offerKeys((await client.get(url(slug))).text).length);
  assert.match((await client.get(url(slug) + '&wait=1')).text, /name="menu"/);
  const salon = await t.db.prepare('SELECT * FROM salons').first();
  const terms = async () => menuTerms(salon, await t.db.prepare('SELECT * FROM services').first());
  const menu = await terms();
  await t.db.prepare('UPDATE services SET price_cents = 4200').run();
  const path = `/s/${slug}/waitlist`;
  assert.equal((await client.post(path, { ...visit, menu })).status, 409);
  assert.equal(await t.db.prepare('SELECT COUNT(*) AS n FROM requests').first('n'), 0);
  assert.equal((await client.post(path, { ...visit, menu: await terms() })).status, 303);
  assert.equal(await t.db.prepare('SELECT price_cents FROM requests').first('price_cents'), 4200);
});

test('a temporary hold never runs past the scheduled start', async () => {
  const t = makeApp();
  const { slug, serviceId } = await setupSalon(t);
  t.setNow('2026-11-03T09:00:00Z');
  const { res } = await clientRequests(t, slug, serviceId);
  assert.equal(res.status, 303);
  const row = await t.db.prepare('SELECT * FROM requests').first();
  assert.equal(row.hold_expires_at, '2026-11-03T12:00:00.000Z');
});

test('schema 5 migration scopes a lone service and suspends ambiguous extras for review', async () => {
  const { db } = makeApp();
  await db.exec(SCHEMA_SQL + [2, 3, 4, 5].map(k => MIGRATIONS[k]).join('\n') + `
    UPDATE meta SET value = '5' WHERE key = 'schema_version';
    INSERT INTO salons(slug,name,timezone,currency,created_at) VALUES
      ('one','One','UTC','EUR','2026-01-01'),('two','Two','UTC','EUR','2026-01-01');
    INSERT INTO services(salon_id,name,duration_min,price_cents,created_at) VALUES
      (1,'A',45,4000,'2026-01-01'),(2,'B',30,3000,'2026-01-01'),(2,'C',30,3000,'2026-01-01');
    INSERT INTO upgrades(salon_id,name,added_min,created_at) VALUES
      (1,'Mask',15,'2026-01-01'),(2,'Massage',15,'2026-01-01');
  `);
  await ensureSchema(db);
  const { results } = await db.prepare('SELECT service_id, needs_review, stackable FROM upgrades ORDER BY id').all();
  assert.deepEqual(results, [
    { service_id: 1, needs_review: 0, stackable: 0 },
    { service_id: null, needs_review: 1, stackable: 0 },
  ]);
});

test('operator totals keep the booking currency and distinguish bookings from completions', async () => {
  const key = 'k'.repeat(32);
  const t = makeApp({ env: { ADMIN_KEY: key } });
  const { owner, slug, serviceId } = await setupSalon(t);
  const { res } = await clientRequests(t, slug, serviceId);
  assert.equal(res.status, 303);
  assert.equal((await owner.post('/app/requests/1/confirm', {})).status, 303);
  const op = new Browser(t.app);
  await op.post('/admin/login', { key });
  const before = await op.get('/admin/salons.csv');
  assert.equal(before.status, 200);
  assert.ok(!before.text.includes('40.00,EUR'));
  t.setNow('2026-11-03T14:00:00Z');
  assert.equal((await owner.post('/app/appointments/1/completed', { revision: 1 })).status, 303);
  await op.post('/admin/login', { key });
  await t.db.prepare("UPDATE salons SET currency = 'USD'").run();
  const page = await op.get('/admin');
  assert.match(page.text, /€40\.00/);
  assert.doesNotMatch(page.text, /\$40\.00/);
  const csv = await op.get('/admin/salons.csv');
  assert.match(csv.text, /0\.00,USD/);
  assert.match(csv.text, /EUR""\:4000/);
});

test('a direct reply names the service and price, and currency changes require a price review', async () => {
  const t = makeApp();
  const { owner, slug } = await setupSalon(t);
  const share = await owner.get('/app/share');
  assert.match(share.text, /Join the waitlist for Cut &amp; finish at Studio Lumen/);
  assert.match(share.text, /€40\.00\. http/);
  assert.match(share.text, /\/s\/studio-lumen\/offers\?service=1/);
  const form = { name: 'Studio Lumen', slug, timezone: 'Europe/Berlin', currency: 'USD', locale: 'en', uplift: 30, lead: 120 };
  const warning = await owner.post('/app/settings', form);
  assert.equal(warning.status, 400);
  assert.match(warning.text, /name="accept_currency" value="USD"/);
  const currency = () => t.db.prepare('SELECT currency FROM salons').first('currency');
  assert.equal(await currency(), 'EUR');
  assert.equal((await owner.post('/app/settings', { ...form, accept_currency: 'USD' })).status, 303);
  assert.equal(await currency(), 'USD');
  await t.db.prepare('UPDATE services SET price_cents = 4025').run();
  assert.equal((await owner.post('/app/settings', { ...form, currency: 'JPY', accept_currency: 'JPY' })).status, 400);
  assert.equal(await currency(), 'USD');
});
