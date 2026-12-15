// Copyright (c) 2026 Miloš Petrović (Trench Logic Studio) · SPDX-License-Identifier: MIT
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { makeApp, Browser, setupSalon, offerKeys } from './helpers.js';
import { verifyChain } from '../src/events.js';
import { referralFee } from '../engines/nexus/engine.js';

const net = '/app/network';
const clientInput = { contact: 'guest@example.org', name: 'Visitor Name', consent: 'on' };
const miss = { ...clientInput, service: 1, start: '11:00', date: '2026-11-07', checked: 'on' };

async function pair() {
  const t = makeApp();
  const a = await setupSalon(t, { windows: [] });
  const b = await setupSalon(t, { name: 'Second', email: 'second@example.org' });
  await t.db.prepare("UPDATE salons SET address = name || ' Street'").run();
  await t.db.prepare("UPDATE services SET name = 'Cut and styling', price_cents = 3800, duration_min = 50 WHERE salon_id = 2").run();
  const visitor = new Browser(t.app);
  const terms = { channel: 'nexus', peer: b.slug, service: 1, target_service: 2, fee: '5' };
  const source = '/s/' + a.slug + '/offers?service=1';
  const target = '/s/' + b.slug + '/offers?service=2&via=1';
  const request = '/s/' + b.slug + '/request';
  const name = net + '/invite';
  const invite = async () => {
    const preview = await a.owner.post(name, terms);
    assert.match(preview.text, /5% · €1\.90/);
    const review = preview.text.match(/name="review" value="([^"]+)"/)[1];
    assert.equal((await a.owner.post(name, { ...terms, fee: '9', review })).status, 409);
    assert.equal((await a.owner.post(name, { ...terms, review })).status, 303);
    assert.match((await b.owner.get(net)).text, /5% · €1\.90/);
    assert.equal((await b.owner.post(net + '/1/approve', {})).status, 303);
  };
  const visit = async () => {
    await invite();
    assert.equal((await visitor.get(target)).status, 403);
    const gift = await a.owner.post('/app/recovery', miss);
    await visitor.get(gift.text.match(/\/claim\/[\w-]{43}/)[0]);
    const choices = await visitor.get(source);
    assert.match(choices.text, /via=1/);
    const detail = await visitor.get(target);
    assert.match(detail.text, /pays a referral fee/);
    const [offer] = offerKeys(detail.text);
    assert.ok(offer);
    const fields = { ...clientInput, service: 2, via: 1, offer };
    assert.equal((await visitor.post(request, { ...fields, contact: 'stranger@example.org' })).status, 403);
    const submitted = await visitor.post(request, fields);
    assert.equal(submitted.status, 303);
    assert.equal((await b.owner.post('/app/requests/1/confirm', {})).status, 303);
    return submitted;
  };
  return { a, b, t, visitor, terms, visit, source, target, invite };
}

test('an approved lower price and longer service create one fee on completion even after disconnect', async () => {
  const { a, b, t, visit } = await pair();
  await visit();
  assert.doesNotMatch((await a.owner.get(net)).text, /Due to you/);
  assert.deepEqual(await t.db.prepare('SELECT price_cents,base_min,total_min,referral_cents FROM requests').first(),
    { price_cents: 3800, base_min: 50, total_min: 65, referral_cents: 190 });
  assert.equal((await a.owner.post(net + '/1/remove', {})).status, 303);
  t.setNow('2026-11-03T14:00:00Z');
  assert.equal((await b.owner.post('/app/appointments/1/completed', { revision: '1' })).status, 303);
  const summary = (await a.owner.get(net)).text;
  assert.match(summary, /Due to you · <strong>€1\.90/);
  assert.doesNotMatch(summary, /guest@example\.org|Visitor Name/);
  assert.match((await b.owner.get(net)).text, /You owe · <strong>€1\.90/);
  const payment = { peer: 2, currency: 'EUR', n: 1, receipt: summary.match(/name="receipt" value="([a-f0-9]{64})"/)[1], total: 190, received: 'on' };
  assert.doesNotMatch(summary, /name="last"/);
  assert.equal((await a.owner.post(net + '/paid', { ...payment, receipt: 'bad' })).status, 409);
  assert.equal((await b.owner.post(net + '/paid', payment)).status, 409);
  assert.equal((await a.owner.post(net + '/paid', { ...payment, total: 180 })).status, 409);
  assert.equal((await a.owner.post(net + '/paid', payment)).status, 303);
  assert.equal((await a.owner.post(net + '/paid', payment)).status, 409);
  assert.doesNotMatch((await a.owner.get(net)).text, /Due to you/);
  assert.ok((await verifyChain(t.db, 1)).ok);
  assert.ok((await verifyChain(t.db, 2)).ok);
});

test('a cancellation or no-show creates no fee payable and a second salon cannot reuse the same invitation', async () => {
  for (const outcome of ['canceled', 'no_show']) {
    const { a, b, t, visitor, source, visit } = await pair();
    await visit();
    assert.equal(offerKeys((await visitor.get(source)).text).length, 0);
    assert.equal((await b.owner.post('/app/recovery', { ...miss, service: 2 })).status, 409);
    if (outcome === 'no_show') t.setNow('2026-11-03T14:00:00Z');
    assert.equal((await b.owner.post('/app/appointments/1/' + outcome, { revision: 1 })).status, 303);
    assert.doesNotMatch((await a.owner.get(net)).text, /Due to you/);
    assert.doesNotMatch((await b.owner.get(net)).text, /You owe/);
  }
});

test('partner cannot shorten the base service, charge above the original price or propose an invalid rate', async () => {
  const { a, t, terms } = await pair();
  for (const fee of ['0', '26', '2.5']) assert.equal((await a.owner.post(net + '/invite', { ...terms, fee })).status, 409);
  for (const [duration, price] of [[30, 3800], [50, 4100]]) {
    await t.db.prepare('UPDATE services SET duration_min = ?, price_cents = ? WHERE id = 2').bind(duration, price).run();
    assert.equal((await a.owner.post(net + '/invite', terms)).status, 409);
  }
  assert.equal(referralFee(12500, 5, 'JPY'), 600);
});

test('the first member can introduce a new salon without creating an automatic route', async () => {
  const t = makeApp();
  const a = await setupSalon(t);
  const page = await a.owner.post(net + '/introduce', {});
  const url = page.text.match(/\/connect\/[\w-]{43}/)[0];
  assert.match((await new Browser(t.app).get(url)).text, /Create account/);
  assert.equal((await a.owner.post(url, {})).status, 409);
  const b = await setupSalon(t, { name: 'Neighbour', email: 'next@example.org' });
  assert.equal((await b.owner.post(url, {})).status, 303);
  assert.equal((await b.owner.post(url, {})).status, 409);
  assert.match((await a.owner.get(net)).text, /<code>neighbour<\/code>/);
  assert.equal(await t.db.prepare('SELECT COUNT(*) AS n FROM routes').first('n'), 0);
});

test('a public waitlist request cannot unlock upgraded times through rescheduling', async () => {
  const t = makeApp();
  const a = await setupSalon(t);
  const visitor = new Browser(t.app);
  const res = await visitor.post('/s/' + a.slug + '/waitlist', { ...clientInput, service: 1 });
  assert.equal(res.status, 303);
  assert.doesNotMatch((await visitor.get(res.location)).text, /\/reschedule/);
  assert.equal((await visitor.get(res.location + '/reschedule')).status, 403);
  assert.equal((await visitor.post(res.location + '/reschedule', { ...clientInput })).status, 403);
});
