// Copyright (c) 2026 Miloš Petrović (Trench Logic Studio) · SPDX-License-Identifier: MIT
// The audit chain is keyed with the server secret: database access alone is not
// enough to rewrite it. These tests replay the rewrite that works on a plain
// SHA-256 chain and check that it now fails.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { makeApp, setupSalon } from './helpers.js';
import { verifyChain, useAuditSecret, appendEvent, ALG, GENESIS } from '../src/events.js';
import { createD1 } from '../src/db/node-d1.js';
import { ensureSchema } from '../src/db/schema.js';

const PEPPER = 'a-long-random-server-secret-for-tests-0123456789';
const sha = (text) => createHash('sha256').update(text).digest('hex');

async function events(t, salonId = 1) {
  return (await t.db.prepare('SELECT * FROM events WHERE salon_id = ? ORDER BY id').bind(salonId).all()).results;
}

/** What someone with only database access can do: change a payload and recompute plain fingerprints. */
async function rewrite(db, rows, from, { alg }) {
  let prev = from === 0 ? GENESIS : rows[from - 1].hash;
  for (const e of rows.slice(from)) {
    const hash = sha(`${prev}\n${e.salon_id}\n${e.type}\n${e.payload}\n${e.created_at}`);
    await db.prepare('UPDATE events SET payload = ?, prev_hash = ?, hash = ?, alg = ? WHERE id = ?').bind(e.payload, prev, `tmp-${e.id}`, alg, e.id).run();
    e.newHash = hash;
    e.newPrev = prev;
    prev = hash;
  }
  for (const e of rows.slice(from)) await db.prepare('UPDATE events SET prev_hash = ?, hash = ? WHERE id = ?').bind(e.newPrev, e.newHash, e.id).run();
}

test('with a server secret every new entry is signed and the chain verifies', async () => {
  const t = makeApp({ env: { AUTH_PEPPER: PEPPER } });
  await setupSalon(t);
  const rows = await events(t);
  assert.ok(rows.length >= 4);
  assert.ok(rows.every((e) => e.alg === ALG.KEYED));
  const chain = await verifyChain(t.db, 1);
  assert.deepEqual([chain.ok, chain.signed, chain.keyed, chain.count], [true, true, true, rows.length]);
});

test('a rewritten price with recomputed plain fingerprints is detected', async () => {
  const t = makeApp({ env: { AUTH_PEPPER: PEPPER } });
  await setupSalon(t);
  const rows = await events(t);
  const k = rows.findIndex((e) => e.type === 'service.created');
  rows[k].payload = rows[k].payload.replace('"price_cents":4000', '"price_cents":1');
  await rewrite(t.db, rows, k, { alg: ALG.KEYED });
  assert.deepEqual((await verifyChain(t.db, 1)).problem, 'hash');
  await rewrite(t.db, rows, k, { alg: ALG.PLAIN });
  const downgraded = await verifyChain(t.db, 1);
  assert.equal(downgraded.ok, false, 'plain entries cannot follow signed ones');
  assert.equal(downgraded.problem, 'downgrade');
});

test('rewriting the whole chain as plain removes the signature, and the page says so', async () => {
  const t = makeApp({ env: { AUTH_PEPPER: PEPPER } });
  const { owner } = await setupSalon(t);
  const rows = await events(t);
  await rewrite(t.db, rows, 0, { alg: ALG.PLAIN });
  const chain = await verifyChain(t.db, 1);
  assert.deepEqual([chain.ok, chain.signed, chain.keyed], [true, false, true]);
  assert.match((await owner.get('/app/audit')).text, /not signed yet/);
});

test('a database copied to a server without the secret cannot vouch for signed entries', async () => {
  const t = makeApp({ env: { AUTH_PEPPER: PEPPER } });
  await setupSalon(t);
  useAuditSecret(t.db, '');
  assert.equal((await verifyChain(t.db, 1)).problem, 'key');
  useAuditSecret(t.db, 'a-different-secret-of-the-same-length-0123456789');
  assert.equal((await verifyChain(t.db, 1)).problem, 'hash');
  useAuditSecret(t.db, PEPPER);
  assert.equal((await verifyChain(t.db, 1)).ok, true);
});

test('entries from before signing stay valid, and the first signed entry seals them', async () => {
  const db = createD1(':memory:');
  await ensureSchema(db);
  await db.prepare("INSERT INTO salons (slug, name, timezone, currency, created_at) VALUES ('old', 'Old', 'UTC', 'EUR', 'x')").run();
  await appendEvent(db, 1, 'salon.created', { slug: 'old' });
  await appendEvent(db, 1, 'service.created', { price_cents: 4000 });
  useAuditSecret(db, PEPPER);
  await appendEvent(db, 1, 'settings.updated', { slug: 'old' });
  const rows = (await db.prepare('SELECT * FROM events ORDER BY id').all()).results;
  assert.deepEqual(rows.map((e) => e.alg), [ALG.PLAIN, ALG.PLAIN, ALG.KEYED]);
  assert.deepEqual(await verifyChain(db, 1).then((c) => [c.ok, c.signed]), [true, true]);
  rows[1].payload = rows[1].payload.replace('4000', '1');
  await rewrite(db, rows.slice(0, 2), 1, { alg: ALG.PLAIN });
  assert.equal((await verifyChain(db, 1)).problem, 'link', 'the signed entry still points at the original fingerprint');
  db.close();
});

test('the audit page tells the owner whether the log is signed', async () => {
  const signed = makeApp({ env: { AUTH_PEPPER: PEPPER } });
  assert.match((await (await setupSalon(signed)).owner.get('/app/audit')).text, /signed with the server’s secret key/);
  const plain = makeApp();
  assert.match((await (await setupSalon(plain)).owner.get('/app/audit')).text, /not signed: this server has no secret key/);
});
