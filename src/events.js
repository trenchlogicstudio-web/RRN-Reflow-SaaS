// Copyright (c) 2026 Miloš Petrović (Trench Logic Studio) · SPDX-License-Identifier: MIT
// Tamper-evident audit log. Every event carries a fingerprint of itself and of
// the one before it (per salon), so changing or removing an earlier event breaks
// the chain at that point. UNIQUE(salon_id, prev_hash) makes a fork impossible:
// two writers that raced on the same parent cannot both commit, and the loser retries.
//
// Fingerprints are HMAC-SHA256 with a key derived from the server's secret
// (AUTH_PEPPER), which the database never holds: someone who can write to the
// database cannot rewrite history and recompute the chain. Events written before
// keyed fingerprints existed (alg 1, plain SHA-256) stay valid as the start of a
// chain; the first keyed event seals them, and no plain event may follow it.
// Removing the newest events cannot be detected from the database alone: compare
// the latest fingerprint with a copy kept elsewhere.
//
// Payloads never hold personal data, so erasing a client's details after the
// retention period never touches the chain.

import { sha256Hex } from './crypto.js';

export const GENESIS = '0'.repeat(64);
export const ALG = Object.freeze({ PLAIN: 1, KEYED: 2 });

const enc = new TextEncoder();
const keys = new WeakMap(); // database binding → { secret, key: Promise<CryptoKey|null> }

async function deriveKey(secret) {
  const base = await crypto.subtle.importKey('raw', enc.encode(secret), 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: enc.encode('rrn-audit'), info: enc.encode('rrn-audit-chain-v1') },
    base,
    { name: 'HMAC', hash: 'SHA-256', length: 256 },
    false,
    ['sign'],
  );
}

/** Key this database's audit chains with the server secret; an empty secret leaves them plain. */
export function useAuditSecret(db, secret) {
  const known = keys.get(db);
  if (known && known.secret === secret) return;
  keys.set(db, { secret, key: secret ? deriveKey(secret) : Promise.resolve(null) });
}

async function auditKey(db) {
  const known = keys.get(db);
  return known ? known.key : null;
}

async function chainHash(key, prev, salonId, type, payload, createdAt) {
  const text = `${prev}\n${salonId}\n${type}\n${payload}\n${createdAt}`;
  if (!key) return sha256Hex(text);
  const mac = await crypto.subtle.sign('HMAC', key, enc.encode(text));
  return [...new Uint8Array(mac)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

function isRetryable(err) {
  const msg = String(err && err.message);
  return /UNIQUE constraint failed: events\.salon_id, events\.prev_hash/.test(msg) || /UNIQUE constraint failed: requests\.salon_id, requests\.ref/.test(msg);
}

/**
 * Atomically run `statements(attempt)` together with one appended event.
 *
 * `statements` is a function so each retry can rebuild them (fresh references);
 * `payload` may be a function too, evaluated after `statements` on each attempt.
 * `condition`, when given, is SQL that must be true for the event to be written;
 * it is used when the main statement is itself conditional (for example a
 * capacity-checked confirmation), so a no-op never leaves an event behind.
 */
export async function writeWithEvent(db, salonId, type, payload, statements = () => [], { condition = null, conditionParams = [], at = () => new Date() } = {}) {
  const key = await auditKey(db);
  const alg = key ? ALG.KEYED : ALG.PLAIN;
  for (let attempt = 0; attempt < 6; attempt++) {
    const stmts = statements(attempt);
    const body = JSON.stringify(typeof payload === 'function' ? payload(attempt) : payload);
    const last = await db.prepare('SELECT hash FROM events WHERE salon_id = ? ORDER BY id DESC LIMIT 1').bind(salonId).first();
    const prev = last ? last.hash : GENESIS;
    const createdAt = at().toISOString();
    const hash = await chainHash(key, prev, salonId, type, body, createdAt);
    const insert = condition
      ? db
          .prepare(`INSERT INTO events (salon_id, type, payload, created_at, prev_hash, hash, alg) SELECT ?, ?, ?, ?, ?, ?, ? WHERE ${condition}`)
          .bind(salonId, type, body, createdAt, prev, hash, alg, ...conditionParams)
      : db
          .prepare('INSERT INTO events (salon_id, type, payload, created_at, prev_hash, hash, alg) VALUES (?, ?, ?, ?, ?, ?, ?)')
          .bind(salonId, type, body, createdAt, prev, hash, alg);
    try {
      const results = await db.batch([...stmts, insert]);
      return results;
    } catch (err) {
      if (isRetryable(err) && attempt < 5) continue;
      throw err;
    }
  }
  throw new Error('Audit log busy, please retry');
}

export async function appendEvent(db, salonId, type, payload, opts) {
  return writeWithEvent(db, salonId, type, payload, () => [], opts);
}

/**
 * Walk a salon's chain from the start and recompute every fingerprint.
 * → { ok, count, brokenAt, problem: 'link'|'hash'|'downgrade'|'key'|null, head, signed, keyed }
 *   signed: the newest event carries a keyed fingerprint · keyed: this server holds the key
 */
export async function verifyChain(db, salonId) {
  const key = await auditKey(db);
  const { results } = await db
    .prepare('SELECT id, type, payload, created_at, prev_hash, hash, alg FROM events WHERE salon_id = ? ORDER BY id ASC')
    .bind(salonId)
    .all();
  const broken = (e, problem) => ({ ok: false, count: results.length, brokenAt: e.id, problem, head: null, signed: false, keyed: Boolean(key) });
  let prev = GENESIS;
  let signed = false;
  for (const e of results) {
    if (e.prev_hash !== prev) return broken(e, 'link');
    if (e.alg === ALG.KEYED) {
      if (!key) return broken(e, 'key');
      signed = true;
    } else if (signed || e.alg !== ALG.PLAIN) {
      return broken(e, 'downgrade');
    }
    const expect = await chainHash(e.alg === ALG.KEYED ? key : null, prev, salonId, e.type, e.payload, e.created_at);
    if (expect !== e.hash) return broken(e, 'hash');
    prev = e.hash;
  }
  return { ok: true, count: results.length, brokenAt: null, problem: null, head: prev, signed, keyed: Boolean(key) };
}
