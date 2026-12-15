// Copyright (c) 2026 Miloš Petrović (Trench Logic Studio) · SPDX-License-Identifier: MIT
// Create a consistent SQLite snapshot. Works for both backup and restore.
// The target must be a new filename inside a trusted private directory.
import { DatabaseSync } from 'node:sqlite';
import { chmodSync, existsSync, linkSync, mkdtempSync, rmSync } from 'node:fs';
import { resolve, join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { SCHEMA_VERSION } from '../src/db/schema.js';

export function verifyFile(path) {
  const db = new DatabaseSync(path, { readOnly: true });
  try {
    const schema = Number(db.prepare("SELECT value FROM meta WHERE key = 'schema_version'").get()?.value);
    if (!Number.isInteger(schema) || schema < 1 || schema > SCHEMA_VERSION) throw new Error('Unknown schema');
    if (db.prepare('PRAGMA integrity_check').get().integrity_check !== 'ok') throw new Error('Integrity check failed');
    if (db.prepare('PRAGMA foreign_key_check').get()) throw new Error('Foreign key check failed');
    const counts = db.prepare('SELECT (SELECT COUNT(*) FROM salons) AS salons, (SELECT COUNT(*) FROM requests) AS requests').get();
    return { schema, ...counts };
  } finally { db.close(); }
}

export function snapshot(source, destination) {
  if (['', '-wal', '-shm', '-journal'].some(ext => existsSync(destination + ext))) throw new Error('Target or sidecar exists');
  const dir = mkdtempSync(join(dirname(resolve(destination)), '.rrn-snapshot-'));
  const temp = join(dir, 'snapshot.sqlite');
  try {
    const db = new DatabaseSync(source, { readOnly: true });
    try {
      db.exec('PRAGMA busy_timeout = 5000');
      db.prepare('VACUUM INTO ?').run(temp);
    } finally { db.close(); }
    chmodSync(temp, 0o600);
    const result = verifyFile(temp);
    linkSync(temp, destination); // publish only a verified file, never overwrite
    return result;
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const [from, to] = process.argv.slice(2);
    if (!from || !to || process.argv.length !== 4) throw new Error('Usage: node scripts/snapshot.js SOURCE.sqlite NEW.sqlite');
    console.log(JSON.stringify(snapshot(from, to)));
  } catch (err) {
    console.error(err.message);
    process.exitCode = 1;
  }
}
