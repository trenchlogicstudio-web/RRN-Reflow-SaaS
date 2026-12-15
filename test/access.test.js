// Copyright (c) 2026 Miloš Petrović (Trench Logic Studio) · SPDX-License-Identifier: MIT
// Who may open which dashboard address. Every page is the owner's unless it is
// opened to staff on purpose; this table pins that choice for every route.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { makeApp, Browser, setupSalon, PASSWORD } from './helpers.js';

const STAFF_PAGES = [
  ['GET', '/app/recovery'],
  ['POST', '/app/recovery'],
  ['POST', '/app/recovery/check'],
  ['POST', '/app/recovery/revoke'],
  ['GET', '/app'],
  ['GET', '/app/appointments'],
  ['GET', '/app/availability'],
  ['GET', '/app/account'],
  ['POST', '/app/requests/1/confirm'],
  ['POST', '/app/requests/1/decline'],
  ['POST', '/app/requests/1/close'],
  ['POST', '/app/appointments/1/completed'],
  ['POST', '/app/availability'],
  ['POST', '/app/availability/1/delete'],
  ['POST', '/app/account'],
];

const OWNER_PAGES = [
  ['POST', '/app/network/paid'],
  ['POST', '/app/network/introduce'],
  ['POST', '/connect/example'],
  ['GET', '/app/services'],
  ['GET', '/app/upgrades'],
  ['GET', '/app/setup'],
  ['GET', '/app/hours'],
  ['GET', '/app/share'],
  ['GET', '/app/poster'],
  ['GET', '/app/qr.svg'],
  ['GET', '/app/settings'],
  ['GET', '/app/export/requests.csv'],
  ['GET', '/app/plan'],
  ['GET', '/app/audit'],
  ['GET', '/app/team'],
  ['GET', '/app/network'],
  ['POST', '/app/services'],
  ['POST', '/app/services/1'],
  ['POST', '/app/upgrades'],
  ['POST', '/app/upgrades/1'],
  ['POST', '/app/setup'],
  ['POST', '/app/hours'],
  ['POST', '/app/hours/1/delete'],
  ['POST', '/app/settings'],
  ['POST', '/app/settings/account'],
  ['POST', '/app/settings/calendar'],
  ['POST', '/app/settings/password'],
  ['POST', '/app/settings/delete'],
  ['POST', '/app/settings/policy'],
  ['POST', '/app/plan/interest'],
  ['POST', '/app/billing/checkout'],
  ['POST', '/app/team'],
  ['POST', '/app/team/1/remove'],
  ['POST', '/app/team/revoke'],
  ['POST', '/app/network/invite'],
  ['POST', '/app/network/1/approve'],
  ['POST', '/app/network/1/remove'],
];

async function ownerAndStaff() {
  const t = makeApp();
  const { owner } = await setupSalon(t);
  const invite = await owner.post('/app/team', { email: 'staff@example.com' });
  const join = /\/join\/[A-Za-z0-9_-]+/.exec(invite.text)[0];
  const staff = new Browser(t.app, { ip: '192.0.2.9' });
  assert.equal((await staff.post(join, { password: PASSWORD })).status, 303);
  return { t, owner, staff };
}

const visit = (browser, [method, path]) => (method === 'GET' ? browser.get(path) : browser.post(path, {}));
// The role check answers before the page does anything, always with this message.
const refused = (res) => res.status === 403 && /Only the owner can change these settings/.test(res.text);

test('staff reach only the pages opened to them; every other dashboard page is the owner’s', async () => {
  const { staff } = await ownerAndStaff();
  for (const route of STAFF_PAGES) assert.equal(refused(await visit(staff, route)), false, route.join(' '));
  for (const route of OWNER_PAGES) assert.equal(refused(await visit(staff, route)), true, route.join(' '));
});

test('the owner reaches every dashboard page', async () => {
  const { owner } = await ownerAndStaff();
  for (const route of [...STAFF_PAGES, ...OWNER_PAGES]) {
    if (route[1] === '/app/settings/delete') continue; // would end the session for the rest of the table
    assert.equal(refused(await visit(owner, route)), false, route.join(' '));
  }
});

test('a refused staff request changes nothing', async () => {
  const { t, staff } = await ownerAndStaff();
  const before = await t.db.prepare('SELECT COUNT(*) AS n FROM salons').first('n');
  assert.equal(refused(await staff.post('/app/settings/delete', { password: PASSWORD })), true);
  assert.equal(await t.db.prepare('SELECT COUNT(*) AS n FROM salons').first('n'), before);
});
