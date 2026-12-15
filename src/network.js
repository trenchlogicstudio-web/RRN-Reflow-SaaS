// Copyright (c) 2026 Miloš Petrović (Trench Logic Studio) · SPDX-License-Identifier: MIT
// One route pairs two exact services. Identity and commercial terms are pinned
// at invitation. Drift suspends the route until the original terms are restored
// or both owners approve a new invitation. Never traverse a second link.
import { HttpError } from './http.js';
import { hasAccess } from './billing.js';
import { rankAlternatives } from '../engines/nexus/engine.js';
import { compatible } from '../engines/relay/engine.js';
import { salonById, getService } from './repo.js';

const joins = `FROM routes n JOIN salons a ON a.id = n.source_id JOIN salons b ON b.id = n.target_id
  JOIN services x ON x.id = n.source_service AND x.salon_id = a.id
  JOIN services y ON y.id = n.target_service AND y.salon_id = b.id`;
const matches = `a.is_demo = 0 AND b.is_demo = 0 AND x.active = 1 AND y.active = 1
  AND a.slug = n.source_slug AND b.slug = n.target_slug
  AND a.name = n.source_name AND b.name = n.target_name
  AND a.address = n.source_address AND b.address = n.target_address
  AND a.currency = n.currency AND b.currency = n.currency
  AND a.timezone = n.timezone AND b.timezone = n.timezone
  AND x.name = n.service_name AND y.name = COALESCE(n.target_service_name, n.service_name)
  AND x.duration_min = n.base_min AND y.duration_min = n.target_min
  AND x.price_cents = n.price_cents AND y.price_cents = n.target_cents
  AND ((n.channel = 'relay' AND n.base_min = n.target_min AND n.price_cents = n.target_cents)
    OR (n.channel = 'nexus' AND n.fee_percent BETWEEN 1 AND 25 AND n.target_min >= n.base_min AND n.target_cents <= n.price_cents))`;

export const matchingRoutes = `SELECT n.id ${joins} WHERE ${matches}`;

// Invitations cost nothing to send, so their limits are per sender: one salon
// cannot fill another salon's connection capacity or its list of invitations.
export const LIMITS = Object.freeze({
  destinationsPerService: 3, // approved or waiting, per service of the inviting salon
  approvedPerDestination: 100, // confirmed connections a salon can receive
  waitingPerSender: 10, // unanswered invitations one salon can have out at a time
  waitingPerPair: 3, // unanswered invitations from one salon to the same salon
});
export const INVITATION_DAYS = 7;

export function channelName(id) {
  return id === 'nexus' ? 'Nexus' : id === 'relay' ? 'Relay' : 'Reflow';
}

export function since(c) {
  return new Date(c.now.getTime() - 90 * 86400000).toISOString();
}

// Failures exclude client cancellations and no-shows. Count a destination's
// final outcomes only, across Nexus requests created in the last 90 days.
export async function trackRecord(c, targetId) {
  return c.db.prepare(`SELECT COUNT(CASE WHEN outcome = 'completed' THEN 1 END) AS completed,
    COUNT(CASE WHEN status IN ('expired','declined') AND COALESCE(canceled_by,'') <> 'client'
      THEN 1 END) AS missed FROM requests
    WHERE salon_id = ? AND channel = 'nexus' AND created_at >= ?`).bind(targetId, since(c)).first();
}

export async function alternatives(c, source, service, prefs, offersFor) {
  if (!c.config.networkEnabled || source.is_demo || !hasAccess(source, c.billing, c.now)) return [];
  const { results } = await c.db.prepare(`SELECT n.* ${joins} WHERE n.source_id = ? AND n.source_service = ?
    AND n.approved_at IS NOT NULL AND ${matches} ORDER BY n.id LIMIT 3`).bind(source.id, service.id).all();
  const options = await Promise.all(results.map(async (route) => {
    const target = await salonById(c.db, route.target_id);
    const item = await getService(c.db, route.target_id, route.target_service);
    if (!compatible(source, service, target, item, route) || !hasAccess(target, c.billing, c.now)) return null;
    let slots;
    try {
      slots = await offersFor(c, target, item, { prefs, route, source });
    } catch (err) {
      if (err instanceof HttpError && err.status === 503) return null;
      throw err;
    }
    if (!slots.offers.length) return null;
    const stats = route.channel === 'nexus' ? await trackRecord(c, target.id) : {};
    return { route, offer: slots.offers[0], ...stats };
  }));
  return rankAlternatives(options.filter(Boolean));
}

export async function inbound(c, rawId, target, service) {
  if (rawId === null) return {};
  if (!c.config.networkEnabled || !/^[1-9]\d{0,14}$/.test(rawId)) throw new HttpError(409, 'Connection unavailable.');
  const route = await c.db.prepare(`SELECT n.* ${joins} WHERE n.id = ? AND n.target_id = ? AND n.target_service = ?
    AND n.approved_at IS NOT NULL AND ${matches}`).bind(Number(rawId), target.id, service.id).first();
  const source = route && await salonById(c.db, route.source_id);
  if (!source || !hasAccess(source, c.billing, c.now) || !hasAccess(target, c.billing, c.now)) {
    throw new HttpError(409, 'Connection unavailable.');
  }
  return { route, source };
}

// Recheck approval and the source subscription/policy in the same statement
// that acquires the destination chair. Destination terms have their own guard.
export function routeGuard({ route, source }) {
  if (!route) return { sql: '1', params: [] };
  return {
    sql: `EXISTS (${matchingRoutes} AND n.id = ? AND n.approved_at IS NOT NULL AND n.fee_percent = ? AND n.created_at = ?
      AND n.source_id = ? AND n.source_service = ? AND n.target_id = ? AND n.target_service = ? AND n.channel = ?
      AND n.price_cents = ? AND n.base_min = ? AND n.service_name = ?
      AND a.billing_status = ? AND a.billing_period_end IS ? AND a.trial_ends_at IS ?
      AND a.min_uplift_pct = ?)`,
    params: [route.id, route.fee_percent, route.created_at,
      route.source_id, route.source_service, route.target_id, route.target_service, route.channel,
      route.price_cents, route.base_min, route.service_name, source.billing_status, source.billing_period_end, source.trial_ends_at, source.min_uplift_pct],
  };
}
