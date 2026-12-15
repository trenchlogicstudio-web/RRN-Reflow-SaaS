// Copyright (c) 2026 Miloš Petrović (Trench Logic Studio) · SPDX-License-Identifier: MIT
// A fingerprint of display terms, NOT a signature. POST recomputes the offer
// and checks live data again inside the conditional write.
import { sha256Hex } from './crypto.js';

export async function quoteOffers(result, salon, route = null, revision = null) {
  for (const o of result.offers) {
    o.fingerprint = await sha256Hex(JSON.stringify([
      o.key, o.service_id, o.service_name, o.base_min, o.upgrades, o.uplift_pct,
      salon.id, salon.slug, salon.name, salon.address, salon.currency, salon.timezone,
      salon.cancel_notice_min, salon.hold_hours, route?.id ?? null, route?.created_at ?? null, route?.fee_percent ?? null, revision,
    ]));
  }
  return result;
}

export function menuTerms(salon, service) {
  return JSON.stringify([salon.id, salon.name, salon.address, salon.currency, service.id, service.name, service.price_cents, service.duration_min]);
}

export function quotedKey(o) {
  if (!o.fingerprint) throw new Error('Missing quote fingerprint');
  return `${o.key}!${o.fingerprint}~${o.price_cents}.${o.total_min}`;
}

export function findQuotedOffer(result, key) {
  return result.offers.find((o) => quotedKey(o) === key) || null;
}

// Recheck the selected upgrades as a single JSON parameter. Large bundles
// must not grow the SQL parameter count on a hosted database.
export function termsGuard(salon, service, offer) {
  return {
    sql: `EXISTS (SELECT 1 FROM services s JOIN salons b ON b.id = s.salon_id
      WHERE s.id = ? AND b.id = ? AND s.active = 1 AND s.price_cents = ? AND s.duration_min = ? AND s.name = ?
        AND b.slug = ? AND b.name = ? AND b.address IS ? AND b.currency = ? AND b.timezone = ?
        AND b.cancel_notice_min = ? AND b.hold_hours = ? AND b.lead_min = ? AND b.min_uplift_pct = ?
        AND b.billing_status = ? AND b.billing_period_end IS ? AND b.trial_ends_at IS ?
        AND NOT EXISTS (SELECT 1 FROM json_each(?) item WHERE NOT EXISTS (
          SELECT 1 FROM upgrades u WHERE u.id = json_extract(item.value,'$.id')
            AND u.active = 1 AND u.needs_review = 0 AND u.salon_id = b.id
            AND (u.stackable = 1 OR ? = 1) AND (u.service_id IS NULL OR u.service_id = s.id)
            AND u.name = json_extract(item.value,'$.name') AND u.added_min = json_extract(item.value,'$.added_min')
        )))`,
    params: [service.id, salon.id, service.price_cents, service.duration_min, service.name, salon.slug, salon.name,
      salon.address, salon.currency, salon.timezone, salon.cancel_notice_min, salon.hold_hours, salon.lead_min,
      salon.min_uplift_pct, salon.billing_status, salon.billing_period_end, salon.trial_ends_at, JSON.stringify(offer.upgrades), offer.upgrades.length],
  };
}
