// Copyright (c) 2026 Miloš Petrović (Trench Logic Studio) · SPDX-License-Identifier: MIT
// One-hop, same-service routing. Approval and live inventory are checked by
// the application. No exchange rates or approximate name matching.
export const ENGINE = Object.freeze({ name: 'relay', version: '0.3.0', status: 'pilot' });

export function sameTerms(a, serviceA, b, serviceB) {
  return Boolean(a && b && a.id !== b.id && a.currency === b.currency && a.timezone === b.timezone &&
    serviceA?.active && serviceB?.active && serviceA.price_cents === serviceB.price_cents &&
    serviceA.duration_min === serviceB.duration_min);
}

export function partnerTerms(a, x, b, y) {
  return Boolean(a && b && a.id !== b.id && a.currency === b.currency && a.timezone === b.timezone &&
    x?.active && y?.active && y.price_cents > 0 && y.price_cents <= x.price_cents && y.duration_min >= x.duration_min);
}

export function compatible(a, serviceA, b, serviceB, pair = null) {
  const named = pair
    ? pair.source_id === a?.id && pair.target_id === b?.id &&
      pair.source_service === serviceA?.id && pair.target_service === serviceB?.id &&
      pair.service_name === serviceA?.name && (pair.target_service_name ?? pair.service_name) === serviceB?.name &&
      pair.base_min === serviceA?.duration_min && pair.price_cents === serviceA?.price_cents &&
      pair.currency === a?.currency && pair.timezone === a?.timezone
    : serviceA?.name === serviceB?.name;
  if (pair?.channel === 'nexus') {
    return named && partnerTerms(a, serviceA, b, serviceB) && pair.target_min === serviceB.duration_min &&
      pair.target_cents === serviceB.price_cents && Number.isInteger(pair.fee_percent) &&
      pair.fee_percent >= 1 && pair.fee_percent <= 25;
  }
  return named && sameTerms(a, serviceA, b, serviceB);
}

export function byTime(a, b) {
  return a.offer.slot_date.localeCompare(b.offer.slot_date) ||
    a.offer.start_min - b.offer.start_min || a.route.id - b.route.id;
}
