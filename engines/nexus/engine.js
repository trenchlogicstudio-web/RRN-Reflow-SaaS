// Copyright (c) 2026 Miloš Petrović (Trench Logic Studio) · SPDX-License-Identifier: MIT
import { byTime } from '../relay/engine.js';

export const ENGINE = Object.freeze({ name: 'nexus', version: '0.2.0', status: 'pilot' });

// Symmetric prior equivalent to two completions and two failures.
// One observation should not dominate routing. No bidding or paid override.
export function reliability(completed, missed) {
  if (![completed, missed].every((n) => Number.isSafeInteger(n) && n >= 0)) {
    throw new TypeError('Invalid outcome count');
  }
  return (completed + 2) / (completed + missed + 4);
}

export function rankAlternatives(options) {
  return options.slice().sort((a, b) => {
    if (a.route.channel !== b.route.channel) return a.route.channel === 'relay' ? -1 : 1;
    if (a.route.channel === 'nexus') {
      const delta = reliability(b.completed, b.missed) - reliability(a.completed, a.missed);
      if (delta) return delta;
    }
    return byTime(a, b);
  });
}

// Agreed fee, rounded once in the currency's supported units.
export function referralFee(cents, percent, currency) {
  const unit = ['ISK', 'JPY'].includes(currency) ? 100 : 1;
  if (!Number.isInteger(percent) || percent < 1 || percent > 25) return 0;
  return Math.round(cents * percent / (100 * unit)) * unit;
}
