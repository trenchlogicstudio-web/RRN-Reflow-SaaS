// Copyright (c) 2026 Miloš Petrović (Trench Logic Studio) · SPDX-License-Identifier: MIT
// Monetary inputs and output in cents. Expected additional visits may be fractional.
export function contribution({ n, share, price, base, extra, fixed, lost = 0, fee = 0 }) {
  if (![price, base, extra, fixed, lost, n, fee].every(value => Number.isSafeInteger(value) && value >= 0) ||
      !n || !Number.isFinite(share) || share < 0 || share > 100) throw new RangeError('Invalid scenario');
  const margin = price - base;
  const expense = n * (extra + fee) + fixed + lost;
  const estimated = Math.round(n * share * margin / 100) || 0;
  const threshold = expense === 0 ? 0 : margin > 0 ? expense / (n * margin) : null;
  const minimum = expense === 0 ? 0 : margin > 0 ? Math.ceil(expense / margin) : null;
  return { estimated, net: estimated - expense, threshold, minimum, serviceValue: n * price, margin };
}
