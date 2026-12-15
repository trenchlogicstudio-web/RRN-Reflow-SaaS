// Copyright (c) 2026 Miloš Petrović (Trench Logic Studio) · SPDX-License-Identifier: MIT
import { addDays, isoWeekday, localToUtc, localNow } from './time.js';

/** One SQL predicate used by creation, confirmation and rescheduling. No read/write race. */
export function availabilityGuard(salonId, slot, now, excludeId = 0, confirmedOnly = false) {
  return {
    sql: `COALESCE((SELECT MIN(MAX(capacity), CASE WHEN (SELECT calendar_bound FROM salons WHERE id = windows.salon_id) IS NULL THEN 50 ELSE 1 END) FROM windows WHERE salon_id = ? AND weekday = ? AND (service_id IS NULL OR service_id = ?) AND start_min <= ? AND end_min >= ?), 0)
      > (WITH occupied AS (
        SELECT start_min AS lo, end_min AS hi, 1 AS units FROM requests
        WHERE salon_id = ? AND kind = 'offer' AND ${confirmedOnly ? "status = 'confirmed'" : "status IN ('pending', 'confirmed')"}
          AND id <> ? AND slot_date = ? AND start_min < ? AND end_min > ?
          AND (status = 'confirmed' OR hold_expires_at IS NULL OR hold_expires_at > ?)
        UNION ALL SELECT start_min, end_min, capacity FROM time_blocks
          WHERE salon_id = ? AND slot_date = ? AND start_min < ? AND end_min > ?
      ), endpoints AS (
        SELECT lo AS m, units AS delta FROM occupied
        UNION ALL SELECT hi, -units FROM occupied
      ), load AS (
        SELECT SUM(delta) OVER (ORDER BY m RANGE UNBOUNDED PRECEDING) AS n FROM endpoints
      ) SELECT COALESCE(MAX(n), 0) FROM load)`,
    params: [salonId, isoWeekday(slot.slot_date), slot.service_id ?? null, slot.start_min, slot.end_min, salonId, excludeId, slot.slot_date, slot.end_min, slot.start_min,
      now.toISOString(), salonId, slot.slot_date, slot.end_min, slot.start_min],
  };
}

export function holdDeadline(salon, slot, now) {
  const start = localToUtc(slot.slot_date, slot.start_min, salon.timezone);
  return new Date(Math.min(+start, +now + salon.hold_hours * 3600000)).toISOString();
}

/** Reject missing and repeated wall times, including 30-minute clock changes. */
function uniqueInstant(date, min, zone, instant) {
  if (min === 1440) {
    date = addDays(date, 1);
    min = 0;
  }
  const same = (at) => {
    const wall = localNow(zone, at);
    return wall.date === date && wall.min === min;
  };
  if (!same(instant)) return false;
  for (const delta of [-1, 1]) {
    const adjacent = localToUtc(addDays(date, delta), min, zone);
    const alternate = adjacent.getTime() - delta * 86400000;
    if (alternate !== instant.getTime() && same(new Date(alternate))) return false;
  }
  return true;
}

export function validSlotInstant(slot, timezone, earliestMs = -Infinity) {
  const start = localToUtc(slot.slot_date, slot.start_min, timezone);
  if (start.getTime() < earliestMs) return false;
  const end = localToUtc(slot.slot_date, slot.end_min, timezone);
  return end.getTime() - start.getTime() === (slot.end_min - slot.start_min) * 60000 &&
    uniqueInstant(slot.slot_date, slot.start_min, timezone, start) &&
    uniqueInstant(slot.slot_date, slot.end_min, timezone, end);
}

export function canClientCancel(request, salon, now) {
  if (request.outcome || !['pending', 'confirmed'].includes(request.status)) return false;
  if (request.status === 'pending') return true;
  const remaining = localToUtc(request.slot_date, request.start_min, salon.timezone).getTime() - now.getTime();
  return remaining > 0 && remaining >= (request.notice_min ?? salon.cancel_notice_min) * 60000;
}
