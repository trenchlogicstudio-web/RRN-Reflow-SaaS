// Copyright (c) 2026 Miloš Petrović (Trench Logic Studio) · SPDX-License-Identifier: MIT
import { html } from '../html.js';
import { addDays, localNow, parseTime } from '../time.js';
import { DEFAULTS } from '../../engines/reflow/engine.js';
import { HttpError } from '../http.js';
import { channelName } from '../network.js';
import { langField } from './layout.js';

export function preferences(c, salon, params) {
  const today = localNow(salon.timezone, c.now).date;
  const last = addDays(today, DEFAULTS.horizonDays - 1);
  const dateOnly = params.get('day') || '';
  const after = params.get('after') || '';
  const until = params.get('until') || '';
  const untilMin = until ? parseTime(until) : 1440;
  const fromMin = after ? parseTime(after) : 0;
  if (untilMin === null || fromMin === null || fromMin >= untilMin || (dateOnly && (
    !/^\d{4}-\d{2}-\d{2}$/.test(dateOnly) || dateOnly < today || dateOnly > last ||
    addDays(dateOnly, 0) !== dateOnly
  ))) throw new HttpError(400, 'Choose a valid option.');
  return { today, last, dateOnly, after, fromMin, until, untilMin };
}

export function offerPath(slug, serviceId, prefs, route) {
  const query = new URLSearchParams({ service: String(serviceId) });
  if (prefs?.dateOnly) query.set('day', prefs.dateOnly);
  if (prefs?.after) query.set('after', prefs.after);
  if (prefs?.until) query.set('until', prefs.until);
  if (route) query.set('via', String(route.id));
  return `/s/${slug}/offers?${query}`;
}

export function searchFields({ prefs, route }) {
  return html`<input type="hidden" name="day" value="${prefs?.dateOnly || ''}">
    <input type="hidden" name="after" value="${prefs?.after || ''}">
    <input type="hidden" name="until" value="${prefs?.until || ''}">
    ${route ? html`<input type="hidden" name="via" value="${route.id}">` : ''}`;
}

export function searchBox(c, salon, service, prefs, route = null, privatePath = '') {
  if (!prefs) return '';
  const t = c.t;
  const path = privatePath || `/s/${salon.slug}/offers`;
  return html`<form method="get" action="${path}" class="search-box">
    ${langField(c)}<input type="hidden" name="service" value="${service.id}">
    ${route ? html`<input type="hidden" name="via" value="${route.id}">` : ''}
    <div><label for="day">${t('Date')} · ${t('(optional)')}</label>
    <input type="date" name="day" id="day" min="${prefs.today}" max="${prefs.last}" value="${prefs.dateOnly}"></div>
    <div><label for="after">${t('From')}</label><input type="time" name="after" id="after" value="${prefs.after}"></div>
    <div><label for="until">${t('Finish by')}</label><input type="time" name="until" id="until" value="${prefs.until}"></div>
    <button class="btn btn-outline">${t('Search')}</button>
    <div class="small muted">${salon.timezone} ${prefs.dateOnly || prefs.after || prefs.until ? html`· <a href="${c.link(privatePath || offerPath(salon.slug, service.id, null, route))}">${t('All')}</a>` : ''}</div>
  </form>`;
}

export function referrals(c, salon, { prefs, route, peers = [], offers = [] }) {
  const t = c.t;
  if (route) return html`<aside class="referral"><span class="eyebrow">${channelName(route.channel)}</span>
    <p><a href="${c.link(offerPath(route.source_slug, route.source_service, prefs))}">${route.source_name}</a>
     → <strong>${salon.name}</strong><br>${salon.address}</p>
    ${route.target_service_name && route.target_service_name !== route.service_name ? html`<p>${route.service_name} → ${route.target_service_name}</p>` : ''}
    ${route.channel === 'nexus' ? html`<p class="small">${t('The partner pays a referral fee after your visit. Your price includes no surcharge.')}</p>` : ''}
    <p class="small">${t('Only the receiving salon gets your contact details. The referring salon sees counts only.')}</p></aside>`;
  if (!peers.length) return '';
  return html`<details class="referral"${offers.length ? '' : html` open`}>
    <summary>${t('Other locations at this price or less')} (${peers.length})</summary>
    ${peers.map(({ route: r, offer: o }) => html`<a class="peer" href="${c.link(offerPath(r.target_slug, r.target_service, prefs, r))}">
      <span class="eyebrow">${channelName(r.channel)}</span><strong>${r.target_name} ↗</strong>
      <span>${r.target_address}</span><span>${o.service_name} · ${t.duration(o.total_min)}</span><strong>${t.date(o.slot_date)} · ${t.timeRange(o.start_min, o.end_min)}</strong>
      <span>${o.upgrades.map(u => u.name).join(' + ')} · +${t.duration(o.added_min)} · ${t.money(o.price_cents, r.currency)}</span></a>`)}
  </details>`;
}
