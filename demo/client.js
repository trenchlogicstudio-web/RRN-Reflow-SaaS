// Copyright (c) 2026 Miloš Petrović (Trench Logic Studio) · SPDX-License-Identifier: MIT
import { computeOffers } from '../engines/reflow/engine.js';
import { rankAlternatives, reliability, referralFee } from '../engines/nexus/engine.js';
import { compatible } from '../engines/relay/engine.js';
import { contribution } from './model.js';

const byId = id => document.getElementById(id);
const money = cents => new Intl.NumberFormat('en-IE', { style: 'currency', currency: 'EUR', minimumFractionDigits: 0, maximumFractionDigits: 2 }).format(cents / 100);
const time = min => String(Math.floor(min / 60)).padStart(2, '0') + ':' + String(min % 60).padStart(2, '0');
const interval = o => time(o.start_min) + '–' + time(o.end_min);
const score = b => Math.round(100 * reliability(b.completed, b.missed));
const catalog = [
  { id: 1, active: 1, name: 'Cut & finish', price_cents: 4000, duration_min: 45, base: 14, extra: 5 },
  { id: 2, active: 1, name: 'Colour refresh', price_cents: 8500, duration_min: 90, base: 35, extra: 12 },
];
const lengths = [60, 120, 90, 120];
let service = catalog[0];
const data = [
  ['reflow', 'Studio Lumen · Central', '12 Market Street', 900, 'Deep conditioning', 15, 0, 0],
  ['relay', 'Studio Lumen · East', '9 Willow Court', 810, 'Scalp treatment', 20, 0, 0],
  ['nexus', 'Linden House', '2 Linden Walk', 840, 'Botanical mask', 15, 7, 1],
  ['nexus', 'Atelier Vale', '26 Vale Road', 660, 'Gloss treatment', 20, 6, 1],
];
const shops = data.map(([channel, name, address, start, extra, minutes, completed, missed], id) => ({
  route: { channel, id }, name, address, start, extra, minutes, completed, missed, id, timezone: 'Europe/Berlin', currency: 'EUR',
}));
const date = '2027-03-09';
let scenario = byId('demo').dataset.start === 'partners' ? 2 : 0;
let centralOpened = false, active = null, waiting = false, log = [], current = 'client';

let access = 'invite', spent = false, collision = false;
const policy = {
  invite: 'The requested time is busy. This private link allows one request within 24 hours, for the same contact.',
  public: 'The public page offers the waitlist only. The salon has not issued a private invitation.',
  free: 'Saturday at 11:00 is available. Book at the regular price in the main calendar.',
  repeat: 'Another invitation is blocked. This contact used one at this salon 28 days ago. The limit is one in 30 days.',
  expired: 'This invitation has expired. The client can contact the front desk or join the waitlist.',
};

function options() {
  if (access !== 'invite' || (spent && !waiting)) return [];
  const choices = [];
  const blocked = log.filter(x => ['Completed', 'No-show'].includes(x.result));
  for (const b of shops) {
    const availableHere = (b.id === 0 && centralOpened) || (scenario < 3 && b.id >= scenario);
    if (!availableHere || (b.id && !compatible(shops[0], service, b, service))) continue;
    const busy = blocked.filter(x => x.id === b.id).map(x => x.offer);
    if (active?.id === b.id) busy.push(active.offer);
    const start = centralOpened && !b.id ? 600 : b.start;
    const length = centralOpened && !b.id ? 120 : lengths[b.id];
    const upgrades = [
      { id: 1, name: b.extra, added_min: b.minutes, service_id: 1, stackable: 0 },
      { id: 2, name: 'Hair mask & extended styling', added_min: 30, service_id: 2, stackable: 0 },
    ];
    const result = computeOffers({
      now: { date, min: 480 }, dateOnly: date, service, busy,
      windows: [{ weekday: 2, start_min: start, end_min: start + length, capacity: 1 }],
      upgrades, horizonDays: 1, untilMin: Number(byId('until').value),
    });
    const o = result.offers[0];
    if (o) choices.push({ ...b, offer: o, extra: o.upgrades[0].name, minutes: o.added_min });
  }
  return [...choices.filter(c => !c.id), ...rankAlternatives(choices.filter(c => c.id))];
}

function renderOffers() {
  const rows = options();
  for (const id of ['service', 'scenario', 'until', 'access']) byId(id).disabled = Boolean(active || waiting || spent);
  byId('access').value = access;
  byId('policy').className = 'eligibility' + (access === 'invite' && !spent ? '' : ' closed');
  byId('policy').textContent = spent ? 'Invitation used. It cannot reserve a second appointment.' : policy[access];
  byId('ct').innerHTML = access === 'free' ? 'Saturday is free. <br><em>Book as usual.</em>' :
    access === 'invite' ? 'Saturday is full. <br><em>Try Tuesday.</em>' : 'Can this client <em>get extra care?</em>';
  byId('servicePrice').textContent = service.duration_min + ' min standard · ' + money(service.price_cents) + ' · At least 30% extra time';
  byId('modelService').textContent = service.name + ' · ' + money(service.price_cents) + ' / visit';
  const timing = byId('until').value === '1440' ? '' : ' Finish by ' + time(Number(byId('until').value)) + '.';
  const reason = service.id === 2 && scenario === 0 && !centralOpened ?
    'Colour needs 120 min with care. Central has 60 min and Linden has 90 min.' : 'Only visits that fit in full are shown.';
  byId('explain').textContent = reason + timing;
  byId('scenario').value = centralOpened ? 'reopened' : String(scenario);
  byId('qty').textContent = rows.length + ' ' + (rows.length === 1 ? 'location' : 'locations');
  if (access !== 'invite' || (spent && !waiting)) {
    const name = access === 'free' ? 'Regular appointment' : spent ? 'Invitation used' : 'Waitlist only';
    byId('qty').textContent = name;
    byId('explain').textContent = '';
    byId('offers').innerHTML = `<article class="box"><h2>${name}</h2>
      <p>${service.name} · ${service.duration_min} min · ${money(service.price_cents)}</p>
      <p class="pad">${active ? 'Your existing request is at the receiving salon.' : spent ? 'A new customer needs a separate calendar check.' : policy[access]}</p>
      <div class="actions">${active ? '<button data-go="desk">Open front desk</button>' :
        '<button class="primary" data-act="fresh">Try another client</button>'}</div></article>`;
    return;
  }
  const status = active ? '<p>One request is active in this walkthrough. <button data-go="desk">Open front desk</button></p>' :
    waiting ? '<p>On the Central waitlist. Select a Central offer to leave the list or withdraw at the front desk.</p>' : '';
  const cards = rows.map(b => {
    const o = b.offer, pct = Math.floor(o.added_min * 100 / o.base_min);
    return `<article class="offer">
      <div class="flex"><span class="chip ${b.route.channel}">${b.route.channel}</span>
        <span class="small">${b.id > 1 ? 'Priority ' + score(b) + '/100' : b.id ? 'Sister location' : 'Your salon'}</span></div>
      <h2>${b.name}</h2><p class="small muted">${b.address}</p>
      <div class="flex pad"><b>${interval(o)}</b><span class="price">${money(o.price_cents)}</span></div>
      <progress class="bar" aria-hidden="true" value="${o.base_min}" max="${o.total_min}"></progress>
      <div class="flex small"><span>${o.total_min} min total</span><span class="bonus">+${pct}% time</span></div>
      <p class="pad">${o.service_name} + ${b.extra} (${o.added_min} min)</p>
      <p class="small muted">${b.id ? 'Only this location receives your details.' : 'The salon confirms your request.'}</p>
      ${b.id > 1 ? '<p class="small muted">The partner pays Central a referral fee after completion. No client surcharge.</p>' : ''}
      <div class="actions"><button class="primary" data-choose="${b.id}" ${active || (waiting && b.id) ? 'disabled' : ''}>Request this time →</button></div>
    </article>`;
  }).join('');
  const canJoin = !active && !waiting;
  const waitlist = canJoin ? `<article class="box"><span class="chip">Waitlist</span>
    <h2>${rows.length ? 'Prefer to wait for Central?' : 'No upgraded time fits.'}</h2>
    <p>Stay with Central. No appointment is held. Review the price and time when a place opens.</p>
    <div class="actions"><button class="primary" data-act="join">Join the waitlist</button></div></article>` : '';
  byId('offers').innerHTML = status + cards + waitlist;
}

function metric(name, value) { return `<div class="numbers"><span>${name}</span><b>${value}</b></div>`; }
function renderDesk() {
  const done = log.filter(x => x.result === 'Completed');
  const value = done.reduce((s, x) => s + x.offer.price_cents, 0);
  const fees = done.reduce((sum, b) => sum + (b.id > 1 ? referralFee(b.offer.price_cents, 5, 'EUR') : 0), 0);
  const attended = done.reduce((s, x) => s + x.offer.total_min, 0);
  let task = '';
  if (active) {
    const o = active.offer;
    task = `<div class="box"><span class="chip ${active.route.channel}">${active.route.channel}</span>
      <h2>${active.name}</h2><p>${interval(o)} · ${money(o.price_cents)} · ${o.total_min} min</p>
      <p class="small muted">${o.service_name} + ${active.extra}${active.recovered ? ' · From waitlist' : ''}</p>
      ${active.id > 1 ? `<p class="pad">5% · ${money(referralFee(o.price_cents, 5, 'EUR'))} due to Central only if completed.</p>` : ''}
      <p class="pad">${active.confirmed ? 'Time blocked in the connected calendar. Only the reference and times are recorded.' :
        collision ? '<span class="warning">This time just filled in the main calendar. Confirmation blocked.</span>' : 'Connected calendar checked. The full interval is free.'}</p>
      ${!active.confirmed ? `<button data-act="conflict">${collision ? 'Simulate release' : 'Simulate a calendar conflict'}</button>` : ''}
      ${active.confirmed ?
        '<div class="actions"><button data-act="Salon canceled">Salon cancels before start</button></div><p class="pad">Simulate the end of this visit.</p><div class="actions"><button class="primary" data-act="Completed">Mark completed</button><button data-act="No-show">No-show</button></div>' :
        '<p class="pad">Check the main calendar, the professional and the equipment for this entire visit before confirming.</p><div class="actions"><button class="primary" data-act="confirm" ' + (collision ? 'disabled' : '') + '>Confirm</button><button data-act="Declined">Decline</button><button data-act="Expired">Let hold expire</button></div>'}
      <div class="actions"><button data-act="Client canceled">Client cancels</button></div></div>`;
  } else if (waiting) {
    const used = log.some(x => x.id === 0 && ['Completed', 'No-show'].includes(x.result));
    task = `<div class="box"><span class="chip">Central</span><h2>Waiting for a chair</h2>
      <p>${used ? 'Central has used its sample slot. Reset the demo to start again.' : 'Simulate an opening at Central, then select the time as the client.'}</p>
      <div class="actions">${used ? '' : '<button data-act="open" class="primary">Open a chair</button>'}<button data-act="withdraw">Withdraw</button></div></div>`;
  } else {
    task = '<button class="primary" data-go="client">Start another client →</button>';
  }
  const heading = active ? (active.confirmed ? 'Visit confirmed.' : 'Decision needed.') : waiting ? 'On the waitlist.' : log.length ? log[log.length - 1].result + '.' : 'No open request.';
  byId('desk').innerHTML = `<div class="split"><div><span class="label">Receiving salon</span><h1 id="dt">${heading}</h1>
    ${task}
    ${log.length ? `<ul class="history">${log.slice(-5).reverse().map(x => `<li><b>${x.result}</b> · ${x.offer.service_name} · ${x.name}</li>`).join('')}</ul>` : ''}
    </div><div class="note"><span class="label">Demo session · All locations</span><h2>Completed service value</h2>
      <p class="figure">${money(value)}</p>
      ${metric('Completed visits', done.length)}
      ${metric('Value per completed hour', attended ? money(Math.round(60 * value / attended)) : '—')}
      ${metric('Extra minutes delivered', done.reduce((s, x) => s + x.minutes, 0))}
      ${metric('Completed from waitlist', done.filter(x => x.recovered).length)}
      ${metric('Partner fees due to Central', money(fees))}
      ${metric('Discount given', money(0))}
      <p class="pad small muted">Only completions count. A 5% referral fee is shown for partner visits. The salons settle directly. In the app, each owner sees their own salon’s value.</p>
      <div class="actions"><button data-go="value">Test the economics →</button></div>
    </div></div>`;
}
function calc() {
  const share = byId('share').valueAsNumber;
  byId('percent').textContent = share + '%';
  const fields = ['visits', 'base', 'extra', 'fixed', 'lost', 'fee'].map(byId);
  if (fields.some(el => !el.validity.valid || !Number.isFinite(el.valueAsNumber))) {
    byId('calc').textContent = 'Enter valid amounts and at least one completed visit.';
    return;
  }
  const [n, base, extra, fixed, lost] = fields.map((el, i) => Math.round(el.valueAsNumber * (i ? 100 : 1)));
  const fee = referralFee(service.price_cents, byId('fee').valueAsNumber, 'EUR');
  const { net, estimated, threshold, minimum: visitsNeeded, serviceValue, margin } = contribution({
    n, share, price: service.price_cents, base, extra, fixed, lost, fee,
  });
  let minimum = 'No positive margin';
  if (threshold !== null) {
    minimum = threshold > 1 ? 'Over 100% at this visit volume' : Math.ceil(threshold * 1000 - 1e-10) / 10 + '%';
  }
  byId('calc').innerHTML = `<span class="label">Modeled contribution change</span>
    <p class="figure">${money(net)}</p>
    ${metric('Completed service value', money(serviceValue))}
    ${metric('Additional visits assumed', String(Number((n * share / 100).toFixed(2))))}
    ${metric('Contribution from additional visits', money(estimated))}
    ${metric('Upgrade cost across all visits', money(n * extra))}
    ${metric('Referral fees on completed visits', money(n * fee))}
    ${metric('Margin displaced', money(lost))}
    ${metric('Fixed cost', money(fixed))}
    ${metric('Break-even share', minimum)}
    ${visitsNeeded !== null && visitsNeeded <= n ? metric('Additional visits to break even', visitsNeeded + ' of ' + n) : ''}
    <p class="small muted pad">${margin <= 0 ? 'There is no positive margin on an additional service.' :
      net < 0 ? 'This scenario loses money.' : net === 0 ? 'This scenario breaks even.' : 'Positive only under these assumptions.'} No measured lift or payments.</p>`;
}

function show(tab, move = true) {
  current = tab;
  renderOffers();
  renderDesk();
  calc();
  document.querySelectorAll('[data-tab]').forEach(btn => {
    const selected = btn.dataset.tab === tab;
    btn.setAttribute('aria-pressed', String(selected));
    byId(btn.dataset.tab).hidden = !selected;
    btn.classList.toggle('dot', Boolean(btn.dataset.tab === 'desk' && (active || waiting)));
  });
  if (move) {
    const heading = byId(tab).querySelector('h1');
    heading.tabIndex = -1;
    heading.focus({ preventScroll: true });
    window.scrollTo(0, 0);
  }
}

byId('demo').addEventListener('click', e => {
  const b = e.target.closest('button');
  if (!b || b.disabled) return;
  const { tab, go, choose, act } = b.dataset;
  if (b.id === 'reset') {
    location.reload();
    return;
  }
  if (act === 'fresh' || (go === 'client' && spent && !waiting && !active)) {
    access = 'invite';
    spent = false;
    collision = false;
    return show('client');
  }
  if (act === 'conflict' && active && !active.confirmed) {
    collision = !collision;
    return show('desk', false);
  }
  if (tab || go) return show(tab || go);
  if (choose !== undefined) {
    const option = options().find(a => a.id === Number(choose));
    if (!option || active || (waiting && option.id)) return;
    active = { ...option, recovered: waiting, confirmed: false };
    collision = false;
    spent = true;
    waiting = false;
  } else if (act === 'join' && !spent && access === 'invite') {
    waiting = true;
    spent = true;
  }
  else if (act === 'withdraw') waiting = false;
  else if (act === 'open') {
    centralOpened = true;
    return show('client');
  } else if (act === 'confirm') {
    if (collision || !active) return;
    active.confirmed = true;
  }
  else if (active) {
    if (['Completed', 'No-show', 'Salon canceled'].includes(act) && !active.confirmed) return;
    if (active.id > 1) {
      if (act === 'Completed') shops[active.id].completed++;
      if (act === 'Expired' || act === 'Declined' || act === 'Salon canceled') shops[active.id].missed++;
    }
    log.push({ ...active, result: act });
    active = null;
  }
  show('desk');
});
byId('access').addEventListener('change', e => {
  access = e.target.value;
  show('client', false);
});
byId('scenario').addEventListener('change', e => {
  scenario = Number(e.target.value);
  centralOpened = false;
  renderOffers();
  byId('announce').textContent = byId('qty').textContent;
});
byId('until').addEventListener('change', () => show('client', false));
byId('service').addEventListener('change', () => {
  service = catalog.find(item => item.id === Number(byId('service').value));
  byId('base').value = service.base;
  byId('extra').value = service.extra;
  byId('fixed').value = 60;
  byId('lost').value = 0;
  show('client', false);
});
byId('value').addEventListener('input', calc);
show(current, false);
