// Copyright (c) 2026 Miloš Petrović (Trench Logic Studio) · SPDX-License-Identifier: MIT
// Everything a salon needs to get its link in front of clients.

import { html } from '../html.js';
import { appPage, document } from './layout.js';
import { translator, LOCALE_NAMES } from '../i18n/index.js';

export function shareTexts(salon, url) {
  const ts = translator(salon.locale);
  return [
    [ts('Booking page, “fully booked” message'), ts('Check our services or join the waitlist. {url}', { url })],
    [ts('Instagram or Facebook bio'), ts('Check our services or join the waitlist. {url}', { url })],
    [
      ts('Auto-reply for messages'),
      ts('Join the waitlist at {salon}. {url}', {
        salon: salon.name,
        url,
      }),
    ],
  ];
}

export function websiteButton(salon, url) {
  const ts = translator(salon.locale);
  const label = ts('Join the waitlist');
  const safe = (s) => s.replace(/[&<>"]/g, (ch) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' })[ch]);
  return `<a href="${safe(url)}" style="display:inline-block;padding:12px 20px;border-radius:8px;background:#8c2c4b;color:#ffffff;font:600 16px/1.2 system-ui,sans-serif;text-decoration:none">${safe(label)}</a>`;
}

export function shareView(c, { publicUrl, services, banners = [] }) {
  const t = c.t;
  const salon = c.user.salon;
  const texts = shareTexts(salon, publicUrl);
  const ts = translator(salon.locale);
  const body = html`
<div class="page-head"><div>
  <h1>${t('Share your link')}</h1>
  <p class="muted">${t('Public waitlist · {language}', { language: LOCALE_NAMES[salon.locale] })}</p>
</div></div>

<p><a class="btn btn-primary" href="/app/recovery">${t('Create private link')}</a></p>
${services.length ? html`<section class="panel share" aria-labelledby="service-links">
  <h2 id="service-links">${t('Services')}</h2>
  <p class="small muted">${t('This public page is for the waitlist. Extra care requires a private invitation.')}</p>
  ${services.map(s => html`<div class="share-link">
    <a href="${publicUrl}/offers?service=${s.id}">${s.name} · ${t.money(s.price_cents, salon.currency)}</a>
    <code id="link-${s.id}" class="visually-hidden">${publicUrl}/offers?service=${s.id}</code>
    <button class="btn btn-outline btn-small" type="button" data-copy="#link-${s.id}">${t('Copy link')}</button>
    <details class="service-reply"><summary>${t('Texts to copy')}</summary>
      <textarea readonly rows="4" id="reply-${s.id}" aria-label="${s.name}">${ts('Join the waitlist for {service} at {salon} · {price}. {url}', {
        salon: salon.name, service: s.name, price: ts.money(s.price_cents, salon.currency), url: `${publicUrl}/offers?service=${s.id}`,
      })}</textarea>
      <button class="btn btn-outline btn-small" type="button" data-copy="#reply-${s.id}">${t('Copy text')}</button>
    </details>
  </div>`)}
</section>` : ''}
<section class="panel share" aria-labelledby="link-h">
  <h2 id="link-h">${t('Your link')}</h2>
  <div class="share-link">
    <code id="public-url">${publicUrl}</code>
    <button class="btn btn-outline btn-small" type="button" data-copy="#public-url">${t('Copy link')}</button>
    <a class="btn btn-link btn-small" href="/s/${salon.slug}">${t('Open page')}</a>
  </div>
</section>

<section class="panel share" aria-labelledby="texts-h">
  <h2 id="texts-h">${t('Texts to copy')}</h2>
  <div class="snippets">
    ${texts.map(
      ([where, text], i) => html`<div class="snippet">
      <p class="where">${where}</p>
      <p id="snippet-${i}">${text}</p>
      <button class="btn btn-outline btn-small" type="button" data-copy="#snippet-${i}">${t('Copy text')}</button>
    </div>`,
    )}
  </div>
</section>

<section class="panel share" aria-labelledby="qr-h">
  <h2 id="qr-h">${t('QR code for the desk and the window')}</h2>
  <div class="qr-row">
    <img class="qr" src="/app/qr.svg" alt="${t('QR code that opens your request page')}" width="168" height="168">
    <div>
      <p class="muted">${t('Print the poster for your reception desk or window, or put the QR code on your price list.')}</p>
      <div class="actions">
        <a class="btn btn-primary btn-small" href="/app/poster">${t('Open printable poster')}</a>
        <a class="btn btn-outline btn-small" href="/app/qr.svg" download="qr-${salon.slug}.svg">${t('Download QR code')}</a>
      </div>
    </div>
  </div>
</section>

<section class="panel share" aria-labelledby="web-h">
  <h2 id="web-h">${t('Button for your website')}</h2>
  <p class="muted">${t('Paste this code into your website where clients see that you are fully booked.')}</p>
  <textarea id="web-button" readonly rows="4" aria-labelledby="web-h">${websiteButton(salon, publicUrl)}</textarea>
  <div class="actions"><button class="btn btn-outline btn-small" type="button" data-copy="#web-button">${t('Copy code')}</button></div>
</section>`;
  return appPage(c, { title: t('Share your link'), body, current: '/app/share', banners });
}

export function posterView(c, { publicUrl }) {
  const salon = c.user.salon;
  const ts = translator(salon.locale);
  const shortUrl = publicUrl.replace(/^https?:\/\//, '');
  const body = html`<main id="main" class="poster">
  <p class="poster-salon">${salon.name}</p>
  <h1 class="poster-title">${ts('Fully booked?')}</h1>
  <p class="poster-lead">${ts('This public page is for the waitlist. Extra care requires a private invitation.')}</p>
  <img class="poster-qr" src="/app/qr.svg" alt="${ts('QR code that opens your request page')}">
  <p class="poster-url">${shortUrl}</p>
  <p class="poster-foot">${ts('Requests by {product}', { product: c.config.productName })}</p>
  <p class="poster-actions"><button class="btn btn-primary" type="button" data-print>${c.t('Print poster')}</button> <a class="btn btn-link" href="/app/share">${c.t('Back')}</a></p>
</main>`;
  return document({ ...c, locale: salon.locale, t: ts }, { title: `${salon.name} | ${ts('Fully booked?')}`, bodyClass: 'poster-page', body });
}
