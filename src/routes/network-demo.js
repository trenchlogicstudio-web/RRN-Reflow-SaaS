// Copyright (c) 2026 Miloš Petrović (Trench Logic Studio) · SPDX-License-Identifier: MIT
// Both entry points use the same assets. The hosted page loads same-origin CSS and JS.
import { SHELL, SCRIPT } from '../../dist/network-demo-assets.js';
import { HttpError } from '../http.js';

const style = /<style>([\s\S]+?)<\/style>/.exec(SHELL);
const hosted = SHELL.replace(style[0], '<link rel="stylesheet" href="/demo/network.css">')
  .replace('<script>/* DEMO_SCRIPT */</script>', '<script src="/demo/network.js" defer></script>')
  .replace('id="demo"', 'id="demo" data-start="partners"');

export function registerNetworkDemo(r) {
  function asset(path, type, content, headers = {}) {
    r.get(path, (c) => {
      if (!c.config.demoEnabled) throw new HttpError(404, 'There is nothing at this address.');
      return new Response(content, { headers: { 'content-type': type + '; charset=utf-8', 'cache-control': 'no-cache', ...headers } });
    });
  }
  asset('/demo/network', 'text/html', hosted);
  asset('/demo/network.css', 'text/css', style[1]);
  asset('/demo/network.js', 'text/javascript', SCRIPT);
  asset('/dist/RRN_Demo_EN.html', 'text/html', SHELL.replace('/* DEMO_SCRIPT */', () => SCRIPT),
    { 'content-disposition': 'attachment; filename="RRN_Demo_EN.html"' });
}
