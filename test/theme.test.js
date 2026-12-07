'use strict';
// 0.6.4: light (default) and dark themes; the theme is set before first paint and remembered per browser.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const PUB = path.join(__dirname, '..', 'public');
const src = fs.readFileSync(path.join(PUB, 'theme.js'), 'utf8');

function run(saved, osDark) {
  const attrs = {}; const store = saved == null ? {} : { 'gtlog-theme': saved };
  const document = { readyState: 'loading', documentElement: { setAttribute: (k, v) => { attrs[k] = v; } }, querySelectorAll: () => [], addEventListener: () => {} };
  const window = { matchMedia: () => ({ matches: !!osDark, addEventListener: () => {} }) };
  const localStorage = { getItem: (k) => (k in store ? store[k] : null), setItem: (k, v) => { store[k] = v; } };
  vm.runInNewContext(src, { window, document, localStorage });
  return { theme: attrs['data-theme'], choice: attrs['data-theme-choice'], window, store };
}

test('no saved choice opens light, even when the computer is set to dark', () => {
  assert.equal(run(null, false).theme, 'light');
  assert.equal(run(null, true).theme, 'light');
  assert.equal(run('nonsense', true).theme, 'light');
});

test('saved choices are applied; System follows the computer only when chosen', () => {
  assert.equal(run('dark', false).theme, 'dark');
  assert.equal(run('light', true).theme, 'light');
  assert.equal(run('system', true).theme, 'dark');
  assert.equal(run('system', false).theme, 'light');
  const r = run(null, false); r.window.gtTheme.set('dark'); assert.equal(r.store['gtlog-theme'], 'dark');
});

test('index.html loads theme.js before the stylesheet, with no inline script', () => {
  const html = fs.readFileSync(path.join(PUB, 'index.html'), 'utf8');
  const js = html.indexOf('<script src="/theme.js"></script>'); const css = html.indexOf('href="/styles.css"');
  assert.ok(js > 0 && css > 0 && js < css && js < html.indexOf('</head>'));
  assert.ok(!/<script>(?!\s*<\/script>)/.test(html), 'inline scripts are blocked by the CSP');
  assert.ok(html.includes('class="theme-toggle"') && html.includes('theme-toggle theme-float'));
});

test('styles.css defines light as the default and a dark override', () => {
  const css = fs.readFileSync(path.join(PUB, 'styles.css'), 'utf8');
  assert.match(css, /:root, :root\[data-theme="light"\] \{\s*color-scheme: light;/);
  assert.match(css, /:root\[data-theme="dark"\] \{\s*color-scheme: dark;/);
});
