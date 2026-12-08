'use strict';
// 0.6.6.1 (Tom, Dec 8 12:45 AM): compact conversation rows, and a drag bar to see the whole prompt and response.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs'); const path = require('path');
const js = fs.readFileSync(path.join(__dirname, '../public/app.js'), 'utf8'); const css = fs.readFileSync(path.join(__dirname, '../public/styles.css'), 'utf8');

test('rows: two-line clamp, prompt and response get the width, ids shortened with a tooltip, no repeated device id, time on one line', () => {
  assert.match(css, /\.clamp \{[^}]*-webkit-line-clamp:2/); assert.match(css, /#conv-table, #records-table \{ table-layout:fixed; \}/);
  assert.match(css, /\.nowrap \{ white-space:nowrap; \}/); assert.match(js, /<td class="nowrap">\$\{esc\(when\(x\.ts\)\)\}<\/td>/);
  assert.match(js, /const shortId = /); assert.match(js, /a === 'device:' \+ x\.device_id/);
  assert.match(js, /title="\$\{esc\(id\)\}"/, 'the full id is in the tooltip');
});

test('drag bar: pointer (mouse and touch), double-click toggle, keyboard, height kept across auto-refresh', () => {
  assert.match(js, /class="row-grip" tabindex="0" role="separator" aria-orientation="horizontal"/);
  for (const ev of ['pointerdown', 'pointermove', 'pointerup', 'pointercancel', 'dblclick', 'keydown']) assert.ok(js.includes(`'${ev}'`), ev);
  assert.match(js, /ArrowDown/); assert.match(js, /ArrowUp/); assert.match(css, /touch-action:none/);
  assert.match(js, /const rowHeights = new Map\(\)/); assert.match(js, /wireGrip\(tr\); applyRowHeight\(tr\);/, 'every (re)drawn row gets its remembered height back');
});

test('the row text is cut client-side only; the API still returns the full text', () => {
  assert.match(js, /const CELL_MAX = 20000/);
});
