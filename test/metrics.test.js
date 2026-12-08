'use strict';
// 0.6.7 (Tom, Dec 8 12:15 AM): Metrics page. Traffic over time, by user, device and model; hour, day, week or custom range; user and device filters; real data only.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs'); const path = require('path');
const { boot } = require('./helpers');
const { asRole } = require('./roles');

let s; let key;
test.before(async () => { s = await boot(); key = (await s.admin('POST', '/api/keys', { name: 'm' })).body.key; });
test.after(async () => { await s.stop(); });
const dev = (id) => ({ id, name: 'Host ' + id, hostname: id, platform: 'linux', arch: 'x64', app: { name: 'GT Edge Desktop', version: '4.3.72' } });
const turn = (id, actor, model, minsAgo, conv = 'c-' + id) => ({ id, ts: new Date(Date.now() - minsAgo * 60e3).toISOString(), conversationId: conv, actor, model: { id: model, provider: 'Meta' }, prompt: 'hello ' + id, response: 'hi' });

test('empty server: zero series, nothing invented', async () => {
  const r = await s.admin('GET', '/api/metrics/traffic?range=hour'); assert.equal(r.status, 200, r.text);
  assert.equal(r.body.bucketSeconds, 60); assert.ok([60, 61].includes(r.body.buckets)); assert.ok(r.body.series.turns.every((v) => v === 0)); assert.equal(r.body.totals.turns, 0); assert.deepEqual(r.body.byUser, []);
});

test('ranges, buckets, totals, breakdowns and filters', async () => {
  const k2 = (await s.admin('POST', '/api/keys', { name: 'm2' })).body.key;
  let r = await s.api('POST', '/v1/ingest', { schema: 2, device: dev('dev-a'), conversations: [turn('a1', 'ana@x.com', 'llama3.2:3b', 5), turn('a2', 'ana@x.com', 'llama3.2:3b', 6, 'c-a1'), turn('a3', 'bob@x.com', 'gemma2:2b', 90), turn('a4', 'bob@x.com', 'gemma2:2b', 60 * 30)],
    events: [{ id: 'w1', kind: 'web_resource_view', action: 'view', actor: 'ana@x.com', url: 'https://www.acme.com/a', title: 'Acme', ts: new Date(Date.now() - 4 * 60e3).toISOString() }] }, { authorization: 'Bearer ' + key });
  assert.equal(r.status, 200, r.text);
  r = await s.api('POST', '/v1/ingest', { schema: 2, device: dev('dev-b'), conversations: [turn('b1', 'cy@x.com', 'gemma2:2b', 2)], metrics: [{ id: 'bk1', name: 'backlog_count', value: 412000, unit: 'events', ts: new Date(Date.now() - 3 * 60e3).toISOString() }] }, { authorization: 'Bearer ' + k2 });
  assert.equal(r.status, 200, r.text);
  const hour = (await s.admin('GET', '/api/metrics/traffic?range=hour')).body;
  assert.equal(hour.totals.turns, 3, 'only the last hour'); assert.equal(hour.totals.users, 2); assert.equal(hour.totals.devices, 2); assert.equal(hour.totals.threads, 2);
  assert.equal(hour.series.turns.reduce((a, b) => a + b, 0), 3); assert.equal(Math.max(...hour.series.activeUsers), 1);
  const week = (await s.admin('GET', '/api/metrics/traffic?range=week')).body; assert.equal(week.bucketSeconds, 7200); assert.ok([84, 85].includes(week.buckets));
  const day = (await s.admin('GET', '/api/metrics/traffic?range=day')).body; assert.equal(day.bucketSeconds, 900); assert.equal(day.totals.turns, 4, 'the 30 hour old turn is outside the day'); assert.equal(week.totals.turns, 5);
  assert.deepEqual(day.byUser[0], { key: 'ana@x.com', n: 2 }); assert.equal(day.byModel.find((m) => m.key === 'gemma2:2b').n, 2); assert.equal(day.byDevice.find((d) => d.key === 'dev-a').n, 3);
  const u = (await s.admin('GET', '/api/metrics/traffic?range=week&actor=bob%40x.com')).body; assert.equal(u.totals.turns, 2); assert.deepEqual(u.byUser.map((x) => x.key), ['bob@x.com']);
  assert.ok(u.choices.users.includes('ana@x.com'), 'the user list still offers every active user');
  const d = (await s.admin('GET', '/api/metrics/traffic?range=hour&device=dev-b')).body; assert.equal(d.totals.turns, 1); assert.ok(d.backlog.includes(412000), 'backlog history of the chosen device');
  const since = new Date(Date.now() - 100 * 60e3).toISOString(); const until = new Date(Date.now() - 50 * 60e3).toISOString();
  const c = (await s.admin('GET', `/api/metrics/traffic?range=custom&since=${since}&until=${until}`)).body; assert.equal(c.totals.turns, 1); assert.equal(c.bucketSeconds, 60);
  assert.equal((await s.admin('GET', `/api/metrics/traffic?since=${until}&until=${since}`)).status, 400);
  assert.equal((await s.admin('GET', '/api/metrics/traffic?since=2020-01-01&until=2026-01-01')).status, 400, 'over a year');
  assert.equal(day.totals.webViews, 1); assert.deepEqual(day.bySite, [{ key: 'www.acme.com', n: 1 }]);
});

test('roles: every signed-in role sees counts, never text; signed-out gets 401', async () => {
  assert.equal((await s.api('GET', '/api/metrics/traffic')).status, 401);
  for (const role of ['auditor', 'security']) { const as = await asRole(s, role); const r = await as('GET', '/api/metrics/traffic?range=day'); assert.equal(r.status, 200, role + ' ' + r.text); assert.ok(!r.text.includes('hello a1')); }
});

test('console: Metrics tab with presets, custom range, user and device filters, auto-refresh', () => {
  const html = fs.readFileSync(path.join(__dirname, '../public/index.html'), 'utf8'); const js = fs.readFileSync(path.join(__dirname, '../public/app.js'), 'utf8');
  assert.match(html, /data-tab="metrics"/); for (const r of ['hour', 'day', 'week', 'custom']) assert.match(html, new RegExp(`data-range="${r}"`));
  assert.match(html, /id="met-user"/); assert.match(html, /id="met-device"/); assert.match(html, /id="met-auto"/);
  assert.match(js, /\/api\/metrics\/traffic/); assert.match(js, /root: '#met-auto'/);
});
