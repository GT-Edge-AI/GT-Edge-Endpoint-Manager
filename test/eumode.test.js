'use strict';
// 0.6.7 (EU_MODE_CONTRACT.md, WEB_VIEW_EVENT.md): WAN IP history, country-mode events, EU mode on a non-EU server, Web activity.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto'); const fs = require('fs'); const os = require('os'); const path = require('path');
const { boot } = require('./helpers');

const hostFile = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'gtem-eu-')), 'host'); fs.writeFileSync(hostFile, crypto.randomUUID() + '\n');
let s; let key;
test.before(async () => {
  s = await boot({ OBS_HOST_ID_FILES: hostFile, OBS_GEOIP_ONLINE: 'off' });
  key = (await s.admin('POST', '/api/keys', { name: 'eu' })).body.key;
  const l = await s.admin('POST', '/api/deployment/lock', { country: 'US', mode: 'us', confirm: 'United States' }); assert.equal(l.status, 201, l.text);
});
test.after(async () => { await s.stop(); });
const dev = (extra = {}) => ({ id: 'dev-eu', name: 'Lab PC', hostname: 'lab-pc', platform: 'win32', app: { name: 'GT Edge Desktop', version: '4.3.72' }, ...extra });
const push = (b, d) => s.api('POST', '/v1/ingest', { schema: 2, device: dev(d), ...b }, { authorization: 'Bearer ' + key });
const one = async () => (await s.admin('GET', '/api/devices/dev-eu')).body;
const modeEv = (id, from, to) => ({ id, kind: 'system', action: 'country_mode_change', actor: 'ana@example.com', from, to, reason: 'user' });

test('WAN IP: host-reported IP history, mode and country stored; bad IPs ignored', async () => {
  assert.equal((await push({}, { wanIp: '203.0.113.7', wanIpSource: 'stun', mode: 'us', country: 'US' })).status, 200);
  assert.equal((await push({}, { wanIp: '203.0.113.9', wanIpSource: 'stun' })).status, 200);
  assert.equal((await push({}, { wanIp: 'not-an-ip' })).status, 200);
  const d = await one();
  assert.equal(d.wan_ip_reported, '203.0.113.9'); assert.equal(d.data_mode, 'us'); assert.equal(d.data_country, 'US');
  const host = d.ipHistory.filter((h) => h.source === 'host'); assert.deepEqual(host.map((h) => h.ip), ['203.0.113.9', '203.0.113.7']); assert.equal(host[0].prev_ip, '203.0.113.7');
  assert.ok(d.ipHistory.some((h) => h.source === 'em'), 'the IP this server sees is recorded too');
});

test('EU mode on a US server: mode event stored, host marked, later pushes refused with 409, moving back clears it', async () => {
  const r = await push({ events: [modeEv('m1', { mode: 'us', country: 'US' }, { mode: 'eu', country: 'DE' }), { id: 'x1', kind: 'access', action: 'login', actor: 'ana@example.com' }] });
  assert.equal(r.status, 409); assert.equal(r.body.code, 'host_moved_to_eu'); assert.equal(r.body.stored, 1);
  let d = await one(); assert.ok(d.moved_to_eu_at); assert.equal(d.modeChanges.length, 1); assert.equal(d.modeChanges[0].to.mode, 'eu');
  const again = await push({ events: [{ id: 'x2', kind: 'access', action: 'login' }] }); assert.equal(again.status, 409);
  d = await one(); assert.ok(d.eu_rejected >= 2);
  const list = (await s.admin('GET', '/api/devices')).body.devices.find((x) => x.id === 'dev-eu'); assert.ok(list.moved_to_eu_at, 'the hosts table gets the mark for the badge');
  const back = await push({ events: [modeEv('m2', { mode: 'eu', country: 'DE' }, { mode: 'us', country: 'US' })] }); assert.equal(back.status, 200, back.text);
  d = await one(); assert.equal(d.moved_to_eu_at, null); assert.equal(d.modeChanges.length, 2);
});

test('Web activity: events stored with masked secrets, filters by user, site and device, facets for the filter lists', async () => {
  const k2 = (await s.admin('POST', '/api/keys', { name: 'w' })).body.key;
  const r = await s.api('POST', '/v1/ingest', { schema: 2, device: { id: 'dev-web', name: 'Web PC' }, events: [
    { id: 'w1', kind: 'web_resource_view', actor: 'ana@example.com', title: 'Pricing', url: 'https://www.acme.com/pricing?plan=pro&token=abc123', source: 'webview' },
    { id: 'w2', kind: 'web_resource_view', actor: 'bob@example.com', url: 'https://docs.example.org/a' },
    { id: 'w3', kind: 'web_resource_view', actor: 'ana@example.com', url: 'javascript:alert(1)' }] }, { authorization: 'Bearer ' + k2 });
  assert.equal(r.status, 200, r.text); assert.equal(r.body.rejected.length, 1);
  const q = (p) => s.admin('GET', '/api/records?type=event&kind=web_resource_view&' + p);
  const ana = (await q('actor=ana%40example.com')).body.records; assert.equal(ana.length, 1); assert.match(ana[0].data.url, /token=%5Bredacted%5D|token=\[redacted\]/); assert.ok(!JSON.stringify(ana[0]).includes('abc123'));
  assert.equal((await q('name=docs.example.org')).body.records.length, 1);
  assert.equal((await q('device=dev-web')).body.records.length, 2);
  const f = (await s.admin('GET', '/api/web-activity/facets')).body;
  assert.deepEqual(f.sites.map((x) => x.value).sort(), ['docs.example.org', 'www.acme.com']); assert.equal(f.devices[0].label, 'Web PC'); assert.equal(f.users.length, 2);
  assert.equal((await s.api('GET', '/api/web-activity/facets')).status, 401);
});

test('console: badge text, WAN IP and mode sections, Web activity tab with filters', () => {
  const html = fs.readFileSync(path.join(__dirname, '../public/index.html'), 'utf8'); const js = fs.readFileSync(path.join(__dirname, '../public/app.js'), 'utf8');
  assert.match(js, /Moved to EU mode, needs EU Endpoint Manager/); assert.match(js, /WAN IP history/); assert.match(js, /Country and mode changes/);
  assert.match(html, /data-tab="web">Web activity</); for (const n of ['q', 'actor', 'name', 'device', 'since', 'until']) assert.match(html, new RegExp(`id="web-filters"[\\s\\S]*name="${n}"`));
});
