'use strict';
// 0.6.7 (Tom, Dec 8 12:18 and 12:21 AM): hardware in the connected-hosts table. Real reported values only; n/a when missing.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs'); const path = require('path');
const { boot } = require('./helpers');

let s; let key;
test.before(async () => { s = await boot(); key = (await s.admin('POST', '/api/keys', { name: 'h' })).body.key; });
test.after(async () => { await s.stop(); });
const dev = { id: 'dev-h', name: 'M4s-Mac-mini.local', hostname: 'M4s-Mac-mini.local', platform: 'darwin', arch: 'arm64', app: { name: 'GT Edge Desktop', version: '4.3.72' } };
const push = (b) => s.api('POST', '/v1/ingest', { schema: 2, device: dev, ...b }, { authorization: 'Bearer ' + key });
const get = async () => (await s.admin('GET', '/api/devices')).body.devices.find((d) => d.id === 'dev-h');

test('old payloads: no inventory, no telemetry, nothing invented', async () => {
  const r = await push({}); assert.equal(r.status, 200); assert.equal(r.body.accepted.hostInventory, 0); assert.equal(r.body.accepted.telemetry, 0);
  const d = await get(); assert.equal(d.inventory, null); assert.equal(d.telemetry, null);
});

test('host_inventory and telemetry are stored, cleaned and capped; serial is encrypted at rest', async () => {
  const r = await push({ host_inventory: { make: 'Apple', model: 'Mac mini (2024)', modelId: 'Mac16,10', serial: 'C02SERIAL123', cpuModel: 'Apple M4', cpuCores: 10, memoryTotalBytes: 17179869184, os: 'macOS 15.2', arch: 'arm64', junk: 'x' },
    telemetry: { cpu: { usagePercent: 24.44 }, memory: { totalBytes: 17179869184, usedBytes: 13056700000 }, disks: [{ path: '/', totalBytes: 494384795648, usedBytes: 301000000000 }, { path: '/Volumes/X', totalBytes: 1e12, usedBytes: 1e11 }],
      temperatures: [{ label: 'CPU', celsius: 61.46 }, { label: 'GPU', celsius: 55 }, { label: 'bad', celsius: 900 }, { label: 'none' }], gpus: [{ name: 'Apple M4', usagePercent: 12 }] } });
  assert.equal(r.status, 200, r.text); assert.equal(r.body.accepted.hostInventory, 1); assert.equal(r.body.accepted.telemetry, 1);
  const d = await get();
  assert.equal(d.inventory.make, 'Apple'); assert.equal(d.inventory.serial, 'C02SERIAL123'); assert.equal(d.inventory.junk, undefined);
  assert.equal(d.telemetry.cpu.usagePercent, 24.4); assert.equal(d.telemetry.disks.length, 2); assert.deepEqual(d.telemetry.temperatures.map((t) => t.label), ['CPU', 'GPU'], 'impossible and missing readings are dropped');
  const raw = await s.sql("SELECT inventory FROM devices WHERE id = 'dev-h'"); assert.ok(!String(raw[0].inventory).includes('C02SERIAL123'), 'serial not in plain text in the database');
  const one = (await s.admin('GET', '/api/devices/dev-h')).body; assert.equal(one.inventory.model, 'Mac mini (2024)');
  // a later push without them keeps the last report; aliases work
  await push({}); assert.equal((await get()).inventory.make, 'Apple');
  await push({ hostTelemetry: { cpu: { usage: 50 } } }); assert.equal((await get()).telemetry.cpu.usagePercent, 50);
  const many = Array.from({ length: 80 }, (_, i) => ({ label: 's' + i, celsius: 40 })); await push({ telemetry: { temperatures: many } }); assert.equal((await get()).telemetry.temperatures.length, 64);
});

test('console: existing table kept, new columns added, n/a for missing values', () => {
  const html = fs.readFileSync(path.join(__dirname, '../public/index.html'), 'utf8'); const js = fs.readFileSync(path.join(__dirname, '../public/app.js'), 'utf8');
  assert.match(html, /<th>Device<\/th><th>Make \/ model<\/th><th>Serial<\/th><th>App<\/th><th>OS<\/th><th>Engines<\/th><th>CPU \/ RAM<\/th><th>Temp<\/th><th>Disk<\/th><th>Backlog<\/th><th>Errors 24h<\/th><th>Last seen<\/th><th>Key<\/th>/);
  assert.match(js, /const NA = '<span class="muted">n\/a<\/span>'/); assert.match(js, /Serial number/); assert.match(js, /Temperatures/);
});
