'use strict';
// 0.6.6: a Desktop queue of up to 1,000,000 items, flushed in batches of 2,000 after a long time offline.
const test = require('node:test');
const assert = require('node:assert/strict');
const { boot } = require('./helpers');
const dev = { id: 'dev-bl', name: 'Lab', hostname: 'lab', platform: 'linux', arch: 'x64', app: { name: 'GT Edge Desktop', version: '4.3.72' } };
const batch = (n, size = 2000) => ({ schema: 2, sentAt: new Date().toISOString(), device: dev, logs: Array.from({ length: size }, (_, i) => ({ id: `b${n}-${i}`, ts: new Date(Date.now() - (n * size + i) * 1000).toISOString(), level: 'info', source: 'engine', message: `backlog item ${n}/${i} ` + 'x'.repeat(120) })) });

test('a backlog is accepted batch after batch, a resent batch adds nothing, and throughput is measured', async () => {
  const s = await boot({ OBS_RATE_LIMIT_PER_MIN: '1000' }); const key = (await s.admin('POST', '/api/keys', { name: 'bl' })).body.key; const h = { authorization: 'Bearer ' + key };
  try {
    const t0 = Date.now(); let stored = 0; const N = 12;
    for (let n = 0; n < N; n++) { const r = await s.api('POST', '/v1/ingest', batch(n), h); assert.equal(r.status, 200, JSON.stringify(r.body).slice(0, 300)); stored += r.body.stored; }
    const ms = Date.now() - t0; assert.equal(stored, N * 2000);
    const dup = await s.api('POST', '/v1/ingest', batch(3), h); assert.equal(dup.status, 200); assert.equal(dup.body.stored, 0); assert.equal(dup.body.duplicates, 2000);
    console.log(`# ${N * 2000} items in ${ms} ms: ${Math.round((N * 2000) / (ms / 1000))} items/s, so 1,000,000 items take about ${Math.round(1e6 / ((N * 2000) / (ms / 1000)) / 60)} min`);
    const v = await s.admin('GET', '/api/verify'); assert.equal(v.body.ok, true, 'the hash chain is intact after the backlog');
  } finally { await s.stop(); }
});

test('429 carries Retry-After for the rate limit and for a busy server; 413 for an oversized batch', async () => {
  const s = await boot({ OBS_RATE_LIMIT_PER_MIN: '3', OBS_MAX_INGEST_INFLIGHT: '1', OBS_MAX_BATCH_ITEMS: '2500' }); const key = (await s.admin('POST', '/api/keys', { name: 'bl2' })).body.key; const h = { authorization: 'Bearer ' + key };
  try {
    const big = await s.api('POST', '/v1/ingest', batch(0, 2600), h); assert.equal(big.status, 413);
    const rs = await Promise.all([1, 2].map((n) => s.api('POST', '/v1/ingest', batch(n + 10), h)));
    assert.ok(rs.some((r) => r.status === 429), 'one of two parallel batches is told to come back');
    const busy = rs.find((r) => r.status === 429); assert.ok(Number(busy.headers.get('retry-after')) >= 1); assert.ok(busy.body.retryAfterSeconds >= 1);
    for (let i = 0; i < 4; i++) await s.api('POST', '/v1/ingest', { schema: 2, device: dev }, h);
    const lim = await s.api('POST', '/v1/ingest', { schema: 2, device: dev }, h); assert.equal(lim.status, 429); assert.ok(Number(lim.headers.get('retry-after')) >= 1 && Number(lim.headers.get('retry-after')) <= 60);
  } finally { await s.stop(); }
});

test('host backlog report: latest kept per host, growing means no ETA, heartbeat push works, old payloads unaffected', async () => {
  const s = await boot(); const key = (await s.admin('POST', '/api/keys', { name: 'bl3' })).body.key; const h = { authorization: 'Bearer ' + key };
  try {
    const old = await s.api('POST', '/v1/ingest', { schema: 2, device: dev }, h); assert.equal(old.status, 200);
    let d = (await s.admin('GET', '/api/devices')).body.devices[0]; assert.equal(d.backlog, null, 'nothing reported, nothing shown');
    const hb = await s.api('POST', '/v1/ingest', { schema: 2, device: { ...dev, backlog: { count: 412000, drainRateEps: 180.5, etaSeconds: 2280, growing: false } } }, h); assert.equal(hb.status, 200);
    d = (await s.admin('GET', '/api/devices')).body.devices[0]; assert.equal(d.backlog.count, 412000); assert.equal(d.backlog.etaSeconds, 2280); assert.equal(d.backlog.drainRateEps, 180.5); assert.equal(d.backlog.growing, false);
    await s.api('POST', '/v1/ingest', { schema: 2, device: { ...dev, backlog: { backlog_count: 500000, drain_rate_eps: 0, backlog_eta_seconds: 99, growing: true } } }, h);
    d = (await s.admin('GET', '/api/devices')).body.devices[0]; assert.equal(d.backlog.count, 500000); assert.equal(d.backlog.growing, true); assert.equal(d.backlog.etaSeconds, null, 'growing: no ETA');
    await s.api('POST', '/v1/ingest', { schema: 2, device: dev }, h);
    d = (await s.admin('GET', '/api/devices')).body.devices[0]; assert.equal(d.backlog.count, 500000, 'a push without backlog keeps the last report');
    await s.api('POST', '/v1/ingest', { schema: 2, device: { ...dev, backlog: { count: 0 } } }, h);
    d = (await s.admin('GET', '/api/devices')).body.devices[0]; assert.equal(d.backlog.count, 0); assert.equal(d.backlog.etaSeconds, null);
    await s.api('POST', '/v1/ingest', { schema: 2, device: { ...dev, backlog: { count: 'abc' } } }, h);
    d = (await s.admin('GET', '/api/devices')).body.devices[0]; assert.equal(d.backlog.count, 0, 'a junk value is ignored, not stored');
  } finally { await s.stop(); }
});
