'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { boot, sample } = require('./helpers');

let s; let key;
test.before(async () => { s = await boot(); key = (await s.admin('POST', '/api/keys', { name: 'k' })).body.key; });
test.after(async () => { await s.stop(); });

test('settings validate and are audited', async () => {
  assert.equal((await s.admin('PUT', '/api/settings', { retentionDays: 0 })).status, 400);
  const r = await s.admin('PUT', '/api/settings', { retentionDays: 90 });
  assert.equal(r.body.retentionDays, 90);
  assert.ok((await s.admin('GET', '/api/audit')).body.records.some((x) => x.kind === 'settings.update'));
});

test('retention removes the oldest block, keeps an anchor, chain still verifies', async () => {
  await s.api('POST', '/v1/ingest', sample('d1'), { authorization: 'Bearer ' + key });
  const before = Number((await s.sql('SELECT count(*) AS n FROM records'))[0].n);
  // purge "100 days from now": everything is older than 90 days then
  const r = await s.store.purge({ subject: 'test' }, Date.now() + 100 * 864e5);
  assert.equal(r.removed, before);
  const anchors = await s.sql('SELECT * FROM chain_anchors');
  assert.equal(anchors.length, 1);
  await s.api('POST', '/v1/ingest', sample('d1', { logs: [{ id: 'new1', message: 'after purge' }], events: [], metrics: [], system: null }), { authorization: 'Bearer ' + key });
  const v = await s.admin('GET', '/api/verify');
  assert.equal(v.body.ok, true, JSON.stringify(v.body));
  assert.equal(v.body.anchor.seq, anchors[0].seq);
  assert.ok((await s.admin('GET', '/api/audit')).body.records.some((x) => x.kind === 'retention.purge'));
});

test('legal hold pauses retention', async () => {
  await s.admin('PUT', '/api/settings', { legalHold: true });
  const r = await s.store.purge(null, Date.now() + 1000 * 864e5);
  assert.equal(r.removed, 0); assert.match(r.skipped, /legal hold/);
  await s.admin('PUT', '/api/settings', { legalHold: false });
});

test('anchors cannot be edited', async () => {
  await assert.rejects(s.sql('DELETE FROM chain_anchors'), /append-only/);
});
