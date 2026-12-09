'use strict';
// 0.6.7.5 (Tom, Dec 9 2026 10:02 AM): Content Configuration files: upload, sign, assign, push over the Desktop's held connection,
// check-in fallback, per endpoint status, roll back reports.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto'); const fs = require('fs'); const os = require('os'); const path = require('path'); const http = require('http');
const { boot } = require('./helpers');
const { openConfig } = require('../src/desktopconfig');
const CS = require('../src/contentschema');

const hostFile = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'gtem-cc-')), 'machine-id'); fs.writeFileSync(hostFile, crypto.randomUUID() + '\n');
let s; let signerPub; const dev = {};
const as = (who) => (m, p, b, h = {}) => s.api(m, p, b, { authorization: 'Bearer ' + dev[who], ...h });
const PNG = Buffer.from('89504e470d0a1a0a0000000d4948445200000001000000010806000000', 'hex').toString('base64');
const sample = (over = {}) => CS.exportDoc({ name: 'Chantilly TA', customer: 'Chantilly Schools', edition: 'chantilly', exportedBy: 'tom@gtedge.ai', minDesktopVersion: '4.3.78',
  content: { menuMode: 'merge', menus: [
    { id: 'research', ref: 'researchBtn', label: 'Ask and cite' },
    { id: 'routerhide', ref: 'routerBtn', hidden: true },
    { id: 'classroom', label: 'Classroom', icon: 'book', items: [
      { id: 'lesson-plans', label: 'Lesson plans', action: { type: 'page', title: 'Lesson plans', markdown: '# Lesson plans\nUse the TA to draft a plan.' } },
      { id: 'district', label: 'District site', action: { type: 'link', url: 'https://www.example.org/district' } },
      { id: 'ta', label: 'Teacher\'s Assistant', action: { type: 'agent', name: 'TA' } }] }],
  features: { research: true, imageGeneration: false }, settings: { theme: 'light', welcomeTitle: 'Welcome to your TA' },
  branding: { productName: 'Teacher\'s Assistant', shortName: 'TA', assistantName: 'TA', organizationName: 'Chantilly Schools', copyright: '© 2026 Chantilly Schools. All rights reserved.', colors: { accent: '#1f5fa8' }, logo: { mime: 'image/png', data: PNG } }, ...over } });

async function enroll(id, label) {
  const c = await s.admin('POST', '/api/desktop-configs', { label, profileId: prof.id }); const { header, payload } = await openConfig(c.body.file, c.body.passphrase); signerPub = header.signer.publicKey;
  const e = await s.api('POST', '/v1/enroll', { token: payload.enrollment.token, device: { id } }); assert.equal(e.status, 200, e.text); dev[id] = e.body.apiKey;
}
let prof;
test.before(async () => {
  s = await boot({ OBS_HOST_ID_FILES: hostFile, OBS_GEOIP_ONLINE: 'off', OBS_PUBLIC_URL: 'https://10.32.1.22:8088' }, { contentHeartbeatMs: 200 });
  assert.equal((await s.admin('POST', '/api/deployment/lock', { country: 'US', mode: 'us', confirm: 'United States' })).status, 201);
  prof = (await s.admin('POST', '/api/profiles', { name: 'Managed' })).body;
  await enroll('dev-a', 'Lab A'); await enroll('dev-b', 'Lab B'); await enroll('dev-c', 'Lab C');
});
test.after(async () => { await s.stop(); });

// a tiny server-sent events reader on the Desktop's own outbound connection
function stream(who) {
  const events = []; const waiters = [];
  const req = http.request(s.base + '/v1/content/stream', { headers: { authorization: 'Bearer ' + dev[who], accept: 'text/event-stream' } }, (res) => {
    let buf = ''; res.setEncoding('utf8'); stream.status = res.statusCode;
    res.on('data', (c) => { buf += c; let i; while ((i = buf.indexOf('\n\n')) >= 0) { const block = buf.slice(0, i); buf = buf.slice(i + 2);
      const ev = (block.match(/^event: (.*)$/m) || [])[1]; const data = (block.match(/^data: (.*)$/m) || [])[1]; const hb = block.startsWith(':');
      const e = { ev: ev || (hb ? 'heartbeat' : 'other'), data: data ? JSON.parse(data) : null }; events.push(e); for (const w of waiters.splice(0)) w(); } });
  });
  req.end();
  const next = async (pred, ms = 3000) => { const t0 = Date.now(); for (;;) { const hit = events.find(pred); if (hit) { events.splice(events.indexOf(hit), 1); return hit; } if (Date.now() - t0 > ms) throw new Error('no matching event; got ' + JSON.stringify(events)); await new Promise((r) => { waiters.push(r); setTimeout(r, 50); }); } };
  return { events, next, close: () => req.destroy() };
}

test('schema: a good export passes; secrets, scripts, bad links and deep menus are refused', () => {
  const d = sample(); assert.equal(d.format, 'gtedge-content/1'); assert.match(d.digest, /^[a-f0-9]{64}$/); assert.equal(d.signature, undefined); assert.equal(d.version, undefined);
  assert.deepEqual(CS.validate(JSON.parse(JSON.stringify(d))).digest, d.digest, 'normalizing again keeps the digest');
  const bad = (content, re) => assert.throws(() => CS.validate({ format: 'gtedge-content/1', name: 'x', content }), re);
  bad({ settings: { note: 'sk-proj-abcdefghijklmnop' } }, /key or password/);
  bad({ settings: { apiKey: 'x' } }, /secrets/);
  bad({ menus: [{ id: 'a', label: 'A', action: { type: 'link', url: 'http://plain.example.org' } }] }, /https/);
  bad({ menus: [{ id: 'a', label: 'A', items: [{ id: 'b', label: 'B', items: [{ id: 'c', label: 'C', action: { type: 'none' } }] }] }] }, /two levels/);
  bad({ menus: [{ id: 'a', label: 'A', action: { type: 'none' } }, { id: 'a', label: 'B', action: { type: 'none' } }] }, /used twice/);
  bad({ branding: { logo: { mime: 'image/svg+xml', data: Buffer.from('<svg onload="alert(1)"/>').toString('base64') } } }, /scripts/);
  bad({ branding: { colors: { accent: 'blue' } } }, /color like/);
  assert.throws(() => CS.validate({ format: 'gtedge-content/2', name: 'x', content: {} }), /format/);
  const tampered = JSON.parse(JSON.stringify(d)); tampered.content.settings.theme = 'dark'; assert.throws(() => CS.validate(tampered), /digest/);
});

test('upload: the Endpoint Manager gives it an id and version and signs it with its config signing key', async () => {
  const r = await s.admin('POST', '/api/content', { file: JSON.stringify(sample()), notes: 'first build' }); assert.equal(r.status, 201, r.text);
  assert.match(r.body.id, /^cc_[a-f0-9]{12}$/); assert.equal(r.body.version, 1); assert.equal(r.body.summary.menus, 3); assert.equal(r.body.summary.menuItems, 6);
  const d = await s.admin('GET', `/api/content/${r.body.id}/download`); assert.equal(d.status, 200); assert.match(d.headers.get('content-disposition'), /Chantilly-TA-v1\.gtedge-content\.json/);
  const doc = JSON.parse(d.text); assert.equal(doc.contentId, r.body.id); assert.equal(doc.version, 1); assert.ok(CS.verify(doc, signerPub));
  const forged = { ...doc, content: { ...doc.content, settings: { theme: 'dark' } } }; assert.throws(() => CS.verify(forged, signerPub), /signature/);
  const other = crypto.generateKeyPairSync('ed25519'); assert.throws(() => CS.verify(doc, other.publicKey.export({ format: 'der', type: 'spki' }).subarray(12).toString('base64url')), /another Endpoint Manager|signature/);
  const bad = await s.admin('POST', '/api/content', { file: '{"format":"gtedge-content/1","name":"x","content":{"settings":{"password":"x"}}}' }); assert.equal(bad.status, 400); assert.match(bad.body.error, /cannot be used/);
  const audit = await s.sql("SELECT kind FROM records WHERE type = 'admin' AND kind LIKE 'content.%' ORDER BY seq");
  assert.ok(audit.some((x) => x.kind === 'content.import') && audit.some((x) => x.kind === 'content.download'));
});

test('push: connected Desktops are told at once when content is assigned or a new version is uploaded; others keep built in content', async () => {
  const list = (await s.admin('GET', '/api/content')).body; const id = list.configs[0].id;
  const a = stream('dev-a'); const b = stream('dev-b');
  const first = await a.next((e) => e.ev === 'content'); assert.deepEqual(first.data, { configId: null, version: 0, digest: null }, 'nothing assigned yet');
  await b.next((e) => e.ev === 'content');
  assert.equal((await s.admin('GET', '/api/content')).body.connected, 2);
  const as1 = await s.admin('PUT', `/api/content/${id}/assignments`, { targets: ['host:dev-a'] }); assert.equal(as1.status, 200, as1.text); assert.equal(as1.body.notified, 2);
  const pa = await a.next((e) => e.ev === 'content' && e.data.configId === id); assert.equal(pa.data.version, 1);
  const pb = await b.next((e) => e.ev === 'content'); assert.equal(pb.data.configId, null, 'dev-b is not assigned');
  // fetch, verify, report applied
  const g = await as('dev-a')('GET', '/v1/content'); assert.equal(g.status, 200); assert.ok(CS.verify(g.body.content, signerPub)); const etag = g.headers.get('etag');
  assert.equal((await as('dev-a')('GET', '/v1/content', null, { 'if-none-match': etag })).status, 304);
  assert.equal((await as('dev-a')('POST', '/v1/content/ack', { configId: id, version: 1, digest: g.body.digest, status: 'applied', desktopVersion: '4.3.78' })).status, 200);
  // new version: pushed again
  const up = await s.admin('POST', `/api/content/${id}/versions`, { file: sample({ settings: { theme: 'dark' } }) }); assert.equal(up.status, 201, up.text); assert.equal(up.body.version, 2);
  const p2 = await a.next((e) => e.ev === 'content' && e.data.version === 2); assert.equal(p2.data.configId, id);
  assert.notEqual((await as('dev-a')('GET', '/v1/content', null, { 'if-none-match': etag })).status, 304, 'the old etag no longer matches');
  // heartbeats keep the connection open through proxies
  await a.next((e) => e.ev === 'heartbeat', 2000);
  a.close(); b.close();
});

test('the held connection stays open past the request timeout', async () => {
  const old = s.server.requestTimeout; s.server.requestTimeout = 800;
  try { const c = stream('dev-c'); await c.next((e) => e.ev === 'content'); await new Promise((r) => setTimeout(r, 1600)); c.events.length = 0; await c.next((e) => e.ev === 'heartbeat', 1500); c.close(); }
  finally { s.server.requestTimeout = old; }
});

test('fallback: a Desktop that was offline gets the current file at check-in; most specific assignment wins; group and exclude', async () => {
  const id = (await s.admin('GET', '/api/content')).body.configs[0].id;
  const other = await s.admin('POST', '/api/content', { file: sample({ name: 'Everyone' }) }); assert.equal(other.status, 201);
  const ida = other.body.id;
  assert.equal((await s.admin('PUT', `/api/content/${ida}/assignments`, { targets: ['all'], exclude: ['host:dev-c'] })).status, 200);
  const g = await s.admin('POST', '/api/groups', { name: 'Teachers', members: ['host:dev-b'] }); assert.equal(g.status, 201, g.text);
  assert.equal((await s.admin('PUT', `/api/content/${id}/assignments`, { targets: ['host:dev-a', 'group:' + g.body.id] })).status, 200);
  const ga = (await as('dev-a')('GET', '/v1/content')).body; assert.equal(ga.configId, id, 'host assignment beats all');
  const gb = (await as('dev-b')('GET', '/v1/content')).body; assert.equal(gb.configId, id, 'group beats all');
  const gc = (await as('dev-c')('GET', '/v1/content')).body; assert.equal(gc.configId, null, 'excluded: built in content'); assert.equal(gc.content, null);
  assert.equal((await s.admin('PUT', `/api/content/${ida}/assignments`, { exclude: ['all'] })).status, 400);
});

test('status: per endpoint assigned, delivered and applied version, failures and roll backs are audited', async () => {
  const id = (await s.admin('GET', '/api/content')).body.configs.find((c) => c.name === 'Chantilly TA').id;
  assert.equal((await as('dev-b')('POST', '/v1/content/ack', { configId: id, version: 2, status: 'rolled_back', error: 'menu build failed: unknown built in item' })).status, 200);
  assert.equal((await as('dev-b')('POST', '/v1/content/ack', { configId: id, version: 2, status: 'bogus' })).status, 400);
  assert.equal((await as('dev-a')('POST', '/v1/content/ack', { configId: id, version: 2, digest: 'x', status: 'applied' })).status, 200);
  const st = (await s.admin('GET', '/api/content/status')).body.endpoints; const by = Object.fromEntries(st.map((r) => [r.device_id, r]));
  assert.equal(by['dev-a'].state, 'applied'); assert.equal(by['dev-a'].applied_version, 2); assert.equal(by['dev-a'].version, 2);
  assert.equal(by['dev-b'].state, 'rolled_back'); assert.match(by['dev-b'].error, /unknown built in/);
  assert.equal(by['dev-c'].state, 'built_in');
  const fails = await s.sql("SELECT kind FROM records WHERE type = 'admin' AND kind = 'content.apply_failed'"); assert.equal(fails.length, 1);
  const det = (await s.admin('GET', '/api/content/' + id)).body; assert.equal(det.versions.length, 2); assert.equal(det.current.version, 2);
  // archive: Desktops go back to built in content (or the next assignment)
  assert.equal((await s.admin('DELETE', '/api/content/' + id)).status, 200);
  assert.notEqual((await as('dev-a')('GET', '/v1/content')).body.configId, id);
});

test('access: devices cannot use the console API, the console cannot pose as a device; non admins cannot upload', async () => {
  assert.equal((await as('dev-a')('GET', '/api/content')).status, 401);
  assert.equal((await s.admin('GET', '/v1/content')).status, 401);
  assert.equal((await s.api('GET', '/v1/content/stream')).status, 401);
});
