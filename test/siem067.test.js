'use strict';
// 0.6.7 (Tom, Dec 8 12:52 AM): SIEM connectors page with the same connectors as GT Edge Desktop. Microsoft Sentinel,
// Google SecOps and CrowdStrike Falcon LogScale send the Desktop's payload shapes; tokens are fetched with OAuth and never stored.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto'); const fs = require('fs'); const path = require('path');
const { boot, sample } = require('./helpers');
const { mockHttps } = require('./mock-siem');

const ENV = { OBS_FORWARDING_INTERVAL_SECONDS: '3600' };
let nDev = 0; async function ingest(s) { const dev = 'd-' + (++nDev); const key = (await s.admin('POST', '/api/keys', { name: 'd' })).body.key; const r = await s.api('POST', '/v1/ingest', sample(dev), { authorization: 'Bearer ' + key }); assert.equal(r.status, 200, r.text); }
const auditText = async (s) => JSON.stringify((await s.store.search({ type: 'admin', limit: 1000 })).records);

test('the connector list matches GT Edge Desktop (same ids, bundled logos from the Desktop)', () => {
  const desk = '/workspace/gtedge/desktop-4369/src/lib/forwarders.js';
  const { IDS } = require('../src/forwarding');
  if (fs.existsSync(desk)) { const m = fs.readFileSync(desk, 'utf8').match(/const NAMES = (\[[^\]]+\])/); assert.deepEqual(IDS, JSON.parse(m[1].replace(/'/g, '"'))); }
  else assert.deepEqual(IDS, ['splunk', 'datadog', 'sumo', 'qradar', 'elastic', 'sentinel', 'secops', 'logscale', 'syslog', 'webhook']);
  for (const f of ['microsoft-sentinel.svg', 'google-secops.svg', 'crowdstrike-logscale.svg']) assert.match(fs.readFileSync(path.join(__dirname, '../public/logos', f), 'utf8'), /<svg/);
  const html = fs.readFileSync(path.join(__dirname, '../public/index.html'), 'utf8'); assert.match(html, /data-tab="siem">SIEM connectors</);
});

test('Sentinel, SecOps and LogScale: validation, test button, delivery shapes, OAuth tokens cached, secrets masked and kept out of the audit log', async () => {
  const sentinelSecret = 'ent~' + crypto.randomBytes(16).toString('hex'); const lsToken = 'ls-' + crypto.randomBytes(16).toString('hex');
  const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }); const pem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const login = await mockHttps((req) => (req.url.includes('token') ? { status: 200, body: { access_token: 'at-' + (req.body.includes('jwt-bearer') ? 'google' : 'entra'), expires_in: 3600 } } : { status: 404 }));
  const dce = await mockHttps(() => ({ status: 204, body: '' })); const sec = await mockHttps(); const ls = await mockHttps();
  const sa = JSON.stringify({ type: 'service_account', client_email: 'gtedge@proj.iam.gserviceaccount.com', private_key: pem, token_uri: login.url + '/token' });
  const s = await boot(ENV); s.forwarding.hooks.tokenUrl = (id) => (id === 'sentinel' ? login.url + '/entra/token' : null);
  const tenant = crypto.randomUUID(); const clientId = crypto.randomUUID(); const dcr = 'dcr-' + crypto.randomBytes(16).toString('hex');
  try {
    let r = await s.admin('PUT', '/api/forwarding/sentinel', { enabled: true, url: dce.url, tenant, clientId, dcr: 'bad', clientSecret: sentinelSecret, caCert: dce.ca }); assert.equal(r.status, 400); assert.match(r.body.error, /DCR immutable ID/);
    r = await s.admin('POST', '/api/forwarding/sentinel/test', { url: dce.url, tenant, clientId, dcr, clientSecret: sentinelSecret, caCert: dce.ca }); assert.equal(r.status, 200, r.text);
    r = await s.admin('PUT', '/api/forwarding/sentinel', { enabled: true, url: dce.url, tenant, clientId, dcr, clientSecret: sentinelSecret, caCert: dce.ca }); assert.equal(r.status, 200, r.text);
    assert.equal((await s.admin('PUT', '/api/forwarding/secops', { enabled: true, url: sec.url, customerId: crypto.randomUUID(), logType: 'GT_EDGE_EM', serviceAccount: '{"nope":1}', caCert: sec.ca })).status, 400);
    r = await s.admin('PUT', '/api/forwarding/secops', { enabled: true, url: sec.url, customerId: crypto.randomUUID(), logType: 'GT_EDGE_EM', serviceAccount: sa, caCert: sec.ca }); assert.equal(r.status, 200, r.text);
    assert.equal((await s.admin('PUT', '/api/forwarding/logscale', { enabled: true, url: ls.url })).status, 400, 'token required');
    r = await s.admin('PUT', '/api/forwarding/logscale', { enabled: true, url: ls.url, token: lsToken, caCert: ls.ca, categories: ['audit', 'event', 'conversation'] }); assert.equal(r.status, 200, r.text);
    for (const x of [sentinelSecret, lsToken, 'BEGIN PRIVATE KEY']) assert.ok(!r.text.includes(x), 'credentials never returned');
    assert.deepEqual(r.body.destinations.find((d) => d.id === 'secops').secretsSet, { serviceAccount: true });
    await ingest(s); await s.forwarding.flushOnce({ force: true });
    // Sentinel: Logs Ingestion API with the Desktop's columns
    const sq = dce.requests.filter((q) => q.url.includes('/dataCollectionRules/')).pop(); assert.ok(sq);
    assert.equal(sq.url, `/dataCollectionRules/${dcr}/streams/Custom-GTEdgeEM_CL?api-version=2023-01-01`); assert.equal(sq.headers.authorization, 'Bearer at-entra');
    const rows = JSON.parse(sq.body); assert.ok(rows.length > 2);
    for (const k of ['TimeGenerated', 'Computer', 'Log', 'Product', 'Version', 'Model', 'Engine', 'Host', 'Status', 'DurationMs', 'TotalTokens', 'Ok', 'Event']) assert.ok(k in rows[0], k);
    assert.equal(login.requests.filter((q) => q.url === '/entra/token').length, 1, 'the Entra token is cached between test and delivery');
    assert.match(login.requests.find((q) => q.url === '/entra/token').body, /grant_type=client_credentials/);
    // SecOps
    const g = sec.requests.pop(); assert.equal(g.url, '/v2/unstructuredlogentries:batchCreate'); assert.equal(g.headers.authorization, 'Bearer at-google');
    const gb = JSON.parse(g.body); assert.equal(gb.log_type, 'GT_EDGE_EM'); assert.ok(gb.entries.every((e) => JSON.parse(e.log_text).id && Number.isInteger(e.ts_epoch_microseconds)));
    const jwt = new URLSearchParams(login.requests.find((q) => q.url === '/token').body).get('assertion'); const claims = JSON.parse(Buffer.from(jwt.split('.')[1], 'base64url'));
    assert.equal(claims.scope, 'https://www.googleapis.com/auth/malachite-ingestion'); assert.equal(claims.iss, 'gtedge@proj.iam.gserviceaccount.com');
    // LogScale
    const l = ls.requests.pop(); assert.equal(l.url, '/api/v1/ingest/hec'); assert.equal(l.headers.authorization, 'Bearer ' + lsToken);
    const lines = l.body.split('\n').filter(Boolean).map((x) => JSON.parse(x)); assert.ok(lines.every((x) => x.source === 'gt-edge-endpoint-manager' && x.fields.product === 'GT Edge Endpoint Manager' && x.event.id && x.sourcetype.startsWith('gtedge_em:')));
    // status and audit
    const v = (await s.admin('GET', '/api/forwarding')).body.destinations;
    for (const id of ['sentinel', 'secops', 'logscale']) { const d = v.find((x) => x.id === id); assert.ok(d.status.sentTotal > 0, id); assert.ok(d.status.lastSuccessAt, id); }
    const audit = await auditText(s); for (const x of [sentinelSecret, lsToken, 'PRIVATE KEY', 'at-entra']) assert.ok(!audit.includes(x));
    assert.match(audit, /Log forwarding to Microsoft Sentinel turned on/); assert.match(audit, /Log forwarding test to Microsoft Sentinel passed/);
    // a failing token endpoint is reported with backoff, without the secret
    await s.admin('PUT', '/api/forwarding/sentinel', { clientSecret: sentinelSecret + 'x' }); s.forwarding.hooks.tokenUrl = () => login.url + '/nope';
    await ingest(s); await s.forwarding.flushOnce({ force: true });
    const st = (await s.admin('GET', '/api/forwarding')).body.destinations.find((x) => x.id === 'sentinel').status; assert.ok(st.failingSince); assert.match(st.lastError, /Entra sign-in failed/); assert.ok(!st.lastError.includes(sentinelSecret));
  } finally { await s.stop(); for (const m of [login, dce, sec, ls]) await m.close(); }
});
