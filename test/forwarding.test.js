'use strict';
// Log forwarding to SIEM / log-collection tools (0.6.0, Tom Dec 5 2026 10:17 PM): Splunk HEC, Datadog, Sumo Logic, IBM QRadar
// (TLS syslog + LEEF), Elastic (_bulk, ECS), syslog (RFC 5424 over TLS) and webhook, each against a mock endpoint with a real
// TLS certificate. Covers: off by default, Test button, record type choice, conversation text excluded unless opted in (with
// redaction), security role, at-least-once delivery with ids, retry with backoff, backlog, retention guard, secrets never
// returned / logged / audited, audit entries for changes and failures, TLS required.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const { boot, sample } = require('./helpers');
const { mockHttps, mockSyslog } = require('./mock-siem');

const ENV = { OBS_FORWARDING_INTERVAL_SECONDS: '3600' };
const SECRET = 'hec-' + crypto.randomBytes(16).toString('hex');
const cookieOf = (r) => (r.headers.getSetCookie() || []).map((c) => c.split(';')[0]).find((c) => c.startsWith('gtobs_session=') && c.length > 14);
async function ingest(s, dev = 'd-1') {
  const key = (await s.admin('POST', '/api/keys', { name: 'desktop-' + dev })).body.key;
  const r = await s.api('POST', '/v1/ingest', sample(dev), { authorization: 'Bearer ' + key }); assert.equal(r.status, 200, r.text); return r.body;
}
const ndjson = (t) => t.split('\n').filter(Boolean).map((l) => JSON.parse(l));
async function auditText(s) { return JSON.stringify((await s.store.search({ type: 'admin', limit: 1000 })).records); }

test('forwarding: every destination is off by default, shown as tiles with bundled logos, nothing is sent', async () => {
  const s = await boot(ENV);
  try {
    const v = await s.admin('GET', '/api/forwarding'); assert.equal(v.status, 200, v.text);
    assert.deepEqual(v.body.destinations.map((d) => d.id), ['splunk', 'datadog', 'sumo', 'qradar', 'elastic', 'sentinel', 'secops', 'logscale', 'syslog', 'webhook']);
    assert.ok(v.body.destinations.every((d) => d.enabled === false && d.config.includeContent === false));
    for (const d of v.body.destinations) {
      assert.match(d.logo, /^\/logos\/[a-z-]+\.svg$/, 'logo is served by this server, not a third-party site');
      const r = await fetch(s.base + d.logo); assert.equal(r.status, 200, d.logo); assert.match(r.headers.get('content-type'), /image\/svg\+xml/); assert.match(await r.text(), /<svg/);
    }
    await ingest(s);
    assert.deepEqual(await s.forwarding.flushOnce({ force: true }), {});
    assert.equal((await s.sql('SELECT count(*)::int AS n FROM forward_destinations'))[0].n, 0);
  } finally { await s.stop(); }
});

test('forwarding: Splunk HEC end to end: Test button, record types, metadata only, secrets protected, audited', async () => {
  const hec = await mockHttps(() => ({ status: 200, body: { text: 'Success', code: 0 } }));
  const s = await boot(ENV);
  try {
    // TLS required: plain http is refused, and an untrusted certificate fails the test
    let r = await s.admin('POST', '/api/forwarding/splunk/test', { url: 'http://127.0.0.1:1', token: SECRET }); assert.equal(r.status, 400); assert.match(r.body.error, /https:\/\//);
    r = await s.admin('POST', '/api/forwarding/splunk/test', { url: hec.url, token: SECRET }); assert.equal(r.status, 400); assert.match(r.body.error, /certificate is not trusted/);
    assert.equal(hec.requests.length, 0);
    // the Test button with the form values (nothing saved yet)
    r = await s.admin('POST', '/api/forwarding/splunk/test', { url: hec.url, token: SECRET, caCert: hec.ca }); assert.equal(r.status, 200, r.text); assert.match(r.body.message, /Test event sent/);
    assert.equal(hec.requests.length, 1); const t = hec.requests[0];
    assert.equal(t.url, '/services/collector/event'); assert.equal(t.headers.authorization, 'Splunk ' + SECRET); assert.match(t.tlsVersion, /TLSv1\.[23]/);
    const tev = ndjson(t.body)[0]; assert.equal(tev.event.kind, 'forwarding.test'); assert.equal(tev.sourcetype, 'gtedge_em:audit'); assert.equal(tev.source, 'gt-edge-endpoint-manager');
    // turn it on (from new records only), then records arrive
    r = await s.admin('PUT', '/api/forwarding/splunk', { enabled: true, url: hec.url, token: SECRET, caCert: hec.ca, index: 'gtedge' }); assert.equal(r.status, 200, r.text);
    assert.ok(!r.text.includes(SECRET), 'secret never returned'); const d = r.body.destinations.find((x) => x.id === 'splunk');
    assert.equal(d.enabled, true); assert.equal(d.secretsSet.token, true); assert.equal(d.config.caCertSet, true); assert.equal(d.config.caCert, undefined);
    await ingest(s);
    let v = (await s.admin('GET', '/api/forwarding')).body.destinations.find((x) => x.id === 'splunk'); assert.ok(v.status.backlog > 0, 'backlog visible');
    const res = await s.forwarding.flushOnce({ force: true }); assert.ok(res.splunk.sent > 0);
    const evs = hec.requests.slice(1).flatMap((q) => ndjson(q.body)); const cats = new Set(evs.map((e) => e.event.category));
    for (const c of ['audit', 'conversation', 'event', 'api_call', 'log']) assert.ok(cats.has(c), 'default record type sent: ' + c);
    assert.ok(!cats.has('metric') && !cats.has('system'), 'metrics and system snapshots are not sent unless chosen');
    assert.ok(evs.every((e) => e.index === 'gtedge' && e.event.id && e.event.seq > 0 && /^[0-9a-f]{64}$/.test(e.event.hash)), 'every event carries its record id, seq and chain hash');
    const conv = evs.filter((e) => e.event.type === 'conversation'); assert.equal(conv.length, 2);
    assert.ok(conv.every((e) => e.event.data.contentHidden === true && !e.event.data.messages && !e.event.data.response && e.event.data.promptSha256), 'conversation text excluded by default (security-role view)');
    assert.ok(!JSON.stringify(evs).includes('Summarize the Q3 contract'));
    assert.ok(evs.some((e) => e.event.category === 'api_call' && e.event.data.url === 'http://localhost:11434/v1/chat/completions?[stripped]'));
    v = (await s.admin('GET', '/api/forwarding')).body.destinations.find((x) => x.id === 'splunk'); assert.equal(v.status.backlog, 0); assert.ok(v.status.sentTotal >= evs.length);
    // record type choice: metrics only from now on
    r = await s.admin('PUT', '/api/forwarding/splunk', { categories: ['metric'] }); assert.equal(r.status, 200, r.text);
    const before = hec.requests.length; await ingest(s, 'd-2'); await s.forwarding.flushOnce({ force: true });
    const m = hec.requests.slice(before).flatMap((q) => ndjson(q.body)); assert.ok(m.length >= 1 && m.every((e) => e.event.category === 'metric'));
    // secrets: stored encrypted, never in the API, the audit log or test results
    const row = (await s.sql("SELECT secrets FROM forward_destinations WHERE id = 'splunk'"))[0]; assert.match(row.secrets, /^enc:/); assert.ok(!row.secrets.includes(SECRET));
    const audit = await auditText(s); assert.ok(!audit.includes(SECRET), 'no credential in the audit log');
    for (const k of ['forwarding.test', 'forwarding.update']) assert.ok(audit.includes(k), 'audited: ' + k);
    assert.ok(audit.includes('credentialsChanged') && audit.includes('"categories"'));
    assert.ok(!(await s.admin('GET', '/api/forwarding')).text.includes(SECRET));
    // an empty secret field keeps the saved token
    r = await s.admin('PUT', '/api/forwarding/splunk', { index: 'other' }); assert.equal(r.status, 200); assert.equal(r.body.destinations[0].secretsSet.token, true);
  } finally { await s.stop(); await hec.close(); }
});

test('forwarding: Datadog, Sumo Logic and webhook (HMAC-signed) deliver the expected shapes', async () => {
  const dd = await mockHttps(() => ({ status: 202, body: {} })); const sumo = await mockHttps(); const hook = await mockHttps();
  const s = await boot(ENV);
  const apiKey = 'dd' + crypto.randomBytes(16).toString('hex'); const sumoUrl = `${sumo.url}/receiver/v1/http/${crypto.randomBytes(24).toString('base64url')}`; const signing = 'whsec-' + crypto.randomBytes(12).toString('hex');
  try {
    assert.equal((await s.admin('PUT', '/api/forwarding/datadog', { enabled: true, site: 'US1' })).status, 400, 'API key required');
    let r = await s.admin('PUT', '/api/forwarding/datadog', { enabled: true, site: 'custom', url: dd.url + '/api/v2/logs', apiKey, caCert: dd.ca, tags: 'env:test' }); assert.equal(r.status, 200, r.text);
    r = await s.admin('PUT', '/api/forwarding/sumo', { enabled: true, url: sumoUrl, caCert: sumo.ca, sourceCategory: 'sec/gtedge-em' }); assert.equal(r.status, 200, r.text);
    assert.ok(!r.text.includes(sumoUrl), 'the Sumo Logic address (it carries a token) is treated as a secret'); assert.equal(r.body.destinations.find((x) => x.id === 'sumo').secretsSet.url, true);
    r = await s.admin('PUT', '/api/forwarding/webhook', { enabled: true, url: hook.url + '/in', authorization: 'Bearer ' + signing + 'x', signingSecret: signing, caCert: hook.ca, categories: ['audit', 'event'] }); assert.equal(r.status, 200, r.text);
    await ingest(s); await s.forwarding.flushOnce({ force: true });
    // Datadog
    assert.ok(dd.requests.length >= 1); const q = dd.requests[0]; assert.equal(q.url, '/api/v2/logs'); assert.equal(q.headers['dd-api-key'], apiKey);
    const logs = JSON.parse(q.body); assert.ok(Array.isArray(logs) && logs.length > 3);
    assert.ok(logs.every((l) => l.ddsource === 'gt-edge-endpoint-manager' && l.service === 'gt-edge-endpoint-manager' && /env:test/.test(l.ddtags) && /category:/.test(l.ddtags) && l.gtedge_em.id && typeof l.timestamp === 'number'));
    assert.ok(logs.some((l) => l.status === 'error' && l.gtedge_em.category === 'log'));
    // Sumo Logic
    assert.ok(sumo.requests.length >= 1); assert.equal(sumo.requests[0].headers['x-sumo-category'], 'sec/gtedge-em'); assert.ok(sumoUrl.endsWith(sumo.requests[0].url));
    assert.ok(ndjson(sumo.requests[0].body).every((e) => e.id && e.seq && e.timestamp));
    // webhook: signature verifies, idempotency key = batch id, only the chosen types
    const h = hook.requests[0]; const body = JSON.parse(h.body);
    assert.equal(h.headers['x-gtedge-em-signature'], 'sha256=' + crypto.createHmac('sha256', signing).update(h.headers['x-gtedge-em-timestamp'] + '.' + h.body).digest('hex'));
    assert.equal(h.headers['idempotency-key'], body.batchId); assert.equal(h.headers.authorization, 'Bearer ' + signing + 'x');
    assert.equal(body.product, 'GT Edge Endpoint Manager'); assert.equal(body.count, body.events.length); assert.ok(body.events.every((e) => ['audit', 'event'].includes(e.category)));
    const audit = await auditText(s); for (const x of [apiKey, sumoUrl, signing]) assert.ok(!audit.includes(x), 'no credential in the audit log');
  } finally { await s.stop(); await dd.close(); await sumo.close(); await hook.close(); }
});

test('forwarding: Elastic _bulk with ECS documents; record id is the document id; 409 duplicates are fine, real rejections retry', async () => {
  let mode = 'ok';
  const es = await mockHttps((req) => {
    const lines = ndjson(req.body); const items = [];
    for (let i = 0; i < lines.length; i += 2) items.push({ create: mode === 'dup' && i === 0 ? { status: 409, error: { type: 'version_conflict_engine_exception' } } : mode === 'bad' ? { status: 400, error: { type: 'mapper_parsing_exception', reason: 'failed to parse' } } : { status: 201 } });
    return { status: 200, body: { errors: items.some((x) => x.create.status >= 300), items } };
  });
  const key = crypto.randomBytes(24).toString('base64');
  const s = await boot(ENV);
  try {
    assert.equal((await s.admin('PUT', '/api/forwarding/elastic', { enabled: true, url: es.url, apiKey: key, caCert: es.ca, index: 'Bad Index' })).status, 400);
    let r = await s.admin('PUT', '/api/forwarding/elastic', { enabled: true, url: es.url, apiKey: key, caCert: es.ca }); assert.equal(r.status, 200, r.text);
    mode = 'dup'; await ingest(s); let res = await s.forwarding.flushOnce({ force: true }); assert.ok(res.elastic.sent > 0 && !res.elastic.error, '409 conflict = already indexed');
    const q = es.requests[0]; assert.equal(q.url, '/_bulk'); assert.equal(q.headers.authorization, 'ApiKey ' + key); assert.match(q.headers['content-type'], /x-ndjson/);
    const lines = ndjson(q.body); const action = lines[0]; const doc = lines[1];
    assert.equal(action.create._index, 'logs-gtedge_em-default'); assert.equal(action.create._id, doc.gtedge_em.id);
    assert.ok(doc['@timestamp'] && doc.event.dataset.startsWith('gtedge_em.') && doc.event.sequence === doc.gtedge_em.seq && doc.service.name === 'GT Edge Endpoint Manager');
    mode = 'bad'; await ingest(s, 'd-2'); res = await s.forwarding.flushOnce({ force: true }); assert.equal(res.elastic.error, true);
    const v = (await s.admin('GET', '/api/forwarding')).body.destinations.find((x) => x.id === 'elastic'); assert.match(v.status.lastError, /mapper_parsing_exception/); assert.ok(v.status.backlog > 0);
  } finally { await s.stop(); await es.close(); }
});

test('forwarding: IBM QRadar (LEEF 2.0) and generic syslog (RFC 5424) over TLS', async () => {
  const qr = await mockSyslog(); const sl = await mockSyslog();
  const s = await boot(ENV);
  try {
    assert.equal((await s.admin('PUT', '/api/forwarding/qradar', { enabled: true, host: 'bad host', port: 6514 })).status, 400);
    let r = await s.admin('POST', '/api/forwarding/qradar/test', { host: qr.host, port: qr.port }); assert.equal(r.status, 400); assert.match(r.body.error, /not trusted/, 'syslog is TLS and verifies the certificate');
    r = await s.admin('PUT', '/api/forwarding/qradar', { enabled: true, host: qr.host, port: qr.port, caCert: qr.ca, categories: ['audit', 'event', 'conversation'] }); assert.equal(r.status, 200, r.text);
    r = await s.admin('PUT', '/api/forwarding/syslog', { enabled: true, host: sl.host, port: sl.port, caCert: sl.ca, facility: 'local4', framing: 'octet' }); assert.equal(r.status, 200, r.text);
    await ingest(s); await s.forwarding.flushOnce({ force: true }); await new Promise((x) => setTimeout(x, 200));
    const q = qr.frames('newline'); assert.ok(q.length > 3, 'QRadar received LEEF events');
    for (const l of q) assert.match(l, /^<\d+>1 \S+ \S+ gt-edge-endpoint-manager - \S+ \[gtedgeem@32473 id="[^"]+" seq="\d+" category="\w+" device="[^"]*"\] LEEF:2\.0\|GT Edge AI\|GT Edge Endpoint Manager\|[\d.]+\|[^|]+\|x09\|devTime=/);
    const convLine = q.find((l) => l.includes('cat=conversation')); assert.ok(convLine && /\tmodel=llama3\.2:3b/.test(convLine) && /\tusrName=ana@example\.com/.test(convLine) && !/prompt=|Summarize/.test(convLine));
    const k = q.find((l) => l.includes('kind=kill_switch')); assert.ok(k);
    const sys = sl.frames('octet'); assert.ok(sys.length > 3, 'syslog received octet-counted frames');
    for (const l of sys) { const m = l.match(/^<(\d+)>1 (\S+) (\S+) gt-edge-endpoint-manager - (\S+) \[gtedgeem@32473 [^\]]+\] (\{.*\})$/); assert.ok(m, l.slice(0, 120)); assert.equal(Math.floor(Number(m[1]) / 8), 20, 'facility local4'); const ev = JSON.parse(m[5]); assert.equal(ev.category, m[4]); assert.ok(ev.id && ev.seq); }
    assert.ok(sys.some((l) => l.startsWith('<163>')), 'error logs map to severity 3 (local4.err = 163)');
  } finally { await s.stop(); await qr.close(); await sl.close(); }
});

test('forwarding: reliable delivery: retry with backoff, failures audited, backlog kept, at-least-once with the same ids, retention guard', async () => {
  let fail = 2; const got = [];
  const hec = await mockHttps((req) => { if (fail > 0) { fail--; return { status: 503, body: { text: 'Server is busy', code: 9 } }; } got.push(...ndjson(req.body).map((e) => e.event.id)); return { status: 200, body: { code: 0 } }; });
  const s = await boot(ENV);
  try {
    let r = await s.admin('PUT', '/api/forwarding/splunk', { enabled: true, url: hec.url, token: SECRET, caCert: hec.ca, categories: ['audit', 'conversation', 'event', 'api_call', 'log', 'metric', 'system'] }); assert.equal(r.status, 200, r.text);
    await ingest(s);
    let res = await s.forwarding.flushOnce({ force: true }); assert.equal(res.splunk.error, true);
    let v = (await s.admin('GET', '/api/forwarding')).body.destinations[0];
    assert.ok(v.status.failingSince && v.status.failures === 1 && v.status.backlog > 0 && new Date(v.status.nextAttemptAt) > new Date()); assert.match(v.status.lastError, /503/); assert.ok(!v.status.lastError.includes(SECRET));
    // not due yet: the scheduled run waits for the backoff
    res = await s.forwarding.flushOnce(); assert.equal(res.splunk, undefined, 'backoff respected');
    res = await s.forwarding.flushOnce({ force: true }); assert.equal(res.splunk.error, true);
    v = (await s.admin('GET', '/api/forwarding')).body.destinations[0]; assert.equal(v.status.failures, 2);
    let audit = await auditText(s); assert.ok(audit.includes('forwarding.failed')); assert.ok(!audit.includes(SECRET));
    // retention cannot remove records the destination has not received yet
    await s.admin('PUT', '/api/settings', { retentionValue: 1, retentionUnit: 'days' });
    const head = Number((await s.sql('SELECT seq FROM chain_head'))[0].seq);
    const p = await s.store.purge(null, Date.now() + 400 * 864e5); assert.ok(!p.removed || p.throughSeq <= v.status.cursor, 'nothing above the cursor removed');
    assert.ok(Number((await s.sql('SELECT count(*)::int AS n FROM records WHERE seq > $1', [v.status.cursor]))[0].n) >= v.status.backlog);
    // recovery via "Send now"
    r = await s.admin('POST', '/api/forwarding/splunk/retry'); assert.equal(r.status, 200, r.text); assert.ok(r.body.sent > 0 && !r.body.error);
    v = (await s.admin('GET', '/api/forwarding')).body.destinations[0]; assert.equal(v.status.failingSince, null); assert.equal(v.status.backlog, 0); assert.ok(v.status.cursor >= head);
    audit = await auditText(s); assert.ok(audit.includes('forwarding.recovered'));
    const ids = new Set(got); assert.equal(ids.size, got.length, 'no duplicates in normal operation');
    const stored = await s.sql("SELECT id FROM records WHERE device_id = 'd-1'"); assert.ok(stored.every((x) => ids.has(x.id)), 'every record from the device was delivered');
    // crash after delivery but before the cursor moved: the batch is sent again with the same ids (at least once)
    s.forwarding.hooks.afterSend = async () => { throw new Error('simulated crash'); };
    await ingest(s, 'd-2'); await s.forwarding.flushOnce({ force: true }).catch(() => {});
    const firstTry = got.length; delete s.forwarding.hooks.afterSend;
    await s.forwarding.flushOnce({ force: true });
    const resent = got.slice(firstTry); const d2 = (await s.sql("SELECT id FROM records WHERE device_id = 'd-2'")).map((x) => x.id);
    assert.ok(d2.every((id) => got.slice(0, firstTry).includes(id) && resent.includes(id)), 'redelivered with identical ids for de-duplication');
    // skip backlog is audited
    fail = 100; await ingest(s, 'd-3'); await s.forwarding.flushOnce({ force: true });
    r = await s.admin('POST', '/api/forwarding/splunk/skip-backlog'); assert.equal(r.status, 200); assert.ok(r.body.destinations[0].status.backlog <= 1, 'only the skip entry itself (an audit record) is waiting');
    assert.ok((await auditText(s)).includes('forwarding.skip_backlog'));
  } finally { await s.stop(); await hec.close(); }
});

test('forwarding: conversation text only with explicit admin opt-in, redaction honoured; security role can view but not change', async () => {
  const hook = await mockHttps();
  const s = await boot({ ...ENV, OBS_REDACTION: 'pii' });
  try {
    const base = { enabled: true, url: hook.url, caCert: hook.ca, categories: ['conversation'] };
    let r = await s.admin('PUT', '/api/forwarding/webhook', { ...base, includeContent: true }); assert.equal(r.status, 400); assert.match(r.body.error, /confirmation/);
    r = await s.admin('PUT', '/api/forwarding/webhook', { ...base, includeContent: true, confirmContent: true }); assert.equal(r.status, 200, r.text);
    assert.ok((await auditText(s)).includes('forwarding.content_enabled'));
    await ingest(s); await s.forwarding.flushOnce({ force: true });
    const evs = hook.requests.flatMap((q) => JSON.parse(q.body).events); const t1 = evs.find((e) => e.data.id === 'c1t1');
    assert.ok(t1.data.messages.some((m) => /Summarize the Q3 contract/.test(m.content)), 'text sent after opt-in');
    assert.ok(!JSON.stringify(t1).includes('ana@example.com or') && JSON.stringify(t1.data).includes('[REDACTED:email]') && t1.data.response.includes('[REDACTED:card]'), 'redaction applied');
    // security role: status yes, credentials no, changes no
    const u = await s.admin('POST', '/api/users', { email: 'sec@example.com', role: 'security' });
    let login = await s.api('POST', '/auth/login', { email: 'sec@example.com', password: u.body.temporaryPassword }); let cookie = cookieOf(login);
    const pw = 'Security staff pass ' + crypto.randomBytes(4).toString('hex');
    assert.equal((await s.api('POST', '/auth/password', { current: u.body.temporaryPassword, password: pw }, { cookie })).status, 200);
    login = await s.api('POST', '/auth/login', { email: 'sec@example.com', password: pw }); cookie = cookieOf(login) || cookie;
    const g = await s.api('GET', '/api/forwarding', null, { cookie }); assert.equal(g.status, 200, g.text);
    assert.equal((await s.api('PUT', '/api/forwarding/webhook', { enabled: false }, { cookie })).status, 403);
    assert.equal((await s.api('POST', '/api/forwarding/webhook/test', {}, { cookie })).status, 403);
    // turning the opt-in off is audited and text stops
    r = await s.admin('PUT', '/api/forwarding/webhook', { includeContent: false }); assert.equal(r.status, 200);
    assert.ok((await auditText(s)).includes('forwarding.content_disabled'));
    const n = hook.requests.length; await ingest(s, 'd-2'); await s.forwarding.flushOnce({ force: true });
    const later = hook.requests.slice(n).flatMap((q) => JSON.parse(q.body).events).filter((e) => e.type === 'conversation');
    assert.ok(later.length && later.every((e) => e.data.contentHidden && !e.data.messages && !e.data.response));
  } finally { await s.stop(); await hook.close(); }
});

test('forwarding: OBS_FORWARDING=false switches the feature off for the whole server', async () => {
  const s = await boot({ ...ENV, OBS_FORWARDING: 'false' });
  try {
    const v = (await s.admin('GET', '/api/forwarding')).body; assert.equal(v.lockedOff, true);
    const r = await s.admin('PUT', '/api/forwarding/splunk', { enabled: true, url: 'https://splunk.example.com:8088', token: SECRET }); assert.equal(r.status, 400); assert.match(r.body.error, /switched off/);
    assert.equal((await s.admin('PUT', '/api/forwarding/nope', {})).status, 404);
  } finally { await s.stop(); }
});

test('forwarding: a destination that echoes the credential back never gets it into logs, status or the audit log', async () => {
  const hec = await mockHttps((req) => ({ status: 403, body: { text: 'Invalid token ' + String(req.headers.authorization).slice(7), code: 4 } }));
  const lines = []; const orig = console.log; console.log = (...a) => { lines.push(a.join(' ')); };
  let s;
  try {
    s = await boot({ ...ENV, OBS_LOG_LEVEL: 'debug' }, { quiet: false });
    const r = await s.admin('PUT', '/api/forwarding/splunk', { enabled: true, url: hec.url, token: SECRET, caCert: hec.ca }); assert.equal(r.status, 200, r.text);
    const t = await s.admin('POST', '/api/forwarding/splunk/test', {}); assert.equal(t.status, 400); assert.match(t.body.error, /403/); assert.ok(!t.text.includes(SECRET));
    await ingest(s); await s.forwarding.flushOnce({ force: true });
    const v = (await s.admin('GET', '/api/forwarding')).text; assert.match(v, /Invalid token \[credential\]/); assert.ok(!v.includes(SECRET));
    assert.ok(lines.some((l) => /log forwarding to splunk failed/.test(l)), 'failure is logged');
    assert.ok(!lines.join('\n').includes(SECRET), 'credential never in the server log');
    assert.ok(!(await auditText(s)).includes(SECRET));
  } finally { console.log = orig; if (s) await s.stop(); await hec.close(); }
});
