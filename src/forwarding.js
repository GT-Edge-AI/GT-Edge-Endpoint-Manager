'use strict';
// Forwarding of the audit trail to SIEM and log-collection tools: Splunk (HTTP Event Collector), Datadog Logs, Sumo Logic
// (HTTP source), IBM QRadar (syslog over TLS with LEEF 2.0), Elastic (_bulk, ECS), generic syslog (RFC 5424 over TLS,
// RFC 5425 framing) and a generic HTTPS webhook (HMAC-signed JSON).
// 0.6.7 (Tom, Dec 8 12:52 AM): the same connectors as GT Edge Desktop, so Microsoft Sentinel (Logs Ingestion API, DCR),
// Google SecOps (Chronicle ingestion API, unstructured log entries) and CrowdStrike Falcon LogScale (HEC ingest) were added
// with the Desktop's field names and payload shapes (gt-ai-os-desktop src/lib/forwarders.js).
//
// Rules (Tom, Dec 5 2026 10:17 PM):
//  - configured entirely in the web console, with a Test button per destination; every destination is off by default;
//  - the administrator chooses which record types are sent; conversation text (prompts and responses) is excluded unless
//    an administrator explicitly opts in for that destination, and the server's redaction is applied to it;
//  - without that opt-in a destination receives exactly what the security role sees (metadata, model, tokens, fingerprints);
//  - reliable delivery: records are read from the hash-chained store in seq order, each destination keeps its own cursor that
//    advances only after the destination accepted a batch (at least once; every event carries its record id and seq for
//    de-duplication), failed batches are retried with exponential backoff, and the backlog is shown in the console;
//  - credentials are encrypted with the server master key, never returned by the API, never logged and never written to the
//    audit log; changes, tests and delivery failures are written to the audit log;
//  - TLS only: https:// addresses and syslog over TLS, certificates always verified (an extra CA may be added for private CAs).
const https = require('https');
const tls = require('tls');
const os = require('os');
const crypto = require('crypto');
const { PRODUCT, PRODUCT_ID } = require('./product');
const { httpErr } = require('./store');
const pkg = require('../package.json');

const IDS = ['splunk', 'datadog', 'sumo', 'qradar', 'elastic', 'sentinel', 'secops', 'logscale', 'syslog', 'webhook'];
const TITLES = { splunk: 'Splunk', datadog: 'Datadog', sumo: 'Sumo Logic', qradar: 'IBM QRadar', elastic: 'Elastic', sentinel: 'Microsoft Sentinel', secops: 'Google SecOps', logscale: 'CrowdStrike Falcon LogScale', syslog: 'Syslog (RFC 5424, TLS)', webhook: 'Webhook (HTTPS)' };
const LOGOS = { splunk: '/logos/splunk.svg', datadog: '/logos/datadog.svg', sumo: '/logos/sumologic.svg', qradar: '/logos/ibm-qradar.svg', elastic: '/logos/elastic.svg', sentinel: '/logos/microsoft-sentinel.svg', secops: '/logos/google-secops.svg', logscale: '/logos/crowdstrike-logscale.svg', syslog: '/logos/syslog.svg', webhook: '/logos/webhook.svg' };
const SECRET_FIELDS = { splunk: ['token'], datadog: ['apiKey'], sumo: ['url'], qradar: [], elastic: ['apiKey'], sentinel: ['clientSecret'], secops: ['serviceAccount'], logscale: ['token'], syslog: [], webhook: ['authorization', 'signingSecret'] };
// Same clouds and scope as the Desktop (forwarders.js AZURE_CLOUDS, SECOPS_SCOPE)
const AZURE_CLOUDS = { public: { login: 'https://login.microsoftonline.com', scope: 'https://monitor.azure.com//.default' }, usgov: { login: 'https://login.microsoftonline.us', scope: 'https://monitor.azure.us//.default' } };
const SECOPS_SCOPE = 'https://www.googleapis.com/auth/malachite-ingestion';
const UUIDISH = /^[0-9a-fA-F-]{8,64}$/;
const b64url = (b) => Buffer.from(b).toString('base64').replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_');
const DATADOG_SITES = { US1: 'datadoghq.com', US3: 'us3.datadoghq.com', US5: 'us5.datadoghq.com', EU: 'datadoghq.eu', AP1: 'ap1.datadoghq.com', AP2: 'ap2.datadoghq.com', 'US1-FED': 'ddog-gov.com' };
// What can be sent. "audit" is the server's own audit trail (sign-ins, console changes, key management, verification).
const CATEGORIES = [
  { id: 'audit', title: 'Server audit trail (sign-ins, console changes, API keys)', where: "type = 'admin'" },
  { id: 'conversation', title: 'AI conversations: model, tokens, timing, fingerprints (text only with the opt-in below)', where: "type = 'conversation'" },
  { id: 'event', title: 'Events: access, model changes, kill switch, system, usage', where: "(type = 'event' AND kind NOT IN ('api_call','network'))" },
  { id: 'api_call', title: 'API calls and network activity', where: "(type = 'event' AND kind IN ('api_call','network'))" },
  { id: 'log', title: 'Application logs (from the minimum level)', where: null },
  { id: 'metric', title: 'Metrics', where: "type = 'metric'" },
  { id: 'system', title: 'System snapshots', where: "type = 'system'" },
];
const CAT_IDS = CATEGORIES.map((c) => c.id);
const DEFAULT_CATEGORIES = ['audit', 'conversation', 'event', 'api_call', 'log'];
const LEVELS = ['trace', 'debug', 'info', 'warn', 'error', 'fatal'];
const FACILITIES = { kern: 0, user: 1, daemon: 3, auth: 4, syslog: 5, authpriv: 10, local0: 16, local1: 17, local2: 18, local3: 19, local4: 20, local5: 21, local6: 22, local7: 23 };
const BATCH_MAX = 500;               // records per request
const BATCH_BYTES = 900 * 1024;      // stays under Splunk's 1 MB default request limit and Datadog's 5 MB
const TEXT_MAX = 32 * 1024;          // conversation text per field when the content opt-in is on
const SD_ID = 'gtedgeem@32473';         // RFC 5424 structured-data id (32473 = example enterprise number, RFC 5612)
const TOKENISH = /(gtobs_[A-Za-z0-9_-]+|sk-[A-Za-z0-9_-]{8,}|[A-Za-z0-9_+/=-]{32,})/g;

const catOf = (r) => (r.type === 'admin' ? 'audit' : r.type === 'event' ? (['api_call', 'network'].includes(r.kind) ? 'api_call' : 'event') : r.type);
const iso = (t) => { if (!t) return null; const d = new Date(t); return Number.isNaN(+d) ? String(t) : d.toISOString(); };
const isHttpsUrl = (u) => { try { const x = new URL(String(u)); return x.protocol === 'https:' && !!x.hostname && !x.username && !x.password; } catch (_) { return false; } };
const hostOk = (h) => /^[A-Za-z0-9.-]{1,253}$|^\[[0-9A-Fa-f:.]+\]$/.test(String(h || ''));
const str = (v, n = 500) => (v == null ? '' : String(v).trim().slice(0, n));

// ---------- event shapes ----------
// The common event: the record exactly as stored (already redacted at ingest), plus its chain position (seq, hash) so a SIEM
// can de-duplicate and an auditor can match a forwarded event to the tamper-evident trail.
function toEvent(r, d, redactor) {
  let data = r.data && typeof r.data === 'object' ? { ...r.data } : r.data;
  if (r.type === 'conversation' && data) {
    if (!d.config.includeContent) { delete data.messages; delete data.response; data.contentHidden = true; }
    else {
      const red = (t) => { let x = String(t == null ? '' : t); if (redactor && redactor.enabled) x = redactor.apply(x).text; if (x.length > TEXT_MAX) { x = x.slice(0, TEXT_MAX); data.forwardTruncated = true; } return x; };
      if (Array.isArray(data.messages)) data.messages = data.messages.map((m) => ({ role: m.role, content: red(m.content) }));
      if (data.response != null) data.response = red(data.response);
    }
  }
  return { id: r.id, seq: Number(r.seq), category: catOf(r), type: r.type, ts: iso(r.ts), receivedAt: iso(r.received_at), deviceId: r.device_id, level: r.level || null, kind: r.kind || null, name: r.name || null,
    message: r.message == null ? null : String(r.message), value: r.value == null ? null : Number(r.value), actor: r.actor || null, model: r.model || null, provider: r.provider || null, conversationId: r.conversation_id || null,
    data, hash: r.hash, prevHash: r.prev_hash, source: PRODUCT_ID, product: PRODUCT, serverVersion: pkg.version };
}
const severity = (ev) => (ev.level === 'fatal' ? 2 : ev.level === 'error' ? 3 : ev.level === 'warn' ? 4 : ev.level === 'debug' || ev.level === 'trace' ? 7 : ev.category === 'audit' || ev.kind === 'kill_switch' || ev.kind === 'access' ? 5 : 6);
const ddStatus = (ev) => (['fatal', 'error'].includes(ev.level) ? 'error' : ev.level === 'warn' ? 'warn' : ev.level === 'debug' || ev.level === 'trace' ? 'debug' : 'info');
function toECS(ev) {
  const o = { '@timestamp': ev.ts, message: ev.message || ev.kind || ev.type, event: { id: ev.id, kind: 'event', dataset: 'gtedge_em.' + ev.category, action: ev.kind || ev.name || ev.type, created: ev.receivedAt, sequence: ev.seq },
    host: { name: ev.deviceId }, service: { name: PRODUCT, type: PRODUCT_ID, version: ev.serverVersion }, observer: { product: PRODUCT, vendor: 'GT Edge AI', hostname: os.hostname() }, gtedge_em: ev };
  if (ev.level) o.log = { level: ev.level };
  if (ev.actor) o.user = { name: ev.actor };
  if (ev.type === 'conversation' && ev.data) o.event.outcome = ev.data.ok === false ? 'failure' : 'success';
  if (ev.category === 'api_call' && ev.data) { const d = ev.data; if (d.method) o.http = { request: { method: d.method }, ...(d.status != null ? { response: { status_code: Number(d.status) } } : {}) }; if (d.url || d.endpoint) o.url = { original: d.url || d.endpoint }; }
  return o;
}
const sdEsc = (v) => String(v).replace(/[\\"\]]/g, (c) => '\\' + c);
const hostName = () => (os.hostname() || 'gt-edge-em').replace(/[^\x21-\x7e]/g, '').slice(0, 255) || '-';
function syslogLine(ev, d, msg) {
  const pri = (FACILITIES[d.config.facility] ?? 16) * 8 + severity(ev);
  const sd = `[${SD_ID} id="${sdEsc(ev.id)}" seq="${ev.seq}" category="${ev.category}" device="${sdEsc(ev.deviceId)}"]`;
  const msgid = String(ev.category).replace(/[^\x21-\x7e]/g, '').slice(0, 32) || '-';
  return `<${pri}>1 ${ev.ts || new Date().toISOString()} ${hostName()} ${PRODUCT_ID} - ${msgid} ${sd} ${msg}`;
}
const leefEsc = (v) => String(v).replace(/[\t\r\n]/g, ' ');
function toLEEF(ev, d) {
  const id = `${ev.category}.${String(ev.kind || ev.name || ev.type).replace(/[^A-Za-z0-9_.:-]/g, '_')}`.slice(0, 100);
  const a = [['devTime', ev.ts], ['devTimeFormat', "yyyy-MM-dd'T'HH:mm:ss.SSSX"], ['cat', ev.category], ['sev', String(Math.max(1, 10 - severity(ev)))], ['usrName', ev.actor], ['resource', ev.deviceId],
    ['id', ev.id], ['seq', ev.seq], ['type', ev.type], ['kind', ev.kind], ['name', ev.name], ['level', ev.level], ['model', ev.model], ['provider', ev.provider], ['conversationId', ev.conversationId], ['value', ev.value], ['msg', ev.message], ['hash', ev.hash]];
  if (ev.data && typeof ev.data === 'object') {
    for (const [k, v] of Object.entries(ev.data)) if (v != null && typeof v !== 'object' && !a.some(([x]) => x === k)) a.push([k, v]);
    if (ev.data.model && typeof ev.data.model === 'object' && ev.data.model.engine) a.push(['engine', ev.data.model.engine]);
    if (d.config.includeContent && Array.isArray(ev.data.messages)) a.push(['prompt', ev.data.messages.map((m) => `${m.role}: ${m.content}`).join(' | ')]);
    if (d.config.includeContent && ev.data.response != null) a.push(['response', ev.data.response]);
  }
  const attrs = a.filter(([, v]) => v != null && v !== '').map(([k, v]) => `${k}=${leefEsc(v)}`).join('\t');
  return `LEEF:2.0|GT Edge AI|${PRODUCT}|${pkg.version}|${id}|x09|${attrs}`;
}

// ---------- transports (TLS only) ----------
function tlsOpts(d) {
  const o = { minVersion: d.config.tls13 ? 'TLSv1.3' : 'TLSv1.2', rejectUnauthorized: true };
  if (d.config.caCert) o.ca = [...tls.rootCertificates, d.config.caCert];
  return o;
}
function httpsPost(url, body, headers, d, timeoutMs = 20000) {
  return new Promise((resolve, reject) => {
    if (!isHttpsUrl(url)) return reject(new Error('the address must start with https://'));
    const u = new URL(url); const buf = Buffer.from(body);
    const req = https.request({ method: 'POST', hostname: u.hostname.replace(/^\[|\]$/g, ''), port: u.port || 443, path: u.pathname + u.search, servername: /^[\d.]+$|:/.test(u.hostname) ? undefined : u.hostname,
      headers: { 'content-length': buf.length, 'user-agent': `${PRODUCT_ID}/${pkg.version}`, ...headers }, timeout: timeoutMs, ...tlsOpts(d) }, (res) => {
      const chunks = []; let n = 0;
      res.on('data', (c) => { n += c.length; if (n < 65536) chunks.push(c); });
      res.on('end', () => resolve({ status: res.statusCode, text: Buffer.concat(chunks).toString('utf8') }));
      res.on('error', (e) => reject(new Error('connection lost: ' + (e.code || e.message))));
    });
    req.on('timeout', () => req.destroy(new Error('timed out')));
    req.on('error', (e) => reject(new Error(netMsg(e))));
    req.end(buf);
  });
}
function netMsg(e) {
  const c = e && (e.code || (e.cause && e.cause.code)) || '';
  if (/CERT|SELF_SIGNED|UNABLE_TO_VERIFY|ERR_TLS_CERT/.test(c)) return 'the certificate is not trusted (' + c + '); add the CA certificate under Advanced if the server uses a private CA';
  if (c === 'ENOTFOUND' || c === 'EAI_AGAIN') return 'address not found';
  if (c === 'ECONNREFUSED') return 'connection refused';
  if (/PROTOCOL|VERSION|ERR_SSL/.test(c)) return 'TLS handshake failed (' + c + ')';
  return 'could not connect: ' + (c || (e && e.message) || 'error');
}
function syslogSend(d, lines) {
  const host = d.config.host; const port = Number(d.config.port) || 6514;
  const framed = lines.map((l) => (d.config.framing === 'newline' ? l.replace(/\n/g, ' ') + '\n' : `${Buffer.byteLength(l)} ${l}`)).join('');
  return new Promise((resolve, reject) => {
    let done = false; const fin = (e) => { if (done) return; done = true; e ? reject(e) : resolve(); };
    const s = tls.connect({ host, port, servername: /^[\d.]+$|:/.test(host) ? undefined : host, ...tlsOpts(d) }, () => { s.end(framed); });
    s.setTimeout(20000, () => { s.destroy(); fin(new Error('timed out')); });
    s.on('error', (e) => fin(new Error(netMsg(e))));
    s.on('close', (hadErr) => { if (!hadErr) fin(); });
    s.on('data', () => {});
  });
}

// ---------- module ----------
function createForwarding({ cfg, db, cipher, store, redactor = null, log = () => {}, hooks = {} }) {
  const featureOn = cfg.forwarding !== false;
  let timer = null; let running = null; let stopped = false; const lastAudit = {};
  const sys = { subject: 'log-forwarding', method: 'system', role: 'admin' };

  const encSecrets = (o) => { const clean = Object.fromEntries(Object.entries(o || {}).filter(([, v]) => v)); if (!Object.keys(clean).length) return null; if (!cipher.enabled) throw httpErr(400, 'the server master key is not configured, so credentials cannot be stored'); return cipher.encrypt(JSON.stringify(clean)); };
  const decSecrets = (v) => { if (!v) return {}; try { return JSON.parse(cipher.decrypt(v)); } catch (_) { return {}; } };
  const scrubWith = (secrets) => (m) => { let t = String(m == null ? '' : m); for (const v of Object.values(secrets || {})) if (v && String(v).length >= 4) t = t.split(String(v)).join('[credential]'); return t.replace(TOKENISH, '[redacted]').slice(0, 300); };

  async function rows() { return db.all('SELECT * FROM forward_destinations ORDER BY id'); }
  async function row(id) { return db.get('SELECT * FROM forward_destinations WHERE id = $1', [id]); }
  const headSeq = async () => Number((await db.get('SELECT seq FROM chain_head WHERE id = 1')).seq);
  const defaults = (id) => ({ categories: [...DEFAULT_CATEGORIES], minLevel: 'warn', includeContent: false, tls13: false, caCert: '',
    ...(id === 'datadog' ? { site: 'US1', service: PRODUCT_ID, tags: '' } : {}), ...(id === 'splunk' ? { index: '', sourcetypePrefix: 'gtedge_em' } : {}),
    ...(id === 'elastic' ? { index: 'logs-gtedge_em-default' } : {}), ...(id === 'sumo' ? { sourceCategory: 'gtedge-em/server' } : {}),
    ...(id === 'qradar' ? { port: 6514, framing: 'newline' } : {}), ...(id === 'sentinel' ? { cloud: 'public', stream: 'Custom-GTEdgeEM_CL' } : {}), ...(id === 'secops' ? { url: 'https://malachiteingestion-pa.googleapis.com', logType: '' } : {}), ...(id === 'syslog' ? { port: 6514, framing: 'octet', facility: 'local0' } : {}) });
  const dest = (r, id) => ({ id, enabled: !!(r && r.enabled), config: { ...defaults(id), ...((r && r.config) || {}) }, secrets: decSecrets(r && r.secrets), cursor: r ? Number(r.cursor_seq) : 0 });

  function filterSql(c, p) {
    const parts = []; const cats = (c.categories || []).filter((x) => CAT_IDS.includes(x));
    for (const id of cats) {
      if (id === 'log') { const i = Math.max(0, LEVELS.indexOf(c.minLevel || 'warn')); p.push(LEVELS.slice(i)); parts.push(`(type = 'log' AND level = ANY($${p.length}))`); }
      else parts.push(CATEGORIES.find((x) => x.id === id).where);
    }
    return parts.length ? '(' + parts.join(' OR ') + ')' : 'false';
  }
  async function backlog(d, head) {
    if (head <= d.cursor) return 0;
    const p = [d.cursor, head]; const w = filterSql(d.config, p);
    return Number((await db.get(`SELECT count(*)::bigint AS n FROM records WHERE seq > $1 AND seq <= $2 AND ${w}`, p)).n);
  }

  // ---------- validation ----------
  function validate(id, d) {
    const c = d.config; const s = d.secrets; const need = (ok, msg) => { if (!ok) throw httpErr(400, msg); };
    need((c.categories || []).length > 0, 'choose at least one record type to send');
    need(LEVELS.includes(c.minLevel), 'minimum log level must be one of ' + LEVELS.join(', '));
    if (c.caCert) need(/-----BEGIN CERTIFICATE-----[\s\S]+-----END CERTIFICATE-----/.test(c.caCert), 'the CA certificate must be in PEM format (-----BEGIN CERTIFICATE-----)');
    if (id === 'splunk') { need(isHttpsUrl(c.url), 'enter the HTTP Event Collector address, starting with https:// (for example https://splunk.example.com:8088)'); need(s.token, 'enter the HEC token'); }
    if (id === 'datadog') { need(DATADOG_SITES[c.site] || c.site === 'custom', 'pick your Datadog site'); if (c.site === 'custom') need(isHttpsUrl(c.url), 'enter the intake address, starting with https://'); need(s.apiKey, 'enter the Datadog API key'); }
    if (id === 'sumo') need(isHttpsUrl(s.url), 'paste the Sumo Logic HTTP source address (https://...)');
    if (id === 'elastic') { need(isHttpsUrl(c.url), 'enter the Elasticsearch address, starting with https://'); need(s.apiKey, 'enter the Elastic API key'); need(/^[a-z0-9][a-z0-9._-]{0,200}$/.test(c.index || ''), 'the index or data stream name must be lower case (letters, digits, . _ -)'); }
    if (id === 'qradar' || id === 'syslog') { need(hostOk(c.host), 'enter the syslog host name or IP address'); need(Number.isInteger(Number(c.port)) && c.port > 0 && c.port < 65536, 'enter the TLS port (usually 6514)'); need(['octet', 'newline'].includes(c.framing), 'framing must be octet or newline'); }
    if (id === 'syslog') need(c.facility in FACILITIES, 'unknown syslog facility');
    if (id === 'webhook') need(isHttpsUrl(c.url), 'enter the webhook address, starting with https://');
    if (id === 'logscale') { need(isHttpsUrl(c.url), 'enter the LogScale address, starting with https:// (for example https://cloud.us.humio.com)'); need(s.token, 'enter the LogScale ingest token'); }
    if (id === 'sentinel') {
      need(isHttpsUrl(c.url), 'enter the Data Collection Endpoint (logs ingestion) address, https://….ingest.monitor.azure.com');
      need(AZURE_CLOUDS[c.cloud], 'pick the Azure cloud (public or usgov)');
      need(UUIDISH.test(c.tenant || '') && UUIDISH.test(c.clientId || ''), 'enter the Entra tenant ID and application (client) ID');
      need(/^dcr-[0-9a-f]{32}$/i.test(c.dcr || ''), 'enter the DCR immutable ID (dcr-… , 32 hex characters)');
      need(/^Custom-[A-Za-z0-9_]+$/.test(c.stream || ''), 'enter the stream name from the DCR, like Custom-GTEdgeEM_CL');
      need(s.clientSecret, 'enter the client secret of the Entra application');
    }
    if (id === 'secops') {
      need(isHttpsUrl(c.url), 'enter the Google SecOps ingestion address, starting with https:// (for example https://malachiteingestion-pa.googleapis.com)');
      need(UUIDISH.test(c.customerId || ''), 'enter the Google SecOps customer ID (Settings > Profile)');
      need(/^[A-Z0-9_]{2,64}$/.test(c.logType || ''), 'enter the log type (capitals and underscores, for example a custom log type set up in Google SecOps)');
      need(s.serviceAccount, 'paste the service account key (JSON)');
      let j = null; try { j = JSON.parse(s.serviceAccount); } catch (_) { j = null; }
      need(j && j.client_email && j.private_key, 'paste the service account key as JSON (with client_email and private_key)');
    }
  }

  // ---------- sending ----------
  async function send(d, events) {
    const c = d.config; const s = d.secrets; const id = d.id; let r;
    const check = (res, okFn) => { if (!(res.status >= 200 && res.status < 300) || (okFn && !okFn(res))) throw new Error(`answered ${res.status}${res.text ? ': ' + res.text.replace(/\s+/g, ' ').slice(0, 160) : ''}`); };
    if (id === 'splunk') {
      const body = events.map((ev) => JSON.stringify({ time: (Date.parse(ev.ts) || Date.now()) / 1000, host: ev.deviceId, source: PRODUCT_ID, sourcetype: `${c.sourcetypePrefix || 'gtedge_em'}:${ev.category}`, ...(c.index ? { index: c.index } : {}), event: ev })).join('\n');
      r = await httpsPost(c.url.replace(/\/+$/, '').replace(/\/services\/collector(\/event)?$/, '') + '/services/collector/event', body, { 'content-type': 'application/json', authorization: 'Splunk ' + s.token, 'x-splunk-request-channel': d.channel || crypto.randomUUID() }, d);
      return check(r);
    }
    if (id === 'datadog') {
      const url = c.site === 'custom' ? c.url : `https://http-intake.logs.${DATADOG_SITES[c.site]}/api/v2/logs`;
      const tags = [c.tags, 'source:' + PRODUCT_ID].filter(Boolean).join(',');
      const body = JSON.stringify(events.map((ev) => ({ ddsource: PRODUCT_ID, service: c.service || PRODUCT_ID, hostname: ev.deviceId, ddtags: `${tags},category:${ev.category},type:${ev.type}`, status: ddStatus(ev), timestamp: Date.parse(ev.ts) || Date.now(), message: ev.message || ev.kind || ev.type, gtedge_em: ev })));
      r = await httpsPost(url, body, { 'content-type': 'application/json', 'dd-api-key': s.apiKey }, d);
      return check(r);
    }
    if (id === 'sumo') {
      r = await httpsPost(s.url, events.map((ev) => JSON.stringify({ timestamp: ev.ts, ...ev })).join('\n'), { 'content-type': 'application/json', 'x-sumo-category': c.sourceCategory || 'gtedge-em/server', 'x-sumo-name': PRODUCT_ID, 'x-sumo-host': hostName() }, d);
      return check(r);
    }
    if (id === 'elastic') {
      const body = events.map((ev) => `${JSON.stringify({ create: { _index: c.index, _id: ev.id } })}\n${JSON.stringify(toECS(ev))}\n`).join('');
      r = await httpsPost(c.url.replace(/\/+$/, '') + '/_bulk', body, { 'content-type': 'application/x-ndjson', authorization: 'ApiKey ' + s.apiKey }, d);
      check(r);
      let j = null; try { j = JSON.parse(r.text); } catch (_) { throw new Error('answered with something that is not an Elasticsearch _bulk response'); }
      if (j.errors) { const bad = (j.items || []).map((it) => it.create || it.index || {}).find((x) => x.status >= 300 && x.status !== 409); if (bad) throw new Error(`rejected a record: ${bad.status} ${(bad.error && bad.error.type) || ''} ${(bad.error && bad.error.reason) || ''}`.trim().slice(0, 200)); }
      return;
    }
    if (id === 'qradar') return syslogSend(d, events.map((ev) => syslogLine(ev, d, toLEEF(ev, d))));
    if (id === 'syslog') return syslogSend(d, events.map((ev) => syslogLine(ev, d, JSON.stringify(ev))));
    if (id === 'webhook') {
      const batchId = crypto.createHash('sha256').update(events.map((e) => e.id).join(',')).digest('hex').slice(0, 32);
      const ts = String(Math.floor(Date.now() / 1000));
      const body = JSON.stringify({ source: PRODUCT_ID, product: PRODUCT, serverVersion: pkg.version, batchId, sentAt: new Date().toISOString(), count: events.length, events });
      const h = { 'content-type': 'application/json', 'x-gtedge-em-batch-id': batchId, 'idempotency-key': batchId, 'x-gtedge-em-timestamp': ts };
      if (s.authorization) h.authorization = s.authorization;
      if (s.signingSecret) h['x-gtedge-em-signature'] = 'sha256=' + crypto.createHmac('sha256', s.signingSecret).update(ts + '.' + body).digest('hex');
      r = await httpsPost(c.url, body, h, d);
      return check(r);
    }
    if (id === 'logscale') {   // Desktop shape: HEC ingest, one JSON object per line
      const body = events.map((ev) => JSON.stringify({ time: (Date.parse(ev.ts) || Date.now()) / 1000, event: ev, sourcetype: 'gtedge_em:' + ev.category, source: PRODUCT_ID, host: ev.deviceId, fields: { log: ev.category, product: PRODUCT } })).join('\n') + '\n';
      r = await httpsPost(c.url.replace(/\/+$/, '') + '/api/v1/ingest/hec', body, { 'content-type': 'application/json', authorization: 'Bearer ' + s.token }, d);
      return check(r);
    }
    if (id === 'sentinel') {   // Desktop shape: Logs Ingestion API rows with the same columns, so one DCR table fits both
      const tok = await sentinelToken(d);
      const rows = events.map((ev) => { const x = ev.data && typeof ev.data === 'object' ? ev.data : {}; const eng = x.model && typeof x.model === 'object' ? x.model.engine : x.engine;
        return { TimeGenerated: ev.ts || new Date().toISOString(), Computer: ev.deviceId || hostName(), Log: ev.category, Product: PRODUCT, Version: ev.serverVersion, Model: ev.model || '', Engine: eng || '', Host: x.host || '', Status: x.status !== undefined ? Number(x.status) || 0 : null, DurationMs: Number(x.totalMs || x.durationMs || x.ms || 0), TotalTokens: Number(x.totalTokens || 0), Ok: x.ok !== false, Event: ev }; });
      r = await httpsPost(`${c.url.replace(/\/+$/, '')}/dataCollectionRules/${encodeURIComponent(c.dcr)}/streams/${encodeURIComponent(c.stream)}?api-version=2023-01-01`, JSON.stringify(rows), { 'content-type': 'application/json', authorization: 'Bearer ' + tok }, d);
      if (r.status === 401) delete tokens[d.id];
      return check(r);
    }
    if (id === 'secops') {   // Desktop shape: unstructuredlogentries:batchCreate
      const tok = await secopsToken(d);
      const entries = events.map((ev) => ({ log_text: JSON.stringify(ev), ts_epoch_microseconds: Math.round((Date.parse(ev.ts) || Date.now()) * 1000) }));
      r = await httpsPost(c.url.replace(/\/+$/, '') + '/v2/unstructuredlogentries:batchCreate', JSON.stringify({ customer_id: c.customerId, log_type: c.logType, entries }), { 'content-type': 'application/json', authorization: 'Bearer ' + tok }, d);
      if (r.status === 401) delete tokens[d.id];
      return check(r);
    }
    throw new Error('unknown destination');
  }
  // OAuth access tokens for Sentinel (Entra client credentials) and SecOps (service account JWT), cached in memory only, never stored or logged.
  const tokens = {};
  const tokenKey = (d) => crypto.createHash('sha256').update(JSON.stringify([d.config.tenant, d.config.clientId, d.config.cloud, d.secrets.clientSecret || '', d.secrets.serviceAccount || ''])).digest('hex');
  async function oauth(d, url, form, what) {
    const r = await httpsPost(url, new URLSearchParams(form).toString(), { 'content-type': 'application/x-www-form-urlencoded' }, d);
    let j = null; try { j = JSON.parse(r.text); } catch (_) { j = null; }
    if (r.status < 200 || r.status >= 300 || !j || !j.access_token) throw new Error(`${what} sign-in failed (answered ${r.status}${j && (j.error_description || j.error) ? ': ' + String(j.error_description || j.error).slice(0, 160) : ''})`);
    tokens[d.id] = { key: tokenKey(d), token: j.access_token, exp: Date.now() + Number(j.expires_in || 3000) * 1000 }; return j.access_token;
  }
  const cached = (d) => { const t = tokens[d.id]; return t && t.key === tokenKey(d) && t.exp > Date.now() + 60e3 ? t.token : null; };
  async function sentinelToken(d) {
    const t = cached(d); if (t) return t;
    const cloud = AZURE_CLOUDS[d.config.cloud] || AZURE_CLOUDS.public;
    const url = (hooks.tokenUrl && hooks.tokenUrl('sentinel')) || `${cloud.login}/${encodeURIComponent(d.config.tenant)}/oauth2/v2.0/token`;
    return oauth(d, url, { grant_type: 'client_credentials', client_id: d.config.clientId, client_secret: d.secrets.clientSecret, scope: cloud.scope }, 'Entra');
  }
  async function secopsToken(d) {
    const t = cached(d); if (t) return t;
    let sa; try { sa = JSON.parse(d.secrets.serviceAccount); } catch (_) { throw new Error('the service account key is not valid JSON'); }
    const aud = sa.token_uri && isHttpsUrl(sa.token_uri) ? sa.token_uri : 'https://oauth2.googleapis.com/token'; const iat = Math.floor(Date.now() / 1000);
    const unsigned = b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' })) + '.' + b64url(JSON.stringify({ iss: sa.client_email, scope: SECOPS_SCOPE, aud, iat, exp: iat + 3600 }));
    let sig; try { sig = b64url(crypto.createSign('RSA-SHA256').update(unsigned).sign(sa.private_key)); } catch (_) { throw new Error('the service account private key could not sign'); }
    return oauth(d, aud, { grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion: unsigned + '.' + sig }, 'Google');
  }

  // Deliver the pending records of one destination, batch by batch, advancing the cursor after each accepted batch.
  async function drain(id, maxBatches = 20) {
    const r = await row(id); if (!r || !r.enabled || !featureOn) return { sent: 0 };
    const d = dest(r, id); d.channel = crypto.createHash('sha256').update('gtedge-em-channel:' + id).digest('hex').replace(/^(.{8})(.{4})(.{4})(.{4})(.{12}).*/, '$1-$2-$3-$4-$5');
    let sent = 0; let batches = 0;
    while (batches < maxBatches && !stopped) {
      const head = await headSeq();
      if (head <= d.cursor) break;
      const p = [d.cursor, head]; const w = filterSql(d.config, p);
      const got = (await db.all(`SELECT * FROM records WHERE seq > $1 AND seq <= $2 AND ${w} ORDER BY seq LIMIT ${BATCH_MAX}`, p)).map((x) => { const o = { ...x, message: store.dec(x.message) }; try { o.data = JSON.parse(store.dec(x.data)); } catch (_) { o.data = null; } return o; });
      if (!got.length) { await db.run('UPDATE forward_destinations SET cursor_seq = $2 WHERE id = $1 AND cursor_seq = $3', [id, head, d.cursor]); d.cursor = head; break; }
      const events = []; let size = 0;
      for (const x of got) { const ev = toEvent(x, d, redactor); const n = Buffer.byteLength(JSON.stringify(ev)); if (events.length && size + n > BATCH_BYTES) break; events.push(ev); size += n; }
      const upTo = events.length === got.length && got.length < BATCH_MAX ? head : events[events.length - 1].seq;
      try {
        if (hooks.beforeSend) await hooks.beforeSend(id, events);
        await send(d, events);
      } catch (e) { await failed(d, r, e); return { sent, error: true }; }
      if (hooks.afterSend) await hooks.afterSend(id, events);   // tests: simulate a crash after delivery but before the cursor moves
      await db.run(`UPDATE forward_destinations SET cursor_seq = $2, sent_total = sent_total + $3, batches_total = batches_total + 1, last_success_at = now(), failures = 0, next_attempt_at = NULL,
        failing_since = NULL WHERE id = $1`, [id, upTo, events.length]);
      if (r.failing_since && batches === 0) await store.audit('forwarding.recovered', sys, { destination: id, since: r.failing_since, failures: r.failures }, `Log forwarding to ${TITLES[id]} recovered`).catch(() => {});
      r.failing_since = null; d.cursor = upTo; sent += events.length; batches++;
    }
    return { sent };
  }
  async function failed(d, r, e) {
    const msg = scrubWith(d.secrets)(e && e.message);
    const failures = Number(r.failures || 0) + 1;
    const base = Math.min(5000 * 2 ** Math.min(failures - 1, 10), 15 * 60e3); const delay = Math.round(base * (0.8 + Math.random() * 0.4));
    await db.run('UPDATE forward_destinations SET failures = $2, last_error = $3, last_error_at = now(), failing_since = COALESCE(failing_since, now()), next_attempt_at = now() + ($4 || \' milliseconds\')::interval WHERE id = $1', [d.id, failures, msg, String(delay)]);
    const now = Date.now(); const key = d.id;
    if (failures === 1 || !lastAudit[key] || now - lastAudit[key] > 60 * 60e3) {
      lastAudit[key] = now;
      const pending = await backlog(d, await headSeq()).catch(() => null);
      await store.audit(failures === 1 ? 'forwarding.failed' : 'forwarding.failing', sys, { destination: d.id, error: msg, failures, backlog: pending, nextAttemptInSeconds: Math.round(delay / 1000) }, `Log forwarding to ${TITLES[d.id]} ${failures === 1 ? 'failed' : 'is still failing'}: ${msg}`).catch(() => {});
    }
    log('warn', `log forwarding to ${d.id} failed (attempt ${failures}, retry in ${Math.round(delay / 1000)}s): ${msg}`);
  }
  async function flushOnce({ force = false } = {}) {
    if (running) return running;
    running = (async () => {
      const out = {};
      for (const r of await rows()) {
        if (!r.enabled) continue;
        if (!force && r.next_attempt_at && new Date(r.next_attempt_at) > new Date()) continue;
        try { out[r.id] = await drain(r.id); } catch (e) { log('error', `log forwarding ${r.id}: ${e.message}`); out[r.id] = { error: true }; }
      }
      return out;
    })();
    try { return await running; } finally { running = null; }
  }

  // ---------- console API ----------
  async function view() {
    const head = await headSeq(); const saved = Object.fromEntries((await rows()).map((r) => [r.id, r]));
    const list = [];
    for (const id of IDS) {
      const r = saved[id]; const d = dest(r, id); const { caCert, ...cfgOut } = d.config;
      const secretsSet = Object.fromEntries(SECRET_FIELDS[id].map((k) => [k, !!d.secrets[k]]));
      list.push({ id, title: TITLES[id], logo: LOGOS[id], enabled: d.enabled && featureOn, config: { ...cfgOut, caCertSet: !!caCert }, secretFields: SECRET_FIELDS[id], secretsSet,
        status: r ? { cursor: Number(r.cursor_seq), backlog: d.enabled ? await backlog(d, head) : 0, sentTotal: Number(r.sent_total), batchesTotal: Number(r.batches_total), lastSuccessAt: r.last_success_at, lastError: r.last_error, lastErrorAt: r.last_error_at,
          failingSince: r.failing_since, failures: r.failures, nextAttemptAt: r.next_attempt_at, lastTest: r.last_test, updatedAt: r.updated_at, updatedBy: r.updated_by } : { cursor: 0, backlog: 0, sentTotal: 0 } });
    }
    return { available: featureOn, lockedOff: !featureOn, head, categories: CATEGORIES.map(({ id, title }) => ({ id, title })), defaultCategories: DEFAULT_CATEGORIES, levels: LEVELS, datadogSites: Object.keys(DATADOG_SITES), facilities: Object.keys(FACILITIES), azureClouds: Object.keys(AZURE_CLOUDS), destinations: list };
  }
  // Merge a console form into the saved destination. Empty secret fields keep the saved value; "clear: [field]" removes one.
  function merge(id, r, b) {
    const d = dest(r, id); const c = { ...d.config }; const s = { ...d.secrets };
    const textKeys = { splunk: ['url', 'index', 'sourcetypePrefix'], datadog: ['site', 'url', 'service', 'tags'], sumo: ['sourceCategory'], qradar: ['host', 'framing'], elastic: ['url', 'index'], syslog: ['host', 'framing', 'facility'], webhook: ['url'], logscale: ['url'], sentinel: ['url', 'cloud', 'tenant', 'clientId', 'dcr', 'stream'], secops: ['url', 'customerId', 'logType'] }[id];
    for (const k of textKeys) if (b[k] !== undefined) c[k] = str(b[k], 1000);
    if (b.port !== undefined && (id === 'qradar' || id === 'syslog')) c.port = Number(b.port);
    if (Array.isArray(b.categories)) c.categories = [...new Set(b.categories.filter((x) => CAT_IDS.includes(x)))];
    if (b.minLevel !== undefined) c.minLevel = String(b.minLevel);
    if (b.includeContent !== undefined) c.includeContent = b.includeContent === true;
    if (b.tls13 !== undefined) c.tls13 = b.tls13 === true;
    if (b.caCert !== undefined && b.caCert !== null) c.caCert = String(b.caCert).trim().slice(0, 20000);
    for (const k of SECRET_FIELDS[id]) if (b[k] != null && String(b[k]).trim() !== '') s[k] = String(b[k]).trim().slice(0, 4000);
    for (const k of Array.isArray(b.clear) ? b.clear : []) if (SECRET_FIELDS[id].includes(k)) delete s[k];
    return { ...d, config: c, secrets: s };
  }
  async function put(id, b = {}, actor) {
    if (!IDS.includes(id)) throw httpErr(404, 'unknown destination');
    const r = await row(id); const before = dest(r, id); const d = merge(id, r, b);
    const enable = b.enabled === undefined ? before.enabled : b.enabled === true;
    if (enable && !featureOn) throw httpErr(400, 'log forwarding is switched off for this server (OBS_FORWARDING=false)');
    if (d.config.includeContent && !before.config.includeContent && b.confirmContent !== true) throw httpErr(400, 'sending conversation text needs explicit confirmation (confirmContent: true)');
    if (enable) validate(id, d);
    let cursor = before.cursor;
    const turningOn = enable && !before.enabled;
    if (turningOn) cursor = b.startFrom === 'stored' ? 0 : await headSeq();
    const secrets = encSecrets(d.secrets);
    await db.run(`INSERT INTO forward_destinations (id, enabled, config, secrets, cursor_seq, updated_at, updated_by) VALUES ($1, $2, $3::jsonb, $4, $5, now(), $6)
      ON CONFLICT (id) DO UPDATE SET enabled = EXCLUDED.enabled, config = EXCLUDED.config, secrets = EXCLUDED.secrets, cursor_seq = EXCLUDED.cursor_seq, updated_at = now(), updated_by = EXCLUDED.updated_by,
      failures = CASE WHEN EXCLUDED.enabled THEN forward_destinations.failures ELSE 0 END, next_attempt_at = NULL, failing_since = CASE WHEN EXCLUDED.enabled THEN forward_destinations.failing_since ELSE NULL END`,
    [id, enable, JSON.stringify(d.config), secrets, cursor, actor.subject]);
    // audit: which settings changed (values for plain settings, never for credentials)
    const changes = {};
    for (const k of new Set([...Object.keys(before.config), ...Object.keys(d.config)])) {
      if (JSON.stringify(before.config[k]) === JSON.stringify(d.config[k])) continue;
      changes[k] = k === 'caCert' || (id === 'webhook' && k === 'url') ? { changed: true } : { from: before.config[k] ?? null, to: d.config[k] ?? null };
    }
    const credentialsChanged = SECRET_FIELDS[id].filter((k) => (before.secrets[k] || '') !== (d.secrets[k] || ''));
    const detail = { destination: id, enabled: enable, wasEnabled: before.enabled, changes, credentialsChanged, ...(turningOn ? { startFrom: b.startFrom === 'stored' ? 'stored records' : 'new records', startAfterSeq: cursor } : {}) };
    const what = turningOn ? 'turned on' : enable !== before.enabled ? 'turned off' : 'changed';
    await store.audit('forwarding.update', actor, detail, `Log forwarding to ${TITLES[id]} ${what}`);
    if (d.config.includeContent && !before.config.includeContent) await store.audit('forwarding.content_enabled', actor, { destination: id, redaction: redactor && redactor.enabled ? redactor.mode : 'off' }, `Conversation text will be sent to ${TITLES[id]} (opt-in by ${actor.subject})`);
    if (!d.config.includeContent && before.config.includeContent) await store.audit('forwarding.content_disabled', actor, { destination: id }, `Conversation text is no longer sent to ${TITLES[id]}`);
    return view();
  }
  // Test: one clearly marked test event, using the form values (or the saved ones), without saving anything.
  async function test(id, b = {}, actor) {
    if (!IDS.includes(id)) throw httpErr(404, 'unknown destination');
    if (!featureOn) throw httpErr(400, 'log forwarding is switched off for this server (OBS_FORWARDING=false)');
    const r = await row(id); const d = merge(id, r, b);
    const now = new Date().toISOString();
    const ev = { id: `server:forwarding-test:${crypto.randomUUID()}`, seq: 0, category: 'audit', type: 'admin', ts: now, receivedAt: now, deviceId: 'server', level: 'info', kind: 'forwarding.test', name: actor.subject, message: `${PRODUCT} connection test`, value: null, actor: actor.subject, model: null, provider: null, conversationId: null, data: { test: true, destination: id }, hash: null, prevHash: null, source: PRODUCT_ID, product: PRODUCT, serverVersion: pkg.version };
    let result;
    try { validate(id, d); await send(d, [ev]); result = { ok: true, message: `Test event sent to ${TITLES[id]}. Look for "${PRODUCT} connection test" there.` }; }
    catch (e) { result = { ok: false, error: 'Test failed: ' + (e.status ? e.message : scrubWith(d.secrets)(e.message)) }; }
    if (r) await db.run('UPDATE forward_destinations SET last_test = $2::jsonb WHERE id = $1', [id, JSON.stringify({ at: now, ok: result.ok, by: actor.subject, error: result.error || null })]);
    await store.audit('forwarding.test', actor, { destination: id, ok: result.ok, error: result.error || null }, `Log forwarding test to ${TITLES[id]} ${result.ok ? 'passed' : 'failed'}`);
    if (!result.ok) throw Object.assign(httpErr(400, result.error), { expose: true });
    return result;
  }
  async function skipBacklog(id, actor) {
    const r = await row(id); if (!r) throw httpErr(404, 'this destination has not been set up');
    const head = await headSeq(); const d = dest(r, id); const skipped = await backlog(d, head);
    await db.run('UPDATE forward_destinations SET cursor_seq = $2, failures = 0, next_attempt_at = NULL WHERE id = $1', [id, head]);
    await store.audit('forwarding.skip_backlog', actor, { destination: id, fromSeq: d.cursor, toSeq: head, skippedRecords: skipped }, `${skipped} pending records will not be sent to ${TITLES[id]} (skipped by ${actor.subject})`);
    return view();
  }
  async function retryNow(id, actor) {
    if (!IDS.includes(id)) throw httpErr(404, 'unknown destination');
    await db.run('UPDATE forward_destinations SET next_attempt_at = NULL WHERE id = $1', [id]);
    const r = await drain(id);
    return { ...r, destinations: (await view()).destinations.filter((x) => x.id === id) };
  }
  // Local retention must not remove records that an enabled destination has not received yet.
  async function guardSeq() {
    const r = await db.get('SELECT min(cursor_seq) AS m FROM forward_destinations WHERE enabled');
    return featureOn && r && r.m != null ? Number(r.m) : null;
  }
  async function summary() {
    const rs = (await rows()).filter((r) => r.enabled); const head = await headSeq(); let pending = 0;
    for (const r of rs) pending += await backlog(dest(r, r.id), head);
    return { enabled: rs.map((r) => r.id), failing: rs.filter((r) => r.failing_since).map((r) => r.id), backlog: pending };
  }
  function start() { if (timer || !featureOn) return; stopped = false; timer = setInterval(() => flushOnce().catch((e) => log('error', 'log forwarding: ' + e.message)), cfg.forwardingIntervalSeconds * 1000); timer.unref(); }
  function stop() { stopped = true; if (timer) clearInterval(timer); timer = null; }
  return { view, put, test, skipBacklog, retryNow, flushOnce, drain, guardSeq, summary, start, stop, hooks, IDS };
}
module.exports = { createForwarding, toEvent, toECS, toLEEF, syslogLine, IDS, CATEGORIES, DATADOG_SITES };
