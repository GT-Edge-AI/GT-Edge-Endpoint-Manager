'use strict';
// GT Log Server (formerly GT Edge Observability and Audit Server): reference client for the GT Edge Desktop opt-in sender.
// No dependencies, Node 18+ / Electron main process.
//
//   const { ObsClient } = require('./gtedge-obs-client');
//   const obs = new ObsClient({ url: 'https://audit.example.com', apiKey, deviceId, app: { name: 'GT Edge Desktop', version },
//                               send: { conversations: true, events: true } });
//   await obs.testConnection();          // -> { ok, version, keyName, deviceId } or throws with a friendly message
//   obs.conversation({ conversationId, turn, actor, model: { id, provider, engine }, userPrompt, modelResponse (aliases: prompt, response), promptTokens, completionTokens, ok: true });
//   obs.access('login', { actor, method });                         // sign-in / sign-out / role_change
//   obs.modelChange('installed', { actor, model: { id, provider } }); // installed | removed | default_changed | engine_changed
//   obs.killSwitch('activate', { actor, scope: 'all', reason });
//   obs.systemEvent('app:start', { message });
//   obs.start();  ...  await obs.stop(); // flushes every 15 s by default, and on stop
//
// Not collected, by design: API calls and network activity. Metrics and plain logs are off unless asked for.
// Security: HTTPS with TLS 1.3 only (http:// is refused, except http://localhost when allowInsecureLocalhost is set for development).
// The API key is only ever sent in the Authorization header. Nothing is sent unless the user turned it on.
const https = require('https');
const tls = require('tls');
const net = require('net');
const http = require('http');
const zlib = require('zlib');
const crypto = require('crypto');

class ObsClient {
  constructor({ url, apiKey, deviceId, device = {}, app = {}, send = {}, flushMs = 15000, maxQueue = 20000, maxBatch = 2000, allowInsecureLocalhost = false, ca, pinSha256 } = {}) {
    if (!url) throw new Error('Server address is required');
    const u = new URL(url);
    const local = ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname);
    if (u.protocol !== 'https:' && !(allowInsecureLocalhost && local && u.protocol === 'http:')) throw new Error('The server address must start with https:// (TLS 1.3 is required)');
    if (!apiKey || !String(apiKey).startsWith('gtobs_')) throw new Error('That does not look like a GT Log Server API key (they start with gtobs_)');
    this.base = u.origin + u.pathname.replace(/\/+$/, '');
    this.u = u; this.apiKey = apiKey; this.deviceId = deviceId || crypto.randomUUID();
    this.device = { id: this.deviceId, ...device, app };
    this.send = { conversations: true, events: true, logs: false, metrics: false, system: true, ...send };
    this.flushMs = flushMs; this.maxQueue = maxQueue; this.maxBatch = maxBatch; this.ca = ca;
    // Optional certificate pin (SHA-256 fingerprint, hex with or without colons) for self-signed IP/LAN servers.
    this.pin = pinSha256 ? String(pinSha256).replace(/[^0-9a-f]/gi, '').toUpperCase() : null;
    this.q = { conversations: [], events: [], logs: [], metrics: [], system: [] };
    this.dropped = 0; this.backoff = 0; this.timer = null; this.lastError = null; this.lastSentAt = null;
  }
  _push(kind, item) {
    if (!this.send[kind]) return false;
    const total = this._count();
    // when the queue is full, drop the least important first (metrics, logs); audit records (conversations, events) are kept as long as possible
    if (total >= this.maxQueue) { (this.q.metrics.shift() || this.q.logs.shift() || this.q.system.shift() || this.q.events.shift() || this.q.conversations.shift()); this.dropped++; }
    this.q[kind].push(item); return true;
  }
  _count() { return this.q.conversations.length + this.q.events.length + this.q.logs.length + this.q.metrics.length + this.q.system.length; }
  // One prompt + response turn with the model and provider used. Pass the text exactly as the user and the model saw it.
  conversation(turn) { return this._push('conversations', { ...turn, id: turn.id || crypto.randomUUID(), ts: turn.ts || new Date().toISOString() }); }
  access(action, d = {}) { return this.event({ kind: 'access', action, ...d }); }
  modelChange(action, d = {}) { return this.event({ kind: 'model_change', action, ...d }); }
  killSwitch(action, d = {}) { return this.event({ kind: 'kill_switch', action, ...d }); }
  systemEvent(action, d = {}) { return this.event({ kind: 'system', action, ...d }); }
  log(level, message, { source, attrs, ts } = {}) { return this._push('logs', { id: crypto.randomUUID(), ts: ts || new Date().toISOString(), level, source, message: String(message), attrs }); }
  event(ev) { return this._push('events', { ...ev, id: ev.id || crypto.randomUUID(), ts: ev.ts || new Date().toISOString() }); }
  metric(name, value, unit, labels) { return this._push('metrics', { id: crypto.randomUUID(), ts: new Date().toISOString(), name, value, unit, labels }); }
  system(snapshot) { return this._push('system', { id: crypto.randomUUID(), ts: new Date().toISOString(), ...snapshot }); }

  // Certificate pinning: read the server's certificate once, check its SHA-256 fingerprint against the pin, then use
  // exactly that certificate as the only trusted CA for real requests (full TLS verification still runs).
  async _pinnedCa() {
    if (!this.pin) return this.ca;
    if (this._pinCa) return this._pinCa;
    const pem = await new Promise((resolve, reject) => {
      const sock = tls.connect({ host: this.u.hostname.replace(/^\[|\]$/g, ''), port: Number(this.u.port) || 443, servername: net.isIP(this.u.hostname) ? undefined : this.u.hostname, rejectUnauthorized: false, minVersion: 'TLSv1.3' }, () => {
        const cert = sock.getPeerCertificate(); sock.end();
        if (String(cert.fingerprint256 || '').replace(/:/g, '').toUpperCase() !== this.pin) return reject(Object.assign(new Error('The server certificate does not match the pinned fingerprint'), { code: 'CERT_PIN_MISMATCH' }));
        resolve('-----BEGIN CERTIFICATE-----\n' + cert.raw.toString('base64').match(/.{1,64}/g).join('\n') + '\n-----END CERTIFICATE-----\n');
      });
      sock.setTimeout(10000, () => sock.destroy(new Error('The server did not answer in time')));
      sock.on('error', (e) => reject(friendly(e)));
    });
    this._pinCa = pem; return pem;
  }
  async _request(method, path, body) {
    const ca = await this._pinnedCa();
    return new Promise((resolve, reject) => {
      const lib = this.u.protocol === 'https:' ? https : http;
      const payload = body ? zlib.gzipSync(Buffer.from(JSON.stringify(body))) : null;
      const req = lib.request(this.base + path, {
        method, timeout: 20000, minVersion: 'TLSv1.3', ca,
        headers: { authorization: 'Bearer ' + this.apiKey, accept: 'application/json', 'user-agent': `GT-Edge-Desktop/${this.device.app && this.device.app.version || '0'}`, ...(payload ? { 'content-type': 'application/json', 'content-encoding': 'gzip', 'content-length': payload.length } : {}) },
      }, (res) => {
        let data = ''; res.setEncoding('utf8'); res.on('data', (c) => (data += c));
        res.on('end', () => { let j = {}; try { j = JSON.parse(data || '{}'); } catch (_) {} resolve({ status: res.statusCode, body: j }); });
      });
      req.on('timeout', () => req.destroy(new Error('The server did not answer in time')));
      req.on('error', (e) => reject(friendly(e)));
      if (payload) req.write(payload); req.end();
    });
  }
  // "Test connection" button: checks address, TLS 1.3, key and device binding without sending any data.
  async testConnection() {
    const r = await this._request('GET', '/v1/ping');
    if (r.status === 200 && r.body.ok) return { ok: true, version: r.body.version, keyName: r.body.keyName, deviceId: r.body.deviceId };
    if (r.status === 401) throw new Error('The server did not accept this API key (wrong, or revoked). Ask your admin for a new key.');
    if (r.status === 426) throw new Error('The server needs HTTPS with TLS 1.3.');
    throw new Error(r.body.error || `Server answered with HTTP ${r.status}`);
  }
  async flush() {
    const take = (a) => a.splice(0, this.maxBatch);
    const batch = { schema: 2, sentAt: new Date().toISOString(), device: this.device, conversations: take(this.q.conversations), events: take(this.q.events), logs: take(this.q.logs), metrics: take(this.q.metrics), system: take(this.q.system) };
    const n = batch.conversations.length + batch.events.length + batch.logs.length + batch.metrics.length + batch.system.length;
    if (!n) return { sent: 0 };
    try {
      const r = await this._request('POST', '/v1/ingest', batch);
      if (r.status === 200) { this.backoff = 0; this.lastError = null; this.lastSentAt = new Date().toISOString(); return { sent: n, ...r.body }; }
      if (r.status === 400 || r.status === 413) { this.lastError = r.body.error || `HTTP ${r.status}`; return { sent: 0, dropped: n, error: this.lastError }; }   // bad data: don't retry forever
      throw new Error(r.body.error || `HTTP ${r.status}`);
    } catch (e) {
      // put it back (front of the queue) and back off: 5 s, 10 s, 20 s ... up to 10 min. Records carry ids, so re-sending is safe.
      for (const k of ['conversations', 'events', 'logs', 'metrics', 'system']) this.q[k].unshift(...batch[k]);
      this.backoff = Math.min(this.backoff ? this.backoff * 2 : 5000, 600000); this.lastError = e.message;
      return { sent: 0, error: e.message, retryInMs: this.backoff };
    }
  }
  start() {
    if (this.timer) return;
    const tick = async () => { await this.flush(); this.timer = setTimeout(tick, this.backoff || this.flushMs); if (this.timer.unref) this.timer.unref(); };
    this.timer = setTimeout(tick, this.flushMs); if (this.timer.unref) this.timer.unref();
  }
  async stop() { clearTimeout(this.timer); this.timer = null; await this.flush(); }
  status() { return { queued: this._count(), dropped: this.dropped, lastError: this.lastError, lastSentAt: this.lastSentAt }; }
}
function friendly(e) {
  const m = { ENOTFOUND: 'Server address not found', ECONNREFUSED: 'The server refused the connection', ETIMEDOUT: 'The server did not answer in time', CERT_HAS_EXPIRED: 'The server certificate has expired', DEPTH_ZERO_SELF_SIGNED_CERT: 'The server uses a self-signed certificate', ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION: 'The server does not support TLS 1.3', ERR_SSL_UNSUPPORTED_PROTOCOL: 'The server does not support TLS 1.3' };
  const err = new Error(m[e.code] || e.message); err.code = e.code; return err;
}
module.exports = { ObsClient };
