'use strict';
// Mock SIEM endpoints for the forwarding tests: HTTPS (Splunk HEC, Datadog, Sumo Logic, Elastic, webhook) and syslog over TLS
// (QRadar, generic syslog), all with a certificate from a throwaway test CA, so the real TLS verification path is exercised.
const https = require('https');
const tls = require('tls');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

let pki = null;
function testPki() {
  if (pki) return pki;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gtem-siem-'));
  const run = (...a) => execFileSync('openssl', a, { cwd: dir, stdio: 'pipe' });
  run('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', 'ca.key', '-out', 'ca.crt', '-days', '2', '-subj', '/CN=GT Edge Endpoint Manager test CA');
  run('req', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', 'srv.key', '-out', 'srv.csr', '-subj', '/CN=localhost');
  fs.writeFileSync(path.join(dir, 'ext.cnf'), 'subjectAltName=DNS:localhost,IP:127.0.0.1\n');
  run('x509', '-req', '-in', 'srv.csr', '-CA', 'ca.crt', '-CAkey', 'ca.key', '-CAcreateserial', '-out', 'srv.crt', '-days', '2', '-extfile', 'ext.cnf');
  const rd = (f) => fs.readFileSync(path.join(dir, f), 'utf8');
  pki = { ca: rd('ca.crt'), cert: rd('srv.crt'), key: rd('srv.key') };
  fs.rmSync(dir, { recursive: true, force: true });
  return pki;
}

// HTTPS mock. respond(req, body) may return { status, body }; default 200 {}.
async function mockHttps(respond = () => ({ status: 200, body: '{}' })) {
  const p = testPki(); const requests = [];
  const server = https.createServer({ cert: p.cert, key: p.key, minVersion: 'TLSv1.2' }, (req, res) => {
    const chunks = []; req.on('data', (c) => chunks.push(c));
    req.on('end', async () => {
      const body = Buffer.concat(chunks).toString('utf8'); const entry = { method: req.method, url: req.url, headers: req.headers, body, tlsVersion: req.socket.getProtocol() };
      const r = (await respond(entry, requests)) || {};
      entry.status = r.status || 200; requests.push(entry);
      res.writeHead(entry.status, { 'content-type': 'application/json' }); res.end(r.body == null ? '{}' : typeof r.body === 'string' ? r.body : JSON.stringify(r.body));
    });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  return { url: `https://127.0.0.1:${server.address().port}`, ca: p.ca, requests, close: () => new Promise((r) => { server.closeAllConnections && server.closeAllConnections(); server.close(r); }) };
}

// Syslog over TLS mock: collects everything received; frames() parses octet-counting or newline framing.
async function mockSyslog() {
  const p = testPki(); let data = ''; const conns = [];
  const server = tls.createServer({ cert: p.cert, key: p.key, minVersion: 'TLSv1.2' }, (s) => { conns.push(s); s.setEncoding('utf8'); s.on('data', (d) => { data += d; }); s.on('error', () => {}); });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const frames = (mode) => {
    if (mode === 'newline') return data.split('\n').filter(Boolean);
    const out = []; let i = 0; const buf = Buffer.from(data);
    while (i < buf.length) { const sp = buf.indexOf(0x20, i); const n = Number(buf.slice(i, sp).toString()); out.push(buf.slice(sp + 1, sp + 1 + n).toString()); i = sp + 1 + n; }
    return out;
  };
  return { host: '127.0.0.1', port: server.address().port, ca: p.ca, frames, raw: () => data, close: () => new Promise((r) => { for (const c of conns) c.destroy(); server.close(r); }) };
}
module.exports = { mockHttps, mockSyslog, testPki };
