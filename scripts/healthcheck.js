#!/usr/bin/env node
'use strict';
// Container health probe, run inside the app container by the Dockerfile HEALTHCHECK and by install.sh (0.6.2).
// The server speaks HTTPS (TLS 1.3, self-signed in IP / LAN mode) when OBS_TLS_CERT is set and plain HTTP behind the
// Cloudflare Tunnel otherwise, so the probe picks the matching scheme and does not verify the certificate (it only
// talks to itself on 127.0.0.1). Prints the /healthz JSON; exit 0 only when the server and its database report ok.
const port = Number(process.env.OBS_PORT || 8088);
const https = !!process.env.OBS_TLS_CERT;
const mod = require(https ? 'https' : 'http');
const req = mod.get({ host: '127.0.0.1', port, path: '/healthz', timeout: 4000, ...(https ? { rejectUnauthorized: false } : {}) }, (res) => {
  let body = ''; res.on('data', (d) => (body += d));
  res.on('end', () => {
    let ok = false; try { ok = res.statusCode === 200 && JSON.parse(body).ok === true; } catch (_) {}
    process.stdout.write(body.trim() + '\n'); if (!ok) process.stderr.write(`healthz answered HTTP ${res.statusCode}\n`);
    process.exit(ok ? 0 : 1);
  });
});
req.on('timeout', () => req.destroy(new Error('timed out')));
req.on('error', (e) => { process.stderr.write(`could not reach ${https ? 'https' : 'http'}://127.0.0.1:${port}/healthz: ${e.message}\n`); process.exit(1); });
