'use strict';
// 0.6.4 (Tom, Dec 7 1:20 PM): suggest the Deployment country from the server's public IP address.
// Country lookup is offline, from the DB-IP Lite country database bundled at image build time
// (IP to Country Lite by DB-IP, https://db-ip.com, licensed CC BY 4.0). Finding the public address:
//   1. OBS_SERVER_PUBLIC_IP, if set by the installer or the admin;
//   2. the host in OBS_PUBLIC_URL, when it is a public IP address;
//   3. optional, one HTTPS request to Cloudflare (US), https://1.1.1.1/cdn-cgi/trace, at most 3 seconds.
//      Off with OBS_GEOIP_ONLINE=off (air-gapped and FedRAMP sites). Nothing else is sent.
// When none works the sysadmin simply picks the country. The suggestion is never applied on its own.
const fs = require('fs');
const net = require('net');
const path = require('path');
const zlib = require('zlib');

const DB_FILE = path.join(__dirname, '..', 'vendor', 'dbip', 'dbip-country-lite.csv.gz');
const CREDIT = 'IP to Country Lite by DB-IP (https://db-ip.com), CC BY 4.0';

function v4(ip) { const p = ip.split('.').map(Number); return ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3]; }
function v6(ip) {
  if (ip.includes('.')) { const i = ip.lastIndexOf(':'); const n = v4(ip.slice(i + 1)); ip = ip.slice(0, i + 1) + (n >>> 16).toString(16) + ':' + (n & 0xffff).toString(16); }
  let [a, b] = ip.split('::'); const A = a ? a.split(':') : []; const B = b !== undefined ? (b ? b.split(':') : []) : [];
  const parts = b !== undefined ? [...A, ...Array(8 - A.length - B.length).fill('0'), ...B] : A;
  return parts.reduce((acc, h) => (acc << 16n) + BigInt(parseInt(h || '0', 16)), 0n);
}
function isPublic(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return !(a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) || a >= 224);
  }
  if (net.isIPv6(ip)) { const x = ip.toLowerCase(); return !(x === '::1' || x === '::' || x.startsWith('fe80') || x.startsWith('fc') || x.startsWith('fd') || x.startsWith('::ffff:')); }
  return false;
}
let table = null;
function load(file = DB_FILE) {
  if (table && table.file === file) return table;
  if (!fs.existsSync(file)) return null;
  const t = { file, s4: [], e4: [], c4: [], s6: [], e6: [], c6: [] };
  for (const line of zlib.gunzipSync(fs.readFileSync(file)).toString('utf8').split('\n')) {
    const [s, e, c] = line.split(','); if (!c) continue;
    if (net.isIPv4(s)) { t.s4.push(v4(s)); t.e4.push(v4(e)); t.c4.push(c.trim()); } else if (net.isIPv6(s)) { t.s6.push(v6(s)); t.e6.push(v6(e)); t.c6.push(c.trim()); }
  }
  table = t; return t;
}
function lookup(ip, file) {
  const t = load(file); if (!t) return null;
  const six = net.isIPv6(ip); if (!six && !net.isIPv4(ip)) return null;
  const n = six ? v6(ip) : v4(ip); const S = six ? t.s6 : t.s4; const E = six ? t.e6 : t.e4; const C = six ? t.c6 : t.c4;
  let lo = 0, hi = S.length - 1;
  while (lo <= hi) { const m = (lo + hi) >> 1; if (S[m] > n) hi = m - 1; else if (E[m] < n) lo = m + 1; else return /^[A-Z]{2}$/.test(C[m]) && C[m] !== 'ZZ' ? C[m] : null; }
  return null;
}
async function cloudflareTrace(timeoutMs = 3000) {
  const ac = new AbortController(); const t = setTimeout(() => ac.abort(), timeoutMs);
  try {
    const r = await fetch('https://1.1.1.1/cdn-cgi/trace', { signal: ac.signal }); if (!r.ok) return null;
    const kv = Object.fromEntries((await r.text()).split('\n').map((l) => l.split('=')).filter((x) => x.length === 2));
    return { ip: kv.ip && net.isIP(kv.ip) ? kv.ip : null, loc: /^[A-Z]{2}$/.test(kv.loc || '') && kv.loc !== 'XX' ? kv.loc : null };
  } catch (_) { return null; } finally { clearTimeout(t); }
}
// Returns { ip, ipSource, country, countrySource, online, database, credit, note }. Never throws.
async function suggest(cfg = {}, opts = {}) {
  const out = { ip: null, ipSource: null, country: null, countrySource: null, online: false, database: !!load(opts.file), credit: CREDIT, note: '' };
  const env = String(cfg.serverPublicIp || '').trim();
  let host = ''; try { host = new URL(cfg.publicUrl).hostname.replace(/^\[|\]$/g, ''); } catch (_) {}
  if (isPublic(env)) { out.ip = env; out.ipSource = 'OBS_SERVER_PUBLIC_IP'; } else if (isPublic(host)) { out.ip = host; out.ipSource = 'server address'; }
  let trace = null;
  if (!out.ip && cfg.geoipOnline !== false) {
    out.online = true; trace = await (opts.trace || cloudflareTrace)(opts.timeoutMs || 3000);
    if (trace && trace.ip) { out.ip = trace.ip; out.ipSource = 'Cloudflare (1.1.1.1/cdn-cgi/trace)'; }
  }
  if (out.ip) { const c = lookup(out.ip, opts.file); if (c) { out.country = c; out.countrySource = 'DB-IP Lite (offline)'; } }
  if (!out.country && trace && trace.loc) { out.country = trace.loc; out.countrySource = 'Cloudflare (1.1.1.1/cdn-cgi/trace)'; }
  if (!opts.keep) table = null;   // free the table; the suggestion is needed only until the country is locked
  if (!out.ip) out.note = cfg.geoipOnline === false ? 'Online lookup is off (OBS_GEOIP_ONLINE=off) and the server address is private, so please pick the country.' : 'The public address could not be found (offline or firewalled), so please pick the country.';
  else if (!out.country) out.note = out.database ? 'The address is not in the country database, so please pick the country.' : 'The country database is not installed in this image, so please pick the country.';
  return out;
}
module.exports = { suggest, lookup, isPublic, load, CREDIT, DB_FILE };
