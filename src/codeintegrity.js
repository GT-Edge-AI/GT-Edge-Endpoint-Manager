'use strict';
// 0.6.5 (Tom, Dec 7 1:47 PM): code integrity. Each release carries release/manifest.json (SHA-256 of every code file) and
// release/manifest.sig (Ed25519 by the GT Edge release key, whose private key is never on a server). The server checks its
// files at start and every few minutes:
//   verified  the manifest is signed by a trusted release key and every file matches
//   unsigned  no signed manifest is present (a development checkout, or a build made before release signing was switched on)
//   tampered  the signature does not verify, or a covered file was changed, removed or added
// When tampered: at start the server refuses to run (OBS_TAMPER_MODE=refuse, the default) or starts in a locked read-only
// alert mode (OBS_TAMPER_MODE=readonly). Found while running, it switches to the read-only alert mode. Every state change is
// written to the hash-chained audit log, shown in the console, and returned to Desktop apps (serverIntegrity) so they can stop
// sending. Limits (docs/TAMPER.md): someone with root on the host can also change this checker or the trusted keys;
// the protection makes tampering much harder and leaves a trace, it cannot make a machine trust itself.
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..');
// Trusted GT Edge release keys (Ed25519 raw public keys, base64url). Kept in code and in the installer, and published in the
// README, so a changed key is visible in a diff. Empty until the release key is created (see docs/TAMPER.md).
const TRUSTED_KEYS = (() => { try { return JSON.parse(fs.readFileSync(path.join(ROOT, 'release', 'trusted-keys.json'), 'utf8')).keys || []; } catch (_) { return []; } })();
// APP: what the server runs (inside the container image), checked by the server itself.
// HOST: the installer and container definitions on the host, checked by the installer (--validate) against the same manifest.
const APP = ['src', 'public', 'migrations', 'scripts', 'client', 'release/trusted-keys.json', 'package.json', 'package-lock.json'];
const HOST = ['Dockerfile', 'docker-compose.yml', 'docker-compose.macos.yml', 'install-gt-edge-endpoint-manager.sh', 'deploy'];
const COVERED = [...APP, ...HOST];
const inApp = (f) => APP.some((a) => f === a || f.startsWith(a + '/'));
const SPKI_ED25519 = Buffer.from('302a300506032b6570032100', 'hex');
const sha256 = (b) => crypto.createHash('sha256').update(b).digest('hex');

function listFiles(root = ROOT, covered = COVERED) {
  const out = [];
  const walk = (rel) => {
    const abs = path.join(root, rel); let st; try { st = fs.lstatSync(abs); } catch (_) { return; }
    if (st.isSymbolicLink()) { out.push(rel); return; }
    if (st.isDirectory()) { for (const n of fs.readdirSync(abs).sort()) if (n !== 'node_modules' && !n.startsWith('.')) walk(path.posix.join(rel, n)); return; }
    if (st.isFile()) out.push(rel);
  };
  for (const c of covered) walk(c);
  return out.sort();
}
function hashFiles(root = ROOT, files) { const o = {}; for (const f of files) { try { o[f] = fs.lstatSync(path.join(root, f)).isSymbolicLink() ? 'symlink' : sha256(fs.readFileSync(path.join(root, f))); } catch (_) { o[f] = null; } } return o; }
function buildManifest(root = ROOT, extra = {}) {
  const files = listFiles(root); return { type: 'gt-edge-release-manifest', v: 1, product: require('./product').PRODUCT, version: require('../package.json').version, created: new Date().toISOString(), covered: COVERED, files: hashFiles(root, files), ...extra };
}
const keyId = (raw) => sha256(Buffer.from(raw, 'base64url')).slice(0, 16);
function verifySig(bytes, sigB64, keys) {
  for (const k of keys) {
    try { const pub = crypto.createPublicKey({ key: Buffer.concat([SPKI_ED25519, Buffer.from(k, 'base64url')]), format: 'der', type: 'spki' }); if (crypto.verify(null, bytes, pub, Buffer.from(sigB64.trim(), 'base64url'))) return keyId(k); } catch (_) {}
  }
  return null;
}
// One check. Returns { state, version, signer, changed, missing, added, checkedAt, files }.
function check(root = ROOT, { keys = TRUSTED_KEYS } = {}) {
  const r = { state: 'unsigned', version: null, signer: null, changed: [], missing: [], added: [], checkedAt: new Date().toISOString(), files: 0, trustedKeys: keys.map(keyId) };
  let raw, sig;
  try { raw = fs.readFileSync(path.join(root, 'release', 'manifest.json')); sig = fs.readFileSync(path.join(root, 'release', 'manifest.sig'), 'utf8'); } catch (_) { r.reason = 'no signed release manifest in this build'; return r; }
  const signer = verifySig(raw, sig, keys);
  if (!signer) { r.state = keys.length ? 'tampered' : 'unsigned'; r.reason = keys.length ? 'the release manifest signature does not verify with a trusted GT Edge release key' : 'no trusted release key is configured'; return r; }
  let m; try { m = JSON.parse(raw.toString('utf8')); } catch (_) { r.state = 'tampered'; r.reason = 'the release manifest cannot be read'; return r; }
  r.version = m.version; r.signer = signer;
  const want = Object.fromEntries(Object.entries(m.files || {}).filter(([f]) => inApp(f)));
  const now = listFiles(root, APP); const live = hashFiles(root, now);
  for (const [f, h] of Object.entries(want)) { if (!(f in live) || live[f] === null) r.missing.push(f); else if (live[f] !== h) r.changed.push(f); }
  for (const f of now) if (!(f in want)) r.added.push(f);
  r.files = Object.keys(want).length;
  r.state = r.changed.length || r.missing.length || r.added.length ? 'tampered' : 'verified';
  if (r.state === 'tampered') r.reason = `${r.changed.length} changed, ${r.missing.length} missing, ${r.added.length} added file(s)`;
  if (m.version !== require('../package.json').version && r.state === 'verified') { r.state = 'tampered'; r.reason = `the manifest is for version ${m.version}, this build says ${require('../package.json').version}`; }
  return r;
}

function createIntegrity({ cfg, store, log = () => {}, root = ROOT, keys = TRUSTED_KEYS, audit = null }) {
  const write = audit || ((k, a, d, m) => store.audit(k, a, d, m));
  let last = null; let alert = false; let timer = null;
  const sysA = { subject: 'server', method: 'system', role: 'admin' };
  const brief = (r) => ({ state: r.state, version: r.version, signer: r.signer, reason: r.reason || null, changed: r.changed.slice(0, 50), missing: r.missing.slice(0, 50), added: r.added.slice(0, 50), files: r.files });
  async function run(trigger) {
    const r = check(root, { keys }); const prev = last; last = r;
    if (r.state === 'tampered') alert = true;
    if (!prev || prev.state !== r.state || (r.state === 'tampered' && JSON.stringify(brief(prev)) !== JSON.stringify(brief(r)))) {
      const msg = r.state === 'verified' ? `Code integrity verified (${r.files} files, release ${r.version})` : r.state === 'unsigned' ? `Code integrity not verifiable: ${r.reason}` : `TAMPERING DETECTED: ${r.reason}.` + (trigger === 'startup' && cfg.tamperMode !== 'readonly' ? ' The server will not start.' : ' The server is in read-only alert mode.');
      try { await write('integrity.' + r.state, sysA, { ...brief(r), trigger }, msg); } catch (e) { log('error', 'integrity audit: ' + e.message); }
      log(r.state === 'tampered' ? 'error' : r.state === 'unsigned' ? 'warn' : 'info', msg);
    }
    return r;
  }
  async function startup() {
    const r = await run('startup');
    if (r.state === 'tampered' && cfg.tamperMode !== 'readonly') { const e = new Error(`Code integrity check failed (${r.reason}). The server will not start. Reinstall from a signed release, or set OBS_TAMPER_MODE=readonly to start in read-only alert mode for investigation.`); e.code = 'TAMPERED'; throw e; }
    if (r.state === 'unsigned' && cfg.requireSignedRelease) { const e = new Error(`Code integrity cannot be verified (${r.reason}) and OBS_REQUIRE_SIGNED_RELEASE is on. The server will not start.`); e.code = 'UNSIGNED'; throw e; }
    return r;
  }
  function start() { const s = Math.max(30, cfg.integrityIntervalSeconds || 300); timer = setInterval(() => run('periodic').catch((e) => log('error', 'integrity: ' + e.message)), s * 1000); timer.unref(); }
  function stop() { if (timer) clearInterval(timer); }
  const publicState = () => (alert ? 'tampered' : last ? last.state : 'unknown');
  const status = () => ({ state: publicState(), alertMode: alert, last: last ? brief(last) : null, checkedAt: last ? last.checkedAt : null, mode: cfg.tamperMode || 'refuse', intervalSeconds: Math.max(30, cfg.integrityIntervalSeconds || 300), trustedKeys: keys.map(keyId) });
  return { run, startup, start, stop, publicState, status, readOnly: () => alert };
}
module.exports = { createIntegrity, check, buildManifest, listFiles, hashFiles, verifySig, keyId, COVERED, APP, HOST };
