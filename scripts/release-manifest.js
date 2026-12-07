#!/usr/bin/env node
'use strict';
// 0.6.5: build and sign the release manifest (release/manifest.json + release/manifest.sig).
//   node scripts/release-manifest.js build                 writes release/manifest.json for this checkout
//   node scripts/release-manifest.js sign --key-file <f>    signs it with the GT Edge release key (PKCS#8 PEM, Ed25519)
//   node scripts/release-manifest.js sign --key-env NAME    or reads the PEM from an environment variable (for CI secrets)
//   node scripts/release-manifest.js verify                 checks this checkout as the server would
// Run by the release manager on a trusted machine, never on a server. The private key is never printed or written.
const fs = require('fs'); const path = require('path'); const crypto = require('crypto');
const I = require('../src/codeintegrity');
const ROOT = path.join(__dirname, '..'); const REL = path.join(ROOT, 'release');
const [cmd, ...a] = process.argv.slice(2); const opt = (n) => { const i = a.indexOf(n); return i >= 0 ? a[i + 1] : undefined; };
if (cmd === 'build') { fs.mkdirSync(REL, { recursive: true }); const m = I.buildManifest(ROOT); fs.writeFileSync(path.join(REL, 'manifest.json'), JSON.stringify(m, null, 1) + '\n'); console.log(`release/manifest.json: ${Object.keys(m.files).length} files, version ${m.version}`); }
else if (cmd === 'sign') {
  const pem = opt('--key-file') ? fs.readFileSync(opt('--key-file'), 'utf8') : opt('--key-env') ? process.env[opt('--key-env')] : null;
  if (!pem) { console.error('usage: release-manifest.js sign --key-file <pkcs8.pem> | --key-env <VAR>'); process.exit(2); }
  const key = crypto.createPrivateKey(pem); const raw = fs.readFileSync(path.join(REL, 'manifest.json'));
  const pub = crypto.createPublicKey(key).export({ format: 'der', type: 'spki' }).subarray(12).toString('base64url');
  const trusted = JSON.parse(fs.readFileSync(path.join(REL, 'trusted-keys.json'), 'utf8')).keys || [];
  if (!trusted.includes(pub)) { console.error(`this key (id ${I.keyId(pub)}) is not in release/trusted-keys.json`); process.exit(1); }
  fs.writeFileSync(path.join(REL, 'manifest.sig'), crypto.sign(null, raw, key).toString('base64url') + '\n'); console.log(`release/manifest.sig written (key id ${I.keyId(pub)})`);
} else if (cmd === 'verify') { const r = I.check(ROOT); console.log(JSON.stringify(r, null, 1)); process.exit(r.state === 'verified' ? 0 : 1); }
else { console.error('usage: release-manifest.js build | sign --key-file <f> | sign --key-env <VAR> | verify'); process.exit(2); }
