'use strict';
// 0.6.5 (Tom, Dec 7 1:47 PM): signed release manifest, checked at start and every few minutes.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const I = require('../src/codeintegrity');

function fakeRelease() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'gtem-int-'));
  for (const d of ['src', 'public', 'migrations', 'scripts', 'client', 'release']) fs.mkdirSync(path.join(root, d));
  fs.writeFileSync(path.join(root, 'src', 'a.js'), 'one'); fs.writeFileSync(path.join(root, 'public', 'b.js'), 'two'); fs.writeFileSync(path.join(root, 'package.json'), JSON.stringify({ version: require('../package.json').version }));
  fs.writeFileSync(path.join(root, 'package-lock.json'), '{}'); fs.writeFileSync(path.join(root, 'install-gt-edge-endpoint-manager.sh'), '#!/bin/bash');
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519'); const pub = publicKey.export({ format: 'der', type: 'spki' }).subarray(12).toString('base64url');
  fs.writeFileSync(path.join(root, 'release', 'trusted-keys.json'), JSON.stringify({ keys: [pub] }));
  const raw = Buffer.from(JSON.stringify(I.buildManifest(root))); fs.writeFileSync(path.join(root, 'release', 'manifest.json'), raw);
  fs.writeFileSync(path.join(root, 'release', 'manifest.sig'), crypto.sign(null, raw, privateKey).toString('base64url'));
  return { root, keys: [pub] };
}

test('verified, then tampered on a changed, added or removed file, or a bad signature; unsigned without a manifest', () => {
  const { root, keys } = fakeRelease();
  let r = I.check(root, { keys }); assert.equal(r.state, 'verified', r.reason); assert.ok(r.files >= 4); assert.equal(r.signer, I.keyId(keys[0]));
  fs.writeFileSync(path.join(root, 'src', 'a.js'), 'evil'); r = I.check(root, { keys }); assert.equal(r.state, 'tampered'); assert.deepEqual(r.changed, ['src/a.js']);
  fs.writeFileSync(path.join(root, 'src', 'a.js'), 'one'); fs.writeFileSync(path.join(root, 'src', 'x.js'), 'new'); r = I.check(root, { keys }); assert.deepEqual(r.added, ['src/x.js']);
  fs.rmSync(path.join(root, 'src', 'x.js')); fs.rmSync(path.join(root, 'public', 'b.js')); r = I.check(root, { keys }); assert.deepEqual(r.missing, ['public/b.js']);
  fs.writeFileSync(path.join(root, 'public', 'b.js'), 'two'); assert.equal(I.check(root, { keys }).state, 'verified');
  const other = crypto.generateKeyPairSync('ed25519').publicKey.export({ format: 'der', type: 'spki' }).subarray(12).toString('base64url');
  r = I.check(root, { keys: [other] }); assert.equal(r.state, 'tampered'); assert.match(r.reason, /signature does not verify/);
  assert.equal(I.check(root, { keys: [] }).state, 'unsigned');
  fs.rmSync(path.join(root, 'release', 'manifest.sig')); assert.equal(I.check(root, { keys }).state, 'unsigned');
  fs.rmSync(root, { recursive: true, force: true });
});

test('server behaviour: refuse to start, or read-only alert mode, audited once per change', async () => {
  const { root, keys } = fakeRelease(); fs.writeFileSync(path.join(root, 'src', 'a.js'), 'evil');
  const audits = []; const mk = (mode) => I.createIntegrity({ cfg: { tamperMode: mode, integrityIntervalSeconds: 60 }, store: null, root, keys, audit: async (k, a, d, m) => audits.push({ k, d, m }) });
  await assert.rejects(mk('refuse').startup(), /will not start/);
  const ro = mk('readonly'); await ro.startup(); assert.equal(ro.readOnly(), true); assert.equal(ro.publicState(), 'tampered'); assert.equal(ro.status().alertMode, true);
  await ro.run('periodic'); assert.equal(audits.filter((a) => a.k === 'integrity.tampered').length, 2, 'one entry per startup, none for an unchanged repeat');
  fs.writeFileSync(path.join(root, 'src', 'a.js'), 'one'); await ro.run('periodic'); assert.equal(ro.readOnly(), true, 'alert mode stays until restarted');
  const ok = mk('refuse'); await ok.startup(); assert.equal(ok.publicState(), 'verified'); assert.ok(audits.some((a) => a.k === 'integrity.verified'));
  fs.rmSync(root, { recursive: true, force: true });
});
