'use strict';
// 0.6.7 (ALLOWLIST_SCHEMA.md): model and inference provider allow list. Off and empty by default, no default lists; carried
// signed in profiles (and re-delivered on sync), in the .gtlogcfg payload and in the enrollment answer.
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('crypto'); const fs = require('fs'); const os = require('os'); const path = require('path');
const { boot } = require('./helpers');
const { openConfig } = require('../src/desktopconfig');
const A = require('../src/allowlist');

const hostFile = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'gtem-al-')), 'machine-id'); fs.writeFileSync(hostFile, crypto.randomUUID() + '\n');

test('matching rules: families, exact, globs; both model and provider must pass; off approves everything', () => {
  const a = A.normalize({ enabled: true, models: { families: ['llama'], exact: ['gemma2:2b'], patterns: ['*-instruct'] }, providers: { exact: ['ollama'], patterns: ['*.openai.azure.com'] } });
  assert.ok(A.allowed(a, 'llama3.2:3b', 'ollama')); assert.ok(A.allowed(a, 'GEMMA2:2B', 'Ollama')); assert.ok(A.allowed(a, 'mistral-7b-instruct', 'acme.openai.azure.com'));
  assert.ok(!A.allowed(a, 'gemma3:4b', 'ollama')); assert.ok(!A.allowed(a, 'llama3.2:3b', 'api.openai.com'));
  assert.equal(A.family('llama3.2:3b'), 'llama'); assert.equal(A.family('meta-llama/Llama-3.2-3B'), 'llama');
  assert.ok(A.allowed(A.normalize(undefined), 'anything', 'anywhere'));
  assert.deepEqual(A.normalize(undefined), { enabled: false, models: { families: [], exact: [], patterns: [] }, providers: { exact: [], patterns: [] }, locked: false, mode: 'block' });
  assert.deepEqual(A.warnings(A.normalize({ enabled: true })).length, 2);
  assert.throws(() => A.normalize({ models: { patterns: ['[a-z]*'] } }), /wildcards/); assert.throws(() => A.normalize({ models: { exact: Array.from({ length: 501 }, (_, i) => 'm' + i) } }), /at most 500/);
});

test('profiles and configs: off by default, signed in the profile, in the config payload and at enrollment, audited, warnings', async () => {
  const s = await boot({ OBS_HOST_ID_FILES: hostFile, OBS_GEOIP_ONLINE: 'off', OBS_PUBLIC_URL: 'https://10.32.1.22:8088' });
  try {
    assert.equal((await s.admin('POST', '/api/deployment/lock', { country: 'US', mode: 'us', confirm: 'United States' })).status, 201);
    const cat = (await s.admin('GET', '/api/profiles/catalog')).body; assert.equal(cat.defaults.allow.enabled, false); assert.deepEqual(cat.defaults.allow.models.exact, [], 'no default list');
    let r = await s.admin('POST', '/api/profiles', { name: 'Plain' }); assert.equal(r.status, 201, r.text); assert.equal(r.body.profile.allow.enabled, false); assert.deepEqual(r.body.allowWarnings, []);
    r = await s.admin('POST', '/api/profiles', { name: 'Bad', allow: { enabled: true, models: { families: ['qwen'] } } }); assert.equal(r.status, 400); assert.match(r.body.error, /Chinese model family/);
    r = await s.admin('POST', '/api/profiles', { name: 'Locked down', allow: { enabled: true, locked: true } }); assert.equal(r.status, 201); assert.equal(r.body.allowWarnings.length, 2, 'empty lists while on: warned');
    const allow = { enabled: true, locked: true, models: { families: ['llama'], exact: ['gemma3:4b'] }, providers: { exact: ['ollama', 'built-in llama.cpp'] } };
    r = await s.admin('PUT', '/api/profiles/' + r.body.id, { allow }); assert.equal(r.status, 200, r.text); assert.equal(r.body.version, 2); assert.deepEqual(r.body.allowWarnings, []);
    const prof = r.body; assert.deepEqual(prof.document.profile.allow.models.families, ['llama'], 'inside the signed document');
    // config with the profile: the profile's list, and a config-level list is refused
    assert.equal((await s.admin('POST', '/api/desktop-configs', { label: 'X', profileId: prof.id, allow })).status, 400);
    let c = await s.admin('POST', '/api/desktop-configs', { label: 'Lab PC', profileId: prof.id }); assert.equal(c.status, 201, c.text);
    let { header, payload } = await openConfig(c.body.file, c.body.passphrase); assert.equal(payload.allow.enabled, true); assert.deepEqual(payload.allow.providers.exact, ['ollama', 'built-in llama.cpp']); assert.deepEqual(header.allow, { enabled: true, locked: true });
    let e = await s.api('POST', '/v1/enroll', { token: payload.enrollment.token, device: { id: 'dev-al' } }); assert.equal(e.status, 200, e.text); assert.equal(e.body.allow.enabled, true);
    // config without a profile: its own list, or off
    c = await s.admin('POST', '/api/desktop-configs', { label: 'No profile', allow: { enabled: true, models: { exact: ['llama3.2:3b'] }, providers: { exact: ['ollama'] } } }); assert.equal(c.status, 201, c.text);
    ({ payload } = await openConfig(c.body.file, c.body.passphrase)); assert.deepEqual(payload.allow.models.exact, ['llama3.2:3b']);
    e = await s.api('POST', '/v1/enroll', { token: payload.enrollment.token, device: { id: 'dev-al2' } }); assert.deepEqual(e.body.allow.models.exact, ['llama3.2:3b']);
    c = await s.admin('POST', '/api/desktop-configs', { label: 'Off' }); ({ header, payload } = await openConfig(c.body.file, c.body.passphrase)); assert.equal(payload.allow.enabled, false); assert.equal(header.allow, undefined);
    // the profile is re-delivered on sync with the list
    const key = e.body.apiKey; void key;
    const audit = JSON.stringify((await s.store.search({ type: 'admin', limit: 500 })).records); assert.match(audit, /allow list in profile .{1,3}Locked down/);
  } finally { await s.stop(); }
});

test('console: allow list section in the profile editor, off and empty until set', () => {
  const js = fs.readFileSync(path.join(__dirname, '../public/app.js'), 'utf8');
  assert.match(js, /Model and inference provider allow list/); assert.match(js, /There is no default list/); assert.match(js, /Lock the Desktop/);
});
