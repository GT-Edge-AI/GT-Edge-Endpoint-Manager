'use strict';
// Test helpers: a fresh PostgreSQL schema per test file, and a server on a random port.
// TEST_DATABASE_URL defaults to a local Postgres (see README "Tests").
const pg = require('pg');
const { start } = require('../src/server');
const { generateKey } = require('../src/crypto');

const TEST_DB = process.env.TEST_DATABASE_URL || 'postgres://obs@127.0.0.1:55432/obs_test';
const ADMIN = 'test-admin-token-' + Math.random().toString(36).slice(2);
const ENC = generateKey('t1');

async function resetDb() {
  const c = new pg.Client({ connectionString: TEST_DB }); await c.connect();
  await c.query('DROP SCHEMA public CASCADE; CREATE SCHEMA public;');
  await c.end();
}
async function boot(extraEnv = {}, opts = {}) {
  await resetDb();
  const env = { DATABASE_URL: TEST_DB, OBS_DB_SSLMODE: 'disable', OBS_PORT: '0', OBS_HOST: '127.0.0.1', OBS_ADMIN_TOKEN: ADMIN, OBS_ENCRYPTION_KEYS: ENC, OBS_LOG_LEVEL: 'error', ...extraEnv };
  const s = await start(env, { quiet: true, ...opts });
  s.base = `http://127.0.0.1:${s.port}`;
  s.api = async (method, path, body, headers = {}) => {
    const r = await fetch(s.base + path, { method, headers: { 'content-type': 'application/json', ...headers }, body: body == null ? undefined : JSON.stringify(body), redirect: 'manual' });
    const text = await r.text(); let json = null; try { json = JSON.parse(text); } catch (_) {}
    return { status: r.status, body: json, text, headers: r.headers };
  };
  s.admin = (method, path, body) => s.api(method, path, body, { authorization: 'Bearer ' + ADMIN });
  s.sql = async (q, p) => { const c = new pg.Client({ connectionString: TEST_DB }); await c.connect(); try { return (await c.query(q, p)).rows; } finally { await c.end(); } };
  return s;
}
const sample = (deviceId = 'dev-1', extra = {}) => ({
  schema: 2, sentAt: new Date().toISOString(),
  device: { id: deviceId, name: 'Lab Mac', hostname: 'lab-mac', platform: 'darwin', arch: 'arm64', os: 'macOS 15.2', app: { name: 'GT Edge Desktop', version: '4.3.43', edition: 'Desktop' } },
  conversations: [
    { id: 'c1t1', ts: new Date(Date.now() - 120e3).toISOString(), conversationId: 'conv-100', turn: 1, actor: 'ana@example.com', feature: 'chat',
      model: { id: 'llama3.2:3b', provider: 'Meta', engine: 'ollama', version: '3.2', quantization: 'Q4_K_M' },
      prompt: [{ role: 'system', content: 'You are a helpful assistant.' }, { role: 'user', content: 'Summarize the Q3 contract for Acme. Contact me at ana@example.com or 555-123-4567.' }],
      response: 'The Q3 contract with Acme renews on 1 October. Card on file 4111 1111 1111 1111.', promptTokens: 52, completionTokens: 31, ttftMs: 210, totalMs: 4100, finishReason: 'stop', ok: true },
    { id: 'c1t2', ts: new Date(Date.now() - 60e3).toISOString(), conversationId: 'conv-100', turn: 2, actor: 'ana@example.com',
      model: { id: 'gemma-3-4b-it', provider: 'Google', engine: 'llamacpp' }, prompt: 'And the renewal price?', response: 'The renewal price is unchanged.', promptTokens: 8, completionTokens: 7, ok: true },
  ],
  events: [
    { id: 'e-sys', kind: 'system', action: 'app:start', ts: new Date().toISOString(), message: 'GT Edge Desktop 4.3.43 started' },
    { id: 'e-in', kind: 'access', action: 'login', actor: 'ana@example.com', method: 'Local (desktop app)', sessionId: 's1' },
    { id: 'e-role', kind: 'access', action: 'role_change', actor: 'tom@example.com', targetUser: 'ana@example.com', fromRole: 'user', toRole: 'admin' },
    { id: 'e-model', kind: 'model_change', action: 'default_changed', actor: 'ana@example.com', model: { id: 'gemma-3-4b-it', provider: 'Google' }, from: 'llama3.2:3b' },
    { id: 'e-kill', kind: 'kill_switch', action: 'activate', scope: 'all', actor: 'tom@example.com', reason: 'Suspected data leak, apiKey=hunter2' },
    // troubleshooting events: API calls, network activity, per-request usage
    { id: 'e-api', kind: 'api', action: 'chat.completions', method: 'POST', url: 'http://localhost:11434/v1/chat/completions?api_key=abc123', status: 200, durationMs: 4100, headers: { authorization: 'Bearer abcdefghijklmnop' }, body: { prompt: 'secret prompt' } },
    { id: 'e-net', kind: 'network', action: 'connect', host: 'example.org' },
    { id: 'e-use', kind: 'usage', engine: 'ollama', model: 'llama3.2:3b', totalTokens: 83 },
  ],
  logs: [{ id: 'l1', level: 'error', source: 'engine', message: 'llama.cpp server exited with code 1', attrs: { code: 1, apiKey: 'should-not-be-stored' } }],
  metrics: [{ id: 'm1', name: 'cpu.usage', value: 37.5, unit: '%' }],
  system: { id: 'sys-' + deviceId, os: { name: 'macOS', version: '15.2', platform: 'darwin', arch: 'arm64' }, cpu: { model: 'Apple M3 Max', cores: 16, usage: 37.5 }, memory: { total: 68719476736, used: 34359738368 },
    gpus: [{ name: 'Apple M3 Max', util: 91 }], disks: [{ path: '/', total: 1e12, free: 4e11 }],
    engines: { ollama: { running: true, version: '0.5.4', models: ['llama3.2:3b'] }, llamacpp: { running: false } } },
  ...extra,
});
module.exports = { boot, resetDb, sample, ADMIN, ENC, TEST_DB };
