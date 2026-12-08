'use strict';
// 0.6.6 (Tom, Dec 8 12:08 AM): the response is stored with the prompt, shown in the table and the opened record, found by search, and exported.
// The Desktop (4.3.43+) sends one "conversation" event with userPrompt and modelResponse when the reply finishes; older payloads without a response still work.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const path = require('path');
const { boot } = require('./helpers');

let s; let key;
test.before(async () => { s = await boot(); key = (await s.admin('POST', '/api/keys', { name: 'resp' })).body.key; });
test.after(async () => { await s.stop(); });
const send = (body) => s.api('POST', '/v1/ingest', body, { authorization: 'Bearer ' + key });
const dev = { id: 'dev-r', name: 'Lab', hostname: 'lab', platform: 'linux', arch: 'x64', app: { name: 'GT Edge Desktop', version: '4.3.72' } };

test('Desktop shape (events, kind conversation, userPrompt + modelResponse) stores, shows, searches and exports the response', async () => {
  const r = await send({ schema: 2, sentAt: new Date().toISOString(), device: dev, events: [
    { id: 'u1', kind: 'conversation', ts: new Date().toISOString(), feature: 'chat', model: 'gemma2:2b', engine: 'Ollama', ok: true, requestId: 'rq1', userPrompt: 'what is a zebra', modelResponse: 'A zebra is a striped African equine.' },
    { id: 'u2', kind: 'conversation', ts: new Date().toISOString(), feature: 'chat', model: 'gemma2:2b', engine: 'Ollama', ok: true, requestId: 'rq2', userPrompt: 'old payload with no response field' },
  ] });
  assert.equal(r.status, 200, JSON.stringify(r.body)); assert.equal(r.body.accepted.conversations, 2, JSON.stringify(r.body));
  const list = await s.admin('GET', '/api/conversations');
  const a = list.body.turns.find((t) => t.data.promptChars === 15); const b = list.body.turns.find((t) => /old payload/.test(JSON.stringify(t.data.messages)));
  assert.equal(a.data.response, 'A zebra is a striped African equine.'); assert.equal(a.data.messages[0].content, 'what is a zebra');
  assert.equal(b.data.response, undefined, 'no response sent, none invented'); assert.equal(b.data.responseSha256, null);
  const hit = await s.admin('GET', '/api/conversations?q=' + encodeURIComponent('striped african'));
  assert.equal(hit.body.turns.length, 1, 'search finds text that is only in the response');
  const csv = await s.admin('GET', '/api/export?format=csv&type=conversation');
  const head = csv.text.split('\n')[0]; assert.match(head, /,prompt,response$/);
  assert.ok(csv.text.includes('A zebra is a striped African equine.')); assert.ok(csv.text.includes('user: what is a zebra'));
});

test('console: Response column, response in the opened record, 10 second auto-refresh with a pause toggle', () => {
  const html = fs.readFileSync(path.join(__dirname, '../public/index.html'), 'utf8'); const js = fs.readFileSync(path.join(__dirname, '../public/app.js'), 'utf8');
  assert.match(html, /<th>Prompt<\/th><th>Response<\/th>/);
  assert.equal((html.match(/Auto-refresh 10s/g) || []).length, 4, 'conversations and records screens, plus Metrics and Web activity (0.6.7)');
  assert.equal((html.match(/data-pause/g) || []).length, 4);
  assert.match(js, /AUTO_MS = 10000/); assert.match(js, /paused while typing/); assert.match(js, /paused while a record is open/);
  assert.match(js, /afterSeq/, 'refresh adds only newer rows, so filters, scroll and opened records stay');
  assert.match(js, /<b>model:<\/b> \$\{esc\(d\.response\)\}/);
});
