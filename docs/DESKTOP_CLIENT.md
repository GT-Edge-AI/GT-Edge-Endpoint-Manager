# GT Edge Desktop: opt-in sender to GT Edge Endpoint Manager (specification)

Audience: the GT Edge Desktop team. Implemented in GT Edge Desktop 4.3.43 (`src/lib/obs-sender.js`). The reference client in this repository is `client/gtedge-obs-client.js` (no dependencies, Node 18 or later, Electron main process). Wire format: [PROTOCOL.md](PROTOCOL.md).

## Principles

1. **Off by default.** Nothing is transmitted until the user enables it. Disabling stops transmission immediately and clears the queue.
2. **Push only.** The application transmits to the server. It opens no listening port and accepts no commands from the server.
3. **TLS 1.3 minimum.** `https://` addresses only, `minVersion: 'TLSv1.3'`. No plain HTTP, no TLS 1.2 fallback, no option to ignore certificate errors. An optional SHA-256 certificate fingerprint may be pinned for a self-signed LAN server.
4. **The user chooses what is sent**, per category (below).
5. **Conversation text is sent only when the user selects "Conversations"**, which is unselected by default even after the master switch is on.
6. **Never sent:** files and document contents, API keys, license key values, passwords. Items are scrubbed in the client before queueing; the server redacts again.

## Product name (server 0.6.5)

The server is called **GT Edge Endpoint Manager** from 0.6.5 (GT Log Server in 0.5.0 to 0.6.4, GT Edge Observability and Audit Server before). Nothing on the wire changed: the endpoints (`/v1/ping`, `/v1/ingest`, `/v1/info`), the request and response fields, the `gtobs_` API key prefix and the `Authorization: Bearer` / `X-API-Key` headers are the same. `GET /v1/ping` and `/v1/info` return `"product": "GT Edge Endpoint Manager"` and `"productId": "gt-edge-endpoint-manager"`; the client must not compare the product text. New in 0.6.5: `GET /v1/profile` (endpoint profiles, [ENDPOINT_PROFILES.md](ENDPOINT_PROFILES.md)) and `serverIntegrity` / `profileVersion` in every ingest answer ([TAMPER.md](TAMPER.md)).

## Settings (Settings, GT Edge Endpoint Manager)

| Control | Details |
|---|---|
| Send to a GT Edge Endpoint Manager | Master switch, off by default. |
| Server address | `https://obs.example.com` or `https://10.0.0.5:8088`. Anything other than `https://` is rejected. |
| API key | Begins with `gtobs_`. Stored in the operating system keychain (Electron `safeStorage`: macOS Keychain, Windows DPAPI, libsecret), never in a settings file, never returned to the page, never logged. |
| Certificate fingerprint (advanced) | Optional SHA-256 pin for a server with a self-signed certificate. |
| What to send | **Conversations**: the prompt and the response, with the model used for each. **System events**: application and engine logs, with a level selector. **Access logs**: sign-in and sign-out, role changes. **Model changes**. **Kill switch operations**. **API calls**: model requests (usage events) and the Network and API log. **System metrics** (every 60 seconds). **System information** (every 15 minutes and on change). |
| Test connection | Calls `GET /v1/ping` (no data sent). Reports success with the key name, or the specific fault: address not found, refused, server does not support TLS 1.3, certificate not trusted or fingerprint mismatch, key unknown or revoked, key belongs to another computer. |
| Status line | For example "Last sent 2 min ago, 0 waiting". |
| Device id | Read-only; allows the administrator to match keys to computers. |
| Show what is sent | The last 100 queued items, read-only, with long text shortened. |

## Wire format used by 4.3.43

Requests use `schema: 1` or `schema: 2`; both are accepted. Conversation turns are sent in the `events` list with `kind: "conversation"`; the server stores them as conversation records exactly as it does for a top-level `conversations` list.

| Category (checkbox) | Item sent |
|---|---|
| Conversations | `{ id, ts, kind: "conversation", feature, model, engine, ok, userPrompt, modelResponse, requestId?, chatId?, agentId?, sessionId?, error? }` |
| Access logs | `{ id, ts, kind: "access", action, ... }` (the application's own events, as written by `observability.js`) |
| Model changes | `{ kind: "model_change", action: "models:use" \| "models:download" \| ..., ... }` |
| Kill switch operations | `{ kind: "kill_switch", action: "killswitch:...", ... }` |
| API calls | `{ kind: "usage", engine, model, promptTokens, completionTokens, totalTokens, ttftMs, totalMs, ok }` and `{ kind: "api_call", method, host, path, status, ms, bytesIn, bytesOut, direction, category, error? }` |
| System events | `logs` list: `{ id, ts, level, source, message, attrs? }` |
| System metrics | `metrics` list: `{ id, ts, name, value, unit?, labels? }` |
| System information | `system`: snapshot object as in PROTOCOL.md |

### Conversation field names

The Desktop sender uses **`userPrompt`** and **`modelResponse`**. The server accepts these as the canonical Desktop names and also accepts `prompt` and `response` (and `user_prompt`, `model_response`, `reply`) as aliases. `userPrompt` may be a string or a list of `{role, content}` messages.

| Field | Meaning |
|---|---|
| `model` | The model used for this turn: a string id (as sent by 4.3.43, for example `"llama3.2:3b"`) or an object `{id, provider, engine, version, quantization}`. |
| `engine` | `ollama` or `llamacpp`. The server uses it as the provider when no provider is given. |
| `chatId`, `sessionId` | Used as the conversation (thread) identifier when `conversationId` is absent. |
| `ok`, `error` | Whether the request succeeded. |

## Behaviour

- **Device id:** the existing per-installation `deviceId`.
- **Batching:** in-memory queue; flush every 15 seconds or at 2,000 items; gzip body; flush on quit (best effort, 3 seconds).
- **Offline:** up to 1,000,000 items (raised from 20,000 in 0.6.6; oldest metrics and informational logs dropped first, audit records last); retry with back-off from 5 seconds doubling to 10 minutes. After a long outage the client sends the backlog oldest first, in batches of up to 2,000, one after the other (not in parallel), and waits for each answer. A full 1,000,000 item backlog is 500 batches; the server writes about 15,000 items per second (measured, test/backlog.test.js), so it takes a few minutes at most. If the answer is `429`, wait for the `Retry-After` header (seconds) before the next batch, and never less than the back-off; `retryAfterSeconds` in the body says the same. Keep the queue on disk, not only in memory, when it grows past a few thousand items. Every item carries a UUID `id`; the server de-duplicates resends.
- **Errors:** `401` or `403` stop transmission and show a banner ("The server no longer accepts this key"); `400` discards the batch; `413` halves the batch; `429` waits for `Retry-After` (server busy or rate limit), `5xx` and network errors back off.
- **Server settings that ignore categories:** the administrator may configure the server to ignore metrics, API calls or logs. The response reports them under `ignored`; the client need not react.

## Using the reference client

```js
const { ObsClient } = require('./gtedge-obs-client');
const obs = new ObsClient({
  url: settings.obsUrl, apiKey: await keychain.get('obs-api-key'), deviceId,
  device: { name: os.hostname(), hostname: os.hostname(), platform: process.platform, arch: process.arch, os: osLabel },
  app: { name: 'GT Edge Desktop', version: app.getVersion(), edition: 'Desktop' },
  send: { conversations: true, events: true, logs: true, metrics: true, system: true },
  pinSha256: settings.obsPin || undefined,
});
await obs.testConnection();
obs.conversation({ conversationId: chatId, actor: userEmail, model: { id: 'llama3.2:3b', provider: 'Meta', engine: 'ollama' }, userPrompt, modelResponse, ok: true });
obs.access('login', { actor: userEmail, method: 'local' });
obs.modelChange('default_changed', { actor: userEmail, model: { id: 'gemma-3-4b-it', provider: 'Google' }, from: 'llama3.2:3b' });
obs.killSwitch('activate', { actor: userEmail, scope: 'all', reason: 'policy' });
obs.event({ kind: 'api_call', method: 'POST', host: 'localhost:11434', path: '/v1/chat/completions', status: 200, ms: 4100 });
obs.metric('cpu.usage', 37.5, '%');
obs.start();
```

## Acceptance checks

1. New installation: the switch is off and no request reaches any server (verify with a proxy).
2. An `http://` address is refused. A server limited to TLS 1.2 fails the test with "does not support TLS 1.3".
3. A revoked key shows the key message; a valid key shows the key name.
4. With Conversations unselected, no conversation records reach the server. With it selected, each prompt and response arrives with the model id.
5. With "System metrics" unselected, no metric records arrive. With "API calls" unselected, no `usage` or `api_call` records arrive.
6. After a network outage of 10 minutes, queued items arrive once (no duplicates).
7. A conversation sent with `userPrompt` and `modelResponse` appears in the server's Conversations view with the model and provider.
