# GT Edge Endpoint Manager: ingest protocol (schema 2)

GT Edge Desktop applications **push** records to the server. The server does not connect to a Desktop application, does not poll and does not pull.

Schema 2 is the current version. Schema 1 request bodies (including those sent by GT Edge Desktop 4.3.43) remain accepted.

## Transport

| Item | Requirement |
|---|---|
| Endpoint | `POST {server}/v1/ingest` (the address is shown in the web console and with every new API key) |
| TLS | HTTPS with **TLS 1.3 as the minimum version**. Clients must refuse TLS 1.2 and earlier. Plain HTTP receives `426`. |
| Authentication | `Authorization: Bearer gtobs_...` (one API key per Desktop installation, issued in the web console). `X-API-Key` is also accepted. |
| Body | JSON, `Content-Type: application/json`, optional `Content-Encoding: gzip`. Default limits: 5 MB and 5,000 items per request (configurable). |
| Rate | 600 requests per key per minute by default (`OBS_RATE_LIMIT_PER_MIN`; a 1,000,000 item backlog is 500 batches of 2,000, so one key can flush it within a minute); `429` beyond that, with a `Retry-After` header (seconds). |
| Backpressure | At most 8 batches are written at the same time (`OBS_MAX_INGEST_INFLIGHT`); more get `429` with `Retry-After: 2`, and the Desktop sends the batch again after the wait. A resent batch is safe: items are de-duplicated by `id`. |

## Request body

```json
{
  "schema": 2,
  "sentAt": "2026-12-05T22:40:00.000Z",
  "device": {
    "id": "8b0b7f0e-...",
    "name": "Workstation 14", "hostname": "ws-14", "platform": "darwin", "arch": "arm64", "os": "macOS 15.2",
    "app": { "name": "GT Edge Desktop", "version": "4.3.43", "edition": "Desktop" }
  },
  "conversations": [ { "id": "uuid", "ts": "ISO-8601", "conversationId": "chat-77", "turn": 3, "actor": "ana@example.com",
      "model": { "id": "llama3.2:3b", "provider": "Meta", "engine": "ollama", "version": "3.2", "quantization": "Q4_K_M" },
      "userPrompt": "text or [{role, content}, ...]", "modelResponse": "text",
      "promptTokens": 52, "completionTokens": 31, "ttftMs": 210, "totalMs": 4100, "finishReason": "stop", "ok": true } ],
  "events":  [ { "id": "uuid", "ts": "ISO-8601", "kind": "access", "action": "login", "actor": "ana@example.com", "method": "local" } ],
  "logs":    [ { "id": "uuid", "ts": "ISO-8601", "level": "error", "source": "engine", "message": "llama.cpp server exited", "attrs": { "code": 1 } } ],
  "metrics": [ { "id": "uuid", "ts": "ISO-8601", "name": "cpu.usage", "value": 37.5, "unit": "%" } ],
  "system":  { "id": "uuid", "ts": "ISO-8601", "os": {}, "cpu": {}, "memory": {}, "gpus": [], "disks": [], "engines": {} }
}
```

Every list is optional. `system` may be one object or a list.

### Common rules

| Field | Rule |
|---|---|
| `id` | Letters, digits and `. _ : @ -`, up to 128 characters. Sender-assigned. A resend with the same `id` is de-duplicated. |
| `ts` | ISO-8601 or epoch milliseconds. Not more than one day in the future or ten years in the past. Defaults to the receive time. |
| `actor` | The person or principal responsible. Also read from `user` or `userId`. When absent the server records `device:<device id>`, so every record names who. |

### Conversation records (`conversations`, or an `events` item with `kind: "conversation"`)

GT Edge Desktop 4.3.43 sends conversation turns inside `events` with `kind: "conversation"`. The server files both forms identically.

| Field | Accepted names | Notes |
|---|---|---|
| Prompt | `userPrompt`, `prompt`, `user_prompt`, or `messages` | A string, or a list of `{role, content}` messages (system, user, assistant history). |
| Response | `modelResponse`, `response`, `model_response`, `reply` | A string. May be absent if the model failed (`ok: false`, `error`). |
| Model | `model` | **Required.** Either an object (`id`, `provider`, `engine`, `version`, `quantization`, `digest`) or a string model id (`"llama3.2:3b"`). |
| Provider | `model.provider`, `provider` | When absent, `engine` is used, otherwise `unknown`. |
| Thread | `conversationId`, `conversation_id`, `chatId`, `sessionId` | Groups turns of one conversation. |
| Other | `turn`, `feature`, `requestId`, `agentId`, `promptTokens`, `completionTokens`, `totalTokens`, `ttftMs`, `totalMs`, `finishReason`, `ok`, `error` | Optional. |

The server stores the text (unless `OBS_CAPTURE_CONTENT=false`), after optional redaction, together with a SHA-256 fingerprint of the prompt and of the response exactly as received. Text longer than `OBS_MAX_CONTENT_BYTES` (default 256 KB) is cut and marked `truncated`.

### Event records (`events`)

`kind` is required. Supported kinds:

| Kind | Purpose | Required | Typical fields |
|---|---|---|---|
| `access` | Sign-in, sign-out, failed sign-in, role change, permission change | `action` | `actor`, `method`, `sessionId`, `targetUser`, `fromRole`, `toRole`, `reason` |
| `model_change` | Model installed, removed, activated or set as default | `action` | `model` (id or object with `provider`), `from`, `actor` |
| `kill_switch` | Kill switch activation, deactivation or scope change | `action` | `scope`, `reason`, `actor` |
| `system` | Application start and stop, update, configuration change | none | `action`, `message` |
| `api_call` | A call made by the application (aliases: `api`, `http`, `request`) | none (defaults to method and category) | `method`, `host`, `path` or `url`, `status`, `ms` or `durationMs`, `bytesIn`, `bytesOut`, `direction`, `category`, `error` |
| `network` | Network activity | none (defaults like `api_call`) | `host`, `port`, `direction` |
| `usage` | One model request: engine, model, token counts, timings | none | `engine`, `model`, `promptTokens`, `completionTokens`, `totalTokens`, `ttftMs`, `totalMs`, `ok` |

API-call records keep who called what, where and how it went. Request and response bodies and headers are never stored, and query strings are replaced by `?[stripped]`. The server can be configured to ignore metrics, API calls or logs (`OBS_ACCEPT_METRICS`, `OBS_ACCEPT_API_CALLS`, `OBS_ACCEPT_LOGS`); ignored items are counted in the response, not rejected.

The AI OS sync envelope (`{schema, type:"event", id, deviceId, rev, payload}`) is unwrapped automatically.

### Logs, metrics and system snapshots

| Type | Required | Notes |
|---|---|---|
| `logs` | `message` | `level`: `trace`, `debug`, `info`, `warn`, `error`, `fatal` (default `info`). Message up to 16 KB. |
| `metrics` | `name`, numeric `value` | Suggested names: `cpu.usage`, `mem.used`, `mem.total`, `gpu.<n>.util`, `gpu.<n>.mem.used`, `disk.free`, `engine.ollama.up`, `engine.llamacpp.up`, `tokens.per_sec`. |
| `system` | none | Snapshot of the device. The newest is shown on the device page. |

System snapshot (recommended fields):

```json
{
  "os":     { "name": "macOS", "version": "15.2", "platform": "darwin", "arch": "arm64", "kernel": "24.2.0" },
  "cpu":    { "model": "Apple M3 Max", "cores": 16, "usage": 37.5, "load": [2.1, 1.8, 1.5] },
  "memory": { "total": 68719476736, "used": 34359738368 },
  "gpus":   [ { "name": "NVIDIA RTX 4090", "util": 91, "memTotal": 25769803776, "memUsed": 12884901888, "tempC": 71 } ],
  "disks":  [ { "path": "/", "total": 1000000000000, "free": 400000000000 } ],
  "engines": { "ollama": { "running": true, "version": "0.5.4", "models": ["llama3.2:3b"] }, "llamacpp": { "running": false } },
  "app": { "version": "4.3.43", "uptimeSec": 5400 }
}
```

## Redaction and privacy

1. In events, logs, metrics and API calls, fields whose names indicate a secret or free text (`password`, `secret`, `apiKey`, `authorization`, `cookie`, `privateKey`, `licenseKey`, `token`, `prompt`, `content`, `text`, `reply`) are replaced by `"[redacted]"`; token counts such as `promptTokens` are kept. Secret-like strings inside messages (bearer tokens, `apiKey=...` pairs, private keys) are also replaced.
2. Conversation text is stored only for conversation records, and only when `OBS_CAPTURE_CONTENT` is `true`. With `OBS_REDACTION=pii` (or `custom`), e-mail addresses, telephone numbers, national identifiers, payment card numbers, IBANs and secrets inside the text are replaced before storage; the number of replacements is recorded in the record. The fingerprints always cover the text as received.
3. Conversation text is visible only to the `admin` and `auditor` roles. Every read of conversation text is written to the audit log.

## Response

`200`:

```json
{ "ok": true, "accepted": { "conversations": 1, "events": 3, "logs": 1, "metrics": 1, "system": 1 }, "stored": 7, "duplicates": 0,
  "ignored": { "metrics": 0 }, "rejected": [ { "type": "log", "index": 3, "error": "log.message is required" } ], "chainHead": { "seq": 1042 } }
```

Invalid items are rejected individually; valid items in the same request are stored.

| Status | Meaning | Client action |
|---|---|---|
| 200 | Stored (check `rejected`) | Discard the batch |
| 400 | Body invalid | Discard the batch, log locally |
| 401 | Key missing, unknown or revoked | Stop sending, inform the user |
| 403 | Key belongs to another device | Stop sending, inform the user |
| 413 | Too large (over the body or item limit) | Split the batch (halve it) |
| 426 | Not HTTPS | Correct the address |
| 429 | Rate limit or server busy | Keep the batch, wait for `Retry-After` seconds (body: `retryAfterSeconds`), then continue |
| 5xx, network error | Temporary | Keep the batch, back off (5 s doubling to 10 min) |

## Connection test

`GET {server}/v1/ping` with the same header. No data is sent. `200 {"ok":true,"product":"GT Edge Endpoint Manager","productId":"gt-edge-endpoint-manager","version":"...","schema":2,"keyName":"...","deviceId":"..."|null}`. Before 0.5.0 `product` was "GT Edge Observability and Audit Server"; clients must not depend on the product text. `GET /v1/info` also lists `formerNames`.

## Keys and devices

An API key is bound to the first `device.id` that uses it, or to the device id given at issue. Use from another device returns `403`. Rotation issues a replacement for the same device and disables the previous key immediately.

## Integrity

Every stored record (conversation, event, log, metric, system snapshot and every administrative action) receives a sequence number and a hash:

```
hash = sha256_hex( prev_hash + "\n" + canonical([seq, id, device_id, type, ts, received_at, level, kind, name, message, value, data, actor, model, provider, conversation_id]) )
```

`canonical` is JSON with sorted object keys and no whitespace; `ts` and `received_at` are ISO-8601 UTC with milliseconds; `data` is the canonical JSON of the stored payload. Records written by version 0.1.0 (`hv` 1) use the same list without the last four fields and remain verifiable. The first record's `prev_hash` is 64 zeros. When retention removes the oldest records, the `seq` and `hash` of the last removed record are retained as an anchor, and verification begins there. `GET /api/verify` (or `sudo gt-edge-em verify`) recomputes the entire chain. Exports carry `prev_hash`, `hash` and `hv` per record, so an auditor can verify them offline with `scripts/verify-export.js`.

## Console view of conversations (0.6.6)

The Conversations screen has a Prompt and a Response column, shows the response in the opened thread, searches prompt and response text, and the CSV export has plain `prompt` and `response` columns (the text is also still inside `data`). A turn sent with no response is stored as such and shown as "none recorded". The Conversations and Records screens refresh every 10 seconds (indicator and pause toggle).

## Offline backlog report (0.6.6)

Optional, in the `device` block of any push (an empty heartbeat push is fine): `"backlog": { "ts", "count", "drainRateEps", "etaSeconds", "growing" }` (aliases `backlog_count`, `drain_rate_eps`, `backlog_eta_seconds`; also accepted as `telemetry.backlog`). `etaSeconds` is `null` when the host is not draining or the backlog is growing (`growing: true`). The server keeps the latest report per host and shows it on the Devices screen; send the metrics `backlog_count`, `drain_rate_eps` and `backlog_eta_seconds` as well for history.
