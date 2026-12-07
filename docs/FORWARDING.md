# Log forwarding to SIEM and log-collection tools (0.6.0)

GT Edge Endpoint Manager can pass the audit trail on to the security tools an organisation already runs. Everything is configured in the web console under **Settings, Log forwarding (SIEM)**: one tile per destination, a **Test** button for each, and no code, SQL, command line or configuration file.

| Destination | Transport | Authentication | Format |
|---|---|---|---|
| Splunk (Enterprise or Cloud) | HTTP Event Collector, `POST /services/collector/event` over HTTPS | `Authorization: Splunk <HEC token>` | HEC JSON events, `sourcetype` `gtedge_em:<record type>`, `source` `gt-edge-endpoint-manager`, optional index |
| Datadog | Logs intake v2, `https://http-intake.logs.<site>/api/v2/logs` (US1, US3, US5, EU, AP1, AP2, US1-FED, or a custom intake address) | `DD-API-KEY` | JSON array; `ddsource` `gt-edge-endpoint-manager`, `service`, `ddtags` (`category:`, `type:` and your own tags), `status` from the log level |
| Sumo Logic | Hosted collector HTTP Logs source over HTTPS | the source address (it contains the token, so it is stored as a secret) | one JSON event per line; `X-Sumo-Category` (default `gtedge-em/server`), `X-Sumo-Name`, `X-Sumo-Host` |
| IBM QRadar | Syslog over TLS (QRadar "TLS Syslog" protocol, port 6514 by default) | server certificate verification | RFC 5424 header with a LEEF 2.0 payload (`LEEF:2.0|GT Edge AI|GT Edge Endpoint Manager|<version>|<category>.<kind>|x09|...`), one message per line by default |
| Elastic (Elasticsearch, Elastic Cloud) | `_bulk` over HTTPS | `Authorization: ApiKey <encoded key>` | ECS-shaped documents, `create` into an index or data stream (default `logs-gtedge_em-default`), document `_id` = record id |
| Syslog | RFC 5424 over TLS (RFC 5425), octet-counting framing by default | server certificate verification | RFC 5424, structured data `[gtedgeem@32473 id seq category device]`, message = the event as JSON |
| Webhook | HTTPS `POST` | optional `Authorization` header; optional signing secret | `{source, product, serverVersion, batchId, sentAt, count, events: [...]}`; `Idempotency-Key` and `X-GTEdge-EM-Batch-Id` = batch id; `X-GTEdge-EM-Signature: sha256=<HMAC-SHA256(secret, X-GTEdge-EM-Timestamp + "." + body)>` |

The transports, authentication headers and formats are the same as those of the GT Edge Desktop forwarders (Desktop 4.3.42 and later), so existing SIEM inputs and parsing rules for Desktop can be reused; the server adds the audit-trail fields described below.

## What is sent

Each destination has its own choice of record types:

| Record type | Contents | Default when turned on |
|---|---|---|
| Server audit trail | the server's own audit records: sign-ins, failed sign-ins, console changes, API key management, verification, retention, forwarding changes and failures | on |
| AI conversations | model, provider, engine, user, tokens, timing, outcome, SHA-256 fingerprints of prompt and response | on (without text) |
| Events | access, model changes, kill switch, system events, per-request usage | on |
| API calls and network activity | method, endpoint (query strings already stripped), status, duration | on |
| Application logs | from a minimum level (default `warn`) | on |
| Metrics | name, value, unit, labels | off |
| System snapshots | operating system, CPU, memory, GPUs, disks, engines | off |

Every event carries the stored record unchanged, plus its position in the tamper-evident chain:

```json
{ "id": "dev-1:conversation:c1t1", "seq": 42, "category": "conversation", "type": "conversation", "ts": "2026-12-05T22:10:00.000Z",
  "receivedAt": "2026-12-05T22:10:01.120Z", "deviceId": "dev-1", "level": null, "kind": "turn", "name": "llama3.2:3b",
  "message": "llama3.2:3b (Meta) · 83 tokens", "value": null, "actor": "ana@example.com", "model": "llama3.2:3b", "provider": "Meta",
  "conversationId": "conv-100", "data": { "model": { "id": "llama3.2:3b", "engine": "ollama" }, "promptTokens": 52, "completionTokens": 31,
  "promptSha256": "…", "responseSha256": "…", "contentHidden": true }, "hash": "…", "prevHash": "…",
  "source": "gt-edge-endpoint-manager", "product": "GT Edge Endpoint Manager", "serverVersion": "0.6.0" }
```

`id` is unique and stable: use it to remove duplicates (Elastic does this automatically through the document id). `seq`, `hash` and `prevHash` let an auditor match a forwarded event to the record in GT Edge Endpoint Manager and to an export or integrity check.

## Conversation text

Prompts and responses are **not sent** unless an administrator turns on "Also send conversation text" for that destination and confirms it. Without the opt-in, a destination receives exactly what the `security` role sees: metadata, model, tokens and fingerprints, marked `contentHidden: true`. With the opt-in, the text is sent as stored (already redacted when `OBS_REDACTION` is `pii` or `custom`), the server's redaction rules are applied again before sending, and each text field is limited to 32 KB (`forwardTruncated: true` when shortened). Turning the opt-in on or off is written to the audit log (`forwarding.content_enabled`, `forwarding.content_disabled`). When `OBS_CAPTURE_CONTENT=false`, no text exists to send.

## Delivery

- Records are read from the hash-chained store in sequence order. Each destination has its own position (cursor); it moves forward only after the destination has accepted a batch (HTTP 2xx, Elastic item status 2xx or 409, or the TLS syslog stream closed cleanly).
- Delivery is **at least once**. After a failure or a restart a batch may be sent again, always with the same `id` values.
- A failed batch is retried with exponential backoff: 5 seconds, doubling up to 15 minutes, with jitter. **Send now** retries immediately.
- The backlog (records waiting for the destination), the last delivery, the last error and the next attempt are shown on each tile and in the destination's panel.
- Batches hold up to 500 records and about 900 KB.
- Local retention does not remove records that an enabled destination has not received yet. When a destination cannot be repaired, **Skip waiting records** moves its position to the newest record; the skipped records stay in GT Edge Endpoint Manager and the skip is written to the audit log.
- When a destination is turned on, it starts with new records, or with all records stored on this server if you choose so. Archived records (in object storage) are not re-sent.

## Security

- **TLS only.** HTTPS addresses and syslog over TLS; plain HTTP, plain TCP and UDP syslog are not offered. Certificates are always verified. A destination with a private certificate authority can be given its CA certificate (PEM) under Advanced. TLS 1.2 or later by default; "Require TLS 1.3" is available per destination.
- **Credentials** (HEC token, Datadog API key, Sumo Logic source address, Elastic API key, webhook authorization header and signing secret) are encrypted with the server master key (AES-256-GCM) in the `forward_destinations` table, are never returned by the API (the console shows "saved"), never written to the server log and never written to the audit log. Error messages from a destination are cleaned of credentials before they are shown, logged or audited.
- **Audit log.** Every change (`forwarding.update`, with the old and new value of each plain setting and the names, not values, of changed credentials), every test (`forwarding.test`), the start of a failure (`forwarding.failed`), an hourly reminder while it lasts (`forwarding.failing`), recovery (`forwarding.recovered`) and skipped backlogs (`forwarding.skip_backlog`) are audit records in the hash chain, and are themselves forwarded.
- **Roles.** Only administrators can change destinations, run tests or skip a backlog. Auditors and security staff can see the status (never credentials).
- **Server switch.** `OBS_FORWARDING=false` turns the feature off for the whole server: nothing is forwarded and no destination can be turned on. `OBS_FORWARDING_INTERVAL_SECONDS` (default 5) sets how often new records are sent.
- **Outbound connections.** Forwarding is the server's only outbound connection to a log destination; it is made only to the addresses an administrator entered. Open those destinations in any outbound firewall.

## Setting up each destination

- **Splunk:** Settings, Data inputs, HTTP Event Collector, New token (optionally choose a default index). Enter the collector address (`https://<host>:8088`, or `https://http-inputs-<stack>.splunkcloud.com`) and the token.
- **Datadog:** Organization settings, API keys. Choose your site (the site in your Datadog address), paste the key.
- **Sumo Logic:** Collection, add a Hosted Collector, add an HTTP Logs and Metrics source, copy its address.
- **IBM QRadar:** Admin, Log Sources, add a log source of type "Universal LEEF" with protocol "TLS Syslog" (listen port 6514), then enter the QRadar host and port. QRadar's certificate must be trusted: add its CA under Advanced if it is self-signed.
- **Elastic:** create an API key with `create_doc` (and `auto_configure` for a new data stream) on the index or data stream; paste the encoded key.
- **Syslog:** point to a receiver with TLS enabled (for example rsyslog `imtcp` with `StreamDriver.Mode="1"`, syslog-ng `network(transport("tls"))`). Choose octet counting (RFC 5425) or one message per line to match the receiver.
- **Webhook:** any HTTPS endpoint. Verify `X-GTEdge-EM-Signature` with the signing secret and use `Idempotency-Key` to discard repeats.
