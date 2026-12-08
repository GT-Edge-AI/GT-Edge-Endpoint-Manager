# Endpoint profiles (0.6.5)

An endpoint profile says what a GT Edge Desktop app may use. Admins manage profiles in the console under **Endpoints**; each saved change is a new version, signed by this server. A profile reaches Desktop in three ways:

1. in an encrypted Desktop config file (API keys, Connect Desktop, choose the profile, Create Desktop config),
2. at one-time enrollment (the API key is created with the profile),
3. on every sync: `GET /v1/profile` (below). Change a device's profile under **API keys**; the console shows whether each device has the latest version.

The Deployment country must be locked first: a profile's data mode is this server's locked mode or stricter (US Military under US Business; Private Mode under any mode). Never wider.

## Profile

```json
{
  "dataMode": "us",                       // the server's locked mode, "usmil" (under "us") or "private"
  "localModelsOnly": false,               // always true in Private Mode
  "models": { "allow": ["llama-3.2-3b", "..."], "custom": ["ollama:llama3.2:3b"] },
  "engines": ["llamacpp", "ollama", "remote"],
  "providers": ["openai", "..."],         // inference providers (not in US Military, Private Mode or local only)
  "fedramp": ["F1603047866"],             // US Military only: FedRAMP authorized services
  "telemetry": { "enabled": true, "level": "warn", "conversations": true, "systemEvents": true, "accessLogs": true, "modelChanges": true },
  "updates": { "channel": "stable", "pinnedVersion": "" },     // stable | beta | pinned (with a version such as 4.3.65)
  "features": { "documents": true, "serverDocuments": true, "webSearch": false, "imageGeneration": true, "videoGeneration": false, "agents": true, "customLogo": false },
  "limits": { "maxTokens": 8192, "contextSize": 8192, "monthlyBudgetUsd": 0, "budgetHardStop": true },
  "lockSettings": true,                   // users cannot change these settings in Desktop
  "notes": "",
  "allowChineseModels": false             // fixed
}
```

- **Models** come from GT Edge Desktop's own catalog (`src/lib/catalog.js`); **providers** from Desktop's provider list without China-based providers; **FedRAMP** from Desktop's FedRAMP list. The server's copy is `src/geo/endpoint-catalog.json`, built by `scripts/build-endpoint-catalog.js`.
- **Chinese model families** (for example Qwen, DeepSeek, Kimi, GLM, MiniMax, ERNIE, Hunyuan, Doubao, Yi, InternLM, Baichuan) are never offered and are refused as custom models.
- Web search is only possible in US Business (as in Desktop). Engines without `remote` mean local models only.

## Required and locked sending (0.6.6)

A profile may carry `send: { required, locked }` (console: "Require conversations be sent"). `required` forces `telemetry.enabled` and `telemetry.conversations` on and locks the send settings in Desktop; see docs/DESKTOP_CONFIG.md section 4.1. Profiles made before 0.6.6 have no `send` and behave as before.

## Signed document

Desktop receives an envelope `{ documentJson, document, signature, alg: "Ed25519" }`. `documentJson` is the exact JSON text that was signed; `document` is the same, parsed. It looks like:

```json
{ "type": "gt-edge-em-endpoint-profile", "v": 1, "profileId": "prof_...", "name": "Finance laptops", "version": 3,
  "issuedAt": "...", "serverId": "srv_...", "deployment": { "country": "US", "mode": "us" }, "signerKeyId": "...", "profile": { ... } }
```

`signature` is Ed25519 (base64url) over the UTF-8 bytes of `documentJson` (verify those bytes, then use `JSON.parse(documentJson)`; do not re-serialize `document`), with the server's config signing key, the same key that signs Desktop config files (its public key and ID are in the config file). Desktop must verify it, check `serverId` and that `version` is not lower than the one it has, and refuse anything else.

## Sync

`GET /v1/profile` with `Authorization: Bearer <API key>` and optionally `If-None-Match: "<version>"`:

- `200 { profile: { documentJson, document, signature, alg }, version, serverIntegrity }`,
- `304` when the version is unchanged,
- `200 { profile: null }` when no profile is assigned.

Every ingest answer also carries `profileVersion` (so Desktop knows when to sync) and `serverIntegrity` (`verified`, `unsigned`, `tampered`; Desktop should stop sending and warn on `tampered`; see [TAMPER.md](TAMPER.md)).

## Admin API

`GET /api/profiles`, `GET /api/profiles/catalog`, `POST /api/profiles`, `GET|PUT /api/profiles/:id`, `POST /api/profiles/:id/archive` (only with no devices), `PUT /api/keys/:id/profile` `{ profileId }`. Every change is in the audit trail (`profile.create`, `profile.update` with before and after, `profile.archive`, `profile.assign`).

## Planned: log collection rules per location (not in 0.6.5)

Requested 2026-12-07; designed but not built. The Endpoint Manager will hold the list of log items to collect from Desktop apps, set per physical location. Profiles were designed so this can be added without changing them:

- **Where the rules live.** Two new tables in the Endpoint Manager database: `locations` (name, country, address) and versioned `collection_rules` per location (the items to collect, for example conversations, system events, access logs, model changes, API calls, network, usage, metrics, engine logs, with a level). Each device's API key gets a `location_id` next to its `profile_id`. Admins edit the rules in the console (Endpoints, Locations). Changing them is data, not code.
- **How Desktop gets them.** Same as profiles: a signed document (type `gt-edge-em-collection-rules`, signed with the config signing key, verified over `documentJson`) in the Desktop config file, at enrollment, and on sync with `GET /v1/collection` (`If-None-Match`, `304`). Ingest answers carry `collectionVersion` so Desktop knows when to sync. Desktop collects only the listed items and pushes them over the existing `/v1/ingest`. The server never pulls. The server also drops items that are not on the device's current list, so a Desktop that ignores the rules still cannot send more.
- **Where it overlaps with a profile.** The profile's `telemetry` block stays the outer limit, and the location's rules can only narrow it. The stricter of the two always applies.
- **Audit trail.** `location.create`, `location.update`, `collection.update` (before and after, with the version), `collection.assign` and `location.assign` go into the append-only, hash-chained admin audit log. The version each device last fetched is recorded and shown in the console.
