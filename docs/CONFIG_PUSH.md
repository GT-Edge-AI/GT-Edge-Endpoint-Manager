# Config push (0.6.7)

Config push sends approved **inference endpoints**, **agent templates** and **provider API keys** from the Endpoint Manager to GT Edge Desktop hosts. Hosts pull it when they check in (`GET /v1/profile`); nothing is pushed to a host from outside.

## How a host gets it

1. The host registers its own X25519 public key: `POST /v1/host-key {"publicKey": "<base64url 32 bytes>", "algorithm": "x25519"}` (device API key auth). The answer has `hostKeyId` and a short fingerprint.
2. On check-in, `GET /v1/profile` returns the profile as before plus `push` and `pushSignature` when anything is assigned to that host. The ETag is then `"<profile version>.<push version>"`; send it back as `If-None-Match` to get `304` when nothing changed. Hosts with nothing assigned get the old answer, unchanged.
3. `pushSignature` is Ed25519 over the canonical JSON of `push`, with the same config signing key that signs `.gtedge-config` files (its public key is in every config file header).
4. After applying, the host reports back with `POST /v1/push/ack {"version", "applied": {"endpoints", "templates", "keys": [{keyRef, keyVersion, fingerprint}]}, "removed": {"keys": [...]}, "errors": [...]}`.

## Keys

- Stored encrypted at rest with the server master key; never returned by any API after saving; masked in the console (optionally the last 4 characters); never written to logs, exports or the audit log.
- Delivered only wrapped to the host's registered key: X25519 (ephemeral) + HKDF-SHA256 + AES-256-GCM, alg `x25519-hkdf-sha256-aes256gcm`. The AES-GCM AAD binds the host key id, key ref, key version and provider, so a wrapped key cannot be replayed to another host, key or version. A host without a registered key gets no keys; the console shows why.
- Rotate creates a new version and re-wraps it for every assigned host on their next check-in. Revoke removes the key from every push and lists it under `push.revoked` until the host confirms removal (or for 90 days).
- Old versions are kept encrypted for audit and can be purged.

## Allow list gating

A host only gets endpoints, models and keys its signed allow list approves (see ALLOWLIST.md). When the host's allow list is off, it gets no endpoints or keys. Models not approved are dropped from an endpoint; an endpoint with no approved models is skipped. Every skip is recorded with its reason and shown under Config push, Hosts.

## Validation

Endpoint addresses must be `https` (plain `http` only for 127.0.0.1 / localhost), must not carry credentials or key-like query parameters, and headers must not contain secrets (Authorization, api-key, Bearer values and similar are rejected; use a provider key instead). Templates are JSON and are rejected if they contain anything that looks like a key.

## Assignments

Each endpoint, template or key is assigned to `all`, `user:<email>`, `host:<device id>` or `group:<id>`, with optional excludes; a host-level exclude wins.

## Console and API

Console: **Config push** tab. API (admin for changes, any signed-in role to read): `GET /api/push`, `POST/PUT/DELETE /api/inference-endpoints[/:id]`, `POST/PUT/DELETE /api/agent-templates[/:id]`, `POST /api/provider-keys`, `POST /api/provider-keys/:ref/rotate|revoke|purge-versions`, `PATCH /api/provider-keys/:ref {"showLast4"}`, `POST/PUT /api/groups[/:id]`, `PUT /api/assignments`.

Every change is in the admin audit log (`endpoint.*`, `template.*`, `provider_key.*`, `assignment.update`, `group.*`, `host_key.register`, `provider_key.deliver`, `push.keys_removed`), by reference only.

## Not in 0.6.7

The Desktop side ships with GT Edge Desktop; this release was tested against the contract with a simulated host, not a real Desktop build.
