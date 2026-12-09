# GT Edge Desktop config files (0.6.3)

The easiest and safest way to connect a GT Edge Desktop app: the admin creates an **encrypted, signed config file** in the console (Connect Desktop, or Settings, API keys, **Create Desktop config**) or with `sudo ./install-gt-edge-endpoint-manager.sh --desktop-config`. Desktop imports it (Observability, GT Edge Endpoint Manager, **Import config**), shows who signed it and the server certificate, and sets everything up in one click: the address, the certificate pin, the approval of the host for US Business, what to send and its own API key.

The file holds **no API key**. It holds a one-time enrollment code that Desktop exchanges for its own key on first connect. The code expires (1 hour to 30 days, 7 days by default), works once, can be revoked before use, and every step is in the audit log. The passphrase is never stored by the server: send the file and tell the passphrase separately.

The manual path stays: paste the address, an API key and the certificate fingerprint (shown in Connect Desktop, in `sudo ./install-gt-edge-endpoint-manager.sh --validate` and at `GET /v1/info`).

## 1. What the admin does (Endpoint Manager console)

Connect Desktop step / Settings > API keys > "Create Desktop config":
label (who or which computer), passphrase (admin types one, min 12 chars, or presses "Generate" for a 24-char one),
license period (0.6.7.4: start date, end date, "Enforce hard stop", "Give a 30 day grace period"; see section 8), what to send (checkboxes, defaults below). The server returns a file
`GT-Edge-EM-<label>.gtlogcfg` (download) and shows the passphrase once. The admin sends the file and tells the passphrase
separately (out of band). CLI equivalent: `sudo ./install-gt-edge-endpoint-manager.sh --desktop-config` (or `sudo gt-edge-em desktop-config` in the app container).

The file contains NO API key. It contains a one-time enrollment token that Desktop exchanges for its own API key.

## 2. File format (UTF-8 JSON, file extension .gtlogcfg, MIME application/vnd.gtedge.gtlogcfg+json)

The identifiers `gtlogcfg`, `GTLOGCFG1`, `gt-log-desktop-config` and the `.gtlogcfg` extension are the v1 format's protocol constants, read by GT Edge Desktop 4.3.65 and later. They stay as they are in GT Edge Endpoint Manager 0.6.5 (they are not product names); a format with new identifiers needs a Desktop release that reads it first. New in 0.6.5: the payload carries `profile` (the signed endpoint profile envelope, [ENDPOINT_PROFILES.md](ENDPOINT_PROFILES.md)) when the admin picked one.

```json
{
  "gtlogcfg": 1,
  "aad": "<string: the header, itself a JSON document, see 2.1>",
  "ct": "<base64url, no padding: AES-256-GCM ciphertext followed by the 16-byte tag>",
  "sig": "<base64url, no padding: 64-byte Ed25519 signature, see 3>"
}
```

Unknown top-level fields: ignore. `gtlogcfg` other than 1: refuse ("made by a newer GT Edge Endpoint Manager").

### 2.1 Header (`aad`, readable before the passphrase is entered)

`aad` is a STRING holding JSON, so the signed and authenticated bytes are exactly those characters (no canonicalisation).
Desktop parses it to show the confirm screen before decrypting.

```json
{
  "type": "gt-log-desktop-config",
  "created": "2026-12-07T17:50:00.000Z",
  "expires": "2026-12-14T17:50:00.000Z",
  "host": "10.32.1.22",
  "port": 8088,
  "label": "Tom's MacBook",
  "kdf": { "alg": "scrypt", "N": 131072, "r": 8, "p": 1, "dkLen": 32, "salt": "<base64url 16 bytes>" },
  "enc": { "alg": "A256GCM", "iv": "<base64url 12 bytes>" },
  "signer": { "alg": "Ed25519", "publicKey": "<base64url of the raw 32-byte public key>", "keyId": "<sha256 hex (lowercase) of the raw 32-byte public key>" },
  "tlsSha256": "<64 lowercase hex, SHA-256 of the server's leaf certificate DER; null when the server has a publicly trusted certificate>"
}
```

## 3. Crypto (exact)

Signature (encrypt-then-sign, checked BEFORE asking for the passphrase):
- signed bytes = UTF8("GTLOGCFG1") || 0x00 || UTF8(aad) || 0x00 || base64url_decode(ct)
- Ed25519 (RFC 8032, pure, no prehash) with header.signer.publicKey.
- Node: crypto.verify(null, bytes, {key: Buffer.concat([Buffer.from('302a300506032b6570032100','hex'), raw32]), format:'der', type:'spki'}, sig)
- Also check sha256(raw32) hex == header.signer.keyId. Bad signature or keyId: refuse, "This file was changed or is not from a GT Edge Endpoint Manager".

Key derivation: key = scrypt(passphrase, salt, N=131072 (2^17), r=8, p=1, dkLen=32)
- passphrase = UTF-8 of the string after Unicode NFC normalisation, no trimming.
- Node: crypto.scrypt(pw, salt, 32, {N:131072, r:8, p:1, maxmem: 256*1024*1024}). Desktop must read N/r/p from the header,
  and refuse N > 2^20, r > 16, p > 4 (denial-of-service guard) or N < 2^14.

Decryption: AES-256-GCM, key from scrypt, iv = header.enc.iv (12 bytes), additional authenticated data = UTF8(aad),
tag = last 16 bytes of base64url_decode(ct). Tag failure: "Wrong passphrase, or the file was changed".

After decrypting, Desktop checks: payload.signerKeyId == header.signer.keyId, payload.server.host == header.host,
payload.server.port == header.port, payload.server.tlsSha256 == header.tlsSha256, now < header.expires. Any mismatch: refuse.

## 4. Payload (decrypted, UTF-8 JSON)

```json
{
  "type": "gt-log-desktop-config",
  "v": 1,
  "signerKeyId": "<same as header.signer.keyId>",
  "server": {
    "url": "https://10.32.1.22:8088",
    "ingestUrl": "https://10.32.1.22:8088/v1/ingest",
    "host": "10.32.1.22",
    "port": 8088,
    "tlsSha256": "<64 lowercase hex or null>",
    "tlsSubject": "CN=10.32.1.22",
    "tlsExpires": "2029-03-11T16:34:00.000Z"
  },
  "pin": { "usBusinessApprovedHost": "10.32.1.22", "reason": "GT Edge Endpoint Manager telemetry (config file)" },
  "enrollment": {
    "url": "https://10.32.1.22:8088/v1/enroll",
    "token": "gtenr_<43 base64url chars>",
    "expires": "2026-12-14T17:50:00.000Z"
  },
  "telemetry": {
    "enabled": true,
    "conversations": true,
    "systemEvents": true,
    "systemEventLevel": "warn",
    "accessLogs": true,
    "modelChanges": true
  },
  "label": "Tom's MacBook",
  "deployment": { "locked": true, "country": "US", "countryName": "United States", "mode": "us", "modeLabel": "US Business", "lockedAt": "2026-12-07T19:40:00.000Z", "serverId": "<uuid>" }
}
```

`deployment` (0.6.4) is the country and GT Edge Desktop data mode the server is locked to, forever. The mode ids are those of Desktop `src/lib/regions.js`: us, usmil, ca, latam, eu, mena, africa, india, eastasia, sea, oceania, other, private. When `locked` is true, Desktop should switch to that data mode, or offer to, and approve the server host for it. When `locked` is false, keep the current mode. See [DEPLOYMENT_LOCK.md](DEPLOYMENT_LOCK.md).

systemEventLevel is one of debug | info | warn | error. Unknown payload fields: ignore.

### 4.1 `send`: required and locked sending (0.6.6)

```json
"send": { "required": true, "locked": true, "lockedFields": ["enabled", "server", "key", "fingerprint", "conversations", "systemEvents", "systemEventLevel", "accessLogs", "modelChanges"] }
```

- `required`: conversations must be sent. Implies `locked`, and `telemetry.enabled` and `telemetry.conversations` are true. The console and CLI refuse to sign a config that has `required` with sending switched off.
- `locked`: the nine named settings are read-only in Desktop (UI, settings API, IPC, manual config import) until a newer signed config or profile says otherwise.
- `lockedFields`: present when `locked` is true; always exactly the nine names above.
- Absent in every config made before 0.6.6, which means `required: false, locked: false`. The same object is repeated in the header (`aad`, informational only), in the enrollment answer, and in endpoint profiles (`send`). When a profile and the config both have it, the stricter one wins.
- Make one: the console checkbox "Require conversations be sent" (Desktop config and Endpoint profile), or `gt-edge-em desktop-config ... --require-send`.
- Full schema and Desktop rules: `SEND_LOCK_SCHEMA.md` in the 0.6.6 release.

## 5. Enrollment API (server)

POST {enrollment.url}   (HTTPS, TLS 1.3; Desktop MUST pin enrollment against tlsSha256 when it is not null)
Request body (JSON):
```json
{ "token": "gtenr_...", "device": { "id": "<Desktop device id>", "name": "Tom's MacBook", "hostname": "toms-mbp", "platform": "darwin", "arch": "arm64", "app": { "name": "GT Edge Desktop", "version": "4.3.65" } } }
```
200 response:
```json
{ "ok": true, "apiKey": "gtobs_...", "keyName": "Tom's MacBook", "ingestUrl": "https://10.32.1.22:8088/v1/ingest", "serverTime": "..." }
```
Errors (JSON {"ok":false,"error":"..."}):
- 401 "this enrollment token is not valid, was already used, was revoked or has expired" (one message for all, on purpose)
- 400 bad request body; 429 too many attempts (10 failed per minute per IP); 426 not TLS.
Rules: the token works ONCE; it is stored only as a SHA-256 hash; it expires at enrollment.expires; an admin can revoke it in
Settings > API keys (Desktop configs list) before use. Create, use, failed use and revoke are written to the audit log.
The created API key is tied to device.id when given and is named after the config label. Desktop stores apiKey in the OS
keychain exactly as a typed key; the token is then useless.

## 6. GET /v1/info (unauthenticated) gains, from 0.6.3

```json
{ "product": "GT Edge Endpoint Manager", "version": "0.6.3", "tls_sha256": "<64 lowercase hex or null>", "tls_subject": "CN=...", "tls_expires": "...", "config_signing_key": "<signer keyId>" }
```
Hints only. Trust comes from the handshake fingerprint compared with the config file (or confirmed by the user on the manual path).
After enrolling, Desktop may compare config_signing_key with header.signer.keyId and warn if different.

## 7. Desktop confirm screen (suggested)

Before passphrase: "Config for <label> from GT Edge Endpoint Manager at <host>:<port>, expires <date>. Signed by key <first 16 hex of keyId>".
After passphrase: server, certificate fingerprint (grouped), what will be sent, "Approve <host> for US Business", one button
"Connect". On Connect: approve host (audited), pin tlsSha256, connect and compare live cert SHA-256 with tlsSha256
(mismatch: refuse, show both), POST /v1/enroll, store key, turn sending on, Test connection, write an audit record on import.

## 8. License period (0.6.7.4, Tom Dec 9 2026)

The config's old "Valid for" (1, 7 or 30 days) became the license period of the Desktop app it sets up:

| Field | Meaning |
|---|---|
| `startDate` | First day of the period (YYYY-MM-DD). Defaults to today. |
| `endDate` | Last day of the period (YYYY-MM-DD). The Desktop is licensed through the whole end date, on its own clock. |
| `hardStop` | "Enforce hard stop". When the period is over the Desktop does a final log push to the Endpoint Manager and then stops working, with a screen that says why. Off: nothing stops. |
| `graceDays` | 0, or 30 with "Give a 30 day grace period": the hard stop comes 30 days after the end date. |
| `lastDay` | `endDate + graceDays`, the last day the Desktop works. |

The config file can be imported (once) until the end of the end date. The header carries `license` (informational); the
payload carries `licensePeriod`, a signed envelope:

```json
{ "document": { "type": "gt-edge-desktop-license-period", "v": 1, "startDate": "2026-12-09", "endDate": "2027-06-30",
    "hardStop": true, "graceDays": 30, "lastDay": "2027-07-30", "configId": "...", "keyId": null, "label": "...", "issuedAt": "..." },
  "documentJson": "<the exact signed text>", "signature": "<Ed25519, base64url>", "alg": "Ed25519",
  "signerKeyId": "<sha256 of the key>", "signerPublicKey": "<raw key, base64url>" }
```

The signature is made with the server's Desktop config signing key (the same key that signs the config file, header
`signer.publicKey`). The Desktop verifies `signature` over the UTF-8 bytes of `documentJson` with the key it trusted when it
imported the config, never with `signerPublicKey` from the envelope itself, and keeps the envelope with the newest `issuedAt`.

Delivery: inside the config file, in the `/v1/enroll` answer (now bound to the new API key, `keyId`), in every `/v1/ingest`
answer, in `/v1/profile` 200 answers and in `/v1/ping`. An admin changes the dates with "Change dates" in the console
(`PUT /api/desktop-configs/:id/period`, admins only, audited as `desktop_config.period`); a connected Desktop gets the new
period on its next log push or sync. A rotated API key keeps the period.

Desktop rules (GT Edge Desktop 4.3.77+, shared core, every edition):
- No Endpoint Manager config, or a config without `licensePeriod`: never limited.
- `hardStop` false: never stopped; the app may show the end date.
- `hardStop` true and the local date is after `lastDay`: one final log push (spool flushed, with a `license.hard_stop` event),
  then the app stops working and shows the stop screen. The stop is applied whether or not the push succeeds.
- Offline, or the Endpoint Manager cannot be reached: the Desktop enforces the last period it saw with the local computer clock.
  It also keeps the latest time it has ever seen (local clock or server time), so setting the clock back does not undo a stop.
- A newer signed period from the Endpoint Manager (for example a later end date) lifts the stop.

Migration `026_desktop_license_period.sql`: existing configs get start = the day they were made, end = the day they expired,
hard stop off and no grace period, so no Desktop already in the field is stopped by the upgrade.
