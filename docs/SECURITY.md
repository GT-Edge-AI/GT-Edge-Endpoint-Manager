# Security model

GT Edge Endpoint Manager is built to be a trustworthy audit trail: what goes in can't be quietly changed or removed, data is encrypted at rest and in flight, and every admin action is recorded.

## In flight

| Link | Protection |
|---|---|
| Desktop app → server | HTTPS, **TLS 1.3 minimum**. Cloudflare mode: TLS 1.3 at Cloudflare's edge (per-hostname minimum set by the installer), then the outbound-only Cloudflare Tunnel to the server. IP/LAN mode: Node serves HTTPS with `minVersion: TLSv1.3`; TLS 1.2 handshakes fail (covered by tests). Plain HTTP gets `426`. The reference client also refuses anything below TLS 1.3 and supports certificate pinning. |
| Server → PostgreSQL | TLS 1.3 (`ssl_min_protocol_version=TLSv1.3`) with `verify-full` against a private CA the installer creates; `pg_hba.conf` only allows `hostssl` with SCRAM-SHA-256 over the network. The database is on an internal Docker network with no published port. |
| Browser → web console | Same HTTPS endpoint; HSTS, strict CSP, `HttpOnly` + `SameSite=Lax` + `Secure` session cookies, same-origin check on state-changing requests. |

## At rest

1. **Application-level encryption (always on).** Each record's payload is encrypted with **AES-256-GCM** (random 96-bit IV, authenticated) before it reaches PostgreSQL, as are the latest system snapshot per device and, if `OBS_SEARCHABLE_MESSAGES=false`, log message text. A database dump or stolen disk shows `enc:v1:<kid>:…` blobs only. Indexed columns stay in clear so search works: time, device id, type, level, event kind, source/metric name, metric value, and (by default) the log message text.
2. **Volume encryption (installer option).** PostgreSQL's data directory can live on a LUKS2 volume (`/var/lib/gt-edge-em/pgdata`). If the host already has full-disk encryption, that covers it too.
3. **Secrets on disk** live in `/opt/gt-edge-em/secrets` (directory mode 700, root only). API keys and session ids are stored only as SHA-256 hashes.

### Key management

- **Encryption keys** are entries `kid:base64(32 random bytes)` in `secrets/obs_encryption_keys` (or `OBS_ENCRYPTION_KEYS`). Create one with `node src/cli.js gen-encryption-key k2027`.
- **Back up the key file separately** from the database backups (password manager, offline media, or your secrets manager). Without it the records cannot be read or verified.
- **Rotation:** put the new key **first** and keep the old ones after it (`k2027:…,k20261205:…`), then restart the app. New data uses the new key; old data still decrypts. Old keys can be retired only after the records they protect have aged out by retention.
- **Stronger custody:** mount the key file from a secrets manager (Docker/Kubernetes secrets, Vault agent, cloud KMS-backed secret) via `OBS_ENCRYPTION_KEYS_FILE` so it never sits on the server's disk.
- **LUKS unlock key** is `/etc/gt-edge-em/luks.key` (mode 400) so the volume opens at boot. This protects copies of the volume image, backups of it and retired disks, but not a running, compromised host. For more, enrol a TPM (`systemd-cryptenroll --tpm2-device=auto /var/lib/gt-edge-em/pgdata.img`) or keep the key on removable media and update `/etc/crypttab`.

## Tamper evidence

- **Hash chain.** Every record (logs, events, metrics, system snapshots, admin actions) is chained with SHA-256 (see PROTOCOL.md "Integrity"). Editing, inserting, reordering or deleting any record breaks the chain from that point; `/api/verify`, the Integrity page and `sudo gt-edge-em verify` find the first break.
- **Append-only in the database.** Triggers reject `UPDATE`, `DELETE` and `TRUNCATE` on records and anchors. The only exception is the retention job, which sets a transaction-local flag, removes the oldest records as one contiguous block and stores an anchor (last removed seq and hash) so the rest still verifies. Retention runs are themselves audited; legal hold pauses them.
- **What it does not stop.** A database superuser can disable triggers; the chain then shows the edit. Someone with full control could also rebuild the entire chain after the fact. To defend against that, record the **chain head** outside the server now and then (`sudo gt-edge-em head`, the Integrity page, or the head printed in every export manifest). An auditor compares an older noted head with the current chain.
- **Exports** (CSV or JSON) carry `prev_hash` and `hash` per record plus a SHA-256 of the whole export (`X-Content-SHA256` header / manifest). `scripts/verify-export.js` checks a JSON export offline.

## Access

- **Desktop apps:** one API key per app (`gtobs_` + 256 random bits), shown once, stored hashed, bound to one device id, revocable and rotatable, rate-limited per key. Keys can only write.
- **People:** console user accounts and/or single sign-on, both managed in Settings. Local accounts: passwords of at least 12 characters, stored as scrypt hashes (N=16384, r=8, p=1); new accounts and resets get a one-time temporary password that must be changed at first sign-in (enforced by the server); five failed sign-ins lock the account for 15 minutes; disabling a user or changing their role ends their sessions immediately. Single sign-on: OIDC with PKCE, signed ID tokens checked against the provider's keys, issuer, audience, expiry and nonce; people listed under Users and roles get that role, others from an allowed domain get the domain role chosen in the console. The setup token (local admin token) is a break-glass login that can be turned off.
- **Admin audit log:** key issue, rename, rotate and revoke; sign-ins and failed sign-ins; user and role changes; settings changes; storage key events; retention changes and runs; integrity checks; exports. All are in the same hash chain.

## Roles

| Role | Can do |
|---|---|
| `admin` | Everything: API keys, retention, backups, integrity checks, exports, read conversation text. |
| `auditor` | Read and search all records including conversation text, verify, export. Cannot change settings or keys. |
| `security` | Read events, access logs, kill switch and model-change records, metrics and API calls. Conversation text is withheld (the model, user, time and fingerprints remain visible). |

Every read of conversation text and every export is written to the audit log (who, filter used, number of records). Assign roles in Settings, Users and roles. The environment lists `OBS_OIDC_ALLOWED_*`, `OBS_OIDC_AUDITOR_EMAILS` and `OBS_OIDC_SECURITY_EMAILS` still work and apply to people not in the console user list.

## Conversation content

Conversation prompts and responses are the most sensitive data the server holds. Controls: they are encrypted at rest (AES-256-GCM) like all payloads; they are visible to administrators and auditors only; optional **redaction** (`OBS_REDACTION=pii|custom`) removes personal data and secrets before storage; `OBS_CAPTURE_CONTENT=false` stores no text at all, only fingerprints (SHA-256 of the prompt and of the response as received), which still prove later whether a given text was the one recorded; and the Desktop user must select "Conversations" for any text to leave the computer.

## Backups

Backups are compressed and encrypted on the server (AES-256-GCM, authenticated chunks) before they leave it, using a key held separately from the at-rest key (`OBS_BACKUP_KEYS`, or the master key when no separate backup key is set). Backups include the wrapped storage keys, so a restored server can read the archive with the same master key. Object storage credentials come from secret files or environment variables and are never logged, returned by the API or written to the audit log. Each run is audited. Use a storage credential limited to one bucket. See [BACKUP.md](BACKUP.md).

## Encryption of everything written to object storage (0.4.0)

Since 0.4.0 the server encrypts everything it writes to object storage before upload. The storage provider, and anyone
who obtains a copy of the bucket, sees ciphertext only.

| Object | Protection |
|---|---|
| Archive data files (Parquet) | Parquet modular encryption, AES-GCM: every page and the footer are encrypted and authenticated with the storage key named in the file name (`...-sk20261206ab12cd.parquet`) |
| Iceberg manifests, manifest lists and table metadata | whole file sealed with AES-256-GCM (`GTE1` header, storage key id, random 96-bit IV, 128-bit tag); the object name is bound as additional authenticated data, so a file copied to another name does not decrypt |
| Backups | compressed and encrypted on the server (AES-256-GCM, authenticated chunks) with the backup key, as since 0.2 |
| `_keys/keyring.json` | the storage keys, each wrapped (AES-256-GCM) with the master key; useless without it. Kept next to the archive so that the archive can be recovered from the bucket and the master key alone |
| `version-hint.text` | not encrypted (contains only the current metadata version number) |

**Key hierarchy.**

```
master key (secrets/obs_encryption_keys, generated by the installer; never in the database or the bucket)
  └─ wraps ─> storage keys (32 random bytes each; table storage_keys, AES-256-GCM wrapped)
                └─ encrypt ─> archive data files and archive metadata files
```

- The first storage key is created automatically with the first upload. Administrators rotate it with one button
  (Settings, Encryption, **Rotate storage key now**), and the server rotates it automatically every 90 days by default
  (configurable: 30, 90, 180 or 365 days, or never). After a rotation, new files use the new key; existing files keep
  their key and stay readable. Retired keys are kept, because older files need them.
- After the **master key** is rotated (new key first in the key file, old key after it, restart), the console shows the
  storage keys still protected by the old master key; **Re-protect keys with the current master key** re-wraps them. The
  archive then no longer needs the old master key. Local database records written under the old master key still need it
  until retention removes them (they are append-only and are not re-encrypted), so keep old master keys in the key file
  until then.
- Key material is never logged, never returned by the API and never written to the audit log. Key events are audited:
  `storage_key.create`, `storage_key.rotate`, `storage_key.rewrap`, `storage_key.settings`.
- **Fail closed.** With encryption on (the default) and no master key configured, nothing is uploaded; streaming reports
  "missing master key" and the failure is audited.
- **Transparent use.** Search, conversation views, the model report, exports, retention purges and the integrity check
  decrypt archived records on the server. Users do nothing differently.
- **Tamper detection.** A changed byte in an archive file fails authentication; a file replaced by one written without
  the key, or swapped with another archive file, fails decryption or the hash-chain check. The integrity check names the
  file. A changed or moved metadata file fails authentication.
- **External engines.** Trino, Dremio, Spark and other engines cannot read the encrypted archive directly. See
  [SQL_ANALYTICS.md](SQL_ANALYTICS.md) for the trade-off and the `OBS_LAKE_ENCRYPTION=false` option.

## Streaming archive (object storage)

Streaming is switched on in the web console (Settings, Streaming) or with `OBS_LAKE_ENABLED=true`. Every record is then
also written to the configured bucket within seconds as an Apache Iceberg table of Parquet files, encrypted as described
above (see [SQL_ANALYTICS.md](SQL_ANALYTICS.md)).

- **Integrity.** Each record is checked against its hash before it is archived; a mismatch stops streaming and is audited. The chain fields (`seq`, `hv`, `prev_hash`, `hash`) are stored in every row; `sudo gt-edge-em verify-lake` and the Integrity page verify the archived chain and that it joins the local chain. Changing, removing, replacing or rewriting an archived file is detected.
- **Retention.** Local retention removes only records at or below the upload watermark, which is committed in the same database transaction as the catalog pointer. Records are never removed locally before they are confirmed in the bucket.
- **Access through the server.** Archived records are served through the same API and roles as local ones: the `security` role never receives conversation text, and reads are audited the same way. Users do not see or write SQL.
- **Storage location is fixed once used.** After the first archive file exists, the bucket, endpoint and folder cannot be changed in the console (only the credentials), so the archive cannot be orphaned by mistake.
- **Failures** (`lake.failed`, `lake.recovered`) and backlogs (`lake.backlog`) are written to the audit log. Credentials are never logged, returned by the API or written to the audit log.

## Settings managed in the web console (0.4.0)

Object storage, streaming, single sign-on, users and roles, encryption key rotation, retention and backups are managed in
the web console by administrators. Each change is written to the audit log (`storage.update`, `storage.test`,
`lake.settings`, `sso.update`, `sso.test`, `user.*`, `setup.complete`), listing which fields changed but never secret
values. Secrets entered in the console (storage secret key, SSO client secret) are stored in the database encrypted with
the master key and are never shown again. A value set in the server environment or a secret file overrides the console
and is shown as "set by server".

## Log forwarding to SIEM tools (0.6.0)

Forwarding is off for every destination until an administrator turns it on in the console. It uses TLS only (HTTPS, syslog over TLS) with certificate verification that cannot be switched off. Destination credentials are encrypted with the master key, never returned by the API, never logged and never audited. Conversation text is withheld (security-role view) unless an administrator opts in per destination, with redaction applied. Changes, tests and failures are audit records. `OBS_FORWARDING=false` disables the feature for the server. Details: [FORWARDING.md](FORWARDING.md).

## Push only

Desktop apps connect out to the server. The server never connects to them, never polls and has no agent or remote-command channel. Its only outbound connections are to your SSO provider during sign-in, to your object storage when scheduled backups or streaming are enabled (uploads, and reads of the server's own archive; nothing is requested from Desktop endpoints), to the log destinations an administrator turns on (0.6.0), and, in Cloudflare mode, `cloudflared`'s outbound tunnel.
