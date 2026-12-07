# Scheduled backups to object storage

The server can write encrypted backups of its PostgreSQL audit data, including the hash chain, to S3-compatible object storage on a schedule set by an administrator. This protects the audit trail against loss of the server or its database, and the stored copy can be checked independently of the server.

Backups and streaming are separate features that use the same storage settings. **Backups** are periodic, encrypted
copies of the whole database for disaster recovery. **Streaming** (`OBS_LAKE_ENABLED`, 0.3.0) sends every record to the
bucket within seconds as an Iceberg table, so that local retention can be short and older records remain searchable;
see [SQL_ANALYTICS.md](SQL_ANALYTICS.md). Keep backups enabled when streaming is on: the database also holds API keys,
settings and the catalog, which the archive does not contain.

## Supported destinations

All destinations use the S3-compatible API (Signature Version 4). Select one with `OBS_BACKUP_PROVIDER`.

| Provider | `OBS_BACKUP_PROVIDER` | Endpoint | Region | Credentials |
|---|---|---|---|---|
| AWS S3 | `s3` | derived from the region | for example `us-east-1` | access key id and secret access key of an IAM user limited to the bucket |
| Cloudflare R2 | `r2` | `https://<account id>.r2.cloudflarestorage.com`, derived from `OBS_BACKUP_R2_ACCOUNT_ID` | `auto` | R2 API token: access key id and secret |
| **Backblaze B2** | `b2` | `https://s3.<region>.backblazeb2.com`, derived from `OBS_BACKUP_S3_REGION` | for example `us-west-004`, `us-east-005`, `eu-central-003` | application key: **keyID** is the access key id, **applicationKey** is the secret |
| MinIO or other S3-compatible store | `minio` | `OBS_BACKUP_S3_ENDPOINT` (required), for example `https://minio.example.com:9000` | `us-east-1` unless set | access key and secret |

If `OBS_BACKUP_PROVIDER` is not set, it is inferred from the endpoint (`r2.cloudflarestorage.com`, `backblazeb2.com`, `amazonaws.com`) and otherwise treated as a generic S3-compatible store.

### Backblaze B2 set-up

1. In the Backblaze console, create a **private** bucket. Note the **endpoint** on the bucket page, `s3.<region>.backblazeb2.com`; the part between `s3.` and `.backblazeb2.com` is the region.
2. Create an **application key** restricted to that bucket with read and write access (capabilities: list files, read files, write files, delete files). Copy the **keyID** and the **applicationKey** immediately; Backblaze shows the application key once.
3. Configure the server:

```
OBS_BACKUP_ENABLED=true
OBS_BACKUP_PROVIDER=b2
OBS_BACKUP_S3_BUCKET=<bucket name>
OBS_BACKUP_S3_REGION=us-west-004
OBS_BACKUP_S3_ACCESS_KEY_ID_FILE=/run/secrets/backup_s3_access_key_id        # the keyID
OBS_BACKUP_S3_SECRET_ACCESS_KEY_FILE=/run/secrets/backup_s3_secret_access_key # the applicationKey
```

   `install-gt-edge-endpoint-manager.sh` asks for these (choose "Backblaze B2") and stores the credentials in `secrets/` files. Environment variables for unattended installs: `OBS_BACKUP_PROVIDER=b2 OBS_BACKUP_BUCKET OBS_BACKUP_REGION OBS_BACKUP_KEY_ID OBS_BACKUP_APP_KEY`.
4. In the web console, Backups tab, choose **Test connection**. The server writes, reads and deletes a small probe object.
5. Backblaze buckets keep file versions. When the server rotates (deletes) an old backup, Backblaze keeps it hidden until a lifecycle rule removes it. Add a lifecycle rule **"Keep only the last version of the file"** (days until hide and delete as required by your retention policy) so rotated backups are physically removed.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `OBS_BACKUP_ENABLED` | `false` | Run scheduled backups. Also switchable in the web console. |
| `OBS_BACKUP_PROVIDER` | inferred | `s3`, `r2`, `b2`, `minio`. |
| `OBS_BACKUP_S3_BUCKET` | | Bucket name. |
| `OBS_BACKUP_S3_PREFIX` | `gt-edge-audit` | Key prefix within the bucket. |
| `OBS_BACKUP_S3_REGION` | provider specific | Region (required for Backblaze B2). |
| `OBS_BACKUP_S3_ENDPOINT` | derived | Override the endpoint (required for MinIO). |
| `OBS_BACKUP_R2_ACCOUNT_ID` | | Cloudflare account id, for the R2 endpoint. |
| `OBS_BACKUP_S3_PATH_STYLE` | `true` with a custom endpoint | Path-style addressing (`endpoint/bucket/key`). |
| `OBS_BACKUP_S3_ACCESS_KEY_ID`, `OBS_BACKUP_S3_SECRET_ACCESS_KEY` | | Credentials. Prefer the `_FILE` variants (Docker secrets). Never logged, returned by the API or written to the audit log. |
| `OBS_BACKUP_KEYS` / `OBS_BACKUP_KEYS_FILE` | falls back to `OBS_ENCRYPTION_KEYS` | Backup encryption keys, `kid:base64(32 bytes)` entries; the first is used to encrypt, all are accepted to decrypt. Generate with `node src/cli.js gen-encryption-key b2027`. |
| `OBS_BACKUP_SCHEDULE` | `15 3 * * *` | Five-field cron expression, evaluated in UTC. |
| `OBS_BACKUP_RETENTION_DAYS` | `30` | Backups older than this are deleted after each run. |
| `OBS_BACKUP_MIN_KEEP` | `3` | The newest N backups are never deleted by rotation, whatever their age. |
| `OBS_BACKUP_TMP_DIR` | system temp | Where the encrypted file is staged before upload. |
| `OBS_BACKUP_PART_BYTES` | 16 MiB | Multipart upload part size (object stores require at least 5 MiB). |

Since 0.4.0 the destination and credentials are set in the web console (Settings, Object storage, with a connection test), and administrators choose whether backups run, how often (every day at a chosen hour, every 12 or 6 hours, or weekly), how long they are kept and how many are always kept (Backups). The variables above are optional overrides; a value set on the server is shown as "set by server". The secret key entered in the console is stored encrypted with the master key and never shown again. The backup encryption key stays a server secret (the installer creates it). Each change is written to the audit log.

## What is backed up

The audit records exactly as stored (including `prev_hash`, `hash` and `hv`), the chain head and retention anchors, API key records (hashes only), devices and settings. Not included: administrator sessions and the cookie secret. Conversation text, system snapshots and (if enabled) log messages remain encrypted with the server's at-rest keys inside the backup, and the whole backup file is encrypted again with the backup key.

## Encryption

Each backup is compressed and then encrypted **on the server before upload** with AES-256-GCM in 1 MiB authenticated chunks. The header, chunk order and end of file are authenticated, so a modified, reordered or truncated backup is rejected. The object storage provider never receives plaintext or keys. The name of the key used (`kid`) is in the file header; the key itself is not.

**Keep the backup key separately from the backups and from the server.** Without it a backup cannot be restored. The at-rest encryption keys (`obs_encryption_keys`) are also required to read restored records; keep those separately as well.

## Every run is audited

Each run writes a record to the hash-chained audit log: `backup.run` (object name, size, SHA-256 of the file, key id, duration, whether the chain verified at backup time), `backup.failed` (the error, with credentials removed), `backup.rotate` (objects removed), `backup.test`, `backup.settings` and `backup.restore`. The object also carries its SHA-256 as metadata. A backup run verifies the chain first and records the result in the backup manifest; a failed verification does not prevent the backup (the evidence is preserved) but is flagged in the audit record.

Only one instance runs a backup at a time (PostgreSQL advisory lock).

## Restore procedure

Restore loads a backup into a new, **empty** database and then verifies the hash chain. It refuses to run against a database that already contains records.

Restore stays a command-line procedure, run by the server administrator: a restore needs an empty database, and any use of the web console (including the setup guide) already writes audit records.

1. Provision a new PostgreSQL database and set `DATABASE_URL` (and the same `OBS_ENCRYPTION_KEYS` as the original server). The same master key is also what makes the restored server able to read the encrypted archive in object storage, because the backup contains the wrapped storage keys and the console settings.
2. Provide the backup key: `OBS_BACKUP_KEYS` or `OBS_BACKUP_KEYS_FILE`. To fetch from object storage also set the `OBS_BACKUP_S3_*` variables (the storage settings entered in the console are inside the backup, so they are not available yet); otherwise download the `.gtobk` file yourself.
3. Apply migrations: `sudo gt-edge-em migrate`.
4. Restore:

```bash
sudo gt-edge-em backup-list                                   # newest first
sudo gt-edge-em restore gt-edge-audit-backup-2026-12-05T03-15-00-123Z.gtobk   # an object name from backup-list
sudo gt-edge-em restore /path/to/downloaded.gtobk              # or a local file
```

   With Docker: `docker compose run --rm app node src/cli.js restore <object or file>`.

   From 0.6.4, a backup from a locked server carries a signed country watermark. It restores only into a server locked to the same country. On the fresh install, add `--lock-country <code> --confirm "<country name>"`. This locks the new server **permanently** to that country and binds it to its own host. See [DEPLOYMENT_LOCK.md](DEPLOYMENT_LOCK.md).
5. The command checks authentication of the file, a checksum for each table, and then the full hash chain, and prints `Audit chain verification after restore: PASSED (n records)`. The restore itself is recorded in the audit log (`backup.restore`).
6. Start the server. API key records (hashes) are part of the backup, so Desktop applications continue with their existing keys.

If verification fails, do not use the restored database as evidence: restore an earlier backup and compare the chain head recorded in `backup.run` entries.

The command reads a backup into memory; plan for memory at least equal to the compressed backup size.

## Testing

`npm test` includes backup tests against an in-process S3-compatible server (multipart upload, signature headers, rotation, restore into an empty database, tamper and truncation detection, failure auditing, credential secrecy) and configuration tests for AWS S3, Cloudflare R2, Backblaze B2 and MinIO endpoints.

To test a real S3-compatible server, set `TEST_S3_ENDPOINT`, `TEST_S3_BUCKET`, `TEST_S3_KEY_ID`, `TEST_S3_SECRET` (optionally `TEST_S3_PROVIDER=b2|r2|minio` and `TEST_S3_REGION`) and run `npm test`. This was run against a SeaweedFS S3 gateway in Docker (the `minio/minio` image is no longer published on Docker Hub; any S3-compatible server works, including MinIO built from its own distribution):

```bash
docker run -d --network host -v ./s3.json:/cfg/s3.json chrislusf/seaweedfs server -dir=/data -s3 -s3.port=18333 -s3.config=/cfg/s3.json
```

Backups to real AWS S3, Cloudflare R2 and Backblaze B2 accounts have not been exercised by the automated tests, because no accounts or credentials were available; they use the same Signature Version 4 calls. Run the connection test in the web console, and the real-storage test above, against your own bucket before relying on a schedule.
