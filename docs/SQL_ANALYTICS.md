# Streaming to object storage and optional SQL analytics

GT Edge Endpoint Manager streams every record it stores (admin audit entries, conversations, events
including API calls, logs, metrics and system information) to the object storage it is connected to, in near real time,
as an **Apache Iceberg** table of **Parquet** files. Local storage can then be kept short (a number of days, weeks or
months) without losing anything: older records stay searchable, filterable and exportable in the web console exactly as
before.

Users never write SQL and never need to know where a record is stored. The server answers every search, conversation
view, model report and export from one query layer that reads recent records from its PostgreSQL database and older
records from the Iceberg table, merges them by sequence number and removes duplicates.

External SQL engines (DuckDB, Trino, Spark, Dremio) are **optional and for administrators only**. They are not needed
to run, search or audit the server. This document describes how to connect them if your organisation wants ad-hoc
analytics.

Streaming is switched on in the web console (Settings, Streaming) once object storage is connected (Settings, Object
storage, with a connection test). No configuration file needs to be edited.

## Encryption and external engines: the trade-off (0.4.0)

Since 0.4.0 **everything the server writes to object storage is encrypted by the server before upload** (see
[SECURITY.md](SECURITY.md)): Parquet data files use Parquet modular encryption (AES-GCM) and the Iceberg manifests,
manifest lists and table metadata are sealed with AES-256-GCM. The keys never leave the server.

This protects the archive from the storage provider and from anyone holding a copy of the bucket, but it means that
**external engines cannot read the archive directly**:

| Option | Archive in the bucket | Web console search, export, retention, integrity check | Trino, Dremio, Spark, PyIceberg, plain DuckDB |
|---|---|---|---|
| Encryption on (default) | encrypted by the server | work as before | **cannot read it** (the metadata and data files are ciphertext; Trino and Dremio have no way to receive the server's keys) |
| `OBS_LAKE_ENCRYPTION=false` | plain Parquet and Iceberg, as in 0.3.0 | work as before | read it directly, as described below |

Choose `OBS_LAKE_ENCRYPTION=false` only if direct SQL access by external engines is a requirement that outweighs
storing records (including conversation text, unless redaction or `OBS_CAPTURE_CONTENT=false` is used) unencrypted in
the bucket. It is a server setting, not a console setting, and applies to files written after the change; files already
written keep their form. Archives written by 0.3.0 stay unencrypted and are shown as such in Settings, Encryption.

With encryption on, the archive remains recoverable without the server's database: the bucket holds
`<prefix>/lake/_keys/keyring.json` with the storage keys wrapped by the master key. With the master key, an administrator
can unwrap a storage key and read the files with DuckDB (tested with 2.0.1; `PRAGMA add_parquet_key('<kid>', '<base64 key>')`
and `read_parquet(..., encryption_config = {footer_key: '<kid>'})`). The normal recovery path is a database restore from
backup (which includes the wrapped keys) with the same master key.

## How it works

Everything runs inside the server process; there is no separate service to install or operate.

| Part | Where it runs |
| --- | --- |
| Parquet writer | embedded DuckDB engine in the server process |
| Iceberg metadata (manifests, manifest lists, table metadata) | written by the server (format version 2) |
| Iceberg catalog | SQL catalog in the server's own PostgreSQL (tables `iceberg_tables`, `iceberg_namespace_properties`, the layout used by the Iceberg JDBC catalog) |
| Archive reads for the web console | embedded DuckDB with the `httpfs` extension, loaded from files shipped in the image (no downloads at run time); files are chosen from the server's catalog of archived files and decrypted with their storage key |

Every few seconds (`OBS_LAKE_FLUSH_SECONDS`, default 5) the server:

1. reads the records above the upload watermark (up to `OBS_LAKE_BATCH_MAX`, default 5000);
2. checks each record against its hash; a record that does not match is never archived, streaming stops and the failure is written to the audit log;
3. writes one Parquet file per partition, encrypted with the current storage key, and uploads it;
4. writes and uploads the Iceberg manifest, manifest list and the next table metadata file (`vN.metadata.json`, plus `version-hint.text`), each sealed with the storage key;
5. in one PostgreSQL transaction, moves the catalog pointer to the new metadata file and advances the watermark.

A crash or storage failure before step 5 leaves only unreferenced files in the bucket; the same records are written
again in the next attempt and committed once. Nothing is skipped and nothing is committed twice.

### Table layout

```
s3://<bucket>/<OBS_BACKUP_S3_PREFIX>/<OBS_LAKE_PREFIX>/<namespace>/<table>/
  data/tenant=<tenant>/ts_day=<YYYY-MM-DD>/type=<record type>/<seq>-<uuid>.parquet
  metadata/v<N>.metadata.json, version-hint.text, snap-*.avro, *-m0.avro
```

Defaults: prefix `lake`, namespace `gt_edge`, table `audit_records`, tenant `default` (`OBS_LAKE_TENANT`, one value per
server). The exact location is shown in the web console (Settings, administrators only), by `GET /api/lake` and by
`node src/cli.js lake-status`.

Partition spec: `tenant` (identity), `ts_day` = `day(ts)`, `type` (identity: `admin`, `conversation`, `event`, `log`,
`metric`, `system`).

### Columns

| Column | Type | Notes |
| --- | --- | --- |
| `seq` | bigint | position in the hash chain (unique, gap-free) |
| `id`, `tenant`, `device_id`, `type` | string | |
| `ts`, `received_at` | timestamptz | event time on the device, receipt time on the server |
| `level`, `kind`, `name`, `message` | string | |
| `value` | double | metric value |
| `data` | string | canonical JSON of the record payload, exactly as hashed |
| `actor`, `model`, `provider`, `conversation_id` | string | |
| `hv`, `prev_hash`, `hash` | int, string, string | hash chain fields |
| `prompt`, `response` | string | conversation text (from `data`), for convenience |
| `api_method`, `api_host`, `api_path`, `api_status`, `duration_ms` | | API-call records |
| `total_tokens`, `unit` | | usage and metric records |

The hash chain fields are stored with every row, so the chain can be verified over the archived data alone:
`node src/cli.js verify-lake`, or Integrity in the web console, which checks both parts and that they join.

## Local retention

Set in the web console (Settings, administrators) as a number of **days, weeks or months**, or by default with
`OBS_LOCAL_RETENTION` (for example `90 days`, `12 weeks`, `6 months`). Months are calendar months.

With streaming on, retention removes local records only up to the upload watermark: a record leaves the server only
after it is confirmed in the bucket. If the bucket is unreachable, local storage keeps everything until uploads resume.
Each removal writes a chain anchor and an audit entry, as in earlier versions.

## Failures and backlog

- Every failed upload or commit is written to the audit log as `lake.failed` (at most once per
  `OBS_LAKE_AUDIT_EVERY_MINUTES`, default 15, while the failure lasts) and `lake.recovered` when uploads resume.
- A backlog above `OBS_LAKE_BACKLOG_ALERT_RECORDS` records, or older than `OBS_LAKE_BACKLOG_ALERT_SECONDS`, is written
  as `lake.backlog`.
- The current state (watermark, backlog, last error and since when) is shown in Settings and by `GET /api/lake`.
- Storage credentials are never written to the audit log, logs or API responses.

## Security considerations for external access

Read this before giving any tool or person access to the table.

- **Only with `OBS_LAKE_ENCRYPTION=false`.** External engines need the plain format, which stores records in the bucket
  unencrypted (including conversation text, unless `OBS_CAPTURE_CONTENT=false` or redaction is on). Protect the bucket
  accordingly: enable the provider's encryption at rest (AWS SSE-KMS, Backblaze SSE-B2, R2 is encrypted at rest, MinIO
  with KES), block public access, and limit who holds keys. Scheduled backups remain encrypted by the server.
- **External engines bypass the server's roles.** Anyone who can read the bucket can read conversation text, whatever
  their role in the web console, and such reads are not in the server's audit log. Use a separate, read-only key for
  analytics and rely on the storage provider's access logs.
- **Catalog access.** Engines that use the SQL catalog need to read two tables in the server's database. Create a
  dedicated read-only role rather than using the server's own:

  ```sql
  CREATE ROLE lake_reader LOGIN PASSWORD '<strong password>';
  GRANT CONNECT ON DATABASE obs TO lake_reader;
  GRANT USAGE ON SCHEMA public TO lake_reader;
  GRANT SELECT ON iceberg_tables, iceberg_namespace_properties TO lake_reader;
  ```

  Engines must never write to the table. The server is the only writer; a write by another engine would be overwritten
  by the next commit and is not part of the hash chain.
- Engines that read the metadata file directly (DuckDB, Dremio) need no database access at all.

## Connecting an engine (administrators, optional)

These steps apply only when the server runs with `OBS_LAKE_ENCRYPTION=false` (see the trade-off above). With the default
encryption, use the web console's search and export instead.

In the examples, replace the bucket, prefix, endpoint and credentials with your own. The current metadata file is the
`metadataLocation` in `GET /api/lake` (or `lake-status`); `version-hint.text` in the `metadata/` folder always names
the latest version.

### DuckDB

```sql
INSTALL httpfs; LOAD httpfs; INSTALL iceberg; LOAD iceberg;
CREATE SECRET lake (TYPE s3, KEY_ID '<read-only key id>', SECRET '<secret>', REGION 'us-west-004',
                    ENDPOINT 's3.us-west-004.backblazeb2.com', URL_STYLE 'path');
SELECT type, count(*) FROM iceberg_scan('s3://<bucket>/<prefix>/lake/gt_edge/audit_records/metadata/v42.metadata.json')
GROUP BY type;
```

### Trino (Iceberg connector, JDBC catalog)

`etc/catalog/gtedge.properties`:

```properties
connector.name=iceberg
iceberg.catalog.type=jdbc
iceberg.jdbc-catalog.catalog-name=gt_edge
iceberg.jdbc-catalog.driver-class=org.postgresql.Driver
iceberg.jdbc-catalog.connection-url=jdbc:postgresql://<db host>:5432/obs?sslmode=verify-full
iceberg.jdbc-catalog.connection-user=lake_reader
iceberg.jdbc-catalog.connection-password=${ENV:LAKE_READER_PASSWORD}
iceberg.jdbc-catalog.default-warehouse-dir=s3://<bucket>/<prefix>/lake
fs.native-s3.enabled=true
s3.endpoint=https://s3.us-west-004.backblazeb2.com
s3.region=us-west-004
s3.path-style-access=true
s3.aws-access-key=${ENV:LAKE_S3_KEY}
s3.aws-secret-key=${ENV:LAKE_S3_SECRET}
```

```sql
SELECT type, count(*) FROM gtedge.gt_edge.audit_records GROUP BY type;
SELECT * FROM gtedge.gt_edge."audit_records$snapshots";
```

### Apache Spark

The Iceberg JDBC catalog uses the Spark catalog name as the catalog name in the database, so name it `gt_edge`:

```
--conf spark.sql.catalog.gt_edge=org.apache.iceberg.spark.SparkCatalog
--conf spark.sql.catalog.gt_edge.catalog-impl=org.apache.iceberg.jdbc.JdbcCatalog
--conf spark.sql.catalog.gt_edge.uri=jdbc:postgresql://<db host>:5432/obs
--conf spark.sql.catalog.gt_edge.jdbc.user=lake_reader
--conf spark.sql.catalog.gt_edge.jdbc.password=<password>
--conf spark.sql.catalog.gt_edge.warehouse=s3://<bucket>/<prefix>/lake
--conf spark.sql.catalog.gt_edge.io-impl=org.apache.iceberg.aws.s3.S3FileIO
--conf spark.sql.catalog.gt_edge.s3.endpoint=https://s3.us-west-004.backblazeb2.com
--conf spark.sql.catalog.gt_edge.s3.path-style-access=true
```

`SELECT type, count(*) FROM gt_edge.gt_edge.audit_records GROUP BY type`

### PyIceberg

```python
from pyiceberg.catalog.sql import SqlCatalog
cat = SqlCatalog("gt_edge", uri="postgresql+psycopg2://lake_reader:<pw>@<db host>/obs",
                 **{"s3.endpoint": "https://s3.us-west-004.backblazeb2.com", "s3.access-key-id": "...",
                    "s3.secret-access-key": "...", "s3.path-style-access": "true"})
t = cat.load_table("gt_edge.audit_records")
t.scan(row_filter="type == 'conversation'").to_arrow()
```

### Dremio (optional Docker Compose profile)

Dremio can read the table directly from the bucket; it needs no access to the server's database.

```
docker compose --profile dremio up -d dremio      # web UI on http://127.0.0.1:9047 (this machine only)
```

In Dremio: add an **Amazon S3** source with the read-only key, enable compatibility mode and set `fs.s3a.endpoint` and
`fs.s3a.path.style.access=true` for B2, R2 or MinIO, then open `<prefix>/lake/gt_edge/audit_records` and format the
folder as an **Iceberg** table. Dremio stores its own settings in the `dremio` volume. The profile is not started by
default and is not required.

## Verification performed for this release

0.4.0: the encrypted archive was written, read, purged, rotated, re-wrapped and verified by the test suite against an
in-process S3-compatible server and SeaweedFS; an independent DuckDB without the key could not read it; the unencrypted
option was read with DuckDB `iceberg_scan`. PyIceberg and Trino were not re-run for 0.4.0. The notes below are from 0.3.0.

- The server's own test suite writes, commits, reads, purges and verifies the table against an S3-compatible server
  (in-process test server, and SeaweedFS).
- The table was read through the PostgreSQL SQL catalog by PyIceberg 0.12 (schema, partition spec, three snapshots,
  partition-pruned scans) and by Trino 484 (Iceberg connector, JDBC catalog, `$snapshots` and `$partitions` tables).
- Dremio and Spark connection steps are documented from their Iceberg documentation and were not run for this release.
