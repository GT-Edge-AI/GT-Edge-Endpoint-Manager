-- 0.3.0: streaming of the audit trail to object storage as an Apache Iceberg table (Parquet data files).
-- Iceberg SQL catalog, same layout as the Iceberg JDBC catalog (schema V1), so Trino, Spark, PyIceberg and the
-- Iceberg REST catalog fixture can use this database as their catalog.
CREATE TABLE IF NOT EXISTS iceberg_tables (
  catalog_name               VARCHAR(255) NOT NULL,
  table_namespace            VARCHAR(255) NOT NULL,
  table_name                 VARCHAR(255) NOT NULL,
  metadata_location          VARCHAR(1000),
  previous_metadata_location VARCHAR(1000),
  iceberg_type               VARCHAR(5),
  PRIMARY KEY (catalog_name, table_namespace, table_name)
);
CREATE TABLE IF NOT EXISTS iceberg_namespace_properties (
  catalog_name   VARCHAR(255) NOT NULL,
  namespace      VARCHAR(255) NOT NULL,
  property_key   VARCHAR(255) NOT NULL,
  property_value VARCHAR(1000),
  PRIMARY KEY (catalog_name, namespace, property_key)
);

-- Streaming state. "watermark" is the highest record seq that is durably committed to the lake (data files uploaded,
-- metadata uploaded, catalog pointer updated in the same transaction). Local retention never removes records above it.
CREATE TABLE lake_state (
  id                 SMALLINT PRIMARY KEY CHECK (id = 1),
  table_location     TEXT,
  watermark          BIGINT NOT NULL DEFAULT 0,
  metadata           JSONB,                 -- current Iceberg table metadata (same content as the metadata file)
  manifests          JSONB NOT NULL DEFAULT '[]'::jsonb,   -- live manifest list entries
  version            INTEGER NOT NULL DEFAULT 0,
  last_commit_at     TIMESTAMPTZ,
  last_error         TEXT,
  last_error_at      TIMESTAMPTZ,
  failing_since      TIMESTAMPTZ
);
INSERT INTO lake_state (id) VALUES (1) ON CONFLICT DO NOTHING;

-- Live data files of the lake table (used to merge manifests and to compact small files).
CREATE TABLE lake_files (
  path            TEXT PRIMARY KEY,
  tenant          TEXT NOT NULL,
  record_date     DATE NOT NULL,
  type            TEXT NOT NULL,
  record_count    BIGINT NOT NULL,
  size_bytes      BIGINT NOT NULL,
  min_seq         BIGINT NOT NULL,
  max_seq         BIGINT NOT NULL,
  snapshot_id     BIGINT NOT NULL,
  data_sequence   BIGINT NOT NULL,
  added_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX lake_files_part ON lake_files (tenant, record_date, type);
