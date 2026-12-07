'use strict';
// Apache Iceberg (format version 2) table layout for the audit trail: schema, partition spec, manifests and metadata.
// Data files are Parquet (written by the embedded DuckDB with Iceberg field ids); manifests are Avro; metadata is JSON.
const crypto = require('crypto');
const { writeContainer } = require('./avro');

// Table schema. Columns 1-20 are the audit record exactly as hash-chained (so the chain verifies on lake data);
// 21+ are convenience columns extracted from the payload for SQL.
const COLUMNS = [
  [1, 'seq', 'long'], [2, 'id', 'string'], [3, 'tenant', 'string'], [4, 'device_id', 'string'], [5, 'type', 'string'],
  [6, 'ts', 'timestamptz'], [7, 'received_at', 'timestamptz'], [8, 'level', 'string'], [9, 'kind', 'string'], [10, 'name', 'string'],
  [11, 'message', 'string'], [12, 'value', 'double'], [13, 'data', 'string'], [14, 'actor', 'string'], [15, 'model', 'string'],
  [16, 'provider', 'string'], [17, 'conversation_id', 'string'], [18, 'hv', 'int'], [19, 'prev_hash', 'string'], [20, 'hash', 'string'],
  [21, 'prompt', 'string'], [22, 'response', 'string'], [23, 'api_method', 'string'], [24, 'api_host', 'string'], [25, 'api_path', 'string'],
  [26, 'api_status', 'int'], [27, 'duration_ms', 'double'], [28, 'total_tokens', 'long'], [29, 'unit', 'string'],
];
const DUCK_TYPES = { long: 'BIGINT', string: 'VARCHAR', timestamptz: 'TIMESTAMPTZ', double: 'DOUBLE', int: 'INTEGER' };
const SCHEMA = { type: 'struct', 'schema-id': 0, fields: COLUMNS.map(([id, name, type]) => ({ id, name, required: false, type })) };
const SPEC = { 'spec-id': 0, fields: [
  { name: 'tenant', transform: 'identity', 'source-id': 3, 'field-id': 1000 },
  { name: 'ts_day', transform: 'day', 'source-id': 6, 'field-id': 1001 },
  { name: 'type', transform: 'identity', 'source-id': 5, 'field-id': 1002 },
] };
const opt = (t) => ['null', t];
const PARTITION_AVRO = { type: 'record', name: 'r102', fields: [
  { name: 'tenant', type: opt('string'), default: null, 'field-id': 1000 },
  { name: 'ts_day', type: opt({ type: 'int', logicalType: 'date' }), default: null, 'field-id': 1001 },
  { name: 'type', type: opt('string'), default: null, 'field-id': 1002 },
] };
const intLongMap = (name, id, k, v) => ({ name, type: opt({ type: 'array', logicalType: 'map', items: { type: 'record', name: 'k' + k + '_v' + v, fields: [{ name: 'key', type: 'int', 'field-id': k }, { name: 'value', type: 'long', 'field-id': v }] } }), default: null, 'field-id': id });
const MANIFEST_ENTRY = { type: 'record', name: 'manifest_entry', fields: [
  { name: 'status', type: 'int', 'field-id': 0 },
  { name: 'snapshot_id', type: opt('long'), default: null, 'field-id': 1 },
  { name: 'sequence_number', type: opt('long'), default: null, 'field-id': 3 },
  { name: 'file_sequence_number', type: opt('long'), default: null, 'field-id': 4 },
  { name: 'data_file', 'field-id': 2, type: { type: 'record', name: 'r2', fields: [
    { name: 'content', type: 'int', 'field-id': 134 },
    { name: 'file_path', type: 'string', 'field-id': 100 },
    { name: 'file_format', type: 'string', 'field-id': 101 },
    { name: 'partition', type: PARTITION_AVRO, 'field-id': 102 },
    { name: 'record_count', type: 'long', 'field-id': 103 },
    { name: 'file_size_in_bytes', type: 'long', 'field-id': 104 },
    intLongMap('value_counts', 109, 119, 120),
    intLongMap('null_value_counts', 110, 121, 122),
    { name: 'split_offsets', type: opt({ type: 'array', items: { type: 'long' }, 'element-id': 133 }), default: null, 'field-id': 132 },
    { name: 'sort_order_id', type: opt('int'), default: null, 'field-id': 140 },
  ] } },
] };
const MANIFEST_FILE = { type: 'record', name: 'manifest_file', fields: [
  { name: 'manifest_path', type: 'string', 'field-id': 500 },
  { name: 'manifest_length', type: 'long', 'field-id': 501 },
  { name: 'partition_spec_id', type: 'int', 'field-id': 502 },
  { name: 'content', type: 'int', 'field-id': 517 },
  { name: 'sequence_number', type: 'long', 'field-id': 515 },
  { name: 'min_sequence_number', type: 'long', 'field-id': 516 },
  { name: 'added_snapshot_id', type: 'long', 'field-id': 503 },
  { name: 'added_files_count', type: 'int', 'field-id': 504 },
  { name: 'existing_files_count', type: 'int', 'field-id': 505 },
  { name: 'deleted_files_count', type: 'int', 'field-id': 506 },
  { name: 'added_rows_count', type: 'long', 'field-id': 512 },
  { name: 'existing_rows_count', type: 'long', 'field-id': 513 },
  { name: 'deleted_rows_count', type: 'long', 'field-id': 514 },
  { name: 'partitions', type: opt({ type: 'array', 'element-id': 508, items: { type: 'record', name: 'r508', fields: [
    { name: 'contains_null', type: 'boolean', 'field-id': 509 },
    { name: 'contains_nan', type: opt('boolean'), default: null, 'field-id': 518 },
    { name: 'lower_bound', type: opt('bytes'), default: null, 'field-id': 510 },
    { name: 'upper_bound', type: opt('bytes'), default: null, 'field-id': 511 },
  ] } }), default: null, 'field-id': 507 },
] };

const newSnapshotId = () => Number(BigInt('0x' + crypto.randomBytes(7).toString('hex')) & ((1n << 52n) - 1n)) + 1;
const dayNumber = (isoDate) => Math.floor(Date.parse(isoDate + 'T00:00:00Z') / 86400000);

// entries: [{ status: 0|1|2, snapshotId, sequenceNumber, file: { path, tenant, day, type, recordCount, size, nullCounts?, valueCounts? } }]
function manifestBytes(entries) {
  const rec = entries.map((e) => ({
    status: e.status, snapshot_id: e.snapshotId, sequence_number: e.status === 1 ? null : e.sequenceNumber, file_sequence_number: e.status === 1 ? null : e.sequenceNumber,
    data_file: { content: 0, file_path: e.file.path, file_format: 'PARQUET', partition: { tenant: e.file.tenant, ts_day: dayNumber(e.file.day), type: e.file.type },
      record_count: e.file.recordCount, file_size_in_bytes: e.file.size, value_counts: null, null_value_counts: null, split_offsets: null, sort_order_id: null },
  }));
  return writeContainer(MANIFEST_ENTRY, rec, { schema: JSON.stringify(SCHEMA), 'schema-id': '0', 'partition-spec': JSON.stringify(SPEC.fields), 'partition-spec-id': '0', 'format-version': '2', content: 'data' });
}
function manifestListBytes(manifests, snapshotId, parentId, sequenceNumber) {
  return writeContainer(MANIFEST_FILE, manifests.map((m) => ({ ...m, partitions: null })), { 'snapshot-id': String(snapshotId), 'parent-snapshot-id': parentId == null ? 'null' : String(parentId), 'sequence-number': String(sequenceNumber), 'format-version': '2' });
}

function initialMetadata(location, props = {}) {
  return {
    'format-version': 2, 'table-uuid': crypto.randomUUID(), location, 'last-sequence-number': 0, 'last-updated-ms': Date.now(), 'last-column-id': COLUMNS.length,
    'current-schema-id': 0, schemas: [SCHEMA], 'default-spec-id': 0, 'partition-specs': [SPEC], 'last-partition-id': 1002,
    'default-sort-order-id': 0, 'sort-orders': [{ 'order-id': 0, fields: [] }],
    properties: { 'write.format.default': 'parquet', 'write.parquet.compression-codec': 'zstd', 'gt.product': require('./product').PRODUCT, 'gt.hash-chain': 'sha256, see docs/PROTOCOL.md Integrity', ...props },
    'current-snapshot-id': -1, refs: {}, snapshots: [], 'snapshot-log': [], 'metadata-log': [],
  };
}
// Returns the next metadata object with a new snapshot as current. Keeps the last `keep` snapshots in the metadata.
function addSnapshot(meta, { snapshotId, manifestList, summary, previousMetadataFile, keep = 100 }) {
  const m = JSON.parse(JSON.stringify(meta)); const now = Date.now();
  const seq = m['last-sequence-number'] + 1; const parent = m['current-snapshot-id'] > 0 ? m['current-snapshot-id'] : null;
  const snap = { 'snapshot-id': snapshotId, 'sequence-number': seq, 'timestamp-ms': now, 'manifest-list': manifestList, summary, 'schema-id': 0 };
  if (parent) snap['parent-snapshot-id'] = parent;
  m.snapshots = [...m.snapshots, snap].slice(-keep);
  const ids = new Set(m.snapshots.map((s) => s['snapshot-id']));
  m['snapshot-log'] = [...m['snapshot-log'], { 'timestamp-ms': now, 'snapshot-id': snapshotId }].filter((x) => ids.has(x['snapshot-id'])).slice(-keep);
  if (previousMetadataFile) m['metadata-log'] = [...m['metadata-log'], { 'timestamp-ms': m['last-updated-ms'], 'metadata-file': previousMetadataFile }].slice(-20);
  m['last-sequence-number'] = seq; m['last-updated-ms'] = now; m['current-snapshot-id'] = snapshotId;
  m.refs = { main: { 'snapshot-id': snapshotId, type: 'branch' } };
  return { meta: m, sequenceNumber: seq, parentId: parent };
}
module.exports = { COLUMNS, DUCK_TYPES, SCHEMA, SPEC, manifestBytes, manifestListBytes, initialMetadata, addSnapshot, newSnapshotId, dayNumber };
