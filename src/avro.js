'use strict';
// Minimal Apache Avro object container writer (and reader, for tests and checks): enough for Iceberg manifest files and manifest lists.
// Supports null, boolean, int, long, double, string, bytes, record, array, map and unions. No codec ("null" codec).
const crypto = require('crypto');

function zigzag(n) {  // n: Number or BigInt -> Buffer (variable-length zig-zag long)
  let v = BigInt(n); v = v >= 0n ? v << 1n : (-v << 1n) - 1n; const out = [];
  do { let b = Number(v & 0x7fn); v >>= 7n; if (v) b |= 0x80; out.push(b); } while (v);
  return Buffer.from(out);
}
const typeName = (t) => (typeof t === 'string' ? t : Array.isArray(t) ? 'union' : t.type);

function encode(schema, value, out) {
  const t = typeName(schema);
  switch (t) {
    case 'null': return;
    case 'boolean': out.push(Buffer.from([value ? 1 : 0])); return;
    case 'int': case 'long': out.push(zigzag(value)); return;
    case 'double': { const b = Buffer.alloc(8); b.writeDoubleLE(value); out.push(b); return; }
    case 'string': case 'bytes': { const b = Buffer.isBuffer(value) ? value : Buffer.from(String(value), 'utf8'); out.push(zigzag(b.length), b); return; }
    case 'union': {
      let i = schema.findIndex((s) => (value == null ? typeName(s) === 'null' : typeName(s) !== 'null'));
      if (i < 0) throw new Error('avro: no union branch for value'); out.push(zigzag(i)); encode(schema[i], value, out); return;
    }
    case 'record': for (const f of schema.fields) encode(f.type, value == null ? null : value[f.name], out); return;
    case 'array': { const a = value || []; if (a.length) { out.push(zigzag(a.length)); for (const x of a) encode(schema.items, x, out); } out.push(zigzag(0)); return; }
    case 'map': { const e = Object.entries(value || {}); if (e.length) { out.push(zigzag(e.length)); for (const [k, v] of e) { encode('string', k, out); encode(schema.values, v, out); } } out.push(zigzag(0)); return; }
    default: if (typeof schema === 'object' && typeof schema.type === 'object') return encode(schema.type, value, out); throw new Error('avro: unsupported type ' + t);
  }
}

// Object container file: magic, metadata map (bytes values), 16-byte sync marker, one data block.
function writeContainer(schema, records, meta = {}) {
  const sync = crypto.randomBytes(16); const out = [Buffer.from('Obj\x01', 'latin1')];
  const m = { 'avro.schema': JSON.stringify(schema), 'avro.codec': 'null', ...meta };
  encode({ type: 'map', values: 'bytes' }, Object.fromEntries(Object.entries(m).map(([k, v]) => [k, Buffer.from(String(v), 'utf8')])), out);
  out.push(sync);
  if (records.length) { const body = []; for (const r of records) encode(schema, r, body); const b = Buffer.concat(body); out.push(zigzag(records.length), zigzag(b.length), b, sync); }
  return Buffer.concat(out);
}

// Reader (null codec), used by tests and the lake checker.
function readContainer(buf) {
  let p = 0;
  const long = () => { let shift = 0n; let v = 0n; let b; do { b = buf[p++]; v |= BigInt(b & 0x7f) << shift; shift += 7n; } while (b & 0x80); const n = (v >> 1n) ^ -(v & 1n); return n; };
  const num = () => Number(long());
  const bytes = () => { const n = num(); const b = buf.subarray(p, p + n); p += n; return b; };
  const dec = (s) => {
    const t = typeName(s);
    switch (t) {
      case 'null': return null; case 'boolean': return buf[p++] === 1; case 'int': return num(); case 'long': return num();
      case 'double': { const v = buf.readDoubleLE(p); p += 8; return v; }
      case 'string': return bytes().toString('utf8'); case 'bytes': return Buffer.from(bytes());
      case 'union': return dec(s[num()]);
      case 'record': { const o = {}; for (const f of s.fields) o[f.name] = dec(f.type); return o; }
      case 'array': { const a = []; for (let n = num(); n !== 0; n = num()) { if (n < 0) { n = -n; num(); } for (let i = 0; i < n; i++) a.push(dec(s.items)); } return a; }
      case 'map': { const o = {}; for (let n = num(); n !== 0; n = num()) { if (n < 0) { n = -n; num(); } for (let i = 0; i < n; i++) { const k = bytes().toString('utf8'); o[k] = dec(s.values); } } return o; }
      default: if (typeof s.type === 'object') return dec(s.type); throw new Error('avro: unsupported ' + t);
    }
  };
  if (buf.subarray(0, 4).toString('latin1') !== 'Obj\x01') throw new Error('not an avro container'); p = 4;
  const meta = dec({ type: 'map', values: 'bytes' }); const schema = JSON.parse(meta['avro.schema'].toString());
  p += 16; const records = [];
  while (p < buf.length) { const n = num(); num(); for (let i = 0; i < n; i++) records.push(dec(schema)); p += 16; }
  return { schema, meta: Object.fromEntries(Object.entries(meta).map(([k, v]) => [k, v.toString()])), records };
}
module.exports = { writeContainer, readContainer, zigzag };
