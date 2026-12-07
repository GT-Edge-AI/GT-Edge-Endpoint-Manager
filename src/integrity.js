'use strict';
// Tamper-evidence: every record is hash-chained to the one before it.
//   hv 2: hash = sha256_hex( prev_hash + "\n" + canonical([seq, id, device_id, type, ts, received_at, level, kind, name, message, value, data, actor, model, provider, conversation_id]) )
//   hv 1 (0.1.0 records) has the same list without the last four fields. Both stay verifiable.
// Changing, inserting or removing any record in the middle breaks every hash after it, and /api/verify finds the first break.
const crypto = require('crypto');

const GENESIS = '0'.repeat(64);

// Deterministic JSON: object keys sorted, no whitespace. Same input -> same bytes on every platform.
function canonical(v) {
  if (v === null || v === undefined) return 'null';
  if (typeof v === 'number') return Number.isFinite(v) ? JSON.stringify(v) : 'null';
  if (typeof v === 'boolean' || typeof v === 'string') return JSON.stringify(v);
  if (v instanceof Date) return JSON.stringify(v.toISOString());
  if (Array.isArray(v)) return '[' + v.map(canonical).join(',') + ']';
  if (typeof v === 'object') return '{' + Object.keys(v).filter((k) => v[k] !== undefined).sort().map((k) => JSON.stringify(k) + ':' + canonical(v[k])).join(',') + '}';
  return 'null';
}
const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');
const iso = (t) => new Date(t).toISOString();

function recordHash(prevHash, r) {
  const list = [r.seq, r.id, r.device_id, r.type, iso(r.ts), iso(r.received_at), r.level ?? null, r.kind ?? null, r.name ?? null, r.message ?? null, r.value ?? null, r.data];
  if ((r.hv || 1) >= 2) list.push(r.actor ?? null, r.model ?? null, r.provider ?? null, r.conversation_id ?? null);
  const body = canonical(list);
  return sha256(prevHash + '\n' + body);
}

// Walk rows (ordered by seq) and check each hash and link. Returns the first problem, if any.
function verifyRows(rows, startPrevHash, startSeq) {
  let prev = startPrevHash; let expectSeq = startSeq + 1;
  for (const r of rows) {
    if (r.seq !== expectSeq) return { ok: false, seq: r.seq, error: `gap in sequence: expected ${expectSeq}, found ${r.seq} (records missing)` };
    if (r.prev_hash !== prev) return { ok: false, seq: r.seq, error: 'previous-hash link does not match (record removed or reordered)' };
    const h = recordHash(prev, r);
    if (h !== r.hash) return { ok: false, seq: r.seq, error: 'record content does not match its hash (record changed)' };
    prev = r.hash; expectSeq++;
  }
  return { ok: true, lastHash: prev, lastSeq: expectSeq - 1 };
}
module.exports = { GENESIS, canonical, sha256, recordHash, verifyRows };
