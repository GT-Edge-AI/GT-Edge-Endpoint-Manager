#!/usr/bin/env node
'use strict';
// Auditor tool: check a JSON export from GT Edge Endpoint Manager without access to the server.
//   node scripts/verify-export.js gt-edge-audit-....json
// Checks: the manifest's recordsSha256, every record's own hash, and the links between consecutive records.
const fs = require('fs');
const { canonical, sha256, recordHash } = require('../src/integrity');

const file = process.argv[2];
if (!file) { console.error('usage: verify-export.js <export.json>'); process.exit(2); }
const { manifest, records } = JSON.parse(fs.readFileSync(file, 'utf8'));
let bad = 0;
const fileHash = sha256(canonical(records));
console.log(`Records: ${records.length}  (seq ${manifest.firstSeq} to ${manifest.lastSeq}), exported ${manifest.exportedAt} by ${manifest.exportedBy}`);
if (fileHash !== manifest.recordsSha256) { console.log('FAIL  records do not match the manifest hash'); bad++; } else console.log('OK    records match the manifest hash');
let linked = 0; let hashBad = 0;
for (let i = 0; i < records.length; i++) {
  const r = records[i];
  if (recordHash(r.prev_hash, r) !== r.hash) { console.log(`FAIL  record #${r.seq} does not match its hash`); bad++; hashBad++; }
  if (i && records[i - 1].seq === r.seq - 1) { linked++; if (records[i - 1].hash !== r.prev_hash) { console.log(`FAIL  record #${r.seq} is not linked to #${r.seq - 1}`); bad++; } }
}
console.log(`${hashBad ? 'NOTE' : 'OK  '}  ${records.length - hashBad} of ${records.length} record hashes match, ${linked} consecutive links checked`);
console.log(`Chain head at export time: #${manifest.chainHead.seq} ${manifest.chainHead.hash}`);
process.exit(bad ? 1 : 0);
