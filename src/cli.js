#!/usr/bin/env node
'use strict';
// GT Log Server admin command line: gt-log <command>   (the former name gt-obs still works)
//   migrate                      apply database migrations
//   verify                       check the hash chain (exit code 1 if broken)
//   issue-key "<name>" [device]  issue a Desktop API key (printed once)
//   purge                        run retention now
//   gen-encryption-key [kid]     print a new at-rest encryption key entry (kid:base64)
//   head                         print the chain head (seq + hash) for an external record
//   backup-now | backup-list     run / list encrypted backups in object storage
//   restore <object|file>        restore a backup into an EMPTY database
//   lake-status | lake-flush     streaming to object storage: show state / upload pending records now
//   verify-lake                  check the hash chain of the records in object storage (and the join to local)
const { loadConfig } = require('./config');
const { openDb } = require('./db');
const { makeCipher, generateKey } = require('./crypto');
const { createStore } = require('./store');
const { makeRedactor } = require('./redact');
const { createBackups, restore } = require('./backup');
const { createS3 } = require('./s3');
const { createLake } = require('./lake');
const { createVault } = require('./vault');
const { createRuntime } = require('./runtime');

async function main([cmd, ...args]) {
  if (cmd === 'gen-encryption-key') { console.log(generateKey(args[0])); return 0; }
  if (!cmd || cmd === 'help' || cmd === '--help') { console.log(require('fs').readFileSync(__filename, 'utf8').split('\n').slice(2, 15).map((l) => l.replace(/^\/\/ ?/, '')).join('\n')); return 0; }
  const cfg = loadConfig();
  const db = await openDb(cfg);
  try {
    const cipher = makeCipher(cfg);
    const store = createStore(db, cipher, cfg, makeRedactor(cfg));
    // settings saved in the web console (object storage, streaming) apply to the command line too; env values still win
    if (/^(lake-|verify-lake|backup-)/.test(cmd)) await createRuntime({ cfg, db, cipher, store, env: process.env }).load();
    const actor = { subject: 'cli', method: 'cli', role: 'admin' };
    if (cmd === 'migrate') { console.log('Migrations are up to date.'); return 0; }
    if (cmd === 'verify') { const r = await store.verify(); await store.audit('verify', actor, { ok: r.ok, checked: r.checked }, r.ok ? `Integrity check passed (${r.checked} records)` : `Integrity check FAILED at record ${r.seq}`); console.log(JSON.stringify(r, null, 2)); return r.ok ? 0 : 1; }
    if (cmd === 'issue-key') { const k = await store.createKey({ name: args[0], deviceId: args[1] }, actor); console.log(`Server address: ${k.publicUrl}\nAPI key (shown once): ${k.key}`); return 0; }
    if (cmd === 'purge') { console.log(JSON.stringify(await store.purge(actor))); return 0; }
    if (cmd === 'head') { const o = await store.overview(); console.log(`${new Date().toISOString()} seq=${o.chainHead.seq} hash=${o.chainHead.hash}`); return 0; }
    if (cmd === 'lake-status' || cmd === 'lake-flush' || cmd === 'verify-lake') {
      const lake = createLake({ cfg, db, store, vault: createVault({ db, cipher, store }) });
      try {
        if (cmd === 'lake-status') { console.log(JSON.stringify(await lake.status(), null, 2)); return 0; }
        if (!lake.configured()) { console.error('Streaming to object storage is not enabled (web console: Settings, Streaming).'); return 1; }
        if (cmd === 'lake-flush') { let total = 0; for (;;) { const r = await lake.flushOnce(); total += r.records || 0; if (!r.more) break; } await store.audit('lake.flush', actor, { records: total }, `Manual flush to object storage: ${total} records`); console.log(`Uploaded ${total} records.`); return 0; }
        const r = await lake.verify(); await store.audit('verify', actor, { ok: r.ok, archiveChecked: r.checked, error: r.error || null }, r.ok ? `Archive integrity check passed (${r.checked} records)` : `Archive integrity check FAILED: ${r.error}`);
        console.log(JSON.stringify(r, null, 2)); return r.ok ? 0 : 1;
      } finally { lake.stop(); }
    }
    if (cmd === 'backup-now') { const r = await createBackups({ cfg, db, store }).run(actor, 'cli'); console.log(JSON.stringify(r, null, 2)); return 0; }
    if (cmd === 'backup-list') { for (const o of await createBackups({ cfg, db, store }).list()) console.log(`${o.lastModified}  ${String(o.size).padStart(12)}  ${o.key}`); return 0; }
    if (cmd === 'restore') {
      // gt-log restore <object-name | local file>   (into an EMPTY database; see docs/BACKUP.md)
      const src = args[0]; if (!src) { console.error('usage: gt-log restore <backup object name or local .gtobk file>'); return 2; }
      let source = src;
      if (!require('fs').existsSync(src)) { const b = cfg.backup; source = await createS3({ endpoint: b.endpoint, region: b.region, bucket: b.bucket, prefix: b.prefix, accessKeyId: b.accessKeyId, secretAccessKey: b.secretAccessKey, pathStyle: b.pathStyle }).get(src); }
      const r = await restore({ db, store, cfg, source, actor });
      console.log(`Restored ${r.counts.records || 0} records (backup created ${r.manifest.createdAt}).\nAudit chain verification after restore: ${r.verify.ok ? 'PASSED (' + r.verify.checked + ' records)' : 'FAILED - ' + r.verify.error}`);
      return r.verify.ok ? 0 : 1;
    }
    console.error('Unknown command: ' + cmd); return 2;
  } finally { await db.close(); }
}
main(process.argv.slice(2)).then((c) => process.exit(c), (e) => { console.error(e.message); process.exit(1); });
