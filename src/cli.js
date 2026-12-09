#!/usr/bin/env node
'use strict';
// GT Edge Endpoint Manager admin command line. On the host: sudo gt-edge-em <command> (runs this in the app container)
//   migrate                      apply database migrations
//   verify                       check the hash chain (exit code 1 if broken)
//   issue-key "<name>" [device]  issue a Desktop API key (printed once)
//   purge                        run retention now
//   gen-encryption-key [kid]     print a new at-rest encryption key entry (kid:base64)
//   head                         print the chain head (seq + hash) for an external record
//   backup-now | backup-list     run / list encrypted backups in object storage
//   restore <object|file> [--lock-country CC [--mode m] --confirm "Name"]   restore a backup into an EMPTY database
//   lake-status | lake-flush     streaming to object storage: show state / upload pending records now
//   verify-lake                  check the hash chain of the records in object storage (and the join to local)
//   ensure-admin <email> [name]  create the first administrator if that account does not exist (password printed once)
//   reset-password <email>       new temporary password for a local account (printed once; changed at next sign-in)
//   add-user <email> <role> [name]   add a console user: admin, auditor or security (password printed once)
//   list-users                   list console users and roles (no secrets)
//   disable-user | enable-user <email>   (enable-user also approves a single sign-on request)
//   desktop-config <label> [days] [--start YYYY-MM-DD] [--end YYYY-MM-DD] [--hard-stop] [--grace] [--passphrase-stdin] [--require-send]   encrypted, signed Desktop config file (JSON on stdout; passphrase generated unless given)
//   deployment [--suggest]       Deployment country lock and host binding (JSON); --suggest looks up the country from the public IP
//   lock-deployment <CC> [mode] --confirm "<country name>"   PERMANENT: lock the country and data mode and bind to this host
//   cert-info                    HTTPS certificate SHA-256 fingerprint, subject and expiry
//   record-migration --from <dir> --stack <name>   audit entry for a GT Log Server installation migrated by the installer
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
const { createUsers } = require('./users');

async function main([cmd, ...args]) {
  if (cmd === 'gen-encryption-key') { console.log(generateKey(args[0])); return 0; }
  if (!cmd || cmd === 'help' || cmd === '--help') { console.log(require('fs').readFileSync(__filename, 'utf8').split('\n').slice(2).filter((l, i, a) => a.slice(0, i + 1).every((x) => x.startsWith('//'))).map((l) => l.replace(/^\/\/ ?/, '')).join('\n')); return 0; }
  const cfg = loadConfig();
  const db = await openDb(cfg);
  try {
    const cipher = makeCipher(cfg);
    const store = createStore(db, cipher, cfg, makeRedactor(cfg));
    // settings saved in the web console (object storage, streaming) apply to the command line too; env values still win
    if (/^(lake-|verify-lake|backup-)/.test(cmd)) await createRuntime({ cfg, db, cipher, store, env: process.env }).load();
    const actor = { subject: 'cli', method: 'cli', role: 'admin' };
    // 0.6.4: the Deployment country lock (web console first; this is the secondary path). There is no command to change it.
    const deployment = require('./deployment').createDeployment({ cfg, db, store, signer: require('./desktopconfig').createDesktopConfigs({ cfg, db, store, cipher }).signingKey });
    if (cmd === 'deployment') {
      const s = await deployment.status({ withLists: false });
      if (args.includes('--suggest') && !s.locked) s.suggestion = await deployment.suggest(true);
      console.log(JSON.stringify({ locked: s.locked, country: s.country || null, countryName: s.countryName || null, mode: s.mode || null, modeLabel: s.modeLabel || null, lockedAt: s.lockedAt || null, lockedBy: s.lockedBy || null, serverId: s.serverId || null, host: s.host, suggestion: s.suggestion || undefined })); return 0;
    }
    if (cmd === 'lock-deployment') {
      // gt-edge-em lock-deployment <country code> [mode] --confirm "<country name>"   (PERMANENT)
      const i = args.indexOf('--confirm'); const confirm = i >= 0 ? args[i + 1] : ''; const pos = args.filter((a, j) => j !== i && j !== i + 1);
      if (!pos[0] || !confirm) { console.error('usage: gt-edge-em lock-deployment <country code> [mode] --confirm "<country name>"   (permanent: can never be changed)'); return 2; }
      const s = await deployment.lock({ country: pos[0], mode: pos[1], confirm }, actor);
      console.log(`LOCKED to ${s.countryName} (${s.modeLabel}) and bound to this host. This can never be changed.`); return 0;
    }
    if (cmd === 'record-migration') {
      // written by install-gt-edge-endpoint-manager.sh --migrate after the new service is healthy on the old data
      const v = (f) => { const i = args.indexOf(f); return i >= 0 ? String(args[i + 1] || '').slice(0, 200) : null; };
      const s = await deployment.status({ withLists: false });
      await store.audit('install.migrate', { subject: 'installer', method: 'cli', role: 'admin' }, { from: v('--from'), stack: v('--stack'), version: require('../package.json').version, deploymentLocked: !!s.locked, country: s.country || null, hostMatches: s.host ? s.host.matches : null },
        `Migrated from GT Log Server (${v('--from')}) to GT Edge Endpoint Manager ${require('../package.json').version}; data, users, keys and the Deployment country lock kept`);
      console.log(JSON.stringify({ ok: true })); return 0;
    }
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
    if (cmd === 'backup-now') { const r = await createBackups({ cfg, db, store, deployment }).run(actor, 'cli'); console.log(JSON.stringify(r, null, 2)); return 0; }
    if (cmd === 'backup-list') { for (const o of await createBackups({ cfg, db, store }).list()) console.log(`${o.lastModified}  ${String(o.size).padStart(12)}  ${o.key}`); return 0; }
    if (cmd === 'restore') {
      // gt-edge-em restore <object-name | local file> [--lock-country <CC> [--mode <mode>] --confirm "<country name>"]
      // into an EMPTY database; see docs/BACKUP.md. A watermarked backup needs a server locked to the same country:
      // --lock-country locks this fresh server (PERMANENTLY, bound to this host) before the restore.
      const opt = (n) => { const i = args.indexOf(n); return i >= 0 ? args[i + 1] : undefined; };
      const lockAs = opt('--lock-country') ? { country: opt('--lock-country'), mode: opt('--mode'), confirm: opt('--confirm') || '' } : null;
      const src = args.find((a, i) => !a.startsWith('--') && !['--lock-country', '--mode', '--confirm'].includes(args[i - 1]));
      if (!src) { console.error('usage: gt-edge-em restore <backup object name or local .gtobk file> [--lock-country <CC> [--mode <mode>] --confirm "<country name>"]'); return 2; }
      let source = src;
      if (!require('fs').existsSync(src)) { const b = cfg.backup; source = await createS3({ endpoint: b.endpoint, region: b.region, bucket: b.bucket, prefix: b.prefix, accessKeyId: b.accessKeyId, secretAccessKey: b.secretAccessKey, pathStyle: b.pathStyle }).get(src); }
      const r = await restore({ db, store, cfg, source, actor, deployment, lockAs });
      console.log(`Restored ${r.counts.records || 0} records (backup created ${r.manifest.createdAt}).\nAudit chain verification after restore: ${r.verify.ok ? 'PASSED (' + r.verify.checked + ' records)' : 'FAILED - ' + r.verify.error}`);
      return r.verify.ok ? 0 : 1;
    }
    if (cmd === 'cert-info') { const t = require('./desktopconfig').tlsInfo(cfg); console.log(JSON.stringify(t || { sha256: null, note: 'no certificate served by the app (Cloudflare mode)' })); return 0; }
    if (cmd === 'desktop-config') {
      const fromStdin = args.includes('--passphrase-stdin'); const reqSend = args.includes('--require-send');
      // 0.6.7.4: license period flags (--start, --end, --hard-stop, --grace); [days] still works as the old "Valid for"
      const val = (n) => { const i = args.indexOf(n); return i >= 0 ? args[i + 1] : undefined; };
      const startDate = val('--start'); const endDate = val('--end'); const hardStop = args.includes('--hard-stop'); const grace = args.includes('--grace');
      const pos = args.filter((a, i) => !/^--(passphrase-stdin|require-send|hard-stop|grace|start|end)$/.test(a) && !/^--(start|end)$/.test(args[i - 1] || ''));
      if (!pos[0]) { console.error('usage: gt-edge-em desktop-config <label> [days] [--start YYYY-MM-DD] [--end YYYY-MM-DD] [--hard-stop] [--grace] [--passphrase-stdin] [--require-send]'); return 2; }
      let pass = process.env.GTLOG_CONFIG_PASSPHRASE || '';
      if (fromStdin) { pass = await new Promise((res) => { let d = ''; process.stdin.setEncoding('utf8'); process.stdin.on('data', (c) => (d += c)); process.stdin.on('end', () => res(d.replace(/\r?\n$/, ''))); }); }
      const { createDesktopConfigs } = require('./desktopconfig');
      const r = await createDesktopConfigs({ cfg, db, store, cipher }).create({ label: pos[0], ...(endDate ? { startDate, endDate } : { days: pos[1] ? Number(pos[1]) : 7 }), hardStop, grace, passphrase: pass || undefined, requireSend: reqSend }, actor);
      console.log(JSON.stringify({ fileName: r.fileName, file: r.file, passphrase: r.passphrase, expires: r.expires, period: r.period, lastDay: r.lastDay, signerKeyId: r.signerKeyId, tlsSha256: r.tlsSha256 })); return 0;
    }
    if (/^(ensure-admin|reset-password|add-user|list-users|disable-user|enable-user)$/.test(cmd)) {
      // Console users (0.6.2). Passwords are generated by the server, stored only as a scrypt hash, printed once here and
      // never written to a log or the audit trail. Run inside the app container: docker compose exec -T app node src/cli.js ...
      const users = createUsers({ db, store }); const email = args[0];
      const need = (n, u) => { if (args.length < n) { console.error('usage: gt-edge-em ' + u); return false; } return true; };
      if (cmd === 'list-users') { for (const u of await users.list()) console.log(`${u.email}\t${u.role}\t${u.pending ? 'pending' : u.disabled ? 'disabled' : 'active'}\t${u.local ? 'password' : 'single sign-on'}\t${u.lastLoginAt || 'never signed in'}`); return 0; }
      if (cmd === 'ensure-admin') {
        if (!need(1, 'ensure-admin <email> [name]')) return 2;
        const existing = await users.get(email);
        if (existing) { console.log(`EXISTS ${existing.email} (${existing.role}${existing.disabled ? ', disabled' : ''}); nothing changed. To set a new password: reset-password ${existing.email}`); return 0; }
        const pw = require('crypto').randomBytes(18).toString('base64url');
        await users.create({ email, name: args[1] || 'Super admin', role: 'admin', password: pw, mustChange: true }, actor);
        console.log(`CREATED ${String(email).trim().toLowerCase()}\nPASSWORD ${pw}`); return 0;
      }
      if (cmd === 'add-user') {
        if (!need(2, 'add-user <email> <role: admin|auditor|security> [name]')) return 2;
        const r = await users.create({ email, role: args[1], name: args[2] }, actor);
        console.log(`CREATED ${r.user.email} (${r.user.role})\nPASSWORD ${r.temporaryPassword}`); return 0;
      }
      if (cmd === 'reset-password') {
        if (!need(1, 'reset-password <email>')) return 2;
        const r = await users.resetPassword(email, actor); console.log(`RESET ${String(email).trim().toLowerCase()}\nPASSWORD ${r.temporaryPassword}`); return 0;
      }
      if (!need(1, cmd + ' <email>')) return 2;
      const t = await users.get(email); if (!t) { console.error('no such user'); return 1; }
      // the CLI is not a signed-in person, so the "cannot disable yourself" rule does not apply
      await users.update(email, { disabled: cmd === 'disable-user' }, actor); console.log(`${cmd === 'disable-user' ? 'DISABLED' : 'ENABLED'} ${t.email}`); return 0;
    }
    console.error('Unknown command: ' + cmd); return 2;
  } finally { await db.close(); }
}
main(process.argv.slice(2)).then((c) => process.exit(c), (e) => { console.error(e.message); process.exit(1); });
