#!/usr/bin/env node
'use strict';
// 0.6.4: downloads the DB-IP Lite country database (CC BY 4.0, https://db-ip.com) once at image build time, so the
// running server looks up its country offline. --soft: a failed download does not fail the build; the sysadmin then picks the country.
const fs = require('fs'); const path = require('path'); const zlib = require('zlib');
const soft = process.argv.includes('--soft');
const dir = path.join(__dirname, '..', 'vendor', 'dbip'); const out = path.join(dir, 'dbip-country-lite.csv.gz');
const month = (d) => d.toISOString().slice(0, 7);
(async () => {
  fs.mkdirSync(dir, { recursive: true });
  const now = new Date(); const prev = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - 1, 1));
  for (const m of [month(now), month(prev)]) {
    const url = `https://download.db-ip.com/free/dbip-country-lite-${m}.csv.gz`;
    try {
      const ac = new AbortController(); const t = setTimeout(() => ac.abort(), 60000);
      const r = await fetch(url, { signal: ac.signal }); clearTimeout(t); if (!r.ok) { console.log(`DB-IP ${m}: HTTP ${r.status}`); continue; }
      const buf = Buffer.from(await r.arrayBuffer()); const text = zlib.gunzipSync(buf).toString('utf8', 0, 200);
      if (!/^[0-9a-f.:]+,[0-9a-f.:]+,[A-Z]{2}/m.test(text)) { console.log(`DB-IP ${m}: unexpected content`); continue; }
      fs.writeFileSync(out, buf); fs.writeFileSync(path.join(dir, 'SOURCE.txt'), `IP to Country Lite by DB-IP (https://db-ip.com), licensed CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/).\nFile: ${url}\nFetched: ${new Date().toISOString()}\n`);
      console.log(`DB-IP country database ${m}: ${(buf.length / 1048576).toFixed(1)} MB`); return;
    } catch (e) { console.log(`DB-IP ${m}: ${e.message}`); }
  }
  console.log('DB-IP country database not downloaded; the sysadmin will pick the country by hand.'); process.exit(soft ? 0 : 1);
})();
