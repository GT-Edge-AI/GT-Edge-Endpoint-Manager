'use strict';
// Minimal S3-compatible client (AWS S3, Cloudflare R2, MinIO, Backblaze B2 ...) using Signature Version 4.
// No SDK: put (single and multipart), get, list, delete. Credentials are only used to sign; they are never logged or returned in errors.
const crypto = require('crypto');
const https = require('https');
const http = require('http');

const sha256hex = (b) => crypto.createHash('sha256').update(b).digest('hex');
const hmac = (k, s) => crypto.createHmac('sha256', k).update(s).digest();
const enc = (s) => encodeURIComponent(s).replace(/[!'()*]/g, (c) => '%' + c.charCodeAt(0).toString(16).toUpperCase());
const encPath = (p) => p.split('/').map(enc).join('/');

function createS3(c) {
  const endpoint = new URL(c.endpoint || `https://s3.${c.region}.amazonaws.com`);
  const pathStyle = c.pathStyle !== undefined ? c.pathStyle : !!c.endpoint;   // custom endpoints (MinIO, R2) use path style
  const secrets = [c.accessKeyId, c.secretAccessKey].filter(Boolean);
  const scrub = (m) => secrets.reduce((t, s) => t.split(s).join('[credential]'), String(m));

  function target(key, query) {
    const host = pathStyle ? endpoint.host : `${c.bucket}.${endpoint.host}`;
    const path = (endpoint.pathname.replace(/\/$/, '')) + (pathStyle ? `/${enc(c.bucket)}` : '') + (key ? '/' + encPath(key) : (pathStyle ? '' : '/'));
    const q = Object.entries(query || {}).sort(([a], [b]) => (a < b ? -1 : 1)).map(([k, v]) => `${enc(k)}=${enc(v)}`).join('&');
    return { host, path: path || '/', q };
  }
  async function request(method, key, { query, body, headers: extra } = {}) {
    const t = target(key, query); const payload = body || Buffer.alloc(0);
    const now = new Date(); const amz = now.toISOString().replace(/[:-]|\.\d{3}/g, ''); const day = amz.slice(0, 8);
    const hdrs = { host: t.host, 'x-amz-content-sha256': sha256hex(payload), 'x-amz-date': amz, ...(extra || {}) };
    if (c.sessionToken) hdrs['x-amz-security-token'] = c.sessionToken;
    const names = Object.keys(hdrs).map((k) => k.toLowerCase()).sort();
    const canonHeaders = names.map((n) => `${n}:${String(hdrs[Object.keys(hdrs).find((k) => k.toLowerCase() === n)]).trim()}\n`).join('');
    const signedHeaders = names.join(';');
    const canonical = [method, t.path, t.q, canonHeaders, signedHeaders, hdrs['x-amz-content-sha256']].join('\n');
    const scope = `${day}/${c.region}/s3/aws4_request`;
    const sts = ['AWS4-HMAC-SHA256', amz, scope, sha256hex(canonical)].join('\n');
    const kSign = hmac(hmac(hmac(hmac('AWS4' + c.secretAccessKey, day), c.region), 's3'), 'aws4_request');
    hdrs.authorization = `AWS4-HMAC-SHA256 Credential=${c.accessKeyId}/${scope}, SignedHeaders=${signedHeaders}, Signature=${crypto.createHmac('sha256', kSign).update(sts).digest('hex')}`;
    if (payload.length) hdrs['content-length'] = payload.length;
    const lib = endpoint.protocol === 'https:' ? https : http;
    return new Promise((resolve, reject) => {
      const req = lib.request({ method, hostname: t.host.replace(/:\d+$/, ''), port: pathStyle ? (endpoint.port || undefined) : (endpoint.port || undefined), path: t.path + (t.q ? '?' + t.q : ''), headers: hdrs, timeout: 120000, minVersion: 'TLSv1.2' }, (res) => {
        const chunks = []; res.on('data', (d) => chunks.push(d));
        res.on('end', () => { const buf = Buffer.concat(chunks); resolve({ status: res.statusCode, headers: res.headers, body: buf }); });
      });
      req.on('timeout', () => req.destroy(new Error('object storage did not answer in time')));
      req.on('error', (e) => reject(new Error(scrub(e.message))));
      if (payload.length) req.write(payload); req.end();
    });
  }
  const fail = (what, r) => { const m = /<Message>([^<]*)<\/Message>/.exec(r.body.toString('utf8')); const code = /<Code>([^<]*)<\/Code>/.exec(r.body.toString('utf8')); return new Error(scrub(`${what} failed: HTTP ${r.status}${code ? ' ' + code[1] : ''}${m ? ': ' + m[1] : ''}`)); };
  const full = (k) => (c.prefix ? c.prefix.replace(/^\/+|\/+$/g, '') + '/' : '') + k;
  const unfull = (k) => (c.prefix ? k.slice(c.prefix.replace(/^\/+|\/+$/g, '').length + 1) : k);

  return {
    fullKey: full,
    async put(key, body, headers) { const r = await request('PUT', full(key), { body, headers }); if (r.status >= 300) throw fail('upload', r); return { etag: r.headers.etag }; },
    async get(key) { const r = await request('GET', full(key)); if (r.status >= 300) throw fail('download', r); return r.body; },
    async head(key) { const r = await request('HEAD', full(key)); return r.status < 300 ? { size: Number(r.headers['content-length']) } : null; },
    async delete(key) { const r = await request('DELETE', full(key)); if (r.status >= 300 && r.status !== 404) throw fail('delete', r); },
    async list(prefix = '') {
      const out = []; let token;
      do {
        const q = { 'list-type': '2', prefix: full(prefix) }; if (token) q['continuation-token'] = token;
        const r = await request('GET', '', { query: q }); if (r.status >= 300) throw fail('list', r);
        const xml = r.body.toString('utf8');
        for (const m of xml.matchAll(/<Contents>([\s\S]*?)<\/Contents>/g)) {
          const g = (t) => (new RegExp(`<${t}>([^<]*)</${t}>`).exec(m[1]) || [])[1];
          out.push({ key: unfull(decode(g('Key'))), size: Number(g('Size')), lastModified: g('LastModified') });
        }
        token = /<IsTruncated>true<\/IsTruncated>/.test(xml) ? (/<NextContinuationToken>([^<]*)<\/NextContinuationToken>/.exec(xml) || [])[1] : null;
      } while (token);
      return out;
    },
    // Multipart upload for large backups. parts: async generator of Buffers (each >= 5 MiB except the last).
    async putMultipart(key, parts, headers) {
      const k = full(key);
      let r = await request('POST', k, { query: { uploads: '' }, headers });
      if (r.status >= 300) throw fail('multipart start', r);
      const uploadId = /<UploadId>([^<]*)<\/UploadId>/.exec(r.body.toString('utf8'))[1]; const done = []; let n = 0;
      try {
        for await (const part of parts) {
          n++; r = await request('PUT', k, { query: { partNumber: String(n), uploadId }, body: part });
          if (r.status >= 300) throw fail(`upload part ${n}`, r);
          done.push({ n, etag: r.headers.etag });
        }
        const xml = `<CompleteMultipartUpload>${done.map((d) => `<Part><PartNumber>${d.n}</PartNumber><ETag>${d.etag}</ETag></Part>`).join('')}</CompleteMultipartUpload>`;
        r = await request('POST', k, { query: { uploadId }, body: Buffer.from(xml) });
        if (r.status >= 300 || /<Error>/.test(r.body.toString('utf8'))) throw fail('multipart complete', r);
      } catch (e) { try { await request('DELETE', k, { query: { uploadId } }); } catch (_) {} throw e; }
      return { parts: n };
    },
  };
}
const decode = (s) => String(s || '').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&apos;/g, "'");
module.exports = { createS3 };
