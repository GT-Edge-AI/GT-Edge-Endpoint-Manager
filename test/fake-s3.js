'use strict';
// A small in-process S3-compatible server for tests: path-style, SigV4 header checks, put / multipart / get / list / delete.
const http = require('http');
const crypto = require('crypto');

function startFakeS3({ bucket = 'obs-backups', accessKeyId = 'AKIATESTKEY0123456', rejectAuth = false } = {}) {
  const objects = new Map(); const uploads = new Map(); const log = [];
  const server = http.createServer((req, res) => {
    const chunks = []; req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks); const u = new URL(req.url, 'http://x');
      const entry = { method: req.method, path: u.pathname, query: u.search, auth: req.headers.authorization || '' }; log.push(entry);
      const xml = (status, text) => { res.writeHead(status, { 'content-type': 'application/xml' }); res.end(text); };
      const err = (status, code, msg) => xml(status, `<?xml version="1.0"?><Error><Code>${code}</Code><Message>${msg}</Message></Error>`);
      const auth = req.headers.authorization || '';
      if (rejectAuth || !auth.startsWith('AWS4-HMAC-SHA256 Credential=' + accessKeyId + '/') || !/SignedHeaders=.*host.*x-amz-date/.test(auth) || !/Signature=[0-9a-f]{64}$/.test(auth)) return err(403, 'SignatureDoesNotMatch', 'bad or missing signature');
      if (req.headers['x-amz-content-sha256'] !== 'UNSIGNED-PAYLOAD' && req.headers['x-amz-content-sha256'] !== crypto.createHash('sha256').update(body).digest('hex')) return err(400, 'XAmzContentSHA256Mismatch', 'payload hash mismatch');
      const m = /^\/([^/]+)(?:\/(.*))?$/.exec(decodeURIComponent(u.pathname)); if (!m || m[1] !== bucket) return err(404, 'NoSuchBucket', 'no such bucket');
      const key = m[2] || '';
      if (req.method === 'GET' && !key && u.searchParams.get('list-type') === '2') {
        const prefix = u.searchParams.get('prefix') || '';
        const items = [...objects.entries()].filter(([k]) => k.startsWith(prefix)).sort(([a], [b]) => (a < b ? -1 : 1));
        return xml(200, `<?xml version="1.0"?><ListBucketResult><IsTruncated>false</IsTruncated>${items.map(([k, o]) => `<Contents><Key>${k}</Key><LastModified>${o.modified.toISOString()}</LastModified><Size>${o.body.length}</Size></Contents>`).join('')}</ListBucketResult>`);
      }
      if (req.method === 'POST' && u.searchParams.has('uploads')) { const id = crypto.randomBytes(8).toString('hex'); uploads.set(id, { key, parts: new Map(), meta: pickMeta(req) }); return xml(200, `<InitiateMultipartUploadResult><UploadId>${id}</UploadId></InitiateMultipartUploadResult>`); }
      if (req.method === 'PUT' && u.searchParams.has('uploadId')) { const up = uploads.get(u.searchParams.get('uploadId')); if (!up) return err(404, 'NoSuchUpload', 'no upload'); const n = Number(u.searchParams.get('partNumber')); up.parts.set(n, body); res.writeHead(200, { etag: `"${crypto.createHash('md5').update(body).digest('hex')}"` }); return res.end(); }
      if (req.method === 'POST' && u.searchParams.has('uploadId')) { const up = uploads.get(u.searchParams.get('uploadId')); if (!up) return err(404, 'NoSuchUpload', 'no upload'); const all = Buffer.concat([...up.parts.keys()].sort((a, b) => a - b).map((n) => up.parts.get(n))); objects.set(up.key, { body: all, modified: new Date(), meta: up.meta, multipart: up.parts.size }); uploads.delete(u.searchParams.get('uploadId')); return xml(200, '<CompleteMultipartUploadResult><Key>x</Key></CompleteMultipartUploadResult>'); }
      if (req.method === 'DELETE' && u.searchParams.has('uploadId')) { uploads.delete(u.searchParams.get('uploadId')); res.writeHead(204); return res.end(); }
      if (req.method === 'PUT') { objects.set(key, { body, modified: new Date(), meta: pickMeta(req) }); res.writeHead(200, { etag: '"x"' }); return res.end(); }
      if (req.method === 'HEAD') { const o = objects.get(key); if (!o) { res.writeHead(404); return res.end(); } res.writeHead(200, { 'content-length': o.body.length, 'last-modified': o.modified.toUTCString(), etag: '"x"', 'accept-ranges': 'bytes' }); return res.end(); }
      if (req.method === 'GET') {
        const o = objects.get(key); if (!o) return err(404, 'NoSuchKey', 'no such key');
        const rg = /^bytes=(\d+)-(\d*)$/.exec(req.headers.range || '');
        if (rg) { const a = Number(rg[1]); const b = rg[2] ? Math.min(Number(rg[2]), o.body.length - 1) : o.body.length - 1; res.writeHead(206, { 'content-range': `bytes ${a}-${b}/${o.body.length}`, 'content-length': b - a + 1, 'last-modified': o.modified.toUTCString(), etag: '"x"' }); return res.end(o.body.subarray(a, b + 1)); }
        res.writeHead(200, { 'content-length': o.body.length, 'last-modified': o.modified.toUTCString(), etag: '"x"' }); return res.end(o.body);
      }
      if (req.method === 'DELETE') { objects.delete(key); res.writeHead(204); return res.end(); }
      err(405, 'MethodNotAllowed', 'nope');
    });
  });
  const pickMeta = (req) => Object.fromEntries(Object.entries(req.headers).filter(([k]) => k.startsWith('x-amz-meta-')));
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve({ url: `http://127.0.0.1:${server.address().port}`, bucket, accessKeyId, objects, log, close: () => new Promise((r) => server.close(r)) })));
}
module.exports = { startFakeS3 };
