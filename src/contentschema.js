'use strict';
// Content Configuration file, format gtedge-content/1 (Tom, Dec 9 2026 10:02 AM). One shared module: the GT Edge Endpoint Manager
// (src/contentschema.js) and GT Edge Desktop (src/lib/contentschema.js) carry the same copy, so both sides check the same rules.
// A file carries menus and sub menus, feature switches, settings and branding (names, logo, copyright, colors, assistant name).
// Desktop exports it (unsigned, with a content digest). The Endpoint Manager checks it, gives it its id and version, and signs it with
// its config signing key (Ed25519). A managed Desktop applies only a file signed by the Endpoint Manager it is enrolled with.
// Format: docs/CONTENT_CONFIG.md.
const crypto = require('crypto');

const FORMAT = 'gtedge-content/1';
const SIG_DOMAIN = 'GTCONTENT1';
const LIM = { menus: 40, items: 40, label: 60, title: 120, pageBytes: 64 * 1024, features: 200, settings: 200, settingString: 2000, logoBytes: 300 * 1024, fileBytes: 2 * 1024 * 1024 };
const ACTIONS = ['builtin', 'link', 'page', 'agent', 'none'];
const SECRET = /(\bsk-[A-Za-z0-9_-]{8,}|gtobs_[A-Za-z0-9_-]{8,}|\bBearer\s+\S{8,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|\bAKIA[0-9A-Z]{16}\b|\bxox[abp]-[A-Za-z0-9-]{10,}|\bghp_[A-Za-z0-9]{20,})/;
const SECRET_NAME = /api[-_]?key|token|secret|password|passwd|credential/i;
const BRAND_TEXT = { productName: 80, shortName: 40, assistantName: 60, assistantShortName: 20, welcomeTitle: 120, aboutCredits: 600, organizationName: 120, companyName: 120, copyright: 200, supportContact: 200 };
const COLORS = ['accent', 'accentDark', 'ink', 'background'];
const MIMES = ['image/png', 'image/jpeg', 'image/webp', 'image/svg+xml'];

function canonical(v) {   // same bytes as the Endpoint Manager's integrity.js canonical()
  if (v === null || v === undefined) return 'null';
  if (typeof v === 'number') return Number.isFinite(v) ? JSON.stringify(v) : 'null';
  if (typeof v === 'boolean' || typeof v === 'string') return JSON.stringify(v);
  if (Array.isArray(v)) return '[' + v.map(canonical).join(',') + ']';
  if (typeof v === 'object') return '{' + Object.keys(v).filter((k) => v[k] !== undefined).sort().map((k) => JSON.stringify(k) + ':' + canonical(v[k])).join(',') + '}';
  return 'null';
}
const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');
const b64u = (b) => Buffer.from(b).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = (s) => Buffer.from(String(s || '').replace(/-/g, '+').replace(/_/g, '/'), 'base64');
const ED25519_SPKI = Buffer.from('302a300506032b6570032100', 'hex');

class ContentError extends Error { constructor(msg, where) { super(where ? `${where}: ${msg}` : msg); this.code = 'CONTENT_INVALID'; this.where = where || ''; } }
const fail = (msg, where) => { throw new ContentError(msg, where); };
const str = (v, n, where, required) => {
  if (v === undefined || v === null || v === '') { if (required) fail('is required', where); return undefined; }
  if (typeof v !== 'string') fail('must be text', where);
  const s = v.trim(); if (s.length > n) fail(`must be at most ${n} characters`, where);
  if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/.test(s)) fail('has control characters', where);
  if (SECRET.test(s)) fail('looks like it contains a key or password; content files never carry secrets', where);
  return s;
};
const isObj = (v) => v && typeof v === 'object' && !Array.isArray(v);
const ID = /^[a-z0-9][a-z0-9_-]{0,47}$/;
const REF = /^[A-Za-z][A-Za-z0-9_-]{0,59}$/;
const KEY = /^[A-Za-z][A-Za-z0-9_.-]{0,59}$/;

function checkUrl(u, where) {
  let x; try { x = new URL(u); } catch (_) { fail('is not a web address', where); }
  if (x.protocol !== 'https:') fail('must start with https://', where);
  if (x.username || x.password) fail('must not contain a user name or password', where);
  if ([...x.searchParams.keys()].some((k) => SECRET_NAME.test(k))) fail('looks like it carries a key; content files never carry secrets', where);
  return x.toString();
}
function action(a, where) {
  if (a === undefined || a === null) return undefined;
  if (!isObj(a)) fail('must be an object', where);
  if (!ACTIONS.includes(a.type)) fail(`type must be one of ${ACTIONS.join(', ')}`, where + '.type');
  if (a.type === 'builtin') { if (!REF.test(String(a.target || ''))) fail('target must name a built in screen (for example researchBtn)', where + '.target'); return { type: 'builtin', target: a.target }; }
  if (a.type === 'link') return { type: 'link', url: checkUrl(String(a.url || ''), where + '.url') };
  if (a.type === 'agent') return { type: 'agent', name: str(a.name, LIM.title, where + '.name', true) };
  if (a.type === 'page') {
    const md = a.markdown === undefined ? '' : a.markdown; if (typeof md !== 'string') fail('must be text', where + '.markdown');
    if (Buffer.byteLength(md) > LIM.pageBytes) fail(`can be at most ${LIM.pageBytes / 1024} KB`, where + '.markdown');
    if (SECRET.test(md)) fail('looks like it contains a key or password', where + '.markdown');
    return { type: 'page', title: str(a.title, LIM.title, where + '.title') || '', markdown: md };
  }
  return { type: 'none' };
}
function node(n, where, depth, seen) {
  if (!isObj(n)) fail('must be an object', where);
  const id = String(n.id || ''); if (!ID.test(id)) fail('id must be 1 to 48 lower case letters, digits, - or _', where + '.id');
  if (seen.has(id)) fail(`the id "${id}" is used twice`, where + '.id'); seen.add(id);
  const out = { id };
  const ref = n.ref === undefined || n.ref === null || n.ref === '' ? undefined : String(n.ref); if (ref !== undefined && !REF.test(ref)) fail('ref must name a built in menu item (for example researchBtn)', where + '.ref');
  if (ref) out.ref = ref;
  const label = str(n.label, LIM.label, where + '.label', !ref); if (label !== undefined) out.label = label;
  const title = str(n.title, LIM.title, where + '.title'); if (title !== undefined) out.title = title;
  const icon = n.icon === undefined ? undefined : String(n.icon); if (icon !== undefined) { if (!/^[a-z0-9-]{1,40}$/.test(icon)) fail('icon must be an icon name (a-z, 0-9, -)', where + '.icon'); out.icon = icon; }
  if (n.hidden !== undefined) { if (typeof n.hidden !== 'boolean') fail('must be true or false', where + '.hidden'); out.hidden = n.hidden; }
  const act = action(n.action, where + '.action'); if (act) out.action = act;
  if (!ref && !act && !Array.isArray(n.items)) fail('a new menu item needs an action (builtin, link, page or agent) or sub menu items', where);
  if (n.items !== undefined) {
    if (depth >= 2) fail('menus can be two levels deep (menu and sub menu)', where + '.items');
    if (!Array.isArray(n.items)) fail('must be a list', where + '.items');
    if (n.items.length > LIM.items) fail(`at most ${LIM.items} sub menu items`, where + '.items');
    out.items = n.items.map((x, i) => node(x, `${where}.items[${i}]`, depth + 1, seen));
  }
  return out;
}
function image(v, where) {
  if (v === undefined || v === null) return undefined;
  if (!isObj(v) || !MIMES.includes(v.mime)) fail(`must be { mime, data } with mime ${MIMES.join(', ')}`, where);
  const data = String(v.data || ''); if (!/^[A-Za-z0-9+/=_-]+$/.test(data)) fail('data must be base64', where + '.data');
  const buf = unb64u(data); if (!buf.length) fail('is empty', where + '.data'); if (buf.length > LIM.logoBytes) fail(`can be at most ${LIM.logoBytes / 1024} KB`, where);
  if (v.mime === 'image/svg+xml') { const t = buf.toString('utf8'); if (/<script|\son[a-z]+\s*=|javascript:|<foreignObject|<iframe|<embed|<object|xlink:href\s*=\s*["'](?!#|data:image\/)/i.test(t)) fail('the SVG contains scripts or outside links, which are not allowed', where); }
  return { mime: v.mime, data: buf.toString('base64'), sha256: sha256(buf) };
}
function branding(b, where) {
  if (b === undefined || b === null) return undefined;
  if (!isObj(b)) fail('must be an object', where);
  const out = {};
  for (const [k, n] of Object.entries(BRAND_TEXT)) { const s = str(b[k], n, `${where}.${k}`); if (s !== undefined) out[k] = s; }
  if (b.colors !== undefined) {
    if (!isObj(b.colors)) fail('must be an object', where + '.colors'); out.colors = {};
    for (const [k, v] of Object.entries(b.colors)) { if (!COLORS.includes(k)) fail(`unknown color "${k}" (use ${COLORS.join(', ')})`, where + '.colors'); if (!/^#[0-9a-fA-F]{6}$/.test(String(v))) fail('must be a color like #006CE1', `${where}.colors.${k}`); out.colors[k] = String(v).toUpperCase(); }
  }
  for (const k of ['logo', 'logoDark']) { const im = image(b[k], `${where}.${k}`); if (im) out[k] = im; }
  if (b.logoAlt !== undefined) out.logoAlt = str(b.logoAlt, 120, where + '.logoAlt');
  return out;
}
function primitiveMap(m, where, max, boolOnly) {
  if (m === undefined || m === null) return {};
  if (!isObj(m)) fail('must be an object', where);
  const keys = Object.keys(m); if (keys.length > max) fail(`at most ${max} entries`, where);
  const out = {};
  for (const k of keys) {
    if (!KEY.test(k)) fail('names are letters, digits, . - _ (up to 60)', `${where}.${k}`);
    if (SECRET_NAME.test(k)) fail('content files never carry secrets (use Endpoint Manager provider keys)', `${where}.${k}`);
    const v = m[k];
    if (boolOnly) { if (typeof v !== 'boolean') fail('must be true or false', `${where}.${k}`); out[k] = v; continue; }
    if (typeof v === 'boolean' || (typeof v === 'number' && Number.isFinite(v))) out[k] = v;
    else if (typeof v === 'string') out[k] = str(v, LIM.settingString, `${where}.${k}`) ?? '';
    else fail('must be text, a number or true/false', `${where}.${k}`);
  }
  return out;
}

// Check and normalize a file. opts.requireSigned: the file must carry contentId, version and signature (what a Desktop receives).
function validate(doc, opts = {}) {
  if (typeof doc === 'string') { if (Buffer.byteLength(doc) > LIM.fileBytes) fail(`the file can be at most ${LIM.fileBytes / 1024 / 1024} MB`); try { doc = JSON.parse(doc); } catch (_) { fail('the file is not valid JSON'); } }
  if (!isObj(doc)) fail('the file must be a JSON object');
  if (Buffer.byteLength(JSON.stringify(doc)) > LIM.fileBytes) fail(`the file can be at most ${LIM.fileBytes / 1024 / 1024} MB`);
  if (doc.format !== FORMAT) fail(`format must be "${FORMAT}" (this file says "${String(doc.format || '').slice(0, 40)}")`, 'format');
  const out = { format: FORMAT };
  out.name = str(doc.name, LIM.title, 'name', true);
  for (const k of ['customer', 'notes', 'exportedBy', 'edition']) { const s = str(doc[k], k === 'notes' ? 2000 : LIM.title, k); if (s !== undefined) out[k] = s; }
  if (doc.exportedAt !== undefined) { if (Number.isNaN(Date.parse(doc.exportedAt))) fail('must be a date', 'exportedAt'); out.exportedAt = new Date(doc.exportedAt).toISOString(); }
  if (doc.minDesktopVersion !== undefined) { if (!/^\d+\.\d+\.\d+(\.\d+)?$/.test(String(doc.minDesktopVersion))) fail('must look like 4.3.78', 'minDesktopVersion'); out.minDesktopVersion = String(doc.minDesktopVersion); }
  if (doc.contentId !== undefined) { if (!/^cc_[a-f0-9]{12}$/.test(String(doc.contentId))) fail('is not a content id', 'contentId'); out.contentId = doc.contentId; }
  if (doc.version !== undefined) { if (!Number.isInteger(doc.version) || doc.version < 1) fail('must be a whole number from 1', 'version'); out.version = doc.version; }
  if (doc.issuedAt !== undefined) { if (Number.isNaN(Date.parse(doc.issuedAt))) fail('must be a date', 'issuedAt'); out.issuedAt = new Date(doc.issuedAt).toISOString(); }
  if (doc.issuer !== undefined) { if (!isObj(doc.issuer)) fail('must be an object', 'issuer'); out.issuer = { product: str(doc.issuer.product, 80, 'issuer.product') || '', keyId: str(doc.issuer.keyId, 64, 'issuer.keyId') || '' }; }
  const c = doc.content; if (!isObj(c)) fail('is required (menus, features, settings, branding)', 'content');
  const content = {};
  if (c.menus !== undefined) {
    if (!Array.isArray(c.menus)) fail('must be a list', 'content.menus'); if (c.menus.length > LIM.menus) fail(`at most ${LIM.menus} menus`, 'content.menus');
    const seen = new Set(); content.menus = c.menus.map((m, i) => node(m, `content.menus[${i}]`, 1, seen));
  }
  if (c.menuMode !== undefined) { if (!['merge', 'replace'].includes(c.menuMode)) fail('must be merge or replace', 'content.menuMode'); content.menuMode = c.menuMode; }
  content.features = primitiveMap(c.features, 'content.features', LIM.features, true);
  content.settings = primitiveMap(c.settings, 'content.settings', LIM.settings, false);
  const br = branding(c.branding, 'content.branding'); if (br) content.branding = br;
  out.content = content;
  out.digest = sha256(canonical(content));
  if (doc.digest !== undefined && doc.digest !== out.digest && !opts.ignoreDigest) fail('the content does not match its digest, so the file was changed or damaged after export', 'digest');
  if (doc.signature !== undefined) out.signature = doc.signature;
  if (opts.requireSigned) { if (!out.contentId || !out.version || !out.signature) fail('this file is not signed by an Endpoint Manager'); }
  return out;
}
const body = (doc) => { const { signature, ...rest } = doc; return rest; };
const signedBytes = (doc) => Buffer.concat([Buffer.from(SIG_DOMAIN, 'utf8'), Buffer.from([0]), Buffer.from(canonical(body(doc)), 'utf8')]);
// signer: { privateKey (KeyObject), raw (32 byte public key), keyId (sha256 hex of raw) }
function sign(doc, signer) {
  const d = body(doc);
  return { ...d, signature: { alg: 'Ed25519', keyId: signer.keyId, signature: b64u(crypto.sign(null, signedBytes(d), signer.privateKey)) } };
}
// pub: base64url 32 bytes (the enrolled Endpoint Manager's config signer); keyId optional
function verify(doc, pub, keyId) {
  const s = doc && doc.signature; if (!s || s.alg !== 'Ed25519' || !s.signature) fail('the file is not signed');
  if (!pub) fail('this app has no Endpoint Manager signing key, so it cannot check the file');
  const raw = unb64u(pub); const kid = sha256(raw);
  if (keyId && kid !== keyId) fail('the signing key does not match');
  if (s.keyId && s.keyId !== kid) fail('the file was signed by another Endpoint Manager');
  const k = crypto.createPublicKey({ key: Buffer.concat([ED25519_SPKI, raw]), format: 'der', type: 'spki' });
  if (!crypto.verify(null, signedBytes(doc), k, unb64u(s.signature))) fail('the signature does not match, so the file was changed after it was signed');
  return true;
}
// what a Desktop exports: unsigned, with a digest, no id or version (the Endpoint Manager assigns those)
function exportDoc({ name, customer, notes, edition, exportedBy, minDesktopVersion, content }) {
  const d = validate({ format: FORMAT, name, customer, notes, edition, exportedBy, minDesktopVersion, exportedAt: new Date().toISOString(), content }, { ignoreDigest: true });
  delete d.contentId; delete d.version; delete d.signature; delete d.issuer; delete d.issuedAt;
  return d;
}
module.exports = { FORMAT, LIM, ACTIONS, COLORS, BRAND_TEXT, canonical, sha256, validate, sign, verify, exportDoc, body, ContentError };
