'use strict';
// 0.6.7.4 (Tom, Dec 9 2026 9:54 AM): the license period of a managed GT Edge Desktop.
//   startDate, endDate   calendar dates (YYYY-MM-DD). The Desktop is licensed through the whole end date, on its own clock.
//   hardStop             "Enforce hard stop": when the period is over the Desktop does a final log push and then stops working.
//   graceDays            0, or 30 when "Give a 30 day grace period" is checked: the stop comes 30 days after the end date.
// The period travels signed (Ed25519, the server's Desktop config signing key, which the Desktop already trusts from the
// config it imported) inside the config file, in the enrollment answer, in every log push answer and on every profile sync,
// so a changed end date reaches the Desktop and the Desktop cannot change it. When the computer is offline or cannot reach
// this server, the Desktop enforces the last period it saw with its own clock (it never lets a clock set back undo a stop).
// A Desktop with no Endpoint Manager config is never limited. Format: docs/DESKTOP_CONFIG.md, "License period".
const crypto = require('crypto');
const { httpErr } = require('./store');

const GRACE_DAYS = 30;
const MAX_YEARS = 10;
const DATE = /^\d{4}-\d{2}-\d{2}$/;
const DOC_TYPE = 'gt-edge-desktop-license-period';
const isoDate = (t) => new Date(t).toISOString().slice(0, 10);
const validDate = (s) => typeof s === 'string' && DATE.test(s) && isoDate(Date.parse(s + 'T00:00:00Z')) === s;
const addDays = (s, n) => isoDate(Date.parse(s + 'T00:00:00Z') + n * 86400e3);

// Admin input -> period. Accepts { startDate, endDate, hardStop, grace|graceDays } or the old { days|hours } ("Valid for").
function normalize(b = {}, { now = Date.now(), allowPast = false } = {}) {
  const today = isoDate(now);
  let { startDate, endDate } = b;
  if (!endDate && (b.days !== undefined || b.hours !== undefined)) {   // older console or API callers: "Valid for" N days
    const h = b.hours !== undefined ? Number(b.hours) : Number(b.days) * 24;
    if (!Number.isFinite(h) || h < 1) throw httpErr(400, 'validity must be at least 1 hour');
    startDate = startDate || today; endDate = addDays(startDate, Math.max(0, Math.round(h / 24)));
  }
  startDate = startDate ? String(startDate).slice(0, 10) : today;
  if (!validDate(startDate)) throw httpErr(400, 'the start date must be a date (YYYY-MM-DD)');
  if (!endDate) throw httpErr(400, 'choose the end date of the license period');
  endDate = String(endDate).slice(0, 10);
  if (!validDate(endDate)) throw httpErr(400, 'the end date must be a date (YYYY-MM-DD)');
  if (endDate < startDate) throw httpErr(400, 'the end date must be on or after the start date');
  if (!allowPast && endDate < today) throw httpErr(400, 'the end date is in the past');
  if (endDate > addDays(startDate, MAX_YEARS * 366)) throw httpErr(400, `the license period can be at most ${MAX_YEARS} years`);
  const grace = b.grace !== undefined ? !!b.grace : Number(b.graceDays || 0) > 0;
  return { startDate, endDate, hardStop: b.hardStop === true || b.hardStop === 'true' || b.hardStop === 'on', graceDays: grace ? GRACE_DAYS : 0 };
}

// The last day the Desktop works (the end date, or 30 days after it with the grace period). Calendar date, Desktop's own clock.
const lastDay = (p) => addDays(p.endDate, p.graceDays || 0);
// Until when the config file can be imported: the end of the end date anywhere on earth (UTC-12), as an instant.
const importUntil = (p) => new Date(Date.parse(p.endDate + 'T00:00:00Z') + 36 * 3600e3);

function document(p, { configId, keyId, label, issuedAt = new Date() } = {}) {
  return { type: DOC_TYPE, v: 1, startDate: p.startDate, endDate: p.endDate, hardStop: !!p.hardStop, graceDays: p.graceDays || 0, lastDay: lastDay(p),
    rule: 'The Desktop works through the end of lastDay on its own clock. With hardStop it then does a final log push and stops. Without hardStop nothing stops.',
    configId: configId || null, keyId: keyId || null, label: label || null, issuedAt: new Date(issuedAt).toISOString() };
}
// signer = { raw, keyId, privateKey } from desktopconfig.signingKey()
function sign(doc, signer) {
  const documentJson = JSON.stringify(doc);
  return { document: doc, documentJson, signature: crypto.sign(null, Buffer.from(documentJson, 'utf8'), signer.privateKey).toString('base64url'), alg: 'Ed25519', signerKeyId: signer.keyId, signerPublicKey: Buffer.from(signer.raw).toString('base64url') };
}
// Reference check (the Desktop does the same): signature by the trusted config signing key, then the document.
const SPKI_ED25519 = Buffer.from('302a300506032b6570032100', 'hex');
function verify(env, trustedPublicKeyB64u) {
  if (!env || typeof env.documentJson !== 'string' || typeof env.signature !== 'string') throw new Error('no license period');
  const raw = Buffer.from(trustedPublicKeyB64u || env.signerPublicKey || '', 'base64url'); if (raw.length !== 32) throw new Error('bad signer key');
  const pub = crypto.createPublicKey({ key: Buffer.concat([SPKI_ED25519, raw]), format: 'der', type: 'spki' });
  if (!crypto.verify(null, Buffer.from(env.documentJson, 'utf8'), pub, Buffer.from(env.signature, 'base64url'))) throw new Error('bad license period signature');
  const d = JSON.parse(env.documentJson); if (d.type !== DOC_TYPE || d.v !== 1 || !validDate(d.startDate) || !validDate(d.endDate)) throw new Error('not a license period');
  return d;
}
const asDate = (v) => (typeof v === 'string' ? v.slice(0, 10) : isoDate(v));   // queries select DATE columns as text (no time zone shift)
const fromRow = (r) => (r && r.start_date ? { startDate: asDate(r.start_date), endDate: asDate(r.end_date), hardStop: !!r.hard_stop, graceDays: Number(r.grace_days || 0) } : null);

module.exports = { GRACE_DAYS, normalize, lastDay, importUntil, document, sign, verify, fromRow, isoDate, addDays, validDate, DOC_TYPE };
