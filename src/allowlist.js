'use strict';
// 0.6.7: model and inference provider allow list (ALLOWLIST_SCHEMA.md, docs/ALLOWLIST.md). Off and empty by default:
// no default list and no default policy. It travels in Endpoint Profiles (signed, re-delivered on every sync), in the
// signed .gtlogcfg payload and in the enrollment answer. Absent in older configs and profiles, which means off.
const { httpErr } = require('./store');

const MAX_LEN = 200; const MAX_ITEMS = 500;
const OFF = () => ({ enabled: false, models: { families: [], exact: [], patterns: [] }, providers: { exact: [], patterns: [] }, locked: false, mode: 'block' });
const ENTRY = /^[A-Za-z0-9][A-Za-z0-9 ._:/@+-]*$/;          // a model id, family, provider label or host
const PATTERN = /^[A-Za-z0-9 ._:/@+*?-]+$/;                  // globs: only * and ?

function list(v, what, kind, isBlocked) {
  if (v === undefined || v === null) return [];
  if (!Array.isArray(v)) throw httpErr(400, `${what} must be a list`);
  const out = [...new Set(v.map((x) => String(x == null ? '' : x).trim()).filter(Boolean))];
  if (out.length > MAX_ITEMS) throw httpErr(400, `${what} can hold at most ${MAX_ITEMS} entries`);
  for (const x of out) {
    if (x.length > MAX_LEN) throw httpErr(400, `"${x.slice(0, 40)}…" in ${what} is longer than ${MAX_LEN} characters`);
    if (!(kind === 'pattern' ? PATTERN : ENTRY).test(x)) throw httpErr(400, kind === 'pattern' ? `"${x}" in ${what}: patterns may use letters, digits, . _ : / @ + - and the wildcards * and ? only` : `"${x}" in ${what} is not a model or provider name`);
    if (isBlocked && isBlocked(x.replace(/[*?]/g, ' '))) throw httpErr(400, `"${x}" in ${what} names a Chinese model family, which GT Edge Endpoint Manager profiles never allow`);
  }
  return out;
}
function normalize(input, { isBlocked = null } = {}) {
  if (input === undefined || input === null || input === false) return OFF();
  if (typeof input !== 'object') throw httpErr(400, 'allow must be an object');
  const m = input.models || {}; const p = input.providers || {};
  if (input.mode !== undefined && !['block', 'warn'].includes(input.mode)) throw httpErr(400, 'allow.mode must be "block" (or "warn")');
  return { enabled: input.enabled === true,
    models: { families: list(m.families, 'approved model families', 'entry', isBlocked), exact: list(m.exact, 'approved models', 'entry', isBlocked), patterns: list(m.patterns, 'approved model patterns', 'pattern', isBlocked) },
    providers: { exact: list(p.exact, 'approved providers', 'entry'), patterns: list(p.patterns, 'approved provider patterns', 'pattern') },
    locked: input.locked === true, mode: input.mode || 'block' };
}
// Warnings shown when an administrator saves: an empty list while the allow list is on approves nothing in it (a deliberate lock-everything state).
function warnings(a) {
  if (!a || !a.enabled) return [];
  const w = [];
  if (!a.models.families.length && !a.models.exact.length && !a.models.patterns.length) w.push('The allow list is on and approves no models, so Desktop will refuse every model.');
  if (!a.providers.exact.length && !a.providers.patterns.length) w.push('The allow list is on and approves no providers, so Desktop will refuse every provider, local engines included.');
  return w;
}
// The same matching rules the Desktop applies (used by EM when it delivers pushed endpoints and keys).
const glob = (p) => new RegExp('^' + p.replace(/[.+^${}()|[\]\\/]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$', 'i');
const family = (id) => { const m = String(id || '').toLowerCase().replace(/^[^/]*\//, '').match(/^[a-z]+/); return m ? m[0] : ''; };
function modelOk(a, model) {
  if (!a || !a.enabled) return true; const id = String(model || '');
  return a.models.families.some((f) => family(id) === f.toLowerCase() || id.toLowerCase().startsWith(f.toLowerCase())) || a.models.exact.some((x) => x.toLowerCase() === id.toLowerCase()) || a.models.patterns.some((p) => glob(p).test(id));
}
function providerOk(a, provider) {
  if (!a || !a.enabled) return true; const v = String(provider || '');
  return a.providers.exact.some((x) => x.toLowerCase() === v.toLowerCase()) || a.providers.patterns.some((p) => glob(p).test(v));
}
const allowed = (a, model, provider) => modelOk(a, model) && providerOk(a, provider);
module.exports = { OFF, normalize, warnings, modelOk, providerOk, allowed, family };
