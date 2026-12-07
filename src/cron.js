'use strict';
// 5-field cron (minute hour day-of-month month day-of-week), UTC. Supports *, lists (1,15), ranges (1-5) and steps (*/15, 0-30/10).
const RANGES = [[0, 59], [0, 23], [1, 31], [1, 12], [0, 7]];
function parseField(f, [lo, hi]) {
  const out = new Set();
  for (const part of f.split(',')) {
    const m = /^(\*|\d+(?:-\d+)?)(?:\/(\d+))?$/.exec(part); if (!m) throw new Error(`bad cron field "${f}"`);
    const step = m[2] ? Number(m[2]) : 1; if (step < 1) throw new Error('cron step must be at least 1');
    let a; let b;
    if (m[1] === '*') { a = lo; b = hi; } else if (m[1].includes('-')) { [a, b] = m[1].split('-').map(Number); } else { a = Number(m[1]); b = m[2] ? hi : a; }
    if (a < lo || b > hi || a > b) throw new Error(`cron value out of range in "${f}"`);
    for (let i = a; i <= b; i += step) out.add(i);
  }
  return out;
}
function parseCron(expr) {
  const p = String(expr || '').trim().split(/\s+/); if (p.length !== 5) throw new Error('cron needs 5 fields: minute hour day-of-month month day-of-week');
  const [mi, ho, dom, mon, dow] = p.map((f, i) => parseField(f, RANGES[i]));
  if (dow.has(7)) { dow.add(0); dow.delete(7); }
  return { mi, ho, dom, mon, dow, domStar: p[2] === '*', dowStar: p[4] === '*' };
}
function matches(c, d) {   // d: Date, evaluated in UTC
  if (!c.mi.has(d.getUTCMinutes()) || !c.ho.has(d.getUTCHours()) || !c.mon.has(d.getUTCMonth() + 1)) return false;
  const domOk = c.dom.has(d.getUTCDate()); const dowOk = c.dow.has(d.getUTCDay());
  return c.domStar && c.dowStar ? true : c.domStar ? dowOk : c.dowStar ? domOk : domOk || dowOk;   // standard cron: if both restricted, either may match
}
function nextRun(expr, from = new Date()) {
  const c = parseCron(expr); const d = new Date(from.getTime()); d.setUTCSeconds(0, 0); d.setUTCMinutes(d.getUTCMinutes() + 1);
  for (let i = 0; i < 366 * 24 * 60; i++) { if (matches(c, d)) return d; d.setUTCMinutes(d.getUTCMinutes() + 1); }
  throw new Error('cron expression never matches');
}
module.exports = { parseCron, matches, nextRun };
