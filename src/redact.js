'use strict';
// Redaction of conversation text before it is hashed and stored.
const BUILTIN = [
  { name: 'private_key', regex: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g },
  { name: 'secret', regex: /\b(?:gtobs_[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|xox[abprs]-[A-Za-z0-9-]{10,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b/g },
  { name: 'email', regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g },
  { name: 'iban', regex: /\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){3,7}(?: ?[A-Z0-9]{1,3})?\b/g },
  { name: 'ssn', regex: /\b(?!000|666|9\d\d)\d{3}[- ](?!00)\d{2}[- ](?!0000)\d{4}\b/g },
  { name: 'card', regex: /\b(?:\d[ -]?){12,18}\d\b/g, check: luhn },
  { name: 'phone', regex: /(?<![\w.])(?:\+?\d{1,3}[ .-]?)?(?:\(\d{3}\)|\d{3})[ .-]\d{3}[ .-]\d{4}\b/g },
];
function luhn(m) {
  const d = m.replace(/\D/g, ''); if (d.length < 13 || d.length > 19) return false;
  let sum = 0; let alt = false;
  for (let i = d.length - 1; i >= 0; i--) { let n = +d[i]; if (alt) { n *= 2; if (n > 9) n -= 9; } sum += n; alt = !alt; }
  return sum % 10 === 0;
}
function makeRedactor(cfg) {
  if (cfg.redaction === 'off') return { enabled: false, mode: 'off', apply: (t) => ({ text: t, counts: null }) };
  const rules = [...BUILTIN];
  if (cfg.redaction === 'custom') for (const p of JSON.parse(cfg.redactPatterns)) rules.push({ name: String(p.name || 'custom').replace(/[^A-Za-z0-9_-]/g, '_'), regex: new RegExp(p.regex, p.flags && /g/.test(p.flags) ? p.flags : (p.flags || '') + 'g') });
  // custom mode = built-ins plus your own patterns
  return {
    enabled: true, mode: cfg.redaction, rules: rules.map((r) => r.name),
    apply(text) {
      const counts = {}; let out = String(text);
      for (const r of rules) out = out.replace(r.regex, (m) => { if (r.check && !r.check(m)) return m; counts[r.name] = (counts[r.name] || 0) + 1; return `[REDACTED:${r.name}]`; });
      return { text: out, counts: Object.keys(counts).length ? counts : null };
    },
  };
}
module.exports = { makeRedactor };
