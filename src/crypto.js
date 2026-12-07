'use strict';
// App-side encryption at rest: AES-256-GCM per value, random 96-bit IV, key id in the envelope so keys can be rotated.
// Stored form: enc:v1:<kid>:<iv b64url>:<tag b64url>:<ciphertext b64url>
const crypto = require('crypto');
const fs = require('fs');

function parseKeys(text) {
  const keys = [];
  for (const part of String(text || '').split(/[,\n]/).map((s) => s.trim()).filter((s) => s && !s.startsWith('#'))) {
    const i = part.indexOf(':'); if (i < 1) throw new Error('encryption key entries must look like kid:base64key');
    const kid = part.slice(0, i); const key = Buffer.from(part.slice(i + 1), 'base64');
    if (!/^[A-Za-z0-9_-]{1,32}$/.test(kid)) throw new Error('encryption key id must be 1-32 letters, digits, _ or -');
    if (key.length !== 32) throw new Error(`encryption key ${kid} must be 32 bytes (base64 of 32 random bytes)`);
    keys.push({ kid, key });
  }
  return keys;
}

function makeCipher(cfg) {
  let text = cfg.encryptionKeys;
  if (!text && cfg.encryptionKeysFile) text = fs.readFileSync(cfg.encryptionKeysFile, 'utf8');
  const keys = parseKeys(text);
  if (!keys.length && cfg.requireEncryption) throw new Error('No encryption key: set OBS_ENCRYPTION_KEYS or OBS_ENCRYPTION_KEYS_FILE (or OBS_REQUIRE_ENCRYPTION=false for a throwaway test setup)');
  const byKid = new Map(keys.map((k) => [k.kid, k.key]));
  const active = keys[0];
  return {
    enabled: !!active,
    activeKid: active ? active.kid : null,
    encrypt(plain) {
      if (plain == null || !active) return plain;
      const iv = crypto.randomBytes(12);
      const c = crypto.createCipheriv('aes-256-gcm', active.key, iv);
      const ct = Buffer.concat([c.update(String(plain), 'utf8'), c.final()]);
      return `enc:v1:${active.kid}:${iv.toString('base64url')}:${c.getAuthTag().toString('base64url')}:${ct.toString('base64url')}`;
    },
    decrypt(stored) {
      if (typeof stored !== 'string' || !stored.startsWith('enc:v1:')) return stored;
      const [, , kid, iv, tag, ct] = stored.split(':');
      const key = byKid.get(kid); if (!key) throw new Error(`encryption key "${kid}" is not configured; cannot decrypt`);
      const d = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(iv, 'base64url'));
      d.setAuthTag(Buffer.from(tag, 'base64url'));
      return Buffer.concat([d.update(Buffer.from(ct, 'base64url')), d.final()]).toString('utf8');
    },
  };
}
const generateKey = (kid = 'k' + new Date().toISOString().slice(0, 10).replace(/-/g, '')) => `${kid}:${crypto.randomBytes(32).toString('base64')}`;
module.exports = { makeCipher, parseKeys, generateKey };
