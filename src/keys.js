'use strict';
// API keys for GT Edge Desktop apps. Format: gtobs_<43 chars base64url> (256 bits). Shown once; only sha256 is stored.
const crypto = require('crypto');
const { sha256 } = require('./integrity');

const PREFIX = 'gtobs_';
const newKey = () => PREFIX + crypto.randomBytes(32).toString('base64url');
const looksLikeKey = (k) => typeof k === 'string' && k.startsWith(PREFIX) && k.length >= PREFIX.length + 40 && k.length < 200;
const hashKey = (k) => sha256('gtobs-key:' + k);
const displayPrefix = (k) => k.slice(0, PREFIX.length + 6);
const newId = () => crypto.randomUUID();
module.exports = { PREFIX, newKey, looksLikeKey, hashKey, displayPrefix, newId };
