'use strict';
// 0.6.6: required and locked sending. Schema: docs/DESKTOP_CONFIG.md section 4.1 and docs/ENDPOINT_PROFILES.md.
//   send = { required, locked, lockedFields? }
//   required: conversations must be sent (implies locked, and telemetry.enabled and telemetry.conversations true)
//   locked:   the send settings are read-only in Desktop until a newer signed config or profile says otherwise
// Absent in every config and profile made before 0.6.6, which means required=false, locked=false.
const { httpErr } = require('./store');
const FIELDS = ['enabled', 'server', 'key', 'fingerprint', 'conversations', 'systemEvents', 'systemEventLevel', 'accessLogs', 'modelChanges'];
const NONE = Object.freeze({ required: false, locked: false });

function normalize(input) {   // input: undefined | { required, locked } | boolean (shorthand for required)
  const i = input && typeof input === 'object' ? input : { required: !!input };
  const required = !!i.required; const locked = required || !!i.locked;
  return locked ? { required, locked, lockedFields: FIELDS.slice() } : { required: false, locked: false };
}
const merge = (a, b) => normalize({ required: !!(a && a.required) || !!(b && b.required), locked: !!(a && a.locked) || !!(b && b.locked) });
// required sending cannot be signed together with sending switched off
function enforce(tele, send, what = 'this') {
  if (!send.required) return tele;
  if (tele.enabled === false || tele.conversations === false) throw httpErr(400, `"Require conversations be sent" needs "Send telemetry" and "Conversations" on in ${what}`);
  return { ...tele, enabled: true, conversations: true };
}
const read = (obj) => normalize(obj && obj.send);
module.exports = { FIELDS, NONE, normalize, merge, enforce, read };
