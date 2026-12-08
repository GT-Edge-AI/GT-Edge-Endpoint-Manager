'use strict';
// 0.6.7 test helper: a signed-in console session for a role (admin, auditor, security), through the real user and password flow.
const crypto = require('crypto');
const cookieOf = (r) => (r.headers.getSetCookie() || []).map((c) => c.split(';')[0]).find((c) => c.startsWith('gtobs_session=') && c.length > 14);
async function asRole(s, role, email = `${role}-${crypto.randomBytes(3).toString('hex')}@example.com`) {
  const c = await s.admin('POST', '/api/users', { email, name: role, role }); if (c.status !== 201) throw new Error(c.text);
  let r = await s.api('POST', '/auth/login', { email, password: c.body.temporaryPassword }); let cookie = cookieOf(r);
  const pw = 'Correct horse battery ' + crypto.randomBytes(4).toString('hex');
  r = await s.api('POST', '/auth/password', { current: c.body.temporaryPassword, password: pw }, { cookie }); cookie = cookieOf(r) || cookie;
  return (method, path, body) => s.api(method, path, body, { cookie });
}
module.exports = { asRole, cookieOf };
