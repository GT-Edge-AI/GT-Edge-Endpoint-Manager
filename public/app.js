'use strict';
// GT Edge Endpoint Manager web UI. Plain JS, no build step, no third-party code.
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const when = (t) => (t ? new Date(t).toLocaleString() : '');
const ago = (t) => { if (!t) return 'never'; const s = (Date.now() - new Date(t)) / 1000; return s < 90 ? 'just now' : s < 5400 ? Math.round(s / 60) + ' min ago' : s < 129600 ? Math.round(s / 3600) + ' h ago' : Math.round(s / 86400) + ' days ago'; };
const bytes = (n) => { if (!n) return ''; const u = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0; while (n >= 1024 && i < 4) { n /= 1024; i++; } return n.toFixed(i ? 1 : 0) + ' ' + u[i]; };
let me = null; let lastFilter = {}; let nextBefore = null;

async function api(method, path, body) {
  const r = await fetch(path, { method, headers: body ? { 'content-type': 'application/json' } : {}, body: body ? JSON.stringify(body) : undefined, credentials: 'same-origin' });
  const j = await r.json().catch(() => ({}));
  if (r.status === 401) { showLogin(); throw new Error('Please sign in'); }
  if (!r.ok) throw new Error(j.error || 'HTTP ' + r.status);
  return j;
}

async function boot() {
  const c = await (await fetch('/auth/config')).json();
  if (!c.user) return showLogin(c);
  me = c.user;
  $('#login').classList.add('hidden');
  if (me.mustChange) { $('#app').classList.add('hidden'); $('#change-password').classList.remove('hidden'); return; }
  $('#change-password').classList.add('hidden'); $('#app').classList.remove('hidden');
  $('#who').textContent = `${me.name || me.subject} (${me.role})`;
  if (me.role !== 'admin') $$('.admin-only').forEach((e) => e.classList.add('hidden'));
  show('overview');
  if (me.role === 'admin' && c.setup && !c.setup.completed && !sessionStorage.getItem('gtobs-setup-later')) openWizard();
}
function showLogin(c) {
  $('#app').classList.add('hidden'); $('#login').classList.remove('hidden');
  if (!c) return fetch('/auth/config').then((r) => r.json()).then(showLogin);
  if (c.sso) { $('#sso-btn').textContent = 'Sign in with ' + c.sso.name; $('#sso-btn').classList.remove('hidden'); }
  if (c.passwordLogin) $('#login-password').classList.remove('hidden');
  if (!c.sso) $('#pw-or').classList.add('hidden');
  if (c.localLogin) $('#local-form').classList.remove('hidden');
}
$('#local-form').addEventListener('submit', async (e) => {
  e.preventDefault(); $('#login-err').textContent = '';
  const r = await fetch('/auth/login', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ token: $('#local-token').value }) });
  if (!r.ok) { $('#login-err').textContent = (await r.json().catch(() => ({}))).error || 'Sign-in failed'; return; }
  $('#local-token').value = ''; boot();
});
$('#login-password').addEventListener('submit', async (e) => {
  e.preventDefault(); $('#login-err').textContent = '';
  const r = await fetch('/auth/login', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email: $('#login-email').value, password: $('#login-pass').value }) });
  if (!r.ok) { $('#login-err').textContent = (await r.json().catch(() => ({}))).error || 'Sign-in failed'; return; }
  $('#login-pass').value = ''; boot();
});
$('#change-password-form').addEventListener('submit', async (e) => {
  e.preventDefault(); const err = $('#cp-err'); err.textContent = '';
  if ($('#cp-new').value !== $('#cp-new2').value) { err.textContent = 'The two new passwords are different.'; return; }
  const r = await fetch('/auth/password', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ current: $('#cp-current').value, password: $('#cp-new').value }) });
  if (!r.ok) { err.textContent = (await r.json().catch(() => ({}))).error || 'Could not change the password'; return; }
  $$('#change-password input').forEach((i) => { i.value = ''; }); boot();
});
$('#logout').addEventListener('click', async () => { await fetch('/auth/logout', { method: 'POST' }); location.reload(); });

$('#tabs').addEventListener('click', (e) => { const b = e.target.closest('button[data-tab]'); if (b) { show(b.dataset.tab); setNav(false); } });
// 0.6.5 mobile: the section menu collapses behind a Menu button on narrow screens
function setNav(open) { $('#app-header').classList.toggle('nav-open', open); $('#nav-toggle').setAttribute('aria-expanded', String(open)); }
$('#nav-toggle').addEventListener('click', () => setNav(!$('#app-header').classList.contains('nav-open')));
// 0.6.5 mobile: each table cell carries its column name, so tables can be shown as cards on a phone
function labelTables(root = document) { for (const t of root.querySelectorAll('table')) { const h = [...t.querySelectorAll('thead th')].map((th) => th.textContent.trim()); if (!h.length) continue; t.classList.add('rt'); for (const tr of t.querySelectorAll('tbody tr')) [...tr.children].forEach((td, i) => { if (!td.hasAttribute('data-label') && h[i]) td.setAttribute('data-label', h[i]); }); } }
new MutationObserver(() => labelTables($('main'))).observe(document.querySelector('main'), { childList: true, subtree: true });
function show(tab) {
  $$('#tabs button').forEach((b) => b.classList.toggle('active', b.dataset.tab === tab));
  $$('main > section').forEach((s) => s.classList.toggle('hidden', s.id !== 'tab-' + tab));
  ({ overview, metrics: () => metrics(true), web: () => webActivity(webFilter), conversations: () => conversations(true), models, backups, devices, records: () => records(lastFilter), audit, keys, endpoints, integrity: () => codeIntegrity(), siem: () => renderForwarding($('#siem')), push: () => renderPush($('#push')), content: () => renderContent($('#content')), ask: () => renderAsk(), settings: () => settingsTab() })[tab]().catch((err) => alert(err.message));
}

async function overview() {
  const o = await api('GET', '/api/overview');
  const tiles = [['Conversation turns', (o.conversations || 0).toLocaleString()], ['Threads', (o.threads || 0).toLocaleString()], ['Models used', o.models || 0], ['Access events 30d', o.access30d || 0], ['Model changes 30d', o.modelChanges30d || 0], ['Kill switch ops 30d', o.killSwitch30d || 0], ['Devices', o.devices], ['Active API keys', o.activeKeys], ['Records stored', o.records.toLocaleString()], ['Last 24 hours', o.records24h.toLocaleString()], ['Errors 24h', o.errors24h], ['Keeping', o.settings.legalHold ? 'Everything (legal hold)' : o.settings.retentionDays + ' days']];
  $('#tiles').innerHTML = tiles.map(([l, n]) => `<div class="tile"><div class="n">${esc(n)}</div><div class="l">${esc(l)}</div></div>`).join('');
  $('#ingest-url').textContent = o.ingestUrl;
  if (me.role === 'admin') systemStatus().catch(() => {});
  integrityBanner().catch(() => {});
  $('#protection').innerHTML = `<div class="kv">
    <span class="muted">Records at rest</span><span>${o.encryption.atRest ? `<span class="pill ok">Encrypted (AES-256-GCM, key ${esc(o.encryption.activeKeyId)})</span>` : '<span class="pill bad">Not encrypted</span>'}</span>
    <span class="muted">Desktop connections</span><span>HTTPS with TLS 1.3, one API key per app</span>
    <span class="muted">Audit trail</span><span>Append-only, SHA-256 hash chain</span>
    <span class="muted">Chain head</span><span><code>#${esc(o.chainHead.seq)} ${esc(o.chainHead.hash)}</code></span>
    <span class="muted">Oldest record</span><span>${esc(when(o.oldest) || 'none yet')}</span></div>`;
}


// ---- conversations: prompt and response with the model used ----
const firstText = (d) => { const m = (d.messages || []).filter((x) => x.role === 'user').pop() || (d.messages || [])[0]; return m ? m.content : ''; };
// 0.6.6: one small helper keeps a screen fresh. Every 10 seconds it asks for rows newer than the newest one on screen and adds them on top, so filters, search text,
// scroll position, older rows and opened records stay exactly as they are. It waits while the user types in search, while a record is open, while the tab is hidden, or when paused.
const AUTO_MS = 10000; const autoPaused = () => localStorage.getItem('em-autorefresh-paused') === '1';
function autoRefresh({ root, section, form, tick, isOpen }) {
  const box = $(root); const state = box.querySelector('.state'); const btn = box.querySelector('[data-pause]'); let busy = false; let lastOk = null;
  const why = () => {
    if (autoPaused()) return 'paused';
    if ($('#' + section).classList.contains('hidden')) return 'hidden';
    if (document.hidden) return 'tab in background';
    const f = $(form); if (f.contains(document.activeElement) && /^(INPUT|TEXTAREA|SELECT)$/.test(document.activeElement.tagName)) return 'paused while typing';
    if (isOpen()) return 'paused while a record is open';
    return '';
  };
  const paint = () => { const w = why(); box.classList.toggle('paused', !!w && w !== 'hidden'); btn.textContent = autoPaused() ? 'Resume' : 'Pause'; state.textContent = (w && w !== 'hidden' ? '· ' + w : lastOk ? '· updated ' + lastOk : ''); };
  btn.addEventListener('click', () => { localStorage.setItem('em-autorefresh-paused', autoPaused() ? '0' : '1'); $$('.autorefresh').forEach((x) => x.dispatchEvent(new Event('repaint'))); });
  box.addEventListener('repaint', paint);
  setInterval(async () => {
    paint(); if (why() || busy) return; busy = true;
    try { await tick(); lastOk = new Date().toLocaleTimeString(); } catch (_) { /* a missed refresh is silent; the next one tries again */ } finally { busy = false; paint(); }
  }, AUTO_MS);
  document.addEventListener('visibilitychange', paint); $(form).addEventListener('focusin', paint); $(form).addEventListener('focusout', () => setTimeout(paint, 0));
  return paint;
}
// new rows go on top; if the page is scrolled down, shift it by the height added so the rows being read do not move
function prependRows(tbody, html) {
  if (!html) return; const before = document.documentElement.scrollHeight; const y = window.scrollY;
  tbody.insertAdjacentHTML('afterbegin', html);
  if (y > 0) window.scrollTo(0, y + (document.documentElement.scrollHeight - before));
}

// 0.6.6.1 (Tom 12:45 AM): compact rows. Prompt and response are cut to two lines; the drag bar on a row's bottom edge (mouse, touch, keyboard) shows more, double-click toggles full / compact.
const CELL_MAX = 20000;   // characters kept in a table cell; the opened record always has the full text
const respText = (d) => d.contentHidden ? null : d.response == null ? '<span class="muted">none recorded</span>' : d.response === '' ? '<span class="muted">(empty)</span>' : esc(String(d.response).slice(0, CELL_MAX));
const shortId = (id, n = 10) => { id = String(id || ''); return id.length > n + 2 ? `<span class="trunc" title="${esc(id)}">${esc(id.slice(0, n))}&hellip;</span>` : esc(id); };
// the Desktop fills a missing user with "device:<device id>": then the User column says "(this device)" instead of repeating the id
const userCell = (x) => { const a = x.actor || ''; if (!a || a === 'device:' + x.device_id) return '<span class="muted" title="no signed-in user reported; the device id is in the Device column">(device)</span>'; return `<span class="trunc" title="${esc(a)}">${esc(a)}</span>`; };
const rowHeights = new Map();   // seq -> px chosen with the drag bar, kept while the page is open (auto-refresh keeps it)
const convRow = (x) => { const d = x.data || {}; const hidden = '<span class="muted">content hidden for your role</span>';
  return `<tr class="click conv-row" data-seq="${esc(x.seq)}" data-c="${esc(x.conversation_id)}"><td>${x.seq}</td><td class="nowrap">${esc(when(x.ts))}</td><td>${userCell(x)}</td><td>${shortId(x.device_id)}</td><td><b>${esc(x.model || '')}</b></td><td>${esc(x.provider || '')}</td><td class="muted small">${shortId(x.conversation_id, 8)}</td>`
    + `<td class="msg"><div class="clamp">${d.contentHidden ? hidden : esc(firstText(d).slice(0, CELL_MAX))}</div></td><td class="msg turn-resp"><div class="clamp">${d.contentHidden ? hidden : respText(d)}</div>`
    + `<div class="row-grip" tabindex="0" role="separator" aria-orientation="horizontal" aria-label="Row height for #${esc(x.seq)}: drag or use the Up and Down arrows to see more, Enter to switch full or compact" title="Drag to see more. Double-click: full or compact"></div></td></tr>`; };
function applyRowHeight(tr) {
  const h = rowHeights.get(tr.dataset.seq); const cells = tr.querySelectorAll('.clamp');
  cells.forEach((c) => { if (h == null) { c.classList.remove('open'); c.style.maxHeight = ''; } else { c.classList.add('open'); c.style.maxHeight = h + 'px'; } });
  const g = tr.querySelector('.row-grip'); if (g) g.setAttribute('aria-valuenow', String(h == null ? 0 : h));
}
const fullHeight = (tr) => Math.max(...[...tr.querySelectorAll('.clamp')].map((c) => { const o = c.style.maxHeight; c.style.maxHeight = 'none'; const v = c.scrollHeight; c.style.maxHeight = o; return v; }));
const compactHeight = (tr) => { const c = tr.querySelector('.clamp'); return c ? parseFloat(getComputedStyle(c).lineHeight) * 2 || 40 : 40; };
function setRowHeight(tr, h) {
  const full = fullHeight(tr); const min = compactHeight(tr);
  if (h == null || h <= min + 1) rowHeights.delete(tr.dataset.seq); else rowHeights.set(tr.dataset.seq, Math.round(Math.min(h, full)));
  applyRowHeight(tr);
}
function wireGrip(tr) {
  const g = tr.querySelector('.row-grip'); if (!g || g.dataset.wired) return; g.dataset.wired = '1';
  const stop = (e) => { e.stopPropagation(); };
  g.addEventListener('click', stop);
  g.addEventListener('pointerdown', (e) => {
    e.preventDefault(); e.stopPropagation(); g.setPointerCapture(e.pointerId); tr.classList.add('resizing');
    const y0 = e.clientY; const h0 = rowHeights.get(tr.dataset.seq) ?? compactHeight(tr);
    const move = (ev) => setRowHeight(tr, h0 + (ev.clientY - y0));
    const up = () => { g.removeEventListener('pointermove', move); g.removeEventListener('pointerup', up); g.removeEventListener('pointercancel', up); tr.classList.remove('resizing'); };
    g.addEventListener('pointermove', move); g.addEventListener('pointerup', up); g.addEventListener('pointercancel', up);
  });
  g.addEventListener('dblclick', (e) => { e.stopPropagation(); setRowHeight(tr, rowHeights.has(tr.dataset.seq) ? null : fullHeight(tr)); });
  g.addEventListener('keydown', (e) => {
    const cur = rowHeights.get(tr.dataset.seq) ?? compactHeight(tr);
    if (e.key === 'ArrowDown') { e.preventDefault(); setRowHeight(tr, cur + 40); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); setRowHeight(tr, cur - 40); }
    else if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); e.stopPropagation(); setRowHeight(tr, rowHeights.has(tr.dataset.seq) ? null : fullHeight(tr)); }
    else if (e.key === 'Home') { e.preventDefault(); setRowHeight(tr, null); } else if (e.key === 'End') { e.preventDefault(); setRowHeight(tr, fullHeight(tr)); }
  });
}
let convApplied = {}; let convTop = 0;
function convFilter() { const f = Object.fromEntries(new FormData($('#conv-filters')).entries()); for (const k of ['since', 'until']) if (f[k]) f[k] = new Date(f[k]).toISOString(); return Object.fromEntries(Object.entries(f).filter(([, v]) => v)); }
$('#conv-filters').addEventListener('submit', (e) => { e.preventDefault(); conversations(true).catch((err) => alert(err.message)); });
$('#conv-export').addEventListener('click', () => { const q = new URLSearchParams({ ...convFilter(), type: 'conversation', format: 'csv' }); location.href = '/api/export?' + q; });
const wireConvRows = (root) => root.querySelectorAll('tr.click').forEach((tr) => { tr.onclick = () => convDetail(tr.dataset.c); wireGrip(tr); applyRowHeight(tr); });
// apply = true: run the filters now on the form (Search button, opening the tab); otherwise reload with the filters already applied
async function conversations(apply = true) {
  if (apply) convApplied = convFilter();
  const r = await api('GET', '/api/conversations?' + new URLSearchParams({ ...convApplied, limit: 100 }));
  convTop = r.turns.length ? Math.max(...r.turns.map((x) => Number(x.seq))) : 0;
  $('#conv-table tbody').innerHTML = r.turns.map(convRow).join('') || '<tr><td colspan="9" class="muted">No conversations recorded.</td></tr>';
  wireConvRows($('#conv-table tbody'));
}
async function conversationsRefresh() {
  if (convApplied.q) { return; }   // a text search is a snapshot: rows are only added by pressing Search
  const r = await api('GET', '/api/conversations?' + new URLSearchParams({ ...convApplied, ...(convTop ? { afterSeq: convTop } : {}), limit: 100 }));
  if (!r.turns.length) return;
  if (r.turns.length >= 100) return conversations(false);   // more than a page arrived: reload the first page instead of leaving a gap
  convTop = Math.max(convTop, ...r.turns.map((x) => Number(x.seq)));
  const tb = $('#conv-table tbody'); if (tb.querySelector('td.muted[colspan]')) tb.innerHTML = '';
  prependRows(tb, r.turns.map(convRow).join('')); wireConvRows(tb);
}
autoRefresh({ root: '#conv-auto', section: 'tab-conversations', form: '#conv-filters', tick: conversationsRefresh, isOpen: () => !$('#conv-detail').classList.contains('hidden') });
async function convDetail(id) {
  const r = await api('GET', '/api/conversations/' + encodeURIComponent(id)); const el = $('#conv-detail'); el.classList.remove('hidden');
  el.innerHTML = `<h3>Thread <code>${esc(id)}</code> <button class="btn small" type="button" id="conv-close" style="float:right">Close</button></h3>` + r.turns.map((t) => { const d = t.data || {}; const m = d.model || {};
    return `<div class="turn"><div class="muted small">#${t.seq} · ${esc(when(t.ts))} · ${esc(t.actor || '')} · device ${esc(t.device_id)} · model <b>${esc(m.id || t.model)}</b> (${esc(m.provider || t.provider || '')}${m.engine ? ', ' + esc(m.engine) : ''}) · ${d.totalTokens != null ? d.totalTokens + ' tokens' : ''} ${d.ok === false ? '<span class="pill bad">failed</span>' : ''}</div>`
      + (d.contentHidden ? '<p class="muted">Content hidden for your role.</p>' : (d.messages || []).map((x) => `<pre><b>${esc(x.role)}:</b> ${esc(x.content)}</pre>`).join('') + (d.response != null ? `<pre><b>model:</b> ${esc(d.response)}</pre>` : '<p class="muted">No response recorded.</p>'))
      + `<div class="muted small">prompt sha256 <code>${esc(d.promptSha256 || '')}</code> · response sha256 <code>${esc(d.responseSha256 || '')}</code> · record hash <code>${esc(t.hash)}</code></div></div>`; }).join('<hr>');
  $('#conv-close').addEventListener('click', () => { el.classList.add('hidden'); el.innerHTML = ''; $('#conv-auto').dispatchEvent(new Event('repaint')); });
  $('#conv-auto').dispatchEvent(new Event('repaint'));
  el.scrollIntoView({ behavior: 'smooth' });
}

// ---- 0.6.7 Metrics: traffic over time and who, where and which model; counts only, from /api/metrics/traffic ----
let metRange = 'day'; let metApplied = { range: 'day' };
const fmtBucket = (iso, sec) => { const d = new Date(iso); return sec >= 86400 ? d.toLocaleDateString() : sec >= 3600 ? d.toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit' }) : d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }); };
const bucketLabel = (sec) => sec < 3600 ? `${sec / 60} min` : sec < 86400 ? `${sec / 3600} h` : sec < 604800 ? `${sec / 86400} day` : 'week';
// a plain SVG bar chart (no library): one bar per bucket, hover shows time and value
function barChart(values, r, { color = 'var(--accent-bg)', unit = '' } = {}) {
  const W = 900; const H = 160; const n = values.length || 1; const max = Math.max(1, ...values.map((v) => v || 0)); const bw = W / n;
  const t0 = new Date(r.since).getTime(); const step = r.bucketSeconds * 1000;
  const bars = values.map((v, i) => v == null ? '' : `<rect x="${(i * bw + 0.5).toFixed(1)}" y="${(H - (v / max) * (H - 14)).toFixed(1)}" width="${Math.max(1, bw - 1).toFixed(1)}" height="${((v / max) * (H - 14)).toFixed(1)}" fill="${color}"><title>${esc(fmtBucket(new Date(t0 + i * step).toISOString(), r.bucketSeconds))}: ${Number(v).toLocaleString()}${unit}</title></rect>`).join('');
  const ticks = [0, Math.floor(n / 2), n - 1].map((i) => `<span>${esc(fmtBucket(new Date(t0 + i * step).toISOString(), r.bucketSeconds))}</span>`).join('');
  return `<div class="chart"><div class="chart-max muted small">max ${max.toLocaleString()}${unit}</div><svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" role="img">${bars}<line x1="0" y1="${H - 0.5}" x2="${W}" y2="${H - 0.5}" stroke="var(--line)"/></svg><div class="chart-ticks muted small">${ticks}</div></div>`;
}
const breakdown = (title, list, label = (k) => k) => `<div class="card"><h3>${esc(title)}</h3>${list.length ? `<table class="breakdown"><tbody>${(() => { const max = Math.max(1, ...list.map((x) => x.n)); return list.map((x) => `<tr><td>${esc(label(x.key))}</td><td class="bar-cell"><span class="hbar" style="width:${Math.max(2, Math.round((x.n / max) * 100))}%"></span></td><td>${x.n.toLocaleString()}</td></tr>`).join(''); })()}</tbody></table>` : '<p class="muted">Nothing in this range.</p>'}</div>`;
function metFilter() {
  const f = Object.fromEntries(new FormData($('#met-filters')).entries()); const o = { range: metRange };
  if (metRange === 'custom') { if (!f.since || !f.until) throw new Error('Choose From and To for a custom range'); o.since = new Date(f.since).toISOString(); o.until = new Date(f.until).toISOString(); }
  if (f.actor) o.actor = f.actor; if (f.device) o.device = f.device; return o;
}
function paintRange() { $$('#met-filters [data-range]').forEach((b) => b.classList.toggle('primary', b.dataset.range === metRange)); $$('#met-filters .met-custom').forEach((x) => x.classList.toggle('hidden', metRange !== 'custom')); }
$$('#met-filters [data-range]').forEach((b) => b.addEventListener('click', () => { metRange = b.dataset.range; paintRange(); if (metRange !== 'custom') metrics(true).catch((e) => alert(e.message)); }));
$('#met-filters').addEventListener('submit', (e) => { e.preventDefault(); metrics(true).catch((err) => alert(err.message)); });
async function metrics(apply = true) {
  paintRange(); if (apply) metApplied = metFilter();
  const r = await api('GET', '/api/metrics/traffic?' + new URLSearchParams(metApplied));
  const keepSel = (sel, opts, cur) => { const el = $(sel); const v = cur || el.value; el.innerHTML = el.options[0].outerHTML + opts.map(([id, name]) => `<option value="${esc(id)}">${esc(name)}</option>`).join(''); el.value = v; };
  keepSel('#met-user', r.choices.users.map((u) => [u, u]), metApplied.actor); keepSel('#met-device', r.choices.devices.map((d) => [d.id, d.name]), metApplied.device);
  const devName = Object.fromEntries(r.choices.devices.map((d) => [d.id, d.name])); const t = r.totals;
  const tiles = [['Prompts', t.turns], ['Active users', t.users], ['Threads', t.threads], ['Devices sending', t.devices], ['Web pages viewed', t.webViews]];
  const y = window.scrollY;
  $('#met-body').innerHTML = `<div class="tiles">${tiles.map(([l, n]) => `<div class="tile"><div class="n">${Number(n).toLocaleString()}</div><div class="l">${esc(l)}</div></div>`).join('')}</div>
    <p class="muted small">${esc(new Date(r.since).toLocaleString())} to ${esc(new Date(r.until).toLocaleString())} · one bar = ${esc(bucketLabel(r.bucketSeconds))}${metApplied.actor ? ' · user ' + esc(metApplied.actor) : ''}${metApplied.device ? ' · device ' + esc(devName[metApplied.device] || metApplied.device) : ''} · ${esc(r.source)}</p>
    <div class="card"><h3>Prompts over time</h3>${barChart(r.series.turns, r)}</div>
    <div class="card"><h3>Active users over time</h3>${barChart(r.series.activeUsers, r, { color: 'var(--ok)' })}</div>
    <div class="card"><h3>Web pages viewed over time</h3>${barChart(r.series.webViews, r, { color: 'var(--accent)' })}</div>
    <div class="card"><h3>Events and logs over time</h3>${barChart(r.series.events.map((v, i) => v + r.series.logs[i]), r, { color: 'var(--muted)' })}</div>
    ${r.backlog ? `<div class="card"><h3>Offline backlog of this device</h3>${barChart(r.backlog, r, { color: 'var(--warn)', unit: ' events' })}</div>` : ''}
    <div class="grid2">${breakdown('Prompts by user', r.byUser)}${breakdown('Prompts by device', r.byDevice, (k) => devName[k] || k)}${breakdown('Prompts by model', r.byModel)}${breakdown('Web pages by site', r.bySite)}</div>`;
  window.scrollTo(0, y);
}
autoRefresh({ root: '#met-auto', section: 'tab-metrics', form: '#met-filters', tick: () => metrics(false), isOpen: () => false });

// ---- 0.6.7: web activity (web_resource_view events, WEB_VIEW_EVENT.md) with user, site, device, text and time filters ----
let webFilter = {}; let webNext = null; let webTop = 0;
const webRow = (x) => { const d = x.data || {}; return `<tr><td>${x.seq}</td><td class="nowrap">${esc(when(x.ts))}</td><td>${esc(x.actor || '')}</td><td>${shortId(x.device_id)}</td><td>${esc(x.name || d.host || '')}</td>
  <td class="msg"><div class="clamp"><b>${esc(d.title || '')}</b>${d.title ? '<br>' : ''}<span class="muted small">${esc(d.url || x.message || '')}</span></div></td><td>${esc(d.source || '')}${d.ok === false ? ' <span class="pill error">failed</span>' : ''}</td></tr>`; };
const webQuery = (f, extra = {}) => new URLSearchParams(Object.fromEntries(Object.entries({ ...f, type: 'event', kind: 'web_resource_view', ...extra }).filter(([, v]) => v !== '' && v != null)));
function webFromForm() { const f = Object.fromEntries(new FormData($('#web-filters'))); for (const k of ['since', 'until']) if (f[k]) f[k] = new Date(f[k]).toISOString(); return f; }
async function webFacets() {
  const r = await api('GET', '/api/web-activity/facets');
  const fill = (sel, first, items, label = (x) => x) => { const el = $(sel); const cur = el.value; el.innerHTML = `<option value="">${first}</option>` + items.map((x) => `<option value="${esc(x.value)}">${esc(label(x))} (${x.n})</option>`).join(''); el.value = cur; };
  fill('#web-user', 'All users', r.users, (x) => x.value); fill('#web-site', 'All sites', r.sites, (x) => x.value); fill('#web-device', 'All devices', r.devices, (x) => x.label || x.value);
}
async function webActivity(f = {}, more = false) {
  if (!more) { webFacets().then(() => { for (const [k, v] of Object.entries(f)) { const el = $(`#web-filters [name=${k}]`); if (el && el.tagName === 'SELECT') el.value = v; } }).catch(() => {}); }
  const r = await api('GET', '/api/records?' + webQuery(f, { limit: 200, ...(more && webNext ? { beforeSeq: webNext } : {}) }));
  webNext = r.nextBeforeSeq; $('#web-more').classList.toggle('hidden', !webNext);
  if (!more) webTop = r.records.length ? Math.max(...r.records.map((x) => Number(x.seq))) : 0;
  const rows = r.records.map(webRow).join(''); const tb = $('#web-table tbody');
  if (more) tb.insertAdjacentHTML('beforeend', rows); else tb.innerHTML = rows || '<tr><td colspan="7" class="muted">No web activity matches. Desktop 4.3.72 and later send it when access logs are on.</td></tr>';
}
$('#web-filters').addEventListener('submit', (e) => { e.preventDefault(); webFilter = webFromForm(); webActivity(webFilter).catch((err) => alert(err.message)); });
$('#web-more').addEventListener('click', () => webActivity(webFilter, true).catch((err) => alert(err.message)));
$('#web-export').addEventListener('click', () => { location.href = '/api/export?' + webQuery(webFilter, { format: 'csv' }); });
autoRefresh({ root: '#web-auto', section: 'tab-web', form: '#web-filters', tick: async () => {
  const r = await api('GET', '/api/records?' + webQuery(webFilter, { limit: 200, ...(webTop ? { afterSeq: webTop } : {}) }));
  if (!r.records.length) return; if (r.records.length >= 200) return webActivity(webFilter);
  webTop = Math.max(webTop, ...r.records.map((x) => Number(x.seq))); const tb = $('#web-table tbody'); if (tb.querySelector('td.muted[colspan]')) tb.innerHTML = '';
  prependRows(tb, r.records.map(webRow).join(''));
}, isOpen: () => false });

async function models() {
  const r = await api('GET', '/api/models');
  $('#models-table tbody').innerHTML = r.used.map((m) => `<tr><td><b>${esc(m.model)}</b></td><td>${esc(m.provider)}</td><td>${m.turns}</td><td>${m.users}</td><td>${m.devices}</td><td>${esc(when(m.first_used))}</td><td>${esc(when(m.last_used))}</td></tr>`).join('') || '<tr><td colspan="7" class="muted">No conversations yet.</td></tr>';
  $('#model-changes-table tbody').innerHTML = r.changes.map((c) => `<tr><td>${c.seq}</td><td>${esc(when(c.ts))}</td><td>${esc(c.device_id)}</td><td>${esc(c.actor || '')}</td><td class="msg">${esc(c.message || c.action)}</td></tr>`).join('') || '<tr><td colspan="5" class="muted">No model changes recorded.</td></tr>';
  const k = await api('GET', '/api/records?' + new URLSearchParams({ type: 'event', kind: 'kill_switch', limit: 200 }));
  $('#kill-table tbody').innerHTML = k.records.map((c) => `<tr><td>${c.seq}</td><td>${esc(when(c.ts))}</td><td>${esc(c.device_id)}</td><td>${esc(c.actor || '')}</td><td class="msg">${esc(c.message || c.name)}</td></tr>`).join('') || '<tr><td colspan="5" class="muted">No kill switch operations recorded.</td></tr>';
}

// ---- backups to object storage ----
async function backups() {
  const r = await api('GET', '/api/backups'); const s = r.settings || {}; const last = r.last;
  const dest = r.destination;
  $('#backup-status').innerHTML = `<h3>Scheduled backups</h3><div class="kv">
    <span class="muted">Destination</span><span>${dest ? `<b>${esc({ s3: 'AWS S3', r2: 'Cloudflare R2', b2: 'Backblaze B2', minio: 'MinIO', custom: 'S3-compatible storage' }[dest.provider] || dest.provider)}</b> · bucket <code>${esc(dest.bucket)}</code>${dest.prefix ? ' / <code>' + esc(dest.prefix) + '</code>' : ''} · ${esc(dest.endpoint)} · ${esc(dest.region)}` : '<span class="pill bad">Not configured on the server</span>'}</span>
    <span class="muted">Encryption</span><span>${esc(r.encryption || '')}</span>
    <span class="muted">Schedule</span><span>${s.enabled ? `<span class="pill ok">on</span> ${esc(cronText(s.schedule))}${r.nextRunAt ? ', next ' + esc(when(r.nextRunAt)) : ''}` : '<span class="pill">off</span>'}</span>
    <span class="muted">Last run</span><span>${last ? `${last.ok ? '<span class="pill ok">ok</span>' : '<span class="pill bad">failed</span>'} ${esc(when(last.lastRunAt))} ${esc(last.object || last.error || '')}` : 'never'}</span></div>${r.listError ? `<p class="bad">${esc(r.listError)}</p>` : ''}`;
  const f = $('#backup-form'); f.enabled.checked = !!s.enabled; scheduleToForm(s.schedule || '15 3 * * *'); f.retentionDays.value = s.retentionDays || ''; f.minKeep.value = s.minKeep || '';
  $('#backup-table tbody').innerHTML = (r.objects || []).map((o) => `<tr><td><code>${esc(o.key)}</code></td><td>${esc(bytes(o.size))}</td><td>${esc(when(o.lastModified))}</td></tr>`).join('') || '<tr><td colspan="3" class="muted">No backups found.</td></tr>';
}
$('#backup-form').addEventListener('submit', async (e) => { e.preventDefault(); const f = e.target; const m = $('#backup-msg');
  try { await api('PUT', '/api/backups/settings', { enabled: f.enabled.checked, schedule: formToSchedule(), retentionDays: Number(f.retentionDays.value), minKeep: Number(f.minKeep.value) }); m.textContent = 'Saved.'; backups(); } catch (err) { m.textContent = err.message; } });
$('#backup-test').addEventListener('click', async () => { const m = $('#backup-msg'); m.textContent = 'Testing…'; try { await api('POST', '/api/backups/test'); m.textContent = 'Connection works: wrote, read and deleted a test object.'; } catch (err) { m.textContent = err.message; } });
$('#backup-run').addEventListener('click', async () => { const m = $('#backup-msg'); m.textContent = 'Backing up…'; try { const r = await api('POST', '/api/backups/run'); m.textContent = `Done: ${r.object} (${bytes(r.size)}).`; backups(); } catch (err) { m.textContent = err.message; backups().catch(() => {}); } });

// 0.6.6: what the host reported about its unsent queue: clear, clearing in about N minutes, growing, or not draining
const backlogText = (b) => {
  if (!b || b.count == null) return '<span class="muted">n/a</span>';
  const n = Number(b.count).toLocaleString(); const age = b.receivedAt ? Date.now() - new Date(b.receivedAt).getTime() : 0;
  const stale = age > 5 * 60e3 ? `<div class="muted small">last reported ${esc(ago(b.receivedAt))}</div>` : '';
  if (!b.count) return '<span class="pill ok">Clear</span>' + stale;
  const eta = (sec) => sec < 90 ? 'under 2 min' : sec < 5400 ? `~${Math.round(sec / 60)} min` : sec < 172800 ? `~${Math.round(sec / 3600)} h` : `~${Math.round(sec / 86400)} days`;
  const t = b.growing ? '<span class="pill warn">growing</span>' : b.etaSeconds != null ? `clearing in ${esc(eta(b.etaSeconds))}` : '<span class="pill warn">not draining</span>';
  return `Backlog ${esc(n)} events, ${t}${stale}`;
};
// 0.6.7: host hardware from host_inventory and telemetry (HOST_TELEMETRY_CONTRACT.md); the older system snapshot is the fallback for CPU, RAM and disks. n/a when not reported.
const NA = '<span class="muted">n/a</span>';
const hostHw = (d) => {
  const inv = d.inventory || {}; const t = d.telemetry || {}; const s = d.system || {};
  const cpu = t.cpu && t.cpu.usagePercent != null ? t.cpu.usagePercent : s.cpu && s.cpu.usage != null ? s.cpu.usage : null;
  const mt = t.memory && t.memory.totalBytes ? t.memory : s.memory && s.memory.total ? { totalBytes: s.memory.total, usedBytes: s.memory.used } : null;
  const disks = (t.disks && t.disks.length ? t.disks : (s.disks || []).map((x) => ({ path: x.path, totalBytes: x.total, usedBytes: x.total != null && x.free != null ? x.total - x.free : undefined }))).filter((x) => x.totalBytes && x.usedBytes != null);
  const temps = (t.temperatures || []).filter((x) => x.celsius != null);
  return { inv, t, cpu, mt, disks, temps };
};
const makeModel = (h) => (h.inv.make || h.inv.model ? `${esc([h.inv.make, h.inv.model].filter(Boolean).join(' '))}${h.inv.modelId ? `<div class="muted small">${esc(h.inv.modelId)}</div>` : ''}` : NA);
const tempCell = (h) => { if (!h.temps.length) return NA; const hot = h.temps.reduce((a, b) => (b.celsius > a.celsius ? b : a)); return `${esc(hot.label || 'max')} ${Math.round(hot.celsius)}&deg;C${h.temps.length > 1 ? `<div class="muted small">${h.temps.length} sensors</div>` : ''}`; };
const diskCell = (h) => { if (!h.disks.length) return NA; const main = h.disks.find((x) => x.path === '/' || /^[A-Z]:\\?$/i.test(x.path || '')) || h.disks.reduce((a, b) => (b.totalBytes > a.totalBytes ? b : a)); const p = Math.round((main.usedBytes / main.totalBytes) * 100); return `${p}% <span class="muted small">${esc(main.path || '')}</span>${h.disks.length > 1 ? `<div class="muted small">${h.disks.length} disks</div>` : ''}`; };
// 0.6.7: WAN IP and EU mode (EU_MODE_CONTRACT.md). The badge shows when this server rejected a host that switched to EU mode.
const MOVED_EU = 'Moved to EU mode, needs EU Endpoint Manager';
const modeBadge = (d) => (d.moved_to_eu_at ? `<div><span class="pill bad" title="Since ${esc(when(d.moved_to_eu_at))}. ${esc(String(d.eu_rejected || 0))} pushes refused.">${MOVED_EU}</span></div>` : d.data_mode ? `<div><span class="pill">${esc(String(d.data_mode).toUpperCase())} mode${d.data_country ? ' · ' + esc(d.data_country) : ''}</span></div>` : '');
const ipRows = (h) => h.map((x) => `<tr><td class="nowrap">${esc(when(x.ts))}</td><td>${x.source === 'em' ? 'Seen by this server' : 'Reported by the host'}</td><td><code>${esc(x.ip)}</code></td><td>${x.prev_ip ? `<code>${esc(x.prev_ip)}</code>` : '<span class="muted">first seen</span>'}</td></tr>`).join('');
const modeRows = (h) => h.map((x) => `<tr><td>${x.seq}</td><td class="nowrap">${esc(when(x.ts))}</td><td>${esc(x.actor || '')}</td><td>${esc(modeTxt(x.from))}</td><td>${esc(modeTxt(x.to))}</td><td>${esc(x.reason || '')}</td></tr>`).join('');
const modeTxt = (m) => (!m ? '' : typeof m === 'string' ? m : [m.mode && String(m.mode).toUpperCase(), m.country].filter(Boolean).join(' · '));
function wanSection(d) {
  const eu = d.moved_to_eu_at ? `<p class="notice"><span class="pill bad">${MOVED_EU}</span> Since ${esc(when(d.moved_to_eu_at))}. This server refused ${esc(String(d.eu_rejected || 0))} pushes from it${d.eu_last_rejected_at ? `, the last ${esc(ago(d.eu_last_rejected_at))}` : ''}. The host keeps its data and should be connected to an Endpoint Manager in the EU. It clears by itself if the host leaves EU mode.</p>` : '';
  return `<h4>WAN IP and data mode</h4>${eu}<div class="kv">
    <span class="muted">WAN IP seen by this server</span><span>${d.last_ip ? `<code>${esc(d.last_ip)}</code>` : NA}</span>
    <span class="muted">WAN IP reported by the host</span><span>${d.wan_ip_reported ? `<code>${esc(d.wan_ip_reported)}</code>${d.wan_ip_source ? ` <span class="muted small">(${esc(d.wan_ip_source)})</span>` : ''}` : NA}</span>
    <span class="muted">IP changes</span><span>${esc(String(d.ip_changes || 0))}</span>
    <span class="muted">Data mode</span><span>${d.data_mode ? esc(String(d.data_mode).toUpperCase()) : NA}${d.data_country ? ' · ' + esc(d.data_country) : ''}</span></div>
    <h4>WAN IP history</h4>${d.ipHistory && d.ipHistory.length ? `<table class="ip-history"><thead><tr><th>Time</th><th>Source</th><th>IP</th><th>Previous IP</th></tr></thead><tbody>${ipRows(d.ipHistory)}</tbody></table>` : '<p class="muted">No WAN IP recorded yet.</p>'}
    <h4>Country and mode changes</h4>${d.modeChanges && d.modeChanges.length ? `<table class="mode-events"><thead><tr><th>#</th><th>Time</th><th>Who</th><th>From</th><th>To</th><th>Reason</th></tr></thead><tbody>${modeRows(d.modeChanges)}</tbody></table>` : '<p class="muted">No country or mode changes reported.</p>'}`;
}
async function devices() {
  const { devices: ds } = await api('GET', '/api/devices');
  $('#device-filter').innerHTML = '<option value="">All devices</option>' + ds.map((d) => `<option value="${esc(d.id)}">${esc(d.name || d.hostname || d.id)}</option>`).join('');
  $('#devices-table tbody').innerHTML = ds.map((d) => {
    const s = d.system || {}; const eng = s.engines ? Object.entries(s.engines).map(([k, v]) => `<span class="pill ${v && v.running ? 'ok' : ''}">${esc(k)} ${v && v.running ? 'up' : 'down'}</span>`).join(' ') : '';
    const hw = hostHw(d); const mem = hw.mt ? Math.round((hw.mt.usedBytes / hw.mt.totalBytes) * 100) + '%' : '';
    return `<tr class="click" data-id="${esc(d.id)}"><td><b>${esc(d.name || d.hostname || d.id)}</b><div class="muted small">${esc(d.id)}</div>${d.last_ip || d.wan_ip_reported ? `<div class="muted small">WAN ${esc(d.wan_ip_reported || d.last_ip)}${d.ip_changes ? ` · ${esc(String(d.ip_changes))} changes` : ''}</div>` : ''}${modeBadge(d)}</td><td>${makeModel(hw)}</td><td>${hw.inv.serial ? `<code>${esc(hw.inv.serial)}</code>` : NA}</td><td>${esc(d.app_name || '')} ${esc(d.app_version || '')}</td><td>${esc(d.os || (s.os && [s.os.name, s.os.version].join(' ')) || d.platform || '')}</td><td>${eng}</td>
      <td>${[hw.cpu != null ? Math.round(hw.cpu) + '%' : '', mem].filter(Boolean).join(' / ') || NA}</td><td>${tempCell(hw)}</td><td>${diskCell(hw)}</td><td>${backlogText(d.backlog)}</td><td>${d.errors_24h ? `<span class="pill error">${d.errors_24h}</span>` : '0'}</td><td title="${esc(when(d.last_seen))}">${esc(ago(d.last_seen))}</td><td>${d.key_revoked_at ? '<span class="pill bad">revoked</span>' : esc(d.key_name || '')}</td></tr>`;
  }).join('') || '<tr><td colspan="13" class="muted">No devices yet. Issue an API key and enter it in GT Edge Desktop.</td></tr>';
  $$('#devices-table tr.click').forEach((tr) => tr.addEventListener('click', () => deviceDetail(tr.dataset.id)));
}
async function deviceDetail(id) {
  const d = await api('GET', '/api/devices/' + encodeURIComponent(id)); const s = d.system || {};
  const el = $('#device-detail'); el.classList.remove('hidden');
  el.innerHTML = `<h3>${esc(d.name || d.hostname || d.id)}</h3><div class="kv">
    <span class="muted">Device id</span><span><code>${esc(d.id)}</code></span><span class="muted">App</span><span>${esc(d.app_name || '')} ${esc(d.app_version || '')} ${esc(d.edition || '')}</span>
    <span class="muted">Offline backlog</span><span>${backlogText(d.backlog)}${d.backlog && d.backlog.drainRateEps != null ? ` <span class="muted small">(drain ${esc(String(d.backlog.drainRateEps))} events/s)</span>` : ''}</span>
    <span class="muted">Make and model</span><span>${makeModel(hostHw(d))}</span>
    <span class="muted">Serial number</span><span>${d.inventory && d.inventory.serial ? `<code>${esc(d.inventory.serial)}</code>` : NA}</span>
    <span class="muted">Hardware</span><span>${d.inventory ? esc([d.inventory.cpuModel, d.inventory.cpuCores != null && d.inventory.cpuCores + ' cores', d.inventory.memoryTotalBytes && bytes(d.inventory.memoryTotalBytes) + ' RAM', d.inventory.os, d.inventory.arch].filter(Boolean).join(' · ')) || NA : NA}${d.inventory && d.inventory.ts ? ` <span class="muted small">(reported ${esc(ago(d.inventory.ts))})</span>` : ''}</span>
    <span class="muted">Temperatures</span><span>${(() => { const h = hostHw(d); return h.temps.length ? h.temps.map((x) => `${esc(x.label || 'sensor')} ${x.celsius}&deg;C`).join(', ') : NA; })()}</span>
    <span class="muted">Disk use</span><span>${(() => { const h = hostHw(d); return h.disks.length ? h.disks.map((x) => `${esc(x.path || '')} ${Math.round((x.usedBytes / x.totalBytes) * 100)}% (${esc(bytes(x.usedBytes))} of ${esc(bytes(x.totalBytes))})`).join(', ') : NA; })()}</span>
    <span class="muted">Telemetry</span><span>${d.telemetry && d.telemetry.ts ? `reported ${esc(ago(d.telemetry.ts))}` : NA}</span>
    <span class="muted">CPU</span><span>${esc(s.cpu ? `${s.cpu.model || ''} · ${s.cpu.cores || '?'} cores · ${s.cpu.usage != null ? Math.round(s.cpu.usage) + '%' : ''}` : '')}</span>
    <span class="muted">Memory</span><span>${s.memory ? esc(bytes(s.memory.used) + ' of ' + bytes(s.memory.total)) : ''}</span>
    <span class="muted">GPUs</span><span>${esc((s.gpus || []).map((g) => `${g.name}${g.util != null ? ' ' + g.util + '%' : ''}`).join(', '))}</span>
    <span class="muted">Disks</span><span>${esc((s.disks || []).map((x) => `${x.path} ${bytes(x.free)} free of ${bytes(x.total)}`).join(', '))}</span>
    <span class="muted">First / last seen</span><span>${esc(when(d.first_seen))} / ${esc(when(d.last_seen))} from ${esc(d.last_ip || '')}</span>
    <span class="muted">Metrics</span><span>${esc(d.metrics.map((m) => `${m.name} (${m.n})`).join(', ') || 'none')}</span></div>
    ${wanSection(d)}
    <p><button class="btn small" id="dev-logs">Show this device's records</button> <button class="btn small" id="dev-web">Show this device's web activity</button></p><pre>${esc(JSON.stringify(s, null, 2))}</pre>`;
  $('#dev-logs').addEventListener('click', () => { $('#filters [name=device]').value = id; lastFilter = { device: id }; show('records'); });
  $('#dev-web').addEventListener('click', () => { webFilter = { device: id }; show('web'); });
}

function filterFromForm() {
  const f = Object.fromEntries(new FormData($('#filters')).entries());
  for (const k of ['since', 'until']) if (f[k]) f[k] = new Date(f[k]).toISOString();
  return Object.fromEntries(Object.entries(f).filter(([, v]) => v));
}
$('#filters').addEventListener('submit', (e) => { e.preventDefault(); lastFilter = filterFromForm(); records(lastFilter).catch((err) => alert(err.message)); });
$$('[data-export]').forEach((b) => b.addEventListener('click', () => { const q = new URLSearchParams({ ...filterFromForm(), format: b.dataset.export }); location.href = '/api/export?' + q; }));
$('#more').addEventListener('click', () => records(lastFilter, true));
const levelCell = (r) => (r.level ? `<span class="pill ${esc(r.level)}">${esc(r.level)}</span>` : esc(r.kind || ''));
const recRows = (x) => `<tr class="click" title="Click for details"><td>${x.seq}</td><td class="nowrap">${esc(when(x.ts))}</td><td>${shortId(x.device_id)}</td><td>${esc(x.type)}</td><td>${levelCell(x)}</td><td>${esc(x.name || '')}</td><td class="msg"><div class="clamp">${esc(x.message || (x.value != null ? x.value + (x.data && x.data.unit ? ' ' + x.data.unit : '') : ''))}</div></td></tr>
    <tr class="hidden"><td></td><td colspan="6"><pre>${esc(JSON.stringify({ ...x.data, _hash: x.hash, _prev_hash: x.prev_hash, _received_at: x.received_at }, null, 2))}</pre></td></tr>`;
let recTop = 0;
const wireRecRows = () => $$('#records-table tr.click').forEach((tr) => { tr.onclick = () => { tr.nextElementSibling.classList.toggle('hidden'); $('#rec-auto').dispatchEvent(new Event('repaint')); }; });
async function records(f, more) {
  if (!$('#device-filter').options.length || $('#device-filter').options.length < 2) devices().catch(() => {});
  const q = new URLSearchParams({ ...f, limit: 200, ...(more && nextBefore ? { beforeSeq: nextBefore } : {}) });
  const r = await api('GET', '/api/records?' + q);
  nextBefore = r.nextBeforeSeq; $('#more').classList.toggle('hidden', !nextBefore);
  if (!more) recTop = r.records.length ? Math.max(...r.records.map((x) => Number(x.seq))) : 0;
  const rows = r.records.map(recRows).join('');
  const tb = $('#records-table tbody'); if (more) tb.insertAdjacentHTML('beforeend', rows); else tb.innerHTML = rows || '<tr><td colspan="7" class="muted">Nothing matches.</td></tr>';
  wireRecRows();
}
async function recordsRefresh() {
  const r = await api('GET', '/api/records?' + new URLSearchParams({ ...lastFilter, ...(recTop ? { afterSeq: recTop } : {}), limit: 200 }));
  if (!r.records.length) return;
  if (r.records.length >= 200) return records(lastFilter);   // more than a page arrived: reload the first page instead of leaving a gap
  recTop = Math.max(recTop, ...r.records.map((x) => Number(x.seq)));
  const tb = $('#records-table tbody'); if (tb.querySelector('td.muted[colspan]')) tb.innerHTML = '';
  prependRows(tb, r.records.map(recRows).join('')); wireRecRows();
}
autoRefresh({ root: '#rec-auto', section: 'tab-records', form: '#filters', tick: recordsRefresh, isOpen: () => !!document.querySelector('#records-table tr:not(.click):not(.hidden) pre') });

async function audit() {
  const r = await api('GET', '/api/audit?limit=500');
  $('#audit-table tbody').innerHTML = r.records.map((x) => `<tr><td>${x.seq}</td><td>${esc(when(x.ts))}</td><td>${esc(x.name)}<div class="muted small">${esc(x.data && x.data.actor ? [x.data.actor.method, x.data.actor.ip].filter(Boolean).join(' · ') : '')}</div></td><td><span class="pill ${/failed|revoke/.test(x.kind) ? 'bad' : ''}">${esc(x.kind)}</span></td><td class="msg">${esc(x.message)}</td></tr>`).join('') || '<tr><td colspan="5" class="muted">No admin actions yet.</td></tr>';
}

// ---- Endpoint profiles (0.6.5): what each GT Edge Desktop endpoint may use, signed and pulled by Desktop on every sync ----
let profCat = null;
async function endpoints() {
  const el = $('#endpoints');
  profCat = profCat || await api('GET', '/api/profiles/catalog');
  const r = await api('GET', '/api/profiles');
  if (!profCat.serverMode) { el.innerHTML = `<div class="card"><h3>Endpoint profiles</h3><p>Lock the Deployment country first. Profiles take their data mode from it.</p><p><button class="btn primary" type="button" data-goto-dep>Open Deployment country</button></p></div>`; el.querySelector('[data-goto-dep]').onclick = () => { currentSub = 'deployment'; show('settings'); }; return; }
  const active = r.profiles.filter((p) => !p.archived_at);
  el.innerHTML = `<div class="card"><div class="card-head"><h3>Endpoint profiles</h3><button class="btn primary" type="button" data-act="new">New profile</button></div>
    <p class="muted">A profile sets what a GT Edge Desktop app may use: models, engines, data mode, providers, logging and updates. Each saved version is signed by this server. Desktop picks up changes on its next sync.</p>
    <div class="cards-table">${active.map((p) => `<div class="row-card">
      <div class="rc-main"><b>${esc(p.name)}</b> <span class="pill">v${p.version}</span> <span class="pill ok">${esc((profCat.modes.find((m) => m.id === p.profile.dataMode) || {}).label || p.profile.dataMode)}</span>${p.profile.localModelsOnly ? ' <span class="pill warn">Local models only</span>' : ''}
        <div class="muted small">${p.profile.models.allow.length + p.profile.models.custom.length} models, ${esc(p.profile.engines.join(', '))}, logging ${esc(p.profile.telemetry.level)}, updates ${esc(p.profile.updates.channel)}${p.profile.updates.pinnedVersion ? ' ' + esc(p.profile.updates.pinnedVersion) : ''}</div>
        <div class="muted small">${p.devices} device(s), ${p.current} on the latest version. Changed ${esc(when(p.updated_at))} by ${esc(p.updated_by || '')}</div></div>
      <div class="rc-act"><button class="btn small" data-edit="${esc(p.id)}">Edit</button> <button class="btn small" data-cfg="${esc(p.id)}">Desktop config</button>${p.devices ? '' : ` <button class="btn small danger" data-arch="${esc(p.id)}">Archive</button>`}</div>
    </div>`).join('') || '<p class="muted">No profiles yet. Create one, then issue a Desktop config with it or assign it to devices under API keys.</p>'}</div>
    <p class="muted small">${esc(profCat.blockedNote)}</p></div>
    <div id="profile-editor"></div>`;
  el.querySelector('[data-act=new]').onclick = () => editProfile(null);
  $$('#endpoints [data-edit]').forEach((b) => { b.onclick = () => editProfile(active.find((p) => p.id === b.dataset.edit)); });
  $$('#endpoints [data-cfg]').forEach((b) => { b.onclick = () => { show('keys'); setTimeout(() => { const s = $('#desktop-connect select[name=profileId]'); if (s) { s.value = b.dataset.cfg; s.scrollIntoView({ block: 'center' }); } }, 600); }; });
  $$('#endpoints [data-arch]').forEach((b) => { b.onclick = async () => { if (!confirm('Archive this profile?')) return; try { await api('POST', `/api/profiles/${b.dataset.arch}/archive`); endpoints(); } catch (err) { alert(err.message); } }; });
}
function editProfile(p) {
  const c = profCat; const v = p ? p.profile : c.defaults; const box = $('#profile-editor');
  const chk = (name, val, label, extra = '') => `<label class="check"><input type="checkbox" name="${name}" value="${esc(val)}" ${extra}> ${label}</label>`;
  const has = (arr, x) => (arr || []).includes(x);
  const al0 = v.allow || {}; const al = { enabled: !!al0.enabled, locked: !!al0.locked, models: { families: [], exact: [], patterns: [], ...(al0.models || {}) }, providers: { exact: [], patterns: [], ...(al0.providers || {}) } };
  box.innerHTML = `<form class="card" id="prof-form">
    <h3>${p ? 'Edit ' + esc(p.name) + ' (v' + p.version + ')' : 'New endpoint profile'}</h3>
    <div class="form-grid">
      <label class="field">Name<input name="name" required maxlength="80" value="${esc(p ? p.name : '')}" placeholder="Finance laptops"></label>
      <label class="field">Data mode<select name="dataMode">${c.modes.map((m) => `<option value="${m.id}" ${m.id === v.dataMode ? 'selected' : ''}>${esc(m.label)}${m.id === c.serverMode ? ' (this server)' : ''}</option>`).join('')}</select><span class="muted small">The server's locked mode, or stricter.</span></label>
      <label class="field">Updates<select name="channel">${c.channels.map((x) => `<option value="${x}" ${x === v.updates.channel ? 'selected' : ''}>${esc(x)}</option>`).join('')}</select></label>
      <label class="field">Pinned version<input name="pinnedVersion" value="${esc(v.updates.pinnedVersion || '')}" placeholder="4.3.65" inputmode="decimal"></label>
      <label class="field">Logging level<select name="level">${c.levels.map((x) => `<option value="${x}" ${x === v.telemetry.level ? 'selected' : ''}>${esc(x)}</option>`).join('')}</select></label>
      <label class="field">Max output tokens<input name="maxTokens" type="number" min="0" value="${esc(v.limits.maxTokens)}" inputmode="numeric"></label>
      <label class="field">Context size<input name="contextSize" type="number" min="512" value="${esc(v.limits.contextSize)}" inputmode="numeric"></label>
      <label class="field">Monthly budget (USD, 0 = none)<input name="monthlyBudgetUsd" type="number" min="0" value="${esc(v.limits.monthlyBudgetUsd)}" inputmode="numeric"></label>
    </div>
    <fieldset><legend>Models allowed</legend><div class="check-grid">${c.models.map((m) => chk('model', m.id, `${esc(m.name)} <span class="muted small">${esc(m.official || '')}</span>`, has(v.models.allow, m.id) ? 'checked' : '')).join('')}</div>
      <label class="field">Other models, one per line (Ollama tag or Hugging Face repo)<textarea name="custom" rows="3" placeholder="ollama:llama3.2:3b">${esc((v.models.custom || []).join('\n'))}</textarea></label></fieldset>
    <fieldset><legend>Engines</legend><div class="check-grid">${c.engines.map((e) => chk('engine', e.id, esc(e.name), has(v.engines, e.id) ? 'checked' : '')).join('')}</div>
      ${chk('localModelsOnly', '1', 'Local models only (EMCON / Sterile in US Military)', v.localModelsOnly ? 'checked' : '')}</fieldset>
    <fieldset data-remote><legend>Inference providers</legend><input type="search" name="pfilter" placeholder="Filter providers" aria-label="Filter providers">
      <div class="check-grid scroll-list" data-plist>${c.providers.map((x) => chk('provider', x.id, `${esc(x.name)} <span class="muted small">${esc(x.country || '')}</span>`, has(v.providers, x.id) ? 'checked' : '')).join('')}</div>
      <p class="muted small">US Military uses FedRAMP services instead:</p><div class="check-grid">${c.fedramp.map((x) => chk('fedramp', x.id, `${esc(x.provider)} ${esc(x.offering)} <span class="muted small">${esc(x.level)}</span>`, has(v.fedramp, x.id) ? 'checked' : '')).join('')}</div></fieldset>
    <fieldset data-allow><legend>Model and inference provider allow list</legend>
      <p class="muted small">Off and empty until you set it. When on, Desktop only runs models and providers that match an entry below, for chats, agents, embeddings, speed tests and benchmarks, local and remote. There is no default list.</p>
      ${chk('al_enabled', '1', '<b>Use the allow list</b>', al.enabled ? 'checked' : '')} ${chk('al_locked', '1', 'Lock the Desktop (users cannot change or turn off the list)', al.locked ? 'checked' : '')}
      <div class="form-grid">
        <label class="field">Approved model families, one per line<textarea name="al_families" rows="3" placeholder="llama&#10;gemma">${esc(al.models.families.join('\n'))}</textarea></label>
        <label class="field">Approved models (exact id), one per line<textarea name="al_exact" rows="3" placeholder="llama3.2:3b&#10;gemma2:2b">${esc(al.models.exact.join('\n'))}</textarea></label>
        <label class="field">Approved model patterns (* and ?), one per line<textarea name="al_patterns" rows="3" placeholder="*-instruct">${esc(al.models.patterns.join('\n'))}</textarea></label>
        <label class="field">Approved providers or engines (exact), one per line<textarea name="al_pexact" rows="3" placeholder="ollama&#10;built-in llama.cpp&#10;api.openai.com">${esc(al.providers.exact.join('\n'))}</textarea></label>
        <label class="field">Approved provider patterns (* and ?), one per line<textarea name="al_ppatterns" rows="3" placeholder="*.openai.azure.com">${esc(al.providers.patterns.join('\n'))}</textarea></label>
      </div>
      <p class="muted small">A request is allowed only when both its model and its provider are approved. An empty list while the allow list is on approves nothing in it.</p></fieldset>
    <fieldset><legend>Features and logging</legend><div class="check-grid">
      ${[['documents', 'My documents'], ['serverDocuments', 'Server documents'], ['webSearch', 'Web search (US Business only)'], ['imageGeneration', 'Image generation'], ['videoGeneration', 'Video generation'], ['agents', 'Agents'], ['customLogo', 'Own logo']].map(([k, l]) => chk('f_' + k, '1', l, v.features[k] ? 'checked' : '')).join('')}
      ${[['enabled', 'Send telemetry'], ['conversations', 'Conversations'], ['systemEvents', 'System events'], ['accessLogs', 'Access logs'], ['modelChanges', 'Model changes']].map(([k, l]) => chk('t_' + k, '1', l, v.telemetry[k] ? 'checked' : '')).join('')}
      ${chk('lockSettings', '1', 'Users cannot change these settings in Desktop', v.lockSettings ? 'checked' : '')}
      ${chk('requireSend', '1', 'Require conversations be sent (locks the send toggle, server, key, fingerprint and every What to send choice)', v.send && v.send.required ? 'checked' : '')}
      ${chk('budgetHardStop', '1', 'Stop at the budget', v.limits.budgetHardStop ? 'checked' : '')}</div></fieldset>
    <label class="field">Notes<input name="notes" maxlength="500" value="${esc(v.notes || '')}"></label>
    <div class="row-end"><button class="btn" type="button" data-act="cancel">Cancel</button> <button class="btn primary" type="submit">${p ? 'Save new version' : 'Create profile'}</button></div>
    <p class="msg muted"></p></form>`;
  const f = $('#prof-form'); f.scrollIntoView({ block: 'start' });
  f.pfilter.addEventListener('input', () => { const q = f.pfilter.value.toLowerCase(); $$('#prof-form [data-plist] .check').forEach((l) => { l.classList.toggle('hidden', !!q && !l.textContent.toLowerCase().includes(q)); }); });
  f.querySelector('[data-act=cancel]').onclick = () => { box.innerHTML = ''; };
  // "Require conversations be sent" needs sending and conversations on, so those two follow it
  const rq = f.querySelector('[name=requireSend]'); const syncReq = () => { for (const n of ['t_enabled', 't_conversations']) { const c = f.querySelector(`[name=${n}]`); if (rq.checked) c.checked = true; c.disabled = rq.checked; } };
  rq.addEventListener('change', syncReq); syncReq();
  const vals = (n) => $$(`#prof-form [name=${n}]:checked`).map((x) => x.value);
  const on = (n) => !!f.querySelector(`[name=${n}]`).checked;
  const lines = (n) => f.elements[n].value.split('\n').map((x) => x.trim()).filter(Boolean);
  f.addEventListener('submit', async (e) => {
    e.preventDefault();
    const body = { name: f.name.value, dataMode: f.dataMode.value, localModelsOnly: on('localModelsOnly'),
      models: { allow: vals('model'), custom: f.custom.value.split('\n').map((x) => x.trim()).filter(Boolean) }, engines: vals('engine'), providers: vals('provider'), fedramp: vals('fedramp'),
      telemetry: { level: f.level.value, enabled: on('t_enabled'), conversations: on('t_conversations'), systemEvents: on('t_systemEvents'), accessLogs: on('t_accessLogs'), modelChanges: on('t_modelChanges') },
      updates: { channel: f.channel.value, pinnedVersion: f.pinnedVersion.value },
      features: Object.fromEntries(['documents', 'serverDocuments', 'webSearch', 'imageGeneration', 'videoGeneration', 'agents', 'customLogo'].map((k) => [k, on('f_' + k)])),
      limits: { maxTokens: Number(f.maxTokens.value), contextSize: Number(f.contextSize.value), monthlyBudgetUsd: Number(f.monthlyBudgetUsd.value), budgetHardStop: on('budgetHardStop') },
      send: { required: on('requireSend'), locked: on('requireSend') }, lockSettings: on('lockSettings'), notes: f.notes.value,
      allow: { enabled: on('al_enabled'), locked: on('al_locked'), mode: 'block', models: { families: lines('al_families'), exact: lines('al_exact'), patterns: lines('al_patterns') }, providers: { exact: lines('al_pexact'), patterns: lines('al_ppatterns') } } };
    try { const r = await api(p ? 'PUT' : 'POST', p ? `/api/profiles/${p.id}` : '/api/profiles', body); box.innerHTML = ''; await endpoints(); if (r && r.allowWarnings && r.allowWarnings.length) alert('Saved. Please note:\n\n' + r.allowWarnings.join('\n')); } catch (err) { say(f, err.message, true); }
  });
}

// ---- Code integrity (0.6.5): signed release manifest, checked at start and every few minutes ----
async function codeIntegrity() {
  const el = $('#code-integrity'); if (!el) return;
  if (me.role !== 'admin') { el.innerHTML = '<h3>Code integrity</h3><p class="muted">Shown to admins.</p>'; return; }
  const s = await api('GET', '/api/integrity'); const l = s.last || {};
  const pillFor = { verified: '<span class="pill ok">Verified</span>', unsigned: '<span class="pill warn">Not verifiable</span>', tampered: '<span class="pill bad">Tampering detected</span>', unknown: '<span class="pill">Not checked yet</span>' };
  el.innerHTML = `<h3>Code integrity</h3>
    <div class="kv"><span class="muted">State</span><span>${pillFor[s.state] || esc(s.state)}${s.alertMode ? ' <b class="bad">Read-only alert mode</b>' : ''}</span>
      <span class="muted">Release</span><span>${esc(l.version || 'none')}${l.signer ? ` <span class="muted small">signed by GT Edge release key ${esc(l.signer)}</span>` : ''}</span>
      <span class="muted">Files checked</span><span>${esc(l.files || 0)}</span>
      <span class="muted">Last check</span><span>${esc(when(s.checkedAt) || 'never')} <span class="muted small">every ${esc(Math.round(s.intervalSeconds / 60))} min; on failure: ${s.mode === 'readonly' ? 'start read-only' : 'refuse to start'}</span></span>
      ${l.reason ? `<span class="muted">Why</span><span>${esc(l.reason)}</span>` : ''}</div>
    ${(l.changed || []).length || (l.missing || []).length || (l.added || []).length ? `<details open><summary>Files</summary><pre>${esc([...(l.changed || []).map((f) => 'changed  ' + f), ...(l.missing || []).map((f) => 'missing  ' + f), ...(l.added || []).map((f) => 'added    ' + f)].join('\n'))}</pre></details>` : ''}
    <p class="muted small">Every release lists the SHA-256 of each code file and is signed with the GT Edge release key, whose private key is never on a server. A change is logged in the audit trail and reported to Desktop apps so they stop sending. This makes tampering much harder and always visible, but someone with root access to this machine could still change the checker itself.</p>
    <p><button class="btn" type="button" data-act="recheck">Check now</button></p>`;
  el.querySelector('[data-act=recheck]').onclick = (e) => busy(e.target, async () => { try { await api('POST', '/api/integrity/check'); await codeIntegrity(); } catch (err) { alert(err.message); } });
}
async function integrityBanner() {
  let s = null; try { s = await (await fetch('/v1/info')).json(); } catch (_) { return; }
  const b = $('#integrity-banner'); if (!b || !s || !s.integrity) return;
  const st = s.integrity.state;
  b.classList.toggle('hidden', st !== 'tampered');
  if (st === 'tampered') b.innerHTML = '<b>Tampering detected.</b> This server failed its code integrity check and is in read-only alert mode. Desktop apps were told to stop sending. <a href="#" data-goto-integ>See details</a>';
  const a = b.querySelector('[data-goto-integ]'); if (a) a.onclick = (e) => { e.preventDefault(); show('integrity'); };
}

async function keys() {
  try { profList = (await api('GET', '/api/profiles')).profiles.filter((p) => !p.archived_at); } catch (_) { profList = []; }
  renderDesktopConnect($('#desktop-connect')).catch(() => {});
  const r = await api('GET', '/api/keys');
  $('#keys-table tbody').innerHTML = r.keys.map((k) => `<tr><td><b>${esc(k.name)}</b>${k.note ? `<div class="muted small">${esc(k.note)}</div>` : ''}</td><td><code>${esc(k.prefix)}…</code></td><td>${esc(k.device_name || k.hostname || k.device_id || 'not used yet')}</td><td>${esc(when(k.created_at))}</td><td>${esc(ago(k.last_used_at))}${k.last_ip ? `<div class="muted small">${esc(k.last_ip)}</div>` : ''}</td>
    <td data-label="Profile">${k.revoked_at ? esc(k.profile_name || '') : `<select data-prof="${k.id}" aria-label="Endpoint profile for ${esc(k.name)}">${profOpts(k.profile_id)}</select>${k.profile_id ? `<div class="muted small">${k.profile_version_seen === k.profile_version ? 'up to date (v' + k.profile_version + ')' : k.profile_version_seen ? 'has v' + k.profile_version_seen + ', latest v' + k.profile_version : 'waiting for first sync'}</div>` : ''}`}</td>
    <td>${k.revoked_at ? `<span class="pill bad">revoked</span><div class="muted small">${esc(when(k.revoked_at))}</div>` : '<span class="pill ok">active</span>'}</td>
    <td>${k.revoked_at ? '' : `<button class="btn small" data-act="rename" data-id="${k.id}" data-name="${esc(k.name)}">Rename</button> <button class="btn small" data-act="rotate" data-id="${k.id}">Rotate</button> <button class="btn small danger" data-act="revoke" data-id="${k.id}">Revoke</button>`}</td></tr>`).join('') || '<tr><td colspan="8" class="muted">No keys yet.</td></tr>';
  $$('#keys-table [data-act]').forEach((b) => b.addEventListener('click', () => keyAction(b.dataset.act, b.dataset.id, b.dataset.name)));
  $$('#keys-table [data-prof]').forEach((s) => s.addEventListener('change', async () => { try { await api('PUT', `/api/keys/${s.dataset.prof}/profile`, { profileId: s.value || null }); keys(); } catch (err) { alert(err.message); } }));
}
let profList = [];
const profOpts = (sel) => '<option value="">No profile</option>' + profList.map((p) => `<option value="${esc(p.id)}" ${p.id === sel ? 'selected' : ''}>${esc(p.name)} (v${p.version})</option>`).join('');
function showKey(k, verb) {
  const el = $('#key-shown'); el.classList.remove('hidden');
  el.innerHTML = `<h3>${esc(verb)} "${esc(k.name)}"</h3><p>Copy this key now. It is shown only once; the server keeps just a fingerprint of it.</p>
    <div class="kv"><span class="muted">Server address</span><code>${esc(k.publicUrl)}</code><span class="muted">API key</span><code id="the-key">${esc(k.key)}</code></div>
    <p><button class="btn small" id="copy-key">Copy key</button> <button class="btn small" id="hide-key">I've saved it</button></p>`;
  $('#copy-key').onclick = () => navigator.clipboard.writeText(k.key);
  $('#hide-key').onclick = () => { el.classList.add('hidden'); el.innerHTML = ''; };
}
$('#new-key').addEventListener('submit', async (e) => {
  e.preventDefault(); const f = Object.fromEntries(new FormData(e.target).entries());
  try { const k = await api('POST', '/api/keys', { name: f.name, deviceId: f.deviceId || undefined }); e.target.reset(); showKey(k, 'New API key for'); keys(); } catch (err) { alert(err.message); }
});
async function keyAction(act, id, name) {
  try {
    if (act === 'rename') { const n = prompt('New name', name); if (n) await api('PATCH', '/api/keys/' + id, { name: n }); }
    if (act === 'rotate' && confirm('Issue a replacement key and turn this one off right away? The Desktop app will need the new key.')) showKey(await api('POST', `/api/keys/${id}/rotate`), 'Replacement key for');
    if (act === 'revoke') { const why = prompt('Revoke this key? The Desktop app using it will stop sending. Reason (optional):'); if (why !== null) await api('POST', `/api/keys/${id}/revoke`, { reason: why }); }
    keys();
  } catch (err) { alert(err.message); }
}

$('#verify').addEventListener('click', async () => {
  $('#verify-result').innerHTML = '<p class="muted">Checking…</p>';
  try {
    const r = await api('GET', '/api/verify');
    $('#verify-result').innerHTML = r.ok
      ? `<p class="ok"><b>Intact.</b> ${r.checked.toLocaleString()} records checked (#${r.fromSeq} to #${r.toSeq}) in ${r.ms} ms.</p><p class="muted small">Chain head <code>#${r.head.seq} ${esc(r.head.hash)}</code>${r.anchor ? `<br>Starts after retention anchor #${r.anchor.seq}` : ''}${r.archive && r.archive.checked ? `<br>Older records in object storage also verified: ${r.archive.checked.toLocaleString()} records (#${r.archive.firstSeq} to #${r.archive.lastSeq}), linked to the records on this server.` : ''}</p>`
      : `<p class="bad"><b>Problem found${r.seq ? ' at record #' + r.seq : ''}.</b> ${esc(r.error)}</p><p class="muted small">Export the records around it and contact your administrator. This check was itself written to the admin audit log.</p>`;
  } catch (err) { $('#verify-result').innerHTML = `<p class="bad">${esc(err.message)}</p>`; }
});

$('#settings').addEventListener('submit', async (e) => {
  e.preventDefault();
  try { await api('PUT', '/api/settings', { retentionValue: Number($('#settings [name=retentionValue]').value), retentionUnit: $('#settings [name=retentionUnit]').value, legalHold: $('#settings [name=legalHold]').checked }); $('#settings-msg').textContent = 'Saved.'; } catch (err) { $('#settings-msg').textContent = err.message; }
});
$('#purge').addEventListener('click', async () => {
  if (!confirm('Remove records older than the retention period now?')) return;
  try { const r = await api('POST', '/api/purge'); $('#settings-msg').textContent = r.skipped ? r.skipped : `Removed ${r.removed || 0} records.`; } catch (err) { $('#settings-msg').textContent = err.message; }
});

// ---------- console settings: everything after deployment is a form or a button ----------
const pill = (ok, yes, no) => `<span class="pill ${ok ? 'ok' : 'bad'}">${esc(ok ? yes : no)}</span>`;
const msgEl = (el) => el.querySelector('.msg');
const say = (el, text, bad) => { const m = msgEl(el); if (m) { m.textContent = text; m.className = 'msg ' + (bad ? 'bad' : 'muted'); } };
const lockNote = (locked) => (locked ? ' <span class="pill" title="Set by the server administrator in the server configuration; it overrides this field.">set by server</span>' : '');
async function busy(btn, fn) { const t = btn.textContent; btn.disabled = true; btn.textContent = 'Working…'; try { return await fn(); } finally { btn.disabled = false; btn.textContent = t; } }

let currentSub = 'deployment';
$('#settings-nav').addEventListener('click', (e) => { const b = e.target.closest('button[data-sub]'); if (b) settingsTab(b.dataset.sub); });
async function settingsTab(sub) {
  if (!sub) sub = me.role === 'admin' ? currentSub : 'deployment';
  currentSub = sub;
  $$('#settings-nav button').forEach((b) => b.classList.toggle('active', b.dataset.sub === sub));
  $$('#tab-settings .sub').forEach((el) => el.classList.toggle('hidden', el.id !== 'settings-' + sub));
  const el = $('#settings-' + sub);
  const fn = { storage: renderStorage, streaming: renderStreaming, encryption: renderEncryption, retention: renderRetention, users: renderUsers, sso: renderSso, forwarding: renderForwarding, pgconnector: renderPgConnector, setup: renderSetupGuide, deployment: renderDeployment }[sub];
  try { await fn(el); } catch (err) { el.innerHTML = `<p class="bad">${esc(err.message)}</p>`; }
}

// ---- object storage ----
const PROVIDER_HELP = { s3: 'Amazon S3: region and bucket, plus an access key with read and write rights on the bucket.', r2: 'Cloudflare R2: your account ID, bucket and an R2 API token (access key ID and secret).',
  b2: 'Backblaze B2: the region from your bucket endpoint (for example us-west-004), bucket and an application key (keyID and applicationKey).', minio: 'MinIO: the address of your MinIO server, bucket and an access key.', custom: 'Any S3-compatible storage: its address, bucket and an access key.' };
async function renderStorage(el, { inWizard } = {}) {
  const v = await api('GET', '/api/storage'); const L = v.lockedByServer || {};
  const field = (name, label, value, type = 'text', ph = '') => `<label class="field">${esc(label)}${lockNote(L[name])}<input name="${name}" type="${type}" value="${esc(value || '')}" placeholder="${esc(ph)}" ${L[name] ? 'disabled' : ''} autocomplete="off"></label>`;
  el.innerHTML = `<h3>Object storage</h3>
    <p class="muted">Where the server keeps its long-term archive and its backups. Everything is encrypted by the server before it is uploaded.</p>
    <p>${v.configured ? pill(true, 'Connected', '') + (v.lastTest ? ` <span class="muted small">last tested ${esc(when(v.lastTest.at))}</span>` : '') : pill(false, '', 'Not set up yet')}</p>
    <form class="form-grid">
      <label class="field">Provider${lockNote(L.provider)}<select name="provider" ${L.provider ? 'disabled' : ''}>${v.providers.map((p) => `<option value="${p.id}" ${p.id === v.provider ? 'selected' : ''}>${esc(p.name)}</option>`).join('')}</select></label>
      <p class="muted small help" style="grid-column:1/-1"></p>
      ${field('endpoint', 'Server address (endpoint)', v.endpoint, 'text', 'https://storage.example.com')}
      ${field('region', 'Region', v.region, 'text', 'us-east-1')}
      ${field('r2AccountId', 'Cloudflare account ID', v.r2AccountId)}
      ${field('bucket', 'Bucket', v.bucket, 'text', 'my-audit-bucket')}
      ${field('prefix', 'Folder in the bucket', v.prefix, 'text', 'gt-edge-audit')}
      ${field('accessKeyId', 'Access key ID', v.accessKeyId)}
      <label class="field">Secret key${lockNote(L.secretAccessKey)}<input name="secretAccessKey" type="password" placeholder="${v.secretSet ? 'saved (leave empty to keep it)' : 'secret key'}" ${L.secretAccessKey ? 'disabled' : ''} autocomplete="new-password"></label>
    </form>
    <p><button class="btn" type="button" data-act="test">Test connection</button> <button class="btn primary" type="button" data-act="save">${inWizard ? 'Test and save' : 'Save'}</button> <span class="msg muted"></span></p>
    <p class="muted small">Save always runs the connection test first: the server writes, reads back and deletes a small test file. Secrets are stored encrypted and are never shown again. Once records are archived, the bucket and folder stay fixed so the archive is never lost; the keys can still be changed.</p>`;
  const f = el.querySelector('form');
  const sync = () => { const p = f.provider.value; el.querySelector('.help').textContent = PROVIDER_HELP[p] || '';
    const show = { endpoint: ['minio', 'custom', 'b2'].includes(p), region: ['s3', 'b2'].includes(p), r2AccountId: p === 'r2' };
    for (const [k, on] of Object.entries(show)) f[k].closest('label').classList.toggle('hidden', !on && !f[k].value); };
  f.provider.addEventListener('change', sync); sync();
  const body = () => { const b = {}; for (const i of f.querySelectorAll('input,select')) if (!i.disabled && (i.value || i.name !== 'secretAccessKey')) b[i.name] = i.value; return b; };
  el.querySelector('[data-act=test]').addEventListener('click', (e) => busy(e.target, async () => { try { const r = await api('POST', '/api/storage/test', body()); say(el, r.message); } catch (err) { say(el, err.message, true); } }));
  el.querySelector('[data-act=save]').addEventListener('click', (e) => busy(e.target, async () => { try { await api('PUT', '/api/storage', body()); await renderStorage(el, { inWizard }); say(el, 'Saved. The connection test passed.'); } catch (err) { say(el, err.message, true); } }));
}

// ---- streaming ----
async function renderStreaming(el, { inWizard } = {}) {
  const l = await api('GET', '/api/lake');
  const state = !l.enabled ? pill(false, '', 'Off') : l.lastError ? '<span class="pill bad">Failing</span>' : pill(true, 'Streaming', '');
  el.innerHTML = `<h3>Streaming to object storage</h3>
    <p class="muted">Every record is copied to your bucket within seconds, encrypted by the server. Records stay searchable and exportable here after local retention removes them.</p>
    <p>${state} ${l.enabled ? `<span class="muted">encryption ${esc(l.encryption)}</span>` : ''}</p>
    <form class="form-grid"><label class="row"><input type="checkbox" name="enabled" ${l.enabled ? 'checked' : ''}> Stream records to object storage</label>
      <label class="field">Upload every <select name="flushSeconds">${[5, 15, 30, 60, 300, 900].map((n) => `<option value="${n}" ${n === Number(l.flushSeconds) ? 'selected' : ''}>${n < 60 ? n + ' seconds' : n / 60 + ' minute' + (n > 60 ? 's' : '')}</option>`).join('')}</select></label></form>
    <p><button class="btn primary" data-act="save" type="button">Save</button> <button class="btn" data-act="flush" type="button" ${l.enabled ? '' : 'disabled'}>Upload now</button> <span class="msg muted"></span></p>
    ${l.enabled ? `<div class="kv">
      <span class="muted">Uploaded through</span><span>record #${esc(l.watermark)} of #${esc(l.chainHead)} (${esc(l.backlog)} waiting)</span>
      <span class="muted">Last upload</span><span>${esc(l.lastCommitAt ? when(l.lastCommitAt) : 'not yet')}</span>
      <span class="muted">In object storage</span><span>${esc((l.archivedRecords || 0).toLocaleString())} records in ${esc(l.files || 0)} files (${esc(bytes(l.bytes) || '0 B')})</span>
      <span class="muted">On this server</span><span>${esc((l.localRecords || 0).toLocaleString())} records</span>
      <span class="muted">Not encrypted (from 0.3.0)</span><span>${esc(l.unencryptedFiles || 0)} files</span></div>
      ${l.lastError ? `<p class="bad">${esc(l.lastError)} (since ${esc(when(l.failingSince))})</p>` : ''}` : ''}`;
  const f = el.querySelector('form');
  el.querySelector('[data-act=save]').addEventListener('click', (e) => busy(e.target, async () => { try { await api('PUT', '/api/lake/settings', { enabled: f.enabled.checked, flushSeconds: Number(f.flushSeconds.value) }); await renderStreaming(el, { inWizard }); say(el, 'Saved.'); } catch (err) { say(el, err.message, true); } }));
  el.querySelector('[data-act=flush]').addEventListener('click', (e) => busy(e.target, async () => { try { const r = await api('POST', '/api/lake/flush'); await renderStreaming(el, { inWizard }); say(el, r.records ? `Uploaded ${r.records} records.` : 'Everything is already uploaded.'); } catch (err) { say(el, err.message, true); } }));
}

// ---- encryption ----
async function renderEncryption(el) {
  const e = await api('GET', '/api/encryption');
  el.innerHTML = `<h3>Encryption</h3>
    <div class="kv">
      <span class="muted">Records on this server</span><span>${e.masterKey ? pill(true, 'Encrypted (AES-256-GCM)', '') : pill(false, '', 'Not encrypted')}</span>
      <span class="muted">Archive in object storage</span><span>${pill(String(e.archiveEncryption).startsWith('on'), 'Encrypted by the server before upload', e.archiveEncryption)}</span>
      <span class="muted">Backups</span><span>${pill(true, 'Encrypted by the server before upload', '')}</span>
      <span class="muted">Master key</span><span>${e.masterKey ? `<code>${esc(e.masterKey.kid)}</code> <span class="muted small">${esc(e.masterKey.source)}</span>` : '<span class="bad">missing</span>'}</span>
      ${e.unencryptedArchiveFiles ? `<span class="muted">Older plain files</span><span>${esc(e.unencryptedArchiveFiles)} archive files from version 0.3.0 are not encrypted</span>` : ''}</div>
    <p class="muted small">The master key protects the storage keys; the storage keys encrypt the archive files. Keys never leave the server and are never shown. Rotating creates a new storage key for new files; older files keep their key so they stay readable.</p>
    <h3>Storage keys</h3>
    <table><thead><tr><th>Key</th><th>Status</th><th>Created</th><th>Files</th><th>Records</th><th>Protected by</th></tr></thead><tbody>${(e.keys || []).map((k) => `<tr><td><code>${esc(k.kid)}</code></td><td>${k.active ? pill(true, 'in use', '') : '<span class="pill">retired ' + esc(when(k.retiredAt)) + '</span>'}</td><td>${esc(when(k.createdAt))}</td><td>${esc(k.files)}</td><td>${esc(k.records.toLocaleString())}</td><td><code>${esc(k.masterKeyId)}</code>${k.needsRewrap ? ' <span class="pill warn">old master key</span>' : ''}</td></tr>`).join('') || '<tr><td colspan="6" class="muted">Created automatically with the first upload.</td></tr>'}</tbody></table>
    <form class="form-grid" style="margin-top:12px"><label class="field">Rotate the storage key automatically every <select name="autoRotateDays">${[0, 30, 90, 180, 365].map((n) => `<option value="${n}" ${n === Number(e.settings.autoRotateDays) ? 'selected' : ''}>${n ? n + ' days' : 'never (manual only)'}</option>`).join('')}</select></label></form>
    <p><button class="btn primary" data-act="save" type="button">Save</button> <button class="btn" data-act="rotate" type="button">Rotate storage key now</button> <button class="btn" data-act="rewrap" type="button" ${(e.keys || []).some((k) => k.needsRewrap) ? '' : 'disabled'}>Re-protect keys with the current master key</button> <span class="msg muted"></span></p>`;
  el.querySelector('[data-act=save]').addEventListener('click', (ev) => busy(ev.target, async () => { try { await api('PUT', '/api/encryption/settings', { autoRotateDays: Number(el.querySelector('[name=autoRotateDays]').value) }); await renderEncryption(el); say(el, 'Saved.'); } catch (err) { say(el, err.message, true); } }));
  el.querySelector('[data-act=rotate]').addEventListener('click', (ev) => { if (!confirm('Create a new storage key for new archive files? Existing files keep their key.')) return; busy(ev.target, async () => { try { const r = await api('POST', '/api/encryption/rotate'); await renderEncryption(el); say(el, `New storage key ${r.to} is in use.`); } catch (err) { say(el, err.message, true); } }); });
  el.querySelector('[data-act=rewrap]').addEventListener('click', (ev) => busy(ev.target, async () => { try { const r = await api('POST', '/api/encryption/rewrap'); await renderEncryption(el); say(el, `${r.rewrapped} storage keys are now protected by master key ${r.masterKeyId}.`); } catch (err) { say(el, err.message, true); } }));
}

// ---- 0.6.7: Postgres connector for BI and reporting tools (docs/POSTGRES_CONNECTOR.md) ----
async function renderPgConnector(el) {
  const v = await api('GET', '/api/pg-connector'); const e = v.exposed || {};
  el.innerHTML = `<h3>Postgres connector</h3>
    <p class="muted">Lets reporting tools such as Power BI, Tableau, Metabase, Grafana or Excel read this server's data with SQL, through read-only database roles. Each role can only read the curated reporting views below. It can never read sign-in, API key, settings or other secret tables, and it can't change anything. Off until you turn it on.</p>
    <div class="kv"><span class="muted">State</span><span>${v.enabled ? '<span class="pill ok">On</span>' : '<span class="pill">Off</span>'}${v.enabledBy ? ` <span class="muted small">by ${esc(v.enabledBy)} ${esc(when(v.enabledAt))}</span>` : ''}</span>
      <span class="muted">Reachable at</span><span>${e.port ? `<code>${esc(e.host || location.hostname)}:${esc(String(e.port))}</code> (TLS 1.3, SCRAM-SHA-256${e.allowList ? ', from ' + esc(e.allowList) + ' only' : ''})` : 'Not reachable from outside this server yet. To open it, run on the server: <code>sudo ./install-gt-edge-endpoint-manager.sh --postgres-connector</code>'}</span>
      <span class="muted">Views</span><span>${v.views.map((x) => `<code>${esc(x)}</code>`).join(' ')}</span></div>
    ${v.canManageRoles ? '' : '<p class="bad">The database user of this server cannot create roles, so the connector cannot be used here.</p>'}
    <p><button class="btn ${v.enabled ? '' : 'primary'}" data-act="toggle" type="button">${v.enabled ? 'Turn off (locks every role at once)' : 'Turn on'}</button> <span class="msg muted"></span></p>
    ${v.enabled ? `<form class="filters" id="pg-new"><input name="name" placeholder="Role name, for example powerbi_finance" required pattern="[a-z][a-z0-9_]{2,40}"><input name="label" placeholder="What it's for (optional)"><button class="btn primary" type="submit">Create read-only role</button></form>` : ''}
    <div id="pg-shown" class="notice hidden"></div>
    <table><thead><tr><th>Role</th><th>For</th><th>Created</th><th>Password last changed</th><th>Status</th><th></th></tr></thead><tbody>${v.roles.map((r) => `<tr><td><code>${esc(r.role_name)}</code></td><td>${esc(r.label)}</td><td>${esc(when(r.created_at))} <span class="muted small">${esc(r.created_by)}</span></td><td>${esc(when(r.rotated_at || r.created_at))}</td>
      <td>${r.revoked_at ? `<span class="pill bad">revoked</span> <span class="muted small">${esc(when(r.revoked_at))}</span>` : r.can_login ? '<span class="pill ok">active</span>' : '<span class="pill">locked (connector off)</span>'}</td>
      <td>${r.revoked_at ? '' : `<button class="btn small" data-rot="${esc(r.role_name)}" type="button">Rotate password</button> <button class="btn small danger" data-rev="${esc(r.role_name)}" type="button">Revoke</button>`}</td></tr>`).join('') || '<tr><td colspan="6" class="muted">No roles yet.</td></tr>'}</tbody></table>
    <p class="muted small">Prompts, responses and other record contents are encrypted by this server, so they are not in the views. Every change here is written to the admin audit log; passwords never are.</p>`;
  const shown = (r) => { const b = el.querySelector('#pg-shown'); b.classList.remove('hidden'); b.innerHTML = `<b>Copy this connection string now. It is shown only once.</b><br><code class="big" style="word-break:break-all">${esc(r.connectionString)}</code><p class="muted small">Use sslmode=verify-full with the database CA certificate from the server (certs/db/ca.crt). If it is lost, rotate the password to get a new one.</p>`; };
  el.querySelector('[data-act=toggle]').addEventListener('click', (ev) => busy(ev.target, async () => { if (v.enabled && !confirm('Turn off the Postgres connector? Every connector role is locked at once and open sessions are closed.')) return; try { await api('PUT', '/api/pg-connector', { enabled: !v.enabled }); await renderPgConnector(el); } catch (err) { say(el, err.message, true); } }));
  const f = el.querySelector('#pg-new'); if (f) f.addEventListener('submit', async (ev) => { ev.preventDefault(); try { const r = await api('POST', '/api/pg-connector/roles', { name: f.name.value, label: f.label.value }); await renderPgConnector(el); shown(r); } catch (err) { say(el, err.message, true); } });
  el.querySelectorAll('[data-rot]').forEach((b) => b.addEventListener('click', () => busy(b, async () => { if (!confirm(`Rotate the password of ${b.dataset.rot}? The old connection string stops working and open sessions are closed.`)) return; try { const r = await api('POST', `/api/pg-connector/roles/${encodeURIComponent(b.dataset.rot)}/rotate`); await renderPgConnector(el); shown(r); } catch (err) { say(el, err.message, true); } })));
  el.querySelectorAll('[data-rev]').forEach((b) => b.addEventListener('click', () => busy(b, async () => { if (!confirm(`Revoke ${b.dataset.rev}? The role is removed from the database and its sessions are closed.`)) return; try { await api('POST', `/api/pg-connector/roles/${encodeURIComponent(b.dataset.rev)}/revoke`); await renderPgConnector(el); } catch (err) { say(el, err.message, true); } })));
}

// ---- 0.6.7 Ask the logs: questions answered only from read-only tool queries, with cited rows ----
let askHistory = [];
async function renderAsk() {
  const el = $('#ask'); let v;
  try { v = await api('GET', '/api/log-chat'); } catch (err) { el.innerHTML = `<h3>Ask the logs</h3><p class="muted">${esc(err.message)}</p>`; return; }
  el.innerHTML = `<h3>Ask the logs</h3>
    <p class="muted">Ask questions about this server's records in plain language, for example "Which hosts logged errors yesterday?" or "Who changed their default model this week?". The model can only look things up with fixed read-only queries (never its own SQL); each answer cites the rows it used, and every question and query is in the admin audit log. Conversation text is never given to the model.</p>
    ${v.provider === 'off' ? `<p class="notice">Ask the logs is off. ${me.role === 'admin' ? 'Choose a model provider below.' : 'An admin can turn it on.'}</p>` : `<p class="notice ${v.provider === 'external' ? 'warn' : ''}"><b>${v.provider === 'external' ? 'External provider' : v.provider === 'lan' ? 'Model on your network' : 'Model on this server'}:</b> ${esc(v.dataNotice)} <span class="muted small">${esc(v.model)} at ${esc(v.baseUrl)}</span></p>`}
    <div id="ask-log">${askHistory.map(askItem).join('')}</div>
    <form class="filters" id="ask-form"><input name="q" placeholder="Ask a question about the logs" style="flex:1;min-width:24em" ${v.provider === 'off' ? 'disabled' : ''} required><button class="btn primary" type="submit" ${v.provider === 'off' ? 'disabled' : ''}>Ask</button></form><p class="msg muted"></p>`;
  el.querySelector('#ask-form').addEventListener('submit', (ev) => { ev.preventDefault(); const f = ev.target; const q = f.q.value.trim(); if (!q) return; busy(f.querySelector('button'), async () => { try { const r = await api('POST', '/api/log-chat/ask', { question: q }); askHistory.push({ q, r }); f.q.value = ''; await renderAsk(); } catch (err) { say(el, err.message, true); } }); });
  if (me.role === 'admin') renderAskSettings($('#ask-settings'), v);
}
function askItem({ q, r }) {
  return `<div class="ask-item"><p><b>${esc(q)}</b></p><p style="white-space:pre-wrap">${esc(r.answer)}</p>
    ${r.citations.length ? `<details><summary class="small">${r.citations.length} cited row(s)</summary><table class="small"><tbody>${r.citations.map((c) => `<tr><td><code>${esc(c.id)}</code></td><td>${esc(Object.entries(c).filter(([k, x]) => k !== 'id' && x != null).map(([k, x]) => k + ': ' + x).join(' · '))}</td></tr>`).join('')}</tbody></table></details>` : ''}
    ${r.unverifiedCitations && r.unverifiedCitations.length ? `<p class="bad small">Not found in the looked-up rows, so not verified: ${r.unverifiedCitations.map(esc).join(', ')}</p>` : ''}
    ${r.grounded ? '' : '<p class="bad small">The model did not look anything up; do not rely on this answer.</p>'}
    <p class="muted small">${r.queries.map((x) => `${esc(x.tool)} (${x.error ? 'refused: ' + esc(x.error) : x.rows + ' rows'})`).join(' · ')} · ${esc(r.model)}</p></div>`;
}
function renderAskSettings(el, v) {
  el.innerHTML = `<h3>Ask the logs: model provider</h3>
    <form id="ask-cfg" class="stack" autocomplete="off">
      <label><input type="radio" name="provider" value="off" ${v.provider === 'off' ? 'checked' : ''}> Off</label>
      <label><input type="radio" name="provider" value="external" ${v.provider === 'external' ? 'checked' : ''}> External: any OpenAI-compatible API (OpenAI, Azure OpenAI, Mistral, …). Questions and the rows looked up are sent to that provider.</label>
      <label><input type="radio" name="provider" value="lan" ${v.provider === 'lan' ? 'checked' : ''}> On your network: Ollama or an OpenAI-compatible server (vLLM, LM Studio, llama.cpp) on a private address. Data stays on your network.</label>
      <label><input type="radio" name="provider" value="local" ${v.provider === 'local' ? 'checked' : ''}> On this server: a model running here, for example Ollama at http://127.0.0.1:11434. Data stays on this server.</label>
      <select name="apiStyle"><option value="openai" ${v.apiStyle !== 'ollama' ? 'selected' : ''}>OpenAI-compatible API</option><option value="ollama" ${v.apiStyle === 'ollama' ? 'selected' : ''}>Ollama</option></select>
      <input name="baseUrl" placeholder="Address, for example https://api.openai.com/v1 or http://192.168.1.20:11434" value="${esc(v.baseUrl || '')}">
      <span><input name="model" list="ask-models" placeholder="Model" value="${esc(v.model || '')}"><datalist id="ask-models"></datalist> <button class="btn" type="button" data-act="test">Test connection and list models</button></span>
      <input type="password" name="apiKey" placeholder="${v.hasKey ? 'API key saved (' + esc(v.key) + '); type to replace' : 'API key (external only)'}" autocomplete="new-password">
      <input name="dailyLimit" type="number" min="1" placeholder="Questions per person per day (blank = no limit)" value="${esc(v.dailyLimit || '')}">
      <button class="btn primary" type="submit">Save</button></form><p class="msg muted"></p>
    <p class="muted small">The key is encrypted on this server, never shown again and never logged. Each question may run up to ${v.limits.steps} lookups of at most ${v.limits.rowsPerQuery} rows each (${v.limits.rowsPerQuestion} rows in total).</p>`;
  const f = el.querySelector('#ask-cfg'); const body = () => ({ provider: f.provider.value, apiStyle: f.apiStyle.value, baseUrl: f.baseUrl.value, model: f.model.value, ...(f.apiKey.value ? { apiKey: f.apiKey.value } : {}), dailyLimit: f.dailyLimit.value || null });
  el.querySelector('[data-act=test]').addEventListener('click', (ev) => busy(ev.target, async () => { try { const r = await api('POST', '/api/log-chat/test', body()); el.querySelector('#ask-models').innerHTML = r.models.map((m) => `<option value="${esc(m)}">`).join(''); say(el, `Connected. ${r.models.length} model(s) available${r.models.length ? ': ' + r.models.slice(0, 8).join(', ') : ''}.`); } catch (err) { say(el, err.message, true); } }));
  f.addEventListener('submit', (ev) => { ev.preventDefault(); busy(f.querySelector('[type=submit]'), async () => { try { await api('PUT', '/api/log-chat', body()); await renderAsk(); } catch (err) { say(el, err.message, true); } }); });
}

// ---- 0.6.7 config push: inference endpoints, agent templates and provider keys, delivered to hosts on check-in ----
async function renderPush(el) {
  const v = await api('GET', '/api/push'); const admin = me.role === 'admin';
  const tgt = (type, id) => v.assignments.filter((a) => a.item_type === type && a.item_id === id).map((a) => (a.exclude ? 'not ' : '') + a.target).join(', ') || '<span class="muted">not assigned</span>';
  const assignBtn = (type, id) => admin ? `<button class="btn small" data-asg="${type}|${esc(id)}" type="button">Assign</button>` : '';
  el.innerHTML = `<h3>Config push</h3>
    <p class="muted">Send approved inference endpoints, agent templates and provider API keys to GT Edge Desktop hosts. Hosts pick them up the next time they check in. A host only gets what its signed allow list approves; when its allow list is off it gets no endpoints or keys. Keys are encrypted here and wrapped to each host's own key, so only that host can open them.</p>
    <h4>Inference endpoints</h4>
    <table><thead><tr><th>Name</th><th>Provider</th><th>Address</th><th>Models</th><th>Key</th><th>Sent to</th><th></th></tr></thead><tbody>${v.endpoints.map((e) => `<tr><td>${esc(e.name)}</td><td><code>${esc(e.provider)}</code></td><td><code>${esc(e.base_url)}</code></td><td>${(e.models || []).map((m) => `<code>${esc(m)}</code>`).join(' ')}</td><td>${e.auth && e.auth.keyRef ? `<code>${esc(e.auth.keyRef)}</code>` : '<span class="muted">none</span>'}</td><td>${tgt('endpoint', e.id)}</td><td>${assignBtn('endpoint', e.id)} ${admin ? `<button class="btn small danger" data-del-ep="${esc(e.id)}" type="button">Delete</button>` : ''}</td></tr>`).join('') || '<tr><td colspan="7" class="muted">None yet.</td></tr>'}</tbody></table>
    ${admin ? `<form class="filters" id="push-ep"><input name="name" placeholder="Name, for example Azure OpenAI (EU)" required><input name="provider" placeholder="Provider id, for example azure-openai" required><input name="baseUrl" placeholder="https://… (http only for this machine)" required><input name="models" placeholder="Models, comma separated" required><select name="keyRef"><option value="">No key</option>${v.keys.filter((k) => !k.revoked_at).map((k) => `<option value="${esc(k.key_ref)}">${esc(k.label || k.key_ref)} (${esc(k.provider)})</option>`).join('')}</select><input name="header" placeholder="Key header (blank = Authorization: Bearer)"><button class="btn primary" type="submit">Add endpoint</button></form>` : ''}
    <h4>Agent templates</h4>
    <table><thead><tr><th>Name</th><th>Version</th><th>Mode</th><th>Size</th><th>Sent to</th><th></th></tr></thead><tbody>${v.templates.map((t) => `<tr><td>${esc(t.name)}</td><td>${esc(t.version)}</td><td>${t.mode === 'locked' ? '<span class="pill">locked</span>' : esc(t.mode)}</td><td>${esc(t.bytes)} bytes</td><td>${tgt('template', t.id)}</td><td>${assignBtn('template', t.id)} ${admin ? `<button class="btn small danger" data-del-tpl="${esc(t.id)}" type="button">Delete</button>` : ''}</td></tr>`).join('') || '<tr><td colspan="6" class="muted">None yet.</td></tr>'}</tbody></table>
    ${admin ? `<form id="push-tpl" class="stack"><input name="name" placeholder="Template name" required><select name="mode"><option value="create">Create on the host (users may change it)</option><option value="update">Keep updated</option><option value="locked">Locked (users can't change it)</option></select><textarea name="content" rows="4" placeholder='Template JSON, for example {"systemPrompt": "…", "model": "gpt-4o"}. Never put keys here.' required></textarea><button class="btn primary" type="submit">Add template</button></form>` : ''}
    <h4>Provider API keys</h4>
    <table><thead><tr><th>Key</th><th>Provider</th><th>Label</th><th>Value</th><th>Version</th><th>Sent to</th><th>Status</th><th></th></tr></thead><tbody>${v.keys.map((k) => `<tr><td><code>${esc(k.key_ref)}</code></td><td><code>${esc(k.provider)}</code></td><td>${esc(k.label)}</td><td><code>${esc(k.masked)}</code></td><td>v${esc(k.version)}${k.rotated_at ? ` <span class="muted small">rotated ${esc(when(k.rotated_at))}</span>` : ''}</td><td>${tgt('key', k.key_ref)}</td><td>${k.revoked_at ? `<span class="pill bad">revoked</span>` : '<span class="pill ok">active</span>'}</td>
      <td>${admin && !k.revoked_at ? `${assignBtn('key', k.key_ref)} <button class="btn small" data-rot-key="${esc(k.key_ref)}" type="button">Rotate</button> <button class="btn small" data-l4="${esc(k.key_ref)}|${k.show_last4 ? 0 : 1}" type="button">${k.show_last4 ? 'Hide last 4' : 'Show last 4'}</button> <button class="btn small danger" data-rev-key="${esc(k.key_ref)}" type="button">Revoke</button>` : ''}</td></tr>`).join('') || '<tr><td colspan="8" class="muted">None yet.</td></tr>'}</tbody></table>
    ${admin ? `<form class="filters" id="push-key" autocomplete="off"><input name="provider" placeholder="Provider id, for example azure-openai" required><input name="label" placeholder="Label (optional)"><input type="password" name="value" placeholder="Key value (never shown again)" required autocomplete="new-password"><button class="btn primary" type="submit">Save key</button></form>` : ''}
    <p class="muted small">Key values are encrypted at rest, never shown again, never logged, and never sent in plain text. The audit log records which key went to which host, never the value.</p>
    <h4>Groups</h4>
    <table><thead><tr><th>Group</th><th>Members</th></tr></thead><tbody>${v.groups.map((g) => `<tr><td><code>group:${esc(g.id)}</code> ${esc(g.name)}</td><td>${(g.members || []).map((m) => `<code>${esc(m)}</code>`).join(' ')}</td></tr>`).join('') || '<tr><td colspan="2" class="muted">None yet.</td></tr>'}</tbody></table>
    ${admin ? `<form class="filters" id="push-grp"><input name="name" placeholder="Group name" required><input name="members" placeholder="Members: user:alice@acme.com, host:LAB-PC-07, …" required><button class="btn" type="submit">Add group</button></form>` : ''}
    <h4>Hosts</h4>
    <table><thead><tr><th>Host</th><th>Host key</th><th>Sent</th><th>Applied</th><th>Keys held</th><th>Skipped and why</th></tr></thead><tbody>${v.hosts.map((h) => `<tr><td>${esc(h.device_id || h.name)}</td><td>${h.host_key_id ? `<code>${esc(h.host_key_id)}</code> <span class="muted small">${esc(h.fingerprint || '')}</span>` : '<span class="muted">not registered</span>'}</td><td>${h.version ? 'v' + esc(h.version) + ' <span class="muted small">' + esc(when(h.pushed_at)) + '</span>' : '<span class="muted">nothing</span>'}</td><td>${h.applied_version ? 'v' + esc(h.applied_version) + (h.applied_version < h.version ? ' <span class="pill">behind</span>' : ' <span class="pill ok">current</span>') : '<span class="muted">not yet</span>'}${(h.errors || []).length ? ' <span class="pill bad">' + esc(h.errors.length) + ' error(s)</span>' : ''}</td><td>${(h.keys_held || []).map((k) => `<code>${esc(k.keyRef)} v${esc(k.keyVersion)}</code>`).join(' ')}</td><td class="small">${(h.skipped || []).map((s) => `${esc(s.item)}: ${esc(s.reason)}`).join('<br>')}</td></tr>`).join('') || '<tr><td colspan="6" class="muted">No host has checked in for config yet.</td></tr>'}</tbody></table>
    <p class="msg muted"></p>`;
  const msg = (t, bad) => { const m = el.querySelector('p.msg'); m.textContent = t; m.className = 'msg ' + (bad ? 'bad' : 'muted'); };
  const run = async (fn) => { try { await fn(); await renderPush(el); } catch (err) { msg(err.message, true); } };
  const list = (s) => s.split(',').map((x) => x.trim()).filter(Boolean);
  const f = (id) => el.querySelector(id);
  if (f('#push-ep')) f('#push-ep').addEventListener('submit', (ev) => { ev.preventDefault(); const x = ev.target; run(() => api('POST', '/api/inference-endpoints', { name: x.name.value, provider: x.provider.value, baseUrl: x.baseUrl.value, models: list(x.models.value), auth: x.keyRef.value ? (x.header.value ? { type: 'header', header: x.header.value, keyRef: x.keyRef.value } : { type: 'bearer', keyRef: x.keyRef.value }) : { type: 'none' } })); });
  if (f('#push-tpl')) f('#push-tpl').addEventListener('submit', (ev) => { ev.preventDefault(); const x = ev.target; let content; try { content = JSON.parse(x.content.value); } catch { return msg('The template must be JSON.', true); } run(() => api('POST', '/api/agent-templates', { name: x.name.value, mode: x.mode.value, content })); });
  if (f('#push-key')) f('#push-key').addEventListener('submit', (ev) => { ev.preventDefault(); const x = ev.target; const body = { provider: x.provider.value, label: x.label.value, value: x.value.value }; x.value.value = ''; run(() => api('POST', '/api/provider-keys', body)); });
  if (f('#push-grp')) f('#push-grp').addEventListener('submit', (ev) => { ev.preventDefault(); const x = ev.target; run(() => api('POST', '/api/groups', { name: x.name.value, members: list(x.members.value) })); });
  el.querySelectorAll('[data-asg]').forEach((b) => b.addEventListener('click', () => { const [itemType, itemId] = b.dataset.asg.split('|'); const cur = v.assignments.filter((a) => a.item_type === itemType && a.item_id === itemId); const t = prompt('Send to (comma separated): all, user:<email>, host:<device>, group:<id>', cur.filter((a) => !a.exclude).map((a) => a.target).join(', ')); if (t === null) return; const ex = prompt('Except (optional, comma separated)', cur.filter((a) => a.exclude).map((a) => a.target).join(', ')); run(() => api('PUT', '/api/assignments', { itemType, itemId, targets: list(t), exclude: list(ex || '') })); }));
  el.querySelectorAll('[data-del-ep]').forEach((b) => b.addEventListener('click', () => confirm('Delete this endpoint? Hosts remove it at their next check-in.') && run(() => api('DELETE', '/api/inference-endpoints/' + encodeURIComponent(b.dataset.delEp)))));
  el.querySelectorAll('[data-del-tpl]').forEach((b) => b.addEventListener('click', () => confirm('Delete this template?') && run(() => api('DELETE', '/api/agent-templates/' + encodeURIComponent(b.dataset.delTpl)))));
  el.querySelectorAll('[data-rot-key]').forEach((b) => b.addEventListener('click', () => { const val = prompt('New key value (it is not shown again):'); if (val) run(() => api('POST', `/api/provider-keys/${encodeURIComponent(b.dataset.rotKey)}/rotate`, { value: val })); }));
  el.querySelectorAll('[data-l4]').forEach((b) => b.addEventListener('click', () => { const [ref, on] = b.dataset.l4.split('|'); run(() => api('PATCH', '/api/provider-keys/' + encodeURIComponent(ref), { showLast4: on === '1' })); }));
  el.querySelectorAll('[data-rev-key]').forEach((b) => b.addEventListener('click', () => confirm('Revoke this key? Hosts are told to delete it at their next check-in.') && run(() => api('POST', `/api/provider-keys/${encodeURIComponent(b.dataset.revKey)}/revoke`))));
}

// ---- log forwarding to SIEM / log-collection tools ----
const FWD_HELP = {
  splunk: 'Splunk HTTP Event Collector. Address of the collector (for example https://splunk.example.com:8088 or https://http-inputs-yourstack.splunkcloud.com) and a HEC token. Events arrive with sourcetype gtedge_em:<record type>.',
  datadog: 'Datadog Logs. Pick your Datadog site and paste an API key (Organization settings, API keys). Logs arrive with source gt-edge-endpoint-manager.',
  sumo: 'Sumo Logic hosted collector, HTTP Logs and Metrics source. Paste the source address; it contains its own token, so it is stored like a password.',
  qradar: 'IBM QRadar: syslog over TLS with LEEF 2.0. Add a log source with the TLS Syslog protocol on QRadar (port 6514 by default) and enter its host and port here.',
  elastic: 'Elasticsearch or Elastic Cloud: the Elasticsearch address and an API key with permission to write to the index or data stream. Documents are ECS-shaped; the record id is the document id, so repeats are not duplicated.',
  syslog: 'Any syslog receiver that accepts RFC 5424 over TLS (RFC 5425), such as rsyslog, syslog-ng, Graylog or a SIEM collector. The message is the record as JSON.',
  sentinel: 'Microsoft Sentinel through the Azure Monitor Logs Ingestion API. Create an Entra app registration with a client secret, a data collection endpoint (DCE) and a data collection rule (DCR) with a custom stream, and give the app the Monitoring Metrics Publisher role on the DCR. Rows use the same columns as GT Edge Desktop (TimeGenerated, Computer, Log, Product, Version, Model, Engine, Host, Status, DurationMs, TotalTokens, Ok, Event), so one table can hold both.',
  secops: 'Google Security Operations (Chronicle) ingestion API. Paste a service account key (JSON) that may use the Malachite ingestion scope, your customer ID and a log type. Each record arrives as an unstructured log entry (the record as JSON), the same way GT Edge Desktop sends it.',
  logscale: 'CrowdStrike Falcon LogScale (formerly Humio) HEC ingest. Enter your LogScale address (for example https://cloud.us.humio.com or https://cloud.community.humio.com) and an ingest token for the repository. Same payload as GT Edge Desktop.',
  webhook: 'Any HTTPS endpoint. Each request is a JSON batch with an Idempotency-Key header; with a signing secret the request carries X-GTEdge-EM-Signature: sha256=HMAC(secret, timestamp + "." + body).',
};
const FWD_FIELDS = {
  splunk: [['url', 'HEC address', 'https://splunk.example.com:8088'], ['token', 'HEC token', '', 'secret'], ['index', 'Index (optional)', 'main'], ['sourcetypePrefix', 'Sourcetype prefix', 'gtedge_em']],
  datadog: [['site', 'Datadog site', '', 'site'], ['url', 'Intake address (custom site only)', 'https://http-intake.logs.example.com/api/v2/logs'], ['apiKey', 'API key', '', 'secret'], ['service', 'Service name', 'gt-edge-endpoint-manager'], ['tags', 'Extra tags (optional)', 'env:prod,team:security']],
  sumo: [['url', 'HTTP source address', 'https://endpoint1.collection.sumologic.com/receiver/v1/http/...', 'secret'], ['sourceCategory', 'Source category', 'gtedge-em/server']],
  qradar: [['host', 'QRadar host', 'qradar.example.com'], ['port', 'TLS port', '6514', 'number'], ['framing', 'Framing', '', 'framing']],
  elastic: [['url', 'Elasticsearch address', 'https://my-deployment.es.us-east-1.aws.elastic.cloud'], ['apiKey', 'API key (encoded)', '', 'secret'], ['index', 'Index or data stream', 'logs-gtedge_em-default']],
  sentinel: [['url', 'Data Collection Endpoint (logs ingestion)', 'https://my-dce-abcd.eastus-1.ingest.monitor.azure.com'], ['cloud', 'Azure cloud', '', 'select:public,usgov'], ['tenant', 'Entra tenant ID', '00000000-0000-0000-0000-000000000000'], ['clientId', 'Application (client) ID', '00000000-0000-0000-0000-000000000000'], ['clientSecret', 'Client secret', '', 'secret'], ['dcr', 'DCR immutable ID', 'dcr-0123456789abcdef0123456789abcdef'], ['stream', 'Stream name', 'Custom-GTEdgeEM_CL']],
  secops: [['url', 'Ingestion address', 'https://malachiteingestion-pa.googleapis.com'], ['customerId', 'Customer ID', '00000000-0000-0000-0000-000000000000'], ['logType', 'Log type', 'GT_EDGE_EM'], ['serviceAccount', 'Service account key (JSON)', '{"type": "service_account", ...}', 'secretarea']],
  logscale: [['url', 'LogScale address', 'https://cloud.us.humio.com'], ['token', 'Ingest token', '', 'secret']],
  syslog: [['host', 'Syslog host', 'syslog.example.com'], ['port', 'TLS port', '6514', 'number'], ['framing', 'Framing', '', 'framing'], ['facility', 'Facility', '', 'facility']],
  webhook: [['url', 'Webhook address', 'https://hooks.example.com/gt-edge-em'], ['authorization', 'Authorization header (optional)', 'Bearer ...', 'secret'], ['signingSecret', 'Signing secret (optional)', '', 'secret']],
};
let fwdSelected = null;
function fwdState(d) {
  if (!d.enabled) return '<span class="pill">Off</span>';
  if (d.status.failingSince) return '<span class="pill bad">Failing</span>';
  return '<span class="pill ok">On</span>';
}
// ---- 0.6.7.5: Content Configuration (Tom, Dec 9 2026): menus, sub menus, features, settings and branding pushed to every assigned Desktop ----
const CC_STATE = { applied: ['ok', 'Applied'], delivered: ['', 'Sent, waiting for the Desktop'], waiting: ['', 'Waiting for check-in'], failed: ['bad', 'Failed (kept last good)'], rolled_back: ['bad', 'Rolled back (kept last good)'], too_old: ['bad', 'Desktop too old'], built_in: ['', 'Built in content'] };
async function renderContent(el) {
  const [v, st] = await Promise.all([api('GET', '/api/content'), api('GET', '/api/content/status')]); const admin = me.role === 'admin';
  const tgt = (id) => v.assignments.filter((a) => a.config_id === id).map((a) => (a.exclude ? 'not ' : '') + a.target).join(', ') || '<span class="muted">not assigned</span>';
  const name = (id) => { const c = v.configs.find((x) => x.id === id); return c ? c.name : id || ''; };
  el.innerHTML = `<h3>Content</h3>
    <p class="muted">Build a GT Edge Desktop app for a customer, then in that app use Settings, Content Configuration, Export. Upload the file here and assign it. Every assigned Desktop that is online gets it straight away over its own connection to this server and updates its menus, features and branding without a restart; Desktops that are offline get it when they next connect. Each file is signed by this server, and a Desktop keeps its last good content if a new one cannot be applied. Desktops with nothing assigned keep their built in content.</p>
    <p><span class="pill ${st.connected ? 'ok' : ''}">${esc(st.connected)} Desktop${st.connected === 1 ? '' : 's'} connected for instant updates</span> ${admin ? '<button class="btn small" id="cc-repush" type="button">Ask Desktops to check now</button>' : ''}</p>
    <h4>Content configurations</h4>
    <table><thead><tr><th>Customer</th><th>Name</th><th>Version</th><th>Sent to</th><th></th></tr></thead><tbody>${v.configs.map((c) => `<tr><td>${esc(c.customer)}</td><td>${esc(c.name)} <span class="muted small"><code>${esc(c.id)}</code></span></td><td>v${esc(c.version)} <span class="muted small">(${esc(c.versions)} version${c.versions === 1 ? '' : 's'})</span></td><td>${tgt(c.id)}</td>
      <td>${admin ? `<button class="btn small" data-cc-asg="${esc(c.id)}" type="button">Assign</button> <button class="btn small" data-cc-up="${esc(c.id)}" type="button">Upload new version</button> <a class="btn small" href="/api/content/${esc(c.id)}/download">Download</a> <button class="btn small danger" data-cc-arch="${esc(c.id)}" type="button">Archive</button>` : ''}</td></tr>`).join('') || '<tr><td colspan="5" class="muted">No content configurations yet.</td></tr>'}</tbody></table>
    ${admin ? `<form id="cc-new" class="filters"><input type="file" name="file" accept=".json,application/json" required><input name="customer" placeholder="Customer (optional, the file's own is used otherwise)"><input name="notes" placeholder="Notes for this version (optional)"><button class="btn primary" type="submit">Upload Content Configuration</button></form><input type="file" id="cc-up-file" accept=".json,application/json" class="hidden">` : ''}
    <h4>Desktops</h4>
    <table><thead><tr><th>Desktop</th><th>Should have</th><th>Applied</th><th>Status</th><th>Live</th><th>Last seen</th><th>App version</th></tr></thead><tbody>${st.endpoints.map((r) => { const [cls, label] = CC_STATE[r.state] || ['', r.state];
      return `<tr><td>${esc(r.name)} <span class="muted small">${esc(r.device_id || '')}</span></td><td>${r.config_id ? `${esc(name(r.config_id))} v${esc(r.version)}` : '<span class="muted">built in</span>'}</td><td>${r.applied_config_id ? `${esc(name(r.applied_config_id))} v${esc(r.applied_version)}` : '<span class="muted">built in</span>'}</td>
        <td><span class="pill ${cls}">${esc(label)}</span>${r.error ? `<div class="muted small">${esc(r.error)}</div>` : ''}</td><td>${r.connected ? '<span class="pill ok">connected</span>' : '<span class="muted">offline</span>'}</td><td>${esc(when(r.last_seen) || '')}</td><td>${esc(r.desktop_version || '')}</td></tr>`; }).join('') || '<tr><td colspan="7" class="muted">No managed Desktops yet.</td></tr>'}</tbody></table>`;
  if (!admin) return;
  const again = () => renderContent(el).catch((e) => alert(e.message));
  const readFile = (f) => new Promise((res, rej) => { if (!f) return rej(new Error('pick a file first')); if (f.size > 2 * 1024 * 1024) return rej(new Error('the file can be at most 2 MB')); const r = new FileReader(); r.onload = () => res(String(r.result)); r.onerror = () => rej(new Error('could not read the file')); r.readAsText(f); });
  $('#cc-new').addEventListener('submit', async (e) => { e.preventDefault(); const f = e.target; try { const file = await readFile(f.file.files[0]); const r = await api('POST', '/api/content', { file, customer: f.customer.value, notes: f.notes.value }); alert(`Uploaded ${r.summary.name} version ${r.version}. Assign it to send it to Desktops.`); again(); } catch (err) { alert(err.message); } });
  $('#cc-repush').addEventListener('click', async () => { try { const r = await api('POST', '/api/content/repush', {}); alert(`${r.notified} connected Desktop${r.notified === 1 ? ' was' : 's were'} asked to check now.`); again(); } catch (err) { alert(err.message); } });
  let upId = null; const upFile = $('#cc-up-file');
  upFile.addEventListener('change', async () => { try { const file = await readFile(upFile.files[0]); const r = await api('POST', `/api/content/${upId}/versions`, { file, notes: prompt('Notes for this version (optional)') || '' }); alert(`Version ${r.version} uploaded and sent to ${r.notified} connected Desktop${r.notified === 1 ? '' : 's'}.`); upFile.value = ''; again(); } catch (err) { alert(err.message); } });
  el.querySelectorAll('[data-cc-up]').forEach((b) => b.addEventListener('click', () => { upId = b.dataset.ccUp; upFile.click(); }));
  el.querySelectorAll('[data-cc-arch]').forEach((b) => b.addEventListener('click', async () => { if (!confirm('Archive this content configuration? Its Desktops go back to their built in content (or another assigned configuration).')) return; try { await api('DELETE', '/api/content/' + b.dataset.ccArch); again(); } catch (err) { alert(err.message); } }));
  el.querySelectorAll('[data-cc-asg]').forEach((b) => b.addEventListener('click', async () => {
    const id = b.dataset.ccAsg; const cur = v.assignments.filter((a) => a.config_id === id);
    const t = prompt('Send to (comma separated): all, group:<id>, user:<email>, host:<device id>', cur.filter((a) => !a.exclude).map((a) => a.target).join(', ') || 'all'); if (t === null) return;
    const x = prompt('Leave out these Desktops (comma separated host:<device id>, optional)', cur.filter((a) => a.exclude).map((a) => a.target).join(', ')); if (x === null) return;
    const split = (s) => s.split(',').map((y) => y.trim()).filter(Boolean);
    try { const r = await api('PUT', `/api/content/${id}/assignments`, { targets: split(t), exclude: split(x) }); alert(`Saved. ${r.notified} connected Desktop${r.notified === 1 ? ' was' : 's were'} told straight away.`); again(); } catch (err) { alert(err.message); }
  }));
}
async function renderForwarding(el) {
  const v = await api('GET', '/api/forwarding'); const admin = me.role === 'admin';
  el.innerHTML = `<h3>SIEM connectors</h3>
    <p class="muted">Pass the audit trail, events, API calls, logs and metrics on to the tools your security team already uses. Every destination is off until you turn it on. Conversation text is never sent unless you opt in for a destination, and redaction is applied first. Delivery is retried until the destination accepts it; each event carries its record id and sequence number so repeats can be recognised.</p>
    ${v.lockedOff ? '<p class="bad">Log forwarding is switched off for this server in the server configuration (OBS_FORWARDING=false).</p>' : ''}
    ${admin ? '' : '<p class="muted small">You can see the status. Only admins can change destinations.</p>'}
    <div class="dest-grid">${v.destinations.map((d) => `<button type="button" class="dest-tile ${d.id === fwdSelected ? 'active' : ''}" data-id="${d.id}">
      <span class="dest-logo"><img src="${esc(d.logo)}" alt="${esc(d.title)} logo"></span>
      <span class="name">${esc(d.title)}</span><span>${fwdState(d)}</span>
      <span class="meta">${d.enabled ? `${esc(Number(d.status.backlog || 0).toLocaleString())} waiting · last sent ${esc(ago(d.status.lastSuccessAt))}` : d.status.sentTotal ? `${esc(Number(d.status.sentTotal).toLocaleString())} sent before` : 'Not set up'}</span></button>`).join('')}</div>
    <div id="fwd-detail"></div>
    <p class="muted small">Logos are the trademarks of their owners and identify each product as a destination. This product is not affiliated with or endorsed by them.</p>`;
  el.querySelectorAll('.dest-tile').forEach((b) => b.addEventListener('click', () => { fwdSelected = b.dataset.id; el.querySelectorAll('.dest-tile').forEach((x) => x.classList.toggle('active', x === b)); renderFwdDetail(el, v, v.destinations.find((d) => d.id === fwdSelected)); }));
  if (fwdSelected) renderFwdDetail(el, v, v.destinations.find((d) => d.id === fwdSelected));
}
function renderFwdDetail(root, v, d) {
  const el = root.querySelector('#fwd-detail'); const admin = me.role === 'admin'; const c = d.config; const st = d.status; const dis = admin ? '' : 'disabled';
  const input = ([k, label, ph, kind]) => {
    if (kind === 'secret') return `<label class="field">${esc(label)}<input name="${k}" type="password" autocomplete="new-password" placeholder="${d.secretsSet[k] ? 'saved (leave empty to keep it)' : esc(ph || '')}" ${dis}></label>`;
    if (kind === 'secretarea') return `<label class="field" style="grid-column:1/-1">${esc(label)}<textarea name="${k}" autocomplete="off" spellcheck="false" placeholder="${d.secretsSet[k] ? 'saved (leave empty to keep it)' : esc(ph || '')}" ${dis}></textarea></label>`;
    if (kind && kind.startsWith('select:')) return `<label class="field">${esc(label)}<select name="${k}" ${dis}>${kind.slice(7).split(',').map((x) => `<option ${x === c[k] ? 'selected' : ''}>${x}</option>`).join('')}</select></label>`;
    if (kind === 'site') return `<label class="field">${esc(label)}<select name="site" ${dis}>${[...v.datadogSites, 'custom'].map((x) => `<option ${x === c.site ? 'selected' : ''}>${x}</option>`).join('')}</select></label>`;
    if (kind === 'framing') return `<label class="field">${esc(label)}<select name="framing" ${dis}><option value="octet" ${c.framing === 'octet' ? 'selected' : ''}>Octet counting (RFC 5425)</option><option value="newline" ${c.framing === 'newline' ? 'selected' : ''}>One message per line</option></select></label>`;
    if (kind === 'facility') return `<label class="field">${esc(label)}<select name="facility" ${dis}>${v.facilities.map((x) => `<option ${x === c.facility ? 'selected' : ''}>${x}</option>`).join('')}</select></label>`;
    return `<label class="field">${esc(label)}<input name="${k}" type="${kind === 'number' ? 'number' : 'text'}" value="${esc(c[k] ?? '')}" placeholder="${esc(ph || '')}" autocomplete="off" ${dis}></label>`;
  };
  el.innerHTML = `<div class="card"><h3><img src="${esc(d.logo)}" alt="" style="height:20px;vertical-align:middle;background:#fff;border-radius:4px;padding:2px 4px"> ${esc(d.title)} ${fwdState(d)}</h3>
    <p class="muted small">${esc(FWD_HELP[d.id])}</p>
    <form class="form-grid">
      <label class="row" style="grid-column:1/-1"><input type="checkbox" name="enabled" ${d.enabled ? 'checked' : ''} ${dis || (v.lockedOff ? 'disabled' : '')}> <b>Send to ${esc(d.title)}</b></label>
      ${FWD_FIELDS[d.id].map(input).join('')}
      <div class="checks"><span class="muted">What to send</span>${v.categories.map((k) => `<label class="row"><input type="checkbox" name="cat" value="${k.id}" ${c.categories.includes(k.id) ? 'checked' : ''} ${dis}> ${esc(k.title)}</label>`).join('')}</div>
      <label class="field">Minimum log level<select name="minLevel" ${dis}>${v.levels.map((x) => `<option ${x === c.minLevel ? 'selected' : ''}>${x}</option>`).join('')}</select></label>
      ${d.enabled ? '' : `<label class="field">When turned on, start with<select name="startFrom" ${dis}><option value="now">new records only</option><option value="stored">all records stored on this server</option></select></label>`}
      <label class="row" style="grid-column:1/-1"><input type="checkbox" name="includeContent" ${c.includeContent ? 'checked' : ''} ${dis}> Also send conversation text (prompts and responses). Off by default; redaction is applied; recorded in the audit log.</label>
      <details style="grid-column:1/-1"><summary class="muted">Advanced: TLS</summary>
        <label class="row"><input type="checkbox" name="tls13" ${c.tls13 ? 'checked' : ''} ${dis}> Require TLS 1.3 (otherwise TLS 1.2 or later)</label>
        <label class="field">Extra CA certificate (PEM) for a destination with a private certificate authority ${c.caCertSet ? '<span class="pill ok">saved</span>' : ''}<textarea name="caCert" placeholder="-----BEGIN CERTIFICATE-----" ${dis}></textarea></label>
        <p class="muted small">Certificates are always verified; there is no option to skip verification.</p></details>
    </form>
    ${admin ? `<p><button class="btn" type="button" data-act="test">Test</button> <button class="btn primary" type="button" data-act="save">Save</button>
      ${d.enabled && st.backlog ? '<button class="btn" type="button" data-act="retry">Send now</button> <button class="btn danger" type="button" data-act="skip">Skip waiting records</button>' : ''} <span class="msg muted"></span></p>` : ''}
    <div class="kv">
      <span class="muted">Waiting to be sent</span><span>${esc(Number(st.backlog || 0).toLocaleString())}</span>
      <span class="muted">Sent so far</span><span>${esc(Number(st.sentTotal || 0).toLocaleString())}</span>
      <span class="muted">Last delivery</span><span>${st.lastSuccessAt ? esc(when(st.lastSuccessAt)) : 'never'}</span>
      ${st.failingSince ? `<span class="muted">Failing since</span><span class="bad">${esc(when(st.failingSince))} (${esc(st.failures)} attempts; next try ${esc(when(st.nextAttemptAt))})</span>` : ''}
      ${st.lastError ? `<span class="muted">Last error</span><span class="${st.failingSince ? 'bad' : 'muted'}">${esc(when(st.lastErrorAt))}: ${esc(st.lastError)}</span>` : ''}
      ${st.lastTest ? `<span class="muted">Last test</span><span>${st.lastTest.ok ? pill(true, 'passed', '') : pill(false, '', 'failed')} ${esc(when(st.lastTest.at))} by ${esc(st.lastTest.by)}</span>` : ''}
    </div></div>`;
  if (!admin) return;
  const f = el.querySelector('form');
  const body = () => {
    const b = { enabled: f.enabled.checked, categories: [...f.querySelectorAll('[name=cat]:checked')].map((x) => x.value), minLevel: f.minLevel.value, includeContent: f.includeContent.checked, tls13: f.tls13.checked };
    for (const [k, , , kind] of FWD_FIELDS[d.id]) { const i = f.elements[k]; if (!i) continue; if (kind === 'secret' || kind === 'secretarea') { if (i.value) b[k] = i.value; } else b[k] = kind === 'number' ? Number(i.value) : i.value; }
    if (f.caCert.value.trim()) b.caCert = f.caCert.value.trim();
    if (f.startFrom) b.startFrom = f.startFrom.value;
    return b;
  };
  const act = (name, fn) => { const b = el.querySelector(`[data-act=${name}]`); if (b) b.addEventListener('click', (e) => busy(e.target, fn)); };
  act('test', async () => { try { const r = await api('POST', `/api/forwarding/${d.id}/test`, body()); say(el, r.message); } catch (err) { say(el, err.message, true); } });
  act('save', async () => {
    const b = body();
    if (b.includeContent && !c.includeContent) { if (!confirm(`Send conversation text (prompts and responses) to ${d.title}? Anyone with access there will be able to read it. Redaction set on this server is applied first. This choice is recorded in the audit log.`)) return; b.confirmContent = true; }
    try { const nv = await api('PUT', `/api/forwarding/${d.id}`, b); const root2 = root; await renderForwarding(root2); say(root2.querySelector('#fwd-detail'), 'Saved.'); void nv; } catch (err) { say(el, err.message, true); }
  });
  act('retry', async () => { try { const r = await api('POST', `/api/forwarding/${d.id}/retry`); await renderForwarding(root); say(root.querySelector('#fwd-detail'), r.error ? 'Still failing; see the last error.' : `Sent ${r.sent} records.`, !!r.error); } catch (err) { say(el, err.message, true); } });
  act('skip', async () => { if (!confirm(`Skip the ${st.backlog} records waiting for ${d.title}? They stay on this server but will not be sent there. This is recorded in the audit log.`)) return; try { await api('POST', `/api/forwarding/${d.id}/skip-backlog`); await renderForwarding(root); } catch (err) { say(el, err.message, true); } });
}

// ---- retention (local) ----
async function renderRetention() {
  const s = await api('GET', '/api/settings');
  $('#settings [name=retentionValue]').value = s.retentionValue || s.retentionDays; $('#settings [name=retentionUnit]').value = s.retentionUnit || 'days'; $('#settings [name=legalHold]').checked = !!s.legalHold;
}

// ---- users and roles ----
const ROLE_HELP = { admin: 'Admin: everything, including settings, users and API keys', auditor: 'Auditor: read everything, including conversation text, and export', security: 'Security: read events, logs and metadata; no conversation text' };
async function renderUsers(el) {
  const r = await api('GET', '/api/users');
  el.innerHTML = `<h3>Users and roles</h3>
    <p class="muted">Add the people who sign in to this console. They get a temporary password to change at first sign-in, or they sign in with single sign-on if it is set up.</p>
    <form class="filters" data-form="add"><input name="email" type="email" placeholder="Email" required><input name="name" placeholder="Name (optional)">
      <select name="role">${Object.keys(ROLE_HELP).map((k) => `<option value="${k}" ${k === 'auditor' ? 'selected' : ''}>${k}</option>`).join('')}</select>
      <label class="row"><input type="checkbox" name="sso"> signs in with single sign-on only</label><button class="btn primary" type="submit">Add user</button></form>
    <p class="muted small">${Object.values(ROLE_HELP).map(esc).join('<br>')}</p>
    <div class="notice-box hidden" data-shown></div><p><span class="msg muted"></span></p>
    <table><thead><tr><th>Email</th><th>Name</th><th>Role</th><th>Sign-in</th><th>Last sign-in</th><th>Status</th><th></th></tr></thead><tbody>${r.users.map((u) => `<tr data-email="${esc(u.email)}">
      <td>${esc(u.email)}</td><td>${esc(u.name || '')}</td>
      <td><select data-act="role">${Object.keys(ROLE_HELP).map((k) => `<option ${k === u.role ? 'selected' : ''}>${k}</option>`).join('')}</select></td>
      <td>${u.local ? 'password' : 'single sign-on'}</td><td>${esc(u.lastLoginAt ? when(u.lastLoginAt) : 'never')}</td>
      <td>${u.pending ? '<span class="pill warn">waiting for approval</span>' : u.disabled ? '<span class="pill bad">disabled</span>' : u.locked ? '<span class="pill warn">locked</span>' : u.mustChange ? '<span class="pill">temporary password</span>' : pill(true, 'active', '')}</td>
      <td>${u.local ? '<button class="btn small" data-act="reset">Reset password</button> ' : ''}<button class="btn small ${u.pending ? 'primary' : u.disabled ? '' : 'danger'}" data-act="toggle">${u.pending ? 'Approve' : u.disabled ? 'Enable' : 'Disable'}</button></td></tr>`).join('') || '<tr><td colspan="7" class="muted">No users yet.</td></tr>'}</tbody></table>`;
  const showTemp = (email, pw) => { const shown = el.querySelector('[data-shown]'); shown.classList.remove('hidden'); shown.innerHTML = `Temporary password for <b>${esc(email)}</b> (shown once; give it to them privately):<br><code class="big">${esc(pw)}</code>`; };
  el.querySelector('[data-form=add]').addEventListener('submit', async (e) => { e.preventDefault(); const f = e.target;
    try { const c = await api('POST', '/api/users', { email: f.email.value, name: f.name.value, role: f.role.value, sso: f.sso.checked }); await renderUsers(el); if (c.temporaryPassword) showTemp(c.user.email, c.temporaryPassword); else say(el, 'Added. They sign in with single sign-on.'); } catch (err) { say(el, err.message, true); } });
  el.querySelectorAll('tr[data-email]').forEach((tr) => { const email = tr.dataset.email; const path = '/api/users/' + encodeURIComponent(email);
    tr.querySelector('[data-act=role]').addEventListener('change', async (e) => { try { await api('PATCH', path, { role: e.target.value }); say(el, `${email} is now ${e.target.value}.`); } catch (err) { say(el, err.message, true); renderUsers(el); } });
    tr.querySelector('[data-act=toggle]').addEventListener('click', async (e) => { const dis = e.target.textContent === 'Disable'; if (e.target.textContent === 'Approve' && !confirm(`Approve ${email} with the role ${tr.querySelector('[data-act=role]').value}?`)) return; if (dis && !confirm(`Disable ${email}? They are signed out everywhere.`)) return; try { await api('PATCH', path, { disabled: dis }); await renderUsers(el); } catch (err) { say(el, err.message, true); } });
    const rs = tr.querySelector('[data-act=reset]'); if (rs) rs.addEventListener('click', async () => { if (!confirm(`Give ${email} a new temporary password?`)) return; try { const r2 = await api('POST', path + '/reset-password'); await renderUsers(el); showTemp(email, r2.temporaryPassword); } catch (err) { say(el, err.message, true); } });
  });
}

// ---- single sign-on ----
async function renderSso(el) {
  const v = await api('GET', '/api/sso'); const L = v.lockedByServer || {};
  const field = (name, label, value, ph = '', type = 'text') => `<label class="field">${esc(label)}${lockNote(L[name])}<input name="${name}" type="${type}" value="${esc(value || '')}" placeholder="${esc(ph)}" ${L[name] ? 'disabled' : ''} autocomplete="off"></label>`;
  el.innerHTML = `<h3>Single sign-on</h3>
    <p class="muted">Let people sign in with Google Workspace, Microsoft Entra ID, Okta or another OpenID Connect provider. In your provider, create a web app and use this redirect address:</p>
    <code class="big">${esc(v.redirectUri)}</code>
    <p>${v.enabled ? pill(true, 'On: ' + v.providerName, '') : pill(false, '', 'Off')}</p>
    <form class="form-grid">
      ${field('providerName', 'Button label', v.providerName, 'Google Workspace')}
      ${field('issuer', 'Issuer address', v.issuer, 'https://accounts.google.com')}
      ${field('clientId', 'Client ID', v.clientId)}
      <label class="field">Client secret${lockNote(L.clientSecret)}<input name="clientSecret" type="password" placeholder="${v.secretSet ? 'saved (leave empty to keep it)' : 'client secret'}" ${L.clientSecret ? 'disabled' : ''} autocomplete="new-password"></label>
      ${field('allowedDomains', 'Allowed email domains (comma separated)', (v.allowedDomains || []).join(', '), 'example.com')}
      <label class="field">Role for people from these domains<select name="domainRole">${[['approval', 'ask me to approve each new person (recommended)'], ['auditor', 'auditor'], ['security', 'security'], ['admin', 'admin']].map(([k, l]) => `<option value="${k}" ${k === v.domainRole ? 'selected' : ''}>${l}</option>`).join('')}</select></label>
    </form>
    <p class="muted small">People listed under Users and roles get the role set there. With approval, anyone else from an allowed domain appears under Users and roles as waiting for approval after their first sign-in; choose a role and press Approve. Everyone else is refused.</p>
    <p><button class="btn" data-act="test" type="button">Test provider</button> <button class="btn primary" data-act="save" type="button">Save</button> ${v.enabled ? '<button class="btn danger" data-act="off" type="button">Turn off</button>' : ''} <span class="msg muted"></span></p>`;
  const f = el.querySelector('form');
  const body = () => { const b = {}; for (const i of f.querySelectorAll('input,select')) if (!i.disabled && (i.value || i.name !== 'clientSecret')) b[i.name] = i.value; return b; };
  el.querySelector('[data-act=test]').addEventListener('click', (e) => busy(e.target, async () => { try { const r = await api('POST', '/api/sso/test', { issuer: f.issuer.value }); say(el, 'Provider found: ' + r.message); } catch (err) { say(el, err.message, true); } }));
  el.querySelector('[data-act=save]').addEventListener('click', (e) => busy(e.target, async () => { try { await api('PUT', '/api/sso', body()); await renderSso(el); say(el, 'Saved. The sign-in page now offers this provider.'); } catch (err) { say(el, err.message, true); } }));
  const off = el.querySelector('[data-act=off]'); if (off) off.addEventListener('click', (e) => { if (!confirm('Turn off single sign-on?')) return; busy(e.target, async () => { try { await api('PUT', '/api/sso', { clear: true }); await renderSso(el); } catch (err) { say(el, err.message, true); } }); });
}

// ---- backups: friendly schedule instead of cron ----
const PRESETS = [['daily', 'Every day'], ['12h', 'Every 12 hours'], ['6h', 'Every 6 hours'], ['weekly', 'Every Sunday']];
function scheduleToForm(cron) {
  const sel = $('#backup-preset'); const hr = $('#backup-hour');
  hr.innerHTML = Array.from({ length: 24 }, (_, h) => `<option value="${h}">${String(h).padStart(2, '0')}:15</option>`).join('');
  let preset = 'custom'; let hour = 3; const m = /^(\d+) (\S+) \* \* (\S+)$/.exec(cron.trim());
  if (m && m[3] === '*' && /^\d+$/.test(m[2])) { preset = 'daily'; hour = Number(m[2]); } else if (m && m[3] === '0' && /^\d+$/.test(m[2])) { preset = 'weekly'; hour = Number(m[2]); } else if (m && m[2] === '*/12') preset = '12h'; else if (m && m[2] === '*/6') preset = '6h';
  sel.innerHTML = PRESETS.map(([k, l]) => `<option value="${k}">${l}</option>`).join('') + (preset === 'custom' ? `<option value="custom" data-cron="${esc(cron)}">Custom schedule set by the administrator</option>` : '');
  sel.value = preset; hr.value = String(hour); const sync = () => $('#backup-time-l').classList.toggle('hidden', !['daily', 'weekly'].includes(sel.value)); sel.onchange = sync; sync();
}
function cronText(cron) {
  const m = /^(\d+) (\S+) \* \* (\S+)$/.exec(String(cron || '').trim()); if (!m) return 'custom schedule (' + cron + ')';
  const t = (h) => String(h).padStart(2, '0') + ':' + String(m[1]).padStart(2, '0') + ' UTC';
  if (m[2] === '*/12') return 'every 12 hours'; if (m[2] === '*/6') return 'every 6 hours';
  if (/^\d+$/.test(m[2])) return m[3] === '*' ? 'every day at ' + t(m[2]) : m[3] === '0' ? 'every Sunday at ' + t(m[2]) : 'custom schedule (' + cron + ')';
  return 'custom schedule (' + cron + ')';
}
function formToSchedule() {
  const p = $('#backup-preset').value; const h = $('#backup-hour').value;
  return { daily: `15 ${h} * * *`, weekly: `15 ${h} * * 0`, '12h': '15 */12 * * *', '6h': '15 */6 * * *' }[p] || $('#backup-preset').selectedOptions[0].dataset.cron;
}

// ---- overview: clear status for admins ----
async function systemStatus() {
  const st = await api('GET', '/api/setup'); const s = st.steps;
  const banner = $('#setup-banner');
  if (!st.completed) { banner.classList.remove('hidden'); banner.innerHTML = 'Setup is not finished. <button class="btn primary small" id="resume-setup">Continue setup</button>'; $('#resume-setup').onclick = () => { sessionStorage.removeItem('gtobs-setup-later'); openWizard(); }; } else banner.classList.add('hidden');
  let lake = null; try { lake = await api('GET', '/api/lake'); } catch (_) {}
  let dep = null; try { dep = await api('GET', '/api/deployment?lists=0'); } catch (_) {}
  const rows = [['Deployment country', !!(dep && dep.locked), dep && dep.locked ? `${dep.countryName}, ${dep.modeLabel}` : '', 'not locked yet', 'deployment'], ['Object storage', s.storage, 'connected', 'not set up', 'storage'], ['Streaming', s.streaming && !(lake && lake.lastError), lake && lake.lastError ? 'failing' : 'on', s.streaming ? 'failing' : 'off', 'streaming'],
    ['Encryption', s.encryption, 'on', 'off', 'encryption'], ['Backups', s.backups, 'scheduled', 'off', null], ['Single sign-on', s.sso, 'on', 'off', 'sso'], ['Desktop apps', s.apiKeys, 'API key issued', 'no API key yet', null]];
  $('#status').innerHTML = '<div class="kv">' + rows.map(([l, ok, y, n, sub]) => `<span class="muted">${esc(l)}</span><span>${pill(ok, y, n)} ${sub && !(sub === 'deployment' && ok) ? `<a href="#" data-goto="${sub}" class="small">${sub === 'deployment' ? 'set' : 'change'}</a>` : ''}</span>`).join('') + '</div>';
  $$('#status [data-goto]').forEach((a) => a.addEventListener('click', (e) => { e.preventDefault(); currentSub = a.dataset.goto; show('settings'); }));
}


// ---- Connect GT Edge Desktop (0.6.3): certificate fingerprint, encrypted signed config file, manual path ----
const fpGroup = (hex) => (hex ? hex.toUpperCase().match(/.{2}/g).join(':') : '');
function downloadText(name, text) { const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([text], { type: 'application/json' })); a.download = name; document.body.appendChild(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000); }
// 0.6.7.4 license period helpers (calendar dates, YYYY-MM-DD, in this browser's time zone)
function lpToday() { const d = new Date(); return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`; }
function lpAddDays(s, n) { return new Date(Date.parse(s + 'T00:00:00Z') + n * 86400e3).toISOString().slice(0, 10); }
function lpRule(p, long) {
  if (!p || !p.endDate) return '';
  const last = lpAddDays(p.endDate, p.graceDays || 0);
  if (!p.hardStop) return long ? 'No hard stop: the Desktop keeps working after the end date.' : 'keeps working';
  return long ? `Hard stop: after ${last}${p.graceDays ? ' (end date + 30 day grace period)' : ''} the Desktop does a final log push and stops working, using its own clock when it is offline.` : `hard stop after ${last}${p.graceDays ? ' (30 day grace)' : ''}`;
}
async function renderDesktopConnect(el, { inWizard = false } = {}) {
  const d = await api('GET', '/api/desktop-configs');
  if (!profList.length) { try { profList = (await api('GET', '/api/profiles')).profiles.filter((p) => !p.archived_at); } catch (_) {} }
  const t = d.tls;
  const cert = t ? `<div class="kv"><span class="muted">Certificate SHA-256</span><code>${esc(fpGroup(t.sha256))}</code><span class="muted">Subject</span><span>${esc(t.subject)}</span><span class="muted">Valid until</span><span>${esc(when(t.expires))}</span></div>
      <p><button class="btn small" type="button" data-act="copyfp">Copy fingerprint</button> <span class="muted small">Desktop shows the same value when it connects. They must match.</span></p>`
    : '<p class="muted">This server uses a publicly trusted certificate (Cloudflare), so Desktop needs no fingerprint.</p>';
  const states = { waiting: 'waiting', used: 'connected', expired: 'expired', revoked: 'revoked' };
  el.innerHTML = `<h3>${inWizard ? 'Connect GT Edge Desktop' : 'Connect a GT Edge Desktop app'}</h3>
    <p><b>Recommended: a config file.</b> Desktop imports it and is fully set up in one click: address, certificate, approval for US Business, what to send and its own API key. The file is encrypted with a passphrase and signed by this server, and it holds no API key, only a one-time code that expires.</p>
    <form class="form-grid" data-form="cfg">
      <label class="field">Who or which computer is it for<input name="label" required placeholder="Tom's MacBook"></label>
      <label class="field">Passphrase (leave empty to generate a strong one)<input name="passphrase" type="password" autocomplete="new-password" minlength="12" placeholder="at least 12 characters"></label>
      <label class="field">Endpoint profile<select name="profileId">${profOpts('')}</select></label>
      <label class="field">Start date<input name="startDate" type="date" required value="${esc(lpToday())}"></label>
      <label class="field">End date<input name="endDate" type="date" required value="${esc(lpAddDays(lpToday(), 365))}"></label>
      <div class="field" role="group" aria-label="End of the license period">End of the license period<span class="checks"><label class="check"><input type="checkbox" name="hardStop"> Enforce hard stop</label><label class="check"><input type="checkbox" name="grace"> Give a 30 day grace period</label></span>
        <span class="muted small" data-lp-hint></span></div>
      <div class="field" role="group" aria-label="What to send">What to send<span class="checks"><label class="check"><input type="checkbox" name="conversations" checked> conversations</label><label class="check"><input type="checkbox" name="systemEvents" checked> system events</label><label class="check"><input type="checkbox" name="accessLogs" checked> access logs</label><label class="check"><input type="checkbox" name="modelChanges" checked> model changes</label></span></div>
      <div class="field" role="group" aria-label="Require sending"><span class="checks"><label class="check"><input type="checkbox" name="requireSend"> Require conversations be sent (locks the send settings in Desktop)</label></span></div>
    </form>
    <p><button class="btn primary" type="button" data-act="mkcfg">Create Desktop config</button> <span class="msg muted"></span></p>
    <div class="notice-box hidden" data-cfg-shown></div>
    ${d.configs.length ? `<table><thead><tr><th>For</th><th>Created</th><th>Start date</th><th>End date</th><th>At the end</th><th>Status</th><th></th></tr></thead><tbody>${d.configs.slice(0, 20).map((c) => `<tr><td>${esc(c.label)}</td><td>${esc(when(c.created_at))}</td><td>${esc((c.period || {}).startDate || '')}</td><td>${esc((c.period || {}).endDate || '')}</td><td>${esc(lpRule(c.period))}</td><td>${c.state === 'used' ? pill(true, 'connected', '') : `<span class="pill ${c.state === 'waiting' ? '' : 'bad'}">${esc(states[c.state])}</span>`}</td><td>${c.state !== 'revoked' && c.state !== 'expired' ? `<button class="btn small" data-period="${esc(c.id)}">Change dates</button> ` : ''}${c.state === 'waiting' ? `<button class="btn small danger" data-revoke="${esc(c.id)}">Revoke</button>` : ''}</td></tr>`).join('')}</tbody></table>
    <dialog class="lp-dialog" aria-labelledby="lp-dlg-title"><form method="dialog">
      <h3 id="lp-dlg-title">License period for <span data-k="lpfor"></span></h3>
      <label class="field">Start date<input name="startDate" type="date" required></label>
      <label class="field">End date<input name="endDate" type="date" required></label>
      <span class="checks"><label class="check"><input type="checkbox" name="hardStop"> Enforce hard stop</label><label class="check"><input type="checkbox" name="grace"> Give a 30 day grace period</label></span>
      <p class="muted small">A connected Desktop gets the new dates on its next log push or profile sync.</p>
      <p class="err" data-k="lperr"></p>
      <div class="row-end"><button class="btn" value="cancel" type="submit">Cancel</button> <button class="btn primary" type="button" data-act="lpsave">Save</button></div>
    </form></dialog>` : ''}
    <h4>Server certificate</h4>${cert}
    <details${inWizard ? '' : ''}><summary>Or connect by hand</summary>
      <p class="muted">In GT Edge Desktop, open Observability, Endpoint Manager and paste the address, an API key and (for this server's own certificate) the fingerprint above.</p>
      <code class="big">${esc(d.ingestUrl)}</code>
      <form class="filters" data-form="key" style="margin-top:10px"><input name="name" placeholder="Who or which computer is this key for?" required><button class="btn" type="submit">Create API key</button></form><div data-key></div>
    </details>`;
  const rqc = el.querySelector('[data-form=cfg] [name=requireSend]'); if (rqc) { const sync = () => { const c = el.querySelector('[data-form=cfg] [name=conversations]'); if (rqc.checked) c.checked = true; c.disabled = rqc.checked; }; rqc.addEventListener('change', sync); }
  const cp = el.querySelector('[data-act=copyfp]'); if (cp) cp.addEventListener('click', () => navigator.clipboard.writeText(t.sha256));
  const f = el.querySelector('[data-form=cfg]');
  el.querySelector('[data-act=mkcfg]').addEventListener('click', (e) => busy(e.target, async () => {
    if (!f.label.value.trim()) { say(el, 'Enter who or which computer the config is for.', true); return; }
    try {
      if (!f.endDate.value) { say(el, 'Choose the end date of the license period.', true); return; }
      if (f.startDate.value && f.endDate.value < f.startDate.value) { say(el, 'The end date must be on or after the start date.', true); return; }
      const r = await api('POST', '/api/desktop-configs', { label: f.label.value, passphrase: f.passphrase.value || undefined, startDate: f.startDate.value || undefined, endDate: f.endDate.value, hardStop: f.hardStop.checked, grace: f.grace.checked, profileId: f.profileId.value || undefined, requireSend: f.requireSend.checked, telemetry: { conversations: f.conversations.checked, systemEvents: f.systemEvents.checked, accessLogs: f.accessLogs.checked, modelChanges: f.modelChanges.checked } });
      downloadText(r.fileName, r.file);
      const box = el.querySelector('[data-cfg-shown]'); box.classList.remove('hidden');
      box.innerHTML = `<p><b>${esc(r.fileName)}</b> was downloaded. Send it to the person, then tell them the passphrase separately (by phone or in person, not in the same email).</p>
        ${r.passphrase ? `<p>Passphrase (shown once):</p><code class="big">${esc(r.passphrase)}</code> <button class="btn small" type="button" data-act="copypw">Copy passphrase</button>` : '<p>Passphrase: the one you typed.</p>'}
        <p class="muted small">In Desktop: Observability, Endpoint Manager, Import config. It works once, until the end date. License period ${esc(r.period.startDate)} to ${esc(r.period.endDate)}: ${esc(lpRule(r.period))}. Signed by key ${esc(r.signerKeyId.slice(0, 16))}.</p>
        <p><button class="btn small" type="button" data-act="again">Download again</button></p>`;
      const pw = box.querySelector('[data-act=copypw]'); if (pw) pw.addEventListener('click', () => navigator.clipboard.writeText(r.passphrase));
      box.querySelector('[data-act=again]').addEventListener('click', () => downloadText(r.fileName, r.file));
      f.passphrase.value = ''; say(el, 'Config created.');
    } catch (err) { say(el, err.message, true); }
  }));
  // 0.6.7.4: license period hint and the Change dates dialog
  const hint = () => { const h = el.querySelector('[data-lp-hint]'); if (h) h.textContent = f.endDate.value ? lpRule({ endDate: f.endDate.value, hardStop: f.hardStop.checked, graceDays: f.grace.checked ? 30 : 0 }, true) : ''; };
  for (const n of ['endDate', 'hardStop', 'grace']) f[n].addEventListener('change', hint); hint();
  const lpd = el.querySelector('.lp-dialog');
  if (lpd) {
    let cur = null; const lf = lpd.querySelector('form');
    el.querySelectorAll('[data-period]').forEach((b) => b.addEventListener('click', () => { cur = d.configs.find((c) => c.id === b.dataset.period); const p = cur.period || {};
      lpd.querySelector('[data-k=lpfor]').textContent = cur.label; lf.startDate.value = p.startDate || lpToday(); lf.endDate.value = p.endDate || lpToday(); lf.hardStop.checked = !!p.hardStop; lf.grace.checked = (p.graceDays || 0) > 0; lpd.querySelector('[data-k=lperr]').textContent = ''; lpd.showModal(); }));
    lpd.querySelector('[data-act=lpsave]').addEventListener('click', (e) => busy(e.target, async () => {
      try { await api('PUT', `/api/desktop-configs/${cur.id}/period`, { startDate: lf.startDate.value, endDate: lf.endDate.value, hardStop: lf.hardStop.checked, grace: lf.grace.checked }); lpd.close(); await renderDesktopConnect(el, { inWizard }); }
      catch (err) { lpd.querySelector('[data-k=lperr]').textContent = err.message; }
    }));
  }
  el.querySelectorAll('[data-revoke]').forEach((b) => b.addEventListener('click', async () => { if (!confirm('Revoke this config? It can no longer be used.')) return; try { await api('POST', `/api/desktop-configs/${b.dataset.revoke}/revoke`); await renderDesktopConnect(el, { inWizard }); } catch (err) { alert(err.message); } }));
  el.querySelector('[data-form=key]').addEventListener('submit', async (e) => { e.preventDefault(); try { const k = await api('POST', '/api/keys', { name: e.target.name.value }); el.querySelector('[data-key]').innerHTML = `<p>API key (shown once):</p><code class="big">${esc(k.key)}</code>`; } catch (err) { el.querySelector('[data-key]').innerHTML = `<p class="bad">${esc(err.message)}</p>`; } });
}

// ---- Deployment country (0.6.4): where the server is located, and the country and data mode it is locked to, forever ----
async function renderDeployment(el, { inWizard } = {}) {
  const d = await api('GET', '/api/deployment');
  const modeOf = (id) => d.modes.find((m) => m.id === id) || { label: id, dataLabel: '' };
  if (d.locked) {
    el.innerHTML = `<h3>Deployment country</h3>
      <div class="kv">
        <span class="muted">Locked to</span><span><b>${esc(d.countryName)}</b> <span class="pill ok">${esc(d.modeLabel)}</span></span>
        <span class="muted">Data mode</span><span>${esc(modeOf(d.mode).dataLabel)}</span>
        <span class="muted">Host</span><span>${d.host && d.host.matches && d.host.signed ? '<span class="pill ok">Bound to this host</span>' : '<span class="pill bad">Does not match this host</span>'} <span class="muted small">host ID from ${esc(d.hostIdSource || '')}</span></span>
        <span class="muted">Locked</span><span>${esc(when(d.lockedAt))} by ${esc(d.lockedBy || '')}</span>
        <span class="muted">Server ID</span><span><code>${esc(d.serverId || '')}</code></span>
      </div>
      <p class="muted">This setting is permanent. It cannot be changed in the console, the API or the database, and there is no reset. To run in another country, install a new GT Edge Endpoint Manager with a fresh database.</p>
      <p class="muted small">Backups from this server carry a signed watermark and restore only into a server locked to ${esc(d.countryName)}. GT Edge Desktop config files carry this country and data mode.</p>`;
    return;
  }
  if (me.role !== 'admin') { el.innerHTML = '<h3>Deployment country</h3><p class="muted">Not set yet. An admin sets the country where this server is deployed.</p>'; return; }
  const sg = d.suggestion || {};
  let chosen = sg.country && d.countries.some((c) => c.code === sg.country) ? sg.country : '';
  const opts = (sel) => '<option value="">Choose a country…</option>' + d.countries.map((c) => `<option value="${c.code}" ${c.code === sel ? 'selected' : ''}>${esc(c.name)}</option>`).join('');
  const sgText = sg.country
    ? `Suggested from the server's public IP address <code>${esc(sg.ip || '')}</code>: <b>${esc(sg.countryName || sg.country)}</b> <span class="muted small">(${esc(sg.countrySource || '')}; address from ${esc(sg.ipSource || '')})</span>`
    : `<span class="muted">${esc(sg.note || 'No suggestion. Please pick the country.')}</span>`;
  el.innerHTML = `<h3>Deployment country</h3>
    <p class="muted">Tell GT Edge Endpoint Manager where it is deployed. It is then locked to that country and its GT Edge Desktop data mode, and bound to this host. Desktop config files and backups carry the lock.</p>
    <div class="dep-step" data-step="1">
      <h4>1. Server is located in</h4>
      <p>${sgText}</p>
      <div class="filters"><select name="country" aria-label="Server is located in">${opts(chosen)}</select>
        <button class="btn" type="button" data-act="lookup">Look up again</button>
        <button class="btn primary" type="button" data-act="confirm-loc">Confirm location</button></div>
      <p class="muted small">${esc(sg.credit || '')}${sg.online ? '. The public address was found with one request to Cloudflare (1.1.1.1); turn this off with OBS_GEOIP_ONLINE=off.' : ''}</p>
    </div>
    <div class="dep-step hidden" data-step="2">
      <h4>2. Lock to</h4>
      <div class="kv"><span class="muted">Country</span><span><b data-k="cname"></b> <a href="#" data-act="change-loc" class="small">change</a></span>
        <span class="muted">Data mode</span><span><select name="mode" aria-label="Data mode"></select></span>
        <span class="muted"></span><span class="muted small" data-k="mdesc"></span></div>
      <div class="notice-box"><b>This can never be changed.</b> Once locked, the country and data mode are fixed and the server is bound to this host. There is no reset, not even for the super admin, and the database refuses any change. Moving to another country or host means installing a new server with a fresh database.</div>
      <button class="btn primary" type="button" data-act="lock">Lock permanently…</button>
    </div>
    <dialog class="dep-dialog" aria-labelledby="dep-dlg-title">
      <form method="dialog">
        <h3 id="dep-dlg-title">Lock this server forever?</h3>
        <p>GT Edge Endpoint Manager will be locked to <b data-k="dname"></b> (<span data-k="dmode"></span>) and bound to this host. This can never be undone.</p>
        <label class="field"><span>Type <b data-k="dname2"></b> to confirm</span><input name="confirm" autocomplete="off" spellcheck="false"></label>
        <p class="err" data-k="derr"></p>
        <div class="row-end"><button class="btn" value="cancel" type="submit">Cancel</button> <button class="btn primary danger-fill" type="button" data-act="lock-final" disabled>Lock forever</button></div>
      </form>
    </dialog>
    <p class="msg muted"></p>`;
  const sel = el.querySelector('[name=country]'); const s1 = el.querySelector('[data-step="1"]'); const s2 = el.querySelector('[data-step="2"]');
  const msel = el.querySelector('[name=mode]'); const dlg = el.querySelector('dialog'); const inp = dlg.querySelector('[name=confirm]'); const fin = dlg.querySelector('[data-act=lock-final]');
  const cur = () => d.countries.find((c) => c.code === sel.value);
  const showMode = () => { el.querySelector('[data-k=mdesc]').textContent = modeOf(msel.value).dataLabel; };
  el.querySelector('[data-act=lookup]').addEventListener('click', (e) => busy(e.target, async () => { try { await api('POST', '/api/deployment/suggest'); await renderDeployment(el, { inWizard }); } catch (err) { say(el, err.message, true); } }));
  el.querySelector('[data-act=confirm-loc]').addEventListener('click', () => {
    const c = cur(); if (!c) return say(el, 'Choose the country where this server is located.', true);
    say(el, ''); el.querySelector('[data-k=cname]').textContent = c.name;
    msel.innerHTML = c.allowed.map((id) => `<option value="${id}" ${id === c.mode ? 'selected' : ''}>${esc(modeOf(id).label)}${id === c.mode ? ' (matches ' + esc(c.name) + ')' : ''}</option>`).join('');
    showMode(); s1.classList.add('hidden'); s2.classList.remove('hidden');
  });
  msel.addEventListener('change', showMode);
  el.querySelector('[data-act=change-loc]').addEventListener('click', (e) => { e.preventDefault(); s2.classList.add('hidden'); s1.classList.remove('hidden'); });
  el.querySelector('[data-act=lock]').addEventListener('click', () => {
    const c = cur(); for (const k of ['dname', 'dname2']) dlg.querySelector(`[data-k=${k}]`).textContent = c.name;
    dlg.querySelector('[data-k=dmode]').textContent = modeOf(msel.value).label; dlg.querySelector('[data-k=derr]').textContent = ''; inp.value = ''; fin.disabled = true; dlg.showModal(); inp.focus();
  });
  inp.addEventListener('input', () => { fin.disabled = inp.value.trim().toLowerCase() !== (cur() || {}).name.toLowerCase(); });
  fin.addEventListener('click', () => busy(fin, async () => {
    try { await api('POST', '/api/deployment/lock', { country: sel.value, mode: msel.value, confirm: inp.value }); dlg.close(); await renderDeployment(el, { inWizard }); }
    catch (err) { dlg.querySelector('[data-k=derr]').textContent = err.message; }
  }));
}

// ---- first-run setup wizard ----
const WIZ = [
  { id: 'welcome', title: 'Welcome', render: async (el) => { const st = await api('GET', '/api/setup'); el.innerHTML = `<h3>Welcome${me && me.name ? ', ' + esc(me.name) : ''}</h3><p>Three steps get you going:</p>
      <ol><li><b>Deployment country</b>: confirm where this server is located and lock it to that country. This is permanent.</li><li><b>People</b>: add the colleagues who will manage or review this server.</li><li><b>Connect Desktop</b>: create a config file that sets up a GT Edge Desktop app in one click.</li></ol>
      <p class="muted">The other steps (storage, streaming, encryption, backups, Google or other single sign-on) are optional and can be done later under Settings. Press Next, or Finish setup at any time.</p>
      <div class="kv"><span class="muted">Server master key</span><span>${st.masterKey ? pill(true, 'Ready (' + st.masterKey + ')', '') : pill(false, '', 'Missing: re-run the installer')}</span><span class="muted">Version</span><span>${esc(serverVersion || '')}</span></div>`; } },
  { id: 'deployment', title: 'Deployment country', render: (el) => renderDeployment(el, { inWizard: true }) },
  { id: 'people', title: 'People', render: async (el) => { const st = await api('GET', '/api/setup'); const viaToken = me && me.method !== 'password' && me.method !== 'oidc';
      el.innerHTML = viaToken && !st.steps.account
        ? `<h3>Your admin account</h3><p class="muted">You signed in with the setup token. Create your own admin account first so that sign-ins are personal and audited by name (or run <code>sudo ./install.sh --reset-admin</code> on the server).</p><div id="wiz-users"></div>`
        : `<h3>People who use this server</h3><p class="muted">You are signed in as <b>${esc((me && me.subject) || '')}</b>. Add colleagues here: <b>admin</b> manages the server and users, <b>auditor</b> searches, exports and reads conversations, <b>security</b> sees events and access logs without conversation text. Each gets a temporary password shown once, or signs in with single sign-on. You can skip this and add people later under Settings, Users.</p><div id="wiz-users"></div>`;
      await renderUsers(el.querySelector('#wiz-users')); const role = el.querySelector('[name=role]'); if (role && viaToken && !st.steps.account) role.value = 'admin'; } },
  { id: 'connect', title: 'Connect Desktop', render: (el) => renderDesktopConnect(el, { inWizard: true }) },
  { id: 'storage', title: 'Storage (optional)', render: (el) => renderStorage(el, { inWizard: true }) },
  { id: 'streaming', title: 'Streaming and retention', render: async (el) => { el.innerHTML = '<div id="w-s"></div><hr><div id="w-r"></div>'; await renderStreaming(el.querySelector('#w-s'), { inWizard: true });
      const s = await api('GET', '/api/settings'); const r = el.querySelector('#w-r');
      r.innerHTML = `<h3>How long to keep records on this server</h3><form class="filters"><input name="v" type="number" min="1" max="3650" value="${esc(s.retentionValue || s.retentionDays)}" style="width:90px"><select name="u">${['days', 'weeks', 'months'].map((u) => `<option ${u === (s.retentionUnit || 'days') ? 'selected' : ''}>${u}</option>`).join('')}</select><button class="btn" type="submit">Save</button> <span class="msg muted"></span></form><p class="muted small">With streaming on, older records move to your bucket and stay searchable here.</p>`;
      r.querySelector('form').addEventListener('submit', async (e) => { e.preventDefault(); try { await api('PUT', '/api/settings', { retentionValue: Number(e.target.v.value), retentionUnit: e.target.u.value }); say(r, 'Saved.'); } catch (err) { say(r, err.message, true); } }); } },
  { id: 'encryption', title: 'Encryption', render: (el) => renderEncryption(el) },
  { id: 'backups', title: 'Backups', render: async (el) => { const b = await api('GET', '/api/backups'); const s = b.settings || {};
      el.innerHTML = `<h3>Backups</h3><p class="muted">A full encrypted copy of the database in your bucket, for disaster recovery.</p>${b.configured === false ? '<p class="bad">Set up object storage first.</p>' : ''}
      <form class="filters"><label class="row"><input type="checkbox" name="enabled" ${s.enabled ? 'checked' : ''}> Back up ${esc(cronText(s.schedule || '15 3 * * *'))} and keep ${esc(s.retentionDays || 30)} days</label><span class="muted small">(change the schedule later under Backups)</span><button class="btn primary" type="submit">Save</button> <button class="btn" type="button" data-act="run">Back up now</button> <span class="msg muted"></span></form>`;
      const f = el.querySelector('form');
      f.addEventListener('submit', async (e) => { e.preventDefault(); try { await api('PUT', '/api/backups/settings', { enabled: f.enabled.checked, schedule: s.schedule || '15 3 * * *', retentionDays: s.retentionDays || 30, minKeep: s.minKeep || 7 }); say(el, 'Saved.'); } catch (err) { say(el, err.message, true); } });
      el.querySelector('[data-act=run]').addEventListener('click', (e) => busy(e.target, async () => { try { const r = await api('POST', '/api/backups/run'); say(el, `Backup done (${bytes(r.size)}).`); } catch (err) { say(el, err.message, true); } })); } },
  { id: 'sso', title: 'Single sign-on (optional)', render: (el) => renderSso(el) },
  { id: 'finish', title: 'Finish', render: async (el) => { const st = await api('GET', '/api/setup'); const s = st.steps;
      el.innerHTML = `<h3>Review</h3><div class="kv">${[['Deployment country locked', s.deployment], ['Admin account', s.account], ['Desktop connected', s.apiKeys], ['Object storage', s.storage], ['Streaming', s.streaming], ['Encryption', s.encryption], ['Backups', s.backups], ['Single sign-on (optional)', s.sso]].map(([l, ok]) => `<span class="muted">${l}</span><span>${pill(ok, 'done', 'not yet')}</span>`).join('')}</div>
      <p class="muted">You can finish now and complete the rest later under Settings.</p>`; } },
];
let wizStep = 0; let serverVersion = '';
function openWizard() { $('#setup-wizard').classList.remove('hidden'); wizGo(0); fetch('/auth/config').then((r) => r.json()).then((c) => { serverVersion = c.version || ''; }).catch(() => {}); }
async function wizGo(i) {
  wizStep = Math.max(0, Math.min(WIZ.length - 1, i));
  $('#wiz-steps').innerHTML = WIZ.map((w, n) => `<li class="${n === wizStep ? 'on' : n < wizStep ? 'done' : ''}" data-n="${n}">${esc(w.title)}</li>`).join('');
  $$('#wiz-steps li').forEach((li) => li.addEventListener('click', () => wizGo(Number(li.dataset.n))));
  const body = $('#wiz-body'); body.innerHTML = '<p class="muted">Loading…</p>';
  try { await WIZ[wizStep].render(body); } catch (err) { body.innerHTML = `<p class="bad">${esc(err.message)}</p>`; }
  $('#wiz-back').disabled = wizStep === 0; $('#wiz-skip').classList.toggle('hidden', wizStep === 0 || wizStep === WIZ.length - 1);
  $('#wiz-next').textContent = wizStep === WIZ.length - 1 ? 'Finish setup' : 'Next';
}
$('#wiz-back').addEventListener('click', () => wizGo(wizStep - 1));
$('#wiz-skip').addEventListener('click', () => wizGo(wizStep + 1));
$('#wiz-next').addEventListener('click', async () => {
  if (wizStep < WIZ.length - 1) return wizGo(wizStep + 1);
  try { await api('POST', '/api/setup/complete'); $('#setup-wizard').classList.add('hidden'); show('overview'); } catch (err) { alert(err.message); }
});
$('#wiz-close').addEventListener('click', () => { sessionStorage.setItem('gtobs-setup-later', '1'); $('#setup-wizard').classList.add('hidden'); show('overview'); });
async function renderSetupGuide(el) {
  el.innerHTML = '<h3>Setup guide</h3><p class="muted">Open the guided setup again to review every step.</p><button class="btn primary" type="button">Open setup guide</button>';
  el.querySelector('button').addEventListener('click', () => { sessionStorage.removeItem('gtobs-setup-later'); openWizard(); });
}

boot().catch((e) => { document.body.textContent = 'Could not load: ' + e.message; });
