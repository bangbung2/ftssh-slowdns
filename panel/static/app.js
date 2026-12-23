'use strict';
const $ = id => document.getElementById(id);
let me = null;
let qtypes = [];
let settings = null;

function esc(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g,
    c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
}
function showErr(msg) {
  const e = $('err');
  if (!msg) { e.classList.add('hidden'); return; }
  e.textContent = msg; e.classList.remove('hidden');
}
async function api(path, opts) {
  opts = opts || {};
  const headers = Object.assign({}, opts.headers || {});
  if (opts.method && opts.method !== 'GET') headers['X-Requested-With'] = 'ftssh';
  let body;
  if (opts.body !== undefined) {
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify(opts.body);
  }
  const r = await fetch('api/' + path, {method: opts.method || 'GET', headers, body, credentials: 'same-origin'});
  let data = null;
  try { data = await r.json(); } catch (e) { /* kosong */ }
  if (!r.ok) {
    const m = (data && data.error) || ('HTTP ' + r.status);
    const err = new Error(m); err.status = r.status; throw err;
  }
  return data;
}
function fmtDate(ts) {
  if (!ts) return 'selamanya';
  return new Date(ts * 1000).toLocaleString('id-ID');
}
function setAppVisible(v) {
  $('loginView').classList.toggle('hidden', v);
  $('appView').classList.toggle('hidden', !v);
  $('sessionBox').classList.toggle('hidden', !v);
}

// ------------------------------------------------------------- login
$('loginForm').addEventListener('submit', async ev => {
  ev.preventDefault();
  $('loginErr').classList.add('hidden');
  try {
    await api('login', {method: 'POST', body: {username: $('loginUser').value.trim(), password: $('loginPass').value}});
    await boot();
  } catch (e) {
    $('loginErr').textContent = e.message;
    $('loginErr').classList.remove('hidden');
  }
});
$('logoutBtn').addEventListener('click', async () => {
  try { await api('logout', {method: 'POST', body: {}}); } catch (e) { /* abaikan */ }
  me = null; setAppVisible(false);
});

// ------------------------------------------------------------- tabs
document.querySelectorAll('#tabs .tab').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('#tabs .tab').forEach(b => b.classList.toggle('active', b === btn));
    document.querySelectorAll('.tabpage').forEach(p => p.classList.toggle('hidden', p.id !== 'tab-' + btn.dataset.tab));
    const t = btn.dataset.tab;
    if (t === 'dash') loadDash().catch(e => showErr(e.message));
    if (t === 'users') loadUsers().catch(e => showErr(e.message));
    if (t === 'admins') loadAdmins().catch(e => showErr(e.message));
    if (t === 'audit') loadAudit().catch(e => showErr(e.message));
  });
});

// ------------------------------------------------------------- boot
async function boot() {
  showErr('');
  me = await api('me');
  settings = me.settings;
  $('who').textContent = me.username + ' (' + me.role + ')';
  $('subtitle').textContent = settings.domain + ' · SSH :22 · default ' + settings.default_qtype;
  document.querySelectorAll('.admin-only').forEach(el =>
    el.classList.toggle('hidden', me.role !== 'admin'));
  $('nuOwnerWrap').classList.toggle('hidden', me.role !== 'admin');
  setAppVisible(true);
  qtypes = await api('qtypes');
  buildQtypeUI();
  await Promise.all([loadDash(), loadUsers(), me.role === 'admin' ? loadAdmins() : Promise.resolve()]);
}

// ------------------------------------------------------------- dashboard
async function loadDash() {
  const o = await api('overview');
  settings = o.settings;
  const svc = o.services || {};
  const card = (k, v) => '<div class="stat"><div class="k">' + esc(k) + '</div><div class="v">' + esc(v) + '</div></div>';
  $('dashGrid').innerHTML =
    card('Domain', settings.domain) +
    card('Domain NS', settings.ns_domain) +
    card('SSH target', '127.0.0.1:' + settings.ssh_port) +
    card('Default QType', settings.default_qtype) +
    card('Mode server', settings.mode || 'ssh') +
    card('Token tunnel', settings.tunnel_token ? 'terpasang' : 'kosong') +
    card('QType diizinkan', settings.allowed_qtypes.length + ' dari ' + qtypes.length) +
    card('Akun SSH aktif', o.users_active + ' / ' + o.users_total) +
    card('ftssh-server', svc['ftssh-server'] || '-') +
    card('ssh (port 22)', svc['ssh'] || '-');
  $('tunnelInfo').textContent = o.tunnel && Object.keys(o.tunnel).length
    ? JSON.stringify(o.tunnel, null, 2)
    : '(belum ada statistik tunnel; ftssh-server belum menulis status)';
}

// ------------------------------------------------------------- users
async function loadUsers() {
  const users = await api('users');
  if (!users.length) { $('usersList').innerHTML = '<p>Belum ada akun SSH.</p>'; return; }
  let h = '<table><tr><th>Username</th><th>Status</th><th>Berakhir</th><th>Pemilik</th><th>Catatan</th><th>Aksi</th></tr>';
  for (const u of users) {
    const badge = u.status === 'active' ? '<span class="badge">aktif</span>'
      : '<span class="badge bad">' + esc(u.status) + '</span>';
    h += '<tr><td><b>' + esc(u.username) + '</b></td><td>' + badge + '</td><td>' + esc(fmtDate(u.expires)) + '</td><td>' +
      esc(u.owner) + '</td><td>' + esc(u.note || '-') + '</td><td><div class="actions">' +
      '<button class="btn small" data-act="config" data-user="' + esc(u.username) + '">Salin config</button>' +
      (u.blocked
        ? '<button class="btn small" data-act="unblock" data-user="' + esc(u.username) + '">Buka blokir</button>'
        : '<button class="btn small" data-act="block" data-user="' + esc(u.username) + '">Blokir</button>') +
      '<button class="btn small" data-act="renew" data-user="' + esc(u.username) + '">+30 hari</button>' +
      '<button class="btn small" data-act="rotate" data-user="' + esc(u.username) + '">Password baru</button>' +
      '<button class="btn small danger" data-act="delete" data-user="' + esc(u.username) + '">Hapus</button>' +
      '</div></td></tr>';
  }
  $('usersList').innerHTML = h + '</table>';
  $('usersList').querySelectorAll('button[data-act]').forEach(b =>
    b.addEventListener('click', () => userAction(b.dataset.act, b.dataset.user)));
}
async function copyText(t) {
  try { await navigator.clipboard.writeText(t); return true; }
  catch (e) {
    const ta = document.createElement('textarea');
    ta.value = t; document.body.appendChild(ta); ta.select();
    document.execCommand('copy'); ta.remove(); return true;
  }
}
async function userAction(act, username) {
  showErr('');
  try {
    if (act === 'config') {
      const u = await api('users/' + encodeURIComponent(username));
      await copyText(u.config_text || '');
      showErr(''); alert('Konfigurasi ' + username + ' tersalin.');
    } else if (act === 'block' || act === 'unblock') {
      await api('users/' + encodeURIComponent(username) + '/' + act, {method: 'POST', body: {}});
    } else if (act === 'renew') {
      await api('users/' + encodeURIComponent(username) + '/renew', {method: 'POST', body: {days: 30}});
    } else if (act === 'rotate') {
      if (!confirm('Buat password SSH baru untuk ' + username + '?')) return;
      const u = await api('users/' + encodeURIComponent(username) + '/rotate', {method: 'POST', body: {}});
      alert('Password baru ' + username + ':\n' + u.ssh_password);
    } else if (act === 'delete') {
      if (!confirm('Hapus akun SSH ' + username + ' beserta user Linux-nya?')) return;
      await api('users/' + encodeURIComponent(username), {method: 'DELETE'});
    }
    await loadUsers(); await loadDash();
  } catch (e) { showErr(e.message); }
}
$('createUserForm').addEventListener('submit', async ev => {
  ev.preventDefault(); showErr('');
  try {
    const body = {username: $('nuName').value.trim(), password: $('nuPass').value || '',
                  days: parseInt($('nuDays').value || '30', 10), note: $('nuNote').value.trim()};
    if (me.role === 'admin' && $('nuOwner').value) body.owner = $('nuOwner').value;
    const u = await api('users', {method: 'POST', body});
    ev.target.reset(); $('nuDays').value = '30';
    alert('Akun SSH dibuat.\nUsername: ' + u.username + '\nPassword: ' + u.ssh_password);
    await loadUsers(); await loadDash();
  } catch (e) { showErr(e.message); }
});

// ------------------------------------------------------------- qtype
const TIERS = [
  ['recommended', 'Direkomendasikan (encoder spesifik, paling didukung resolver)'],
  ['specific', 'Spesifik (wire format tipe aslinya)'],
  ['raw', 'Raw / eksperimental (RDATA = frame; perlu resolver langsung ke server)'],
  ['special', 'Khusus (AXFR/IXFR/ANY/dll — dibalas frame generik)'],
];
function buildQtypeUI() {
  const def = $('defaultQtype');
  def.innerHTML = qtypes.map(q =>
    '<option value="' + esc(q.name) + '">' + esc(q.name) + ' (' + q.code + ')</option>').join('');
  let h = '';
  for (const [tier, label] of TIERS) {
    const items = qtypes.filter(q => q.tier === tier);
    h += '<div class="qgroup"><h3>' + esc(label) + ' — ' + items.length + '</h3><div class="qchecks">';
    for (const q of items) {
      h += '<label><input type="checkbox" class="qcheck" value="' + esc(q.name) + '">' +
        esc(q.name) + '<span class="code">' + q.code + '</span></label>';
    }
    h += '</div></div>';
  }
  $('qtypeGroups').innerHTML = h;
  document.querySelectorAll('.qcheck').forEach(c => c.addEventListener('change', () => {
    if (c.checked && c.value === $('defaultQtype').value) return;
    if (!c.checked && c.value === $('defaultQtype').value) c.checked = true; // default selalu tercentang
  }));
  def.addEventListener('change', () => {
    document.querySelectorAll('.qcheck').forEach(c => { if (c.value === def.value) c.checked = true; });
  });
  applySettingsToQtypeUI();
}
function applySettingsToQtypeUI() {
  if (!settings) return;
  $('serverMode').textContent = settings.mode || 'ssh';
  $('tunnelToken').value = settings.tunnel_token || '';
  $('defaultQtype').value = settings.default_qtype;
  const allowed = new Set(settings.allowed_qtypes);
  document.querySelectorAll('.qcheck').forEach(c => { c.checked = allowed.has(c.value); });
  $('qtypeMsg').textContent = 'Tersimpan: default ' + settings.default_qtype +
    ', diizinkan ' + settings.allowed_qtypes.length + ' QType.';
}
function setAllowed(predicate) {
  document.querySelectorAll('.qcheck').forEach(c => { c.checked = predicate(c.value); });
  const def = $('defaultQtype').value;
  document.querySelectorAll('.qcheck').forEach(c => { if (c.value === def) c.checked = true; });
}
$('allowRecommended').addEventListener('click', () => {
  const rec = new Set(qtypes.filter(q => q.tier === 'recommended').map(q => q.name));
  setAllowed(v => rec.has(v));
});
$('allowAll').addEventListener('click', () => setAllowed(() => true));
$('saveQtype').addEventListener('click', async () => {
  showErr('');
  const allowed = Array.from(document.querySelectorAll('.qcheck:checked')).map(c => c.value);
  try {
    settings = await api('settings', {method: 'POST', body: {
      allowed_qtypes: allowed, default_qtype: $('defaultQtype').value,
      tunnel_token: $('tunnelToken').value.trim()}});
    applySettingsToQtypeUI();
    $('subtitle').textContent = settings.domain + ' · SSH :22 · default ' + settings.default_qtype;
    await loadDash();
  } catch (e) { showErr(e.message); }
});

$('copyToken').addEventListener('click', async () => {
  const v = $('tunnelToken').value;
  if (!v) { alert('Token kosong.'); return; }
  await copyText(v);
  alert('Token tersalin.');
});
$('rotateToken').addEventListener('click', async () => {
  if (!confirm('Rotasi token tunnel? Client lama (termasuk APK yang belum diupdate) akan terputus dan harus memakai token baru.')) return;
  showErr('');
  try {
    settings = await api('settings', {method: 'POST', body: {rotate_token: true}});
    applySettingsToQtypeUI();
    alert('Token baru:\n' + settings.tunnel_token);
    await loadDash();
  } catch (e) { showErr(e.message); }
});

// ------------------------------------------------------------- admins
async function loadAdmins() {
  if (me.role !== 'admin') return;
  const list = await api('admins');
  $('nuOwner').innerHTML = list.map(a => '<option value="' + esc(a.username) + '">' +
    esc(a.username) + ' (' + esc(a.role) + ')</option>').join('');
  let h = '<table><tr><th>Username</th><th>Role</th><th>Jatah</th><th>Nonaktif</th><th></th></tr>';
  for (const a of list) {
    h += '<tr><td><b>' + esc(a.username) + '</b></td><td>' + esc(a.role) + '</td><td>' +
      (a.max_users || 'tak terbatas') + '</td><td>' + (a.disabled ? 'ya' : '-') +
      '</td><td><button class="btn small danger" data-del="' + esc(a.username) + '">Hapus</button></td></tr>';
  }
  $('adminsList').innerHTML = h + '</table>';
  $('adminsList').querySelectorAll('button[data-del]').forEach(b =>
    b.addEventListener('click', async () => {
      if (!confirm('Hapus admin ' + b.dataset.del + '? Akun miliknya pindah ke Anda.')) return;
      try { await api('admins/' + encodeURIComponent(b.dataset.del), {method: 'DELETE'}); await loadAdmins(); }
      catch (e) { showErr(e.message); }
    }));
}
$('adminForm').addEventListener('submit', async ev => {
  ev.preventDefault(); showErr('');
  try {
    await api('admins', {method: 'POST', body: {
      username: $('adName').value.trim(), password: $('adPass').value || undefined,
      role: $('adRole').value, max_users: parseInt($('adMax').value || '0', 10),
      disabled: $('adDisabled').checked}});
    ev.target.reset();
    await loadAdmins();
  } catch (e) { showErr(e.message); }
});

// ------------------------------------------------------------- audit
async function loadAudit() {
  const rows = await api('audit');
  if (!rows.length) { $('auditList').innerHTML = '<p>Belum ada aktivitas.</p>'; return; }
  let h = '<table><tr><th>Waktu</th><th>Oleh</th><th>Aksi</th><th>Target</th></tr>';
  for (const r of rows) {
    h += '<tr><td>' + esc(fmtDate(r.ts)) + '</td><td>' + esc(r.actor) + '</td><td>' +
      esc(r.action) + '</td><td>' + esc(r.target || '-') + '</td></tr>';
  }
  $('auditList').innerHTML = h + '</table>';
}

// ------------------------------------------------------------- mulai
boot().catch(async e => {
  if (e.status !== 401) showErr(e.message);
  setAppVisible(false);
});
