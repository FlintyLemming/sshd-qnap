'use strict';

const state = {
  settings: null,
  service: null,
  users: [],
  current: null, // user shown in the dialog
  tab: 'users',
};

const $ = (sel) => document.querySelector(sel);
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

class ApiError extends Error {
  constructor(message, code) { super(message); this.code = code; }
}

async function api(action, body) {
  const opts = { method: body === undefined ? 'GET' : 'POST', headers: { 'X-UserSSHD': '1' }, credentials: 'same-origin', cache: 'no-store' };
  if (body !== undefined) {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  let res;
  try {
    res = await fetch('api.cgi?action=' + encodeURIComponent(action), opts);
  } catch (e) {
    throw new ApiError('无法连接到 NAS：' + e.message);
  }
  let json;
  try { json = await res.json(); } catch (e) { throw new ApiError('服务器返回了无法识别的响应（HTTP ' + res.status + '）'); }
  if (!json.ok) {
    if (json.code === 'login' || json.code === 'admin') fatal(json.code, json.error);
    throw new ApiError(json.error || '请求失败', json.code);
  }
  return json.data;
}

function fatal(code, msg) {
  $('#fatal-title').textContent = code === 'admin' ? '需要管理员权限' : '请先登录 QTS';
  $('#fatal-msg').textContent = msg;
  $('#fatal-link').hidden = code === 'admin';
  $('#fatal').hidden = false;
}

let toastTimer;
function toast(msg, bad) {
  const t = $('#toast');
  t.textContent = msg;
  t.className = 'toast' + (bad ? ' bad' : '');
  t.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.hidden = true; }, bad ? 5000 : 2500);
}

function fail(e) { if (e.code !== 'login' && e.code !== 'admin') toast(e.message, true); }

async function busy(btn, fn) {
  if (btn) btn.disabled = true;
  try { return await fn(); } catch (e) { fail(e); } finally { if (btn) btn.disabled = false; }
}

// ---------- formatting ----------

function fmtTime(iso) {
  const d = new Date(iso);
  return isNaN(d) ? '' : d.toLocaleString('zh-CN', { hour12: false });
}
function fmtAgo(iso) {
  const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 60) return '刚刚';
  if (s < 3600) return Math.floor(s / 60) + ' 分钟前';
  if (s < 86400) return Math.floor(s / 3600) + ' 小时前';
  return Math.floor(s / 86400) + ' 天前';
}
function hostForCmd() {
  const h = location.hostname || 'NAS地址';
  return h.includes(':') ? '[' + h + ']' : h;
}
function sshUser(name) { return /[\s"'\\@$`]/.test(name) ? '"' + name + '"' : name; }
function cmdBox(text) {
  return '<span class="cmd"><code>' + esc(text) + '</code><button type="button" class="copy" data-copy="' + esc(text) + '">复制</button></span>';
}

// ---------- service status ----------

function renderService() {
  const pill = $('#svc-pill');
  const banner = $('#banner');
  const svc = state.service;
  let cls = 'pill-muted', text = '正在连接…', note = '', bad = false;
  if (svc) {
    const st = svc.status;
    if (!svc.running) {
      cls = 'pill-bad'; text = '服务未运行';
      note = 'SSH 服务没有运行。请点击右上角“重启服务”，或在 App Center 中启用本应用。'; bad = true;
    } else if (!st.listen) {
      cls = 'pill-bad'; text = '端口绑定失败';
      note = '无法监听 ' + st.desired_listen + '：' + (st.listen_error || '未知错误') + '。请在“设置”中更换端口。'; bad = true;
    } else if (st.listen_error) {
      cls = 'pill-warn'; text = '运行中 · ' + st.listen;
      note = '新地址 ' + st.desired_listen + ' 绑定失败（' + st.listen_error + '），服务仍在 ' + st.listen + ' 上运行。';
    } else {
      cls = 'pill-ok'; text = '运行中 · 端口 ' + portOf(st.listen);
    }
    if (st && st.config_error) {
      note = (note ? note + ' ' : '') + '配置文件有误，正在沿用上一次的配置：' + st.config_error;
    }
  }
  pill.className = 'pill ' + cls;
  pill.textContent = text;
  banner.hidden = !note;
  banner.className = 'banner' + (bad ? ' bad' : '');
  banner.textContent = note;

  const conns = (svc && svc.status && svc.status.connections) || [];
  const cnt = $('#session-count');
  cnt.hidden = conns.length === 0;
  cnt.textContent = conns.length;
  renderSessions(conns);
  renderHostKeys(svc && svc.status ? svc.status.host_keys : []);
  renderConnectHint();
}

function portOf(addr) {
  const i = String(addr).lastIndexOf(':');
  return i >= 0 ? addr.slice(i + 1) : addr;
}

function currentPort() {
  const st = state.service && state.service.status;
  if (st && st.listen) return portOf(st.listen);
  return state.settings ? String(state.settings.port) : '2222';
}

function renderConnectHint() {
  const port = currentPort();
  const host = hostForCmd();
  $('#connect-hint').innerHTML = '连接方式：' + cmdBox('ssh -p ' + port + ' 用户名@' + host) +
    cmdBox('sftp -P ' + port + ' 用户名@' + host) +
    '<span>只有在下方开启 SSH 并添加了公钥的用户可以登录。</span>';
}

function renderHostKeys(keys) {
  const ul = $('#hostkeys');
  if (!keys || !keys.length) { ul.innerHTML = '<li class="muted">服务未运行，暂无法读取。</li>'; return; }
  ul.innerHTML = keys.map((k) => '<li><span class="ktype mono">' + esc(k.type) + '</span><span class="mono">' + esc(k.fingerprint) + '</span></li>').join('');
}

async function loadStatus() {
  const data = await api('status');
  state.settings = data.settings;
  state.service = data.service;
  renderService();
  if (!settingsDirty) fillSettings();
}

// ---------- users ----------

function userTags(u) {
  const tags = [];
  if (u.admin) tags.push('<span class="tag tag-admin">管理员</span>');
  if (!u.exists) tags.push('<span class="tag tag-bad">账户不存在</span>');
  else if (u.locked) tags.push('<span class="tag tag-warn">QTS 中已停用</span>');
  return tags.length ? '<span class="tags">' + tags.join('') + '</span>' : '';
}

function keysSummary(u) {
  const n = u.ssh.keys.length;
  if (n === 0) return { text: u.ssh.enabled ? '未添加公钥，无法登录' : '未添加', warn: u.ssh.enabled };
  return { text: n + ' 个公钥', warn: false };
}

function renderUsers() {
  const q = $('#user-search').value.trim().toLowerCase();
  const onlyOn = $('#only-enabled').checked;
  const rows = state.users.filter((u) => (!q || u.name.toLowerCase().includes(q)) && (!onlyOn || u.ssh.enabled));
  const tb = $('#user-rows');
  if (!rows.length) {
    tb.innerHTML = '<tr><td colspan="5" class="empty">' + (state.users.length ? '没有匹配的用户' : '没有找到 NAS 用户') + '</td></tr>';
    return;
  }
  tb.innerHTML = rows.map((u) => {
    const ks = keysSummary(u);
    const disabled = !u.exists ? ' disabled' : '';
    return '<tr class="' + (u.ssh.enabled ? '' : 'row-off') + '" data-user="' + esc(u.name) + '">' +
      '<td><span class="uname">' + esc(u.name) + '</span>' + userTags(u) +
        '<span class="sub">' + (u.exists ? esc(u.home || '') : '') + '</span></td>' +
      '<td><label class="switch" title="允许 SSH 登录"><input type="checkbox" data-act="toggle"' + (u.ssh.enabled ? ' checked' : '') + disabled + '><span></span></label></td>' +
      '<td><select data-act="mode"' + disabled + '>' +
        '<option value="shell"' + (u.ssh.mode === 'shell' ? ' selected' : '') + '>完整 Shell</option>' +
        '<option value="sftp"' + (u.ssh.mode === 'sftp' ? ' selected' : '') + '>仅 SFTP</option></select></td>' +
      '<td class="keys-cell' + (ks.warn ? ' warn' : '') + '">' + esc(ks.text) + '</td>' +
      '<td style="text-align:right"><button type="button" class="btn btn-small" data-act="open">管理公钥</button></td>' +
    '</tr>';
  }).join('');
}

async function loadUsers() {
  state.users = await api('users');
  renderUsers();
  if (state.current) {
    const u = state.users.find((x) => x.name === state.current.name);
    if (u) { state.current = u; }
  }
}

function replaceUser(u) {
  const i = state.users.findIndex((x) => x.name === u.name);
  if (i >= 0) state.users[i] = u; else state.users.push(u);
  if (state.current && state.current.name === u.name) state.current = u;
  renderUsers();
}

async function saveAccess(u, patch) {
  const body = { name: u.name, enabled: u.ssh.enabled, mode: u.ssh.mode, shell: u.ssh.shell || '', ...patch };
  const nu = await api('user', body);
  replaceUser(nu);
  return nu;
}

$('#user-rows').addEventListener('change', async (ev) => {
  const tr = ev.target.closest('tr[data-user]');
  if (!tr) return;
  const u = state.users.find((x) => x.name === tr.dataset.user);
  const act = ev.target.dataset.act;
  try {
    if (act === 'toggle') {
      const nu = await saveAccess(u, { enabled: ev.target.checked });
      toast(nu.ssh.enabled ? '已允许 ' + nu.name + ' 通过 SSH 登录' : '已关闭 ' + nu.name + ' 的 SSH 登录');
      if (nu.ssh.enabled && nu.ssh.keys.length === 0) openUser(nu);
    } else if (act === 'mode') {
      const nu = await saveAccess(u, { mode: ev.target.value });
      toast(nu.name + ' 的权限已改为' + (nu.ssh.mode === 'sftp' ? '仅 SFTP' : '完整 Shell'));
    }
  } catch (e) {
    fail(e);
    renderUsers();
  }
});

$('#user-rows').addEventListener('click', (ev) => {
  const btn = ev.target.closest('[data-act="open"]');
  if (!btn) return;
  const u = state.users.find((x) => x.name === btn.closest('tr').dataset.user);
  if (u) openUser(u);
});

$('#user-search').addEventListener('input', renderUsers);
$('#only-enabled').addEventListener('change', renderUsers);

// ---------- user dialog ----------

function openUser(u) {
  state.current = u;
  $('#ud-newkeys').value = '';
  $('#ud-addresult').innerHTML = '';
  renderUserDialog();
  const dlg = $('#user-dialog');
  if (!dlg.open) dlg.showModal();
}

function renderUserDialog() {
  const u = state.current;
  if (!u) return;
  $('#ud-name').textContent = u.name;
  $('#ud-meta').textContent = u.exists
    ? 'UID ' + u.uid + ' · 家目录 ' + (u.home || '—') + ' · 系统 Shell ' + (u.shell || '—') + (u.admin ? ' · 管理员' : '')
    : '在 NAS 上找不到该账户';
  const warn = [];
  if (!u.exists) warn.push('<div class="notice bad">该账户已不存在，无法登录。可以清除它的 SSH 配置。</div>');
  else if (u.locked) warn.push('<div class="notice warn">该账户已在 QTS 中停用，停用期间无法通过 SSH 登录。</div>');
  if (u.ssh.enabled && u.ssh.keys.length === 0) warn.push('<div class="notice warn">已允许 SSH 登录，但还没有公钥。请在下方添加公钥后才能登录。</div>');
  $('#ud-warn').innerHTML = warn.join('');

  $('#ud-enabled').checked = u.ssh.enabled;
  $('#ud-enabled').disabled = !u.exists;
  document.querySelectorAll('input[name="ud-mode"]').forEach((r) => { r.checked = r.value === u.ssh.mode; });
  $('#ud-shell').value = u.ssh.shell || '';
  $('#ud-shell').placeholder = '使用系统设置（' + (u.shell || '/bin/sh') + '）';

  $('#ud-keycount').textContent = u.ssh.keys.length ? '（' + u.ssh.keys.length + '）' : '';
  const ul = $('#ud-keys');
  if (!u.ssh.keys.length) {
    ul.innerHTML = '<li class="kempty">还没有公钥</li>';
  } else {
    ul.innerHTML = u.ssh.keys.map((k, i) => {
      if (k.error) {
        return '<li><div class="kinfo"><div class="kfp">无效的公钥条目</div><div class="kcomment">' + esc(k.error) + '</div></div>' +
          '<button type="button" class="btn btn-small btn-danger-text" data-del="' + i + '" data-fp="">删除</button></li>';
      }
      const type = k.type.replace(/^ssh-/, '').replace(/@openssh\.com$/, '') + (k.bits && !/ed25519/.test(k.type) ? ' ' + k.bits : '');
      return '<li><span class="ktag">' + esc(type) + '</span><div class="kinfo"><div class="kfp" title="' + esc(k.fingerprint) + '">' + esc(k.fingerprint) + '</div>' +
        '<div class="kcomment">' + (k.comment ? esc(k.comment) : '<span class="muted">（无备注）</span>') + '</div></div>' +
        '<button type="button" class="btn btn-small btn-danger-text" data-del="' + i + '" data-fp="' + esc(k.fingerprint) + '">删除</button></li>';
    }).join('');
  }

  const port = currentPort();
  const host = hostForCmd();
  const name = sshUser(u.name);
  $('#ud-connect').innerHTML = u.ssh.mode === 'sftp'
    ? cmdBox('sftp -P ' + port + ' ' + name + '@' + host)
    : cmdBox('ssh -p ' + port + ' ' + name + '@' + host) + ' ' + cmdBox('sftp -P ' + port + ' ' + name + '@' + host);
  $('#ud-remove').hidden = !u.ssh.configured;
}

$('#ud-save').addEventListener('click', (ev) => busy(ev.currentTarget, async () => {
  const u = state.current;
  const mode = (document.querySelector('input[name="ud-mode"]:checked') || {}).value || 'shell';
  await saveAccess(u, { enabled: $('#ud-enabled').checked, mode, shell: $('#ud-shell').value.trim() });
  renderUserDialog();
  toast('已保存 ' + u.name + ' 的访问设置');
}));

$('#ud-addkeys').addEventListener('click', (ev) => busy(ev.currentTarget, async () => {
  const text = $('#ud-newkeys').value;
  if (!text.trim()) { toast('请先粘贴公钥', true); return; }
  const res = await api('add_keys', { name: state.current.name, text });
  replaceUser(res.user);
  renderUserDialog();
  const parts = [];
  if (res.added.length) parts.push('已添加 ' + res.added.length + ' 个公钥');
  if (res.duplicates) parts.push(res.duplicates + ' 个已存在，已跳过');
  let html = '';
  if (parts.length) html += '<div class="notice ok">' + esc(parts.join('，')) + '。</div>';
  if (res.errors.length) {
    html += '<div class="notice bad">以下内容未能添加：<ul>' + res.errors.map((e) =>
      '<li>第 ' + e.line + ' 行：' + esc(e.error) + (e.text ? ' <code>' + esc(e.text) + '</code>' : '') + '</li>').join('') + '</ul></div>';
  }
  $('#ud-addresult').innerHTML = html;
  // Keep only the lines that failed, so they can be fixed and resubmitted.
  const failed = new Set(res.errors.map((e) => e.line));
  $('#ud-newkeys').value = text.split(/\r?\n/).filter((_, i) => failed.has(i + 1)).join('\n');
}));

$('#ud-keys').addEventListener('click', (ev) => {
  const btn = ev.target.closest('[data-del]');
  if (!btn) return;
  const u = state.current;
  const fp = btn.dataset.fp;
  if (!confirm('删除这个公钥？' + (fp ? '\n' + fp : '') + '\n\n使用该公钥的在线会话会被立即断开。')) return;
  busy(btn, async () => {
    const nu = await api('delete_key', { name: u.name, index: Number(btn.dataset.del), fingerprint: fp });
    replaceUser(nu);
    renderUserDialog();
    toast('公钥已删除');
    loadStatus().catch(() => {});
  });
});

$('#ud-remove').addEventListener('click', (ev) => {
  const u = state.current;
  if (!confirm('清除 ' + u.name + ' 的 SSH 配置？\n\n将关闭其 SSH 登录并删除所有公钥，在线会话会被断开。')) return;
  busy(ev.currentTarget, async () => {
    await api('remove_user', { name: u.name });
    $('#user-dialog').close();
    toast('已清除 ' + u.name + ' 的 SSH 配置');
    await loadUsers();
  });
});

$('#user-dialog').addEventListener('close', () => { state.current = null; });

// ---------- other accounts ----------

$('#btn-add-account').addEventListener('click', () => {
  $('#acct-name').value = '';
  $('#account-dialog').showModal();
  $('#acct-name').focus();
});

$('#acct-add').addEventListener('click', (ev) => busy(ev.currentTarget, async () => {
  const name = $('#acct-name').value.trim();
  if (!name) return;
  const existing = state.users.find((u) => u.name === name);
  $('#account-dialog').close();
  if (existing) { openUser(existing); return; }
  const nu = await api('user', { name, enabled: false, mode: 'shell', shell: '' });
  replaceUser(nu);
  openUser(nu);
}));
$('#acct-name').addEventListener('keydown', (ev) => { if (ev.key === 'Enter') { ev.preventDefault(); $('#acct-add').click(); } });

// ---------- sessions ----------

function renderSessions(conns) {
  const tb = $('#session-rows');
  if (!conns.length) {
    tb.innerHTML = '<tr><td colspan="6" class="empty">' + (state.service && state.service.running ? '当前没有在线会话' : '服务未运行') + '</td></tr>';
    return;
  }
  tb.innerHTML = conns.map((c) => {
    const src = c.key_source === 'user_file' ? '来自 ~/.ssh/authorized_keys' : '来自本页面添加的公钥';
    const chans = (c.channels || []).filter((x) => x !== 'session');
    return '<tr><td><span class="uname">' + esc(c.user) + '</span><span class="sub mono">' + esc(c.client) + '</span></td>' +
      '<td class="mono">' + esc(c.remote) + '</td>' +
      '<td>' + esc(fmtTime(c.started)) + '<span class="sub">' + esc(fmtAgo(c.started)) + '</span></td>' +
      '<td><span class="mono">' + esc(c.key_fingerprint) + '</span><span class="sub">' + esc(src) + '</span></td>' +
      '<td>' + (chans.length ? chans.map((x) => '<div class="mono">' + esc(x) + '</div>').join('') : '<span class="muted">空闲</span>') + '</td>' +
      '<td style="text-align:right"><button type="button" class="btn btn-small btn-danger-text" data-kick="' + c.id + '">断开</button></td></tr>';
  }).join('');
}

$('#session-rows').addEventListener('click', (ev) => {
  const btn = ev.target.closest('[data-kick]');
  if (!btn) return;
  if (!confirm('断开这个 SSH 连接？')) return;
  busy(btn, async () => {
    const svc = await api('kick', { id: Number(btn.dataset.kick) });
    state.service = svc;
    renderService();
    toast('连接已断开');
  });
});

// ---------- settings ----------

let settingsDirty = false;

function fillSettings() {
  const s = state.settings;
  if (!s) return;
  $('#set-port').value = s.port;
  $('#set-listen').value = s.listen_address || '';
  $('#set-forward').checked = !!s.allow_tcp_forwarding;
  $('#set-userkeys').checked = !!s.allow_user_authorized_keys;
  $('#set-eventlog').checked = !!s.qts_event_log;
}

$('#settings-form').addEventListener('input', () => { settingsDirty = true; });

$('#settings-form').addEventListener('submit', (ev) => {
  ev.preventDefault();
  const btn = ev.submitter || ev.target.querySelector('button[type=submit]');
  busy(btn, async () => {
    const body = {
      port: Number($('#set-port').value),
      listen_address: $('#set-listen').value.trim(),
      allow_tcp_forwarding: $('#set-forward').checked,
      allow_user_authorized_keys: $('#set-userkeys').checked,
      qts_event_log: $('#set-eventlog').checked,
    };
    const res = await api('settings', body);
    settingsDirty = false;
    state.settings = res.settings;
    state.service = res.service;
    renderService();
    const st = res.service.status;
    if (res.service.running && st && st.listen_error) toast('设置已保存，但新端口绑定失败：' + st.listen_error, true);
    else toast('设置已保存并生效');
  });
});

// ---------- logs ----------

async function loadLogs() {
  const data = await api('logs');
  const pre = $('#log-view');
  pre.textContent = data.lines.length ? data.lines.join('\n') : '（暂无日志）';
  pre.scrollTop = pre.scrollHeight;
}
$('#btn-logs').addEventListener('click', (ev) => busy(ev.currentTarget, loadLogs));

// ---------- restart ----------

$('#btn-restart').addEventListener('click', (ev) => {
  const n = (state.service && state.service.status && state.service.status.connections.length) || 0;
  if (!confirm('重启 SSH 服务？' + (n ? '\n\n当前 ' + n + ' 个在线会话会被断开。' : '') + '\n\n修改用户、公钥或端口都会自动生效，通常不需要重启。')) return;
  busy(ev.currentTarget, async () => {
    await api('restart', {});
    toast('正在重启服务…');
    state.service = null;
    renderService();
    for (let i = 0; i < 10; i++) {
      await new Promise((r) => setTimeout(r, 1000));
      try { await loadStatus(); if (state.service && state.service.running) break; } catch (e) { /* retry */ }
    }
  });
});

// ---------- tabs, copy, polling ----------

function showTab(name) {
  state.tab = name;
  document.querySelectorAll('.tab').forEach((t) => t.classList.toggle('active', t.dataset.tab === name));
  document.querySelectorAll('.panel').forEach((p) => { p.hidden = p.id !== 'tab-' + name; });
  if (name === 'logs') loadLogs().catch(fail);
  if (name === 'users') loadUsers().catch(fail);
  if (name === 'settings' && !settingsDirty) fillSettings();
}
document.querySelectorAll('.tab').forEach((t) => t.addEventListener('click', () => showTab(t.dataset.tab)));

document.addEventListener('click', (ev) => {
  const btn = ev.target.closest('[data-copy]');
  if (!btn) return;
  const text = btn.dataset.copy;
  const done = () => toast('已复制：' + text);
  if (navigator.clipboard && window.isSecureContext) {
    navigator.clipboard.writeText(text).then(done, () => legacyCopy(text, done));
  } else {
    legacyCopy(text, done);
  }
});
function legacyCopy(text, done) {
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.style.position = 'fixed';
  ta.style.opacity = '0';
  document.body.appendChild(ta);
  ta.select();
  try { document.execCommand('copy'); done(); } catch (e) { toast('复制失败，请手动选择', true); }
  ta.remove();
}

setInterval(() => {
  if (document.hidden || !$('#fatal').hidden) return;
  loadStatus().catch(() => {});
}, 5000);

(async function init() {
  try {
    await loadStatus();
    await loadUsers();
  } catch (e) {
    fail(e);
  }
})();
