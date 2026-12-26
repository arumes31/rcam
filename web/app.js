'use strict';

const $ = (sel) => document.querySelector(sel);
const token = () => localStorage.getItem('rcam_token');
const SCHED_LEN = 336;
const EMPTY_SCHED = '0'.repeat(SCHED_LEN);
const SECRET_MASK = '********';
const DAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
const DIGIT_NAMES = ['off', 'continuous', 'motion'];

let currentUser = null;
let camerasCache = [];
let alertTimer = null;
let activeTab = null;
let camSchedGrid = null;
let ruleSchedGrid = null;
let currentRec = null;
let clipEvents = [];
let clipBookmarks = [];
let editingUserId = null;
let permsState = new Map();

const EVENT_LABELS = {
  motion: 'Motion',
  camera_lost: 'Camera lost',
  camera_resumed: 'Camera resumed',
  camera_enabled: 'Recording on',
  camera_disabled: 'Recording off',
  action_rule: 'Action rule',
};
const TRIGGER_LABELS = {
  motion: 'Motion detected',
  camera_lost: 'Camera lost',
  camera_resumed: 'Camera resumed',
  camera_enabled: 'Camera enabled',
  camera_disabled: 'Camera disabled',
  webhook: 'Incoming webhook',
};
const RULE_TRIGGER_KINDS = Object.entries(TRIGGER_LABELS);
const RULE_ACTION_TYPES = [
  ['record', 'Record (override continuous)'],
  ['snapshot', 'Snapshot'],
  ['notify', 'Send notification'],
  ['webhook', 'Call webhook'],
];
const NOTIF_KIND_LABELS = {
  motion: 'Motion detected',
  camera_lost: 'Camera lost',
  camera_resumed: 'Camera resumed',
  camera_enabled: 'Camera enabled',
  camera_disabled: 'Camera disabled',
  action_rule: 'Action rule triggered',
};
const NOTIF_KINDS = Object.keys(NOTIF_KIND_LABELS);
const TAB_CAPS = {
  cameras: 'manage_cameras',
  rules: 'manage_rules',
  notifications: 'manage_system',
  users: 'manage_users',
  logs: 'manage_system',
};

const can = (cap) => !!(currentUser && (currentUser.capabilities || []).includes(cap));
function camName(id) {
  const c = camerasCache.find((x) => x.id === id);
  return c ? c.name : String(id || '').slice(0, 8);
}
function esc(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, (ch) => (
    { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]
  ));
}
function pad2(n) { return String(n).padStart(2, '0'); }
function fmtClock(iso) { return String(iso || '').replace('T', ' ').replace(/Z$/, ''); }
function fmtSec(sec) {
  const t = Math.max(0, Math.floor(Number(sec) || 0));
  const h = Math.floor(t / 3600), m = Math.floor((t % 3600) / 60), s = t % 60;
  return h ? `${h}:${pad2(m)}:${pad2(s)}` : `${m}:${pad2(s)}`;
}
function setStatus(sel, msg, cls) {
  const el = typeof sel === 'string' ? $(sel) : sel;
  if (!el) return;
  el.textContent = msg || '';
  el.className = 'status' + (cls ? ' ' + cls : '');
}
function downloadBlob(blob, name) {
  const a = document.createElement('a');
  const url = URL.createObjectURL(blob);
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

function showLogin() {
  localStorage.removeItem('rcam_token');
  currentUser = null;
  stopAllLive();
  closePlayer();
  $('#login-view').classList.remove('hidden');
  $('#app-view').classList.add('hidden');
  if (alertTimer) { clearInterval(alertTimer); alertTimer = null; }
}

async function api(path, opts = {}) {
  const headers = Object.assign({ Authorization: 'Bearer ' + token() }, opts.headers || {});
  if (opts.body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(path, Object.assign({}, opts, { headers }));
  if (res.status === 401) { showLogin(); throw new Error('unauthorized'); }
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.error || ('HTTP ' + res.status));
  }
  return res;
}

// ---- schedule grid (7 days x 48 half-hours, server local time) ----

function makeScheduleGrid(el, initial, maxDigit, onChange) {
  let digits = (initial && initial.length === SCHED_LEN) ? initial.split('') : EMPTY_SCHED.split('');
  if (maxDigit < 2) digits = digits.map((d) => (d === '2' ? '1' : d));
  function cellTitle(d, s) {
    return `${DAYS[d]} ${pad2(Math.floor(s / 2))}:${s % 2 ? '30' : '00'} — ${DIGIT_NAMES[Number(digits[d * 48 + s])]}`;
  }
  function draw() {
    el.innerHTML = '';
    const grid = document.createElement('div');
    grid.className = 'sched-grid';
    const corner = document.createElement('div');
    corner.className = 'sched-corner';
    grid.appendChild(corner);
    for (let h = 0; h < 24; h++) {
      const lab = document.createElement('div');
      lab.className = 'sched-hour';
      lab.textContent = pad2(h);
      grid.appendChild(lab);
    }
    for (let d = 0; d < 7; d++) {
      const lab = document.createElement('div');
      lab.className = 'sched-day';
      lab.textContent = DAYS[d];
      grid.appendChild(lab);
      for (let s = 0; s < 48; s++) {
        const i = d * 48 + s;
        const cell = document.createElement('button');
        cell.type = 'button';
        cell.className = 'sched-cell d' + digits[i];
        cell.title = cellTitle(d, s);
        cell.addEventListener('click', () => {
          digits[i] = String((Number(digits[i]) + 1) % (maxDigit + 1));
          cell.className = 'sched-cell d' + digits[i];
          cell.title = cellTitle(d, s);
          if (onChange) onChange(digits.join(''));
        });
        grid.appendChild(cell);
      }
    }
    el.appendChild(grid);
  }
  draw();
  return {
    get: () => digits.join(''),
    set(next) {
      const s = (next && next.length === SCHED_LEN) ? next : EMPTY_SCHED;
      digits = s.split('').map((d) => (maxDigit < 2 && d === '2') ? '1' : d);
      draw();
    },
    fill(ch) {
      digits = String(ch).repeat(SCHED_LEN).split('');
      draw();
      if (onChange) onChange(digits.join(''));
    },
  };
}

function camOptionsHtml(selected) {
  return camerasCache.map((c) =>
    `<option value="${esc(c.id)}"${c.id === selected ? ' selected' : ''}>${esc(c.name)}</option>`).join('');
}

function populateCameraSelect(sel, cameras, withAll) {
  const prev = sel.value;
  sel.innerHTML = '';
  if (withAll) {
    const o = document.createElement('option');
    o.value = '';
    o.textContent = 'All cameras';
    sel.appendChild(o);
  }
  for (const c of cameras) {
    const o = document.createElement('option');
    o.value = c.id;
    o.textContent = c.name;
    sel.appendChild(o);
  }
  if ([...sel.options].some((o) => o.value === prev)) sel.value = prev;
}

async function refreshCameraCache() {
  try {
    camerasCache = await (await api('/api/cameras')).json();
  } catch (e) {
    if (e.message === 'unauthorized') throw e;
  }
  return camerasCache;
}

// ---- login / boot / tabs ----

async function loadMeAndEnter() {
  const data = await (await api('/api/me')).json();
  await enterApp(data);
}

$('#login-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  $('#login-error').classList.add('hidden');
  try {
    const res = await fetch('/api/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: $('#username').value.trim(), password: $('#password').value }),
    });
    if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || 'login failed');
    const { token: t } = await res.json();
    localStorage.setItem('rcam_token', t);
    $('#password').value = '';
    await loadMeAndEnter();
  } catch (e) {
    $('#login-error').textContent = e.message;
    $('#login-error').classList.remove('hidden');
  }
});

$('#logout').addEventListener('click', () => {
  api('/api/logout', { method: 'POST' }).catch(() => {});
  showLogin();
});

const LOADERS = {
  live: () => { loadLive(); loadAlerts(); },
  recordings: loadRecordings,
  cameras: loadCameras,
  events: loadEvents,
  rules: loadRules,
  notifications: loadNotifications,
  users: loadUsers,
  logs: loadLogs,
};

function applyTabVisibility() {
  document.querySelectorAll('.tab').forEach((btn) => {
    const cap = TAB_CAPS[btn.dataset.tab];
    btn.classList.toggle('hidden', !!cap && !can(cap));
  });
}

function switchTab(name) {
  activeTab = name;
  if (name !== 'live') stopAllLive();
  document.querySelectorAll('.tab').forEach((b) => b.classList.toggle('active', b.dataset.tab === name));
  document.querySelectorAll('.tab-panel').forEach((p) => p.classList.toggle('hidden', p.id !== 'tab-' + name));
  const loader = LOADERS[name];
  if (loader) Promise.resolve(loader()).catch(() => {});
}

document.querySelectorAll('.tab').forEach((btn) => {
  btn.addEventListener('click', () => switchTab(btn.dataset.tab));
});

async function enterApp(user) {
  currentUser = user;
  $('#login-view').classList.add('hidden');
  $('#app-view').classList.remove('hidden');
  $('#whoami').textContent = `${user.username} (${user.role})`;
  applyTabVisibility();
  await refreshCameraCache();
  switchTab('live');
  if (alertTimer) clearInterval(alertTimer);
  alertTimer = setInterval(() => { if (currentUser) loadAlerts().catch(() => {}); }, 5000);
}

// ---- live view (MSE) ----

const livePlayers = new Map(); // camId -> { stop: () => void }

function stopAllLive() {
  for (const p of livePlayers.values()) p.stop();
  livePlayers.clear();
}

const MSE_CODECS = [
  'video/mp4;codecs="avc1.42E01E"',
  'video/mp4;codecs="avc1.640028"',
  'video/mp4;codecs="hvc1.1.6.L93.B0"',
  'video/mp4',
];

async function connectLive(video, camId) {
  const ms = new MediaSource();
  video.src = URL.createObjectURL(ms);
  let sourceBuffer = null;
  let reader = null;
  let closed = false;

  const stop = () => {
    closed = true;
    if (reader) { try { reader.cancel(); } catch (e) {} }
    try { video.src = ''; } catch (e) {}
  };
  livePlayers.set(camId, { stop });
  const isClosed = () => closed;

  ms.addEventListener('sourceopen', async () => {
    for (const codec of MSE_CODECS) {
      if (window.MediaSource.isTypeSupported(codec)) {
        try { sourceBuffer = ms.addSourceBuffer(codec); break; } catch (e) { sourceBuffer = null; }
      }
    }
    if (!sourceBuffer) { markTileError(camId, 'codec unsupported'); stop(); return; }
    try {
      const res = await fetch('/api/cameras/' + camId + '/live', {
        headers: { Authorization: 'Bearer ' + token() },
      });
      if (!res.ok || !res.body) throw new Error('live stream HTTP ' + res.status);
      reader = res.body.getReader();
      video.play().catch(() => {});
      pump(reader, video, ms, () => sourceBuffer, isClosed);
    } catch (e) {
      markTileError(camId, e.message);
      stop();
    }
  });
}

async function pump(reader, video, ms, getBuffer, isClosed) {
  const bufferAheadLimit = 3; // seconds
  while (!isClosed()) {
    let chunk;
    try { chunk = await reader.read(); } catch (e) { break; }
    if (chunk.done) break;
    const sb = getBuffer();
    if (!sb || ms.readyState !== 'open') continue;
    // backpressure: stay within bufferAheadLimit ahead of playback
    while (!isClosed() && sb.buffered.length &&
           sb.buffered.end(sb.buffered.length - 1) - video.currentTime > bufferAheadLimit) {
      await new Promise((r) => setTimeout(r, 100));
    }
    if (isClosed()) break;
    try {
      if (sb.updating) await new Promise((r) => sb.addEventListener('updateend', r, { once: true }));
      sb.appendBuffer(chunk.value);
    } catch (e) {
      // QuotaExceededError etc: wait for the browser to consume, then retry once
      await new Promise((r) => setTimeout(r, 250));
      try { sb.appendBuffer(chunk.value); } catch (e2) { break; }
    }
  }
  try { if (ms.readyState === 'open') ms.endOfStream(); } catch (e) {}
}

function markTileError(camId, message) {
  const el = document.querySelector(`.tile[data-cam="${camId}"] .dot`);
  if (el) { el.textContent = '⚠ ' + message; el.classList.remove('on'); }
}

async function loadLive() {
  stopAllLive();
  const grid = $('#live-grid');
  grid.innerHTML = '';
  let cameras;
  try { cameras = await refreshCameraCache(); } catch (e) { return; }
  if (!activeTab || activeTab !== 'live') return;
  if (!cameras.length) {
    grid.innerHTML = '<p class="hint">No cameras available — add one under "Cameras".</p>';
    return;
  }
  for (const cam of cameras) {
    const tile = document.createElement('div');
    tile.className = 'tile';
    tile.dataset.cam = cam.id;
    tile.innerHTML =
      `<video muted playsinline autoplay></video>` +
      `<div class="label"><span></span><span class="dot ${cam.recording ? 'on' : ''}">${cam.recording ? '● recording' : '○ off'}</span></div>`;
    tile.querySelector('.label span').textContent = cam.name;
    grid.appendChild(tile);
    connectLive(tile.querySelector('video'), cam.id).catch((e) => markTileError(cam.id, e.message));
  }
}

async function loadAlerts() {
  let events;
  try { events = await (await api('/api/events?limit=30')).json(); } catch (e) { return; }
  const list = $('#alert-list');
  if (!events.length) { list.innerHTML = '<p class="hint">No events yet.</p>'; return; }
  list.innerHTML = '';
  for (const ev of events) {
    const item = document.createElement('div');
    item.className = 'alert-item ' + String(ev.kind).replace(/[^a-z0-9_]/gi, '');
    item.innerHTML = '<div class="a-top"><span class="a-kind"></span><span class="a-time"></span></div>' +
      '<div class="card-meta"></div>' + (ev.detail ? '<div class="a-detail"></div>' : '');
    item.querySelector('.a-kind').textContent = EVENT_LABELS[ev.kind] || ev.kind;
    item.querySelector('.a-time').textContent = fmtClock(ev.created_at).slice(11, 19);
    item.querySelector('.card-meta').textContent = camName(ev.camera_id);
    if (ev.detail) item.querySelector('.a-detail').textContent = ev.detail;
    list.appendChild(item);
  }
}

// ---- cameras ----

function schedSummary(schedule) {
  if (!schedule) return 'continuous (no schedule)';
  const counts = [0, 0, 0];
  for (const ch of schedule) {
    const d = Number(ch);
    if (d >= 0 && d < 3) counts[d]++;
  }
  const parts = [];
  if (counts[1]) parts.push(`${counts[1] / 2}h continuous`);
  if (counts[2]) parts.push(`${counts[2] / 2}h motion`);
  if (!parts.length) return 'always off';
  if (counts[1] + counts[2] === SCHED_LEN) return parts.join(', ');
  parts.push(`${counts[0] / 2}h off`);
  return parts.join(', ');
}

async function loadCameras() {
  let cameras;
  try { cameras = await refreshCameraCache(); } catch (e) { return; }
  populateCameraSelect($('#rec-camera'), cameras, true);
  renderCamerasTable(cameras);
}

function renderCamerasTable(cameras) {
  const rows = $('#cam-rows');
  rows.innerHTML = '';
  const manage = can('manage_cameras');
  if (!cameras.length) {
    rows.innerHTML = '<tr><td colspan="6" class="hint">No cameras yet.</td></tr>';
    return;
  }
  for (const c of cameras) {
    const tr = document.createElement('tr');
    tr.innerHTML =
      `<td>${esc(c.name)}</td>` +
      `<td class="mono" style="max-width:280px">${esc(c.rtsp_url)}</td>` +
      `<td>${c.recording ? 'On' : 'Off'}${manage ? ` <button class="mini toggle">${c.recording ? 'Stop' : 'Start'}</button>` : ''}</td>` +
      `<td>${c.motion_enabled ? `On (${esc(c.motion_sensitivity)})` : 'Off'}</td>` +
      `<td>${esc(schedSummary(c.schedule))}</td>` +
      `<td>${manage ? '<button class="mini edit">Edit</button>' : ''}` +
      `<button class="mini snap">Snapshot</button>` +
      `${manage ? '<button class="mini danger del">Delete</button>' : ''}</td>`;
    const tog = tr.querySelector('.toggle');
    if (tog) tog.addEventListener('click', async () => {
      try {
        await api(`/api/cameras/${c.id}/recording`, { method: 'POST', body: JSON.stringify({ recording: !c.recording }) });
      } catch (e) { alert(e.message); }
      loadCameras();
    });
    const edit = tr.querySelector('.edit');
    if (edit) edit.addEventListener('click', () => editCam(c));
    tr.querySelector('.snap').addEventListener('click', async () => {
      try {
        const res = await api(`/api/cameras/${c.id}/snapshot`);
        downloadBlob(await res.blob(), `${c.name.replace(/[^\w.-]+/g, '_')}-${Date.now()}.jpg`);
      } catch (e) { alert(e.message); }
    });
    const del = tr.querySelector('.del');
    if (del) del.addEventListener('click', async () => {
      if (!confirm(`Delete camera "${c.name}"? Recordings stay on disk.`)) return;
      try { await api(`/api/cameras/${c.id}`, { method: 'DELETE' }); } catch (e) { alert(e.message); return; }
      loadCameras();
    });
    rows.appendChild(tr);
  }
}

function resetCamForm() {
  $('#cam-form').reset();
  $('#cam-id').value = '';
  $('#cam-retention').value = '0';
  $('#cam-sensitivity').value = '50';
  $('#cam-recording').checked = true;
  $('#cam-sched-use').checked = false;
  $('#cam-sched-wrap').classList.add('hidden');
  camSchedGrid.set(EMPTY_SCHED);
  $('#cam-form-title').textContent = 'Add camera';
  $('#cam-cancel').classList.add('hidden');
  setStatus('#cam-status', '');
}

function editCam(c) {
  $('#cam-id').value = c.id;
  $('#cam-name').value = c.name;
  $('#cam-url').value = c.rtsp_url;
  $('#cam-retention').value = c.retention_days ?? 0;
  $('#cam-sensitivity').value = c.motion_sensitivity;
  $('#cam-recording').checked = c.recording;
  $('#cam-motion-enabled').checked = c.motion_enabled;
  $('#cam-sched-use').checked = !!c.schedule;
  $('#cam-sched-wrap').classList.toggle('hidden', !c.schedule);
  camSchedGrid.set(c.schedule || EMPTY_SCHED);
  $('#cam-form-title').textContent = 'Edit camera';
  $('#cam-cancel').classList.remove('hidden');
  setStatus('#cam-status', '');
  $('#cam-form').scrollIntoView({ behavior: 'smooth', block: 'start' });
}

$('#cam-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const id = $('#cam-id').value;
  const payload = {
    name: $('#cam-name').value.trim(),
    rtsp_url: $('#cam-url').value.trim(),
    recording: $('#cam-recording').checked,
    retention_days: Number($('#cam-retention').value) || 0,
    motion_enabled: $('#cam-motion-enabled').checked,
    motion_sensitivity: Number($('#cam-sensitivity').value) || 50,
    schedule: $('#cam-sched-use').checked ? camSchedGrid.get() : '',
  };
  try {
    if (id) await api('/api/cameras/' + id, { method: 'PUT', body: JSON.stringify(payload) });
    else await api('/api/cameras', { method: 'POST', body: JSON.stringify(payload) });
    resetCamForm();
    await loadCameras();
    setStatus('#cam-status', 'Saved', 'ok');
  } catch (e) { setStatus('#cam-status', e.message, 'err'); }
});

$('#cam-cancel').addEventListener('click', resetCamForm);
$('#cam-sched-use').addEventListener('change', () => {
  $('#cam-sched-wrap').classList.toggle('hidden', !$('#cam-sched-use').checked);
});
$('#cam-sched-clear').addEventListener('click', () => camSchedGrid.fill('0'));
$('#cam-sched-cont').addEventListener('click', () => camSchedGrid.fill('1'));
$('#cam-sched-motion').addEventListener('click', () => camSchedGrid.fill('2'));

// ---- recordings / playback ----

async function loadRecordings() {
  const rows = $('#rec-rows');
  const camId = $('#rec-camera').value;
  let recs;
  try {
    recs = await (await api('/api/recordings?limit=200' + (camId ? '&camera_id=' + encodeURIComponent(camId) : ''))).json();
  } catch (e) { if (e.message !== 'unauthorized') alert(e.message); return; }
  const manage = can('manage_cameras');
  rows.innerHTML = '';
  if (!recs.length) {
    rows.innerHTML = '<tr><td colspan="4" class="hint">No recordings.</td></tr>';
    return;
  }
  for (const r of recs) {
    const tr = document.createElement('tr');
    const url = '/' + r.path;
    tr.innerHTML =
      `<td>${esc(camName(r.camera_id))}</td><td>${esc(fmtClock(r.started_at))}</td>` +
      `<td>${(r.size / 1048576).toFixed(1)} MB${r.locked ? ' 🔒' : ''}</td>` +
      `<td><button class="mini play">Play</button> ` +
      `<a class="mini" href="${esc(url)}" download>Download</a> ` +
      `<button class="mini lock">${r.locked ? 'Unlock' : 'Lock'}</button>` +
      `${manage ? ' <button class="mini danger del">Delete</button>' : ''}</td>`;
    tr.querySelector('.play').addEventListener('click', () => openPlayer(r));
    tr.querySelector('.lock').addEventListener('click', async () => {
      try {
        await api(`/api/recordings/${r.id}/lock`, { method: 'POST', body: JSON.stringify({ locked: !r.locked }) });
      } catch (e) { alert(e.message); return; }
      if (currentRec && currentRec.id === r.id) currentRec.locked = !r.locked;
      updatePlayerMeta();
      loadRecordings();
    });
    const del = tr.querySelector('.del');
    if (del) del.addEventListener('click', async () => {
      if (!confirm('Delete this recording?')) return;
      try { await api(`/api/recordings/${r.id}`, { method: 'DELETE' }); } catch (e) { alert(e.message); return; }
      if (currentRec && currentRec.id === r.id) closePlayer();
      loadRecordings();
    });
    rows.appendChild(tr);
  }
}

$('#rec-refresh').addEventListener('click', loadRecordings);
$('#rec-camera').addEventListener('change', loadRecordings);

function updatePlayerMeta() {
  if (!currentRec) return;
  $('#player-title').textContent = `${camName(currentRec.camera_id)} — ${fmtClock(currentRec.started_at)}`;
  $('#player-lock-badge').classList.toggle('hidden', !currentRec.locked);
  $('#rec-lock').textContent = currentRec.locked ? 'Unlock' : 'Lock';
  const dl = $('#rec-download');
  dl.href = '/' + currentRec.path;
  dl.download = currentRec.path.split('/').pop() || 'recording.mp4';
  $('#rec-delete').classList.toggle('hidden', !can('manage_cameras'));
}

function closePlayer() {
  const v = $('#rec-player');
  if (v) { v.pause(); v.removeAttribute('src'); v.load(); }
  currentRec = null;
  clipEvents = [];
  clipBookmarks = [];
  const panel = $('#player-panel');
  if (panel) panel.classList.add('hidden');
}

function videoDuration() {
  const v = $('#rec-player');
  return Number.isFinite(v.duration) && v.duration > 0 ? v.duration : 0;
}

function seek(sec) {
  const v = $('#rec-player');
  const dur = videoDuration();
  const max = dur ? Math.max(0, dur - 0.05) : Math.max(0, sec);
  v.currentTime = Math.max(0, Math.min(sec, max));
}

async function openPlayer(rec) {
  currentRec = rec;
  $('#player-panel').classList.remove('hidden');
  const v = $('#rec-player');
  v.pause();
  v.src = '/' + rec.path;
  v.playbackRate = Number($('#rec-speed').value) || 1;
  v.load();
  updatePlayerMeta();
  $('#player-time').textContent = '0:00 / 0:00';
  clipEvents = [];
  clipBookmarks = [];
  $('#clip-events').innerHTML = '<span class="hint">Loading…</span>';
  $('#bm-list').innerHTML = '<span class="hint">Loading…</span>';
  renderTimeline();
  v.play().catch(() => {});
  loadClipEvents();
  loadBookmarks();
}

async function loadClipEvents() {
  if (!currentRec) return;
  const rec = currentRec;
  let events;
  try {
    events = await (await api('/api/events?limit=500&camera_id=' + encodeURIComponent(rec.camera_id))).json();
  } catch (e) { return; }
  if (!currentRec || currentRec.id !== rec.id) return;
  clipEvents = events;
  renderClipEvents();
  renderTimeline();
}

function renderClipEvents() {
  const box = $('#clip-events');
  if (!currentRec) return;
  const dur = videoDuration();
  const startMs = Date.parse(currentRec.started_at);
  const items = [];
  for (const ev of clipEvents) {
    const off = (Date.parse(ev.created_at) - startMs) / 1000;
    if (!Number.isFinite(off) || off < -1 || (dur && off > dur + 1)) continue;
    items.push({ off: Math.max(0, off), ev });
  }
  if (!items.length) { box.innerHTML = '<span class="hint">No events during this clip.</span>'; return; }
  box.innerHTML = '';
  for (const { off, ev } of items) {
    const row = document.createElement('div');
    row.className = 'clip-item';
    row.innerHTML =
      `<span><strong>${esc(fmtSec(off))}</strong> ${esc(EVENT_LABELS[ev.kind] || ev.kind)}` +
      `${ev.detail ? ' — ' + esc(ev.detail) : ''}</span><button class="mini">Jump</button>`;
    row.querySelector('button').addEventListener('click', () => seek(off));
    box.appendChild(row);
  }
}

async function loadBookmarks() {
  if (!currentRec) return;
  const recId = currentRec.id;
  let bms;
  try { bms = await (await api(`/api/recordings/${recId}/bookmarks`)).json(); } catch (e) { return; }
  if (!currentRec || currentRec.id !== recId) return;
  clipBookmarks = bms;
  renderBookmarks();
  renderTimeline();
}

function renderBookmarks() {
  const box = $('#bm-list');
  if (!clipBookmarks.length) { box.innerHTML = '<span class="hint">No bookmarks yet.</span>'; return; }
  box.innerHTML = '';
  for (const bm of clipBookmarks) {
    const row = document.createElement('div');
    row.className = 'clip-item';
    row.innerHTML =
      `<span><strong>${esc(fmtSec(bm.at_seconds))}</strong> ${esc(bm.label)} ` +
      `<span class="hint">— ${esc(bm.created_by)}</span></span>` +
      `<span><button class="mini go">Jump</button> <button class="mini danger rm">Delete</button></span>`;
    row.querySelector('.go').addEventListener('click', () => seek(bm.at_seconds));
    row.querySelector('.rm').addEventListener('click', async () => {
      try { await api(`/api/bookmarks/${bm.id}`, { method: 'DELETE' }); } catch (e) { alert(e.message); return; }
      loadBookmarks();
    });
    box.appendChild(row);
  }
}

function renderTimeline() {
  const wrap = $('#timeline-marks');
  wrap.innerHTML = '';
  if (!currentRec) return;
  const dur = videoDuration();
  if (!dur) return;
  const startMs = Date.parse(currentRec.started_at);
  const addMark = (sec, cls, title) => {
    if (!Number.isFinite(sec) || sec < 0 || sec > dur) return;
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'tl-mark' + (cls ? ' ' + cls : '');
    b.style.left = (sec / dur * 100) + '%';
    b.title = title;
    b.addEventListener('click', (ev) => { ev.stopPropagation(); seek(sec); });
    wrap.appendChild(b);
  };
  for (const ev of clipEvents) {
    const off = (Date.parse(ev.created_at) - startMs) / 1000;
    if (!Number.isFinite(off)) continue;
    addMark(off, '', `${EVENT_LABELS[ev.kind] || ev.kind} @ ${fmtSec(off)}${ev.detail ? ' — ' + ev.detail : ''}`);
  }
  for (const bm of clipBookmarks) addMark(bm.at_seconds, 'bookmark', `Bookmark: ${bm.label} @ ${fmtSec(bm.at_seconds)}`);
}

const playerVideo = $('#rec-player');
playerVideo.addEventListener('loadedmetadata', () => { renderTimeline(); renderClipEvents(); });
playerVideo.addEventListener('durationchange', () => { renderTimeline(); renderClipEvents(); });
playerVideo.addEventListener('play', () => { $('#play-pause').textContent = 'Pause'; });
playerVideo.addEventListener('pause', () => { $('#play-pause').textContent = 'Play'; });
playerVideo.addEventListener('timeupdate', () => {
  const dur = Number.isFinite(playerVideo.duration) ? playerVideo.duration : 0;
  $('#player-time').textContent = `${fmtSec(playerVideo.currentTime)} / ${fmtSec(dur)}`;
});

$('#play-pause').addEventListener('click', () => {
  if (!currentRec) return;
  if (playerVideo.paused) playerVideo.play().catch(() => {});
  else playerVideo.pause();
});
$('#step-back').addEventListener('click', () => {
  if (!currentRec) return;
  playerVideo.pause();
  playerVideo.currentTime = Math.max(0, playerVideo.currentTime - 1 / 30);
});
$('#step-fwd').addEventListener('click', () => {
  if (!currentRec) return;
  playerVideo.pause();
  playerVideo.currentTime = playerVideo.currentTime + 1 / 30;
});
$('#rec-speed').addEventListener('change', () => { playerVideo.playbackRate = Number($('#rec-speed').value) || 1; });
$('#timeline').addEventListener('click', (ev) => {
  if (!currentRec) return;
  const dur = videoDuration();
  if (!dur) return;
  const rect = $('#timeline').getBoundingClientRect();
  const frac = Math.max(0, Math.min(1, (ev.clientX - rect.left) / rect.width));
  seek(frac * dur);
});
$('#rec-lock').addEventListener('click', async () => {
  if (!currentRec) return;
  const next = !currentRec.locked;
  try {
    await api(`/api/recordings/${currentRec.id}/lock`, { method: 'POST', body: JSON.stringify({ locked: next }) });
  } catch (e) { alert(e.message); return; }
  if (!currentRec) return;
  currentRec.locked = next;
  updatePlayerMeta();
  loadRecordings();
});
$('#rec-delete').addEventListener('click', async () => {
  if (!currentRec) return;
  if (!confirm('Delete this recording?')) return;
  const id = currentRec.id;
  try { await api(`/api/recordings/${id}`, { method: 'DELETE' }); } catch (e) { alert(e.message); return; }
  closePlayer();
  loadRecordings();
});
$('#bm-add').addEventListener('click', async () => {
  if (!currentRec) return;
  const label = $('#bm-label').value.trim();
  if (!label) { alert('Enter a bookmark label first.'); return; }
  const at = Math.max(0, Math.round(playerVideo.currentTime * 1000) / 1000);
  try {
    await api(`/api/recordings/${currentRec.id}/bookmarks`, {
      method: 'POST',
      body: JSON.stringify({ at_seconds: at, label }),
    });
  } catch (e) { alert(e.message); return; }
  $('#bm-label').value = '';
  loadBookmarks();
});
$('#bm-label').addEventListener('keydown', (ev) => {
  if (ev.key === 'Enter') { ev.preventDefault(); $('#bm-add').click(); }
});

// ---- events ----

async function loadEvents() {
  let events;
  try { events = await (await api('/api/events?limit=200')).json(); } catch (e) { return; }
  const rows = $('#event-rows');
  rows.innerHTML = '';
  if (!events.length) {
    rows.innerHTML = '<tr><td colspan="4" class="hint">No events yet.</td></tr>';
    return;
  }
  for (const ev of events) {
    const tr = document.createElement('tr');
    tr.innerHTML = `<td>${esc(fmtClock(ev.created_at))}</td><td></td><td></td><td></td>`;
    tr.children[1].textContent = camName(ev.camera_id);
    tr.children[2].textContent = EVENT_LABELS[ev.kind] || ev.kind;
    tr.children[3].textContent = ev.detail || '';
    rows.appendChild(tr);
  }
}

$('#events-refresh').addEventListener('click', loadEvents);

// ---- action rules ----

function syncRuleButtons() {
  $('#rule-add-trigger').disabled = $('#rule-triggers').children.length >= 5;
  $('#rule-add-action').disabled = $('#rule-actions').children.length >= 5;
}

function addTriggerRow(t = {}) {
  const box = $('#rule-triggers');
  if (box.children.length >= 5) return;
  const row = document.createElement('div');
  row.className = 'row-editor';
  row.innerHTML =
    `<label>Trigger <select class="t-kind">${RULE_TRIGGER_KINDS.map(([k, l]) => `<option value="${k}">${esc(l)}</option>`).join('')}</select></label>` +
    `<label class="t-cam-wrap">Camera <select class="t-cam">${camOptionsHtml(t.camera_id || '')}</select></label>` +
    `<label>Min interval (s) <input type="number" class="t-int" min="0" max="86400" value="0"></label>` +
    `<button type="button" class="mini danger t-del">Remove</button>`;
  box.appendChild(row);
  const kindSel = row.querySelector('.t-kind');
  const camWrap = row.querySelector('.t-cam-wrap');
  kindSel.value = t.kind || 'motion';
  const syncKind = () => camWrap.classList.toggle('hidden', kindSel.value === 'webhook');
  syncKind();
  kindSel.addEventListener('change', syncKind);
  row.querySelector('.t-int').value = t.min_interval ?? 0;
  row.querySelector('.t-del').addEventListener('click', () => { row.remove(); syncRuleButtons(); });
  syncRuleButtons();
}

function addActionRow(a = {}) {
  const box = $('#rule-actions');
  if (box.children.length >= 5) return;
  const row = document.createElement('div');
  row.className = 'row-editor';
  row.innerHTML =
    `<label>Action <select class="a-type">${RULE_ACTION_TYPES.map(([k, l]) => `<option value="${k}">${esc(l)}</option>`).join('')}</select></label>` +
    `<label class="a-cam-wrap">Camera <select class="a-cam">${camOptionsHtml(a.camera_id || '')}</select></label>` +
    `<label class="a-dur-wrap">Duration (s) <input type="number" class="a-dur" min="1" max="3600" value="30"></label>` +
    `<label class="a-msg-wrap">Message <input type="text" class="a-msg grow" maxlength="500" placeholder="Optional notification text"></label>` +
    `<label class="a-url-wrap">URL <input type="text" class="a-url grow" maxlength="500" placeholder="https://example.com/hook"></label>` +
    `<button type="button" class="mini danger a-del">Remove</button>`;
  box.appendChild(row);
  const typeSel = row.querySelector('.a-type');
  typeSel.value = a.type || 'record';
  const syncType = () => {
    const t = typeSel.value;
    row.querySelector('.a-cam-wrap').classList.toggle('hidden', t === 'webhook');
    row.querySelector('.a-dur-wrap').classList.toggle('hidden', t !== 'record');
    row.querySelector('.a-msg-wrap').classList.toggle('hidden', t !== 'notify');
    row.querySelector('.a-url-wrap').classList.toggle('hidden', t !== 'webhook');
  };
  syncType();
  typeSel.addEventListener('change', syncType);
  row.querySelector('.a-dur').value = a.duration_seconds ?? 30;
  row.querySelector('.a-msg').value = a.message || '';
  row.querySelector('.a-url').value = a.url || '';
  row.querySelector('.a-del').addEventListener('click', () => { row.remove(); syncRuleButtons(); });
  syncRuleButtons();
}

function syncRuleType() {
  const scheduled = $('#rule-type').value === '1';
  $('#rule-triggers-wrap').classList.toggle('hidden', scheduled);
  const use = $('#rule-sched-use');
  if (scheduled) {
    use.checked = true;
    use.disabled = true;
    $('#rule-sched-label').textContent = 'Firing schedule (required)';
    $('#rule-sched-wrap').classList.remove('hidden');
  } else {
    use.disabled = false;
    $('#rule-sched-label').textContent = 'Limit to active schedule (optional)';
    $('#rule-sched-wrap').classList.toggle('hidden', !use.checked);
  }
}

function resetRuleForm() {
  $('#rule-id').value = '';
  $('#rule-name').value = '';
  $('#rule-enabled').checked = true;
  $('#rule-type').value = '0';
  $('#rule-triggers').innerHTML = '';
  $('#rule-actions').innerHTML = '';
  $('#rule-sched-use').checked = false;
  ruleSchedGrid.set(EMPTY_SCHED);
  syncRuleType();
  $('#rule-form-title').textContent = 'Add action rule';
  $('#rule-cancel').classList.add('hidden');
  setStatus('#rule-status', '');
}

function ruleScheduleText(sched) {
  if (!sched) return 'always';
  let active = 0;
  for (const ch of sched) if (ch === '1') active++;
  if (active === SCHED_LEN) return 'all week';
  if (active === 0) return 'never';
  return `${active / 2}h/week active`;
}

function describeAction(a) {
  switch (a.type) {
    case 'record': return `record ${camName(a.camera_id)} for ${a.duration_seconds ?? 30}s (continuous override)`;
    case 'snapshot': return `snapshot ${camName(a.camera_id)}`;
    case 'notify': return `notify${a.message ? ` "${a.message}"` : ''}`;
    case 'webhook': return `webhook ${a.url || ''}`;
    default: return a.type;
  }
}

function ruleCard(r) {
  const card = document.createElement('div');
  card.className = 'card' + (r.enabled ? '' : ' disabled');
  const parts = [];
  parts.push(
    `<div class="card-head"><span class="card-title">${esc(r.name)}</span>` +
    `<span class="badge">${r.rule_type === 1 ? 'scheduled' : 'triggered'}${r.enabled ? '' : ' · disabled'}</span></div>`
  );
  if (r.rule_type === 0) {
    parts.push('<div class="card-meta">Triggers:</div><ul class="rule-list">' +
      r.triggers.map((t) =>
        `<li>${esc(TRIGGER_LABELS[t.kind] || t.kind)}${t.camera_id ? ' — ' + esc(camName(t.camera_id)) : ''}` +
        `${t.min_interval ? ` (min ${esc(t.min_interval)}s)` : ''}</li>`).join('') + '</ul>');
  }
  parts.push('<div class="card-meta">Actions:</div><ul class="rule-list">' +
    r.actions.map((a) => `<li>${esc(describeAction(a))}</li>`).join('') + '</ul>');
  parts.push(`<div class="card-meta">Schedule: ${esc(ruleScheduleText(r.schedule))}</div>`);
  if (r.rule_type === 0) {
    const hook = location.origin + '/hooks/' + r.webhook_token;
    parts.push(
      `<div class="card-meta">Inbound webhook: <span class="mono">${esc(hook)}</span> ` +
      `<button type="button" class="mini copy-hook">Copy</button></div>`
    );
  }
  parts.push('<div class="card-actions"><button class="mini edit">Edit</button><button class="mini danger del">Delete</button></div>');
  card.innerHTML = parts.join('');
  const copy = card.querySelector('.copy-hook');
  if (copy) copy.addEventListener('click', async () => {
    const url = location.origin + '/hooks/' + r.webhook_token;
    try {
      await navigator.clipboard.writeText(url);
      setStatus('#rule-status', 'Webhook URL copied', 'ok');
    } catch (e) { prompt('Copy webhook URL:', url); }
  });
  card.querySelector('.edit').addEventListener('click', () => editRule(r));
  card.querySelector('.del').addEventListener('click', async () => {
    if (!confirm(`Delete rule "${r.name}"?`)) return;
    try { await api('/api/rules/' + r.id, { method: 'DELETE' }); } catch (e) { alert(e.message); return; }
    loadRules();
  });
  return card;
}

async function loadRules() {
  await refreshCameraCache();
  let rules;
  try { rules = await (await api('/api/rules')).json(); } catch (e) {
    if (e.message !== 'unauthorized') setStatus('#rule-status', e.message, 'err');
    return;
  }
  const box = $('#rule-list');
  box.innerHTML = '';
  if (!rules.length) { box.innerHTML = '<p class="hint">No action rules yet.</p>'; return; }
  for (const r of rules) box.appendChild(ruleCard(r));
}

function editRule(r) {
  $('#rule-id').value = r.id;
  $('#rule-name').value = r.name;
  $('#rule-enabled').checked = r.enabled;
  $('#rule-type').value = String(r.rule_type);
  $('#rule-triggers').innerHTML = '';
  $('#rule-actions').innerHTML = '';
  for (const t of r.triggers) addTriggerRow(t);
  for (const a of r.actions) addActionRow(a);
  ruleSchedGrid.set(r.schedule || EMPTY_SCHED);
  $('#rule-sched-use').checked = !!r.schedule;
  syncRuleType();
  $('#rule-form-title').textContent = 'Edit rule';
  $('#rule-cancel').classList.remove('hidden');
  setStatus('#rule-status', '');
  $('#rule-form').scrollIntoView({ behavior: 'smooth', block: 'start' });
}

$('#rule-type').addEventListener('change', syncRuleType);
$('#rule-sched-use').addEventListener('change', () => {
  if ($('#rule-type').value !== '1') {
    $('#rule-sched-wrap').classList.toggle('hidden', !$('#rule-sched-use').checked);
  }
});
$('#rule-sched-clear').addEventListener('click', () => ruleSchedGrid.fill('0'));
$('#rule-sched-all').addEventListener('click', () => ruleSchedGrid.fill('1'));
$('#rule-add-trigger').addEventListener('click', () => addTriggerRow());
$('#rule-add-action').addEventListener('click', () => addActionRow());
$('#rule-cancel').addEventListener('click', resetRuleForm);

$('#rule-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const type = Number($('#rule-type').value);
  const useSched = $('#rule-sched-use').checked;
  const triggers = [...document.querySelectorAll('#rule-triggers .row-editor')].map((row) => {
    const kind = row.querySelector('.t-kind').value;
    return {
      kind,
      camera_id: kind === 'webhook' ? null : (row.querySelector('.t-cam').value || null),
      min_interval: Number(row.querySelector('.t-int').value) || 0,
    };
  });
  const actions = [...document.querySelectorAll('#rule-actions .row-editor')].map((row) => {
    const at = row.querySelector('.a-type').value;
    const a = { type: at };
    if (at !== 'webhook') a.camera_id = row.querySelector('.a-cam').value || null;
    if (at === 'record') a.duration_seconds = Number(row.querySelector('.a-dur').value) || 30;
    if (at === 'notify') a.message = row.querySelector('.a-msg').value.trim();
    if (at === 'webhook') a.url = row.querySelector('.a-url').value.trim();
    return a;
  });
  const payload = {
    name: $('#rule-name').value.trim(),
    enabled: $('#rule-enabled').checked,
    rule_type: type,
    triggers: type === 1 ? [] : triggers,
    actions,
    schedule: (type === 1 || useSched) ? ruleSchedGrid.get() : '',
  };
  const id = $('#rule-id').value;
  try {
    if (id) await api('/api/rules/' + id, { method: 'PUT', body: JSON.stringify(payload) });
    else await api('/api/rules', { method: 'POST', body: JSON.stringify(payload) });
    resetRuleForm();
    await loadRules();
    setStatus('#rule-status', 'Saved', 'ok');
  } catch (e) { setStatus('#rule-status', e.message, 'err'); }
});

// ---- notifications ----

function fillEmailForm(e) {
  $('#email-enabled').checked = !!e.enabled;
  $('#email-host').value = e.smtp_host || '';
  $('#email-port').value = e.smtp_port || 587;
  $('#email-security').value = e.security || 'starttls';
  $('#email-username').value = e.username || '';
  $('#email-password').value = '';
  $('#email-password').placeholder = e.password === SECRET_MASK ? 'unchanged (configured)' : 'not set';
  $('#email-from').value = e.from_address || '';
  $('#email-from-name').value = e.from_name || '';
  $('#email-prefix').value = e.subject_prefix || '';
  $('#email-attach').checked = !!e.attach_snapshot;
  $('#email-recipients').value = (e.recipients || []).join('\n');
}

function fillPushForm(p) {
  $('#push-enabled').checked = !!p.enabled;
  $('#push-url').value = p.url || '';
  $('#push-token').value = '';
  $('#push-token').placeholder = p.token === SECRET_MASK ? 'unchanged (configured)' : 'optional';
}

async function loadNotifications() {
  let data;
  try { data = await (await api('/api/notifications')).json(); } catch (e) {
    if (e.message !== 'unauthorized') alert(e.message);
    return;
  }
  fillEmailForm(data.email);
  fillPushForm(data.push);
  renderWebhooks(data.webhooks);
  renderNotificationRules(data.rules);
}

$('#email-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const body = {
    enabled: $('#email-enabled').checked,
    smtp_host: $('#email-host').value.trim(),
    smtp_port: Number($('#email-port').value) || 587,
    security: $('#email-security').value,
    username: $('#email-username').value.trim(),
    password: $('#email-password').value,
    from_address: $('#email-from').value.trim(),
    from_name: $('#email-from-name').value.trim(),
    subject_prefix: $('#email-prefix').value.trim(),
    recipients: $('#email-recipients').value.split(/[\n,;]+/).map((s) => s.trim()).filter(Boolean),
    attach_snapshot: $('#email-attach').checked,
  };
  try {
    const v = await (await api('/api/notifications/email', { method: 'PUT', body: JSON.stringify(body) })).json();
    fillEmailForm(v.email);
    setStatus('#email-status', 'Saved', 'ok');
  } catch (e) { setStatus('#email-status', e.message, 'err'); }
});

$('#email-test').addEventListener('click', async () => {
  setStatus('#email-status', 'Sending test email…');
  try {
    await api('/api/notifications/email/test', { method: 'POST' });
    setStatus('#email-status', 'Test email sent', 'ok');
  } catch (e) { setStatus('#email-status', e.message, 'err'); }
});

$('#push-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const body = {
    enabled: $('#push-enabled').checked,
    url: $('#push-url').value.trim(),
    token: $('#push-token').value,
  };
  try {
    const v = await (await api('/api/notifications/push', { method: 'PUT', body: JSON.stringify(body) })).json();
    fillPushForm(v.push);
    setStatus('#push-status', 'Saved', 'ok');
  } catch (e) { setStatus('#push-status', e.message, 'err'); }
});

$('#push-test').addEventListener('click', async () => {
  setStatus('#push-status', 'Sending test push…');
  try {
    await api('/api/notifications/push/test', { method: 'POST' });
    setStatus('#push-status', 'Test push sent', 'ok');
  } catch (e) { setStatus('#push-status', e.message, 'err'); }
});

function renderWebhooks(webhooks) {
  const rows = $('#webhook-rows');
  rows.innerHTML = '';
  if (!webhooks || !webhooks.length) {
    rows.innerHTML = '<tr><td colspan="4" class="hint">No webhooks yet.</td></tr>';
    return;
  }
  for (const w of webhooks) {
    const tr = document.createElement('tr');
    tr.innerHTML =
      `<td>${esc(w.name)}</td><td class="mono">${esc(w.url)}</td><td>${w.enabled ? 'Yes' : 'No'}</td>` +
      `<td><button class="mini edit">Edit</button> <button class="mini test">Test</button> ` +
      `<button class="mini danger del">Delete</button></td>`;
    tr.querySelector('.edit').addEventListener('click', () => {
      $('#webhook-id').value = w.id;
      $('#webhook-name').value = w.name;
      $('#webhook-url').value = w.url;
      $('#webhook-enabled').checked = w.enabled;
      $('#webhook-save').textContent = 'Save webhook';
      $('#webhook-cancel').classList.remove('hidden');
      setStatus('#webhook-status', '');
    });
    tr.querySelector('.test').addEventListener('click', async () => {
      setStatus('#webhook-status', `Testing ${w.name}…`);
      try {
        await api(`/api/notifications/webhooks/${w.id}/test`, { method: 'POST' });
        setStatus('#webhook-status', 'Test sent', 'ok');
      } catch (e) { setStatus('#webhook-status', e.message, 'err'); }
    });
    tr.querySelector('.del').addEventListener('click', async () => {
      if (!confirm(`Delete webhook "${w.name}"?`)) return;
      try { await api(`/api/notifications/webhooks/${w.id}`, { method: 'DELETE' }); } catch (e) { alert(e.message); return; }
      if ($('#webhook-id').value === String(w.id)) resetWebhookForm();
      reloadWebhooks();
    });
    rows.appendChild(tr);
  }
}

function resetWebhookForm() {
  $('#webhook-form').reset();
  $('#webhook-id').value = '';
  $('#webhook-enabled').checked = true;
  $('#webhook-save').textContent = 'Add webhook';
  $('#webhook-cancel').classList.add('hidden');
  setStatus('#webhook-status', '');
}

async function reloadWebhooks() {
  try {
    const data = await (await api('/api/notifications')).json();
    renderWebhooks(data.webhooks);
  } catch (e) {}
}

$('#webhook-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const id = $('#webhook-id').value;
  const body = {
    name: $('#webhook-name').value.trim(),
    url: $('#webhook-url').value.trim(),
    enabled: $('#webhook-enabled').checked,
  };
  try {
    if (id) await api('/api/notifications/webhooks/' + id, { method: 'PUT', body: JSON.stringify(body) });
    else await api('/api/notifications/webhooks', { method: 'POST', body: JSON.stringify(body) });
    resetWebhookForm();
    await reloadWebhooks();
    setStatus('#webhook-status', 'Saved', 'ok');
  } catch (e) { setStatus('#webhook-status', e.message, 'err'); }
});
$('#webhook-cancel').addEventListener('click', resetWebhookForm);

function renderNotificationRules(rules) {
  const box = $('#notif-rules');
  box.innerHTML = '';
  const byKind = Object.fromEntries(rules.map((r) => [r.event_kind, r]));
  const channels = ['email', 'webhook', 'push'];
  for (const kind of NOTIF_KINDS) {
    const r = byKind[kind] || {
      event_kind: kind, enabled: true, channels: [], min_interval: 0, schedule: '', subject: '', message: '',
    };
    const card = document.createElement('div');
    card.className = 'card notif-card' + (r.enabled ? '' : ' disabled');
    card.dataset.kind = kind;
    const hasSched = !!r.schedule && r.schedule.length === SCHED_LEN;
    card.innerHTML =
      `<div class="card-head"><span class="card-title">${esc(NOTIF_KIND_LABELS[kind] || kind)}</span>` +
      `<label class="check"><input type="checkbox" class="nr-enabled"${r.enabled ? ' checked' : ''}> Enabled</label></div>` +
      `<div class="form-grid">` +
      `<label>Min interval (s, 0 = immediate) <input type="number" class="nr-min" min="0" max="86400" value="${Number(r.min_interval) || 0}"></label>` +
      `<label>Subject template <input type="text" class="nr-subject" maxlength="200" value="${esc(r.subject)}"></label>` +
      `<label class="full">Message template <textarea class="nr-message" rows="2" maxlength="2000">${esc(r.message)}</textarea></label>` +
      `<div class="full chips">${channels.map((ch) =>
        `<label class="check"><input type="checkbox" class="nr-ch" value="${ch}"${(r.channels || []).includes(ch) ? ' checked' : ''}> ${ch}</label>`).join('')}</div>` +
      `<label class="check full"><input type="checkbox" class="nr-sched-use"${hasSched ? ' checked' : ''}> Mute schedule (1 = notify, 0 = muted)</label>` +
      `<div class="sched-box full nr-sched-wrap${hasSched ? '' : ' hidden'}"></div>` +
      `<div class="form-actions full"><button type="button" class="nr-save">Save</button><span class="status nr-status"></span></div>` +
      `</div>`;
    box.appendChild(card);
    const schedWrap = card.querySelector('.nr-sched-wrap');
    const grid = makeScheduleGrid(
      schedWrap,
      hasSched ? r.schedule : '1'.repeat(SCHED_LEN),
      1,
    );
    const schedUse = card.querySelector('.nr-sched-use');
    schedUse.addEventListener('change', () => schedWrap.classList.toggle('hidden', !schedUse.checked));
    card.querySelector('.nr-save').addEventListener('click', async () => {
      const status = card.querySelector('.nr-status');
      const payload = {
        enabled: card.querySelector('.nr-enabled').checked,
        channels: [...card.querySelectorAll('.nr-ch:checked')].map((c) => c.value),
        min_interval: Number(card.querySelector('.nr-min').value) || 0,
        schedule: schedUse.checked ? grid.get() : '',
        subject: card.querySelector('.nr-subject').value.trim(),
        message: card.querySelector('.nr-message').value.trim(),
      };
      try {
        await api('/api/notifications/rules/' + encodeURIComponent(kind), { method: 'PUT', body: JSON.stringify(payload) });
        card.classList.toggle('disabled', !payload.enabled);
        setStatus(status, 'Saved', 'ok');
      } catch (e) { setStatus(status, e.message, 'err'); }
    });
  }
}

// ---- users (admin only) ----

function renderPermsGrid() {
  const box = $('#user-perms');
  box.innerHTML = '';
  if (!camerasCache.length) {
    box.innerHTML = '<span class="hint">No cameras yet.</span>';
    return;
  }
  const bits = [[1, 'Live'], [2, 'Playback'], [4, 'Record'], [8, 'Snapshot']];
  for (const cam of camerasCache) {
    const mask = permsState.get(cam.id) || 0;
    const row = document.createElement('div');
    row.className = 'perm-row';
    row.innerHTML = `<span class="perm-cam">${esc(cam.name)}</span>` + bits.map(([b, label]) =>
      `<label><input type="checkbox" class="perm-bit" data-bit="${b}"${(mask & b) ? ' checked' : ''}> ${label}</label>`).join('');
    row.querySelectorAll('.perm-bit').forEach((cb) => cb.addEventListener('change', () => {
      let m = 0;
      row.querySelectorAll('.perm-bit:checked').forEach((c) => { m |= Number(c.dataset.bit); });
      if (m) permsState.set(cam.id, m);
      else permsState.delete(cam.id);
    }));
    box.appendChild(row);
  }
}

function permSummary(u) {
  if (u.role === 'admin' || u.role === 'site_admin') return 'All cameras';
  const perms = (u.permissions || []).filter((p) => p.privilege);
  if (!perms.length) return 'None';
  const bits = [[1, 'L'], [2, 'P'], [4, 'R'], [8, 'S']];
  return perms.map((p) => {
    const flags = bits.filter(([b]) => p.privilege & b).map(([, l]) => l).join('');
    return `${camName(p.camera_id)} (${flags})`;
  }).join(', ');
}

function renderUsersTable(users) {
  const rows = $('#user-rows');
  rows.innerHTML = '';
  if (!users.length) {
    rows.innerHTML = '<tr><td colspan="5" class="hint">No users yet.</td></tr>';
    return;
  }
  for (const u of users) {
    const tr = document.createElement('tr');
    const self = currentUser && u.id === currentUser.id;
    tr.innerHTML =
      `<td>${esc(u.username)}${self ? ' <span class="hint">(you)</span>' : ''}</td>` +
      `<td>${esc(u.role)}</td><td>${u.enabled ? 'Yes' : 'No'}</td>` +
      `<td>${esc(permSummary(u))}</td>` +
      `<td><button class="mini edit">Edit</button>` +
      `${self ? '' : ' <button class="mini danger del">Delete</button>'}</td>`;
    tr.querySelector('.edit').addEventListener('click', () => editUser(u));
    const del = tr.querySelector('.del');
    if (del) del.addEventListener('click', async () => {
      if (!confirm(`Delete user "${u.username}"?`)) return;
      try { await api(`/api/users/${u.id}`, { method: 'DELETE' }); } catch (e) { alert(e.message); return; }
      if (editingUserId === u.id) resetUserForm();
      loadUsers();
    });
    rows.appendChild(tr);
  }
}

async function loadUsers() {
  await refreshCameraCache();
  let users;
  try { users = await (await api('/api/users')).json(); } catch (e) {
    if (e.message !== 'unauthorized') setStatus('#user-status', e.message, 'err');
    return;
  }
  renderUsersTable(users);
  renderPermsGrid();
}

function resetUserForm() {
  $('#user-id').value = '';
  $('#user-username').value = '';
  $('#user-password').value = '';
  $('#user-password').required = true;
  $('#user-password').placeholder = 'min 8 characters';
  $('#user-role').value = 'spectator';
  $('#user-role').disabled = false;
  $('#user-enabled').checked = true;
  $('#user-enabled').disabled = false;
  editingUserId = null;
  permsState = new Map();
  renderPermsGrid();
  $('#user-form-title').textContent = 'Add user';
  $('#user-cancel').classList.add('hidden');
  setStatus('#user-status', '');
}

function editUser(u) {
  editingUserId = u.id;
  $('#user-id').value = u.id;
  $('#user-username').value = u.username;
  $('#user-password').value = '';
  $('#user-password').required = false;
  $('#user-password').placeholder = 'leave blank to keep current password';
  $('#user-role').value = u.role;
  const self = currentUser && u.id === currentUser.id;
  $('#user-role').disabled = self;
  $('#user-enabled').checked = u.enabled;
  $('#user-enabled').disabled = self;
  permsState = new Map((u.permissions || []).map((p) => [p.camera_id, p.privilege]));
  renderPermsGrid();
  $('#user-form-title').textContent = 'Edit user';
  $('#user-cancel').classList.remove('hidden');
  setStatus('#user-status', '');
  $('#user-form').scrollIntoView({ behavior: 'smooth', block: 'start' });
}

$('#user-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const id = $('#user-id').value;
  const payload = {
    username: $('#user-username').value.trim(),
    role: $('#user-role').value,
    enabled: $('#user-enabled').checked,
    permissions: [...permsState.entries()].map(([camera_id, privilege]) => ({ camera_id, privilege })),
  };
  const pw = $('#user-password').value;
  try {
    if (id) {
      if (pw) payload.password = pw;
      await api('/api/users/' + id, { method: 'PUT', body: JSON.stringify(payload) });
    } else {
      payload.password = pw;
      await api('/api/users', { method: 'POST', body: JSON.stringify(payload) });
    }
    resetUserForm();
    await loadUsers();
    setStatus('#user-status', 'Saved', 'ok');
  } catch (e) { setStatus('#user-status', e.message, 'err'); }
});

$('#user-cancel').addEventListener('click', resetUserForm);

// ---- system logs ----

async function loadLogs() {
  let logs;
  try { logs = await (await api('/api/logs?limit=200')).json(); } catch (e) { return; }
  const rows = $('#log-rows');
  rows.innerHTML = '';
  if (!logs.length) {
    rows.innerHTML = '<tr><td colspan="4" class="hint">No log entries yet.</td></tr>';
    return;
  }
  for (const l of logs) {
    const tr = document.createElement('tr');
    tr.innerHTML = `<td>${esc(fmtClock(l.at))}</td><td></td><td></td><td></td>`;
    tr.children[1].textContent = l.username;
    tr.children[2].textContent = l.action;
    tr.children[3].textContent = l.detail || '';
    rows.appendChild(tr);
  }
}

$('#logs-refresh').addEventListener('click', loadLogs);

// ---- init / boot ----

function init() {
  camSchedGrid = makeScheduleGrid($('#cam-schedule'), EMPTY_SCHED, 2);
  ruleSchedGrid = makeScheduleGrid($('#rule-schedule'), EMPTY_SCHED, 1);
  resetCamForm();
  resetRuleForm();
  resetWebhookForm();
  resetUserForm();
}

init();

(async function boot() {
  if (!token()) { showLogin(); return; }
  try {
    await loadMeAndEnter();
  } catch (e) {
    if (e.message !== 'unauthorized') showLogin();
  }
})();




