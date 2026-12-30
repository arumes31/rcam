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
let modeSchedGrid = null;
let userSchedGrid = null;
let currentRec = null;
let clipEvents = [];
let clipBookmarks = [];
let editingUserId = null;
let permsState = new Map();
let selectedRecs = new Set();
let groupsCache = [];
let modesCache = [];
let layoutsCache = [];
let manageCamId = null;
let manageMasks = [];
let managePresets = [];
let managePatrols = [];
let manageZones = [];
let sitesCache = [];
let backupTargetsCache = [];
let shareLinksCache = [];
let mapSitesCache = [];
let mapFloorsCache = [];
let mapMarkersCache = [];
let liveRotTimer = null;
let liveRotIndex = 0;
let liveLayoutState = null;
let liveAllCameras = [];
let tlZoom = 1;
let tlCenterSec = null;
let selectedCamId = null;
let liveDensity = localStorage.getItem('rcam_density') || 'auto';
let statusCache = null;
let statusTimer = null;
let clockTimer = null;
let heroOverrideId = null;
const tileZoomMap = new Map();
const tileStreamMap = new Map();
const opticsProbes = new Map();
const opticsCals = new Map();
const opticsUndoMap = new Map();
const opticsJitterHistory = new Map();
let optPlayer = null;
const DEFAULT_OPTICS_CAL = { exposure: 0, brightness: 100, contrast: 100, saturation: 100, ir_mode: 'auto', wdr: false, hdr: false };

let liveEnhHandle = null;
let camCanvasHandle = null;
let mapCanvasHandle = null;
let liveAudioEnabled = localStorage.getItem('rcam_live_audio') === '1';
const EVENT_LABELS = {
  motion: 'Motion',
  person: 'Person',
  vehicle: 'Vehicle',
  plate: 'License plate',
  face: 'Face',
  pet: 'Pet',
  package: 'Package',
  doorbell_ring: 'Doorbell ring',
  intrusion: 'Intrusion',
  loitering: 'Loitering',
  crowd: 'Crowd',
  vacancy: 'Vacancy',
  smoke: 'Smoke / fire',
  audio_alarm: 'Audio alarm',
  glass_break: 'Glass break',
  bark: 'Bark',
  cry: 'Cry',
  tamper: 'Tamper',
  pir: 'PIR',
  deterrence: 'Deterrence',
  camera_lost: 'Camera lost',
  camera_resumed: 'Camera resumed',
  camera_enabled: 'Recording on',
  camera_disabled: 'Recording off',
  action_rule: 'Action rule',
};
const TRIGGER_LABELS = {
  motion: 'Motion detected',
  person: 'Person detected',
  vehicle: 'Vehicle detected',
  plate: 'License plate',
  face: 'Face detected',
  pet: 'Pet detected',
  package: 'Package detected',
  doorbell_ring: 'Doorbell ring',
  intrusion: 'Intrusion',
  loitering: 'Loitering',
  crowd: 'Crowd',
  vacancy: 'Vacancy',
  smoke: 'Smoke / fire',
  audio_alarm: 'Audio alarm',
  glass_break: 'Glass break',
  bark: 'Bark',
  cry: 'Cry',
  tamper: 'Tamper',
  pir: 'PIR',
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
  ['siren', 'Trigger siren'],
  ['spotlight', 'Trigger spotlight'],
  ['ptz_preset', 'Go to PTZ preset'],
];
const NOTIF_KIND_LABELS = {
  motion: 'Motion detected',
  person: 'Person detected',
  vehicle: 'Vehicle detected',
  pet: 'Pet detected',
  package: 'Package detected',
  doorbell_ring: 'Doorbell ring',
  audio_alarm: 'Audio alarm',
  glass_break: 'Glass break',
  bark: 'Bark detected',
  cry: 'Cry detected',
  camera_lost: 'Camera lost',
  camera_resumed: 'Camera resumed',
  camera_enabled: 'Camera enabled',
  camera_disabled: 'Camera disabled',
  action_rule: 'Action rule triggered',
};
const NOTIF_KINDS = Object.keys(NOTIF_KIND_LABELS);
const TAB_CAPS = {
  cases: 'manage_cameras',
  fleet: 'manage_cameras',
  cameras: 'manage_cameras',
  rules: 'manage_rules',
  notifications: 'manage_system',
  analytics: 'manage_cameras',
  users: 'manage_users',
  logs: 'manage_system',
  system: 'manage_system',
};
const ANALYTICS_KINDS = ['person', 'vehicle', 'plate', 'face', 'pet', 'package', 'doorbell_ring', 'intrusion', 'loitering', 'crowd', 'vacancy', 'smoke', 'audio_alarm', 'glass_break', 'bark', 'cry', 'analytics'];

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
  stopOpticsPlayer();
  closePlayer();
  hideToast();
  $('#login-view').classList.remove('hidden');
  $('#app-view').classList.add('hidden');
  if (alertTimer) { clearInterval(alertTimer); alertTimer = null; }
  if (statusTimer) { clearInterval(statusTimer); statusTimer = null; }
  if (clockTimer) { clearInterval(clockTimer); clockTimer = null; }
  if (window.RcamDash && window.RcamDash.closeProfileModal) window.RcamDash.closeProfileModal();
  if (window.RcamPlayback && window.RcamPlayback.cleanup) window.RcamPlayback.cleanup();
  if (window.RcamOps && window.RcamOps.cleanup) window.RcamOps.cleanup();
  if (window.RcamForensics && window.RcamForensics.cleanup) window.RcamForensics.cleanup();
  if (window.RcamFleet && window.RcamFleet.cleanup) window.RcamFleet.cleanup();
  if (liveEnhHandle && liveEnhHandle.destroy) { liveEnhHandle.destroy(); liveEnhHandle = null; }
  if (camCanvasHandle && camCanvasHandle.destroy) { camCanvasHandle.destroy(); camCanvasHandle = null; }
  if (mapCanvasHandle && mapCanvasHandle.destroy) { mapCanvasHandle.destroy(); mapCanvasHandle = null; }
  if ($('#login-totp-wrap')) {
    $('#login-totp-wrap').classList.add('hidden');
    $('#login-totp').value = '';
  }
}

let toastEl = null;
function showToast(msg, cls) {
  if (!toastEl) {
    toastEl = document.createElement('div');
    toastEl.className = 'toast';
    document.body.appendChild(toastEl);
  }
  toastEl.textContent = msg;
  toastEl.className = 'toast' + (cls ? ' ' + cls : '');
  toastEl.classList.remove('hidden');
}
function toast(msg, cls) { showToast(msg, cls); }
window.toast = toast;
function hideToast() {
  if (toastEl) toastEl.classList.add('hidden');
}

function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

async function waitDualAuth(path, opts, pending) {
  showToast(`Dual authorization required: ${pending.action} (request #${pending.request_id}). Waiting for approval…`);
  const deadline = pending.expires_at ? Date.parse(pending.expires_at) : Date.now() + 15 * 60000;
  while (true) {
    if (!token()) { hideToast(); throw new Error('unauthorized'); }
    if (Date.now() > deadline + 5000) {
      hideToast();
      throw new Error('dual authorization request expired');
    }
    await sleep(2000);
    let rows;
    try {
      const r = await fetch('/api/dual-auth/requests?limit=100', {
        headers: { Authorization: 'Bearer ' + token() },
      });
      if (r.status === 401) { hideToast(); showLogin(); throw new Error('unauthorized'); }
      if (!r.ok) continue;
      rows = await r.json();
    } catch (e) { continue; }
    const row = (rows || []).find((x) => x.id === pending.request_id);
    if (!row) continue;
    if (row.status === 'approved') {
      hideToast();
      const headers = Object.assign({}, opts.headers || {}, { 'X-Dual-Auth': pending.token });
      return api(path, Object.assign({}, opts, { headers, _retried: true }));
    }
    if (row.status === 'rejected' || row.status === 'expired') {
      hideToast();
      throw new Error(`dual authorization request ${row.status}`);
    }
  }
}

async function api(path, opts = {}) {
  const headers = Object.assign({ Authorization: 'Bearer ' + token() }, opts.headers || {});
  const body = opts.body;
  if (typeof body === 'string' && !headers['Content-Type']) headers['Content-Type'] = 'application/json';
  const res = await fetch(path, Object.assign({}, opts, { headers }));
  if (res.status === 401) { showLogin(); throw new Error('unauthorized'); }
  if (res.status === 202 && !opts._retried) {
    const body = await res.json().catch(() => null);
    if (body && body.dual_auth_required) return waitDualAuth(path, opts, body);
    throw new Error((body && body.error) || 'dual authorization required');
  }
  if (!res.ok) {
    const errBody = await res.json().catch(() => ({}));
    throw new Error(errBody.error || ('HTTP ' + res.status));
  }
  return res;
}

async function authBlob(path) {
  const res = await fetch(path, { headers: { Authorization: 'Bearer ' + token() } });
  if (res.status === 401) { showLogin(); throw new Error('unauthorized'); }
  if (res.status === 202) {
    const body = await res.json().catch(() => null);
    if (body && body.dual_auth_required) {
      const rr = await waitDualAuth(path, { _raw: true }, body);
      return rr.blob();
    }
  }
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.error || ('HTTP ' + res.status));
  }
  return res.blob();
}

function absoluteUrl(path) { return location.origin + (path.startsWith('/') ? path : '/' + path); }

async function copyText(text, statusSel) {
  try {
    await navigator.clipboard.writeText(text);
    if (statusSel) setStatus(statusSel, 'Copied to clipboard', 'ok');
  } catch (e) {
    prompt('Copy this URL:', text);
  }
}

function parseJsonField(sel, fallback) {
  const raw = ($(sel).value || '').trim();
  if (!raw) return fallback;
  try { return JSON.parse(raw); } catch (e) { throw new Error('Invalid JSON in ' + sel.replace('#', '')); }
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
    const payload = { username: $('#username').value.trim(), password: $('#password').value };
    const totpVal = $('#login-totp') ? $('#login-totp').value.trim() : '';
    if (totpVal) payload.totp_code = totpVal;
    const res = await fetch('/api/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || 'login failed');
    const data = await res.json();
    if (data && data.totp_required) {
      const wrap = $('#login-totp-wrap');
      if (wrap) wrap.classList.remove('hidden');
      if ($('#login-totp')) $('#login-totp').focus();
      $('#login-error').textContent = 'Enter your 6-digit authenticator or recovery code.';
      $('#login-error').classList.remove('hidden');
      return;
    }
    if (!data || !data.token) throw new Error('missing session token');
    localStorage.setItem('rcam_token', data.token);
    $('#password').value = '';
    if ($('#login-totp')) $('#login-totp').value = '';
    if ($('#login-totp-wrap')) $('#login-totp-wrap').classList.add('hidden');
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
  dashboard: () => window.RcamDash && window.RcamDash.loadDashboard($('#tab-dashboard')),
  live: () => {
    loadLive(); loadAlerts(); loadIo(); loadGroups(); loadLiveLayouts(); loadLiveModes();
    if (window.RcamOps && window.RcamOps.mountLiveBar) window.RcamOps.mountLiveBar($('#live-ops-bar'));
  },
  recordings: () => {
    if (window.RcamPlayback) window.RcamPlayback.loadRecordingsEnhanced($('#recordings-workbench'));
    return loadRecordings();
  },
  detections: () => window.RcamPlayback && window.RcamPlayback.loadDetectionsTab($('#tab-detections')),
  cases: () => window.RcamPlayback && window.RcamPlayback.loadCasesTab($('#tab-cases')),
  alarms: () => window.RcamOps && window.RcamOps.loadAlarmsTab($('#tab-alarms')),
  review: () => window.RcamForensics && window.RcamForensics.loadReviewTab($('#tab-review')),
  fleet: () => window.RcamFleet && window.RcamFleet.loadFleetTab($('#tab-fleet')),
  optics: loadOptics,
  cameras: loadCameras,
  events: loadEvents,
  rules: () => { loadRules(); loadModes(); loadGeofences(); },
  notifications: loadNotifications,
  analytics: () => {
    const r = loadAnalytics();
    if (window.RcamForensics && window.RcamForensics.loadWatchlistsPanel) {
      window.RcamForensics.loadWatchlistsPanel($('#analytics-watchlists-mount'));
    }
    return r;
  },
  users: loadUsers,
  logs: loadLogs,
  system: loadSystem,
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
  if (name !== 'optics') stopOpticsPlayer();
  document.querySelectorAll('.tab').forEach((b) => b.classList.toggle('active', b.dataset.tab === name));
  document.querySelectorAll('.tab-panel').forEach((p) => p.classList.toggle('hidden', p.id !== 'tab-' + name));
  const loader = LOADERS[name];
  if (loader) Promise.resolve(loader()).catch(() => {});
  renderCameraTree();
  renderStudyBanner();
}
window.switchTab = switchTab;

document.querySelectorAll('.tab').forEach((btn) => {
  btn.addEventListener('click', () => switchTab(btn.dataset.tab));
});

async function enterApp(user) {
  currentUser = user;
  $('#login-view').classList.add('hidden');
  $('#app-view').classList.remove('hidden');
  $('#whoami').textContent = `${user.username} (${user.role})`;
  applyTabVisibility();
  applyDensityButtons();
  if (window.RcamDash) window.RcamDash.init();
  if (window.RcamPlayback) window.RcamPlayback.init();
  if (window.RcamOps) window.RcamOps.init();
  if (window.RcamForensics) window.RcamForensics.init();
  if (window.RcamFleet) window.RcamFleet.init();
  if (window.RcamCanvas) {
    window.RcamCanvas.init({ webhookPresetSelect: $('#webhook-preset'), webhookPresetValue: 'generic' });
    if (!liveEnhHandle) {
      liveEnhHandle = window.RcamCanvas.mountLiveEnhancements({
        getSelectedCameraId: () => selectedCamId,
        onAudioToggle: (on) => { liveAudioEnabled = !!on; if (activeTab === 'live') loadLive(); },
      });
    }
  }
  await refreshCameraCache();
  if (!selectedCamId && camerasCache.length) selectedCamId = camerasCache[0].id;
  await Promise.allSettled([loadGroups(), loadStatusVitals(), loadOpticsData()]);
  renderCameraTree();
  renderStudyBanner();
  switchTab('live');
  if (alertTimer) clearInterval(alertTimer);
  alertTimer = setInterval(() => { if (currentUser) loadAlerts(true).catch(() => {}); }, 5000);
  if (statusTimer) clearInterval(statusTimer);
  statusTimer = setInterval(() => { if (currentUser) loadStatusVitals(true).catch(() => {}); }, 10000);
  if (clockTimer) clearInterval(clockTimer);
  updateClock();
  clockTimer = setInterval(updateClock, 1000);
}

// ---- live view (MSE) ----

const livePlayers = new Map(); // camId -> { stop: () => void }
let liveRenderSeq = 0;
let liveAlertTimer = null;
let liveAlertKey = '';
let liveRotLayoutId = null;
let liveActiveMode = null;

function stopLivePlayers() {
  for (const p of livePlayers.values()) p.stop();
  livePlayers.clear();
}

function stopAllLive() {
  liveRenderSeq++;
  stopLivePlayers();
  if (liveRotTimer) { clearInterval(liveRotTimer); liveRotTimer = null; }
  if (liveAlertTimer) { clearInterval(liveAlertTimer); liveAlertTimer = null; }
}

const MSE_CODECS = [
  'video/mp4;codecs="avc1.42E01E"',
  'video/mp4;codecs="avc1.640028"',
  'video/mp4;codecs="hvc1.1.6.L93.B0"',
  'video/mp4',
];
const MSE_AV_CODECS = [
  'video/mp4;codecs="avc1.42E01E,mp4a.40.2"',
  'video/mp4;codecs="avc1.640028,mp4a.40.2"',
  'video/mp4;codecs="hvc1.1.6.L93.B0,mp4a.40.2"',
  ...MSE_CODECS,
];

async function waitIceGathering(pc, timeoutMs = 1500) {
  if (pc.iceGatheringState === 'complete') return;
  await new Promise((resolve) => {
    const done = () => {
      pc.removeEventListener('icegatheringstatechange', onChange);
      clearTimeout(timer);
      resolve();
    };
    const onChange = () => { if (pc.iceGatheringState === 'complete') done(); };
    const timer = setTimeout(done, timeoutMs);
    pc.addEventListener('icegatheringstatechange', onChange);
  });
}

async function tryWebRtc(video, camId, signal) {
  if (typeof RTCPeerConnection === 'undefined') return null;
  let pc;
  try {
    pc = new RTCPeerConnection();
    pc.addTransceiver('video', { direction: 'recvonly' });
    pc.addTransceiver('audio', { direction: 'recvonly' });
    let gotVideo = false;
    const trackReady = new Promise((resolve) => {
      pc.ontrack = (ev) => {
        if (ev.track && ev.track.kind === 'video' && ev.streams && ev.streams[0]) {
          gotVideo = true;
          video.srcObject = ev.streams[0];
          resolve(true);
        }
      };
      pc.onconnectionstatechange = () => {
        if (pc.connectionState === 'failed' || pc.connectionState === 'closed') resolve(false);
      };
    });
    const offer = await pc.createOffer();
    await pc.setLocalDescription(offer);
    await waitIceGathering(pc, 1500);
    const sdp = (pc.localDescription && pc.localDescription.sdp) || offer.sdp;
    const res = await fetch('/api/cameras/' + encodeURIComponent(camId) + '/webrtc', {
      method: 'POST',
      headers: { Authorization: 'Bearer ' + token(), 'Content-Type': 'application/sdp' },
      body: sdp,
      signal,
    });
    if (!res.ok) { pc.close(); return null; }
    const answerSdp = await res.text();
    await pc.setRemoteDescription({ type: 'answer', sdp: answerSdp });
    const ok = await Promise.race([
      trackReady,
      new Promise((r) => setTimeout(() => r(false), 4000)),
    ]);
    if (!ok || !gotVideo) {
      try { pc.close(); } catch (_) {}
      try { video.srcObject = null; } catch (_) {}
      return null;
    }
    video.play().catch(() => {});
    return () => { try { pc.close(); } catch (e) {} try { video.srcObject = null; } catch (e) {} };
  } catch (e) {
    if (pc) { try { pc.close(); } catch (_) {} }
    return null;
  }
}

async function connectLive(video, camId, stream, allowAudio = liveAudioEnabled, retryAttempt = 0) {
  const prev = livePlayers.get(camId);
  if (prev) prev.stop();
  const ctrl = new AbortController();
  let closed = false;
  let reader = null;
  let sourceBuffer = null;
  let retryTimer = null;
  let rtcCleanup = null;
  let objUrl = null;

  const stop = () => {
    closed = true;
    ctrl.abort();
    if (retryTimer) { clearTimeout(retryTimer); retryTimer = null; }
    if (rtcCleanup) { rtcCleanup(); rtcCleanup = null; }
    if (reader) { try { reader.cancel(); } catch (e) {} reader = null; }
    try { video.src = ''; video.srcObject = null; } catch (e) {}
    if (objUrl) { try { URL.revokeObjectURL(objUrl); } catch (e) {} objUrl = null; }
  };
  livePlayers.set(camId, { stop });
  const isClosed = () => closed;

  if (localStorage.getItem('rcam_prefer_webrtc') === '1' && !stream && retryAttempt === 0) {
    rtcCleanup = await tryWebRtc(video, camId, ctrl.signal);
    if (closed) { if (rtcCleanup) rtcCleanup(); return; }
    if (rtcCleanup) { clearTileError(camId); return; }
  }

  const ms = new MediaSource();
  objUrl = URL.createObjectURL(ms);
  video.src = objUrl;

  const scheduleReconnect = () => {
    if (closed || activeTab !== 'live') return;
    const delay = Math.min(10000, 1000 * Math.pow(2, retryAttempt));
    retryTimer = setTimeout(() => {
      if (!closed && activeTab === 'live') {
        stop();
        connectLive(video, camId, stream, allowAudio, retryAttempt + 1);
      }
    }, delay);
  };

  ms.addEventListener('sourceopen', async () => {
    const codecs = allowAudio ? MSE_AV_CODECS : MSE_CODECS;
    for (const codec of codecs) {
      if (window.MediaSource.isTypeSupported(codec)) {
        try { sourceBuffer = ms.addSourceBuffer(codec); break; } catch (e) { sourceBuffer = null; }
      }
    }
    if (!sourceBuffer) { markTileError(camId, 'codec unsupported'); stop(); return; }
    if (allowAudio) {
      sourceBuffer.addEventListener('error', () => {
        if (!closed) { stop(); connectLive(video, camId, stream, false); }
      }, { once: true });
    }
    try {
      const qs = new URLSearchParams();
      if (stream) qs.set('stream', stream);
      if (allowAudio) qs.set('audio', '1');
      const query = qs.toString();
      const headers = { Authorization: 'Bearer ' + token() };
      if (retryAttempt > 0) headers['X-Rcam-Background'] = '1';
      const res = await fetch('/api/cameras/' + encodeURIComponent(camId) + '/live' + (query ? '?' + query : ''), {
        headers,
        signal: ctrl.signal,
      });
      if (res.status === 401) { stop(); showLogin(); return; }
      if (closed) { if (res.body) { try { res.body.cancel(); } catch (_) {} } return; }
      if (!res.ok || !res.body) throw new Error('live stream HTTP ' + res.status);
      clearTileError(camId);
      reader = res.body.getReader();
      video.play().catch(() => {});
      const ended = await pump(reader, video, ms, () => sourceBuffer, isClosed);
      if (ended && !closed) scheduleReconnect();
    } catch (e) {
      if (closed || (e && e.name === 'AbortError')) return;
      markTileError(camId, e.message);
      scheduleReconnect();
    }
  });
}

async function pump(reader, video, ms, getBuffer, isClosed) {
  const bufferAheadLimit = 3; // seconds
  let eof = false;
  try {
    while (!isClosed()) {
      let chunk;
      try { chunk = await reader.read(); } catch (e) { eof = true; break; }
      if (chunk.done) { eof = true; break; }
      const sb = getBuffer();
      if (!sb || ms.readyState !== 'open') continue;
      // Shared live hubs deliver fragments starting at the upstream timestamp; seek
      // late joiners forward before backpressure so playback does not stall at t=0.
      if (sb.buffered.length && video.currentTime < sb.buffered.start(0)) {
        try { video.currentTime = sb.buffered.start(0); } catch (e) {}
      }
      // backpressure: stay within bufferAheadLimit ahead of playback
      while (!isClosed() && ms.readyState === 'open' && sb.buffered.length &&
             sb.buffered.end(sb.buffered.length - 1) - video.currentTime > bufferAheadLimit) {
        await new Promise((r) => setTimeout(r, 100));
      }
      if (isClosed() || ms.readyState !== 'open') break;
      try {
        if (sb.updating) await new Promise((r) => sb.addEventListener('updateend', r, { once: true }));
        if (isClosed() || ms.readyState !== 'open') break;
        sb.appendBuffer(chunk.value);
      } catch (e) {
        // QuotaExceededError etc: wait for the browser to consume, then retry once
        await new Promise((r) => setTimeout(r, 250));
        if (isClosed() || ms.readyState !== 'open') break;
        try { sb.appendBuffer(chunk.value); } catch (e2) { eof = true; break; }
      }
    }
  } finally {
    try { reader.cancel(); } catch (e) {}
  }
  try { if (ms.readyState === 'open') ms.endOfStream(); } catch (e) {}
  return eof;
}

function clearTileError(camId) {
  const el = document.querySelector(`.tile[data-cam="${camId}"] .dot`);
  if (el && el.classList.contains('err')) {
    el.classList.remove('err');
    const cam = camerasCache.find((c) => c.id === camId);
    if (cam && cam.recording) { el.textContent = '● REC'; el.classList.add('on'); }
    else el.textContent = 'LIVE';
  }
}

function markTileError(camId, message) {
  const el = document.querySelector(`.tile[data-cam="${camId}"] .dot`);
  if (el) { el.textContent = '⚠ ' + message; el.classList.remove('on'); el.classList.add('err'); }
}

function currentLiveLayout() {
  const id = $('#live-layout') ? $('#live-layout').value : '';
  if (!id) return null;
  return layoutsCache.find((l) => String(l.id) === String(id)) || null;
}

function applyDensityButtons() {
  document.querySelectorAll('#px-density .px-cc-btn').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.density === liveDensity);
  });
  const grid = $('#live-grid');
  if (grid && !currentLiveLayout()) {
    grid.dataset.density = liveDensity;
  } else if (grid) {
    grid.dataset.density = 'auto';
  }
}

function applyTileTransform(tile, camId) {
  const video = tile.querySelector('video');
  if (!video) return;
  const cal = opticsCals.get(camId) || DEFAULT_OPTICS_CAL;
  video.style.filter = opticsFilterCss(cal);
  const z = tileZoomMap.get(camId) || 1;
  video.style.transform = z > 1 ? `scale(${z.toFixed(1)})` : '';
  const zVal = tile.querySelector('.hud-zoom-val');
  if (zVal) zVal.textContent = `${z.toFixed(1)}×`;
}

function renderLiveTiles(cams, seq) {
  if (seq !== liveRenderSeq) return;
  stopLivePlayers();
  const grid = $('#live-grid');
  grid.innerHTML = '';
  const layout = currentLiveLayout();
  grid.dataset.density = layout ? 'auto' : liveDensity;
  if (!cams.length) {
    grid.innerHTML = '<p class="hint">No cameras match this layout right now.</p>';
    return;
  }
  let list = cams.slice(0, 100);
  if (!layout && liveDensity !== 'auto') {
    const cap = Number(liveDensity) || 12;
    list = list.slice(0, cap);
  }
  if (!layout && liveDensity === '5' && heroOverrideId) {
    const idx = list.findIndex((c) => c.id === heroOverrideId);
    if (idx > 0) {
      const [hero] = list.splice(idx, 1);
      list.unshift(hero);
    }
  }
  if (!selectedCamId && list.length) {
    selectedCamId = list[0].id;
    renderCameraTree();
    renderStudyBanner();
  }
  const defaultSub = list.length > 4 || (layout && (layout.cols || 1) >= 3) ? 'sub' : '';
  const canManage = can('manage_cameras');
  for (const cam of list) {
    const chosenStream = tileStreamMap.has(cam.id) ? tileStreamMap.get(cam.id) : defaultSub;
    const streamLabel = chosenStream === 'sub' ? 'SUB' : 'MAIN';
    const tile = document.createElement('div');
    tile.className = 'tile' + (cam.id === selectedCamId ? ' is-selected' : '');
    tile.dataset.cam = cam.id;
    tile.innerHTML =
      `<div class="tile-head">` +
        `<span class="tile-name"></span>` +
        `<span class="tile-meta">` +
          `<span class="tile-stream">${streamLabel}</span>` +
          `<span class="dot ${cam.recording ? 'on' : ''}">${cam.recording ? '● REC' : '○ OFF'}</span>` +
        `</span>` +
      `</div>` +
      `<div class="tile-video">` +
        `<video muted playsinline autoplay></video>` +
        `<span class="watermark">rcam</span>` +
        `<div class="tile-hud">` +
          `<div class="tile-hud-group">` +
            `<button type="button" class="hud-btn hud-mute" title="Unmute audio" aria-label="Toggle audio mute">` +
              `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M11 5L6 9H2v6h4l5 4V5z"/><path d="M23 9l-6 6M17 9l6 6"/></svg>` +
            `</button>` +
            `<button type="button" class="hud-btn hud-stream" title="Switch main/sub stream" aria-label="Switch main or sub stream">` +
              `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><rect x="2" y="5" width="20" height="14" rx="2"/><path d="M8 12h8"/></svg>` +
            `</button>` +
            `<button type="button" class="hud-btn hud-snap" title="Download snapshot" aria-label="Download snapshot">` +
              `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M4 7h4l2-2h4l2 2h4v12H4z"/><circle cx="12" cy="13" r="3"/></svg>` +
            `</button>` +
            (canManage ? `<button type="button" class="hud-btn hud-rec ${cam.recording ? 'on' : ''}" title="${cam.recording ? 'Stop recording' : 'Start recording'}" aria-label="Toggle recording">` +
              `<svg width="12" height="12" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><circle cx="12" cy="12" r="7"/></svg>` +
            `</button>` : '') +
          `</div>` +
          `<div class="tile-hud-group">` +
            `<button type="button" class="hud-btn hud-zout" title="Zoom out" aria-label="Zoom out">` +
              `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" aria-hidden="true"><path d="M5 12h14"/></svg>` +
            `</button>` +
            `<span class="hud-zoom-val">1.0×</span>` +
            `<button type="button" class="hud-btn hud-zin" title="Zoom in" aria-label="Zoom in">` +
              `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" aria-hidden="true"><path d="M12 5v14M5 12h14"/></svg>` +
            `</button>` +
            `<button type="button" class="hud-btn hud-opt" title="Open Optical Diag" aria-label="Open Optical Diagnostics">` +
              `<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="12" cy="12" r="6"/><path d="M12 2v5M12 17v5M2 12h5M17 12h5"/></svg>` +
            `</button>` +
            `<button type="button" class="hud-btn hud-fs" title="Fullscreen" aria-label="Fullscreen camera well">` +
              `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M4 9V4h5M20 9V4h-5M20 15v5h-5M4 15v5h5"/></svg>` +
            `</button>` +
          `</div>` +
        `</div>` +
      `</div>`;
    tile.querySelector('.tile-name').textContent = cam.name;
    const video = tile.querySelector('video');
    applyTileTransform(tile, cam.id);

    tile.addEventListener('click', (ev) => {
      if (ev.target.closest('button')) return;
      selectCamera(cam.id);
    });
    tile.addEventListener('dblclick', (ev) => {
      if (ev.target.closest('button')) return;
      if (!currentLiveLayout() && liveDensity === '5' && heroOverrideId !== cam.id) {
        heroOverrideId = cam.id;
        renderLiveTiles(cams, seq);
      }
    });
    tile.querySelector('.hud-mute').addEventListener('click', (ev) => {
      ev.stopPropagation();
      video.muted = !video.muted;
      const b = ev.currentTarget;
      b.classList.toggle('on', !video.muted);
      b.title = video.muted ? 'Unmute audio' : 'Mute audio';
    });
    tile.querySelector('.hud-stream').addEventListener('click', (ev) => {
      ev.stopPropagation();
      const next = chosenStream === 'sub' ? '' : 'sub';
      tileStreamMap.set(cam.id, next);
      renderLiveTiles(cams, seq);
    });
    tile.querySelector('.hud-snap').addEventListener('click', async (ev) => {
      ev.stopPropagation();
      try {
        const res = await api(`/api/cameras/${cam.id}/snapshot`);
        downloadBlob(await res.blob(), `${cam.name.replace(/[^\w.-]+/g, '_')}-${Date.now()}.jpg`);
        setStatus('#live-status', `Snapshot saved: ${cam.name}`, 'ok');
      } catch (e) { setStatus('#live-status', e.message, 'err'); }
    });
    const recBtn = tile.querySelector('.hud-rec');
    if (recBtn) recBtn.addEventListener('click', async (ev) => {
      ev.stopPropagation();
      try {
        await api(`/api/cameras/${cam.id}/recording`, { method: 'POST', body: JSON.stringify({ recording: !cam.recording }) });
        await refreshCameraCache();
        loadStatusVitals().catch(() => {});
        loadLive();
      } catch (e) { setStatus('#live-status', e.message, 'err'); }
    });
    tile.querySelector('.hud-zout').addEventListener('click', (ev) => {
      ev.stopPropagation();
      tileZoomMap.set(cam.id, Math.max(1, (tileZoomMap.get(cam.id) || 1) - 0.5));
      applyTileTransform(tile, cam.id);
    });
    tile.querySelector('.hud-zin').addEventListener('click', (ev) => {
      ev.stopPropagation();
      tileZoomMap.set(cam.id, Math.min(4, (tileZoomMap.get(cam.id) || 1) + 0.5));
      applyTileTransform(tile, cam.id);
    });
    tile.querySelector('.hud-opt').addEventListener('click', (ev) => {
      ev.stopPropagation();
      selectedCamId = cam.id;
      switchTab('optics');
    });
    tile.querySelector('.hud-fs').addEventListener('click', (ev) => {
      ev.stopPropagation();
      const wrap = tile.querySelector('.tile-video');
      if (document.fullscreenElement) document.exitFullscreen().catch(() => {});
      else if (wrap.requestFullscreen) wrap.requestFullscreen().catch(() => {});
    });

    grid.appendChild(tile);
    connectLive(video, cam.id, chosenStream).catch((e) => markTileError(cam.id, e.message));
  }
  if (liveEnhHandle && liveEnhHandle.refresh) liveEnhHandle.refresh();
}

async function renderAlertLayout(layout, seq, bg = false) {
  if (seq !== liveRenderSeq) return;
  let events;
  try {
    const opts = bg ? { headers: { 'X-Rcam-Background': '1' } } : undefined;
    events = await (await api('/api/events?limit=200', opts)).json();
  } catch (e) { return; }
  if (seq !== liveRenderSeq || !activeTab || activeTab !== 'live') return;
  const kinds = (layout.alert_kinds || []).filter(Boolean);
  const cutoff = Date.now() - 10 * 60 * 1000;
  const hit = new Set();
  for (const ev of events) {
    if (Date.parse(ev.created_at) < cutoff) continue;
    if (kinds.length && !kinds.includes(ev.kind)) continue;
    hit.add(ev.camera_id);
  }
  const cams = liveAllCameras.filter((c) => hit.has(c.id));
  const key = layout.id + ':' + cams.map((c) => c.id).join(',');
  if (key === liveAlertKey) return;
  liveAlertKey = key;
  renderLiveTiles(cams, seq);
}

async function loadLive() {
  stopAllLive();
  const seq = ++liveRenderSeq;
  const grid = $('#live-grid');
  grid.innerHTML = '';
  await Promise.all([loadLiveLayouts(), loadLiveModes()]);
  let cameras;
  try { cameras = await refreshCameraCache(); } catch (e) { return; }
  if (seq !== liveRenderSeq || !activeTab || activeTab !== 'live') return;
  liveAllCameras = cameras;
  const layout = currentLiveLayout();
  grid.style.gridTemplateColumns = layout ? `repeat(${layout.cols || 1}, minmax(0, 1fr))` : '';
  grid.style.gridTemplateRows = layout ? `repeat(${layout.rows || 1}, minmax(0, 1fr))` : '';
  if (!cameras.length) {
    grid.innerHTML = '<p class="hint">No cameras available — add one under "Cameras".</p>';
    return;
  }
  if (layout && layout.kind === 'alert') {
    liveAlertKey = '';
    await renderAlertLayout(layout, seq);
    liveAlertTimer = setInterval(() => { renderAlertLayout(layout, seq, true).catch(() => {}); }, 5000);
    return;
  }
  if (!layout) {
    renderLiveTiles(cameras, seq);
    return;
  }
  let pool;
  if (layout.kind === 'custom') {
    pool = (layout.camera_ids || []).map((id) => cameras.find((c) => c.id === id)).filter(Boolean);
  } else if (layout.kind === 'group') {
    pool = cameras.filter((c) => c.group_id === layout.group_id);
  } else {
    pool = (layout.camera_ids && layout.camera_ids.length)
      ? layout.camera_ids.map((id) => cameras.find((c) => c.id === id)).filter(Boolean)
      : cameras.slice();
    if (layout.group_id) pool = pool.filter((c) => c.group_id === layout.group_id);
  }
  pool = pool.slice(0, 100);
  const pageSize = Math.max(1, (layout.cols || 1) * (layout.rows || 1));
  const pages = Math.max(1, Math.ceil(pool.length / pageSize));
  if (String(liveRotLayoutId) !== String(layout.id)) {
    liveRotLayoutId = layout.id;
    liveRotIndex = 0;
  }
  if (liveRotIndex >= pages) liveRotIndex = 0;
  const page = () => pool.slice(liveRotIndex * pageSize, (liveRotIndex + 1) * pageSize);
  if (layout.kind === 'rotation' && layout.rotation_seconds > 0 && pages > 1) {
    renderLiveTiles(page(), seq);
    liveRotTimer = setInterval(() => {
      if (seq !== liveRenderSeq) return;
      liveRotIndex = (liveRotIndex + 1) % pages;
      renderLiveTiles(page(), seq);
    }, Math.max(2, layout.rotation_seconds) * 1000);
  } else {
    liveRotIndex = 0;
    renderLiveTiles(pool, seq);
  }
}

async function loadAlerts(bg = false) {
  let events;
  try {
    const opts = bg ? { headers: { 'X-Rcam-Background': '1' } } : undefined;
    events = await (await api('/api/events?limit=30', opts)).json();
  } catch (e) { return; }
  const list = $('#alert-list');
  if (!events.length) { list.innerHTML = '<p class="hint">No events yet.</p>'; return; }
  const motionNow = new Set();
  const cutoff = Date.now() - 15000;
  list.innerHTML = '';
  for (const ev of events) {
    if (ev.kind === 'motion' && Date.parse(ev.created_at) >= cutoff) motionNow.add(ev.camera_id);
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
  if (window.RcamCanvas && window.RcamCanvas.markTileMotion) {
    document.querySelectorAll('#live-grid .tile[data-cam]').forEach((t) => {
      window.RcamCanvas.markTileMotion(t.dataset.cam, motionNow.has(t.dataset.cam));
    });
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
  loadGroups().catch(() => {});
  refreshArchiveSelects();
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
      `<td>${manage ? '<button class="mini manage">Manage</button> ' : ''}` +
      `${manage ? '<button class="mini edit">Edit</button> ' : ''}` +
      `<button class="mini snap">Snapshot</button>` +
      `${manage ? ' <button class="mini danger del">Delete</button>' : ''}</td>`;
    const tog = tr.querySelector('.toggle');
    if (tog) tog.addEventListener('click', async () => {
      try {
        await api(`/api/cameras/${c.id}/recording`, { method: 'POST', body: JSON.stringify({ recording: !c.recording }) });
      } catch (e) { alert(e.message); }
      loadCameras();
    });
    const mgr = tr.querySelector('.manage');
    if (mgr) mgr.addEventListener('click', () => openManage(c));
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

function refreshGroupSelects() {
  const sel = $('#cam-group');
  if (sel) {
    const prev = sel.value;
    sel.innerHTML = '<option value="">—</option>' +
      groupsCache.map((g) => `<option value="${esc(g.id)}">${esc(g.name)}</option>`).join('');
    if ([...sel.options].some((o) => o.value === prev)) sel.value = prev;
  }
  const lx = $('#lx-group');
  if (lx) {
    const prev = lx.value;
    lx.innerHTML = '<option value="">—</option>' +
      groupsCache.map((g) => `<option value="${esc(g.id)}">${esc(g.name)}</option>`).join('');
    if ([...lx.options].some((o) => o.value === prev)) lx.value = prev;
  }
}

function resetCamForm() {
  $('#cam-form').reset();
  $('#cam-id').value = '';
  $('#cam-retention').value = '0';
  $('#cam-sensitivity').value = '50';
  $('#cam-quota').value = '0';
  $('#cam-subret').value = '0';
  $('#cam-clip').value = '0';
  $('#cam-tl').value = '0';
  $('#cam-onvif-port').value = '';
  $('#cam-onvif-pass').placeholder = 'unchanged';
  $('#cam-recording').checked = true;
  $('#cam-sched-use').checked = false;
  $('#cam-sched-wrap').classList.add('hidden');
  refreshGroupSelects();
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
  refreshGroupSelects();
  $('#cam-substream').value = c.substream_url || '';
  $('#cam-transport').value = c.transport || 'tcp';
  $('#cam-vendor').value = c.vendor || 'generic';
  $('#cam-group').value = c.group_id || '';
  $('#cam-quota').value = c.quota_gb ?? 0;
  $('#cam-dual').checked = !!c.dual_recording;
  $('#cam-subret').value = c.sub_retention_days ?? 0;
  $('#cam-clip').value = c.clip_minutes ?? 0;
  $('#cam-tl').value = c.time_lapse_seconds ?? 0;
  $('#cam-edge').value = c.edge_source || '';
  $('#cam-fisheye').value = c.fisheye_mode || '';
  $('#cam-osd-name').checked = !!c.osd_show_name;
  $('#cam-osd-time').checked = !!c.osd_show_time;
  $('#cam-osd-pos-show').checked = !!c.osd_show_position;
  $('#cam-osd-position').value = c.osd_position || 'top-left';
  $('#cam-onvif-host').value = c.onvif_host || '';
  $('#cam-onvif-port').value = c.onvif_port ?? '';
  $('#cam-onvif-user').value = c.onvif_username || '';
  $('#cam-onvif-pass').value = '';
  $('#cam-onvif-pass').placeholder = 'leave blank to keep';
  $('#cam-onvif-profile').value = c.onvif_profile_token || '';
  $('#cam-onvif-events').checked = !!c.onvif_events;
  $('#cam-ptz-track').checked = !!c.ptz_auto_track;
  $('#cam-analytics').checked = !!c.analytics_enabled;
  const ac = c.analytics_config;
  $('#cam-analytics-config').value = (ac && typeof ac === 'object' && Object.keys(ac).length) ? JSON.stringify(ac) : '';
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
    substream_url: $('#cam-substream').value.trim(),
    transport: $('#cam-transport').value,
    vendor: $('#cam-vendor').value,
    group_id: $('#cam-group').value || '',
    quota_gb: Number($('#cam-quota').value) || 0,
    dual_recording: $('#cam-dual').checked,
    sub_retention_days: Number($('#cam-subret').value) || 0,
    clip_minutes: Number($('#cam-clip').value) || 0,
    time_lapse_seconds: Number($('#cam-tl').value) || 0,
    edge_source: $('#cam-edge').value.trim(),
    fisheye_mode: $('#cam-fisheye').value,
    osd_show_name: $('#cam-osd-name').checked,
    osd_show_time: $('#cam-osd-time').checked,
    osd_show_position: $('#cam-osd-pos-show').checked,
    osd_position: $('#cam-osd-position').value,
    onvif_host: $('#cam-onvif-host').value.trim(),
    onvif_port: Number($('#cam-onvif-port').value) || 0,
    onvif_username: $('#cam-onvif-user').value.trim(),
    onvif_profile_token: $('#cam-onvif-profile').value.trim(),
    onvif_events: $('#cam-onvif-events').checked,
    ptz_auto_track: $('#cam-ptz-track').checked,
    analytics_enabled: $('#cam-analytics').checked,
    analytics_config: parseJsonField('#cam-analytics-config', {}),
  };
  const onvifPw = $('#cam-onvif-pass').value;
  if (onvifPw) payload.onvif_password = onvifPw;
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

function updateRecSelInfo() {
  const info = $('#rec-sel-info');
  if (info) info.textContent = selectedRecs.size ? `${selectedRecs.size} selected` : '';
  const all = $('#rec-select-all');
  if (all) {
    const boxes = [...document.querySelectorAll('#rec-rows input.sel')];
    all.checked = boxes.length > 0 && boxes.every((b) => b.checked);
    all.indeterminate = !all.checked && boxes.some((b) => b.checked);
  }
}

async function loadRecordings() {
  const rows = $('#rec-rows');
  const camId = $('#rec-camera').value;
  let recs;
  try {
    recs = await (await api('/api/recordings?limit=200' + (camId ? '&camera_id=' + encodeURIComponent(camId) : ''))).json();
  } catch (e) { if (e.message !== 'unauthorized') alert(e.message); return; }
  const manage = can('manage_cameras');
  const ids = new Set(recs.map((r) => r.id));
  for (const id of [...selectedRecs]) if (!ids.has(id)) selectedRecs.delete(id);
  rows.innerHTML = '';
  if (!recs.length) {
    rows.innerHTML = '<tr><td colspan="7" class="hint">No recordings.</td></tr>';
    updateRecSelInfo();
    return;
  }
  for (const r of recs) {
    const tr = document.createElement('tr');
    const status = [];
    if (r.locked) status.push('<span class="badge">🔒 locked</span>');
    if (r.archived) status.push('<span class="badge">archived</span>');
    if (r.checksum) status.push('<span class="badge" title="SHA-256 recorded">checksum</span>');
    tr.innerHTML =
      `<td><input type="checkbox" class="sel"${selectedRecs.has(r.id) ? ' checked' : ''}></td>` +
      `<td>${esc(camName(r.camera_id))}</td><td>${esc(fmtClock(r.started_at))}</td>` +
      `<td>${r.stream === 'sub' ? '<span class="badge">sub</span>' : 'main'}</td>` +
      `<td>${(r.size / 1048576).toFixed(1)} MB</td>` +
      `<td>${status.join(' ') || '<span class="hint">—</span>'}</td>` +
      `<td><button class="mini play">Play</button> ` +
      `<button class="mini dl">Download</button> ` +
      `<button class="mini lock">${r.locked ? 'Unlock' : 'Lock'}</button>` +
      `${manage ? ' <button class="mini danger del">Delete</button>' : ''}</td>`;
    tr.querySelector('.sel').addEventListener('change', (ev) => {
      if (ev.target.checked) selectedRecs.add(r.id); else selectedRecs.delete(r.id);
      updateRecSelInfo();
    });
    tr.querySelector('.play').addEventListener('click', () => openPlayer(r));
    tr.querySelector('.dl').addEventListener('click', async () => {
      try {
        const blob = await authBlob(`/api/recordings/${r.id}/download`);
        downloadBlob(blob, r.path.split('/').pop() || `recording-${r.id}.mp4`);
      } catch (e) { alert(e.message); }
    });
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
      selectedRecs.delete(r.id);
      if (currentRec && currentRec.id === r.id) closePlayer();
      loadRecordings();
    });
    rows.appendChild(tr);
  }
  updateRecSelInfo();
}

$('#rec-refresh').addEventListener('click', loadRecordings);
$('#rec-camera').addEventListener('change', loadRecordings);
$('#rec-select-all').addEventListener('change', () => {
  const on = $('#rec-select-all').checked;
  document.querySelectorAll('#rec-rows input.sel').forEach((cb, i) => {
    cb.checked = on;
    const tr = cb.closest('tr');
    if (!tr) return;
    // Row order matches loadRecordings; re-derive id from Play handler data is unavailable,
    // so toggle selection through the checkbox change event.
    cb.dispatchEvent(new Event('change'));
  });
  updateRecSelInfo();
});

$('#rec-merge').addEventListener('click', async () => {
  const ids = [...selectedRecs];
  if (ids.length < 2) { setStatus('#rec-status', 'Select at least 2 recordings to merge', 'err'); return; }
  setStatus('#rec-status', 'Merging…');
  try {
    const v = await (await api('/api/recordings/merge', {
      method: 'POST', body: JSON.stringify({ recording_ids: ids }),
    })).json();
    selectedRecs.clear();
    setStatus('#rec-status', `Merged into ${v.path} (${(v.size / 1048576).toFixed(1)} MB)`, 'ok');
    await loadRecordings();
  } catch (e) { setStatus('#rec-status', e.message, 'err'); }
});

$('#rec-verify-all').addEventListener('click', async () => {
  setStatus('#rec-status', 'Verifying checksums…');
  try {
    const v = await (await api('/api/recordings/verify-all', { method: 'POST' })).json();
    const bad = (v.mismatches || []).length;
    setStatus('#rec-status',
      `${v.ok ? 'OK' : 'Issues'}: ${v.checked} checked, ${bad} mismatched, ${v.missing} missing`,
      v.ok ? 'ok' : 'err');
  } catch (e) { setStatus('#rec-status', e.message, 'err'); }
});

$('#rec-sync').addEventListener('click', async () => {
  setStatus('#rec-status', 'Syncing…');
  try {
    const v = await (await api('/api/recordings/sync', { method: 'POST' })).json();
    setStatus('#rec-status', `Indexed ${v.indexed}, pruned ${v.pruned}`, 'ok');
    await loadRecordings();
  } catch (e) { setStatus('#rec-status', e.message, 'err'); }
});

function updatePlayerMeta() {
  if (!currentRec) return;
  $('#player-title').textContent = `${camName(currentRec.camera_id)} — ${fmtClock(currentRec.started_at)}`;
  $('#player-lock-badge').classList.toggle('hidden', !currentRec.locked);
  const sb = $('#player-stream-badge');
  sb.textContent = 'sub';
  sb.classList.toggle('hidden', currentRec.stream !== 'sub');
  const pb = $('#player-protect-badge');
  if (pb) pb.classList.toggle('hidden', !currentRec._protected);
  const ab = $('#player-archived-badge');
  if (ab) ab.classList.toggle('hidden', !currentRec.archived);
  $('#rec-lock').textContent = currentRec.locked ? 'Unlock' : 'Lock';
  const dl = $('#rec-download');
  dl.href = currentRec.media_url || ('/' + currentRec.path);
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

function tlWindow(dur) {
  if (!dur || tlZoom <= 1) return { start: 0, end: dur };
  const span = dur / tlZoom;
  const center = tlCenterSec == null ? ($('#rec-player').currentTime || 0) : tlCenterSec;
  const start = Math.max(0, Math.min(dur - span, center - span / 2));
  return { start, end: start + span };
}

function ensureSharpenFilter() {
  if (document.getElementById('rcam-sharpen-svg')) return;
  const ns = 'http://www.w3.org/2000/svg';
  const svg = document.createElementNS(ns, 'svg');
  svg.id = 'rcam-sharpen-svg';
  svg.setAttribute('width', '0');
  svg.setAttribute('height', '0');
  svg.style.position = 'absolute';
  const defs = document.createElementNS(ns, 'defs');
  const f = document.createElementNS(ns, 'filter');
  f.id = 'rcam-sharpen';
  f.setAttribute('color-interpolation-filters', 'sRGB');
  const conv = document.createElementNS(ns, 'feConvolveMatrix');
  conv.id = 'rcam-sharpen-matrix';
  conv.setAttribute('order', '3');
  conv.setAttribute('preserveAlpha', 'true');
  conv.setAttribute('kernelMatrix', '0 0 0 0 1 0 0 0 0');
  f.appendChild(conv);
  defs.appendChild(f);
  svg.appendChild(defs);
  document.body.appendChild(svg);
}

function applyRecFilters() {
  const v = $('#rec-player');
  if (!v) return;
  ensureSharpenFilter();
  const num = (sel, def) => {
    const el = $(sel);
    if (!el) return def;
    const n = Number(el.value);
    return Number.isFinite(n) ? n : def;
  };
  const b = num('#rec-filter-bright', 100);
  const c = num('#rec-filter-contrast', 100);
  const s = num('#rec-filter-sat', 100);
  const sh = num('#rec-filter-sharp', 100);
  let filter = `brightness(${b}%) contrast(${c}%) saturate(${s}%)`;
  if (sh !== 100) {
    const k = Math.max(0, (sh - 100) / 100 * 0.6);
    const center = (1 + 4 * k).toFixed(3);
    const n = (-k).toFixed(3);
    const m = document.getElementById('rcam-sharpen-matrix');
    if (m) m.setAttribute('kernelMatrix', `0 ${n} 0 ${n} ${center} ${n} 0 ${n} 0`);
    filter += ' url(#rcam-sharpen)';
  }
  v.style.filter = filter;
}

function resetRecFilters() {
  for (const sel of ['#rec-filter-bright', '#rec-filter-contrast', '#rec-filter-sat', '#rec-filter-sharp']) {
    if ($(sel)) $(sel).value = '100';
  }
  applyRecFilters();
}

for (const sel of ['#rec-filter-bright', '#rec-filter-contrast', '#rec-filter-sat', '#rec-filter-sharp']) {
  const el = $(sel);
  if (el) el.addEventListener('input', applyRecFilters);
}
$('#rec-filter-reset').addEventListener('click', resetRecFilters);

async function loadProtection() {
  if (!currentRec) return;
  const id = currentRec.id;
  try {
    const p = await (await api(`/api/recordings/${id}/protection`)).json();
    if (!currentRec || currentRec.id !== id) return;
    currentRec._protected = !!p.protected;
  } catch (e) {
    if (currentRec && currentRec.id === id) currentRec._protected = false;
  }
  updatePlayerMeta();
}

async function openPlayer(rec) {
  currentRec = rec;
  currentRec._protected = false;
  $('#player-panel').classList.remove('hidden');
  const v = $('#rec-player');
  v.pause();
  v.src = rec.media_url || ('/' + rec.path);
  v.playbackRate = Number($('#rec-speed').value) || 1;
  v.load();
  tlZoom = 1;
  tlCenterSec = null;
  $('#tl-zoom').value = '1';
  resetRecFilters();
  for (const sel of ['#rec-protect-pw', '#rec-dl-password', '#rec-dl-watermark']) $(sel).value = '';
  setStatus('#rec-protect-status', '');
  setStatus('#rec-action-status', '');
  setStatus('#share-status', '');
  setStatus('#tr-status', '');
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
  loadProtection();
  loadShareLinks();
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
  const winEl = $('#timeline-window');
  if (!dur) { if (winEl) winEl.classList.add('hidden'); return; }
  const win = tlWindow(dur);
  if (winEl) {
    if (tlZoom > 1) {
      winEl.textContent = `Zoom ${tlZoom}x · ${fmtSec(win.start)}–${fmtSec(win.end)}`;
      winEl.classList.remove('hidden');
    } else {
      winEl.classList.add('hidden');
    }
  }
  const span = Math.max(0.001, win.end - win.start);
  const startMs = Date.parse(currentRec.started_at);
  const addMark = (sec, cls, title) => {
    if (!Number.isFinite(sec) || sec < win.start || sec > win.end) return;
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'tl-mark' + (cls ? ' ' + cls : '');
    b.style.left = ((sec - win.start) / span * 100) + '%';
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
  if (tlZoom > 1 && dur && currentRec) {
    const win = tlWindow(dur);
    if (playerVideo.currentTime < win.start || playerVideo.currentTime > win.end) {
      tlCenterSec = playerVideo.currentTime;
      renderTimeline();
    }
  }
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
  const win = tlWindow(dur);
  const rect = $('#timeline').getBoundingClientRect();
  const frac = Math.max(0, Math.min(1, (ev.clientX - rect.left) / rect.width));
  const sec = win.start + frac * (win.end - win.start);
  seek(sec);
  if (tlZoom > 1) { tlCenterSec = sec; renderTimeline(); }
});
$('#timeline').addEventListener('wheel', (ev) => {
  if (!ev.ctrlKey || !currentRec) return;
  ev.preventDefault();
  const dur = videoDuration();
  if (!dur) return;
  const steps = [1, 2, 4, 8, 16];
  let idx = steps.indexOf(tlZoom);
  if (idx < 0) idx = 0;
  idx = Math.max(0, Math.min(steps.length - 1, idx + (ev.deltaY < 0 ? 1 : -1)));
  const rect = $('#timeline').getBoundingClientRect();
  const frac = Math.max(0, Math.min(1, (ev.clientX - rect.left) / rect.width));
  const win = tlWindow(dur);
  const sec = win.start + frac * (win.end - win.start);
  tlZoom = steps[idx];
  $('#tl-zoom').value = String(tlZoom);
  tlCenterSec = tlZoom > 1 ? sec : null;
  renderTimeline();
}, { passive: false });
$('#tl-zoom').addEventListener('change', () => {
  tlZoom = Number($('#tl-zoom').value) || 1;
  tlCenterSec = tlZoom > 1 ? (currentRec ? (playerVideo.currentTime || 0) : 0) : null;
  renderTimeline();
});
let tlPinchDist = 0;
const touchDist = (ev) => Math.hypot(
  ev.touches[0].clientX - ev.touches[1].clientX,
  ev.touches[0].clientY - ev.touches[1].clientY,
);
$('#timeline').addEventListener('touchstart', (ev) => {
  if (ev.touches.length === 2) tlPinchDist = touchDist(ev);
}, { passive: true });
$('#timeline').addEventListener('touchmove', (ev) => {
  if (ev.touches.length !== 2 || !currentRec || !tlPinchDist) return;
  ev.preventDefault();
  const d = touchDist(ev);
  if (Math.abs(d - tlPinchDist) < 20) return;
  const steps = [1, 2, 4, 8, 16];
  let idx = steps.indexOf(tlZoom);
  if (idx < 0) idx = 0;
  idx = Math.max(0, Math.min(steps.length - 1, idx + (d > tlPinchDist ? 1 : -1)));
  tlPinchDist = d;
  if (!videoDuration()) return;
  const sec = tlCenterSec == null ? (playerVideo.currentTime || 0) : tlCenterSec;
  tlZoom = steps[idx];
  $('#tl-zoom').value = String(tlZoom);
  tlCenterSec = tlZoom > 1 ? sec : null;
  renderTimeline();
}, { passive: false });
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

$('#rec-verify').addEventListener('click', async () => {
  if (!currentRec) return;
  setStatus('#rec-action-status', 'Verifying checksum…');
  try {
    const v = await (await api(`/api/recordings/${currentRec.id}/verify`, { method: 'POST' })).json();
    if (v.ok) {
      setStatus('#rec-action-status', `Checksum OK (${String(v.actual || '').slice(0, 12)}…)`, 'ok');
    } else if (v.stored) {
      setStatus('#rec-action-status', `Mismatch: stored ${String(v.stored).slice(0, 12)}… actual ${String(v.actual || '').slice(0, 12)}…`, 'err');
    } else {
      setStatus('#rec-action-status', `Stored checksum (${String(v.actual || '').slice(0, 12)}…)`, 'ok');
    }
  } catch (e) { setStatus('#rec-action-status', e.message, 'err'); }
});

$('#rec-transcode').addEventListener('click', () => {
  const det = $('#tr-run') && $('#tr-run').closest('details');
  if (det) { det.open = true; det.scrollIntoView({ block: 'nearest' }); }
});
$('#tr-run').addEventListener('click', async () => {
  if (!currentRec) return;
  const rawH = $('#tr-height').value.trim();
  const scale = rawH ? Number(rawH) : null;
  const body = {
    recording_id: currentRec.id,
    format: $('#tr-format').value,
    video_codec: $('#tr-vcodec').value,
    audio_codec: $('#tr-acodec').value,
    scale_height: (scale && Number.isFinite(scale) && scale > 0) ? Math.round(scale) : null,
  };
  setStatus('#tr-status', 'Transcoding…');
  try {
    const v = await (await api('/api/tools/transcode', { method: 'POST', body: JSON.stringify(body) })).json();
    setStatus('#tr-status', `Created ${v.path} (${v.format}/${v.video_codec})`, 'ok');
    loadRecordings();
  } catch (e) { setStatus('#tr-status', e.message, 'err'); }
});

$('#rec-protect-set').addEventListener('click', async () => {
  if (!currentRec) return;
  const pw = $('#rec-protect-pw').value;
  try {
    await api(`/api/recordings/${currentRec.id}/protect`, { method: 'PUT', body: JSON.stringify({ password: pw }) });
    currentRec._protected = true;
    $('#rec-protect-pw').value = '';
    setStatus('#rec-protect-status', 'Protection password set', 'ok');
    updatePlayerMeta();
  } catch (e) { setStatus('#rec-protect-status', e.message, 'err'); }
});
$('#rec-protect-clear').addEventListener('click', async () => {
  if (!currentRec) return;
  try {
    await api(`/api/recordings/${currentRec.id}/protect`, { method: 'DELETE' });
    currentRec._protected = false;
    setStatus('#rec-protect-status', 'Protection removed', 'ok');
    updatePlayerMeta();
  } catch (e) { setStatus('#rec-protect-status', e.message, 'err'); }
});
$('#rec-download-opts').addEventListener('click', async () => {
  if (!currentRec) return;
  const qs = new URLSearchParams();
  const pw = $('#rec-dl-password').value;
  const mark = $('#rec-dl-watermark').value.trim();
  if (pw) qs.set('password', pw);
  if (mark) qs.set('watermark', mark);
  const suffix = qs.toString() ? '?' + qs.toString() : '';
  setStatus('#rec-action-status', 'Preparing download…');
  try {
    const blob = await authBlob(`/api/recordings/${currentRec.id}/download${suffix}`);
    downloadBlob(blob, currentRec.path.split('/').pop() || `recording-${currentRec.id}.mp4`);
    setStatus('#rec-action-status', 'Download ready', 'ok');
  } catch (e) { setStatus('#rec-action-status', e.message, 'err'); }
});

async function loadShareLinks() {
  try {
    shareLinksCache = await (await api('/api/share-links')).json();
  } catch (e) {
    shareLinksCache = [];
    return;
  }
  const rows = $('#share-rows');
  if (!rows) return;
  rows.innerHTML = '';
  if (!shareLinksCache.length) {
    rows.innerHTML = '<tr><td colspan="7" class="hint">No share links yet.</td></tr>';
    return;
  }
  for (const l of shareLinksCache) {
    const url = absoluteUrl(l.url);
    const tr = document.createElement('tr');
    tr.innerHTML =
      `<td>${esc(camName(l.camera_id))} #${l.recording_id ?? '—'}</td>` +
      `<td class="mono" style="max-width:260px;word-break:break-all">${esc(url)}` +
      `${l.revoked ? ' <span class="badge">revoked</span>' : ''}</td>` +
      `<td>${l.protected ? 'Yes' : 'No'}</td>` +
      `<td>${l.expires_at ? esc(fmtClock(l.expires_at)) : 'Never'}</td>` +
      `<td>${l.views} / ${l.max_views > 0 ? l.max_views : '∞'}</td>` +
      `<td>${esc(l.created_by || '')}</td>` +
      `<td><button class="mini copy">Copy</button>` +
      `${l.revoked ? '' : ' <button class="mini danger revoke">Revoke</button>'}</td>`;
    tr.querySelector('.copy').addEventListener('click', () => copyText(url, '#share-status'));
    const rev = tr.querySelector('.revoke');
    if (rev) rev.addEventListener('click', async () => {
      try {
        await api(`/api/share-links/${l.id}`, { method: 'POST' });
      } catch (e) { setStatus('#share-status', e.message, 'err'); return; }
      setStatus('#share-status', 'Share link revoked', 'ok');
      loadShareLinks();
    });
    rows.appendChild(tr);
  }
}

$('#share-create-btn').addEventListener('click', async () => {
  if (!currentRec) return;
  const pw = $('#share-create-pw').value;
  const hours = Number($('#share-create-hours').value) || 0;
  const views = Number($('#share-create-views').value) || 0;
  const body = {
    recording_id: currentRec.id,
    password: pw || null,
    expires_in_hours: hours > 0 ? hours : null,
    max_views: views > 0 ? views : null,
  };
  setStatus('#share-status', 'Creating share link…');
  try {
    const l = await (await api('/api/share-links', { method: 'POST', body: JSON.stringify(body) })).json();
    $('#share-create-pw').value = '';
    setStatus('#share-status', `Created: ${absoluteUrl(l.url)}`, 'ok');
    await loadShareLinks();
  } catch (e) { setStatus('#share-status', e.message, 'err'); }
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
    case 'siren': return `siren ${camName(a.camera_id)} (${a.duration_seconds ?? 15}s)`;
    case 'spotlight': return `spotlight ${camName(a.camera_id)} (${a.duration_seconds ?? 15}s)`;
    case 'ptz_preset': return `PTZ preset #${a.preset_id ?? '?'} on ${camName(a.camera_id)}`;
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
  if (window.RcamCanvas && $('#rule-builder-mount')) {
    window.RcamCanvas.mountRuleBuilder($('#rule-builder-mount'), null, () => loadRules());
  }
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
  const needsBuilder = (r.actions || []).some((a) => ['siren', 'spotlight', 'ptz_preset'].includes(a.type));
  if (needsBuilder && window.RcamCanvas && $('#rule-builder-mount')) {
    window.RcamCanvas.mountRuleBuilder($('#rule-builder-mount'), r, () => loadRules());
    $('#rule-builder-mount').scrollIntoView({ behavior: 'smooth', block: 'start' });
    return;
  }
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

function fillSmsForm(s) {
  s = s || {};
  $('#sms-enabled').checked = !!s.enabled;
  $('#sms-gateway').value = s.gateway_url || '';
  $('#sms-apikey').value = '';
  $('#sms-apikey').placeholder = s.api_key === SECRET_MASK ? 'unchanged (configured)' : 'optional';
  $('#sms-sender').value = s.sender || '';
  $('#sms-recipients').value = (s.recipients || []).join('\n');
}

async function loadNotifications() {
  let data;
  try { data = await (await api('/api/notifications')).json(); } catch (e) {
    if (e.message !== 'unauthorized') alert(e.message);
    return;
  }
  fillEmailForm(data.email);
  fillPushForm(data.push);
  fillSmsForm(data.sms);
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

$('#sms-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const body = {
    enabled: $('#sms-enabled').checked,
    gateway_url: $('#sms-gateway').value.trim(),
    api_key: $('#sms-apikey').value,
    sender: $('#sms-sender').value.trim(),
    recipients: $('#sms-recipients').value.split(/[\n,;]+/).map((s) => s.trim()).filter(Boolean),
  };
  try {
    const v = await (await api('/api/notifications/sms', { method: 'PUT', body: JSON.stringify(body) })).json();
    fillSmsForm(v.sms);
    setStatus('#sms-status', 'Saved', 'ok');
  } catch (e) { setStatus('#sms-status', e.message, 'err'); }
});

$('#sms-test').addEventListener('click', async () => {
  setStatus('#sms-status', 'Sending test SMS…');
  try {
    await api('/api/notifications/sms/test', { method: 'POST' });
    setStatus('#sms-status', 'Test SMS sent', 'ok');
  } catch (e) { setStatus('#sms-status', e.message, 'err'); }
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
      if ($('#webhook-preset')) $('#webhook-preset').value = w.preset || 'generic';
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
  if ($('#webhook-preset')) $('#webhook-preset').value = 'generic';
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
    preset: ($('#webhook-preset') && $('#webhook-preset').value) || 'generic',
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
    rows.innerHTML = '<tr><td colspan="6" class="hint">No users yet.</td></tr>';
    return;
  }
  for (const u of users) {
    const tr = document.createElement('tr');
    const self = currentUser && u.id === currentUser.id;
    const access = [];
    if (u.inactivity_minutes) access.push(`timeout ${u.inactivity_minutes}m`);
    if (u.activation_schedule && u.activation_schedule.length === SCHED_LEN) access.push('schedule');
    if (u.ldap_dn) access.push('<span title="' + esc(u.ldap_dn) + '">LDAP</span>');
    tr.innerHTML =
      `<td>${esc(u.username)}${self ? ' <span class="hint">(you)</span>' : ''}</td>` +
      `<td>${esc(u.role)}</td><td>${u.enabled ? 'Yes' : 'No'}</td>` +
      `<td>${access.join(' · ') || '—'}</td>` +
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
  $('#user-inactivity').value = '0';
  $('#user-ldap').value = '';
  $('#user-sched-use').checked = false;
  $('#user-sched-wrap').classList.add('hidden');
  userSchedGrid.set(EMPTY_SCHED);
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
  $('#user-inactivity').value = u.inactivity_minutes ?? 0;
  $('#user-ldap').value = u.ldap_dn || '';
  const sched = u.activation_schedule && u.activation_schedule.length === SCHED_LEN ? u.activation_schedule : '';
  $('#user-sched-use').checked = !!sched;
  $('#user-sched-wrap').classList.toggle('hidden', !sched);
  userSchedGrid.set(sched || EMPTY_SCHED);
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
    inactivity_minutes: Number($('#user-inactivity').value) || 0,
    ldap_dn: $('#user-ldap').value.trim(),
    activation_schedule: $('#user-sched-use').checked ? userSchedGrid.get() : '',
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
$('#user-sched-use').addEventListener('change', () => {
  $('#user-sched-wrap').classList.toggle('hidden', !$('#user-sched-use').checked);
});
$('#user-sched-clear').addEventListener('click', () => userSchedGrid.fill('0'));
$('#user-sched-all').addEventListener('click', () => userSchedGrid.fill('1'));

// ---- system logs ----

function fillLogSettings(s) {
  if (!s) return;
  $('#ls-retention').value = s.retention_days ?? 0;
  $('#ls-maxrows').value = s.max_rows ?? 0;
  $('#ls-rotate').checked = !!s.rotate_enabled;
  $('#ls-syslog').checked = !!s.syslog_enabled;
  $('#ls-host').value = s.syslog_host || '';
  $('#ls-port').value = s.syslog_port || 514;
  $('#ls-proto').value = s.syslog_protocol || 'udp';
}

async function loadLogs() {
  let logs;
  try { logs = await (await api('/api/logs?limit=200')).json(); } catch (e) { return; }
  const rows = $('#log-rows');
  rows.innerHTML = '';
  if (!logs.length) {
    rows.innerHTML = '<tr><td colspan="4" class="hint">No log entries yet.</td></tr>';
  } else {
    for (const l of logs) {
      const tr = document.createElement('tr');
      tr.innerHTML = `<td>${esc(fmtClock(l.at))}</td><td></td><td></td><td></td>`;
      tr.children[1].textContent = l.username;
      tr.children[2].textContent = l.action;
      tr.children[3].textContent = l.detail || '';
      rows.appendChild(tr);
    }
  }
  try {
    const s = await (await api('/api/logs/settings')).json();
    fillLogSettings(s);
  } catch (e) {}
}

$('#logs-refresh').addEventListener('click', loadLogs);

async function exportLogs(fmt) {
  setStatus('#logs-status', 'Exporting…');
  try {
    const blob = await authBlob(`/api/logs/export?format=${fmt}&limit=50000`);
    downloadBlob(blob, fmt === 'xlsx' ? 'rcam-logs.xlsx' : 'rcam-logs.html');
    setStatus('#logs-status', `Exported ${fmt.toUpperCase()}`, 'ok');
  } catch (e) { setStatus('#logs-status', e.message, 'err'); }
}
$('#logs-export-html').addEventListener('click', () => exportLogs('html'));
$('#logs-export-xlsx').addEventListener('click', () => exportLogs('xlsx'));

$('#logs-rotate').addEventListener('click', async () => {
  setStatus('#logs-status', 'Rotating logs…');
  try {
    const v = await (await api('/api/logs/rotate', { method: 'POST' })).json();
    setStatus('#logs-status', `Removed ${v.deleted_old} expired, trimmed ${v.trimmed} over max`, 'ok');
    await loadLogs();
  } catch (e) { setStatus('#logs-status', e.message, 'err'); }
});

$('#ls-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const body = {
    retention_days: Number($('#ls-retention').value) || 0,
    max_rows: Number($('#ls-maxrows').value) || 0,
    rotate_enabled: $('#ls-rotate').checked,
    syslog_enabled: $('#ls-syslog').checked,
    syslog_host: $('#ls-host').value.trim(),
    syslog_port: Number($('#ls-port').value) || 514,
    syslog_protocol: $('#ls-proto').value,
  };
  try {
    const s = await (await api('/api/logs/settings', { method: 'PUT', body: JSON.stringify(body) })).json();
    fillLogSettings(s);
    setStatus('#ls-status', 'Saved', 'ok');
  } catch (e) { setStatus('#ls-status', e.message, 'err'); }
});

$('#ls-test').addEventListener('click', async () => {
  setStatus('#ls-test-status', 'Sending test message…');
  try {
    await api('/api/logs/syslog/test', { method: 'POST' });
    setStatus('#ls-test-status', 'Test syslog sent', 'ok');
  } catch (e) { setStatus('#ls-test-status', e.message, 'err'); }
});

// ---- live: I/O channels, camera groups, monitor layouts, modes ----

let editingGroupId = null;
let ioRowsCache = [];

function populateIoCamSelect() {
  const sel = $('#io-cam');
  if (!sel) return;
  const prev = sel.value;
  sel.innerHTML = '<option value="">—</option>' +
    camerasCache.map((c) => `<option value="${esc(c.id)}">${esc(c.name)}</option>`).join('');
  if ([...sel.options].some((o) => o.value === prev)) sel.value = prev;
}

function resetIoForm() {
  if (!$('#io-form')) return;
  $('#io-form').reset();
  $('#io-id').value = '';
  $('#io-save').textContent = 'Add I/O channel';
  $('#io-cancel').classList.add('hidden');
  populateIoCamSelect();
  setStatus('#io-status', '');
}

async function loadIo() {
  populateIoCamSelect();
  let rows;
  try { rows = await (await api('/api/io-channels')).json(); }
  catch (e) { if (e.message !== 'unauthorized') setStatus('#live-status', e.message, 'err'); return; }
  ioRowsCache = rows;
  const tbody = $('#io-rows');
  if (!tbody) return;
  tbody.innerHTML = '';
  if (!rows.length) {
    tbody.innerHTML = '<tr><td colspan="6" class="hint">No I/O channels yet.</td></tr>';
    return;
  }
  for (const ch of rows) {
    const hook = ch.token ? absoluteUrl('/io/' + ch.token) : '';
    const tr = document.createElement('tr');
    tr.innerHTML =
      `<td>${esc(ch.name)}</td><td>${esc(ch.kind)}</td>` +
      `<td>${ch.camera_id ? esc(camName(ch.camera_id)) : '—'}</td>` +
      `<td>${ch.state ? 'On' : 'Off'}</td>` +
      `<td class="mono" style="max-width:260px;word-break:break-all">${hook ? esc(hook) : '—'}</td>` +
      `<td>${ch.kind === 'output' ? '<button class="mini trig">Trigger</button> ' : ''}` +
      `${hook ? '<button class="mini copy">Copy hook</button> ' : ''}` +
      `<button class="mini edit">Edit</button> <button class="mini danger del">Delete</button></td>`;
    const trig = tr.querySelector('.trig');
    if (trig) trig.addEventListener('click', async () => {
      try {
        const v = await (await api(`/api/io-channels/${ch.id}/trigger`, { method: 'POST', body: JSON.stringify({ state: true }) })).json();
        setStatus('#io-status', `Triggered ${ch.name}${v && v.state !== undefined ? ' -> ' + v.state : ''}`, 'ok');
      } catch (e) { setStatus('#io-status', e.message, 'err'); }
      loadIo();
    });
    const copy = tr.querySelector('.copy');
    if (copy) copy.addEventListener('click', () => copyText(hook, '#io-status'));
    tr.querySelector('.edit').addEventListener('click', () => {
      $('#io-id').value = ch.id;
      $('#io-name').value = ch.name || '';
      $('#io-kind').value = ch.kind || 'output';
      populateIoCamSelect();
      $('#io-cam').value = ch.camera_id || '';
      $('#io-url').value = ch.url || '';
      $('#io-state').checked = !!ch.state;
      $('#io-save').textContent = 'Save I/O channel';
      $('#io-cancel').classList.remove('hidden');
      setStatus('#io-status', '');
    });
    tr.querySelector('.del').addEventListener('click', async () => {
      if (!confirm(`Delete I/O channel "${ch.name}"?`)) return;
      try { await api(`/api/io-channels/${ch.id}`, { method: 'DELETE' }); }
      catch (e) { setStatus('#io-status', e.message, 'err'); return; }
      loadIo();
    });
    tbody.appendChild(tr);
  }
}

$('#io-refresh').addEventListener('click', loadIo);
$('#io-cancel').addEventListener('click', resetIoForm);
$('#io-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const id = $('#io-id').value;
  const body = {
    camera_id: $('#io-cam').value || null,
    name: $('#io-name').value.trim(),
    kind: $('#io-kind').value,
    url: $('#io-url').value.trim(),
    state: $('#io-state').checked,
  };
  try {
    if (id) await api(`/api/io-channels/${id}`, { method: 'PUT', body: JSON.stringify(body) });
    else await api('/api/io-channels', { method: 'POST', body: JSON.stringify(body) });
    resetIoForm();
    await loadIo();
    setStatus('#io-status', 'Saved', 'ok');
  } catch (e) { setStatus('#io-status', e.message, 'err'); }
});

function resetGroupForm() {
  editingGroupId = null;
  if (!$('#grp-name')) return;
  $('#grp-name').value = '';
  $('#grp-desc').value = '';
  $('#grp-add').textContent = 'Add group';
  setStatus('#grp-status', '');
}

async function loadGroups() {
  let groups;
  try { groups = await (await api('/api/camera-groups')).json(); }
  catch (e) { if (e.message !== 'unauthorized') setStatus('#grp-status', e.message, 'err'); return; }
  groupsCache = groups || [];
  refreshGroupSelects();
  const box = $('#grp-list');
  if (!box) return;
  box.innerHTML = '';
  if (!groupsCache.length) {
    box.innerHTML = '<p class="hint">No camera groups yet.</p>';
    return;
  }
  for (const g of groupsCache) {
    const item = document.createElement('div');
    item.className = 'clip-item';
    item.innerHTML =
      `<span><strong>${esc(g.name)}</strong>${g.description ? ' — ' + esc(g.description) : ''}</span>` +
      `<span><button class="mini edit">Edit</button> <button class="mini danger del">Delete</button></span>`;
    item.querySelector('.edit').addEventListener('click', () => {
      editingGroupId = g.id;
      $('#grp-name').value = g.name || '';
      $('#grp-desc').value = g.description || '';
      $('#grp-add').textContent = 'Save group';
      setStatus('#grp-status', '');
    });
    item.querySelector('.del').addEventListener('click', async () => {
      if (!confirm(`Delete camera group "${g.name}"?`)) return;
      try { await api(`/api/camera-groups/${g.id}`, { method: 'DELETE' }); }
      catch (e) { setStatus('#grp-status', e.message, 'err'); return; }
      await loadGroups();
    });
    box.appendChild(item);
  }
}

$('#grp-add').addEventListener('click', async () => {
  const name = $('#grp-name').value.trim();
  if (!name) { setStatus('#grp-status', 'Group name is required', 'err'); return; }
  const body = { name, description: $('#grp-desc').value.trim() };
  const id = editingGroupId;
  try {
    if (id) await api(`/api/camera-groups/${id}`, { method: 'PUT', body: JSON.stringify(body) });
    else await api('/api/camera-groups', { method: 'POST', body: JSON.stringify(body) });
    resetGroupForm();
    await loadGroups();
    setStatus('#grp-status', 'Saved', 'ok');
  } catch (e) { setStatus('#grp-status', e.message, 'err'); }
});

function renderLayoutCamChecks(selected) {
  const box = $('#lx-cams');
  if (!box) return;
  if (!selected) {
    selected = [...box.querySelectorAll('input:checked')].map((i) => i.value);
  }
  box.innerHTML = camerasCache.length
    ? camerasCache.map((c) =>
      `<label class="check"><input type="checkbox" class="lx-cam" value="${esc(c.id)}"${selected.includes(c.id) ? ' checked' : ''}> ${esc(c.name)}</label>`).join('')
    : '<span class="hint">No cameras.</span>';
}

function resetLayoutForm() {
  if (!$('#lx-form')) return;
  $('#lx-form').reset();
  $('#lx-id').value = '';
  $('#lx-kind').value = 'custom';
  $('#lx-cols').value = '2';
  $('#lx-rows').value = '2';
  $('#lx-rotation').value = '0';
  refreshGroupSelects();
  $('#lx-group').value = '';
  $('#lx-save').textContent = 'Add layout';
  $('#lx-cancel').classList.add('hidden');
  renderLayoutCamChecks([]);
  setStatus('#lx-status', '');
}

function editLayout(l) {
  $('#lx-id').value = l.id;
  $('#lx-name').value = l.name || '';
  $('#lx-kind').value = l.kind || 'custom';
  $('#lx-cols').value = l.cols || 2;
  $('#lx-rows').value = l.rows || 2;
  $('#lx-rotation').value = l.rotation_seconds ?? 0;
  refreshGroupSelects();
  $('#lx-group').value = l.group_id || '';
  $('#lx-alert').value = (l.alert_kinds || []).join(',');
  renderLayoutCamChecks(l.camera_ids || []);
  $('#lx-save').textContent = 'Save layout';
  $('#lx-cancel').classList.remove('hidden');
  setStatus('#lx-status', '');
  $('#lx-form').scrollIntoView({ behavior: 'smooth', block: 'start' });
}

async function loadLiveLayouts() {
  let layouts;
  try { layouts = await (await api('/api/layouts')).json(); } catch (e) { return; }
  layoutsCache = layouts || [];
  try { await refreshCameraCache(); } catch (e) {}
  refreshGroupSelects();
  const sel = $('#live-layout');
  if (sel) {
    const prev = sel.value;
    sel.innerHTML = '<option value="">All cameras (auto)</option>' +
      layoutsCache.map((l) => `<option value="${l.id}">${esc(l.name)}</option>`).join('');
    if ([...sel.options].some((o) => o.value === prev)) sel.value = prev;
  }
  renderLayoutCamChecks();
  const box = $('#lx-list');
  if (!box) return;
  box.innerHTML = '';
  if (!layoutsCache.length) {
    box.innerHTML = '<p class="hint">No monitor layouts yet.</p>';
    return;
  }
  for (const l of layoutsCache) {
    const card = document.createElement('div');
    card.className = 'card';
    const group = l.group_id ? (groupsCache.find((g) => g.id === l.group_id) || {}).name : '';
    card.innerHTML =
      `<div class="card-head"><span class="card-title">${esc(l.name)}</span><span class="badge">${esc(l.kind)}</span></div>` +
      `<div class="card-meta">Grid ${l.cols}×${l.rows}` +
      `${l.rotation_seconds ? ` · rotate every ${l.rotation_seconds}s` : ''}` +
      `${l.camera_ids && l.camera_ids.length ? ` · ${l.camera_ids.length} camera(s)` : ''}` +
      `${group ? ` · group ${esc(group)}` : ''}` +
      `${l.alert_kinds && l.alert_kinds.length ? ` · alerts: ${esc(l.alert_kinds.join(', '))}` : ''}</div>` +
      `<div class="card-actions"><button class="mini edit">Edit</button> <button class="mini danger del">Delete</button></div>`;
    card.querySelector('.edit').addEventListener('click', () => editLayout(l));
    card.querySelector('.del').addEventListener('click', async () => {
      if (!confirm(`Delete layout "${l.name}"?`)) return;
      try { await api(`/api/layouts/${l.id}`, { method: 'DELETE' }); }
      catch (e) { setStatus('#lx-status', e.message, 'err'); return; }
      await loadLiveLayouts();
      if (activeTab === 'live') loadLive();
    });
    box.appendChild(card);
  }
}

$('#live-layout').addEventListener('change', () => { if (activeTab === 'live') loadLive(); });
$('#live-refresh').addEventListener('click', () => { loadLive(); loadAlerts(); loadIo(); loadGroups(); });
$('#lx-cancel').addEventListener('click', resetLayoutForm);
$('#lx-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const id = $('#lx-id').value;
  const body = {
    name: $('#lx-name').value.trim(),
    kind: $('#lx-kind').value,
    cols: Number($('#lx-cols').value) || 2,
    rows: Number($('#lx-rows').value) || 2,
    rotation_seconds: Number($('#lx-rotation').value) || 0,
    group_id: $('#lx-group').value || null,
    alert_kinds: $('#lx-alert').value.split(',').map((s) => s.trim()).filter(Boolean),
    camera_ids: [...document.querySelectorAll('#lx-cams input.lx-cam:checked')].map((i) => i.value),
  };
  try {
    if (id) await api(`/api/layouts/${id}`, { method: 'PUT', body: JSON.stringify(body) });
    else await api('/api/layouts', { method: 'POST', body: JSON.stringify(body) });
    resetLayoutForm();
    await loadLiveLayouts();
    setStatus('#lx-status', 'Saved', 'ok');
    if (activeTab === 'live') loadLive();
  } catch (e) { setStatus('#lx-status', e.message, 'err'); }
});

async function loadLiveModes() {
  let modes, active;
  try {
    [modes, active] = await Promise.all([
      (async () => (await api('/api/modes')).json())(),
      (async () => (await api('/api/modes/active')).json())(),
    ]);
  } catch (e) { return; }
  modesCache = modes || [];
  liveActiveMode = active && active.mode ? active.mode.name : null;
  const sel = $('#live-mode');
  if (sel) {
    sel.innerHTML = '<option value="">—</option>' +
      modesCache.map((m) => `<option value="${m.id}">${esc(m.name)}</option>`).join('');
    sel.value = active && active.mode ? String(active.mode.id) : '';
  }
  const badge = $('#live-mode-badge');
  if (badge) {
    if (liveActiveMode) {
      badge.textContent = 'Mode: ' + liveActiveMode;
      badge.classList.remove('hidden');
    } else {
      badge.classList.add('hidden');
    }
  }
  const footMode = $('#foot-mode');
  if (footMode) footMode.textContent = 'Mode: ' + (liveActiveMode || 'Default');
}

$('#live-mode').addEventListener('change', async () => {
  const id = $('#live-mode').value;
  if (!id) return;
  try {
    const m = await (await api(`/api/modes/${id}/activate`, { method: 'POST' })).json();
    setStatus('#live-status', `Mode: ${m.name}`, 'ok');
  } catch (e) { setStatus('#live-status', e.message, 'err'); }
  await loadLiveModes();
});

// ---- cameras: manage panel (masks, PTZ, zones, livecam, broadcast, timelapse, migrate, probe) ----

let editingMaskId = null;

function resetManagePanel() {
  if (camCanvasHandle && camCanvasHandle.destroy) { camCanvasHandle.destroy(); camCanvasHandle = null; }
  if ($('#cm-canvas-editor')) $('#cm-canvas-editor').innerHTML = '';
  if ($('#cm-hardware-host')) $('#cm-hardware-host').innerHTML = '';
  manageCamId = null;
  editingMaskId = null;
  const panel = $('#cam-manage');
  if (!panel) return;
  panel.classList.add('hidden');
  $('#cm-title').textContent = 'Camera';
  for (const sel of ['#cm-mask-rows', '#cm-preset-rows', '#cm-patrol-rows', '#cm-zone-rows', '#cm-livecam-rows']) {
    $(sel).innerHTML = '';
  }
  for (const sel of ['#cm-ptz-status', '#cm-bc-status', '#cm-tl-status', '#cm-migrate-status', '#cm-probe-status', '#cm-manage-status']) {
    setStatus(sel, '');
  }
  $('#cm-mask-add').textContent = 'Add mask';
  $('#cm-ptz-track').checked = false;
  $('#cm-migrate-site').innerHTML = '';
}

function resetMaskForm() {
  editingMaskId = null;
  $('#cm-mask-name').value = '';
  $('#cm-mask-x').value = '0.1';
  $('#cm-mask-y').value = '0.1';
  $('#cm-mask-w').value = '0.2';
  $('#cm-mask-h').value = '0.2';
  $('#cm-mask-dynamic').checked = false;
  $('#cm-mask-blur').checked = false;
  $('#cm-mask-add').textContent = 'Add mask';
}

async function loadManageMasks() {
  if (!manageCamId) return;
  let rows;
  try { rows = await (await api(`/api/cameras/${manageCamId}/masks`)).json(); }
  catch (e) { setStatus('#cm-manage-status', e.message, 'err'); return; }
  const masks = rows || [];
  const tbody = $('#cm-mask-rows');
  tbody.innerHTML = '';
  if (!masks.length) {
    tbody.innerHTML = '<tr><td colspan="4" class="hint">No privacy masks.</td></tr>';
    return;
  }
  for (const m of masks) {
    const tr = document.createElement('tr');
    tr.innerHTML =
      `<td>${esc(m.name || '(unnamed)')}</td>` +
      `<td class="mono">x ${m.x}, y ${m.y}, ${m.w}x${m.h}</td>` +
      `<td>${m.dynamic ? 'dynamic' : 'static'}${m.blur ? ', blur' : ''}</td>` +
      `<td><button class="mini edit">Edit</button> <button class="mini danger del">Delete</button></td>`;
    tr.querySelector('.edit').addEventListener('click', () => {
      editingMaskId = m.id;
      $('#cm-mask-name').value = m.name || '';
      $('#cm-mask-x').value = m.x;
      $('#cm-mask-y').value = m.y;
      $('#cm-mask-w').value = m.w;
      $('#cm-mask-h').value = m.h;
      $('#cm-mask-dynamic').checked = !!m.dynamic;
      $('#cm-mask-blur').checked = !!m.blur;
      $('#cm-mask-add').textContent = 'Save mask';
    });
    tr.querySelector('.del').addEventListener('click', async () => {
      try { await api(`/api/masks/${m.id}`, { method: 'DELETE' }); }
      catch (e) { setStatus('#cm-manage-status', e.message, 'err'); return; }
      await loadManageMasks();
    });
    tbody.appendChild(tr);
  }
}

$('#cm-mask-add').addEventListener('click', async () => {
  if (!manageCamId) return;
  const body = {
    name: $('#cm-mask-name').value.trim(),
    x: Number($('#cm-mask-x').value),
    y: Number($('#cm-mask-y').value),
    w: Number($('#cm-mask-w').value),
    h: Number($('#cm-mask-h').value),
    dynamic: $('#cm-mask-dynamic').checked,
    blur: $('#cm-mask-blur').checked,
  };
  try {
    if (editingMaskId) await api(`/api/masks/${editingMaskId}`, { method: 'PUT', body: JSON.stringify(body) });
    else await api(`/api/cameras/${manageCamId}/masks`, { method: 'POST', body: JSON.stringify(body) });
    resetMaskForm();
    await loadManageMasks();
    setStatus('#cm-manage-status', 'Mask saved', 'ok');
  } catch (e) { setStatus('#cm-manage-status', e.message, 'err'); }
});

async function loadManagePresets() {
  if (!manageCamId) return;
  let rows;
  try { rows = await (await api(`/api/cameras/${manageCamId}/ptz/presets`)).json(); }
  catch (e) { setStatus('#cm-ptz-status', e.message, 'err'); return; }
  const presets = rows || [];
  const box = $('#cm-preset-rows');
  box.innerHTML = '';
  if (!presets.length) box.innerHTML = '<p class="hint">No presets.</p>';
  for (const p of presets) {
    const item = document.createElement('div');
    item.className = 'clip-item';
    item.innerHTML =
      `<span><strong>${esc(p.name)}</strong> <span class="card-meta">pan ${p.pan}, tilt ${p.tilt}, zoom ${p.zoom}</span></span>` +
      `<span><button class="mini goto">Goto</button> <button class="mini danger del">Delete</button></span>`;
    item.querySelector('.goto').addEventListener('click', async () => {
      try {
        await api(`/api/ptz/presets/${p.id}/goto`, { method: 'POST' });
        setStatus('#cm-ptz-status', `Moving to preset ${p.name}`, 'ok');
      } catch (e) { setStatus('#cm-ptz-status', e.message, 'err'); }
    });
    item.querySelector('.del').addEventListener('click', async () => {
      try { await api(`/api/ptz/presets/${p.id}`, { method: 'DELETE' }); }
      catch (e) { setStatus('#cm-ptz-status', e.message, 'err'); return; }
      await loadManagePresets();
      await loadManagePatrols();
    });
    box.appendChild(item);
  }
  const sel = $('#cm-patrol-presets');
  const prev = [...sel.selectedOptions].map((o) => o.value);
  sel.innerHTML = presets.map((p) => `<option value="${p.id}">${esc(p.name)}</option>`).join('');
  for (const o of sel.options) if (prev.includes(o.value)) o.selected = true;
}

async function loadManagePatrols() {
  if (!manageCamId) return;
  let rows;
  try { rows = await (await api(`/api/cameras/${manageCamId}/ptz/patrols`)).json(); }
  catch (e) { setStatus('#cm-ptz-status', e.message, 'err'); return; }
  const patrols = rows || [];
  const box = $('#cm-patrol-rows');
  box.innerHTML = '';
  if (!patrols.length) box.innerHTML = '<p class="hint">No patrols.</p>';
  for (const p of patrols) {
    const item = document.createElement('div');
    item.className = 'clip-item';
    item.innerHTML =
      `<span><strong>${esc(p.name)}</strong> <span class="card-meta">${p.preset_ids.length} preset(s), every ${p.interval_seconds}s, ${p.enabled ? 'on' : 'off'}</span></span>` +
      `<span><button class="mini toggle">${p.enabled ? 'Disable' : 'Enable'}</button> <button class="mini danger del">Delete</button></span>`;
    item.querySelector('.toggle').addEventListener('click', async () => {
      const body = {
        name: p.name,
        preset_ids: p.preset_ids,
        interval_seconds: p.interval_seconds,
        enabled: !p.enabled,
      };
      try {
        await api(`/api/ptz/patrols/${p.id}`, { method: 'PUT', body: JSON.stringify(body) });
      } catch (e) { setStatus('#cm-ptz-status', e.message, 'err'); return; }
      await loadManagePatrols();
    });
    item.querySelector('.del').addEventListener('click', async () => {
      try { await api(`/api/ptz/patrols/${p.id}`, { method: 'DELETE' }); }
      catch (e) { setStatus('#cm-ptz-status', e.message, 'err'); return; }
      await loadManagePatrols();
    });
    box.appendChild(item);
  }
}

$('#cm-preset-add').addEventListener('click', async () => {
  if (!manageCamId) return;
  const body = {
    name: $('#cm-preset-name').value.trim(),
    pan: Number($('#cm-preset-pan').value) || 0,
    tilt: Number($('#cm-preset-tilt').value) || 0,
    zoom: Number($('#cm-preset-zoom').value) || 0,
  };
  if (!body.name) { setStatus('#cm-ptz-status', 'Preset name is required', 'err'); return; }
  try {
    await api(`/api/cameras/${manageCamId}/ptz/presets`, { method: 'POST', body: JSON.stringify(body) });
    $('#cm-preset-name').value = '';
    await loadManagePresets();
    setStatus('#cm-ptz-status', 'Preset added', 'ok');
  } catch (e) { setStatus('#cm-ptz-status', e.message, 'err'); }
});

$('#cm-patrol-add').addEventListener('click', async () => {
  if (!manageCamId) return;
  const presetIds = [...$('#cm-patrol-presets').selectedOptions].map((o) => Number(o.value));
  const body = {
    name: $('#cm-patrol-name').value.trim(),
    preset_ids: presetIds,
    interval_seconds: Number($('#cm-patrol-interval').value) || 30,
    enabled: true,
  };
  if (!body.name) { setStatus('#cm-ptz-status', 'Patrol name is required', 'err'); return; }
  try {
    await api(`/api/cameras/${manageCamId}/ptz/patrols`, { method: 'POST', body: JSON.stringify(body) });
    $('#cm-patrol-name').value = '';
    await loadManagePatrols();
    setStatus('#cm-ptz-status', 'Patrol added', 'ok');
  } catch (e) { setStatus('#cm-ptz-status', e.message, 'err'); }
});

$('#cm-ptz-move').addEventListener('click', async () => {
  if (!manageCamId) return;
  const body = {
    pan: Number($('#cm-ptz-pan').value) || 0,
    tilt: Number($('#cm-ptz-tilt').value) || 0,
    zoom: Number($('#cm-ptz-zoom').value) || 0,
  };
  try {
    await api(`/api/cameras/${manageCamId}/ptz/move`, { method: 'POST', body: JSON.stringify(body) });
    setStatus('#cm-ptz-status', 'Moving', 'ok');
  } catch (e) { setStatus('#cm-ptz-status', e.message, 'err'); }
});

$('#cm-ptz-stop').addEventListener('click', async () => {
  if (!manageCamId) return;
  try {
    await api(`/api/cameras/${manageCamId}/ptz/stop`, { method: 'POST' });
    setStatus('#cm-ptz-status', 'Stopped', 'ok');
  } catch (e) { setStatus('#cm-ptz-status', e.message, 'err'); }
});

$('#cm-ptz-track').addEventListener('change', async () => {
  if (!manageCamId) return;
  const enabled = $('#cm-ptz-track').checked;
  try {
    await api(`/api/cameras/${manageCamId}/ptz/auto-track`, { method: 'POST', body: JSON.stringify({ enabled }) });
    setStatus('#cm-ptz-status', `Auto-tracking ${enabled ? 'enabled' : 'disabled'}`, 'ok');
    refreshCameraCache().catch(() => {});
  } catch (e) { setStatus('#cm-ptz-status', e.message, 'err'); }
});

async function loadManageZones() {
  if (!manageCamId) return;
  let rows;
  try { rows = await (await api(`/api/cameras/${manageCamId}/analytics-zones`)).json(); }
  catch (e) { setStatus('#cm-manage-status', e.message, 'err'); return; }
  const zones = rows || [];
  const tbody = $('#cm-zone-rows');
  tbody.innerHTML = '';
  if (!zones.length) {
    tbody.innerHTML = '<tr><td colspan="5" class="hint">No analytics zones.</td></tr>';
    return;
  }
  for (const z of zones) {
    const tr = document.createElement('tr');
    const params = z.params && Object.keys(z.params).length ? JSON.stringify(z.params) : '';
    tr.innerHTML =
      `<td>${esc(z.name)}</td><td>${esc(z.kind)}</td>` +
      `<td class="mono">${z.x}, ${z.y} ${z.w}x${z.h}</td>` +
      `<td class="mono" style="max-width:220px;word-break:break-all">${esc(params || '-')}</td>` +
      `<td><button class="mini danger del">Delete</button></td>`;
    tr.querySelector('.del').addEventListener('click', async () => {
      try { await api(`/api/analytics-zones/${z.id}`, { method: 'DELETE' }); }
      catch (e) { setStatus('#cm-manage-status', e.message, 'err'); return; }
      await loadManageZones();
    });
    tbody.appendChild(tr);
  }
}

$('#cm-zone-add').addEventListener('click', async () => {
  if (!manageCamId) return;
  let params;
  try { params = parseJsonField('#cm-zone-params', {}); }
  catch (e) { setStatus('#cm-manage-status', e.message, 'err'); return; }
  const body = {
    name: $('#cm-zone-name').value.trim(),
    kind: $('#cm-zone-kind').value,
    x: Number($('#cm-zone-x').value),
    y: Number($('#cm-zone-y').value),
    w: Number($('#cm-zone-w').value),
    h: Number($('#cm-zone-h').value),
    params,
  };
  try {
    await api(`/api/cameras/${manageCamId}/analytics-zones`, { method: 'POST', body: JSON.stringify(body) });
    $('#cm-zone-name').value = '';
    $('#cm-zone-params').value = '';
    await loadManageZones();
    setStatus('#cm-manage-status', 'Zone added', 'ok');
  } catch (e) { setStatus('#cm-manage-status', e.message, 'err'); }
});

async function loadManageLivecams() {
  if (!manageCamId) return;
  let rows;
  try { rows = await (await api(`/api/cameras/${manageCamId}/livecam`)).json(); }
  catch (e) { setStatus('#cm-manage-status', e.message, 'err'); return; }
  const list = rows || [];
  const box = $('#cm-livecam-rows');
  box.innerHTML = '';
  if (!list.length) box.innerHTML = '<p class="hint">No phone camera links.</p>';
  for (const l of list) {
    const capture = absoluteUrl(l.capture_url);
    const stream = absoluteUrl(l.stream_url);
    const item = document.createElement('div');
    item.className = 'clip-item';
    item.innerHTML =
      `<span><span class="mono" style="word-break:break-all">${esc(capture)}</span> ` +
      `<span class="card-meta">created ${esc(fmtClock(l.created_at))}${l.last_frame_at ? ', last frame ' + esc(fmtClock(l.last_frame_at)) : ''}</span></span>` +
      `<span><button class="mini copy-cap">Copy link</button> <button class="mini copy-stream">Copy stream</button> ` +
      `<button class="mini open">Open</button> <button class="mini danger del">Delete</button></span>`;
    item.querySelector('.copy-cap').addEventListener('click', () => copyText(capture, '#cm-manage-status'));
    item.querySelector('.copy-stream').addEventListener('click', () => copyText(stream, '#cm-manage-status'));
    item.querySelector('.open').addEventListener('click', () => window.open(l.capture_url, '_blank'));
    item.querySelector('.del').addEventListener('click', async () => {
      try { await api(`/api/livecam/${l.id}`, { method: 'DELETE' }); }
      catch (e) { setStatus('#cm-manage-status', e.message, 'err'); return; }
      await loadManageLivecams();
    });
    box.appendChild(item);
  }
}

$('#cm-livecam-create').addEventListener('click', async () => {
  if (!manageCamId) return;
  try {
    await api(`/api/cameras/${manageCamId}/livecam`, { method: 'POST' });
    await loadManageLivecams();
    setStatus('#cm-manage-status', 'Phone camera link created', 'ok');
  } catch (e) { setStatus('#cm-manage-status', e.message, 'err'); }
});

async function loadManageBroadcast() {
  if (!manageCamId) return;
  try {
    const v = await (await api(`/api/cameras/${manageCamId}/broadcast`)).json();
    if (v.active) {
      $('#cm-bc-url').value = v.url || '';
      setStatus('#cm-bc-status', `Broadcasting to ${v.url} since ${fmtClock(v.started_at)}`, 'ok');
    } else {
      setStatus('#cm-bc-status', 'Not broadcasting');
    }
  } catch (e) { setStatus('#cm-bc-status', e.message, 'err'); }
}

$('#cm-bc-start').addEventListener('click', async () => {
  if (!manageCamId) return;
  try {
    const v = await (await api(`/api/cameras/${manageCamId}/broadcast`, {
      method: 'POST',
      body: JSON.stringify({ url: $('#cm-bc-url').value.trim() }),
    })).json();
    setStatus('#cm-bc-status', `Broadcasting to ${v.url}`, 'ok');
  } catch (e) { setStatus('#cm-bc-status', e.message, 'err'); }
});

$('#cm-bc-stop').addEventListener('click', async () => {
  if (!manageCamId) return;
  try {
    await api(`/api/cameras/${manageCamId}/broadcast`, { method: 'DELETE' });
    setStatus('#cm-bc-status', 'Broadcast stopped', 'ok');
  } catch (e) { setStatus('#cm-bc-status', e.message, 'err'); }
});

async function loadManageTimelapse() {
  if (!manageCamId) return;
  try {
    const v = await (await api(`/api/cameras/${manageCamId}/timelapse`)).json();
    setStatus('#cm-tl-status', `${v.count} frame(s) captured${v.interval_seconds ? `, interval ${v.interval_seconds}s` : ''}`);
  } catch (e) { setStatus('#cm-tl-status', e.message, 'err'); }
}

$('#cm-tl-render').addEventListener('click', async () => {
  if (!manageCamId) return;
  setStatus('#cm-tl-status', 'Rendering time-lapse...');
  try {
    const v = await (await api(`/api/cameras/${manageCamId}/timelapse/render`, { method: 'POST' })).json();
    setStatus('#cm-tl-status', `Rendered ${v.frames} frame(s) to ${v.file} (${v.url})`, 'ok');
  } catch (e) { setStatus('#cm-tl-status', e.message, 'err'); }
});

$('#cm-tl-clear').addEventListener('click', async () => {
  if (!manageCamId || !confirm('Delete all time-lapse frames for this camera?')) return;
  try {
    const v = await (await api(`/api/cameras/${manageCamId}/timelapse`, { method: 'DELETE' })).json();
    setStatus('#cm-tl-status', `Cleared ${v.removed} frame(s)`, 'ok');
  } catch (e) { setStatus('#cm-tl-status', e.message, 'err'); }
});

async function loadManageMigrate() {
  const sel = $('#cm-migrate-site');
  sel.innerHTML = '';
  try {
    const sites = await (await api('/api/sites')).json();
    sitesCache = sites || [];
    for (const s of sitesCache.filter((x) => x.enabled)) {
      const o = document.createElement('option');
      o.value = s.id;
      o.textContent = `${s.name} (${s.api_url})`;
      sel.appendChild(o);
    }
    if (!sel.options.length) sel.innerHTML = '<option value="">No enabled sites</option>';
  } catch (e) {
    sel.innerHTML = '<option value="">Sites unavailable</option>';
  }
}

$('#cm-migrate-btn').addEventListener('click', async () => {
  if (!manageCamId) return;
  const siteId = Number($('#cm-migrate-site').value);
  if (!siteId) { setStatus('#cm-migrate-status', 'Select a target site first', 'err'); return; }
  if (!confirm('Migrate this camera to the selected site? It will be removed locally.')) return;
  setStatus('#cm-migrate-status', 'Migrating...');
  try {
    const v = await (await api(`/api/cameras/${manageCamId}/migrate`, {
      method: 'POST',
      body: JSON.stringify({ site_id: siteId }),
    })).json();
    setStatus('#cm-migrate-status', `Migrated to ${v.site_name}`, 'ok');
    resetManagePanel();
    await loadCameras();
  } catch (e) { setStatus('#cm-migrate-status', e.message, 'err'); }
});

$('#cm-probe-btn').addEventListener('click', async () => {
  if (!manageCamId) return;
  setStatus('#cm-probe-status', 'Probing...');
  try {
    const v = await (await api(`/api/cameras/${manageCamId}/onvif/probe`, { method: 'POST' })).json();
    const profiles = (v.profiles || []).map((p) => p.name || p.token || '?');
    setStatus('#cm-probe-status', `OK: ${profiles.length} profile(s)${profiles.length ? ' - ' + profiles.join(', ') : ''}`, 'ok');
  } catch (e) { setStatus('#cm-probe-status', e.message, 'err'); }
});

async function openManage(c) {
  manageCamId = c.id;
  editingMaskId = null;
  resetMaskForm();
  const panel = $('#cam-manage');
  panel.classList.remove('hidden');
  $('#cm-title').textContent = 'Manage: ' + c.name;
  for (const sel of ['#cm-ptz-status', '#cm-bc-status', '#cm-tl-status', '#cm-migrate-status', '#cm-probe-status', '#cm-manage-status']) {
    setStatus(sel, '');
  }
  $('#cm-ptz-track').checked = !!c.ptz_auto_track;
  panel.scrollIntoView({ behavior: 'smooth', block: 'start' });
  if (camCanvasHandle && camCanvasHandle.destroy) { camCanvasHandle.destroy(); camCanvasHandle = null; }
  if (window.RcamCanvas && $('#cm-canvas-editor')) {
    camCanvasHandle = window.RcamCanvas.mountCameraCanvasEditor(c.id, $('#cm-canvas-editor'));
  }
  if (window.RcamDash && $('#cm-hardware-host')) {
    window.RcamDash.loadHardwarePanel(c.id, $('#cm-hardware-host'));
  }
  await Promise.all([
    loadManageMasks(),
    loadManagePresets().then(() => loadManagePatrols()),
    loadManageZones(),
    loadManageLivecams(),
    loadManageBroadcast(),
    loadManageTimelapse(),
    loadManageMigrate(),
  ]);
}

$('#cm-close').addEventListener('click', resetManagePanel);

// ---- cameras: batch import / export / scan / ONVIF ----

$('#cam-import-btn').addEventListener('click', async () => {
  const file = $('#cam-import-file').files[0];
  if (!file) { alert('Choose a .xlsx, .csv or .tsv file first'); return; }
  const dry = $('#cam-import-dry').checked;
  const box = $('#cam-batch-result');
  try {
    const buf = await file.arrayBuffer();
    const res = await fetch('/api/cameras/import?dry_run=' + (dry ? '1' : '0'), {
      method: 'POST',
      headers: { Authorization: 'Bearer ' + token(), 'Content-Type': 'application/octet-stream' },
      body: buf,
    });
    if (res.status === 401) { showLogin(); return; }
    const data = await res.json().catch(() => ({}));
    box.textContent = JSON.stringify(data, null, 2);
    box.classList.remove('hidden');
    if (res.ok && !dry) await loadCameras();
  } catch (e) { alert(e.message); }
});

$('#cam-export-link').addEventListener('click', async (ev) => {
  ev.preventDefault();
  try {
    const blob = await authBlob('/api/cameras/export');
    downloadBlob(blob, 'cameras.xlsx');
  } catch (e) { alert(e.message); }
});

$('#cam-scan-btn').addEventListener('click', async () => {
  const box = $('#cam-batch-result');
  const body = {};
  const cidr = $('#cam-scan-cidr').value.trim();
  const start = $('#cam-scan-start').value.trim();
  const end = $('#cam-scan-end').value.trim();
  const ports = $('#cam-scan-ports').value.split(',')
    .map((s) => Number(s.trim()))
    .filter((n) => Number.isInteger(n) && n > 0 && n < 65536);
  if (cidr) body.cidr = cidr;
  if (start) body.start = start;
  if (end) body.end = end;
  if (ports.length) body.ports = ports;
  box.textContent = 'Scanning...';
  box.classList.remove('hidden');
  try {
    const data = await (await api('/api/cameras/scan', { method: 'POST', body: JSON.stringify(body) })).json();
    box.textContent = JSON.stringify(data, null, 2);
  } catch (e) { box.textContent = e.message; }
});

$('#onvif-discover-btn').addEventListener('click', async () => {
  const box = $('#onvif-discover-rows');
  box.innerHTML = '<p class="hint">Discovering...</p>';
  try {
    const data = await (await api('/api/onvif/discover', { method: 'POST', body: JSON.stringify({}) })).json();
    const devices = data.devices || [];
    box.innerHTML = '';
    if (!devices.length) { box.innerHTML = '<p class="hint">No devices found.</p>'; return; }
    for (const d of devices) {
      const host = d.ip || d.address || '';
      const item = document.createElement('div');
      item.className = 'clip-item';
      item.style.cursor = 'pointer';
      item.innerHTML = `<span><strong>${esc(d.address || host)}</strong>${d.xaddr ? ` <span class="card-meta">${esc(d.xaddr)}</span>` : ''}</span><span class="hint">Use</span>`;
      item.addEventListener('click', () => {
        $('#onvif-reg-host').value = host;
        if (!$('#onvif-reg-name').value) $('#onvif-reg-name').value = d.address || host;
        setStatus('#onvif-register-status', `Selected ${host}`);
      });
      box.appendChild(item);
    }
  } catch (e) { box.innerHTML = `<p class="hint">${esc(e.message)}</p>`; }
});

$('#onvif-register-btn').addEventListener('click', async () => {
  const host = $('#onvif-reg-host').value.trim();
  const name = $('#onvif-reg-name').value.trim();
  if (!name || !host) { setStatus('#onvif-register-status', 'Name and host are required', 'err'); return; }
  const port = Number($('#onvif-reg-port').value);
  const body = {
    name,
    host,
    port: port > 0 ? port : null,
    username: $('#onvif-reg-user').value.trim() || null,
    password: $('#onvif-reg-pass').value || null,
    profile_token: $('#onvif-reg-profile').value.trim() || null,
    recording: $('#onvif-reg-recording').checked,
  };
  setStatus('#onvif-register-status', 'Registering...');
  try {
    const cam = await (await api('/api/onvif/register', { method: 'POST', body: JSON.stringify(body) })).json();
    setStatus('#onvif-register-status', `Added camera ${cam.name}`, 'ok');
    await loadCameras();
  } catch (e) { setStatus('#onvif-register-status', e.message, 'err'); }
});

// ---- operational modes & geofences ----

function modeScheduleText(s) {
  if (!s) return 'Manual only';
  let active = 0;
  for (const ch of s) if (ch === '1') active++;
  if (active === 0) return 'Never';
  if (active >= SCHED_LEN) return 'All week';
  return `${active / 2}h/week active`;
}

function populateModeSelects() {
  for (const sel of ['#geo-inside', '#geo-outside']) {
    const el = $(sel);
    if (!el) return;
    const prev = el.value;
    el.innerHTML = '<option value="">-</option>' +
      modesCache.map((m) => `<option value="${esc(m.name)}">${esc(m.name)}</option>`).join('');
    if ([...el.options].some((o) => o.value === prev)) el.value = prev;
  }
}

function resetModeForm() {
  if (!$('#mode-form')) return;
  $('#mode-form').reset();
  $('#mode-id').value = '';
  modeSchedGrid.set(EMPTY_SCHED);
  $('#mode-sched-use').checked = false;
  $('#mode-sched-wrap').classList.add('hidden');
  $('#mode-save').textContent = 'Add mode';
  $('#mode-cancel').classList.add('hidden');
  setStatus('#mode-status', '');
}

async function loadModes() {
  let modes;
  try { modes = await (await api('/api/modes')).json(); }
  catch (e) { if (e.message !== 'unauthorized') setStatus('#mode-status', e.message, 'err'); return; }
  modesCache = modes || [];
  populateModeSelects();
  const tbody = $('#mode-rows');
  if (!tbody) return;
  tbody.innerHTML = '';
  if (!modesCache.length) {
    tbody.innerHTML = '<tr><td colspan="5" class="hint">No modes yet.</td></tr>';
    return;
  }
  for (const m of modesCache) {
    const tr = document.createElement('tr');
    tr.innerHTML =
      `<td>${esc(m.name)}</td><td>${esc(m.description || '')}</td>` +
      `<td>${m.active ? '<span class="badge">Active</span>' : '-'}</td>` +
      `<td>${esc(modeScheduleText(m.schedule))}</td>` +
      `<td>${m.active ? '' : '<button class="mini act">Activate</button> '}` +
      `<button class="mini edit">Edit</button> <button class="mini danger del">Delete</button></td>`;
    const act = tr.querySelector('.act');
    if (act) act.addEventListener('click', async () => {
      try {
        const r = await (await api(`/api/modes/${m.id}/activate`, { method: 'POST' })).json();
        setStatus('#mode-status', `Mode "${r.name}" activated`, 'ok');
      } catch (e) { setStatus('#mode-status', e.message, 'err'); return; }
      await loadModes();
      await loadLiveModes();
    });
    tr.querySelector('.edit').addEventListener('click', () => {
      $('#mode-id').value = m.id;
      $('#mode-name').value = m.name || '';
      $('#mode-desc').value = m.description || '';
      const has = !!(m.schedule && m.schedule.length === SCHED_LEN);
      $('#mode-sched-use').checked = has;
      $('#mode-sched-wrap').classList.toggle('hidden', !has);
      modeSchedGrid.set(has ? m.schedule : EMPTY_SCHED);
      $('#mode-save').textContent = 'Save mode';
      $('#mode-cancel').classList.remove('hidden');
      setStatus('#mode-status', '');
      $('#mode-form').scrollIntoView({ behavior: 'smooth', block: 'start' });
    });
    tr.querySelector('.del').addEventListener('click', async () => {
      if (!confirm(`Delete mode "${m.name}"?`)) return;
      try { await api(`/api/modes/${m.id}`, { method: 'DELETE' }); }
      catch (e) { setStatus('#mode-status', e.message, 'err'); return; }
      await loadModes();
      await loadLiveModes();
    });
    tbody.appendChild(tr);
  }
}

$('#mode-sched-use').addEventListener('change', () => {
  $('#mode-sched-wrap').classList.toggle('hidden', !$('#mode-sched-use').checked);
});
$('#mode-sched-clear').addEventListener('click', () => modeSchedGrid.fill('0'));
$('#mode-sched-all').addEventListener('click', () => modeSchedGrid.fill('1'));
$('#mode-cancel').addEventListener('click', resetModeForm);
$('#mode-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const id = $('#mode-id').value;
  const body = {
    name: $('#mode-name').value.trim(),
    description: $('#mode-desc').value.trim(),
    schedule: $('#mode-sched-use').checked ? modeSchedGrid.get() : '',
  };
  try {
    if (id) await api(`/api/modes/${id}`, { method: 'PUT', body: JSON.stringify(body) });
    else await api('/api/modes', { method: 'POST', body: JSON.stringify(body) });
    resetModeForm();
    await loadModes();
    await loadLiveModes();
    setStatus('#mode-status', 'Saved', 'ok');
  } catch (e) { setStatus('#mode-status', e.message, 'err'); }
});

function resetGeofenceForm() {
  if (!$('#geo-form')) return;
  $('#geo-form').reset();
  $('#geo-id').value = '';
  $('#geo-lat').value = '0';
  $('#geo-lon').value = '0';
  $('#geo-radius').value = '200';
  $('#geo-enabled').checked = true;
  $('#geo-save').textContent = 'Add geofence';
  $('#geo-cancel').classList.add('hidden');
  setStatus('#geo-status', '');
  populateModeSelects();
}

async function loadGeofences() {
  populateModeSelects();
  let fences;
  try { fences = await (await api('/api/geofences')).json(); }
  catch (e) { if (e.message !== 'unauthorized') setStatus('#geo-status', e.message, 'err'); return; }
  const tbody = $('#geo-rows');
  if (!tbody) return;
  tbody.innerHTML = '';
  if (!fences.length) {
    tbody.innerHTML = '<tr><td colspan="7" class="hint">No geofences yet.</td></tr>';
    return;
  }
  for (const f of fences) {
    const tr = document.createElement('tr');
    tr.innerHTML =
      `<td>${esc(f.name)}</td><td class="mono">${f.lat}, ${f.lon}</td><td>${f.radius_m} m</td>` +
      `<td>${esc(f.mode_inside || '-')}</td><td>${esc(f.mode_outside || '-')}</td>` +
      `<td>${f.enabled ? 'Yes' : 'No'}</td>` +
      `<td><button class="mini edit">Edit</button> <button class="mini danger del">Delete</button></td>`;
    tr.querySelector('.edit').addEventListener('click', () => {
      populateModeSelects();
      $('#geo-id').value = f.id;
      $('#geo-name').value = f.name || '';
      $('#geo-lat').value = f.lat;
      $('#geo-lon').value = f.lon;
      $('#geo-radius').value = f.radius_m;
      $('#geo-inside').value = f.mode_inside || '';
      $('#geo-outside').value = f.mode_outside || '';
      $('#geo-enabled').checked = !!f.enabled;
      $('#geo-save').textContent = 'Save geofence';
      $('#geo-cancel').classList.remove('hidden');
      setStatus('#geo-status', '');
    });
    tr.querySelector('.del').addEventListener('click', async () => {
      if (!confirm(`Delete geofence "${f.name}"?`)) return;
      try { await api(`/api/geofences/${f.id}`, { method: 'DELETE' }); }
      catch (e) { setStatus('#geo-status', e.message, 'err'); return; }
      await loadGeofences();
    });
    tbody.appendChild(tr);
  }
}

$('#geo-cancel').addEventListener('click', resetGeofenceForm);
$('#geo-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const id = $('#geo-id').value;
  const body = {
    name: $('#geo-name').value.trim(),
    lat: Number($('#geo-lat').value),
    lon: Number($('#geo-lon').value),
    radius_m: Number($('#geo-radius').value),
    mode_inside: $('#geo-inside').value || null,
    mode_outside: $('#geo-outside').value || null,
    enabled: $('#geo-enabled').checked,
  };
  try {
    if (id) await api(`/api/geofences/${id}`, { method: 'PUT', body: JSON.stringify(body) });
    else await api('/api/geofences', { method: 'POST', body: JSON.stringify(body) });
    resetGeofenceForm();
    await loadGeofences();
    setStatus('#geo-status', 'Saved', 'ok');
  } catch (e) { setStatus('#geo-status', e.message, 'err'); }
});

$('#geo-eval-btn').addEventListener('click', async () => {
  try {
    const r = await (await api('/api/geofence/evaluate', {
      method: 'POST',
      body: JSON.stringify({ lat: Number($('#geo-eval-lat').value), lon: Number($('#geo-eval-lon').value) }),
    })).json();
    setStatus('#geo-eval-result',
      `inside=${r.inside} distance=${r.distance_m}m fence=${r.fence ? r.fence.name : 'none'} applied=${r.applied_mode || '-'} active=${r.active_mode || '-'}`,
      'ok');
    await loadModes();
    await loadLiveModes();
  } catch (e) { setStatus('#geo-eval-result', e.message, 'err'); }
});

// ---- analytics: detector settings, faces, reports, search ----

function resetAnalyticsForms() {
  if (!$('#an-form')) return;
  $('#an-form').reset();
  $('#an-url').value = '';
  $('#an-apikey').value = '';
  $('#an-apikey').placeholder = 'unchanged';
  $('#an-interval').value = '5';
  $('#an-cooldown').value = '10';
  setStatus('#an-status', '');
  const kindSel = $('#an-kind');
  if (kindSel) {
    const prev = kindSel.value;
    kindSel.innerHTML = '<option value="">Any kind</option>' +
      ANALYTICS_KINDS.map((k) => `<option value="${k}">${esc(k)}</option>`).join('');
    if ([...kindSel.options].some((o) => o.value === prev)) kindSel.value = prev;
  }
}

function resetFaceForm() {
  if (!$('#face-form')) return;
  $('#face-form').reset();
  $('#face-id').value = '';
  $('#face-save').textContent = 'Add face profile';
  $('#face-cancel').classList.add('hidden');
  setStatus('#face-status', '');
}

async function loadFaces() {
  const q = ($('#face-search').value || '').trim();
  let rows;
  try {
    rows = await (await api('/api/face-profiles' + (q ? '?q=' + encodeURIComponent(q) : ''))).json();
  } catch (e) { if (e.message !== 'unauthorized') setStatus('#face-status', e.message, 'err'); return; }
  const tbody = $('#face-rows');
  if (!tbody) return;
  tbody.innerHTML = '';
  if (!rows.length) {
    tbody.innerHTML = '<tr><td colspan="6" class="hint">No face profiles.</td></tr>';
    return;
  }
  for (const f of rows) {
    const emb = f.embedding || '';
    const tr = document.createElement('tr');
    tr.innerHTML =
      `<td>${esc(f.name)}</td><td>${esc(f.note || '')}</td><td>${esc(f.tags || '')}</td>` +
      `<td class="mono" title="${esc(emb)}">${esc(emb.length > 36 ? emb.slice(0, 36) + '...' : emb)}</td>` +
      `<td>${esc(fmtClock(f.created_at))}</td>` +
      `<td><button class="mini edit">Edit</button> <button class="mini danger del">Delete</button></td>`;
    tr.querySelector('.edit').addEventListener('click', () => {
      $('#face-id').value = f.id;
      $('#face-name').value = f.name || '';
      $('#face-note').value = f.note || '';
      $('#face-tags').value = f.tags || '';
      $('#face-embedding').value = f.embedding || '';
      $('#face-save').textContent = 'Save face profile';
      $('#face-cancel').classList.remove('hidden');
      setStatus('#face-status', '');
    });
    tr.querySelector('.del').addEventListener('click', async () => {
      if (!confirm(`Delete face profile "${f.name}"?`)) return;
      try { await api(`/api/face-profiles/${f.id}`, { method: 'DELETE' }); }
      catch (e) { setStatus('#face-status', e.message, 'err'); return; }
      await loadFaces();
    });
    tbody.appendChild(tr);
  }
}

async function loadAnalytics() {
  let s;
  try { s = await (await api('/api/analytics/settings')).json(); }
  catch (e) { if (e.message !== 'unauthorized') setStatus('#an-status', e.message, 'err'); }
  if (s) {
    $('#an-url').value = s.detector_url || '';
    $('#an-interval').value = s.interval_seconds ?? 5;
    $('#an-cooldown').value = s.cooldown_seconds ?? 10;
    $('#an-apikey').value = '';
    $('#an-apikey').placeholder = s.api_key ? 'unchanged (configured)' : 'optional';
  }
  populateCameraSelect($('#an-cam'), camerasCache, true);
  populateCameraSelect($('#an-report-cam'), camerasCache, true);
  await loadFaces();
}

$('#an-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const body = {
    detector_url: $('#an-url').value.trim(),
    api_key: $('#an-apikey').value,
    interval_seconds: Number($('#an-interval').value) || 5,
    cooldown_seconds: Number($('#an-cooldown').value) || 0,
  };
  try {
    const s = await (await api('/api/analytics/settings', { method: 'PUT', body: JSON.stringify(body) })).json();
    $('#an-apikey').value = '';
    $('#an-apikey').placeholder = s.api_key ? 'unchanged (configured)' : 'optional';
    setStatus('#an-status', 'Saved', 'ok');
  } catch (e) { setStatus('#an-status', e.message, 'err'); }
});

$('#face-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const id = $('#face-id').value;
  const body = {
    name: $('#face-name').value.trim(),
    note: $('#face-note').value.trim(),
    tags: $('#face-tags').value.trim(),
    embedding: $('#face-embedding').value.trim(),
  };
  try {
    if (id) await api(`/api/face-profiles/${id}`, { method: 'PUT', body: JSON.stringify(body) });
    else await api('/api/face-profiles', { method: 'POST', body: JSON.stringify(body) });
    resetFaceForm();
    await loadFaces();
    setStatus('#face-status', 'Saved', 'ok');
  } catch (e) { setStatus('#face-status', e.message, 'err'); }
});

$('#face-cancel').addEventListener('click', resetFaceForm);
$('#face-search-btn').addEventListener('click', loadFaces);

$('#an-report-btn').addEventListener('click', async () => {
  setStatus('#an-report-status', 'Loading...');
  const cam = $('#an-report-cam').value;
  const days = Number($('#an-report-days').value) || 7;
  const qs = new URLSearchParams();
  if (cam) qs.set('camera_id', cam);
  qs.set('days', String(days));
  try {
    const v = await (await api('/api/analytics/reports?' + qs.toString())).json();
    const tbody = $('#an-report-rows');
    tbody.innerHTML = '';
    const rows = [
      ...(v.counts || []).map((r) => ({ ...r, metric: 'counts' })),
      ...(v.events || []).map((r) => ({ ...r, metric: 'events' })),
    ];
    if (!rows.length) {
      tbody.innerHTML = '<tr><td colspan="5" class="hint">No analytics data for this period.</td></tr>';
    } else {
      for (const r of rows) {
        const tr = document.createElement('tr');
        tr.innerHTML =
          `<td>${esc(r.day)}</td><td>${esc(camName(r.camera_id))}</td><td>${esc(r.kind)}</td>` +
          `<td>${esc(r.metric)}</td><td>${esc(r.count)}</td>`;
        tbody.appendChild(tr);
      }
    }
    setStatus('#an-report-status', `${rows.length} row(s) from ${fmtClock(v.from)} to ${fmtClock(v.to)}`, 'ok');
  } catch (e) { setStatus('#an-report-status', e.message, 'err'); }
});

$('#an-search-btn').addEventListener('click', async () => {
  setStatus('#an-search-status', 'Searching...');
  const qs = new URLSearchParams();
  const pairs = [
    ['q', $('#an-q').value.trim()],
    ['kind', $('#an-kind').value],
    ['camera_id', $('#an-cam').value],
    ['from', $('#an-from').value.trim()],
    ['to', $('#an-to').value.trim()],
    ['limit', $('#an-limit').value.trim()],
  ];
  for (const [k, v] of pairs) if (v) qs.set(k, v);
  try {
    const rows = await (await api('/api/analytics/search?' + qs.toString())).json();
    const tbody = $('#an-search-rows');
    tbody.innerHTML = '';
    if (!rows.length) {
      tbody.innerHTML = '<tr><td colspan="4" class="hint">No events matched.</td></tr>';
    } else {
      for (const ev of rows) {
        const tr = document.createElement('tr');
        tr.innerHTML =
          `<td>${esc(fmtClock(ev.created_at))}</td><td>${esc(camName(ev.camera_id))}</td>` +
          `<td>${esc(ev.kind)}</td><td>${esc(ev.detail || '')}</td>`;
        tbody.appendChild(tr);
      }
    }
    setStatus('#an-search-status', `${rows.length} event(s)`, 'ok');
  } catch (e) { setStatus('#an-search-status', e.message, 'err'); }
});

// ---- system: dual auth, LDAP, sites, backup targets, archive rules, logs, maps ----

function showJsonResult(sel, obj) {
  const box = $(sel);
  if (!box) return;
  box.textContent = typeof obj === 'string' ? obj : JSON.stringify(obj, null, 2);
  box.classList.remove('hidden');
}

function setSecretPlaceholder(sel, masked) {
  const el = $(sel);
  if (!el) return;
  el.value = '';
  el.placeholder = masked ? 'unchanged (configured)' : 'unchanged';
}

async function loadSystem() {
  await Promise.allSettled([
    loadDualAuth(),
    loadDualRequests(),
    loadLdap(),
    loadSites(),
    loadBackupTargets(),
    loadLogSettings(),
    loadMaps(),
  ]);
  await loadArchiveRules();
}

$('#sys-time-btn').addEventListener('click', async () => {
  try {
    const t = await (await api('/api/time')).json();
    setStatus('#sys-time',
      `now ${t.now} | local ${t.local} | ${t.timezone} (UTC${t.offset_seconds >= 0 ? '+' : ''}${t.offset_seconds}s) | unix ${t.unix} | NTP: ${t.ntp || 'n/a'}`,
      'ok');
  } catch (e) { setStatus('#sys-time', e.message, 'err'); }
});

async function loadDualAuth() {
  try {
    const cfg = await (await api('/api/dual-auth/config')).json();
    $('#da-enabled').checked = !!cfg.enabled;
    $('#da-ttl').value = cfg.ttl_minutes ?? 15;
    const actions = cfg.actions || [];
    document.querySelectorAll('.da-action').forEach((el) => {
      el.checked = actions.includes(el.value);
    });
  } catch (e) { if (e.message !== 'unauthorized') setStatus('#da-status', e.message, 'err'); }
}

$('#da-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const body = {
    enabled: $('#da-enabled').checked,
    actions: [...document.querySelectorAll('.da-action:checked')].map((el) => el.value),
    ttl_minutes: Number($('#da-ttl').value) || 15,
  };
  try {
    await api('/api/dual-auth/config', { method: 'PUT', body: JSON.stringify(body) });
    setStatus('#da-status', 'Saved', 'ok');
    await loadDualAuth();
  } catch (e) { setStatus('#da-status', e.message, 'err'); }
});

async function loadDualRequests() {
  if (!$('#da-rows')) return;
  let rows;
  try { rows = await (await api('/api/dual-auth/requests?limit=100')).json(); }
  catch (e) { if (e.message !== 'unauthorized') setStatus('#da-status', e.message, 'err'); return; }
  const tbody = $('#da-rows');
  tbody.innerHTML = '';
  if (!rows.length) {
    tbody.innerHTML = '<tr><td colspan="8" class="hint">No authorization requests yet.</td></tr>';
    return;
  }
  for (const r of rows) {
    const canDecide = r.status === 'pending' && currentUser && r.requester_id !== currentUser.id;
    const tr = document.createElement('tr');
    tr.innerHTML =
      `<td>${r.id}</td><td>${esc(r.requester_name || '')}</td><td>${esc(r.action)}</td>` +
      `<td>${esc(r.status)}</td><td>${esc(r.approver_name || '-')}</td>` +
      `<td>${esc(fmtClock(r.created_at))}</td><td>${esc(fmtClock(r.expires_at))}</td>` +
      `<td>${canDecide ? '<button class="mini approve">Approve</button> <button class="mini danger reject">Reject</button>' : ''}</td>`;
    if (canDecide) {
      const decide = async (kind) => {
        try {
          await api(`/api/dual-auth/requests/${r.id}/${kind}`, { method: 'POST', body: JSON.stringify({}) });
          setStatus('#da-status', `${kind === 'approve' ? 'Approved' : 'Rejected'} request #${r.id}`, 'ok');
        } catch (e) { setStatus('#da-status', e.message, 'err'); }
        await loadDualRequests();
      };
      tr.querySelector('.approve').addEventListener('click', () => decide('approve'));
      tr.querySelector('.reject').addEventListener('click', () => decide('reject'));
    }
    tbody.appendChild(tr);
  }
}

$('#da-refresh').addEventListener('click', loadDualRequests);

async function loadLdap() {
  try {
    const v = await (await api('/api/settings/ldap')).json();
    $('#ldap-enabled').checked = !!v.enabled;
    $('#ldap-url').value = v.url || '';
    $('#ldap-base').value = v.base_dn || '';
    $('#ldap-bind').value = v.bind_dn || '';
    setSecretPlaceholder('#ldap-password', v.bind_password);
    $('#ldap-filter').value = v.user_filter || '';
    $('#ldap-provision').checked = !!v.auto_provision;
    $('#ldap-role').value = v.default_role || 'spectator';
    if ($('#ldap-role').selectedIndex < 0) $('#ldap-role').value = 'spectator';
  } catch (e) { if (e.message !== 'unauthorized') setStatus('#ldap-status', e.message, 'err'); }
}

$('#ldap-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const body = {
    enabled: $('#ldap-enabled').checked,
    url: $('#ldap-url').value.trim(),
    base_dn: $('#ldap-base').value.trim(),
    bind_dn: $('#ldap-bind').value.trim(),
    bind_password: $('#ldap-password').value,
    user_filter: $('#ldap-filter').value.trim(),
    auto_provision: $('#ldap-provision').checked,
    default_role: $('#ldap-role').value,
  };
  try {
    await api('/api/settings/ldap', { method: 'PUT', body: JSON.stringify(body) });
    setStatus('#ldap-status', 'Saved', 'ok');
    await loadLdap();
  } catch (e) { setStatus('#ldap-status', e.message, 'err'); }
});

$('#ldap-test-btn').addEventListener('click', async (ev) => {
  ev.preventDefault();
  setStatus('#ldap-test-status', 'Testing directory login...');
  try {
    const v = await (await api('/api/settings/ldap/test', {
      method: 'POST',
      body: JSON.stringify({ username: $('#ldap-test-user').value.trim(), password: $('#ldap-test-pass').value }),
    })).json();
    setStatus('#ldap-test-status',
      `OK: ${v.display_name || v.dn || ''}${v.mail ? ' <' + v.mail + '>' : ''}`, 'ok');
  } catch (e) { setStatus('#ldap-test-status', e.message, 'err'); }
});

function resetSiteForm() {
  if (!$('#site-form')) return;
  $('#site-form').reset();
  $('#site-id').value = '';
  $('#site-priority').value = '100';
  $('#site-enabled').checked = true;
  setSecretPlaceholder('#site-token', false);
  $('#site-save').textContent = 'Add site';
  $('#site-cancel').classList.add('hidden');
  setStatus('#site-status', '');
}

async function loadSites() {
  let sites;
  try { sites = await (await api('/api/sites')).json(); }
  catch (e) { if (e.message !== 'unauthorized') setStatus('#site-status', e.message, 'err'); return; }
  sitesCache = sites || [];
  const tbody = $('#site-rows');
  if (!tbody) return;
  tbody.innerHTML = '';
  if (!sitesCache.length) {
    tbody.innerHTML = '<tr><td colspan="7" class="hint">No sites configured.</td></tr>';
    return;
  }
  for (const s of sitesCache) {
    const tr = document.createElement('tr');
    tr.innerHTML =
      `<td>${esc(s.name)}</td><td class="mono" style="max-width:240px">${esc(s.api_url)}</td>` +
      `<td>${s.priority}</td><td>${s.enabled ? 'Yes' : 'No'}</td><td>${esc(s.version || '-')}</td>` +
      `<td>${esc(s.status || '')}${s.last_seen ? ' \u00b7 ' + esc(fmtClock(s.last_seen)) : ''}</td>` +
      `<td><button class="mini edit">Edit</button> <button class="mini ping">Ping</button> <button class="mini danger del">Delete</button></td>`;
    tr.querySelector('.edit').addEventListener('click', () => {
      $('#site-id').value = s.id;
      $('#site-name').value = s.name || '';
      $('#site-url').value = s.api_url || '';
      setSecretPlaceholder('#site-token', !!s.has_token);
      $('#site-priority').value = s.priority ?? 100;
      $('#site-enabled').checked = !!s.enabled;
      $('#site-save').textContent = 'Save site';
      $('#site-cancel').classList.remove('hidden');
      setStatus('#site-status', '');
      $('#site-form').scrollIntoView({ behavior: 'smooth', block: 'start' });
    });
    tr.querySelector('.ping').addEventListener('click', async () => {
      setStatus('#site-extra-status', `Pinging ${s.name}...`);
      try {
        const v = await (await api(`/api/sites/${s.id}/ping`, { method: 'POST' })).json();
        showJsonResult('#site-extra-result', v);
        setStatus('#site-extra-status',
          `${s.name}: ${v.ok ? 'online ' + (v.version || '') + ' (' + v.latency_ms + 'ms)' : 'offline: ' + (v.error || '')}`,
          v.ok ? 'ok' : 'err');
        await loadSites();
      } catch (e) { setStatus('#site-extra-status', e.message, 'err'); }
    });
    tr.querySelector('.del').addEventListener('click', async () => {
      if (!confirm(`Delete site "${s.name}"?`)) return;
      try { await api(`/api/sites/${s.id}`, { method: 'DELETE' }); }
      catch (e) { setStatus('#site-status', e.message, 'err'); return; }
      await loadSites();
    });
    tbody.appendChild(tr);
  }
}

$('#site-cancel').addEventListener('click', resetSiteForm);
$('#site-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const id = $('#site-id').value;
  const body = {
    name: $('#site-name').value.trim(),
    api_url: $('#site-url').value.trim(),
    token: $('#site-token').value,
    priority: Number($('#site-priority').value) || 0,
    enabled: $('#site-enabled').checked,
  };
  try {
    if (id) await api(`/api/sites/${id}`, { method: 'PUT', body: JSON.stringify(body) });
    else await api('/api/sites', { method: 'POST', body: JSON.stringify(body) });
    resetSiteForm();
    await loadSites();
    setStatus('#site-status', 'Saved', 'ok');
  } catch (e) { setStatus('#site-status', e.message, 'err'); }
});

$('#site-version-check').addEventListener('click', async () => {
  setStatus('#site-extra-status', 'Checking sites...');
  try {
    const v = await (await api('/api/sites/version-check', { method: 'POST' })).json();
    showJsonResult('#site-extra-result', v);
    const online = (v.sites || []).filter((s) => s.ok).length;
    setStatus('#site-extra-status', `Local ${v.local_version}; ${online}/${(v.sites || []).length} site(s) online`, 'ok');
    await loadSites();
  } catch (e) { setStatus('#site-extra-status', e.message, 'err'); }
});

$('#site-failover').addEventListener('click', async () => {
  setStatus('#site-extra-status', 'Loading failover order...');
  try {
    const v = await (await api('/api/sites/failover')).json();
    showJsonResult('#site-extra-result', v);
    setStatus('#site-extra-status', `${(v.sites || []).length} enabled site(s) in failover order`, 'ok');
  } catch (e) { setStatus('#site-extra-status', e.message, 'err'); }
});

function resetBackupForm() {
  if (!$('#bt-form')) return;
  $('#bt-form').reset();
  $('#bt-id').value = '';
  $('#bt-kind').value = 'webdav';
  $('#bt-schedule').value = '0';
  $('#bt-enabled').checked = true;
  setSecretPlaceholder('#bt-pass', false);
  setSecretPlaceholder('#bt-secret', false);
  setSecretPlaceholder('#bt-sas', false);
  $('#bt-save').textContent = 'Add backup target';
  $('#bt-cancel').classList.add('hidden');
  setStatus('#bt-status', '');
}

function refreshBackupTargetSelect() {
  const sel = $('#ar-target');
  if (!sel) return;
  const prev = sel.value;
  sel.innerHTML = backupTargetsCache
    .map((t) => `<option value="${t.id}">${esc(t.name)} (${esc(t.kind)})</option>`).join('');
  if ([...sel.options].some((o) => o.value === prev)) sel.value = prev;
}

async function loadBackupTargets() {
  let targets;
  try { targets = await (await api('/api/backup-targets')).json(); }
  catch (e) { if (e.message !== 'unauthorized') setStatus('#bt-status', e.message, 'err'); return; }
  backupTargetsCache = targets || [];
  refreshBackupTargetSelect();
  const tbody = $('#bt-rows');
  if (!tbody) return;
  tbody.innerHTML = '';
  if (!backupTargetsCache.length) {
    tbody.innerHTML = '<tr><td colspan="7" class="hint">No backup targets yet.</td></tr>';
    return;
  }
  for (const t of backupTargetsCache) {
    const sch = String(t.schedule ?? '0').trim();
    const schedText = !sch || sch === '0' ? 'manual' : `${sch} min`;
    const tr = document.createElement('tr');
    tr.innerHTML =
      `<td>${esc(t.name)}</td><td>${esc(t.kind)}</td><td>${esc(schedText)}</td>` +
      `<td>${t.enabled ? 'Yes' : 'No'}</td><td>${t.last_run_at ? esc(fmtClock(t.last_run_at)) : '-'}</td>` +
      `<td>${esc(t.last_status || '-')}</td>` +
      `<td><button class="mini edit">Edit</button> <button class="mini run">Run</button> <button class="mini danger del">Delete</button></td>`;
    tr.querySelector('.edit').addEventListener('click', () => {
      const c = t.config || {};
      $('#bt-id').value = t.id;
      $('#bt-name').value = t.name || '';
      $('#bt-kind').value = t.kind || 'webdav';
      $('#bt-schedule').value = t.schedule ?? '0';
      $('#bt-enabled').checked = !!t.enabled;
      $('#bt-url').value = c.url || '';
      $('#bt-user').value = c.username || '';
      setSecretPlaceholder('#bt-pass', c.password);
      $('#bt-endpoint').value = c.endpoint || '';
      $('#bt-region').value = c.region || '';
      $('#bt-bucket').value = c.bucket || '';
      $('#bt-access').value = c.access_key || '';
      setSecretPlaceholder('#bt-secret', c.secret_key);
      $('#bt-account').value = c.account_url || '';
      $('#bt-container').value = c.container || '';
      setSecretPlaceholder('#bt-sas', c.sas_token);
      $('#bt-dest').value = c.destination || '';
      $('#bt-prefix').value = c.prefix || '';
      $('#bt-save').textContent = 'Save backup target';
      $('#bt-cancel').classList.remove('hidden');
      setStatus('#bt-status', '');
      $('#bt-form').scrollIntoView({ behavior: 'smooth', block: 'start' });
    });
    tr.querySelector('.run').addEventListener('click', async () => {
      setStatus('#bt-status', `Running backup "${t.name}"...`);
      try {
        const v = await (await api(`/api/backup-targets/${t.id}/run`, { method: 'POST' })).json();
        const errs = (v.errors || []).length ? '; errors: ' + v.errors.join('; ') : '';
        setStatus('#bt-status',
          `Run ${t.name}: uploaded ${v.uploaded}, skipped ${v.skipped}, failed ${v.failed}, config ${v.config_uploaded ? 'yes' : 'no'}, status ${v.status}${errs}`,
          v.status === 'ok' ? 'ok' : 'err');
        await loadBackupTargets();
      } catch (e) { setStatus('#bt-status', e.message, 'err'); }
    });
    tr.querySelector('.del').addEventListener('click', async () => {
      if (!confirm(`Delete backup target "${t.name}"?`)) return;
      try { await api(`/api/backup-targets/${t.id}`, { method: 'DELETE' }); }
      catch (e) { setStatus('#bt-status', e.message, 'err'); return; }
      await loadBackupTargets();
      await loadArchiveRules();
    });
    tbody.appendChild(tr);
  }
}

$('#bt-cancel').addEventListener('click', resetBackupForm);
$('#bt-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const id = $('#bt-id').value;
  const body = {
    name: $('#bt-name').value.trim(),
    kind: $('#bt-kind').value,
    config: {
      url: $('#bt-url').value.trim(),
      username: $('#bt-user').value.trim(),
      password: $('#bt-pass').value,
      endpoint: $('#bt-endpoint').value.trim(),
      region: $('#bt-region').value.trim(),
      bucket: $('#bt-bucket').value.trim(),
      access_key: $('#bt-access').value.trim(),
      secret_key: $('#bt-secret').value,
      account_url: $('#bt-account').value.trim(),
      container: $('#bt-container').value.trim(),
      sas_token: $('#bt-sas').value,
      destination: $('#bt-dest').value.trim(),
      prefix: $('#bt-prefix').value.trim(),
    },
    schedule: $('#bt-schedule').value.trim() || '0',
    enabled: $('#bt-enabled').checked,
  };
  try {
    if (id) await api(`/api/backup-targets/${id}`, { method: 'PUT', body: JSON.stringify(body) });
    else await api('/api/backup-targets', { method: 'POST', body: JSON.stringify(body) });
    resetBackupForm();
    await loadBackupTargets();
    setStatus('#bt-status', 'Saved', 'ok');
  } catch (e) { setStatus('#bt-status', e.message, 'err'); }
});

function refreshArchiveSelects() {
  const camSel = $('#ar-cam');
  if (camSel) populateCameraSelect(camSel, camerasCache, true);
  refreshBackupTargetSelect();
}

function resetArchiveForm() {
  if (!$('#ar-form')) return;
  $('#ar-form').reset();
  $('#ar-id').value = '';
  $('#ar-schedule').value = '0';
  $('#ar-enabled').checked = true;
  $('#ar-save').textContent = 'Add archive rule';
  $('#ar-cancel').classList.add('hidden');
  setStatus('#ar-status', '');
  refreshArchiveSelects();
}

async function loadArchiveRules() {
  let rules;
  try { rules = await (await api('/api/archive-rules')).json(); }
  catch (e) { if (e.message !== 'unauthorized') setStatus('#ar-status', e.message, 'err'); return; }
  const tbody = $('#ar-rows');
  if (!tbody) return;
  tbody.innerHTML = '';
  if (!rules.length) {
    tbody.innerHTML = '<tr><td colspan="9" class="hint">No archive rules yet.</td></tr>';
    return;
  }
  for (const r of rules) {
    const target = backupTargetsCache.find((t) => t.id === r.target_id);
    const targetName = target ? target.name : `#${r.target_id}`;
    const win = r.from_time || r.to_time
      ? `${r.from_time || '00:00'}-${r.to_time || '24:00'}`
      : 'any';
    const sch = String(r.schedule ?? '0').trim();
    const tr = document.createElement('tr');
    tr.innerHTML =
      `<td>${esc(r.name)}</td><td>${r.camera_id ? esc(camName(r.camera_id)) : 'All'}</td>` +
      `<td>${esc(win)}</td><td>${esc(r.kinds || 'all')}</td><td>${esc(targetName)}</td>` +
      `<td>${r.delete_local ? 'Yes' : 'No'}</td><td>${esc(!sch || sch === '0' ? 'manual' : sch + ' min')}</td>` +
      `<td>${r.enabled ? 'Yes' : 'No'}</td>` +
      `<td><button class="mini edit">Edit</button> <button class="mini run">Run</button> <button class="mini danger del">Delete</button></td>`;
    tr.querySelector('.edit').addEventListener('click', () => {
      refreshArchiveSelects();
      $('#ar-id').value = r.id;
      $('#ar-name').value = r.name || '';
      $('#ar-cam').value = r.camera_id || '';
      $('#ar-from').value = r.from_time || '';
      $('#ar-to').value = r.to_time || '';
      $('#ar-kinds').value = r.kinds || '';
      $('#ar-target').value = String(r.target_id);
      $('#ar-schedule').value = r.schedule ?? '0';
      $('#ar-delete').checked = !!r.delete_local;
      $('#ar-enabled').checked = !!r.enabled;
      $('#ar-save').textContent = 'Save archive rule';
      $('#ar-cancel').classList.remove('hidden');
      setStatus('#ar-status', '');
      $('#ar-form').scrollIntoView({ behavior: 'smooth', block: 'start' });
    });
    tr.querySelector('.run').addEventListener('click', async () => {
      setStatus('#ar-status', `Running archive "${r.name}"...`);
      try {
        const v = await (await api(`/api/archive-rules/${r.id}/run`, { method: 'POST' })).json();
        const errs = (v.errors || []).length ? '; errors: ' + v.errors.join('; ') : '';
        setStatus('#ar-status',
          `Run ${r.name}: matched ${v.matched}, archived ${v.archived}, failed ${v.failed}, deleted ${v.deleted}${errs}`,
          v.failed ? 'err' : 'ok');
        await loadArchiveRules();
      } catch (e) { setStatus('#ar-status', e.message, 'err'); }
    });
    tr.querySelector('.del').addEventListener('click', async () => {
      if (!confirm(`Delete archive rule "${r.name}"?`)) return;
      try { await api(`/api/archive-rules/${r.id}`, { method: 'DELETE' }); }
      catch (e) { setStatus('#ar-status', e.message, 'err'); return; }
      await loadArchiveRules();
    });
    tbody.appendChild(tr);
  }
}

$('#ar-cancel').addEventListener('click', resetArchiveForm);
$('#ar-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  if (!$('#ar-target').value) {
    setStatus('#ar-status', 'Create a backup target first', 'err');
    return;
  }
  const id = $('#ar-id').value;
  const body = {
    name: $('#ar-name').value.trim(),
    camera_id: $('#ar-cam').value || null,
    from_time: $('#ar-from').value.trim() || null,
    to_time: $('#ar-to').value.trim() || null,
    kinds: $('#ar-kinds').value.trim(),
    target_id: Number($('#ar-target').value),
    delete_local: $('#ar-delete').checked,
    schedule: $('#ar-schedule').value.trim() || '0',
    enabled: $('#ar-enabled').checked,
  };
  try {
    if (id) await api(`/api/archive-rules/${id}`, { method: 'PUT', body: JSON.stringify(body) });
    else await api('/api/archive-rules', { method: 'POST', body: JSON.stringify(body) });
    resetArchiveForm();
    await loadArchiveRules();
    setStatus('#ar-status', 'Saved', 'ok');
  } catch (e) { setStatus('#ar-status', e.message, 'err'); }
});

async function loadLogSettings() {
  try {
    const s = await (await api('/api/logs/settings')).json();
    fillLogSettings(s);
  } catch (e) { if (e.message !== 'unauthorized') setStatus('#ls-status', e.message, 'err'); }
}

// ---- interactive maps ----

let editingMapSiteId = null;

function populateMapSiteSelect() {
  const sel = $('#mf-site');
  if (!sel) return;
  const prev = sel.value;
  sel.innerHTML = mapSitesCache.map((s) => `<option value="${s.id}">${esc(s.name)}</option>`).join('');
  if ([...sel.options].some((o) => o.value === prev)) sel.value = prev;
}

function populateMapFloorSelect() {
  const sel = $('#mm-floor');
  if (!sel) return;
  const prev = sel.value;
  sel.innerHTML = mapFloorsCache
    .map((f) => `<option value="${f.id}">${esc(f.name)} (level ${f.level})</option>`).join('');
  if ([...sel.options].some((o) => o.value === prev)) sel.value = prev;
}

function renderMapSiteList() {
  const box = $('#ms-list');
  if (!box) return;
  box.innerHTML = '';
  if (!mapSitesCache.length) {
    box.innerHTML = '<p class="hint">No map sites yet.</p>';
    return;
  }
  for (const s of mapSitesCache) {
    const item = document.createElement('div');
    item.className = 'clip-item';
    item.innerHTML =
      `<span><strong>${esc(s.name)}</strong>${s.description ? ' \u00b7 ' + esc(s.description) : ''}</span>` +
      `<span><button class="mini pick">Show</button> <button class="mini edit">Edit</button> <button class="mini danger del">Delete</button></span>`;
    item.querySelector('.pick').addEventListener('click', () => {
      $('#mf-site').value = String(s.id);
      refreshMapFloors();
    });
    item.querySelector('.edit').addEventListener('click', () => {
      editingMapSiteId = s.id;
      $('#ms-name').value = s.name || '';
      $('#ms-desc').value = s.description || '';
      $('#ms-add').textContent = 'Save map site';
    });
    item.querySelector('.del').addEventListener('click', async () => {
      if (!confirm(`Delete map site "${s.name}" and its floors/markers?`)) return;
      try { await api(`/api/map-sites/${s.id}`, { method: 'DELETE' }); }
      catch (e) { setStatus('#ms-status', e.message, 'err'); return; }
      await loadMaps();
    });
    box.appendChild(item);
  }
}

async function refreshMapFloors() {
  const siteId = $('#mf-site') ? $('#mf-site').value : '';
  const list = $('#mf-list');
  if (!siteId) {
    mapFloorsCache = [];
    if (list) list.innerHTML = '<p class="hint">Create a map site first.</p>';
    populateMapFloorSelect();
    await refreshMapMarkers();
    return;
  }
  let floors;
  try { floors = await (await api(`/api/map-sites/${siteId}/floors`)).json(); }
  catch (e) {
    if (list) list.innerHTML = `<p class="hint">${esc(e.message)}</p>`;
    return;
  }
  mapFloorsCache = floors || [];
  if (list) {
    list.innerHTML = '';
    if (!mapFloorsCache.length) list.innerHTML = '<p class="hint">No floors for this site.</p>';
    for (const f of mapFloorsCache) {
      const item = document.createElement('div');
      item.className = 'clip-item';
      item.innerHTML =
        `<span><strong>${esc(f.name)}</strong> <span class="card-meta">level ${f.level}${f.image_url ? ' \u00b7 ' + esc(f.image_url) : ''}</span></span>` +
        `<span><button class="mini pick">Show</button> <button class="mini danger del">Delete</button></span>`;
      item.querySelector('.pick').addEventListener('click', () => {
        $('#mm-floor').value = String(f.id);
        refreshMapMarkers();
      });
      item.querySelector('.del').addEventListener('click', async () => {
        if (!confirm(`Delete floor "${f.name}"?`)) return;
        try { await api(`/api/map-floors/${f.id}`, { method: 'DELETE' }); }
        catch (e) { setStatus('#mf-status', e.message, 'err'); return; }
        await refreshMapFloors();
      });
      list.appendChild(item);
    }
  }
  populateMapFloorSelect();
  await refreshMapMarkers();
}

function renderMapView() {
  const view = $('#map-view');
  if (!view) return;
  const floorId = $('#mm-floor') ? $('#mm-floor').value : '';
  const floor = mapFloorsCache.find((f) => String(f.id) === String(floorId));
  if (!floor) {
    view.innerHTML = '<p class="hint">Select a floor to view its map.</p>';
    return;
  }
  view.innerHTML = '';
  const canvas = document.createElement('div');
  canvas.className = 'map-canvas';
  if (floor.image_url) {
    const img = document.createElement('img');
    img.src = floor.image_url;
    img.alt = floor.name || 'floor map';
    canvas.appendChild(img);
  } else {
    const ph = document.createElement('div');
    ph.className = 'map-placeholder';
    ph.textContent = floor.name || 'Floor';
    canvas.appendChild(ph);
  }
  for (const m of mapMarkersCache) {
    const dot = document.createElement('div');
    dot.className = 'map-marker';
    dot.style.left = (Number(m.x) * 100) + '%';
    dot.style.top = (Number(m.y) * 100) + '%';
    const label = m.label || (m.camera_id ? camName(m.camera_id) : '');
    dot.title = label;
    dot.textContent = label;
    canvas.appendChild(dot);
  }
  view.appendChild(canvas);
}

async function refreshMapMarkers() {
  const floorId = $('#mm-floor') ? $('#mm-floor').value : '';
  const list = $('#mm-list');
  if (!floorId) {
    mapMarkersCache = [];
    if (list) list.innerHTML = '';
    renderMapView();
    return;
  }
  let markers;
  try { markers = await (await api(`/api/map-floors/${floorId}/markers`)).json(); }
  catch (e) {
    if (list) list.innerHTML = `<p class="hint">${esc(e.message)}</p>`;
    return;
  }
  mapMarkersCache = markers || [];
  if (list) {
    list.innerHTML = '';
    if (!mapMarkersCache.length) list.innerHTML = '<p class="hint">No markers on this floor.</p>';
    for (const m of mapMarkersCache) {
      const label = m.label || (m.camera_id ? camName(m.camera_id) : `#${m.id}`);
      const item = document.createElement('div');
      item.className = 'clip-item';
      item.innerHTML =
        `<span><strong>${esc(label)}</strong>${m.camera_id ? ' \u00b7 ' + esc(camName(m.camera_id)) : ''} ` +
        `<span class="card-meta">(${m.x}, ${m.y})</span></span>` +
        `<span><button class="mini danger del">Delete</button></span>`;
      item.querySelector('.del').addEventListener('click', async () => {
        try { await api(`/api/map-markers/${m.id}`, { method: 'DELETE' }); }
        catch (e) { setStatus('#mm-status', e.message, 'err'); return; }
        await refreshMapMarkers();
      });
      list.appendChild(item);
    }
  }
  renderMapView();
}

function populateMapCamSelect() {
  const sel = $('#mm-cam');
  if (!sel) return;
  const prev = sel.value;
  sel.innerHTML = '<option value="">No camera</option>' +
    camerasCache.map((c) => `<option value="${esc(c.id)}">${esc(c.name)}</option>`).join('');
  if ([...sel.options].some((o) => o.value === prev)) sel.value = prev;
}

async function loadMaps() {
  editingMapSiteId = null;
  const addBtn = $('#ms-add');
  if (addBtn) addBtn.textContent = 'Add map site';
  populateMapCamSelect();
  let sites;
  try { sites = await (await api('/api/map-sites')).json(); }
  catch (e) { if (e.message !== 'unauthorized') setStatus('#ms-status', e.message, 'err'); return; }
  mapSitesCache = sites || [];
  renderMapSiteList();
  populateMapSiteSelect();
  await refreshMapFloors();
  if (mapCanvasHandle && mapCanvasHandle.destroy) { mapCanvasHandle.destroy(); mapCanvasHandle = null; }
  if (window.RcamCanvas && $('#map-canvas-editor')) {
    mapCanvasHandle = window.RcamCanvas.mountFloorPlanEditor($('#map-canvas-editor'), {
      onOpenLive: (camId) => { selectCamera(camId); switchTab('live'); },
    });
  }
}

$('#ms-add').addEventListener('click', async () => {
  const name = $('#ms-name').value.trim();
  if (!name) { setStatus('#ms-status', 'Map site name is required', 'err'); return; }
  const body = { name, description: $('#ms-desc').value.trim() };
  const id = editingMapSiteId;
  try {
    if (id) await api(`/api/map-sites/${id}`, { method: 'PUT', body: JSON.stringify(body) });
    else await api('/api/map-sites', { method: 'POST', body: JSON.stringify(body) });
    editingMapSiteId = null;
    $('#ms-add').textContent = 'Add map site';
    $('#ms-name').value = '';
    $('#ms-desc').value = '';
    await loadMaps();
    setStatus('#ms-status', 'Saved', 'ok');
  } catch (e) { setStatus('#ms-status', e.message, 'err'); }
});

$('#mf-site').addEventListener('change', refreshMapFloors);

$('#mf-add').addEventListener('click', async () => {
  const siteId = $('#mf-site').value;
  if (!siteId) { setStatus('#mf-status', 'Create a map site first', 'err'); return; }
  const body = {
    name: $('#mf-name').value.trim(),
    level: Number($('#mf-level').value) || 0,
    image_url: $('#mf-image').value.trim(),
    tile_url: $('#mf-tile').value.trim(),
  };
  try {
    await api(`/api/map-sites/${siteId}/floors`, { method: 'POST', body: JSON.stringify(body) });
    $('#mf-name').value = '';
    $('#mf-image').value = '';
    $('#mf-tile').value = '';
    await refreshMapFloors();
    setStatus('#mf-status', 'Floor added', 'ok');
  } catch (e) { setStatus('#mf-status', e.message, 'err'); }
});

$('#mm-floor').addEventListener('change', refreshMapMarkers);

$('#mm-add').addEventListener('click', async () => {
  const floorId = $('#mm-floor').value;
  if (!floorId) { setStatus('#mm-status', 'Add a floor first', 'err'); return; }
  const x = Number($('#mm-x').value);
  const y = Number($('#mm-y').value);
  if (!Number.isFinite(x) || !Number.isFinite(y)) { setStatus('#mm-status', 'x and y must be numbers 0..1', 'err'); return; }
  const body = {
    camera_id: $('#mm-cam').value || null,
    label: $('#mm-label').value.trim(),
    x,
    y,
  };
  try {
    await api(`/api/map-floors/${floorId}/markers`, { method: 'POST', body: JSON.stringify(body) });
    $('#mm-label').value = '';
    await refreshMapMarkers();
    setStatus('#mm-status', 'Marker added', 'ok');
  } catch (e) { setStatus('#mm-status', e.message, 'err'); }
});

// ---- C06 Radiology PACS Precision: vitals, camera tree, study banner, Optical Diag ----

function fmtBytes(bytes) {
  const n = Number(bytes) || 0;
  if (n < 1024) return `${n} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let v = n / 1024, i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(v >= 100 ? 0 : 1)} ${units[i]}`;
}

function extractHost(url) {
  try {
    const u = new URL(url);
    return u.host || url;
  } catch (e) {
    return String(url || '—').slice(0, 32);
  }
}

function opticsFilterCss(cal) {
  const c = cal || DEFAULT_OPTICS_CAL;
  const br = Math.max(40, Math.min(250, (Number(c.brightness) || 100) + (Number(c.exposure) || 0) * 0.4));
  const ct = Math.max(50, Math.min(200, Number(c.contrast) || 100));
  const sat = c.ir_mode === 'on' ? 0 : Math.max(0, Math.min(250, Number(c.saturation) ?? 100));
  return `brightness(${br}%) contrast(${ct}%) saturate(${sat}%)`;
}

function updateClock() {
  const el = $('#foot-clock');
  if (!el) return;
  const d = new Date();
  el.textContent = `${pad2(d.getUTCHours())}:${pad2(d.getUTCMinutes())}:${pad2(d.getUTCSeconds())} UTC`;
}

async function loadStatusVitals(bg = false) {
  let st;
  try {
    const opts = bg ? { headers: { 'X-Rcam-Background': '1' } } : undefined;
    st = await (await api('/api/status', opts)).json();
  } catch (e) { return; }
  statusCache = st;
  const cams = st.cameras || [];
  const online = cams.filter((c) => c.running).length;
  const recOn = cams.filter((c) => c.recording).length;
  const set = (id, text) => { const el = $(id); if (el) el.textContent = text; };
  set('#vital-online', `${online}/${cams.length}`);
  set('#vital-recording', String(recOn));
  set('#vital-events', String(st.event_count ?? 0));
  const used = fmtBytes(st.disk_usage_bytes || 0);
  const cap = st.max_storage_bytes ? ` / ${fmtBytes(st.max_storage_bytes)}` : '';
  set('#vital-storage', used);
  set('#foot-host', `${location.host || 'rcam'} · v${st.version || '0'}`);
  set('#foot-storage', `Storage: ${used}${cap}`);
  renderCameraTree();
}

function renderCameraTree() {
  const tree = $('#rc-tree');
  const countEl = $('#tree-count');
  if (!tree) return;
  if (countEl) countEl.textContent = String(camerasCache.length);
  tree.innerHTML = '';
  if (!camerasCache.length) {
    tree.innerHTML = '<p class="hint" style="padding:4px 6px">No cameras added.</p>';
    return;
  }
  const stMap = new Map(((statusCache && statusCache.cameras) || []).map((c) => [c.id, c]));
  const groupNames = new Map(groupsCache.map((g) => [String(g.id), g.name]));
  const buckets = new Map();
  for (const cam of camerasCache) {
    const key = cam.group_id ? (groupNames.get(String(cam.group_id)) || 'Group') : 'Ungrouped';
    if (!buckets.has(key)) buckets.set(key, []);
    buckets.get(key).push(cam);
  }
  for (const [label, list] of buckets.entries()) {
    const gl = document.createElement('div');
    gl.className = 'px-tree-group-label';
    gl.textContent = `${label} (${list.length})`;
    tree.appendChild(gl);
    for (const cam of list) {
      const s = stMap.get(cam.id);
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'px-tree-item' + (cam.id === selectedCamId ? ' active' : '');
      const dotCls = s && s.running ? 'rec' : (cam.recording ? 'on' : '');
      b.innerHTML = `<span class="px-dot ${dotCls}"></span><span class="px-tree-name"></span><span class="px-tree-tag"></span>`;
      b.querySelector('.px-tree-name').textContent = cam.name;
      b.querySelector('.px-tree-tag').textContent = (cam.transport || 'tcp').toUpperCase();
      b.addEventListener('click', () => selectCamera(cam.id));
      tree.appendChild(b);
    }
  }
}

function gradeClass(grade) {
  if (grade === 'Pass') return 'ok';
  if (grade === 'Marginal') return 'warn';
  if (grade === 'Fail') return 'crit';
  return '';
}

function renderStudyBanner() {
  const cam = camerasCache.find((c) => c.id === selectedCamId) || camerasCache[0] || null;
  if (cam && !selectedCamId) selectedCamId = cam.id;
  const nameEl = $('#study-cam-name');
  if (!nameEl) return;
  if (!cam) {
    nameEl.textContent = 'No camera selected';
    $('#study-cam-meta').textContent = 'Add a camera under Cameras';
    $('#study-host').textContent = '—';
    $('#study-vendor').textContent = '—';
    $('#study-stream').textContent = '—';
    $('#study-grade').textContent = 'Unprobed';
    $('#study-grade').className = 'badge';
    return;
  }
  const grp = groupsCache.find((g) => String(g.id) === String(cam.group_id));
  nameEl.textContent = cam.name;
  $('#study-cam-meta').textContent = `${grp ? grp.name + ' · ' : ''}${cam.recording ? 'Recording enabled' : 'Standby'}`;
  $('#study-host').textContent = extractHost(cam.rtsp_url);
  $('#study-vendor').textContent = (cam.vendor || 'generic').toUpperCase();
  const probe = opticsProbes.get(cam.id);
  $('#study-stream').textContent = probe && probe.width
    ? `${probe.codec.toUpperCase()} ${probe.width}×${probe.height} @ ${probe.fps}`
    : (cam.transport || 'tcp').toUpperCase();
  const grade = probe ? probe.grade : 'Unprobed';
  const gEl = $('#study-grade');
  gEl.textContent = grade;
  gEl.className = 'badge' + (gradeClass(grade) ? ' ' + gradeClass(grade) : '');
}

function selectCamera(camId) {
  selectedCamId = camId;
  document.querySelectorAll('#live-grid .tile').forEach((t) => {
    t.classList.toggle('is-selected', t.dataset.cam === camId);
  });
  renderCameraTree();
  renderStudyBanner();
  if (liveEnhHandle && liveEnhHandle.refreshPtz) liveEnhHandle.refreshPtz();
  if (activeTab === 'optics') {
    const sel = $('#opt-cam');
    if (sel) sel.value = camId;
    renderOpticsTable();
    renderOpticsBench();
  }
}

function stopOpticsPlayer() {
  if (optPlayer) {
    optPlayer.stop();
    optPlayer = null;
  }
}

async function connectOpticsPreview(camId) {
  stopOpticsPlayer();
  const video = $('#opt-video');
  const snap = $('#opt-snap');
  if (!video || !snap) return;
  if (!camId) {
    video.classList.remove('hidden');
    snap.classList.add('hidden');
    return;
  }
  const showSnapFallback = async () => {
    if (activeTab !== 'optics' || selectedCamId !== camId) return;
    try {
      const blob = await authBlob(`/api/cameras/${camId}/snapshot`);
      if (activeTab !== 'optics' || selectedCamId !== camId) return;
      if (snap.dataset.objUrl) URL.revokeObjectURL(snap.dataset.objUrl);
      const url = URL.createObjectURL(blob);
      snap.dataset.objUrl = url;
      snap.src = url;
      video.classList.add('hidden');
      snap.classList.remove('hidden');
    } catch (e) { /* leave dark well */ }
  };
  video.classList.remove('hidden');
  snap.classList.add('hidden');
  if (!window.MediaSource) { showSnapFallback(); return; }
  const ms = new MediaSource();
  video.src = URL.createObjectURL(ms);
  let reader = null;
  let closed = false;
  let sb = null;
  const stop = () => {
    closed = true;
    if (reader) { try { reader.cancel(); } catch (e) {} }
    try { video.src = ''; } catch (e) {}
  };
  optPlayer = { stop };
  ms.addEventListener('sourceopen', async () => {
    for (const codec of MSE_CODECS) {
      if (window.MediaSource.isTypeSupported(codec)) {
        try { sb = ms.addSourceBuffer(codec); break; } catch (e) { sb = null; }
      }
    }
    if (!sb) { stop(); showSnapFallback(); return; }
    try {
      const res = await fetch(`/api/cameras/${camId}/live`, { headers: { Authorization: 'Bearer ' + token() } });
      if (!res.ok || !res.body) throw new Error('HTTP ' + res.status);
      reader = res.body.getReader();
      video.play().catch(() => {});
      pump(reader, video, ms, () => sb, () => closed);
    } catch (e) {
      stop();
      showSnapFallback();
    }
  });
}

function buildGrayscaleWedge() {
  const wedge = $('#opt-wedge');
  if (!wedge || wedge.children.length) return;
  for (let i = 0; i < 16; i++) {
    const shade = Math.round((i / 15) * 255);
    const bar = document.createElement('i');
    bar.style.background = `rgb(${shade},${shade},${shade})`;
    wedge.appendChild(bar);
  }
}

function renderGopBar(probe) {
  const bar = $('#opt-gop-bar');
  const meta = $('#opt-gop-meta');
  if (!bar) return;
  bar.innerHTML = '';
  if (!probe || !probe.gop_frames) {
    if (meta) meta.textContent = 'No probe data';
    return;
  }
  const gop = Math.max(4, Math.min(32, probe.gop_frames));
  if (meta) meta.textContent = `GOP ${probe.gop_frames} f · KF ${probe.keyframe_s.toFixed(2)} s`;
  for (let i = 0; i < 32; i++) {
    const el = document.createElement('i');
    const isKey = i % gop === 0;
    if (isKey) el.className = 'px-key';
    el.style.height = isKey ? '100%' : `${28 + ((i * 17) % 34)}%`;
    bar.appendChild(el);
  }
}

function renderJitterSparkline(camId, probe) {
  const svg = $('#opt-jitter-svg');
  const meta = $('#opt-jitter-meta');
  if (!svg) return;
  const hist = opticsJitterHistory.get(camId) || [];
  if (probe && probe.probed_at && !probe.error) {
    if (!hist.length || hist[hist.length - 1].at !== probe.probed_at) {
      hist.push({ at: probe.probed_at, v: probe.jitter_ms });
      if (hist.length > 20) hist.shift();
      opticsJitterHistory.set(camId, hist);
    }
  }
  const pts = hist.length ? hist.map((h) => h.v) : (probe && !probe.error ? [probe.jitter_ms] : []);
  if (meta) meta.textContent = probe && !probe.error ? `${probe.jitter_ms.toFixed(2)} ms · ${pts.length} sample${pts.length === 1 ? '' : 's'}` : '—';
  const maxVal = Math.max(18, ...pts);
  const yFor = (v) => Number((78 - (Math.min(v, maxVal) / maxVal) * 66).toFixed(1));
  const y6 = yFor(6);
  const y15 = yFor(15);
  const y0 = yFor(0);
  let html =
    `<line x1="34" y1="${y0}" x2="632" y2="${y0}" stroke="#cbd5e1" stroke-width="1"/>` +
    `<line x1="34" y1="${y6}" x2="632" y2="${y6}" stroke="#92400e" stroke-dasharray="4 4" stroke-width="1"/>` +
    `<line x1="34" y1="${y15}" x2="632" y2="${y15}" stroke="#be123c" stroke-dasharray="4 4" stroke-width="1"/>` +
    `<text x="4" y="${y0 + 3}" fill="#4d5c71" font-size="10" font-family="monospace">0ms</text>` +
    `<text x="4" y="${y6 + 3}" fill="#92400e" font-size="10" font-family="monospace">6ms</text>` +
    `<text x="0" y="${y15 + 3}" fill="#be123c" font-size="10" font-family="monospace">15ms</text>`;
  if (pts.length === 1) {
    html += `<line x1="34" y1="${yFor(pts[0])}" x2="632" y2="${yFor(pts[0])}" stroke="#0f766e" stroke-width="1.5" stroke-opacity="0.35"/>` +
      `<circle cx="333" cy="${yFor(pts[0])}" r="4.5" fill="#0f766e"/>`;
  } else if (pts.length > 1) {
    const poly = pts.map((v, i) => `${((i / (pts.length - 1)) * 586 + 40).toFixed(1)},${yFor(v)}`).join(' ');
    html += `<polyline fill="none" stroke="#0f766e" stroke-width="2" points="${poly}"/>`;
    const lastX = ((pts.length - 1) / (pts.length - 1)) * 586 + 40;
    html += `<circle cx="${lastX.toFixed(1)}" cy="${yFor(pts[pts.length - 1])}" r="4" fill="#0f766e"/>`;
  }
  svg.innerHTML = html;
}

function readCalInputs() {
  return {
    exposure: Number($('#opt-exposure').value) || 0,
    brightness: Number($('#opt-brightness').value) || 100,
    contrast: Number($('#opt-contrast').value) || 100,
    saturation: Number($('#opt-saturation').value) ?? 100,
    ir_mode: $('#opt-ir').value || 'auto',
    wdr: $('#opt-wdr').checked,
    hdr: $('#opt-hdr').checked,
  };
}

function writeCalInputs(cal) {
  const c = Object.assign({}, DEFAULT_OPTICS_CAL, cal || {});
  $('#opt-exposure').value = String(c.exposure);
  $('#opt-brightness').value = String(c.brightness);
  $('#opt-contrast').value = String(c.contrast);
  $('#opt-saturation').value = String(c.saturation);
  $('#opt-ir').value = c.ir_mode || 'auto';
  $('#opt-wdr').checked = !!c.wdr;
  $('#opt-hdr').checked = !!c.hdr;
  applyOpticsPreviewFilter(c);
}

function applyOpticsPreviewFilter(cal) {
  $('#opt-exposure-out').textContent = String(cal.exposure);
  $('#opt-brightness-out').textContent = `${cal.brightness}%`;
  $('#opt-contrast-out').textContent = `${cal.contrast}%`;
  $('#opt-saturation-out').textContent = `${cal.saturation}%`;
  const css = opticsFilterCss(cal);
  const v = $('#opt-video');
  const s = $('#opt-snap');
  const w = $('#opt-wedge');
  if (v) v.style.filter = css;
  if (s) s.style.filter = css;
  if (w) w.style.filter = css;
}

async function loadOpticsData() {
  let data;
  try { data = await (await api('/api/optics/diagnostics')).json(); } catch (e) { return; }
  opticsProbes.clear();
  opticsCals.clear();
  for (const p of data.probes || []) opticsProbes.set(p.camera_id, p);
  for (const [k, v] of Object.entries(data.calibrations || {})) opticsCals.set(k, v);
}

function renderOpticsTable() {
  const tbody = $('#opt-rows');
  if (!tbody) return;
  tbody.innerHTML = '';
  if (!camerasCache.length) {
    tbody.innerHTML = '<tr><td colspan="9" class="hint">No cameras configured.</td></tr>';
    return;
  }
  for (const cam of camerasCache) {
    const p = opticsProbes.get(cam.id);
    const tr = document.createElement('tr');
    if (cam.id === selectedCamId) tr.className = 'px-on';
    const codecRes = p && p.width ? `${p.codec.toUpperCase()} ${p.width}×${p.height} @ ${p.fps}` : (p && p.error ? p.error.slice(0, 42) : 'Not probed');
    const gopKf = p && p.gop_frames ? `${p.gop_frames} f / ${p.keyframe_s.toFixed(2)} s` : '—';
    const jitCls = p && !p.error ? (p.jitter_ms >= 15 ? 'crit' : (p.jitter_ms >= 6 ? 'warn' : '')) : '';
    const lossCls = p && !p.error ? (p.packet_loss_pct >= 1 ? 'crit' : (p.packet_loss_pct >= 0.2 ? 'warn' : '')) : '';
    const grade = p ? p.grade : 'Unprobed';
    tr.innerHTML =
      `<td><strong>${esc(cam.name)}</strong></td>` +
      `<td class="mono">${esc(codecRes)}</td>` +
      `<td class="px-num mono">${esc(gopKf)}</td>` +
      `<td class="px-num mono ${jitCls}">${p && !p.error ? p.jitter_ms.toFixed(2) + ' ms' : '—'}</td>` +
      `<td class="px-num mono ${lossCls}">${p && !p.error ? p.packet_loss_pct.toFixed(2) + '%' : '—'}</td>` +
      `<td class="px-num mono">${p && p.bitrate_kbps ? p.bitrate_kbps + ' kbps' : '—'}</td>` +
      `<td>${p && p.color_space ? `<span class="badge">${esc(p.color_space)}</span> ` : ''}${p && p.hdr ? '<span class="badge accent">HDR</span>' : ''}</td>` +
      `<td><span class="badge ${gradeClass(grade)}">${esc(grade)}</span></td>` +
      `<td><button type="button" class="mini opt-row-probe">Probe</button></td>`;
    tr.addEventListener('click', (ev) => {
      if (ev.target.closest('button')) return;
      selectCamera(cam.id);
    });
    tr.querySelector('.opt-row-probe').addEventListener('click', async (ev) => {
      ev.stopPropagation();
      await runOpticsProbe(cam.id);
    });
    tbody.appendChild(tr);
  }
}

async function renderOpticsLogs() {
  const tbody = $('#opt-log-rows');
  if (!tbody) return;
  if (!can('manage_system')) {
    tbody.innerHTML = '<tr><td colspan="3" class="hint">System log requires admin access.</td></tr>';
    return;
  }
  let logs;
  try { logs = await (await api('/api/logs?limit=40')).json(); } catch (e) { return; }
  const relevant = (logs || []).filter((l) => /probe|optics|calibration/i.test(l.action || ''));
  tbody.innerHTML = relevant.length
    ? relevant.slice(0, 12).map((l) =>
        `<tr><td class="mono">${esc(fmtClock(l.created_at).slice(11, 19))}</td><td><span class="badge">${esc(l.action)}</span></td><td>${esc(l.detail || '')}</td></tr>`
      ).join('')
    : '<tr><td colspan="3" class="hint">Probe or save calibration to record entries.</td></tr>';
}

function renderOpticsBench() {
  buildGrayscaleWedge();
  const cam = camerasCache.find((c) => c.id === selectedCamId) || camerasCache[0] || null;
  if (cam && !selectedCamId) selectedCamId = cam.id;
  const label = $('#opt-well-label');
  if (label) label.textContent = cam ? `${cam.name} · ${(cam.transport || 'tcp').toUpperCase()}` : 'No camera selected';
  const probe = cam ? opticsProbes.get(cam.id) : null;
  const cal = cam ? (opticsCals.get(cam.id) || DEFAULT_OPTICS_CAL) : DEFAULT_OPTICS_CAL;
  writeCalInputs(cal);
  const canEdit = can('manage_cameras') && !!cam;
  $('#opt-cal-save').disabled = !canEdit;
  $('#opt-cal-reset').disabled = !canEdit;
  $('#opt-cal-undo').disabled = !canEdit || !opticsUndoMap.has(cam.id);
  renderGopBar(probe);
  renderJitterSparkline(cam ? cam.id : '', probe);
  if (cam) connectOpticsPreview(cam.id);
}

async function runOpticsProbe(camId) {
  if (!camId) return;
  setStatus('#opt-status', `Probing ${camName(camId)}…`);
  try {
    const probe = await (await api(`/api/cameras/${camId}/optics/probe`, { method: 'POST' })).json();
    opticsProbes.set(camId, probe);
    selectedCamId = camId;
    setStatus('#opt-status', `${camName(camId)}: ${probe.grade} (${probe.probe_ms} ms)`, probe.grade === 'Pass' ? 'ok' : (probe.grade === 'Fail' ? 'err' : ''));
    renderStudyBanner();
    renderOpticsTable();
    renderGopBar(probe);
    renderJitterSparkline(camId, probe);
    renderOpticsLogs().catch(() => {});
  } catch (e) { setStatus('#opt-status', e.message, 'err'); }
}

async function loadOptics() {
  try { await refreshCameraCache(); } catch (e) { return; }
  await loadOpticsData();
  const sel = $('#opt-cam');
  if (sel) {
    populateCameraSelect(sel, camerasCache, false);
    if (selectedCamId && [...sel.options].some((o) => o.value === selectedCamId)) sel.value = selectedCamId;
    else if (sel.options.length) { selectedCamId = sel.value; }
  }
  renderStudyBanner();
  renderOpticsTable();
  renderOpticsBench();
  renderOpticsLogs().catch(() => {});
}

$('#opt-cam').addEventListener('change', () => {
  selectCamera($('#opt-cam').value);
});
$('#opt-probe-one').addEventListener('click', () => runOpticsProbe($('#opt-cam').value || selectedCamId));
$('#opt-probe-all').addEventListener('click', async () => {
  setStatus('#opt-status', 'Probing all visible cameras…');
  try {
    const res = await (await api('/api/optics/probe-all', { method: 'POST' })).json();
    for (const p of res.probes || []) opticsProbes.set(p.camera_id, p);
    setStatus('#opt-status', `Probed ${(res.probes || []).length} camera(s)`, 'ok');
    renderStudyBanner();
    renderOpticsTable();
    const cur = opticsProbes.get(selectedCamId);
    renderGopBar(cur);
    renderJitterSparkline(selectedCamId, cur);
    renderOpticsLogs().catch(() => {});
  } catch (e) { setStatus('#opt-status', e.message, 'err'); }
});

['#opt-exposure', '#opt-brightness', '#opt-contrast', '#opt-saturation', '#opt-ir', '#opt-wdr', '#opt-hdr'].forEach((s) => {
  $(s).addEventListener('input', () => applyOpticsPreviewFilter(readCalInputs()));
});
$('#opt-cal-save').addEventListener('click', async () => {
  const camId = selectedCamId;
  if (!camId) return;
  const prev = Object.assign({}, opticsCals.get(camId) || DEFAULT_OPTICS_CAL);
  const next = readCalInputs();
  try {
    const saved = await (await api(`/api/cameras/${camId}/optics/calibration`, {
      method: 'PUT',
      body: JSON.stringify(next),
    })).json();
    opticsUndoMap.set(camId, prev);
    opticsCals.set(camId, saved);
    $('#opt-cal-undo').disabled = false;
    setStatus('#opt-cal-status', 'Calibration saved', 'ok');
    renderOpticsLogs().catch(() => {});
  } catch (e) { setStatus('#opt-cal-status', e.message, 'err'); }
});
$('#opt-cal-undo').addEventListener('click', async () => {
  const camId = selectedCamId;
  const prev = camId ? opticsUndoMap.get(camId) : null;
  if (!prev) return;
  writeCalInputs(prev);
  opticsUndoMap.delete(camId);
  $('#opt-cal-undo').disabled = true;
  setStatus('#opt-cal-status', 'Restored previous values — click Save Calibration to persist');
});
$('#opt-cal-reset').addEventListener('click', () => {
  if (!selectedCamId) return;
  opticsUndoMap.set(selectedCamId, readCalInputs());
  writeCalInputs(DEFAULT_OPTICS_CAL);
  $('#opt-cal-undo').disabled = !can('manage_cameras');
  setStatus('#opt-cal-status', 'Reset to defaults — click Save Calibration to persist');
});

$('#study-diagnose').addEventListener('click', () => switchTab('optics'));
$('#live-alerts-toggle').addEventListener('click', () => {
  const wrap = $('#live-layout-wrap');
  const hidden = wrap.classList.toggle('no-alerts');
  $('#live-alerts-toggle').textContent = hidden ? 'Show alerts' : 'Hide alerts';
});
document.querySelectorAll('#px-density .px-cc-btn').forEach((btn) => {
  btn.addEventListener('click', () => {
    liveDensity = btn.dataset.density || 'auto';
    localStorage.setItem('rcam_density', liveDensity);
    heroOverrideId = null;
    applyDensityButtons();
    if (activeTab === 'live') loadLive();
  });
});

// ---- init / boot ----

function init() {
  camSchedGrid = makeScheduleGrid($('#cam-schedule'), EMPTY_SCHED, 2);
  ruleSchedGrid = makeScheduleGrid($('#rule-schedule'), EMPTY_SCHED, 1);
  modeSchedGrid = makeScheduleGrid($('#mode-schedule'), EMPTY_SCHED, 1);
  userSchedGrid = makeScheduleGrid($('#user-schedule'), EMPTY_SCHED, 1);
  resetCamForm();
  resetRuleForm();
  resetWebhookForm();
  resetUserForm();
  resetModeForm();
  resetGeofenceForm();
  resetIoForm();
  resetLayoutForm();
  resetManagePanel();
  resetAnalyticsForms();
  resetFaceForm();
  resetSiteForm();
  resetBackupForm();
  resetArchiveForm();
  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('/sw.js').catch(() => {});
  }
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




