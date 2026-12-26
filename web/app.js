'use strict';

const $ = (sel) => document.querySelector(sel);
const token = () => localStorage.getItem('rcam_token');

function showLogin() {
  localStorage.removeItem('rcam_token');
  $('#login-view').classList.remove('hidden');
  $('#app-view').classList.add('hidden');
  stopAllLive();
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

// ---- login ----

$('#login-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  $('#login-error').classList.add('hidden');
  try {
    const res = await fetch('/api/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: $('#password').value }),
    });
    if (!res.ok) throw new Error((await res.json().catch(() => ({}))).error || 'login failed');
    const { token: t } = await res.json();
    localStorage.setItem('rcam_token', t);
    await enterApp();
  } catch (e) {
    $('#login-error').textContent = e.message;
    $('#login-error').classList.remove('hidden');
  }
});

$('#logout').addEventListener('click', () => { api('/api/logout', { method: 'POST' }).catch(() => {}); showLogin(); });

// ---- tabs ----

document.querySelectorAll('.tab').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.tab').forEach((b) => b.classList.remove('active'));
    document.querySelectorAll('.tab-panel').forEach((p) => p.classList.add('hidden'));
    btn.classList.add('active');
    $('#tab-' + btn.dataset.tab).classList.remove('hidden');
    if (btn.dataset.tab === 'recordings') loadRecordings();
    if (btn.dataset.tab === 'cameras') loadCameras();
    if (btn.dataset.tab === 'events') loadEvents();
  });
});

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
      pump(reader, video, ms, () => sourceBuffer, closedRef(() => closed));
    } catch (e) {
      markTileError(camId, e.message);
      stop();
    }
  });
}

function closedRef(fn) { return () => fn(); }

async function pump(reader, video, ms, getBuffer, isClosed) {
  const bufferAheadLimit = 3; // seconds
  while (!isClosed()) {
    let chunk;
    try { chunk = await reader.read(); } catch (e) { break; }
    if (chunk.done) break;
    const sb = getBuffer();
    if (!sb || ms.readyState !== 'open') continue;
    // backpressure: don't run further than bufferAheadLimit ahead of playback
    while (!isClosed() && sb.buffered.length &&
           sb.buffered.end(sb.buffered.length - 1) - video.currentTime > bufferAheadLimit) {
      await new Promise((r) => setTimeout(r, 100));
    }
    if (isClosed()) break;
    try {
      if (sb.updating) await new Promise((r) => { sb.addEventListener('updateend', r, { once: true }); });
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
  try { cameras = await (await api('/api/cameras')).json(); }
  catch (e) { if (e.message !== 'unauthorized') grid.textContent = 'Failed to load cameras: ' + e.message; return; }
  if (!cameras.length) {
    grid.innerHTML = '<p style="color:var(--muted)">No cameras yet — add one under "Cameras".</p>';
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

// ---- cameras ----

async function loadCameras() {
  const rows = $('#cam-rows');
  const sel = $('#rec-camera');
  let cameras;
  try { cameras = await (await api('/api/cameras')).json(); } catch (e) { return; }
  rows.innerHTML = cameras.map((c) =>
    `<tr data-id="${c.id}">
      <td></td><td style="max-width:340px;overflow:hidden;text-overflow:ellipsis"></td>
      <td><button class="mini toggle">${c.recording ? 'Stop' : 'Start'}</button></td>
      <td><button class="mini danger del">Delete</button></td>
    </tr>`).join('');
  cameras.forEach((c, i) => {
    const tr = rows.children[i];
    tr.children[0].textContent = c.name;
    tr.children[1].textContent = c.rtsp_url;
    tr.querySelector('.toggle').addEventListener('click', async () => {
      await api(`/api/cameras/${c.id}/recording`, { method: 'POST', body: JSON.stringify({ recording: !c.recording }) });
      loadCameras();
    });
    tr.querySelector('.del').addEventListener('click', async () => {
      if (!confirm(`Delete camera "${c.name}"? Recordings stay on disk.`)) return;
      await api(`/api/cameras/${c.id}`, { method: 'DELETE' });
      loadCameras();
    });
  });
  // keep the recordings filter in sync
  const current = sel.value;
  sel.innerHTML = '<option value="">All cameras</option>' +
    cameras.map((c) => `<option value="${c.id}"></option>`).join('');
  cameras.forEach((c, i) => { sel.children[i + 1].textContent = c.name; });
  sel.value = current;
}

$('#cam-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  try {
    await api('/api/cameras', {
      method: 'POST',
      body: JSON.stringify({ name: $('#cam-name').value, rtsp_url: $('#cam-url').value }),
    });
    $('#cam-name').value = '';
    $('#cam-url').value = '';
    loadCameras();
  } catch (e) { alert(e.message); }
});

// ---- recordings ----

async function loadRecordings() {
  const rows = $('#rec-rows');
  const camId = $('#rec-camera').value;
  let recs;
  try {
    recs = await (await api('/api/recordings?limit=200' + (camId ? '&camera_id=' + camId : ''))).json();
  } catch (e) { return; }
  const camNames = Object.fromEntries(
    (await api('/api/cameras').then((r) => r.json()).catch(() => [])).map((c) => [c.id, c.name]));
  rows.innerHTML = '';
  for (const r of recs) {
    const tr = document.createElement('tr');
    const url = '/' + r.path;
    tr.innerHTML =
      `<td></td><td></td><td>${(r.size / 1048576).toFixed(1)} MB${r.locked ? ' 🔒' : ''}</td>` +
      `<td>
         <button class="mini play">Play</button>
         <a class="mini" href="${url}" download>Download</a>
         <button class="mini lock">${r.locked ? 'Unlock' : 'Lock'}</button>
         <button class="mini danger del">Delete</button>
       </td>`;
    tr.children[0].textContent = camNames[r.camera_id] || r.camera_id;
    tr.children[1].textContent = r.started_at;
    tr.querySelector('.play').addEventListener('click', () => {
      const player = $('#rec-player');
      player.src = url;
      player.classList.remove('hidden');
      player.play().catch(() => {});
    });
    tr.querySelector('.lock').addEventListener('click', async () => {
      await api(`/api/recordings/${r.id}/lock`, { method: 'POST', body: JSON.stringify({ locked: !r.locked }) });
      loadRecordings();
    });
    tr.querySelector('.del').addEventListener('click', async () => {
      if (!confirm('Delete this recording?')) return;
      try { await api(`/api/recordings/${r.id}`, { method: 'DELETE' }); } catch (e) { alert(e.message); }
      loadRecordings();
    });
    rows.appendChild(tr);
  }
}

$('#rec-refresh').addEventListener('click', loadRecordings);
$('#rec-camera').addEventListener('change', loadRecordings);

// ---- events ----

async function loadEvents() {
  const rows = $('#event-rows');
  let events;
  try { events = await (await api('/api/events?limit=100')).json(); } catch (e) { return; }
  rows.innerHTML = '';
  for (const ev of events) {
    const tr = document.createElement('tr');
    tr.innerHTML = '<td></td><td></td><td></td><td></td>';
    tr.children[0].textContent = ev.created_at;
    tr.children[1].textContent = ev.camera_id.slice(0, 8);
    tr.children[2].textContent = ev.kind;
    tr.children[3].textContent = ev.detail || '';
    rows.appendChild(tr);
  }
}

// ---- boot ----

async function enterApp() {
  $('#login-view').classList.add('hidden');
  $('#app-view').classList.remove('hidden');
  try { await api('/api/status'); } catch (e) { return; }
  loadLive();
}

(async function boot() {
  if (!token()) { showLogin(); return; }
  $('#login-view').classList.add('hidden');
  $('#app-view').classList.remove('hidden');
  try { await api('/api/status'); await loadLive(); }
  catch (e) { /* showLogin already called on 401 */ }
})();