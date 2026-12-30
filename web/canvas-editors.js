'use strict';

(function () {
  if (window.RcamCanvas) return;

  // ---- backend-verified constants ----

  // src/analytics.rs ZONE_KINDS (POST /api/cameras/{id}/analytics-zones)
  const ZONE_KINDS = ['intrusion', 'loitering', 'crowd', 'vacancy', 'smoke', 'object', 'count'];
  const ZONE_DETECT_CLASSES = ['person', 'vehicle', 'pet', 'package', 'plate', 'face'];

  // src/automation.rs CAMERA_EVENT_KINDS + "webhook"
  const TRIGGER_KINDS = [
    ['motion', 'Motion detected'],
    ['person', 'Person detected'],
    ['vehicle', 'Vehicle detected'],
    ['pet', 'Pet detected'],
    ['package', 'Package detected'],
    ['plate', 'License plate'],
    ['face', 'Face detected'],
    ['intrusion', 'Zone intrusion'],
    ['loitering', 'Loitering'],
    ['crowd', 'Crowd threshold'],
    ['vacancy', 'Zone vacancy'],
    ['smoke', 'Smoke detected'],
    ['doorbell_ring', 'Doorbell ring'],
    ['audio_alarm', 'Audio alarm'],
    ['glass_break', 'Glass break'],
    ['bark', 'Dog bark'],
    ['cry', 'Baby cry'],
    ['tamper', 'Camera tamper'],
    ['pir', 'PIR sensor'],
    ['io_input', 'I/O input'],
    ['io_output', 'I/O output'],
    ['camera_lost', 'Camera lost'],
    ['camera_resumed', 'Camera resumed'],
    ['camera_enabled', 'Recording enabled'],
    ['camera_disabled', 'Recording disabled'],
    ['analytics', 'Analytics event'],
    ['edge', 'Edge event'],
    ['webhook', 'Incoming webhook'],
  ];

  // src/automation.rs validate_rule actions
  const ACTION_TYPES = [
    ['record', 'Record (override continuous)'],
    ['snapshot', 'Take snapshot'],
    ['notify', 'Send notification'],
    ['webhook', 'Call outbound webhook'],
    ['siren', 'Activate siren'],
    ['spotlight', 'Activate spotlight'],
    ['ptz_preset', 'Move to PTZ preset'],
  ];

  // src/integrations.rs WEBHOOK_PRESETS + src/telemetry.rs EXTRA_WEBHOOK_PRESETS
  const WEBHOOK_PRESETS = [
    ['generic', 'Generic JSON'],
    ['slack', 'Slack'],
    ['teams', 'Microsoft Teams'],
    ['discord', 'Discord'],
    ['home_assistant', 'Home Assistant'],
    ['telegram', 'Telegram'],
    ['gotify', 'Gotify'],
    ['pushover', 'Pushover'],
    ['matrix', 'Matrix'],
  ];

  const MOTION_COLS = 16;
  const MOTION_ROWS = 10;
  const MOTION_CELLS = MOTION_COLS * MOTION_ROWS;
  const MAX_TALKBACK_BYTES = 2 * 1024 * 1024;
  const LS_LIVE_ORDER = 'rcam_live_order';
  const LS_LIVE_FIT = 'rcam_live_fit';
  const LS_LIVE_AUDIO = 'rcam_live_audio';
  const LS_MAP_FOV = 'rcam_map_fov_v1';
  const DAY_LABELS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
  const SCHED_LEN = 336;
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

  // ---- small helpers using app.js globals when present ----

  const getToken = () => (typeof token === 'function' ? token() : (localStorage.getItem('rcam_token') || ''));
  const hasCap = (cap) => (typeof can === 'function' ? can(cap) : false);
  const escHtml = (s) => {
    if (typeof esc === 'function') return esc(s);
    return String(s == null ? '' : s).replace(/[&<>"']/g, (ch) => (
      { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[ch]
    ));
  };
  const getCamName = (id) => {
    if (typeof camName === 'function') return camName(id);
    const list = typeof camerasCache !== 'undefined' && Array.isArray(camerasCache) ? camerasCache : [];
    const found = list.find((c) => c.id === id);
    return found ? found.name : String(id || '').slice(0, 8);
  };
  const notifyStatus = (el, msg, cls) => {
    if (el) {
      el.textContent = msg || '';
      el.className = 'status' + (cls ? ' ' + cls : '');
    } else if (typeof showToast === 'function' && msg) {
      showToast(msg, cls || '');
    }
  };
  const callApi = async (path, opts) => {
    if (typeof api === 'function') return api(path, opts);
    const headers = Object.assign({ Authorization: 'Bearer ' + getToken() }, (opts && opts.headers) || {});
    if (opts && typeof opts.body === 'string' && !headers['Content-Type']) {
      headers['Content-Type'] = 'application/json';
    }
    const res = await fetch(path, Object.assign({}, opts, { headers }));
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      throw new Error(body.error || ('HTTP ' + res.status));
    }
    return res;
  };
  const fetchBlob = async (path) => {
    if (typeof authBlob === 'function') return authBlob(path);
    const res = await fetch(path, { headers: { Authorization: 'Bearer ' + getToken() } });
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      throw new Error(body.error || ('HTTP ' + res.status));
    }
    return res.blob();
  };

  function clamp01(v) {
    const n = Number(v);
    if (!Number.isFinite(n)) return 0;
    return Math.min(1, Math.max(0, n));
  }
  function r4(v) {
    return Math.round(clamp01(v) * 10000) / 10000;
  }
  function safeUrl(u) {
    const s = String(u || '').trim();
    if (!s) return '';
    if (s.startsWith('/') || s.startsWith('blob:') || s.startsWith('http://') || s.startsWith('https://')) return s;
    return '';
  }
  function readJsonLS(key, fallback) {
    try {
      const raw = localStorage.getItem(key);
      return raw ? JSON.parse(raw) : fallback;
    } catch (_) {
      return fallback;
    }
  }
  function writeJsonLS(key, val) {
    try { localStorage.setItem(key, JSON.stringify(val)); } catch (_) {}
  }
  function findTileByCam(camId) {
    const tiles = document.querySelectorAll('#live-grid .tile[data-cam]');
    for (const t of tiles) {
      if (t.dataset.cam === camId) return t;
    }
    return null;
  }
  function normRectFromPoints(pts) {
    let minX = 1, minY = 1, maxX = 0, maxY = 0;
    for (const p of pts) {
      if (p[0] < minX) minX = p[0];
      if (p[1] < minY) minY = p[1];
      if (p[0] > maxX) maxX = p[0];
      if (p[1] > maxY) maxY = p[1];
    }
    minX = r4(minX);
    minY = r4(minY);
    let w = r4(maxX - minX);
    let h = r4(maxY - minY);
    // validate_zone requires strictly positive w and h inside 0..=1
    if (w < 0.005) {
      w = 0.005;
      if (minX + w > 1) minX = r4(1 - w);
    }
    if (h < 0.005) {
      h = 0.005;
      if (minY + h > 1) minY = r4(1 - h);
    }
    if (minX + w > 1) w = r4(1 - minX);
    if (minY + h > 1) h = r4(1 - minY);
    return { x: minX, y: minY, w, h };
  }
  function normRectDrag(a, b) {
    const x1 = clamp01(Math.min(a.x, b.x));
    const y1 = clamp01(Math.min(a.y, b.y));
    const x2 = clamp01(Math.max(a.x, b.x));
    const y2 = clamp01(Math.max(a.y, b.y));
    return { x: r4(x1), y: r4(y1), w: r4(Math.max(0, x2 - x1)), h: r4(Math.max(0, y2 - y1)) };
  }

  // ---- scoped stylesheet using PACS CSS variables ----

  function ensureStyles() {
    if (document.getElementById('rcam-canvas-styles')) return;
    const style = document.createElement('style');
    style.id = 'rcam-canvas-styles';
    style.textContent = `
      .rc-ce, .rc-fp, .rc-rb {
        display: flex;
        flex-direction: column;
        gap: 10px;
        color: var(--text);
        font-family: var(--font);
      }
      .rc-tabs {
        display: flex;
        flex-wrap: wrap;
        gap: 4px;
        border-bottom: 1px solid var(--hairline);
        padding-bottom: 6px;
      }
      .rc-tab {
        min-height: 28px;
        padding: 3px 10px;
        background: var(--surface);
        color: var(--muted);
        border: 1px solid var(--border);
        border-radius: var(--radius);
        font: 500 12px/1.2 var(--font);
        cursor: pointer;
      }
      .rc-tab:hover { border-color: var(--accent); color: var(--accent); background: var(--accent-tint); }
      .rc-tab.active { background: var(--accent); border-color: var(--accent); color: var(--accent-ink); font-weight: 600; }
      .rc-stage-wrap {
        position: relative;
        width: 100%;
        aspect-ratio: 16 / 9;
        background: var(--well);
        border: 1px solid var(--border);
        border-radius: var(--radius);
        overflow: hidden;
        user-select: none;
        touch-action: none;
      }
      .rc-stage-wrap.fp-wrap { aspect-ratio: 16 / 10; min-height: 360px; }
      .rc-stage-wrap canvas { display: block; width: 100%; height: 100%; cursor: crosshair; }
      .rc-stage-wrap.fp-wrap canvas { cursor: grab; }
      .rc-stage-wrap.fp-wrap canvas.is-panning { cursor: grabbing; }
      .rc-stage-wrap.fp-wrap canvas.is-placing { cursor: crosshair; }
      .rc-stage-wrap.fp-wrap canvas.is-dragging { cursor: move; }
      .rc-bar {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        gap: 8px;
        padding: 6px 8px;
        background: var(--surface-2);
        border: 1px solid var(--hairline);
        border-radius: var(--radius);
      }
      .rc-bar label { display: inline-flex; align-items: center; gap: 5px; font-size: 12px; color: var(--text); }
      .rc-readout {
        margin-left: auto;
        font-family: var(--mono);
        font-size: 11.5px;
        color: var(--muted);
        white-space: nowrap;
      }
      .rc-list {
        display: flex;
        flex-direction: column;
        gap: 4px;
        max-height: 190px;
        overflow-y: auto;
      }
      .rc-item {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 8px;
        padding: 5px 8px;
        background: var(--surface);
        border: 1px solid var(--hairline);
        border-radius: var(--radius);
        font-size: 12px;
      }
      .rc-item.is-selected { border-color: var(--accent); background: var(--accent-tint); }
      .rc-chip-row { display: flex; flex-wrap: wrap; gap: 4px; }
      .rc-chip {
        display: inline-flex;
        align-items: center;
        gap: 4px;
        padding: 2px 6px;
        border: 1px solid var(--border);
        border-radius: var(--radius);
        background: var(--surface);
        font-size: 11.5px;
        cursor: pointer;
        color: var(--text);
      }
      .rc-chip input { margin: 0; }
      .rc-badge {
        display: inline-block;
        padding: 1px 6px;
        border-radius: var(--radius);
        font-size: 11px;
        font-family: var(--mono);
        background: var(--accent-2-tint);
        color: var(--accent-2);
        border: 1px solid var(--hairline);
      }
      .rc-badge.warn { background: var(--warn-tint); color: var(--warn); }
      .rc-badge.crit { background: var(--crit-tint); color: var(--crit); }
      .rc-badge.ok { background: var(--ok-tint); color: var(--ok); }
      .rc-fp-popup {
        position: absolute;
        z-index: 20;
        width: 248px;
        background: var(--surface);
        border: 1px solid var(--border);
        border-top: 3px solid var(--accent);
        border-radius: var(--radius);
        box-shadow: 0 12px 30px rgba(15, 23, 42, 0.25);
        padding: 8px;
        display: flex;
        flex-direction: column;
        gap: 6px;
      }
      .rc-fp-popup img {
        width: 100%;
        aspect-ratio: 16 / 9;
        object-fit: cover;
        background: var(--well);
        border: 1px solid var(--hairline);
        border-radius: var(--radius);
      }
      .rc-fp-pop-head { display: flex; align-items: center; justify-content: space-between; gap: 6px; }
      .rc-fp-pop-close {
        min-height: 22px;
        width: 22px;
        padding: 0;
        background: transparent;
        color: var(--muted);
        border: 1px solid var(--border);
      }
      .rc-fp-pop-close:hover { background: var(--surface-2); color: var(--text); border-color: var(--tick); }
      .rc-fp-grid { display: grid; grid-template-columns: 1fr auto; gap: 6px; align-items: center; font-size: 12px; }
      .rc-live-bar {
        display: flex;
        flex-wrap: wrap;
        align-items: center;
        gap: 6px;
        margin: 6px 0;
        padding: 6px 8px;
        background: var(--surface-2);
        border: 1px solid var(--hairline);
        border-radius: var(--radius);
      }
      .rc-live-fit-cover video { object-fit: cover !important; }
      .rc-live-fit-contain video { object-fit: contain !important; }
      .tile.rc-dragging { opacity: 0.45; outline: 2px dashed var(--accent); }
      .tile.rc-drag-over { outline: 2px solid var(--accent-2); outline-offset: -2px; }
      @keyframes rcam-motion-pulse {
        0%, 100% { box-shadow: 0 0 0 2px var(--crit), 0 0 12px rgba(190, 18, 60, 0.55); border-color: var(--crit); }
        50% { box-shadow: 0 0 0 3px var(--crit), 0 0 22px rgba(190, 18, 60, 0.9); border-color: var(--crit); }
      }
      .tile.rc-motion {
        animation: rcam-motion-pulse 0.9s ease-in-out infinite;
        border-color: var(--crit) !important;
      }
      .rc-ptz-dock {
        position: fixed;
        right: 18px;
        bottom: 42px;
        z-index: 60;
        width: 220px;
        background: var(--surface);
        border: 1px solid var(--border);
        border-top: 3px solid var(--accent);
        border-radius: var(--radius);
        box-shadow: 0 14px 36px rgba(15, 23, 42, 0.25);
        padding: 8px;
        display: flex;
        flex-direction: column;
        gap: 7px;
      }
      .rc-ptz-head { display: flex; align-items: center; justify-content: space-between; gap: 6px; font-size: 12px; }
      .rc-ptz-pad {
        display: grid;
        grid-template-columns: repeat(3, 1fr);
        gap: 4px;
      }
      .rc-icon-btn {
        min-height: 30px;
        padding: 4px;
        background: var(--surface-2);
        color: var(--text);
        border: 1px solid var(--border);
      }
      .rc-icon-btn:hover { background: var(--accent-tint); border-color: var(--accent); color: var(--accent); }
      .rc-icon-btn:active { background: var(--accent); color: var(--accent-ink); border-color: var(--accent); }
      .rc-icon-btn:disabled { opacity: 0.45; cursor: not-allowed; }
      .rc-ptz-row { display: flex; gap: 4px; align-items: center; }
      .rc-ptz-row > * { flex: 1; }
      .rc-ms-list {
        display: grid;
        grid-template-columns: repeat(auto-fill, minmax(190px, 1fr));
        gap: 6px;
        margin-top: 6px;
      }
      .rc-ms-card {
        display: flex;
        flex-direction: column;
        gap: 4px;
        padding: 7px 8px;
        background: var(--surface);
        border: 1px solid var(--hairline);
        border-radius: var(--radius);
        font-size: 12px;
      }
      .rc-modal-bg {
        position: fixed;
        inset: 0;
        z-index: 90;
        background: rgba(15, 23, 42, 0.72);
        display: flex;
        align-items: center;
        justify-content: center;
        padding: 16px;
      }
      .rc-modal {
        width: min(860px, 100%);
        background: var(--surface);
        border: 1px solid var(--border);
        border-top: 3px solid var(--accent);
        border-radius: var(--radius);
        box-shadow: 0 24px 60px rgba(0, 0, 0, 0.4);
        padding: 12px;
        display: flex;
        flex-direction: column;
        gap: 8px;
      }
      .rc-modal video {
        width: 100%;
        aspect-ratio: 16 / 9;
        background: var(--well);
        border: 1px solid var(--border);
      }
      .rc-rb-flow {
        display: grid;
        grid-template-columns: repeat(3, minmax(0, 1fr));
        gap: 10px;
        align-items: stretch;
      }
      .rc-rb-col {
        background: var(--surface);
        border: 1px solid var(--border);
        border-top: 3px solid var(--accent);
        border-radius: var(--radius);
        padding: 10px;
        display: flex;
        flex-direction: column;
        gap: 8px;
      }
      .rc-rb-col.mid { border-top-color: var(--accent-2); }
      .rc-rb-col.act { border-top-color: var(--ok); }
      .rc-rb-col h4 { margin: 0; font-size: 12px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }
      .rc-rb-card {
        display: flex;
        flex-direction: column;
        gap: 6px;
        padding: 8px;
        background: var(--surface-2);
        border: 1px solid var(--hairline);
        border-radius: var(--radius);
      }
      .rc-rb-card label { display: flex; flex-direction: column; gap: 3px; font-size: 11.5px; color: var(--muted); }
      .rc-rb-card-head { display: flex; align-items: center; justify-content: space-between; gap: 6px; font-size: 11.5px; font-weight: 600; color: var(--text); }
      .rc-rb-sched {
        display: grid;
        grid-template-columns: 32px repeat(24, minmax(0, 1fr));
        gap: 1px;
        font-size: 9px;
        font-family: var(--mono);
      }
      .rc-rb-cell {
        height: 11px;
        background: var(--surface);
        border: 1px solid var(--hairline);
        cursor: pointer;
        padding: 0;
      }
      .rc-rb-cell.on { background: var(--accent); border-color: var(--accent); }
      .rc-rb-foot { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
      @media (max-width: 960px) {
        .rc-rb-flow { grid-template-columns: 1fr; }
      }
    `;
    document.head.appendChild(style);
  }

  // ---- calibration fallback canvas helper ----

  function drawCalibrationBg(ctx, w, h, label) {
    ctx.fillStyle = '#0d131a';
    ctx.fillRect(0, 0, w, h);
    ctx.strokeStyle = 'rgba(148, 163, 184, 0.14)';
    ctx.lineWidth = 1;
    const stepX = w / 16;
    const stepY = h / 10;
    for (let i = 1; i < 16; i++) {
      ctx.beginPath(); ctx.moveTo(i * stepX, 0); ctx.lineTo(i * stepX, h); ctx.stroke();
    }
    for (let j = 1; j < 10; j++) {
      ctx.beginPath(); ctx.moveTo(0, j * stepY); ctx.lineTo(w, j * stepY); ctx.stroke();
    }
    ctx.strokeStyle = 'rgba(15, 118, 110, 0.35)';
    ctx.beginPath();
    ctx.moveTo(w / 2 - 20, h / 2); ctx.lineTo(w / 2 + 20, h / 2);
    ctx.moveTo(w / 2, h / 2 - 20); ctx.lineTo(w / 2, h / 2 + 20);
    ctx.stroke();
    ctx.fillStyle = 'rgba(203, 213, 225, 0.72)';
    ctx.font = '12px Consolas, ui-monospace, monospace';
    ctx.textAlign = 'center';
    ctx.fillText(label || 'Snapshot offline — calibration grid active', w / 2, h / 2 + 36);
    ctx.textAlign = 'start';
  }

  function resizeCanvasDpr(canvas, wrap) {
    const rect = wrap.getBoundingClientRect();
    const w = Math.max(320, Math.round(rect.width || 640));
    const h = Math.max(180, Math.round(rect.height || w * 9 / 16));
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    if (canvas.width !== Math.round(w * dpr) || canvas.height !== Math.round(h * dpr)) {
      canvas.width = Math.round(w * dpr);
      canvas.height = Math.round(h * dpr);
    }
    const ctx = canvas.getContext('2d');
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    return { ctx, w, h };
  }

  function pointerNorm(ev, canvas) {
    const rect = canvas.getBoundingClientRect();
    return {
      x: clamp01((ev.clientX - rect.left) / Math.max(1, rect.width)),
      y: clamp01((ev.clientY - rect.top) / Math.max(1, rect.height)),
    };
  }

  // ---- 1. Camera Geometry Canvas Editor ----

  function mountCameraCanvasEditor(cameraId, containerEl) {
    ensureStyles();
    if (!containerEl) return null;
    if (!cameraId) {
      containerEl.innerHTML = '<p class="hint">Select a camera to open the geometry editor.</p>';
      return null;
    }

    const state = {
      mode: 'masks', // masks | zones | tripwire | motion | sizes
      snapshotImg: null,
      snapshotUrl: '',
      snapshotNote: 'Loading snapshot...',
      cam: null,
      masks: [],
      zones: [],
      draftRect: null,
      dragStart: null,
      polyPts: [],
      tripPts: [],
      motionGrid: new Array(MOTION_CELLS).fill('1'),
      motionPaint: null,
      motionSnapshot: null,
      sizeTarget: 'min',
      minBox: null, // [x, y, w, h]
      maxBox: null, // [x, y, w, h]
      destroyed: false,
    };

    containerEl.innerHTML =
      `<div class="rc-ce">` +
        `<div class="rc-tabs" role="tablist">` +
          `<button type="button" class="rc-tab active" data-mode="masks">Privacy Masks</button>` +
          `<button type="button" class="rc-tab" data-mode="zones">Analytics Zones</button>` +
          `<button type="button" class="rc-tab" data-mode="tripwire">Directional Tripwires</button>` +
          `<button type="button" class="rc-tab" data-mode="motion">Motion Grid (16×10)</button>` +
          `<button type="button" class="rc-tab" data-mode="sizes">Object Size Filters</button>` +
        `</div>` +
        `<div class="rc-stage-wrap"><canvas></canvas></div>` +
        `<div class="rc-bar rc-mode-controls"></div>` +
        `<div class="rc-bar">` +
          `<button type="button" class="secondary mini rc-undo">Undo</button>` +
          `<button type="button" class="secondary mini rc-clear">Clear draft</button>` +
          `<button type="button" class="mini rc-save">Save</button>` +
          `<button type="button" class="secondary mini rc-reload-snap">Refresh snapshot</button>` +
          `<span class="status rc-status"></span>` +
          `<span class="rc-readout">x=0.000 y=0.000</span>` +
        `</div>` +
        `<div class="rc-list rc-items"></div>` +
      `</div>`;

    const root = containerEl.querySelector('.rc-ce');
    const wrap = root.querySelector('.rc-stage-wrap');
    const canvas = root.querySelector('canvas');
    const controlsEl = root.querySelector('.rc-mode-controls');
    const listEl = root.querySelector('.rc-items');
    const statusEl = root.querySelector('.rc-status');
    const readoutEl = root.querySelector('.rc-readout');
    const saveBtn = root.querySelector('.rc-save');
    const undoBtn = root.querySelector('.rc-undo');
    const clearBtn = root.querySelector('.rc-clear');

    let maskForm = { name: '', dynamic: false, blur: false };
    let zoneForm = { name: '', kind: 'intrusion', threshold: 3, classes: [] };
    let tripForm = { name: '', direction: 'a_to_b' };

    function renderControls() {
      if (state.mode === 'masks') {
        controlsEl.innerHTML =
          `<label>Label <input type="text" class="rc-m-name" maxlength="100" value="${escHtml(maskForm.name)}" placeholder="Window / plate"></label>` +
          `<label><input type="checkbox" class="rc-m-dyn"${maskForm.dynamic ? ' checked' : ''}> Dynamic (person detected)</label>` +
          `<label><input type="checkbox" class="rc-m-blur"${maskForm.blur ? ' checked' : ''}> Blur</label>` +
          `<span class="hint" style="margin:0">Drag a rectangle on the frame, then Save.</span>`;
        controlsEl.querySelector('.rc-m-name').addEventListener('input', (e) => { maskForm.name = e.target.value; });
        controlsEl.querySelector('.rc-m-dyn').addEventListener('change', (e) => { maskForm.dynamic = e.target.checked; });
        controlsEl.querySelector('.rc-m-blur').addEventListener('change', (e) => { maskForm.blur = e.target.checked; });
      } else if (state.mode === 'zones') {
        const kindOpts = ZONE_KINDS.map((k) => `<option value="${k}"${zoneForm.kind === k ? ' selected' : ''}>${k}</option>`).join('');
        const clsChips = ZONE_DETECT_CLASSES.map((c) => (
          `<label class="rc-chip"><input type="checkbox" class="rc-z-cls" value="${c}"${zoneForm.classes.includes(c) ? ' checked' : ''}>${c}</label>`
        )).join('');
        controlsEl.innerHTML =
          `<label>Label <input type="text" class="rc-z-name" maxlength="100" value="${escHtml(zoneForm.name)}" placeholder="Driveway zone"></label>` +
          `<label>Kind <select class="rc-z-kind">${kindOpts}</select></label>` +
          `<label class="rc-z-thresh-wrap${zoneForm.kind === 'crowd' ? '' : ' hidden'}">Threshold <input type="number" class="rc-z-thresh" min="1" max="1000" value="${Number(zoneForm.threshold) || 3}" style="width:68px"></label>` +
          `<div class="rc-chip-row">${clsChips}</div>` +
          `<span class="hint" style="margin:0">Click 3–12 vertices to outline polygon.</span>`;
        controlsEl.querySelector('.rc-z-name').addEventListener('input', (e) => { zoneForm.name = e.target.value; });
        controlsEl.querySelector('.rc-z-kind').addEventListener('change', (e) => {
          zoneForm.kind = e.target.value;
          controlsEl.querySelector('.rc-z-thresh-wrap').classList.toggle('hidden', zoneForm.kind !== 'crowd');
        });
        controlsEl.querySelector('.rc-z-thresh').addEventListener('input', (e) => { zoneForm.threshold = Number(e.target.value) || 3; });
        controlsEl.querySelectorAll('.rc-z-cls').forEach((cb) => {
          cb.addEventListener('change', () => {
            zoneForm.classes = [...controlsEl.querySelectorAll('.rc-z-cls:checked')].map((x) => x.value);
          });
        });
      } else if (state.mode === 'tripwire') {
        controlsEl.innerHTML =
          `<label>Label <input type="text" class="rc-t-name" maxlength="100" value="${escHtml(tripForm.name)}" placeholder="Gate line"></label>` +
          `<label>Direction <select class="rc-t-dir">` +
            `<option value="a_to_b"${tripForm.direction === 'a_to_b' ? ' selected' : ''}>A → B</option>` +
            `<option value="b_to_a"${tripForm.direction === 'b_to_a' ? ' selected' : ''}>B → A</option>` +
            `<option value="both"${tripForm.direction === 'both' ? ' selected' : ''}>Both directions</option>` +
          `</select></label>` +
          `<span class="hint" style="margin:0">Click point A, then point B.</span>`;
        controlsEl.querySelector('.rc-t-name').addEventListener('input', (e) => { tripForm.name = e.target.value; });
        controlsEl.querySelector('.rc-t-dir').addEventListener('change', (e) => {
          tripForm.direction = e.target.value;
          draw();
        });
      } else if (state.mode === 'motion') {
        const activeCount = state.motionGrid.filter((c) => c === '1').length;
        controlsEl.innerHTML =
          `<button type="button" class="secondary mini rc-mg-all">All</button>` +
          `<button type="button" class="secondary mini rc-mg-clear">Clear</button>` +
          `<button type="button" class="secondary mini rc-mg-inv">Invert</button>` +
          `<span class="rc-badge">${activeCount}/${MOTION_CELLS} active</span>` +
          `<span class="hint" style="margin:0">Click or drag cells. Saved in camera analytics_config.</span>`;
        controlsEl.querySelector('.rc-mg-all').addEventListener('click', () => {
          state.motionSnapshot = state.motionGrid.slice();
          state.motionGrid.fill('1');
          renderControls(); draw();
        });
        controlsEl.querySelector('.rc-mg-clear').addEventListener('click', () => {
          state.motionSnapshot = state.motionGrid.slice();
          state.motionGrid.fill('0');
          renderControls(); draw();
        });
        controlsEl.querySelector('.rc-mg-inv').addEventListener('click', () => {
          state.motionSnapshot = state.motionGrid.slice();
          state.motionGrid = state.motionGrid.map((c) => (c === '1' ? '0' : '1'));
          renderControls(); draw();
        });
      } else {
        const fmtBox = (b) => b ? `${Math.round(b[2] * 1920)}×${Math.round(b[3] * 1080)}px (${(b[2] * 100).toFixed(1)}%×${(b[3] * 100).toFixed(1)}%)` : 'unset';
        controlsEl.innerHTML =
          `<button type="button" class="mini${state.sizeTarget === 'min' ? '' : ' secondary'} rc-sz-min">Draw Min Box</button>` +
          `<button type="button" class="mini${state.sizeTarget === 'max' ? '' : ' secondary'} rc-sz-max">Draw Max Box</button>` +
          `<span class="rc-badge">Min: ${escHtml(fmtBox(state.minBox))}</span>` +
          `<span class="rc-badge warn">Max: ${escHtml(fmtBox(state.maxBox))}</span>` +
          `<span class="hint" style="margin:0">Saved in camera analytics_config.size_filter.</span>`;
        controlsEl.querySelector('.rc-sz-min').addEventListener('click', () => { state.sizeTarget = 'min'; renderControls(); });
        controlsEl.querySelector('.rc-sz-max').addEventListener('click', () => { state.sizeTarget = 'max'; renderControls(); });
      }
      saveBtn.textContent =
        state.mode === 'masks' ? 'Save mask' :
        state.mode === 'zones' ? 'Save zone' :
        state.mode === 'tripwire' ? 'Save tripwire' :
        state.mode === 'motion' ? 'Save motion grid' : 'Save size filters';
    }

    function renderList() {
      if (state.mode === 'masks') {
        if (!state.masks.length) {
          listEl.innerHTML = '<div class="hint">No privacy masks saved.</div>';
          return;
        }
        listEl.innerHTML = state.masks.map((m) => (
          `<div class="rc-item">` +
            `<span><strong>${escHtml(m.name || 'Mask #' + m.id)}</strong> ` +
            `<span class="mono">(${Number(m.x).toFixed(2)}, ${Number(m.y).toFixed(2)}, ${Number(m.w).toFixed(2)}×${Number(m.h).toFixed(2)})</span> ` +
            `${m.dynamic ? '<span class="rc-badge warn">dynamic</span> ' : ''}` +
            `${m.blur ? '<span class="rc-badge">blur</span>' : ''}</span>` +
            `<button type="button" class="danger mini rc-del-mask" data-id="${m.id}">Delete</button>` +
          `</div>`
        )).join('');
        listEl.querySelectorAll('.rc-del-mask').forEach((btn) => {
          btn.addEventListener('click', async () => {
            try {
              await callApi(`/api/masks/${btn.dataset.id}`, { method: 'DELETE' });
              state.masks = state.masks.filter((m) => String(m.id) !== btn.dataset.id);
              renderList(); draw();
              notifyStatus(statusEl, 'Mask deleted', 'ok');
            } catch (e) { notifyStatus(statusEl, e.message, 'err'); }
          });
        });
      } else if (state.mode === 'zones' || state.mode === 'tripwire') {
        const subset = state.zones.filter((z) => state.mode === 'tripwire' ? z.kind === 'line' : z.kind !== 'line');
        if (!subset.length) {
          listEl.innerHTML = `<div class="hint">No ${state.mode === 'tripwire' ? 'tripwires' : 'analytics zones'} saved.</div>`;
          return;
        }
        listEl.innerHTML = subset.map((z) => {
          const p = z.params || {};
          const meta = z.kind === 'line'
            ? escHtml(String(p.direction || 'both').replace(/_/g, ' '))
            : (Array.isArray(p.points) ? `${p.points.length} pts` : 'rect') + (Array.isArray(p.classes) && p.classes.length ? ' · ' + escHtml(p.classes.join(',')) : '');
          return (
            `<div class="rc-item">` +
              `<span><strong>${escHtml(z.name || z.kind + ' #' + z.id)}</strong> ` +
              `<span class="rc-badge">${escHtml(z.kind)}</span> ` +
              `<span class="mono">${meta}</span></span>` +
              `<button type="button" class="danger mini rc-del-zone" data-id="${z.id}">Delete</button>` +
            `</div>`
          );
        }).join('');
        listEl.querySelectorAll('.rc-del-zone').forEach((btn) => {
          btn.addEventListener('click', async () => {
            try {
              await callApi(`/api/analytics-zones/${btn.dataset.id}`, { method: 'DELETE' });
              state.zones = state.zones.filter((z) => String(z.id) !== btn.dataset.id);
              renderList(); draw();
              notifyStatus(statusEl, 'Zone deleted', 'ok');
            } catch (e) { notifyStatus(statusEl, e.message, 'err'); }
          });
        });
      } else {
        listEl.innerHTML = '';
      }
    }

    function drawArrow(ctx, x1, y1, x2, y2, dir, color) {
      ctx.strokeStyle = color;
      ctx.fillStyle = color;
      ctx.lineWidth = 2.5;
      ctx.beginPath(); ctx.moveTo(x1, y1); ctx.lineTo(x2, y2); ctx.stroke();
      for (const [px, py, lbl] of [[x1, y1, 'A'], [x2, y2, 'B']]) {
        ctx.beginPath(); ctx.arc(px, py, 5, 0, Math.PI * 2); ctx.fill();
        ctx.fillStyle = '#0f172a';
        ctx.font = 'bold 10px sans-serif';
        ctx.fillText(lbl, px + 8, py - 6);
        ctx.fillStyle = color;
      }
      const mx = (x1 + x2) / 2;
      const my = (y1 + y2) / 2;
      const dx = x2 - x1;
      const dy = y2 - y1;
      const len = Math.hypot(dx, dy) || 1;
      const nx = -dy / len;
      const ny = dx / len;
      const drawHead = (sign) => {
        const tx = mx + nx * sign * 24;
        const ty = my + ny * sign * 24;
        ctx.beginPath(); ctx.moveTo(mx, my); ctx.lineTo(tx, ty); ctx.stroke();
        const ang = Math.atan2(ty - my, tx - mx);
        ctx.beginPath();
        ctx.moveTo(tx, ty);
        ctx.lineTo(tx - 8 * Math.cos(ang - 0.5), ty - 8 * Math.sin(ang - 0.5));
        ctx.lineTo(tx - 8 * Math.cos(ang + 0.5), ty - 8 * Math.sin(ang + 0.5));
        ctx.closePath();
        ctx.fill();
      };
      if (dir === 'a_to_b' || dir === 'both') drawHead(1);
      if (dir === 'b_to_a' || dir === 'both') drawHead(-1);
    }

    function draw() {
      if (state.destroyed) return;
      const { ctx, w, h } = resizeCanvasDpr(canvas, wrap);
      if (state.snapshotImg) {
        ctx.drawImage(state.snapshotImg, 0, 0, w, h);
      } else {
        drawCalibrationBg(ctx, w, h, state.snapshotNote);
      }

      // saved privacy masks
      for (const m of state.masks) {
        ctx.fillStyle = m.blur ? 'rgba(15, 23, 42, 0.58)' : 'rgba(15, 23, 42, 0.82)';
        ctx.strokeStyle = state.mode === 'masks' ? '#f59e0b' : 'rgba(245, 158, 11, 0.65)';
        ctx.lineWidth = state.mode === 'masks' ? 2 : 1;
        ctx.fillRect(m.x * w, m.y * h, m.w * w, m.h * h);
        ctx.strokeRect(m.x * w, m.y * h, m.w * w, m.h * h);
        ctx.fillStyle = '#fef3c7';
        ctx.font = '11px Consolas, ui-monospace, monospace';
        ctx.fillText(m.name || 'MASK', m.x * w + 4, m.y * h + 13);
      }

      // saved analytics zones & tripwires
      for (const z of state.zones) {
        if (z.kind === 'line') {
          const p = z.params || {};
          const s = Array.isArray(p.start) ? p.start : [z.x, z.y];
          const e = Array.isArray(p.end) ? p.end : [z.x + z.w, z.y + z.h];
          drawArrow(ctx, s[0] * w, s[1] * h, e[0] * w, e[1] * h, p.direction || 'both', '#fb7185');
        } else {
          const pts = z.params && Array.isArray(z.params.points) ? z.params.points : null;
          ctx.fillStyle = state.mode === 'zones' ? 'rgba(20, 184, 166, 0.24)' : 'rgba(20, 184, 166, 0.12)';
          ctx.strokeStyle = state.mode === 'zones' ? '#2dd4bf' : 'rgba(45, 212, 191, 0.6)';
          ctx.lineWidth = state.mode === 'zones' ? 2 : 1;
          ctx.beginPath();
          if (pts && pts.length >= 3) {
            ctx.moveTo(pts[0][0] * w, pts[0][1] * h);
            for (let i = 1; i < pts.length; i++) ctx.lineTo(pts[i][0] * w, pts[i][1] * h);
            ctx.closePath();
          } else {
            ctx.rect(z.x * w, z.y * h, z.w * w, z.h * h);
          }
          ctx.fill(); ctx.stroke();
          ctx.fillStyle = '#ccfbf1';
          ctx.font = '11px Consolas, ui-monospace, monospace';
          ctx.fillText(z.name || z.kind, z.x * w + 5, z.y * h + 14);
        }
      }

      // active mode overlays
      if (state.mode === 'masks' && state.draftRect && state.draftRect.w > 0 && state.draftRect.h > 0) {
        ctx.fillStyle = 'rgba(245, 158, 11, 0.28)';
        ctx.strokeStyle = '#fbbf24';
        ctx.setLineDash([5, 4]);
        ctx.lineWidth = 2;
        ctx.fillRect(state.draftRect.x * w, state.draftRect.y * h, state.draftRect.w * w, state.draftRect.h * h);
        ctx.strokeRect(state.draftRect.x * w, state.draftRect.y * h, state.draftRect.w * w, state.draftRect.h * h);
        ctx.setLineDash([]);
      }

      if (state.mode === 'zones' && state.polyPts.length) {
        ctx.fillStyle = 'rgba(56, 189, 248, 0.22)';
        ctx.strokeStyle = '#38bdf8';
        ctx.lineWidth = 2;
        ctx.beginPath();
        ctx.moveTo(state.polyPts[0][0] * w, state.polyPts[0][1] * h);
        for (let i = 1; i < state.polyPts.length; i++) ctx.lineTo(state.polyPts[i][0] * w, state.polyPts[i][1] * h);
        if (state.polyPts.length >= 3) ctx.closePath();
        ctx.fill(); ctx.stroke();
        for (const p of state.polyPts) {
          ctx.fillStyle = '#e0f2fe';
          ctx.beginPath(); ctx.arc(p[0] * w, p[1] * h, 4.5, 0, Math.PI * 2); ctx.fill();
        }
      }

      if (state.mode === 'tripwire' && state.tripPts.length) {
        if (state.tripPts.length === 1) {
          ctx.fillStyle = '#fb7185';
          ctx.beginPath(); ctx.arc(state.tripPts[0][0] * w, state.tripPts[0][1] * h, 5, 0, Math.PI * 2); ctx.fill();
        } else {
          drawArrow(
            ctx,
            state.tripPts[0][0] * w, state.tripPts[0][1] * h,
            state.tripPts[1][0] * w, state.tripPts[1][1] * h,
            tripForm.direction, '#fb7185'
          );
        }
      }

      if (state.mode === 'motion') {
        const cw = w / MOTION_COLS;
        const ch = h / MOTION_ROWS;
        for (let r = 0; r < MOTION_ROWS; r++) {
          for (let c = 0; c < MOTION_COLS; c++) {
            const active = state.motionGrid[r * MOTION_COLS + c] === '1';
            ctx.fillStyle = active ? 'rgba(20, 184, 166, 0.30)' : 'rgba(15, 23, 42, 0.35)';
            ctx.fillRect(c * cw, r * ch, cw, ch);
            ctx.strokeStyle = active ? 'rgba(45, 212, 191, 0.55)' : 'rgba(148, 163, 184, 0.25)';
            ctx.lineWidth = 1;
            ctx.strokeRect(c * cw, r * ch, cw, ch);
          }
        }
      }

      if (state.mode === 'sizes') {
        const drawBox = (b, color, label) => {
          if (!b) return;
          ctx.strokeStyle = color;
          ctx.lineWidth = 2.5;
          ctx.strokeRect(b[0] * w, b[1] * h, b[2] * w, b[3] * h);
          ctx.fillStyle = color;
          ctx.font = 'bold 11px Consolas, ui-monospace, monospace';
          ctx.fillText(label, b[0] * w + 4, Math.max(12, b[1] * h - 4));
        };
        drawBox(state.minBox, '#38bdf8', 'MIN');
        drawBox(state.maxBox, '#f59e0b', 'MAX');
        if (state.draftRect && state.draftRect.w > 0 && state.draftRect.h > 0) {
          drawBox(
            [state.draftRect.x, state.draftRect.y, state.draftRect.w, state.draftRect.h],
            state.sizeTarget === 'min' ? '#7dd3fc' : '#fcd34d',
            state.sizeTarget.toUpperCase() + ' (draft)'
          );
        }
      }
    }

    async function loadSnapshot() {
      state.snapshotNote = 'Loading snapshot...';
      draw();
      try {
        const blob = await fetchBlob(`/api/cameras/${encodeURIComponent(cameraId)}/snapshot`);
        const url = URL.createObjectURL(blob);
        const img = new Image();
        img.onload = () => {
          if (state.destroyed) { URL.revokeObjectURL(url); return; }
          if (state.snapshotUrl) URL.revokeObjectURL(state.snapshotUrl);
          state.snapshotUrl = url;
          state.snapshotImg = img;
          draw();
        };
        img.onerror = () => {
          URL.revokeObjectURL(url);
          state.snapshotImg = null;
          state.snapshotNote = 'Snapshot unavailable — calibration grid active';
          draw();
        };
        img.src = url;
      } catch (e) {
        state.snapshotImg = null;
        state.snapshotNote = 'Snapshot offline — calibration grid active';
        draw();
      }
    }

    async function loadData() {
      try {
        const [camRes, maskRes, zoneRes] = await Promise.all([
          callApi(`/api/cameras/${encodeURIComponent(cameraId)}`),
          callApi(`/api/cameras/${encodeURIComponent(cameraId)}/masks`),
          callApi(`/api/cameras/${encodeURIComponent(cameraId)}/analytics-zones`),
        ]);
        state.cam = await camRes.json();
        state.masks = await maskRes.json();
        state.zones = await zoneRes.json();
        const ac = (state.cam && state.cam.analytics_config && typeof state.cam.analytics_config === 'object')
          ? state.cam.analytics_config : {};
        if (ac.motion_grid && typeof ac.motion_grid.cells === 'string' && ac.motion_grid.cells.length === MOTION_CELLS) {
          state.motionGrid = ac.motion_grid.cells.split('').map((c) => (c === '0' ? '0' : '1'));
        }
        if (ac.size_filter && Array.isArray(ac.size_filter.min) && ac.size_filter.min.length === 4) {
          state.minBox = ac.size_filter.min.map(clamp01);
        }
        if (ac.size_filter && Array.isArray(ac.size_filter.max) && ac.size_filter.max.length === 4) {
          state.maxBox = ac.size_filter.max.map(clamp01);
        }
        renderControls();
        renderList();
        draw();
      } catch (e) {
        notifyStatus(statusEl, e.message, 'err');
      }
    }

    function paintMotionCell(pt, paintVal) {
      const col = Math.min(MOTION_COLS - 1, Math.floor(pt.x * MOTION_COLS));
      const row = Math.min(MOTION_ROWS - 1, Math.floor(pt.y * MOTION_ROWS));
      const idx = row * MOTION_COLS + col;
      if (state.motionGrid[idx] !== paintVal) {
        state.motionGrid[idx] = paintVal;
        renderControls();
        draw();
      }
    }

    canvas.addEventListener('pointerdown', (ev) => {
      const pt = pointerNorm(ev, canvas);
      readoutEl.textContent = `x=${pt.x.toFixed(3)} y=${pt.y.toFixed(3)}`;
      if (state.mode === 'masks' || state.mode === 'sizes') {
        state.dragStart = pt;
        state.draftRect = { x: pt.x, y: pt.y, w: 0, h: 0 };
        canvas.setPointerCapture(ev.pointerId);
      } else if (state.mode === 'zones') {
        if (state.polyPts.length >= 12) {
          notifyStatus(statusEl, 'Maximum 12 polygon vertices', 'err');
          return;
        }
        state.polyPts.push([r4(pt.x), r4(pt.y)]);
        draw();
      } else if (state.mode === 'tripwire') {
        if (state.tripPts.length >= 2) state.tripPts = [];
        state.tripPts.push([r4(pt.x), r4(pt.y)]);
        draw();
      } else if (state.mode === 'motion') {
        const col = Math.min(MOTION_COLS - 1, Math.floor(pt.x * MOTION_COLS));
        const row = Math.min(MOTION_ROWS - 1, Math.floor(pt.y * MOTION_ROWS));
        const idx = row * MOTION_COLS + col;
        state.motionSnapshot = state.motionGrid.slice();
        state.motionPaint = state.motionGrid[idx] === '1' ? '0' : '1';
        paintMotionCell(pt, state.motionPaint);
        canvas.setPointerCapture(ev.pointerId);
      }
    });

    canvas.addEventListener('pointermove', (ev) => {
      const pt = pointerNorm(ev, canvas);
      if (state.dragStart && (state.mode === 'masks' || state.mode === 'sizes')) {
        state.draftRect = normRectDrag(state.dragStart, pt);
        readoutEl.textContent = `x=${state.draftRect.x.toFixed(3)} y=${state.draftRect.y.toFixed(3)} w=${state.draftRect.w.toFixed(3)} h=${state.draftRect.h.toFixed(3)}`;
        draw();
      } else if (state.mode === 'motion' && state.motionPaint !== null) {
        paintMotionCell(pt, state.motionPaint);
        readoutEl.textContent = `x=${pt.x.toFixed(3)} y=${pt.y.toFixed(3)}`;
      } else {
        readoutEl.textContent = `x=${pt.x.toFixed(3)} y=${pt.y.toFixed(3)}`;
      }
    });

    const endPointer = () => {
      if (state.dragStart && state.mode === 'sizes' && state.draftRect && state.draftRect.w >= 0.01 && state.draftRect.h >= 0.01) {
        const box = [state.draftRect.x, state.draftRect.y, state.draftRect.w, state.draftRect.h];
        if (state.sizeTarget === 'min') state.minBox = box;
        else state.maxBox = box;
        state.draftRect = null;
        renderControls();
      }
      state.dragStart = null;
      state.motionPaint = null;
      draw();
    };
    canvas.addEventListener('pointerup', endPointer);
    canvas.addEventListener('pointercancel', endPointer);

    root.querySelectorAll('.rc-tab').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.mode = btn.dataset.mode;
        root.querySelectorAll('.rc-tab').forEach((b) => b.classList.toggle('active', b === btn));
        state.draftRect = null;
        state.dragStart = null;
        notifyStatus(statusEl, '');
        renderControls();
        renderList();
        draw();
      });
    });

    undoBtn.addEventListener('click', () => {
      if (state.mode === 'zones') state.polyPts.pop();
      else if (state.mode === 'tripwire') state.tripPts.pop();
      else if (state.mode === 'masks') state.draftRect = null;
      else if (state.mode === 'motion' && state.motionSnapshot) {
        state.motionGrid = state.motionSnapshot;
        state.motionSnapshot = null;
        renderControls();
      } else if (state.mode === 'sizes') {
        if (state.sizeTarget === 'min') state.minBox = null;
        else state.maxBox = null;
        renderControls();
      }
      draw();
    });

    clearBtn.addEventListener('click', () => {
      if (state.mode === 'zones') state.polyPts = [];
      else if (state.mode === 'tripwire') state.tripPts = [];
      else if (state.mode === 'masks') state.draftRect = null;
      else if (state.mode === 'motion') {
        state.motionSnapshot = state.motionGrid.slice();
        state.motionGrid.fill('0');
        renderControls();
      } else if (state.mode === 'sizes') {
        state.minBox = null; state.maxBox = null; renderControls();
      }
      draw();
    });

    root.querySelector('.rc-reload-snap').addEventListener('click', loadSnapshot);

    saveBtn.addEventListener('click', async () => {
      try {
        if (state.mode === 'masks') {
          if (!state.draftRect || state.draftRect.w < 0.005 || state.draftRect.h < 0.005) {
            throw new Error('Drag a privacy mask rectangle on the canvas first');
          }
          const res = await callApi(`/api/cameras/${encodeURIComponent(cameraId)}/masks`, {
            method: 'POST',
            body: JSON.stringify({
              name: maskForm.name.trim(),
              x: state.draftRect.x,
              y: state.draftRect.y,
              w: state.draftRect.w,
              h: state.draftRect.h,
              dynamic: !!maskForm.dynamic,
              blur: !!maskForm.blur,
            }),
          });
          state.masks.push(await res.json());
          state.draftRect = null;
          maskForm.name = '';
          renderControls(); renderList(); draw();
          notifyStatus(statusEl, 'Privacy mask saved', 'ok');
        } else if (state.mode === 'zones') {
          if (state.polyPts.length < 3) throw new Error('Place at least 3 polygon vertices');
          const rect = normRectFromPoints(state.polyPts);
          const params = { points: state.polyPts };
          if (zoneForm.classes.length) params.classes = zoneForm.classes;
          if (zoneForm.kind === 'crowd') params.threshold = Math.min(1000, Math.max(1, Number(zoneForm.threshold) || 3));
          const res = await callApi(`/api/cameras/${encodeURIComponent(cameraId)}/analytics-zones`, {
            method: 'POST',
            body: JSON.stringify({
              name: zoneForm.name.trim(),
              kind: zoneForm.kind,
              x: rect.x, y: rect.y, w: rect.w, h: rect.h,
              params,
            }),
          });
          state.zones.push(await res.json());
          state.polyPts = [];
          zoneForm.name = '';
          renderControls(); renderList(); draw();
          notifyStatus(statusEl, 'Analytics zone saved', 'ok');
        } else if (state.mode === 'tripwire') {
          if (state.tripPts.length < 2) throw new Error('Click start point A and end point B');
          const rect = normRectFromPoints(state.tripPts);
          const res = await callApi(`/api/cameras/${encodeURIComponent(cameraId)}/analytics-zones`, {
            method: 'POST',
            body: JSON.stringify({
              name: tripForm.name.trim(),
              kind: 'line',
              x: rect.x, y: rect.y, w: rect.w, h: rect.h,
              params: { start: state.tripPts[0], end: state.tripPts[1], direction: tripForm.direction },
            }),
          });
          state.zones.push(await res.json());
          state.tripPts = [];
          tripForm.name = '';
          renderControls(); renderList(); draw();
          notifyStatus(statusEl, 'Tripwire saved', 'ok');
        } else {
          const baseCfg = (state.cam && state.cam.analytics_config && typeof state.cam.analytics_config === 'object')
            ? Object.assign({}, state.cam.analytics_config) : {};
          if (state.mode === 'motion') {
            baseCfg.motion_grid = { cols: MOTION_COLS, rows: MOTION_ROWS, cells: state.motionGrid.join('') };
          } else {
            baseCfg.size_filter = { min: state.minBox, max: state.maxBox };
          }
          const res = await callApi(`/api/cameras/${encodeURIComponent(cameraId)}`, {
            method: 'PUT',
            body: JSON.stringify({ analytics_config: baseCfg }),
          });
          state.cam = await res.json();
          notifyStatus(statusEl, state.mode === 'motion' ? 'Motion grid saved' : 'Object size filters saved', 'ok');
        }
      } catch (e) {
        notifyStatus(statusEl, e.message, 'err');
      }
    });

    const ro = typeof ResizeObserver === 'function' ? new ResizeObserver(draw) : null;
    if (ro) ro.observe(wrap);

    renderControls();
    renderList();
    loadSnapshot();
    loadData();

    return {
      reload: loadData,
      destroy() {
        state.destroyed = true;
        if (ro) ro.disconnect();
        if (state.snapshotUrl) URL.revokeObjectURL(state.snapshotUrl);
      },
    };
  }

  // ---- 2. Interactive Floor-Plan Map Editor ----

  function mountFloorPlanEditor(containerEl, opts = {}) {
    ensureStyles();
    if (!containerEl) return null;

    const fovStore = readJsonLS(LS_MAP_FOV, {});
    const state = {
      sites: [],
      floors: [],
      markers: [],
      siteId: opts.siteId ? String(opts.siteId) : '',
      floorId: opts.floorId ? String(opts.floorId) : '',
      floorImg: null,
      floorImgUrl: '',
      zoom: 1,
      panX: 0,
      panY: 0,
      selectedId: null,
      placing: false,
      draggingId: null,
      rotatingId: null,
      panStart: null,
      dirtyMove: false,
      popupSnapUrl: '',
      destroyed: false,
    };

    const fovKey = (m) => `${state.floorId}:${m.camera_id || m.label || m.id}`;
    const getFov = (m) => {
      const f = fovStore[fovKey(m)];
      return {
        heading: f && Number.isFinite(f.heading) ? f.heading : 0,
        fov: f && Number.isFinite(f.fov) ? f.fov : 70,
        range: f && Number.isFinite(f.range) ? f.range : 0.16,
      };
    };
    const saveFov = (m, val) => {
      fovStore[fovKey(m)] = val;
      writeJsonLS(LS_MAP_FOV, fovStore);
    };

    containerEl.innerHTML =
      `<div class="rc-fp">` +
        `<div class="rc-bar">` +
          `<label>Site <select class="rc-fp-site"></select></label>` +
          `<label>Floor <select class="rc-fp-floor"></select></label>` +
          `<label>Camera <select class="rc-fp-cam"></select></label>` +
          `<button type="button" class="secondary mini rc-fp-place">Place pin</button>` +
          `<button type="button" class="secondary mini rc-fp-reset">Reset view</button>` +
          `<span class="rc-readout rc-fp-zoom">1.0×</span>` +
        `</div>` +
        `<div class="rc-stage-wrap fp-wrap"><canvas></canvas><div class="rc-fp-popup hidden"></div></div>` +
        `<div class="rc-bar rc-fp-fov-bar">` +
          `<span class="hint" style="margin:0">Select a pin to adjust heading/FOV (stored locally; pin x/y saves to server).</span>` +
          `<span class="status rc-fp-status" style="margin-left:auto"></span>` +
        `</div>` +
      `</div>`;

    const root = containerEl.querySelector('.rc-fp');
    const wrap = root.querySelector('.rc-stage-wrap');
    const canvas = root.querySelector('canvas');
    const popupEl = root.querySelector('.rc-fp-popup');
    const siteSel = root.querySelector('.rc-fp-site');
    const floorSel = root.querySelector('.rc-fp-floor');
    const camSel = root.querySelector('.rc-fp-cam');
    const placeBtn = root.querySelector('.rc-fp-place');
    const resetBtn = root.querySelector('.rc-fp-reset');
    const zoomEl = root.querySelector('.rc-fp-zoom');
    const fovBar = root.querySelector('.rc-fp-fov-bar');
    const getStatusEl = () => fovBar.querySelector('.rc-fp-status');
    const setFpStatus = (msg, cls) => notifyStatus(getStatusEl(), msg, cls);

    function populateCams() {
      const list = typeof camerasCache !== 'undefined' && Array.isArray(camerasCache) ? camerasCache : [];
      camSel.innerHTML = '<option value="">Label only</option>' +
        list.map((c) => `<option value="${escHtml(c.id)}">${escHtml(c.name)}</option>`).join('');
    }

    function worldRect(w, h) {
      const pad = 24;
      let bw = w - pad * 2;
      let bh = h - pad * 2;
      const ratio = state.floorImg && state.floorImg.naturalWidth
        ? state.floorImg.naturalWidth / Math.max(1, state.floorImg.naturalHeight)
        : 16 / 10;
      if (bw / Math.max(1, bh) > ratio) bw = bh * ratio;
      else bh = bw / ratio;
      const ox = (w - bw) / 2;
      const oy = (h - bh) / 2;
      return { ox, oy, bw, bh };
    }

    function screenToNorm(sx, sy, w, h) {
      const { ox, oy, bw, bh } = worldRect(w, h);
      const wx = (sx - w / 2 - state.panX) / state.zoom + w / 2;
      const wy = (sy - h / 2 - state.panY) / state.zoom + h / 2;
      return { x: (wx - ox) / Math.max(1, bw), y: (wy - oy) / Math.max(1, bh) };
    }

    function normToScreen(nx, ny, w, h) {
      const { ox, oy, bw, bh } = worldRect(w, h);
      const wx = ox + nx * bw;
      const wy = oy + ny * bh;
      return {
        x: (wx - w / 2) * state.zoom + w / 2 + state.panX,
        y: (wy - h / 2) * state.zoom + h / 2 + state.panY,
      };
    }

    function handleTip(m, w, h) {
      const p = normToScreen(m.x, m.y, w, h);
      const { bw, bh } = worldRect(w, h);
      const f = getFov(m);
      const rad = (f.heading - 90) * Math.PI / 180;
      const rPx = f.range * Math.min(bw, bh) * state.zoom;
      return { x: p.x + Math.cos(rad) * rPx, y: p.y + Math.sin(rad) * rPx };
    }

    function draw() {
      if (state.destroyed) return;
      const { ctx, w, h } = resizeCanvasDpr(canvas, wrap);
      ctx.fillStyle = '#0e141b';
      ctx.fillRect(0, 0, w, h);

      ctx.save();
      ctx.translate(w / 2 + state.panX, h / 2 + state.panY);
      ctx.scale(state.zoom, state.zoom);
      ctx.translate(-w / 2, -h / 2);

      const { ox, oy, bw, bh } = worldRect(w, h);
      if (state.floorImg) {
        ctx.drawImage(state.floorImg, ox, oy, bw, bh);
      } else {
        ctx.fillStyle = '#131b24';
        ctx.fillRect(ox, oy, bw, bh);
        ctx.fillStyle = 'rgba(148, 163, 184, 0.28)';
        for (let gx = 0; gx <= 20; gx++) {
          for (let gy = 0; gy <= 12; gy++) {
            ctx.beginPath();
            ctx.arc(ox + (gx / 20) * bw, oy + (gy / 12) * bh, 1.3 / state.zoom, 0, Math.PI * 2);
            ctx.fill();
          }
        }
      }
      ctx.strokeStyle = 'rgba(148, 163, 184, 0.35)';
      ctx.lineWidth = 1 / state.zoom;
      ctx.strokeRect(ox, oy, bw, bh);

      // FOV wedges + pins
      for (const m of state.markers) {
        const px = ox + m.x * bw;
        const py = oy + m.y * bh;
        const isSel = String(m.id) === String(state.selectedId);
        const f = getFov(m);
        const rPx = f.range * Math.min(bw, bh);
        const startA = (f.heading - 90 - f.fov / 2) * Math.PI / 180;
        const endA = (f.heading - 90 + f.fov / 2) * Math.PI / 180;
        ctx.beginPath();
        ctx.moveTo(px, py);
        ctx.arc(px, py, rPx, startA, endA);
        ctx.closePath();
        ctx.fillStyle = isSel ? 'rgba(20, 184, 166, 0.28)' : 'rgba(56, 189, 248, 0.16)';
        ctx.fill();
        ctx.strokeStyle = isSel ? '#2dd4bf' : 'rgba(56, 189, 248, 0.55)';
        ctx.lineWidth = (isSel ? 1.8 : 1) / state.zoom;
        ctx.stroke();

        if (isSel) {
          const midA = (f.heading - 90) * Math.PI / 180;
          const hx = px + Math.cos(midA) * rPx;
          const hy = py + Math.sin(midA) * rPx;
          ctx.beginPath();
          ctx.arc(hx, hy, 5.5 / state.zoom, 0, Math.PI * 2);
          ctx.fillStyle = '#f59e0b';
          ctx.fill();
          ctx.strokeStyle = '#ffffff';
          ctx.stroke();
        }

        ctx.beginPath();
        ctx.arc(px, py, 8 / state.zoom, 0, Math.PI * 2);
        ctx.fillStyle = isSel ? '#0f766e' : '#0369a1';
        ctx.fill();
        ctx.strokeStyle = '#ffffff';
        ctx.lineWidth = 2 / state.zoom;
        ctx.stroke();

        const label = m.label || (m.camera_id ? getCamName(m.camera_id) : `#${m.id}`);
        ctx.font = `${11 / state.zoom}px Segoe UI, sans-serif`;
        ctx.fillStyle = '#e2e8f0';
        ctx.fillText(label, px + 11 / state.zoom, py + 4 / state.zoom);
      }

      ctx.restore();
      zoomEl.textContent = `${state.zoom.toFixed(2)}×`;
    }

    function renderFovBar() {
      const m = state.markers.find((x) => String(x.id) === String(state.selectedId));
      const prevEl = getStatusEl();
      const prevMsg = prevEl ? prevEl.textContent : '';
      const prevCls = prevEl ? prevEl.className : 'status rc-fp-status';
      if (!m) {
        fovBar.innerHTML =
          `<span class="hint" style="margin:0">Select a pin to adjust heading/FOV (stored locally; pin x/y saves to server).</span>` +
          `<span class="${escHtml(prevCls)}" style="margin-left:auto">${escHtml(prevMsg)}</span>`;
        return;
      }
      const f = getFov(m);
      fovBar.innerHTML =
        `<label>Heading <input type="range" class="rc-fov-h" min="0" max="359" value="${Math.round(f.heading)}"><span class="mono rc-fov-hv">${Math.round(f.heading)}°</span></label>` +
        `<label>FOV <input type="range" class="rc-fov-a" min="15" max="175" value="${Math.round(f.fov)}"><span class="mono rc-fov-av">${Math.round(f.fov)}°</span></label>` +
        `<label>Range <input type="range" class="rc-fov-r" min="5" max="45" value="${Math.round(f.range * 100)}"><span class="mono rc-fov-rv">${Math.round(f.range * 100)}%</span></label>` +
        `<button type="button" class="danger mini rc-fp-del">Delete pin</button>` +
        `<span class="status rc-fp-status" style="margin-left:auto"></span>`;
      const st = fovBar.querySelector('.rc-fp-status');
      const update = () => {
        const next = {
          heading: Number(fovBar.querySelector('.rc-fov-h').value),
          fov: Number(fovBar.querySelector('.rc-fov-a').value),
          range: Number(fovBar.querySelector('.rc-fov-r').value) / 100,
        };
        fovBar.querySelector('.rc-fov-hv').textContent = `${next.heading}°`;
        fovBar.querySelector('.rc-fov-av').textContent = `${next.fov}°`;
        fovBar.querySelector('.rc-fov-rv').textContent = `${Math.round(next.range * 100)}%`;
        saveFov(m, next);
        draw();
      };
      fovBar.querySelector('.rc-fov-h').addEventListener('input', update);
      fovBar.querySelector('.rc-fov-a').addEventListener('input', update);
      fovBar.querySelector('.rc-fov-r').addEventListener('input', update);
      fovBar.querySelector('.rc-fp-del').addEventListener('click', async () => {
        try {
          await callApi(`/api/map-markers/${m.id}`, { method: 'DELETE' });
          state.markers = state.markers.filter((x) => x.id !== m.id);
          state.selectedId = null;
          hidePopup();
          renderFovBar();
          draw();
          setFpStatus('Pin deleted', 'ok');
        } catch (e) { setFpStatus(e.message, 'err'); }
      });
    }

    function hidePopup() {
      popupEl.classList.add('hidden');
      if (state.popupSnapUrl) { URL.revokeObjectURL(state.popupSnapUrl); state.popupSnapUrl = ''; }
    }

    async function showPopup(m, sx, sy) {
      const label = m.label || (m.camera_id ? getCamName(m.camera_id) : `Pin #${m.id}`);
      const left = Math.min(Math.max(8, sx + 14), Math.max(8, wrap.clientWidth - 260));
      const top = Math.min(Math.max(8, sy - 20), Math.max(8, wrap.clientHeight - 220));
      popupEl.style.left = left + 'px';
      popupEl.style.top = top + 'px';
      popupEl.innerHTML =
        `<div class="rc-fp-pop-head">` +
          `<strong>${escHtml(label)}</strong>` +
          `<button type="button" class="rc-fp-pop-close" title="Close preview" aria-label="Close preview">` +
            `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M18 6L6 18M6 6l12 12"/></svg>` +
          `</button>` +
        `</div>` +
        (m.camera_id ? `<img alt="${escHtml(label)} snapshot">` : '<div class="hint" style="margin:0">Unlinked marker</div>') +
        `<div class="rc-fp-grid">` +
          `<span class="mono">x=${m.x.toFixed(3)} y=${m.y.toFixed(3)}</span>` +
          (m.camera_id ? `<button type="button" class="mini rc-fp-live">Open Live</button>` : '') +
        `</div>`;
      popupEl.classList.remove('hidden');
      popupEl.querySelector('.rc-fp-pop-close').addEventListener('click', hidePopup);
      const liveBtn = popupEl.querySelector('.rc-fp-live');
      if (liveBtn) {
        liveBtn.addEventListener('click', () => {
          if (typeof opts.onOpenLive === 'function') opts.onOpenLive(m.camera_id);
          else {
            if (typeof selectCamera === 'function') selectCamera(m.camera_id);
            if (typeof switchTab === 'function') switchTab('live');
          }
        });
      }
      if (m.camera_id) {
        const img = popupEl.querySelector('img');
        try {
          const blob = await fetchBlob(`/api/cameras/${encodeURIComponent(m.camera_id)}/snapshot`);
          if (state.destroyed || state.selectedId !== m.id) return;
          if (state.popupSnapUrl) URL.revokeObjectURL(state.popupSnapUrl);
          state.popupSnapUrl = URL.createObjectURL(blob);
          img.src = state.popupSnapUrl;
        } catch (_) {
          img.alt = 'Snapshot offline';
        }
      }
    }

    async function persistMarkerMove(m) {
      // Backend has no PUT /api/map-markers/{id}: create first so failure never loses the pin.
      try {
        const res = await callApi(`/api/map-floors/${state.floorId}/markers`, {
          method: 'POST',
          body: JSON.stringify({
            camera_id: m.camera_id || null,
            label: m.label || '',
            x: r4(m.x),
            y: r4(m.y),
          }),
        });
        const created = await res.json();
        const oldId = m.id;
        m.id = created.id;
        m.x = created.x;
        m.y = created.y;
        state.selectedId = created.id;
        await callApi(`/api/map-markers/${oldId}`, { method: 'DELETE' });
        notifyStatus(getStatusEl(), `Saved (${m.x.toFixed(3)}, ${m.y.toFixed(3)})`, 'ok');
      } catch (e) {
        setFpStatus(e.message, 'err');
        await loadMarkers();
      }
    }

    let floorImgSeq = 0;
    async function loadFloorImage(floor) {
      const seq = ++floorImgSeq;
      if (state.floorImgUrl) { URL.revokeObjectURL(state.floorImgUrl); state.floorImgUrl = ''; }
      state.floorImg = null;
      const src = floor ? safeUrl(floor.image_url) : '';
      if (!src) { draw(); return; }
      try {
        let finalSrc = src;
        if (src.startsWith('/api/')) {
          const blob = await fetchBlob(src);
          finalSrc = URL.createObjectURL(blob);
          if (state.destroyed || seq !== floorImgSeq) { URL.revokeObjectURL(finalSrc); return; }
          state.floorImgUrl = finalSrc;
        }
        if (state.destroyed || seq !== floorImgSeq) return;
        const img = new Image();
        img.onload = () => { if (!state.destroyed && seq === floorImgSeq) { state.floorImg = img; draw(); } };
        img.onerror = () => { if (!state.destroyed && seq === floorImgSeq) { state.floorImg = null; draw(); } };
        img.src = finalSrc;
      } catch (_) {
        if (seq === floorImgSeq) { state.floorImg = null; draw(); }
      }
    }

    async function loadMarkers() {
      hidePopup();
      state.selectedId = null;
      if (!state.floorId) { state.markers = []; renderFovBar(); draw(); return; }
      try {
        state.markers = await (await callApi(`/api/map-floors/${state.floorId}/markers`)).json();
      } catch (e) {
        state.markers = [];
        setFpStatus(e.message, 'err');
      }
      renderFovBar();
      draw();
    }

    async function loadFloors() {
      if (!state.siteId) {
        state.floors = [];
        floorSel.innerHTML = '<option value="">—</option>';
        state.floorId = '';
        await loadFloorImage(null);
        await loadMarkers();
        return;
      }
      try {
        state.floors = await (await callApi(`/api/map-sites/${state.siteId}/floors`)).json();
      } catch (e) {
        state.floors = [];
        setFpStatus(e.message, 'err');
      }
      floorSel.innerHTML = state.floors.map((f) => `<option value="${f.id}">${escHtml(f.name)} (L${f.level})</option>`).join('');
      if (!state.floors.some((f) => String(f.id) === state.floorId)) {
        state.floorId = state.floors[0] ? String(state.floors[0].id) : '';
      }
      floorSel.value = state.floorId;
      const fl = state.floors.find((f) => String(f.id) === state.floorId) || null;
      await loadFloorImage(fl);
      await loadMarkers();
    }

    async function loadSites() {
      populateCams();
      try {
        state.sites = await (await callApi('/api/map-sites')).json();
      } catch (e) {
        state.sites = [];
        setFpStatus(e.message, 'err');
      }
      siteSel.innerHTML = state.sites.map((s) => `<option value="${s.id}">${escHtml(s.name)}</option>`).join('');
      if (!state.sites.some((s) => String(s.id) === state.siteId)) {
        state.siteId = state.sites[0] ? String(state.sites[0].id) : '';
      }
      siteSel.value = state.siteId;
      await loadFloors();
    }

    siteSel.addEventListener('change', () => { state.siteId = siteSel.value; state.floorId = ''; loadFloors(); });
    floorSel.addEventListener('change', () => {
      state.floorId = floorSel.value;
      const fl = state.floors.find((f) => String(f.id) === state.floorId) || null;
      loadFloorImage(fl);
      loadMarkers();
    });
    placeBtn.addEventListener('click', () => {
      state.placing = !state.placing;
      placeBtn.classList.toggle('active', state.placing);
      canvas.classList.toggle('is-placing', state.placing);
      placeBtn.textContent = state.placing ? 'Click map…' : 'Place pin';
    });
    resetBtn.addEventListener('click', () => { state.zoom = 1; state.panX = 0; state.panY = 0; draw(); });

    canvas.addEventListener('wheel', (ev) => {
      ev.preventDefault();
      const factor = ev.deltaY < 0 ? 1.15 : 1 / 1.15;
      state.zoom = Math.min(4, Math.max(0.5, state.zoom * factor));
      draw();
    }, { passive: false });

    canvas.addEventListener('pointerdown', async (ev) => {
      const rect = canvas.getBoundingClientRect();
      const sx = ev.clientX - rect.left;
      const sy = ev.clientY - rect.top;
      const w = rect.width;
      const h = rect.height;

      if (state.placing && state.floorId) {
        const pt = screenToNorm(sx, sy, w, h);
        const camId = camSel.value || null;
        const label = camId ? getCamName(camId) : `Pin ${state.markers.length + 1}`;
        try {
          const res = await callApi(`/api/map-floors/${state.floorId}/markers`, {
            method: 'POST',
            body: JSON.stringify({ camera_id: camId, label, x: r4(pt.x), y: r4(pt.y) }),
          });
          const created = await res.json();
          state.markers.push(created);
          state.selectedId = created.id;
          state.placing = false;
          placeBtn.textContent = 'Place pin';
          canvas.classList.remove('is-placing');
          renderFovBar();
          draw();
        } catch (e) { setFpStatus(e.message, 'err'); }
        return;
      }

      // check FOV handle hit first on selected marker
      const sel = state.markers.find((m) => String(m.id) === String(state.selectedId));
      if (sel) {
        const ht = handleTip(sel, w, h);
        if (Math.hypot(sx - ht.x, sy - ht.y) <= 12) {
          state.rotatingId = sel.id;
          canvas.setPointerCapture(ev.pointerId);
          return;
        }
      }

      // check marker hit
      for (let i = state.markers.length - 1; i >= 0; i--) {
        const m = state.markers[i];
        const p = normToScreen(m.x, m.y, w, h);
        if (Math.hypot(sx - p.x, sy - p.y) <= 14) {
          state.selectedId = m.id;
          state.draggingId = m.id;
          state.dirtyMove = false;
          canvas.classList.add('is-dragging');
          canvas.setPointerCapture(ev.pointerId);
          renderFovBar();
          draw();
          return;
        }
      }

      state.panStart = { x: ev.clientX, y: ev.clientY, px: state.panX, py: state.panY };
      canvas.classList.add('is-panning');
      hidePopup();
      canvas.setPointerCapture(ev.pointerId);
    });

    canvas.addEventListener('pointermove', (ev) => {
      const rect = canvas.getBoundingClientRect();
      const sx = ev.clientX - rect.left;
      const sy = ev.clientY - rect.top;
      if (state.rotatingId !== null) {
        const m = state.markers.find((x) => x.id === state.rotatingId);
        if (m) {
          const p = normToScreen(m.x, m.y, rect.width, rect.height);
          const deg = (Math.atan2(sy - p.y, sx - p.x) * 180 / Math.PI + 90 + 360) % 360;
          const f = getFov(m);
          f.heading = Math.round(deg);
          saveFov(m, f);
          const hInput = fovBar.querySelector('.rc-fov-h');
          const hVal = fovBar.querySelector('.rc-fov-hv');
          if (hInput) hInput.value = String(f.heading);
          if (hVal) hVal.textContent = `${f.heading}°`;
          draw();
        }
      } else if (state.draggingId !== null) {
        const m = state.markers.find((x) => x.id === state.draggingId);
        if (m) {
          const pt = screenToNorm(sx, sy, rect.width, rect.height);
          m.x = r4(pt.x);
          m.y = r4(pt.y);
          state.dirtyMove = true;
          draw();
        }
      } else if (state.panStart) {
        state.panX = state.panStart.px + (ev.clientX - state.panStart.x);
        state.panY = state.panStart.py + (ev.clientY - state.panStart.y);
        draw();
      }
    });

    const endFpPointer = (ev) => {
      if (state.draggingId !== null) {
        const m = state.markers.find((x) => x.id === state.draggingId);
        const moved = state.dirtyMove;
        state.draggingId = null;
        canvas.classList.remove('is-dragging');
        if (m && moved) {
          persistMarkerMove(m);
        } else if (m) {
          const rect = canvas.getBoundingClientRect();
          const p = normToScreen(m.x, m.y, rect.width, rect.height);
          showPopup(m, p.x, p.y);
        }
      }
      state.rotatingId = null;
      state.panStart = null;
      canvas.classList.remove('is-panning');
    };
    canvas.addEventListener('pointerup', endFpPointer);
    canvas.addEventListener('pointercancel', endFpPointer);

    const ro = typeof ResizeObserver === 'function' ? new ResizeObserver(draw) : null;
    if (ro) ro.observe(wrap);

    loadSites();

    return {
      reload: loadSites,
      destroy() {
        state.destroyed = true;
        if (ro) ro.disconnect();
        hidePopup();
        if (state.floorImgUrl) URL.revokeObjectURL(state.floorImgUrl);
      },
    };
  }

  // ---- 3. Live View Enhancements + motion highlight + WHEP probe ----

  function markTileMotion(camId, active) {
    ensureStyles();
    const tile = findTileByCam(camId);
    if (tile) tile.classList.toggle('rc-motion', !!active);
  }

  async function tryWebRtc(camId, videoEl) {
    if (!window.RTCPeerConnection || !videoEl) {
      return { ok: false, fallback: 'mse', reason: 'webrtc_unavailable' };
    }
    const pc = new RTCPeerConnection({ iceServers: [] });
    let closed = false;
    const stop = () => {
      if (closed) return;
      closed = true;
      try { pc.close(); } catch (_) {}
      if (videoEl.srcObject) videoEl.srcObject = null;
    };
    try {
      pc.addTransceiver('video', { direction: 'recvonly' });
      pc.addTransceiver('audio', { direction: 'recvonly' });
      pc.ontrack = (ev) => {
        if (!closed && ev.streams && ev.streams[0]) {
          videoEl.srcObject = ev.streams[0];
          videoEl.play().catch(() => {});
        }
      };
      const offer = await pc.createOffer();
      await pc.setLocalDescription(offer);
      await new Promise((resolve) => {
        if (pc.iceGatheringState === 'complete') return resolve();
        const timer = setTimeout(resolve, 1200);
        pc.addEventListener('icegatheringstatechange', () => {
          if (pc.iceGatheringState === 'complete') { clearTimeout(timer); resolve(); }
        });
      });
      const res = await fetch(`/api/cameras/${encodeURIComponent(camId)}/webrtc`, {
        method: 'POST',
        headers: {
          Authorization: 'Bearer ' + getToken(),
          'Content-Type': 'application/sdp',
        },
        body: (pc.localDescription && pc.localDescription.sdp) || offer.sdp,
      });
      if (res.status === 501) {
        stop();
        return { ok: false, fallback: 'mse', reason: 'whep_not_configured' };
      }
      if (!res.ok) {
        stop();
        return { ok: false, fallback: 'mse', reason: 'HTTP ' + res.status };
      }
      const answerSdp = await res.text();
      await pc.setRemoteDescription({ type: 'answer', sdp: answerSdp });
      return { ok: true, pc, stop };
    } catch (e) {
      stop();
      return { ok: false, fallback: 'mse', reason: e.message || 'webrtc_error' };
    }
  }

  let liveEnhanced = null;

  function mountLiveEnhancements(opts = {}) {
    ensureStyles();
    if (liveEnhanced) liveEnhanced.destroy();

    const gridEl = opts.gridEl || document.getElementById('live-grid');
    if (!gridEl) return null;
    const wallEl = opts.wallEl || document.getElementById('live-layout-wrap') || gridEl;
    const getCamId = opts.getSelectedCameraId || (() => (typeof selectedCamId !== 'undefined' ? selectedCamId : ''));

    let fit = localStorage.getItem(LS_LIVE_FIT) === 'cover' ? 'cover' : 'contain';
    let audioOn = localStorage.getItem(LS_LIVE_AUDIO) === '1';
    let ptzOpen = false;
    let ptzDock = null;
    let mediaRecorder = null;
    let recChunks = [];
    let recStream = null;
    let remoteModal = null;
    let remoteAbort = null;
    let remoteObjUrl = '';
    let dragCam = null;
    let mo = null;

    function applyFit() {
      gridEl.classList.toggle('rc-live-fit-cover', fit === 'cover');
      gridEl.classList.toggle('rc-live-fit-contain', fit !== 'cover');
    }

    function applyOrderAndDrag() {
      const order = readJsonLS(LS_LIVE_ORDER, []);
      if (Array.isArray(order) && order.length) {
        const tiles = [...gridEl.querySelectorAll('.tile[data-cam]')];
        if (tiles.length && gridEl.children.length === tiles.length) {
          const map = new Map(tiles.map((t) => [t.dataset.cam, t]));
          const desired = [];
          for (const id of order) {
            const t = map.get(id);
            if (t) { desired.push(t); map.delete(id); }
          }
          for (const t of map.values()) desired.push(t);
          const changed = desired.some((t, i) => t !== gridEl.children[i]);
          if (changed) {
            if (mo) mo.disconnect();
            const frag = document.createDocumentFragment();
            for (const t of desired) frag.appendChild(t);
            gridEl.appendChild(frag);
            if (mo) mo.observe(gridEl, { childList: true });
          }
        }
      }
      gridEl.querySelectorAll('.tile[data-cam]').forEach((tile) => {
        if (tile.dataset.rcDragBound === '1') return;
        tile.dataset.rcDragBound = '1';
        tile.draggable = true;
        tile.addEventListener('dragstart', (ev) => {
          if (ev.target && ev.target.closest('button, input, select')) { ev.preventDefault(); return; }
          dragCam = tile.dataset.cam;
          tile.classList.add('rc-dragging');
          if (ev.dataTransfer) { ev.dataTransfer.effectAllowed = 'move'; ev.dataTransfer.setData('text/plain', dragCam); }
        });
        tile.addEventListener('dragend', () => {
          dragCam = null;
          tile.classList.remove('rc-dragging');
          gridEl.querySelectorAll('.rc-drag-over').forEach((x) => x.classList.remove('rc-drag-over'));
        });
        tile.addEventListener('dragover', (ev) => {
          if (!dragCam || dragCam === tile.dataset.cam) return;
          ev.preventDefault();
          tile.classList.add('rc-drag-over');
        });
        tile.addEventListener('dragleave', () => tile.classList.remove('rc-drag-over'));
        tile.addEventListener('drop', (ev) => {
          ev.preventDefault();
          tile.classList.remove('rc-drag-over');
          if (!dragCam || dragCam === tile.dataset.cam) return;
          const srcTile = findTileByCam(dragCam);
          if (!srcTile) return;
          const tiles = [...gridEl.querySelectorAll('.tile[data-cam]')];
          const srcIdx = tiles.indexOf(srcTile);
          const dstIdx = tiles.indexOf(tile);
          if (srcIdx < dstIdx) gridEl.insertBefore(srcTile, tile.nextSibling);
          else gridEl.insertBefore(srcTile, tile);
          writeJsonLS(LS_LIVE_ORDER, [...gridEl.querySelectorAll('.tile[data-cam]')].map((t) => t.dataset.cam));
        });
      });
    }

    // toolbar row
    const bar = document.createElement('div');
    bar.className = 'rc-live-bar';
    bar.innerHTML =
      `<button type="button" class="secondary mini rc-fit-btn">Fit: ${fit === 'cover' ? 'Fill' : 'Contain'}</button>` +
      `<button type="button" class="secondary mini rc-kiosk-btn">Kiosk</button>` +
      `<button type="button" class="secondary mini rc-audio-btn">Live audio: ${audioOn ? 'On' : 'Off'}</button>` +
      `<button type="button" class="secondary mini rc-ptz-toggle">PTZ Pad</button>` +
      `<button type="button" class="secondary mini rc-ptt-btn">Push-to-Talk</button>` +
      `<input type="file" accept="audio/*" class="hidden rc-ptt-file" aria-label="Upload talkback audio">` +
      `<button type="button" class="secondary mini rc-ms-toggle">Multi-site</button>` +
      `<span class="status rc-live-status"></span>`;
    const statusEl = bar.querySelector('.rc-live-status');
    const msWrap = document.createElement('div');
    msWrap.className = 'hidden';

    const parent = gridEl.parentNode;
    if (parent) {
      parent.insertBefore(bar, gridEl);
      parent.insertBefore(msWrap, gridEl);
    }

    const fitBtn = bar.querySelector('.rc-fit-btn');
    fitBtn.addEventListener('click', () => {
      fit = fit === 'cover' ? 'contain' : 'cover';
      localStorage.setItem(LS_LIVE_FIT, fit);
      fitBtn.textContent = `Fit: ${fit === 'cover' ? 'Fill' : 'Contain'}`;
      applyFit();
    });

    bar.querySelector('.rc-kiosk-btn').addEventListener('click', () => {
      if (document.fullscreenElement) document.exitFullscreen().catch(() => {});
      else if (wallEl.requestFullscreen) wallEl.requestFullscreen().catch(() => {});
    });

    const audioBtn = bar.querySelector('.rc-audio-btn');
    audioBtn.addEventListener('click', () => {
      audioOn = !audioOn;
      localStorage.setItem(LS_LIVE_AUDIO, audioOn ? '1' : '0');
      audioBtn.textContent = `Live audio: ${audioOn ? 'On' : 'Off'}`;
      const camId = getCamId();
      if (typeof opts.onAudioToggle === 'function') opts.onAudioToggle(audioOn, camId);
      const tile = camId ? findTileByCam(camId) : null;
      const vid = tile ? tile.querySelector('video') : null;
      if (vid) vid.muted = !audioOn;
      notifyStatus(statusEl, audioOn ? 'Audio enabled (?audio=1 on reconnect)' : 'Audio muted', 'ok');
    });

    async function sendTalkback(blob, camId) {
      if (!camId) { notifyStatus(statusEl, 'Select a camera first', 'err'); return; }
      if (!blob || !blob.size) { notifyStatus(statusEl, 'No audio captured', 'err'); return; }
      if (blob.size > MAX_TALKBACK_BYTES) { notifyStatus(statusEl, 'Audio exceeds 2 MiB limit', 'err'); return; }
      const rawType = (blob.type || 'audio/webm').split(';')[0].trim().toLowerCase();
      const ct = rawType.startsWith('audio/') ? rawType : 'application/octet-stream';
      try {
        await callApi(`/api/cameras/${encodeURIComponent(camId)}/talkback`, {
          method: 'POST',
          headers: { 'Content-Type': ct },
          body: blob,
        });
        notifyStatus(statusEl, `Talkback sent (${Math.round(blob.size / 1024)} KB)`, 'ok');
      } catch (e) {
        notifyStatus(statusEl, e.message, 'err');
      }
    }

    const pttBtn = bar.querySelector('.rc-ptt-btn');
    const pttFile = bar.querySelector('.rc-ptt-file');
    pttFile.addEventListener('change', async () => {
      const f = pttFile.files && pttFile.files[0];
      pttFile.value = '';
      if (f) await sendTalkback(f, getCamId());
    });
    pttBtn.addEventListener('click', async () => {
      const camId = getCamId();
      if (!camId) { notifyStatus(statusEl, 'Select a camera first', 'err'); return; }
      if (mediaRecorder && mediaRecorder.state === 'recording') {
        mediaRecorder.stop();
        return;
      }
      if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia || typeof MediaRecorder === 'undefined') {
        notifyStatus(statusEl, 'Microphone unavailable — choose an audio file (≤2 MiB)', 'warn');
        pttFile.click();
        return;
      }
      try {
        recStream = await navigator.mediaDevices.getUserMedia({ audio: true });
        recChunks = [];
        mediaRecorder = new MediaRecorder(recStream);
        mediaRecorder.ondataavailable = (ev) => { if (ev.data && ev.data.size) recChunks.push(ev.data); };
        mediaRecorder.onstop = async () => {
          const blob = new Blob(recChunks, { type: (mediaRecorder && mediaRecorder.mimeType) || 'audio/webm' });
          if (recStream) { recStream.getTracks().forEach((t) => t.stop()); recStream = null; }
          pttBtn.textContent = 'Push-to-Talk';
          await sendTalkback(blob, camId);
        };
        mediaRecorder.start();
        pttBtn.textContent = 'Stop & Send';
        notifyStatus(statusEl, 'Recording talkback… click Stop & Send');
      } catch (_) {
        notifyStatus(statusEl, 'Mic blocked — choose an audio file (≤2 MiB)', 'warn');
        pttFile.click();
      }
    });

    // PTZ floating D-pad
    async function loadPtzPresets(selEl, camId) {
      if (!selEl || !camId) return;
      try {
        const list = await (await callApi(`/api/cameras/${encodeURIComponent(camId)}/ptz/presets`)).json();
        selEl.innerHTML = '<option value="">Preset…</option>' +
          list.map((p) => `<option value="${p.id}">${escHtml(p.name)}</option>`).join('');
      } catch (_) {
        selEl.innerHTML = '<option value="">No presets</option>';
      }
    }

    function arrowBtn(pan, tilt, title, svgPath) {
      return `<button type="button" class="rc-icon-btn rc-ptz-mv" data-pan="${pan}" data-tilt="${tilt}" title="${title}" aria-label="${title}">` +
        `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" aria-hidden="true">${svgPath}</svg></button>`;
    }

    function renderPtzDock() {
      if (!ptzOpen) {
        if (ptzDock) { ptzDock.remove(); ptzDock = null; }
        return;
      }
      const camId = getCamId();
      if (!ptzDock) {
        ptzDock = document.createElement('div');
        ptzDock.className = 'rc-ptz-dock';
        document.body.appendChild(ptzDock);
      }
      ptzDock.innerHTML =
        `<div class="rc-ptz-head">` +
          `<strong>PTZ · ${escHtml(camId ? getCamName(camId) : 'None')}</strong>` +
          `<button type="button" class="rc-fp-pop-close rc-ptz-close" title="Close PTZ pad" aria-label="Close PTZ pad">` +
            `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M18 6L6 18M6 6l12 12"/></svg>` +
          `</button>` +
        `</div>` +
        `<div class="rc-ptz-pad">` +
          arrowBtn(-0.5, 0.5, 'Pan up-left', '<path d="M17 17L7 7M7 15V7h8"/>') +
          arrowBtn(0, 0.6, 'Tilt up', '<path d="M12 19V5M6 11l6-6 6 6"/>') +
          arrowBtn(0.5, 0.5, 'Pan up-right', '<path d="M7 17L17 7M9 7h8v8"/>') +
          arrowBtn(-0.6, 0, 'Pan left', '<path d="M19 12H5M11 6l-6 6 6 6"/>') +
          `<button type="button" class="rc-icon-btn rc-ptz-home" title="Home position" aria-label="Home position">` +
            `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M3 10.5L12 3l9 7.5V20a1 1 0 01-1 1h-5v-6H9v6H4a1 1 0 01-1-1z"/></svg></button>` +
          arrowBtn(0.6, 0, 'Pan right', '<path d="M5 12h14M13 6l6 6-6 6"/>') +
          arrowBtn(-0.5, -0.5, 'Pan down-left', '<path d="M17 7L7 17M15 17H7V9"/>') +
          arrowBtn(0, -0.6, 'Tilt down', '<path d="M12 5v14M6 13l6 6 6-6"/>') +
          arrowBtn(0.5, -0.5, 'Pan down-right', '<path d="M7 7l10 10M9 17h8V9"/>') +
        `</div>` +
        `<div class="rc-ptz-row">` +
          `<button type="button" class="rc-icon-btn rc-ptz-z" data-zoom="-0.5" title="Zoom out" aria-label="Zoom out">` +
            `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="M8 11h6M21 21l-4.3-4.3"/></svg></button>` +
          `<button type="button" class="rc-icon-btn rc-ptz-z" data-zoom="0.5" title="Zoom in" aria-label="Zoom in">` +
            `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="M11 8v6M8 11h6M21 21l-4.3-4.3"/></svg></button>` +
          `<button type="button" class="rc-icon-btn" disabled title="Focus near (not supported by backend)" aria-label="Focus near unavailable">` +
            `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M4 9V4h5M20 9V4h-5M20 15v5h-5M4 15v5h5M8 12h8"/></svg></button>` +
          `<button type="button" class="rc-icon-btn" disabled title="Focus far (not supported by backend)" aria-label="Focus far unavailable">` +
            `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M4 9V4h5M20 9V4h-5M20 15v5h-5M4 15v5h5M12 8v8M8 12h8"/></svg></button>` +
        `</div>` +
        `<div class="rc-ptz-row">` +
          `<select class="rc-ptz-preset"><option value="">Preset…</option></select>` +
          `<button type="button" class="mini rc-ptz-go">Go</button>` +
        `</div>` +
        `<span class="status rc-ptz-st"></span>`;

      const ptzSt = ptzDock.querySelector('.rc-ptz-st');
      ptzDock.querySelector('.rc-ptz-close').addEventListener('click', () => { ptzOpen = false; renderPtzDock(); });

      const stopPtz = () => {
        const id = getCamId();
        if (!id) return;
        callApi(`/api/cameras/${encodeURIComponent(id)}/ptz/stop`, { method: 'POST' }).catch(() => {});
      };
      const bindHold = (btn, payload) => {
        let moving = false;
        const stopIfMoving = () => {
          if (!moving) return;
          moving = false;
          stopPtz();
        };
        btn.addEventListener('pointerdown', (ev) => {
          ev.preventDefault();
          const id = getCamId();
          if (!id) { notifyStatus(ptzSt, 'Select a camera first', 'err'); return; }
          moving = true;
          callApi(`/api/cameras/${encodeURIComponent(id)}/ptz/move`, {
            method: 'POST', body: JSON.stringify(payload),
          }).catch((e) => { moving = false; notifyStatus(ptzSt, e.message, 'err'); });
        });
        btn.addEventListener('pointerup', stopIfMoving);
        btn.addEventListener('pointerleave', stopIfMoving);
        btn.addEventListener('pointercancel', stopIfMoving);
      };
      ptzDock.querySelectorAll('.rc-ptz-mv').forEach((btn) => {
        bindHold(btn, { pan: Number(btn.dataset.pan), tilt: Number(btn.dataset.tilt), zoom: 0 });
      });
      ptzDock.querySelectorAll('.rc-ptz-z').forEach((btn) => {
        bindHold(btn, { pan: 0, tilt: 0, zoom: Number(btn.dataset.zoom) });
      });
      ptzDock.querySelector('.rc-ptz-home').addEventListener('click', () => {
        const id = getCamId();
        if (!id) return;
        callApi(`/api/cameras/${encodeURIComponent(id)}/ptz/absolute`, {
          method: 'POST', body: JSON.stringify({ pan: 0, tilt: 0, zoom: 0 }),
        }).catch((e) => notifyStatus(ptzSt, e.message, 'err'));
      });
      const presetSel = ptzDock.querySelector('.rc-ptz-preset');
      ptzDock.querySelector('.rc-ptz-go').addEventListener('click', () => {
        const pid = presetSel.value;
        if (!pid) return;
        callApi(`/api/ptz/presets/${encodeURIComponent(pid)}/goto`, { method: 'POST' })
          .then(() => notifyStatus(ptzSt, 'Moved to preset', 'ok'))
          .catch((e) => notifyStatus(ptzSt, e.message, 'err'));
      });
      loadPtzPresets(presetSel, camId);
    }

    bar.querySelector('.rc-ptz-toggle').addEventListener('click', () => {
      ptzOpen = !ptzOpen;
      renderPtzDock();
    });

    // multi-site camera picker + authenticated MSE preview modal (no bearer token in URLs)
    function closeRemoteModal() {
      if (remoteAbort) { remoteAbort.abort(); remoteAbort = null; }
      if (remoteObjUrl) { URL.revokeObjectURL(remoteObjUrl); remoteObjUrl = ''; }
      if (remoteModal) {
        const v = remoteModal.querySelector('video');
        if (v) { try { v.src = ''; } catch (_) {} }
        remoteModal.remove();
        remoteModal = null;
      }
    }

    async function openRemoteLive(siteId, camId, label) {
      closeRemoteModal();
      remoteModal = document.createElement('div');
      remoteModal.className = 'rc-modal-bg';
      remoteModal.innerHTML =
        `<div class="rc-modal">` +
          `<div class="rc-fp-pop-head">` +
            `<strong>${escHtml(label)}</strong>` +
            `<button type="button" class="rc-fp-pop-close rc-rm-close" title="Close live preview" aria-label="Close live preview">` +
              `<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M18 6L6 18M6 6l12 12"/></svg>` +
            `</button>` +
          `</div>` +
          `<video muted playsinline autoplay controls></video>` +
          `<span class="status rc-rm-status">Connecting authenticated stream…</span>` +
        `</div>`;
      document.body.appendChild(remoteModal);
      remoteModal.querySelector('.rc-rm-close').addEventListener('click', closeRemoteModal);
      remoteModal.addEventListener('click', (ev) => { if (ev.target === remoteModal) closeRemoteModal(); });
      const video = remoteModal.querySelector('video');
      const st = remoteModal.querySelector('.rc-rm-status');

      if (!window.MediaSource) {
        notifyStatus(st, 'MediaSource unavailable in this browser', 'err');
        return;
      }
      const ms = new MediaSource();
      const objUrl = URL.createObjectURL(ms);
      remoteObjUrl = objUrl;
      video.src = objUrl;
      const ctrl = new AbortController();
      remoteAbort = ctrl;
      ms.addEventListener('sourceopen', async () => {
        let sb = null;
        const codecs = audioOn ? MSE_AV_CODECS : MSE_CODECS;
        for (const codec of codecs) {
          if (MediaSource.isTypeSupported(codec)) {
            try { sb = ms.addSourceBuffer(codec); break; } catch (_) {}
          }
        }
        if (!sb) { notifyStatus(st, 'No supported MP4 codec', 'err'); return; }
        try {
          const url = `/api/sites/${encodeURIComponent(siteId)}/cameras/${encodeURIComponent(camId)}/live` + (audioOn ? '?audio=1' : '');
          const res = await fetch(url, {
            headers: { Authorization: 'Bearer ' + getToken() },
            signal: ctrl.signal,
          });
          if (!res.ok || !res.body) throw new Error('HTTP ' + res.status);
          notifyStatus(st, 'Live (authenticated fetch proxy)', 'ok');
          const reader = res.body.getReader();
          while (!ctrl.signal.aborted) {
            const { done, value } = await reader.read();
            if (done || ctrl.signal.aborted || ms.readyState !== 'open') break;
            if (sb.buffered.length && video.currentTime < sb.buffered.start(0)) {
              try { video.currentTime = sb.buffered.start(0); } catch (_) {}
            }
            while (!ctrl.signal.aborted && sb.buffered.length &&
                   sb.buffered.end(sb.buffered.length - 1) - video.currentTime > 3) {
              await new Promise((r) => setTimeout(r, 200));
            }
            if (sb.updating) await new Promise((r) => sb.addEventListener('updateend', r, { once: true }));
            if (ctrl.signal.aborted || ms.readyState !== 'open') break;
            try {
              sb.appendBuffer(value);
            } catch (err) {
              if (err && err.name === 'QuotaExceededError' && sb.buffered.length) {
                const start = sb.buffered.start(0);
                const end = Math.max(start + 1, video.currentTime - 2);
                sb.remove(start, end);
                await new Promise((r) => sb.addEventListener('updateend', r, { once: true }));
                if (!ctrl.signal.aborted && ms.readyState === 'open') sb.appendBuffer(value);
              } else {
                throw err;
              }
            }
          }
          if (!ctrl.signal.aborted && ms.readyState === 'open') ms.endOfStream();
        } catch (e) {
          if (e.name !== 'AbortError') notifyStatus(st, e.message, 'err');
        } finally {
          if (remoteObjUrl === objUrl) { URL.revokeObjectURL(objUrl); remoteObjUrl = ''; }
        }
      });
    }

    bar.querySelector('.rc-ms-toggle').addEventListener('click', async () => {
      const opening = msWrap.classList.contains('hidden');
      msWrap.classList.toggle('hidden', !opening);
      if (!opening) return;
      if (!hasCap('manage_system')) {
        msWrap.innerHTML = '<div class="rc-live-bar"><span class="hint" style="margin:0">Multi-site cameras require system admin access.</span></div>';
        return;
      }
      msWrap.innerHTML = '<div class="rc-live-bar"><span class="hint" style="margin:0">Loading sites…</span></div>';
      try {
        const sites = await (await callApi('/api/sites')).json();
        const enabled = (sites || []).filter((s) => s.enabled !== false);
        const cards = [];
        const localCams = typeof camerasCache !== 'undefined' && Array.isArray(camerasCache) ? camerasCache : [];
        for (const c of localCams) {
          cards.push(
            `<div class="rc-ms-card">` +
              `<div><span class="rc-badge ok">LOCAL</span> <strong>${escHtml(c.name)}</strong></div>` +
              `<button type="button" class="secondary mini rc-ms-local" data-cam="${escHtml(c.id)}">Select</button>` +
            `</div>`
          );
        }
        for (const s of enabled) {
          try {
            const cams = await (await callApi(`/api/sites/${s.id}/cameras`)).json();
            for (const c of cams || []) {
              cards.push(
                `<div class="rc-ms-card">` +
                  `<div><span class="rc-badge">${escHtml(s.name)}</span> <strong>${escHtml(c.name || c.id)}</strong></div>` +
                  `<button type="button" class="mini rc-ms-open" data-site="${s.id}" data-cam="${escHtml(c.id)}" data-name="${escHtml(s.name + ' · ' + (c.name || c.id))}">Open Live</button>` +
                `</div>`
              );
            }
          } catch (e) {
            cards.push(`<div class="rc-ms-card"><span class="rc-badge crit">${escHtml(s.name)}</span><span class="hint" style="margin:0">${escHtml(e.message)}</span></div>`);
          }
        }
        msWrap.innerHTML = cards.length
          ? `<div class="rc-ms-list">${cards.join('')}</div><div class="hint">Remote streams open via authenticated fetch (no bearer tokens in video URLs).</div>`
          : '<div class="rc-live-bar"><span class="hint" style="margin:0">No local or remote site cameras found.</span></div>';
        msWrap.querySelectorAll('.rc-ms-local').forEach((btn) => {
          btn.addEventListener('click', () => {
            if (typeof selectCamera === 'function') selectCamera(btn.dataset.cam);
          });
        });
        msWrap.querySelectorAll('.rc-ms-open').forEach((btn) => {
          btn.addEventListener('click', () => openRemoteLive(btn.dataset.site, btn.dataset.cam, btn.dataset.name));
        });
      } catch (e) {
        msWrap.innerHTML = `<div class="rc-live-bar"><span class="status err">${escHtml(e.message)}</span></div>`;
      }
    });

    mo = typeof MutationObserver === 'function'
      ? new MutationObserver(() => applyOrderAndDrag())
      : null;
    if (mo) mo.observe(gridEl, { childList: true });

    applyFit();
    applyOrderAndDrag();

    const apiObj = {
      refresh: applyOrderAndDrag,
      refreshPtz: renderPtzDock,
      destroy() {
        if (mo) mo.disconnect();
        bar.remove();
        msWrap.remove();
        if (ptzDock) ptzDock.remove();
        closeRemoteModal();
        if (recStream) recStream.getTracks().forEach((t) => t.stop());
        if (liveEnhanced === apiObj) liveEnhanced = null;
      },
    };
    liveEnhanced = apiObj;
    return apiObj;
  }

  // ---- 4. Visual Alarm Manager Rule Builder & Webhook Presets ----

  function mountWebhookPresetSelect(selectEl, currentPreset) {
    if (!selectEl) return null;
    selectEl.innerHTML = WEBHOOK_PRESETS.map(([id, label]) => (
      `<option value="${id}">${escHtml(label)}</option>`
    )).join('');
    const valid = WEBHOOK_PRESETS.some(([id]) => id === currentPreset);
    selectEl.value = valid ? currentPreset : 'generic';
    return selectEl;
  }

  function mountRuleBuilder(containerEl, existingRule, onSaved) {
    ensureStyles();
    if (!containerEl) return null;

    const cameras = typeof camerasCache !== 'undefined' && Array.isArray(camerasCache) ? camerasCache : [];
    const rule = existingRule || {};
    const initTrig = (Array.isArray(rule.triggers) && rule.triggers[0]) || {
      kind: 'motion',
      camera_id: cameras[0] ? cameras[0].id : '',
      min_interval: 30,
    };
    const isAllInit = Array.isArray(rule.triggers) && rule.triggers.length > 1 && rule.triggers.every((t) => t.kind === initTrig.kind);
    const state = {
      id: rule.id || null,
      name: rule.name || '',
      enabled: rule.enabled !== false,
      rule_type: rule.rule_type === 1 ? 1 : 0,
      triggerKind: initTrig.kind || 'motion',
      triggerCam: isAllInit ? '__all__' : (initTrig.camera_id || ''),
      minInterval: Number.isFinite(initTrig.min_interval) ? initTrig.min_interval : 30,
      useSchedule: !!(rule.schedule && rule.schedule.length === SCHED_LEN),
      sched: (rule.schedule && rule.schedule.length === SCHED_LEN) ? rule.schedule.split('') : new Array(SCHED_LEN).fill('1'),
      actions: Array.isArray(rule.actions) && rule.actions.length
        ? rule.actions.map((a) => Object.assign({}, a))
        : [{ type: 'notify', camera_id: cameras[0] ? cameras[0].id : '', message: '' }],
    };

    const presetCache = new Map();

    async function loadPresetsFor(camId) {
      if (!camId) return [];
      if (presetCache.has(camId)) return presetCache.get(camId);
      try {
        const list = await (await callApi(`/api/cameras/${encodeURIComponent(camId)}/ptz/presets`)).json();
        presetCache.set(camId, list || []);
        return list || [];
      } catch (_) {
        presetCache.set(camId, []);
        return [];
      }
    }

    function camOptions(selected, allowEmptyLabel) {
      const head = allowEmptyLabel ? `<option value="">${escHtml(allowEmptyLabel)}</option>` : '';
      return head + cameras.map((c) => (
        `<option value="${escHtml(c.id)}"${c.id === selected ? ' selected' : ''}>${escHtml(c.name)}</option>`
      )).join('');
    }

    function renderSchedGrid(el) {
      const hours = new Array(24).fill(0).map((_, i) => i);
      el.innerHTML = '<span></span>' + hours.map((h) => `<span>${h % 6 === 0 ? h : ''}</span>`).join('');
      for (let d = 0; d < 7; d++) {
        const dl = document.createElement('span');
        dl.textContent = DAY_LABELS[d];
        el.appendChild(dl);
        for (let h = 0; h < 24; h++) {
          const i1 = d * 48 + h * 2;
          const on = state.sched[i1] === '1';
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.className = 'rc-rb-cell' + (on ? ' on' : '');
          btn.title = `${DAY_LABELS[d]} ${String(h).padStart(2, '0')}:00`;
          btn.setAttribute('aria-label', `${DAY_LABELS[d]} ${String(h).padStart(2, '0')}:00 ${on ? 'active' : 'inactive'}`);
          btn.addEventListener('click', () => {
            const next = state.sched[i1] === '1' ? '0' : '1';
            state.sched[i1] = next;
            state.sched[i1 + 1] = next;
            btn.classList.toggle('on', next === '1');
          });
          el.appendChild(btn);
        }
      }
    }

    async function render() {
      const trigOpts = TRIGGER_KINDS.map(([k, l]) => (
        `<option value="${k}"${state.triggerKind === k ? ' selected' : ''}>${escHtml(l)}</option>`
      )).join('');
      const allNote = state.triggerCam === '__all__' && cameras.length > 5
        ? `<span class="rc-badge crit">Server caps rules at 5 triggers — pick 1 camera (${cameras.length} total).</span>`
        : '';

      containerEl.innerHTML =
        `<div class="rc-rb">` +
          `<div class="rc-bar">` +
            `<label>Rule name <input type="text" class="rc-rb-name" maxlength="100" value="${escHtml(state.name)}" placeholder="Motion siren alert"></label>` +
            `<label><input type="checkbox" class="rc-rb-en"${state.enabled ? ' checked' : ''}> Enabled</label>` +
            `<label>Type <select class="rc-rb-type">` +
              `<option value="0"${state.rule_type === 0 ? ' selected' : ''}>Triggered</option>` +
              `<option value="1"${state.rule_type === 1 ? ' selected' : ''}>Scheduled</option>` +
            `</select></label>` +
          `</div>` +
          `<div class="rc-rb-flow">` +
            `<div class="rc-rb-col">` +
              `<h4>1 · Trigger</h4>` +
              (state.rule_type === 1
                ? `<div class="rc-rb-card"><span class="hint" style="margin:0">Fires when the active schedule transitions from off to on.</span></div>`
                : `<div class="rc-rb-card">` +
                    `<label>Event kind <select class="rc-rb-tk">${trigOpts}</select></label>` +
                    (state.triggerKind === 'webhook'
                      ? `<span class="hint" style="margin:0">Triggered by POST /hooks/&lt;token&gt;.</span>`
                      : `<span class="hint" style="margin:0">Select event source in Scope &amp; Cooldown.</span>`) +
                  `</div>`) +
            `</div>` +
            `<div class="rc-rb-col mid">` +
              `<h4>2 · Scope &amp; Cooldown</h4>` +
              `<div class="rc-rb-card">` +
                (state.rule_type === 0 && state.triggerKind !== 'webhook'
                  ? `<label>Camera scope <select class="rc-rb-tcam">` +
                      `<option value="__all__"${state.triggerCam === '__all__' ? ' selected' : ''}>All cameras (≤5 per rule)</option>` +
                      camOptions(state.triggerCam, '') +
                    `</select></label>${allNote}`
                  : '') +
                (state.rule_type === 0
                  ? `<label>Cooldown min_interval (s) <input type="number" class="rc-rb-int" min="0" max="86400" value="${Number(state.minInterval) || 0}"></label>`
                  : '') +
                `<label style="flex-direction:row;align-items:center;gap:6px"><input type="checkbox" class="rc-rb-sched-on"${state.useSchedule || state.rule_type === 1 ? ' checked' : ''}${state.rule_type === 1 ? ' disabled' : ''}> Schedule active window</label>` +
                ((state.useSchedule || state.rule_type === 1) ? `<div class="rc-rb-sched"></div>` : '') +
              `</div>` +
            `</div>` +
            `<div class="rc-rb-col act">` +
              `<h4>3 · Actions (${state.actions.length}/5)</h4>` +
              `<div class="rc-rb-actions" style="display:flex;flex-direction:column;gap:6px"></div>` +
              `<button type="button" class="secondary mini rc-rb-add-act"${state.actions.length >= 5 ? ' disabled' : ''}>Add action</button>` +
            `</div>` +
          `</div>` +
          `<div class="rc-rb-foot">` +
            `<button type="button" class="rc-rb-save">${state.id ? 'Update rule' : 'Create rule'}</button>` +
            `<span class="status rc-rb-status"></span>` +
          `</div>` +
        `</div>`;

      const statusEl = containerEl.querySelector('.rc-rb-status');
      containerEl.querySelector('.rc-rb-name').addEventListener('input', (e) => { state.name = e.target.value; });
      containerEl.querySelector('.rc-rb-en').addEventListener('change', (e) => { state.enabled = e.target.checked; });
      containerEl.querySelector('.rc-rb-type').addEventListener('change', (e) => { state.rule_type = Number(e.target.value); render(); });
      const tkSel = containerEl.querySelector('.rc-rb-tk');
      if (tkSel) tkSel.addEventListener('change', (e) => { state.triggerKind = e.target.value; render(); });
      const tcSel = containerEl.querySelector('.rc-rb-tcam');
      if (tcSel) tcSel.addEventListener('change', (e) => { state.triggerCam = e.target.value; render(); });
      const intEl = containerEl.querySelector('.rc-rb-int');
      if (intEl) intEl.addEventListener('input', (e) => { state.minInterval = Number(e.target.value) || 0; });
      const schCb = containerEl.querySelector('.rc-rb-sched-on');
      if (schCb) schCb.addEventListener('change', (e) => { state.useSchedule = e.target.checked; render(); });
      const schedEl = containerEl.querySelector('.rc-rb-sched');
      if (schedEl) renderSchedGrid(schedEl);

      const actWrap = containerEl.querySelector('.rc-rb-actions');
      for (let i = 0; i < state.actions.length; i++) {
        const a = state.actions[i];
        const card = document.createElement('div');
        card.className = 'rc-rb-card';
        const typeOpts = ACTION_TYPES.map(([t, l]) => `<option value="${t}"${a.type === t ? ' selected' : ''}>${escHtml(l)}</option>`).join('');
        let fields = '';
        if (a.type === 'record') {
          fields =
            `<label>Camera <select class="a-cam">${camOptions(a.camera_id || '', '')}</select></label>` +
            `<label>Duration (1–3600s) <input type="number" class="a-dur" min="1" max="3600" value="${Number(a.duration_seconds) || 30}"></label>`;
        } else if (a.type === 'snapshot') {
          fields = `<label>Camera <select class="a-cam">${camOptions(a.camera_id || '', '')}</select></label>`;
        } else if (a.type === 'notify') {
          fields =
            `<label>Camera (optional) <select class="a-cam">${camOptions(a.camera_id || '', 'Trigger camera')}</select></label>` +
            `<label>Message (optional) <input type="text" class="a-msg" maxlength="500" value="${escHtml(a.message || '')}"></label>`;
        } else if (a.type === 'webhook') {
          fields = `<label>URL <input type="url" class="a-url" maxlength="500" placeholder="https://example.com/hook" value="${escHtml(a.url || '')}"></label>`;
        } else if (a.type === 'siren' || a.type === 'spotlight') {
          fields =
            `<label>Camera <select class="a-cam">${camOptions(a.camera_id || '', '')}</select></label>` +
            `<label>Duration (0–600s, 0=latch) <input type="number" class="a-dur" min="0" max="600" value="${a.duration_seconds == null ? 15 : Number(a.duration_seconds)}"></label>`;
        } else if (a.type === 'ptz_preset') {
          fields =
            `<label>Camera <select class="a-cam">${camOptions(a.camera_id || '', '')}</select></label>` +
            `<label>PTZ Preset <select class="a-preset"><option value="">Loading presets…</option></select></label>`;
        }
        card.innerHTML =
          `<div class="rc-rb-card-head">` +
            `<span>Action ${i + 1}</span>` +
            `<button type="button" class="danger mini a-rem"${state.actions.length <= 1 ? ' disabled' : ''}>Remove</button>` +
          `</div>` +
          `<label>Type <select class="a-type">${typeOpts}</select></label>` +
          fields;
        actWrap.appendChild(card);

        card.querySelector('.a-rem').addEventListener('click', () => { state.actions.splice(i, 1); render(); });
        card.querySelector('.a-type').addEventListener('change', (e) => {
          state.actions[i] = {
            type: e.target.value,
            camera_id: e.target.value === 'webhook' ? null : (cameras[0] ? cameras[0].id : ''),
            duration_seconds: e.target.value === 'record' ? 30 : ((e.target.value === 'siren' || e.target.value === 'spotlight') ? 15 : null),
          };
          render();
        });
        const camSelA = card.querySelector('.a-cam');
        if (camSelA) {
          camSelA.addEventListener('change', (e) => {
            state.actions[i].camera_id = e.target.value || null;
            if (state.actions[i].type === 'ptz_preset') {
              state.actions[i].preset_id = null;
              populatePresetSel(card.querySelector('.a-preset'), e.target.value, i);
            }
          });
        }
        const durEl = card.querySelector('.a-dur');
        if (durEl) durEl.addEventListener('input', (e) => { state.actions[i].duration_seconds = Number(e.target.value); });
        const msgEl = card.querySelector('.a-msg');
        if (msgEl) msgEl.addEventListener('input', (e) => { state.actions[i].message = e.target.value; });
        const urlEl = card.querySelector('.a-url');
        if (urlEl) urlEl.addEventListener('input', (e) => { state.actions[i].url = e.target.value; });
        if (a.type === 'ptz_preset') {
          const pSel = card.querySelector('.a-preset');
          populatePresetSel(pSel, a.camera_id || (cameras[0] ? cameras[0].id : ''), i);
          pSel.addEventListener('change', (e) => { state.actions[i].preset_id = Number(e.target.value) || null; });
        }
      }

      containerEl.querySelector('.rc-rb-add-act').addEventListener('click', () => {
        if (state.actions.length >= 5) return;
        state.actions.push({ type: 'snapshot', camera_id: cameras[0] ? cameras[0].id : '' });
        render();
      });

      containerEl.querySelector('.rc-rb-save').addEventListener('click', async () => {
        try {
          const name = state.name.trim();
          if (!name) throw new Error('Rule name is required');
          let triggers = [];
          if (state.rule_type === 0) {
            if (state.triggerKind === 'webhook') {
              triggers = [{ kind: 'webhook', camera_id: null, min_interval: Math.max(0, Math.min(86400, Number(state.minInterval) || 0)) }];
            } else if (state.triggerCam === '__all__') {
              if (!cameras.length) throw new Error('No cameras available');
              if (cameras.length > 5) throw new Error('Server allows at most 5 triggers per rule — choose a specific camera');
              triggers = cameras.map((c) => ({
                kind: state.triggerKind,
                camera_id: c.id,
                min_interval: Math.max(0, Math.min(86400, Number(state.minInterval) || 0)),
              }));
            } else {
              if (!state.triggerCam) throw new Error('Select a camera for this trigger');
              triggers = [{
                kind: state.triggerKind,
                camera_id: state.triggerCam,
                min_interval: Math.max(0, Math.min(86400, Number(state.minInterval) || 0)),
              }];
            }
          }
          const actions = state.actions.map((a) => {
            const out = {
              type: a.type,
              camera_id: a.type === 'webhook' ? null : (a.camera_id || null),
              duration_seconds: null,
              url: null,
              message: null,
              preset_id: null,
            };
            if (a.type === 'record') out.duration_seconds = Math.min(3600, Math.max(1, Number(a.duration_seconds) || 30));
            if (a.type === 'siren' || a.type === 'spotlight') out.duration_seconds = Math.min(600, Math.max(0, a.duration_seconds == null ? 15 : Number(a.duration_seconds)));
            if (a.type === 'notify') out.message = (a.message || '').trim() || null;
            if (a.type === 'webhook') out.url = (a.url || '').trim();
            if (a.type === 'ptz_preset') out.preset_id = Number(a.preset_id) || null;
            return out;
          });
          const body = {
            name,
            enabled: state.enabled,
            rule_type: state.rule_type,
            triggers,
            actions,
            schedule: (state.rule_type === 1 || state.useSchedule) ? state.sched.join('') : null,
          };
          const url = state.id ? `/api/rules/${state.id}` : '/api/rules';
          const method = state.id ? 'PUT' : 'POST';
          const res = await callApi(url, { method, body: JSON.stringify(body) });
          const saved = await res.json();
          state.id = saved.id;
          notifyStatus(statusEl, 'Rule saved', 'ok');
          if (typeof onSaved === 'function') onSaved(saved);
        } catch (e) {
          notifyStatus(statusEl, e.message, 'err');
        }
      });
    }

    async function populatePresetSel(selEl, camId, idx) {
      if (!selEl) return;
      const list = await loadPresetsFor(camId);
      if (!list.length) {
        selEl.innerHTML = '<option value="">No presets configured</option>';
        return;
      }
      const cur = state.actions[idx] ? state.actions[idx].preset_id : null;
      selEl.innerHTML = list.map((p) => (
        `<option value="${p.id}"${Number(cur) === Number(p.id) ? ' selected' : ''}>${escHtml(p.name)}</option>`
      )).join('');
      if (!list.some((p) => Number(p.id) === Number(cur))) {
        state.actions[idx].preset_id = list[0].id;
      }
    }

    render();
    return { reload: render };
  }

  // ---- init & public API ----

  function init(opts = {}) {
    ensureStyles();
    if (opts && opts.live) mountLiveEnhancements(opts.live === true ? {} : opts.live);
    if (opts && opts.webhookPresetSelect) {
      mountWebhookPresetSelect(opts.webhookPresetSelect, opts.webhookPresetValue);
    }
    return window.RcamCanvas;
  }

  window.RcamCanvas = {
    init,
    mountCameraCanvasEditor,
    mountFloorPlanEditor,
    mountLiveEnhancements,
    mountRuleBuilder,
    mountWebhookPresetSelect,
    markTileMotion,
    tryWebRtc,
  };
})();
