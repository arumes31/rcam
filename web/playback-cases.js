'use strict';

// Enhanced Recordings Playback Workbench, Detections Gallery & 16x9 Heatmap,
// and Cases & Chain-of-Custody UI. Uses app.js globals ($, esc, api, authBlob,
// token, can, showToast, setStatus, downloadBlob, pad2, fmtClock, fmtSec,
// camName, camerasCache, currentUser) at call time only.
(() => {
  const MAX_SYNC_CAMS = 4;
  const DAY_SEC = 86400;
  const FRAME_STEP_S = 1 / 25;
  const SYNC_DRIFT_S = 0.35;
  const SPEED_STEPS = [0.5, 1, 2, 4, 8, 16];
  const WEEKDAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
  const DETECTION_KINDS = [
    'all', 'motion', 'person', 'vehicle', 'plate', 'face', 'pet', 'package',
    'doorbell_ring', 'intrusion', 'loitering', 'crowd', 'vacancy', 'smoke',
    'audio_alarm', 'glass_break', 'bark', 'cry',
  ];
  const CRIT_KINDS = new Set(['intrusion', 'smoke', 'audio_alarm', 'glass_break', 'camera_lost']);
  const WARN_KINDS = new Set(['motion', 'loitering', 'crowd', 'vacancy', 'bark', 'cry']);

  // ---- styles ----

  const CSS = `
/* Shared controls */
.pb-icon-btn {
  min-width: 28px;
  width: 28px;
  height: 28px;
  min-height: 28px;
  padding: 0;
  margin: 0;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  color: var(--text);
}
.pb-icon-btn:hover:not(:disabled) { border-color: var(--accent); color: var(--accent); background: var(--accent-tint); }
.pb-pill {
  min-height: 24px;
  padding: 2px 9px;
  border: 1px solid var(--border);
  border-radius: var(--radius);
  background: var(--surface);
  color: var(--muted);
  font: 600 11.5px var(--font);
  cursor: pointer;
}
.pb-pill:hover { border-color: var(--accent); color: var(--accent); background: var(--accent-tint); }
.pb-pill.active { background: var(--accent); border-color: var(--accent); color: var(--accent-ink); }
.pb-muted { color: var(--muted); font-size: 12px; }
.pb-mono-clip { font-family: var(--mono); font-size: 11.5px; overflow-wrap: anywhere; }
.pb-empty { padding: 20px 12px; text-align: center; color: var(--muted); font-size: 12.5px; }

/* Playback workbench */
.pb-workbench { display: flex; flex-direction: column; gap: 10px; margin-bottom: 12px; }
.pb-top { display: grid; grid-template-columns: 268px minmax(0, 1fr); gap: 10px; align-items: start; }
.pb-side { display: flex; flex-direction: column; gap: 10px; }
.pb-cal-head { display: flex; align-items: center; justify-content: space-between; gap: 6px; margin-bottom: 6px; }
.pb-cal-head strong { font-size: 12.5px; }
.pb-cal-grid { display: grid; grid-template-columns: repeat(7, 1fr); gap: 2px; }
.pb-cal-dow { text-align: center; font-size: 10px; font-weight: 600; color: var(--muted); padding: 2px 0; text-transform: uppercase; }
.pb-cal-pad { height: 28px; }
.pb-cal-day {
  position: relative;
  min-height: 28px;
  height: 28px;
  padding: 0;
  border: 1px solid var(--hairline);
  border-radius: var(--radius);
  background: var(--surface);
  color: var(--text);
  font: 500 11.5px var(--font);
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
}
.pb-cal-day:hover { border-color: var(--accent); background: var(--accent-tint); color: var(--accent); }
.pb-cal-day.has-rec { background: var(--accent-tint); border-color: var(--accent); }
.pb-cal-day.selected { background: var(--accent); border-color: var(--accent); color: var(--accent-ink); font-weight: 700; }
.pb-cal-dots { display: flex; gap: 2px; position: absolute; bottom: 2px; left: 50%; transform: translateX(-50%); }
.pb-cal-dot { width: 4px; height: 4px; border-radius: 50%; background: var(--accent); }
.pb-cal-dot.ev { background: var(--warn); }
.pb-cal-day.selected .pb-cal-dot { background: var(--accent-ink); }
.pb-cal-day.selected .pb-cal-dot.ev { background: var(--warn-tint); }
.pb-cal-legend { display: flex; gap: 10px; margin-top: 6px; font-size: 11px; color: var(--muted); }
.pb-cal-legend span { display: inline-flex; align-items: center; gap: 4px; }
.pb-cam-list { display: flex; flex-direction: column; gap: 4px; max-height: 180px; overflow-y: auto; }
.pb-cam-opt {
  display: flex;
  align-items: center;
  gap: 7px;
  padding: 4px 6px;
  border: 1px solid var(--hairline);
  border-radius: var(--radius);
  background: var(--bg);
  font-size: 12px;
  cursor: pointer;
}
.pb-cam-opt.active { border-color: var(--accent); background: var(--accent-tint); }
.pb-cam-opt span { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.pb-cam-opt em { font-style: normal; font: 600 10px var(--mono); color: var(--muted); }

/* Multi-camera well */
.pb-player-card { display: flex; flex-direction: column; gap: 8px; }
.pb-video-grid {
  display: grid;
  gap: 4px;
  background: var(--well);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 4px;
}
.pb-video-grid[data-count="1"] { grid-template-columns: 1fr; }
.pb-video-grid[data-count="2"] { grid-template-columns: repeat(2, minmax(0, 1fr)); }
.pb-video-grid[data-count="3"], .pb-video-grid[data-count="4"] { grid-template-columns: repeat(2, minmax(0, 1fr)); }
.pb-video-grid:fullscreen { height: 100vh; align-content: center; }
.pb-tile {
  position: relative;
  aspect-ratio: 16 / 9;
  background: #000;
  border: 1px solid #26313c;
  overflow: hidden;
}
.pb-tile video { width: 100%; height: 100%; object-fit: contain; display: block; background: #000; }
.pb-tile-hud {
  position: absolute;
  top: 6px;
  left: 6px;
  right: 6px;
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 6px;
  pointer-events: none;
}
.pb-tile-label {
  padding: 2px 6px;
  background: rgba(17, 22, 29, 0.84);
  color: #f1f5f9;
  border: 1px solid rgba(148, 163, 184, 0.35);
  border-radius: var(--radius);
  font-size: 11px;
  font-weight: 600;
  max-width: 65%;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
.pb-tile-msg {
  position: absolute;
  inset: 0;
  display: flex;
  align-items: center;
  justify-content: center;
  color: #cbd5e1;
  background: rgba(5, 8, 12, 0.72);
  font-size: 12px;
  pointer-events: none;
}
.pb-transport { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
.pb-speed-group { display: inline-flex; gap: 2px; align-items: center; }
.pb-clock {
  padding: 3px 8px;
  background: var(--surface-2);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  font: 600 12px var(--mono);
  color: var(--text);
  white-space: nowrap;
}
.pb-spacer { flex: 1; }

/* 24h timeline */
.pb-tl-panel { position: relative; }
.pb-tl-wrap { position: relative; user-select: none; touch-action: none; }
.pb-tl-ruler-row, .pb-tl-track-row { display: grid; grid-template-columns: 128px minmax(0, 1fr); gap: 8px; align-items: center; }
.pb-tl-ruler-row { margin-bottom: 4px; }
.pb-tl-ruler {
  position: relative;
  height: 18px;
  border-bottom: 1px solid var(--tick);
  background-image: repeating-linear-gradient(90deg, var(--tick) 0 1px, transparent 1px calc(100% / 24));
}
.pb-tl-hr {
  position: absolute;
  top: 0;
  transform: translateX(-50%);
  font: 500 9.5px var(--mono);
  color: var(--muted);
  white-space: nowrap;
}
.pb-tl-hr:first-child { transform: none; }
.pb-tl-hr:last-child { transform: translateX(-100%); }
.pb-tl-label { font-size: 11.5px; font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.pb-tl-track {
  position: relative;
  height: 26px;
  background: var(--bg);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  overflow: hidden;
  cursor: crosshair;
}
.pb-tl-track-row + .pb-tl-track-row { margin-top: 4px; }
.pb-seg { position: absolute; top: 2px; bottom: 2px; background: var(--accent); opacity: 0.78; border-radius: 1px; }
.pb-seg.locked { background: var(--accent-2); opacity: 0.92; border-top: 2px solid var(--accent-ink); }
.pb-ev-mark { position: absolute; top: 0; bottom: 0; width: 2px; background: var(--warn); opacity: 0.9; pointer-events: none; }
.pb-ev-mark.crit { background: var(--crit); }
.pb-bm-mark {
  position: absolute;
  top: 1px;
  width: 6px;
  height: 6px;
  margin-left: -3px;
  background: var(--ok);
  border: 1px solid var(--surface);
  transform: rotate(45deg);
  pointer-events: none;
}
.pb-tl-overlay { position: relative; grid-column: 2; }
.pb-tl-lines { position: absolute; top: 18px; bottom: 0; left: 136px; right: 0; pointer-events: none; }
.pb-playhead { position: absolute; top: 0; bottom: 0; width: 2px; margin-left: -1px; background: var(--crit); z-index: 4; }
.pb-playhead::before {
  content: '';
  position: absolute;
  top: -4px;
  left: -4px;
  border-left: 5px solid transparent;
  border-right: 5px solid transparent;
  border-top: 6px solid var(--crit);
}
.pb-trim-band {
  position: absolute;
  top: 0;
  bottom: 0;
  background: var(--warn-tint);
  opacity: 0.42;
  border-left: 2px solid var(--warn);
  border-right: 2px solid var(--warn);
  z-index: 2;
}
.pb-sb-tip {
  position: absolute;
  z-index: 20;
  bottom: calc(100% + 6px);
  padding: 4px;
  background: var(--well);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  box-shadow: var(--shadow-lift);
  pointer-events: none;
}
.pb-sb-frame { background-repeat: no-repeat; background-color: #000; border-radius: 1px; }
.pb-sb-time { margin-top: 3px; text-align: center; font: 600 10.5px var(--mono); color: #f1f5f9; }
.pb-tl-legend { display: flex; flex-wrap: wrap; gap: 12px; margin-top: 6px; font-size: 11px; color: var(--muted); }
.pb-tl-legend i { display: inline-block; width: 10px; height: 8px; margin-right: 4px; vertical-align: -1px; border-radius: 1px; }
.pb-trim-bar { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; margin-top: 8px; padding-top: 8px; border-top: 1px solid var(--hairline); }
.pb-trim-result {
  margin-top: 8px;
  padding: 8px 10px;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  background: var(--ok-tint);
  border: 1px solid var(--ok);
  border-radius: var(--radius);
  font-size: 12px;
}

/* Detections & Heatmap */
.dt-summary {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 1px;
  margin-bottom: 10px;
  background: var(--hairline);
  border: 1px solid var(--border);
  border-radius: var(--radius);
}
.dt-kpi { padding: 9px 12px; background: var(--surface); }
.dt-kpi dt { font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.03em; }
.dt-kpi dd { margin: 2px 0 0; font-size: 18px; font-weight: 600; }
.dt-kpi small { display: block; font-size: 11px; font-weight: 400; color: var(--muted); }
.dt-chips { display: flex; flex-wrap: wrap; gap: 4px; margin-bottom: 10px; }
.dt-top-grid { display: grid; grid-template-columns: minmax(0, 1fr); gap: 10px; margin-bottom: 10px; }
.dt-hm-wrap { display: flex; flex-direction: column; gap: 6px; }
.dt-hm-canvas { width: 100%; max-width: 720px; aspect-ratio: 16 / 9; display: block; border: 1px solid var(--border); border-radius: var(--radius); background: var(--surface); }
.dt-hm-legend { display: flex; align-items: center; gap: 8px; font-size: 11px; color: var(--muted); }
.dt-hm-ramp { width: 140px; height: 9px; border: 1px solid var(--border); border-radius: 1px; background: linear-gradient(90deg, var(--surface-2), #0f766e, #d97706, #be123c); }
.dt-hm-note { padding: 5px 8px; background: var(--warn-tint); border: 1px solid var(--warn); border-radius: var(--radius); color: var(--warn); font-size: 11.5px; }
.dt-cards { display: grid; grid-template-columns: repeat(auto-fill, minmax(236px, 1fr)); gap: 10px; }
.dt-card {
  display: flex;
  flex-direction: column;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  overflow: hidden;
}
.dt-snap {
  aspect-ratio: 16 / 9;
  background: var(--well);
  display: flex;
  align-items: center;
  justify-content: center;
  color: var(--tick);
  overflow: hidden;
}
.dt-snap img { width: 100%; height: 100%; object-fit: cover; display: block; }
.dt-card-body { padding: 8px 10px; display: flex; flex-direction: column; gap: 4px; flex: 1; }
.dt-card-head { display: flex; justify-content: space-between; align-items: center; gap: 6px; }
.dt-card-meta { font-size: 11.5px; color: var(--muted); }
.dt-card-detail { font-size: 11.5px; color: var(--text); overflow-wrap: anywhere; }
.dt-card-foot { margin-top: auto; padding-top: 6px; display: flex; justify-content: flex-end; }

/* Cases & Chain-of-Custody */
.cs-layout { display: grid; grid-template-columns: minmax(260px, 320px) minmax(0, 1fr); gap: 12px; align-items: start; }
.cs-list { display: flex; flex-direction: column; gap: 6px; margin-top: 8px; max-height: 62vh; overflow-y: auto; }
.cs-item {
  width: 100%;
  text-align: left;
  padding: 8px 10px;
  display: flex;
  flex-direction: column;
  align-items: stretch;
  gap: 3px;
  background: var(--bg);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  color: var(--text);
  white-space: normal;
  font-weight: 400;
}
.cs-item:hover { border-color: var(--accent); background: var(--accent-tint); }
.cs-item.active { border-color: var(--accent); background: var(--accent-tint); }
.cs-item-head { display: flex; justify-content: space-between; align-items: center; gap: 6px; }
.cs-item-title { font-weight: 600; font-size: 12.5px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.cs-item-meta { font-size: 11px; color: var(--muted); display: flex; justify-content: space-between; gap: 6px; }
.cs-new-form { margin-top: 8px; padding: 8px; background: var(--bg); border: 1px solid var(--border); border-radius: var(--radius); display: flex; flex-direction: column; gap: 6px; }
.cs-new-form label { display: flex; flex-direction: column; gap: 3px; font-size: 11.5px; color: var(--muted); }
.cs-tags { display: flex; flex-wrap: wrap; gap: 3px; }
.cs-tag { padding: 0 5px; font-size: 10.5px; background: var(--surface-2); border: 1px solid var(--hairline); border-radius: var(--radius); color: var(--muted); }
.cs-table-wrap { overflow-x: auto; }
.cs-section { margin-top: 12px; padding-top: 10px; border-top: 1px solid var(--hairline); }
.cs-add-item { display: grid; grid-template-columns: 120px 110px minmax(0, 1fr) auto; gap: 6px; align-items: center; margin-bottom: 8px; }
.cs-integrity { display: inline-flex; align-items: center; gap: 6px; font-size: 12px; font-weight: 600; }

/* Dark theme adjustments */
[data-theme="dark"] .pb-tl-track,
[data-theme="dark"] .pb-cal-day:not(.selected):not(.has-rec),
[data-theme="dark"] .pb-cam-opt:not(.active),
[data-theme="dark"] .cs-item:not(.active) { background: var(--surface-2); }
[data-theme="dark"] .pb-cal-day.has-rec:not(.selected) { background: var(--accent-tint); }
[data-theme="dark"] .pb-trim-result { border-color: var(--ok); }
[data-theme="dark"] .dt-hm-note { border-color: var(--warn); }

@media (max-width: 980px) {
  .pb-top, .cs-layout { grid-template-columns: 1fr; }
  .cs-add-item { grid-template-columns: 1fr 1fr; }
}
@media (max-width: 720px) {
  .pb-video-grid[data-count="2"],
  .pb-video-grid[data-count="3"],
  .pb-video-grid[data-count="4"] { grid-template-columns: 1fr; }
  .pb-tl-ruler-row, .pb-tl-track-row { grid-template-columns: 84px minmax(0, 1fr); }
  .pb-tl-lines { left: 92px; }
}
`;

  function injectStyles() {
    if (document.getElementById('rcam-playback-styles')) return;
    const el = document.createElement('style');
    el.id = 'rcam-playback-styles';
    el.textContent = CSS;
    document.head.appendChild(el);
  }

  // ---- small utilities ----

  const ICON = {
    prev: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M15 18l-6-6 6-6"/></svg>',
    next: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M9 18l6-6-6-6"/></svg>',
    vol: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M11 5L6 9H2v6h4l5 4V5z"/><path d="M15.5 8.5a5 5 0 010 7"/></svg>',
    mute: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M11 5L6 9H2v6h4l5 4V5z"/><path d="M22 9l-6 6M16 9l6 6"/></svg>',
    fs: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M3 9V3h6M21 9V3h-6M3 15v6h6M21 15v6h-6"/></svg>',
    close: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M18 6L6 18M6 6l12 12"/></svg>',
    cam: '<svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" aria-hidden="true"><path d="M3 7h12v10H3z"/><path d="M15 10l6-3v10l-6-3z"/></svg>',
  };

  function resolveEl(el, fallbackSel) {
    if (el instanceof Element) return el;
    if (typeof el === 'string') return $(el);
    return fallbackSel ? $(fallbackSel) : null;
  }

  function todayUtc() {
    const d = new Date();
    const p = (n) => String(n).padStart(2, '0');
    return `${d.getUTCFullYear()}-${p(d.getUTCMonth() + 1)}-${p(d.getUTCDate())}`;
  }

  function ymOf(dateStr) {
    return String(dateStr || todayUtc()).slice(0, 7);
  }

  function shiftMonth(ym, delta) {
    const [y, m] = ym.split('-').map(Number);
    const d = new Date(Date.UTC(y, m - 1 + delta, 1));
    return `${d.getUTCFullYear()}-${pad2(d.getUTCMonth() + 1)}`;
  }

  function fmtMonthTitle(ym) {
    const [y, m] = ym.split('-').map(Number);
    return new Date(Date.UTC(y, m - 1, 1)).toLocaleString('en-US', {
      month: 'long', year: 'numeric', timeZone: 'UTC',
    });
  }

  function dayStartMs(dateStr) {
    return Date.parse(`${dateStr}T00:00:00Z`);
  }

  function toDaySec(iso, baseMs) {
    const ms = Date.parse(iso);
    return Number.isFinite(ms) ? (ms - baseMs) / 1000 : NaN;
  }

  function secToIso(sec, baseMs) {
    const s = Math.max(0, Math.min(DAY_SEC, sec));
    return new Date(baseMs + Math.round(s * 1000)).toISOString().replace(/\.\d{3}Z$/, 'Z');
  }

  function fmtDayClock(sec) {
    const s = Math.max(0, Math.min(DAY_SEC - 0.001, Number(sec) || 0));
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    const ss = Math.floor(s % 60);
    return `${pad2(h)}:${pad2(m)}:${pad2(ss)}`;
  }

  function fmtBytes(n) {
    const v = Number(n) || 0;
    if (v >= 1073741824) return (v / 1073741824).toFixed(2) + ' GB';
    if (v >= 1048576) return (v / 1048576).toFixed(1) + ' MB';
    if (v >= 1024) return (v / 1024).toFixed(0) + ' KB';
    return v + ' B';
  }

  function shortHash(h) {
    const s = String(h || '');
    return s.length > 14 ? `${s.slice(0, 12)}…` : (s || '—');
  }

  function safeSignedUrl(u) {
    if (typeof u !== 'string' || !u.startsWith('/') || u.startsWith('//')) return '';
    return /[?&]exp=\d+/.test(u) && /[?&]sig=[^&\s]+/.test(u) ? u : '';
  }

  function kindBadgeCls(kind) {
    if (CRIT_KINDS.has(kind)) return 'crit';
    if (WARN_KINDS.has(kind)) return 'warn';
    return 'accent';
  }

  function statusBadgeCls(status) {
    if (status === 'open') return 'ok';
    if (status === 'archived') return 'warn';
    return '';
  }

  function clamp(v, lo, hi) { return Math.max(lo, Math.min(hi, v)); }

  function canEditCases() { return can('manage_cameras') || can('manage_rules'); }

  function copyHash(hash) {
    if (!hash) return;
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(hash).then(() => showToast('SHA-256 copied', 'ok')).catch(() => prompt('Copy SHA-256:', hash));
    } else {
      prompt('Copy SHA-256:', hash);
    }
  }

  // ---- signed URL refresh ----

  async function refreshSignedUrl(camId, date, segId) {
    if (!camId) return '';
    const targetId = segId != null ? Number(segId) : null;
    if (date) {
      try {
        const res = await api(`/api/recordings/timeline?camera_ids=${encodeURIComponent(camId)}&date=${encodeURIComponent(date)}`);
        const data = await res.json();
        const track = (data.tracks || []).find((t) => t.camera_id === camId) || (data.tracks || [])[0];
        const segs = (track && track.segments) || [];
        const match = targetId != null ? segs.find((s) => Number(s.id) === targetId) : segs[0];
        if (match) {
          const signed = safeSignedUrl(match.url);
          if (signed) {
            const localTrack = pb.tracks.find((t) => t.camera_id === camId);
            const localSeg = localTrack && localTrack.segments.find((s) => Number(s.id) === Number(match.id));
            if (localSeg) localSeg.url = signed;
            return signed;
          }
        }
      } catch (e) { /* fall through to list_recordings for derived/trimmed clips */ }
    }
    try {
      const res = await api(`/api/recordings?camera_id=${encodeURIComponent(camId)}&limit=500`);
      const recs = await res.json();
      const match = targetId != null ? (recs || []).find((r) => Number(r.id) === targetId) : (recs || [])[0];
      return match ? safeSignedUrl(match.media_url) : '';
    } catch (e) {
      return '';
    }
  }

  // ---- playback workbench state ----

  const pb = {
    root: null,
    month: ymOf(todayUtc()),
    date: todayUtc(),
    selectedCams: [],
    calDays: new Map(),
    tracks: [],
    playheadSec: 0,
    playing: false,
    rate: 1,
    muted: true,
    trimIn: null,
    trimOut: null,
    trimResult: null,
    storyboards: new Map(), // recId -> { state, meta, objectUrl, tileW, tileH, promise }
    refreshedSegs: new Set(),
    videoEls: new Map(), // camId -> { video, msg, segId, pendingSeek, loading }
    rafId: null,
    lastFrameMs: 0,
    sbTimer: null,
    renderSeq: 0,
    tlSeq: 0,
    calSeq: 0,
    scrubbing: false,
  };

  function clearStoryboards() {
    if (pb.sbTimer) { clearTimeout(pb.sbTimer); pb.sbTimer = null; }
    for (const entry of pb.storyboards.values()) {
      if (entry.objectUrl) URL.revokeObjectURL(entry.objectUrl);
    }
    pb.storyboards.clear();
  }

  function stopPlaybackLoop() {
    pb.playing = false;
    if (pb.rafId) { cancelAnimationFrame(pb.rafId); pb.rafId = null; }
    for (const slot of pb.videoEls.values()) {
      try { slot.video.pause(); } catch (e) { /* ignore */ }
    }
    updateTransportUi();
  }

  function loadImageDims(url) {
    return new Promise((resolve) => {
      const img = new Image();
      img.onload = () => resolve({ w: img.naturalWidth, h: img.naturalHeight });
      img.onerror = () => resolve(null);
      img.src = url;
    });
  }

  async function ensureStoryboard(recId, seq) {
    const id = Number(recId);
    const cached = pb.storyboards.get(id);
    if (cached) return cached.promise || cached;
    const entry = { state: 'loading', meta: null, objectUrl: '', tileW: 160, tileH: 90, promise: null };
    pb.storyboards.set(id, entry);
    entry.promise = (async () => {
      try {
        const metaRes = await api(`/api/recordings/${id}/storyboard?meta=1`);
        const meta = await metaRes.json();
        const blobUrl = meta.url || `/api/recordings/${id}/storyboard`;
        const blob = await authBlob(blobUrl);
        const objectUrl = URL.createObjectURL(blob);
        if (seq !== pb.tlSeq || pb.storyboards.get(id) !== entry) {
          URL.revokeObjectURL(objectUrl);
          return null;
        }
        const dims = await loadImageDims(objectUrl);
        const cols = Number(meta.cols) || 8;
        const rows = Number(meta.rows) || 4;
        if (dims && dims.w > 0 && dims.h > 0) {
          entry.tileW = dims.w / cols;
          entry.tileH = dims.h / rows;
        }
        entry.meta = { cols, rows, interval_s: Number(meta.interval_s) || 10 };
        entry.objectUrl = objectUrl;
        entry.state = 'ready';
        return entry;
      } catch (e) {
        entry.state = 'failed';
        return entry;
      }
    })();
    return entry.promise;
  }

  function findSegmentAt(track, sec) {
    if (!track || !track.segments) return null;
    for (const s of track.segments) {
      if (sec >= s._startSec && sec < s._endSec) return s;
    }
    return null;
  }

  function applyRate(video, targetRate) {
    const clamped = clamp(Number(targetRate) || 1, 0.25, 16);
    try { video.playbackRate = clamped; } catch (e) { /* browser limit */ }
    return video.playbackRate || clamped;
  }

  function setVideoSlotMessage(slot, msg) {
    if (!slot || !slot.msg) return;
    slot.msg.textContent = msg || '';
    slot.msg.classList.toggle('hidden', !msg);
  }

  function loadSegmentIntoSlot(camId, seg, offsetSec, forcePlay) {
    const slot = pb.videoEls.get(camId);
    if (!slot) return;
    const v = slot.video;
    if (!seg) {
      slot.segId = null;
      slot.pendingSeek = null;
      v.pause();
      if (v.getAttribute('src')) { v.removeAttribute('src'); v.load(); }
      setVideoSlotMessage(slot, 'No footage at this time');
      return;
    }
    const signed = safeSignedUrl(seg.url);
    if (!signed) {
      slot.segId = seg.id;
      setVideoSlotMessage(slot, 'Refreshing signed link…');
      const refreshKey = `${camId}:${seg.id}`;
      if (!pb.refreshedSegs.has(refreshKey)) {
        pb.refreshedSegs.add(refreshKey);
        refreshSignedUrl(camId, pb.date, seg.id).then((fresh) => {
          if (fresh && pb.videoEls.get(camId) === slot && slot.segId === seg.id) {
            seg.url = fresh;
            loadSegmentIntoSlot(camId, seg, Math.max(0, pb.playheadSec - seg._rawStartSec), pb.playing);
          } else {
            setVideoSlotMessage(slot, 'Signed link unavailable');
          }
        });
      } else {
        setVideoSlotMessage(slot, 'Signed link unavailable');
      }
      return;
    }
    slot.segId = seg.id;
    slot.pendingSeek = Math.max(0, offsetSec);
    setVideoSlotMessage(slot, '');
    v.muted = (pb.selectedCams[0] !== camId) ? true : pb.muted;
    v.src = signed;
    applyRate(v, pb.rate);
    if (forcePlay) v.play().catch(() => {});
  }

  function syncVideosToPlayhead(forceSeek) {
    for (const camId of pb.selectedCams) {
      const slot = pb.videoEls.get(camId);
      if (!slot) continue;
      const track = pb.tracks.find((t) => t.camera_id === camId);
      const seg = findSegmentAt(track, pb.playheadSec);
      const v = slot.video;
      v.muted = (pb.selectedCams[0] !== camId) ? true : pb.muted;
      if (!seg) {
        if (slot.segId !== null) loadSegmentIntoSlot(camId, null, 0, false);
        else setVideoSlotMessage(slot, 'No footage at this time');
        continue;
      }
      const offset = Math.max(0, pb.playheadSec - seg._rawStartSec);
      if (slot.segId !== seg.id || !v.getAttribute('src')) {
        loadSegmentIntoSlot(camId, seg, offset, pb.playing);
        continue;
      }
      if (v.readyState >= 1) {
        const dur = Number.isFinite(v.duration) && v.duration > 0 ? v.duration : seg.duration_s;
        const target = clamp(offset, 0, Math.max(0, dur - 0.01));
        const threshold = forceSeek ? 0.02 : SYNC_DRIFT_S;
        if (Math.abs(v.currentTime - target) > threshold) {
          try { v.currentTime = target; } catch (e) { /* ignore seek race */ }
        }
        applyRate(v, pb.rate);
        if (pb.playing && v.paused && !v.ended) v.play().catch(() => {});
        if (!pb.playing && !v.paused) v.pause();
      } else {
        slot.pendingSeek = offset;
      }
    }
    updateTransportUi();
  }

  function tickPlayback(nowMs) {
    if (!pb.playing) { pb.rafId = null; return; }
    if (!pb.root || !pb.root.isConnected || pb.root.closest('.hidden')) {
      stopPlaybackLoop();
      return;
    }
    const dt = pb.lastFrameMs ? Math.min(0.5, (nowMs - pb.lastFrameMs) / 1000) : 0;
    pb.lastFrameMs = nowMs;

    const primaryId = pb.selectedCams[0];
    const primaryTrack = pb.tracks.find((t) => t.camera_id === primaryId);
    const primarySlot = pb.videoEls.get(primaryId);
    const primarySeg = findSegmentAt(primaryTrack, pb.playheadSec);
    if (primarySlot && primarySeg && primarySlot.segId === primarySeg.id && !primarySlot.video.paused && primarySlot.video.readyState >= 2) {
      const next = primarySeg._rawStartSec + primarySlot.video.currentTime;
      if (primarySlot.video.ended || next >= primarySeg._endSec - 0.04) {
        pb.playheadSec = Math.min(DAY_SEC - 0.01, primarySeg._endSec + 0.01);
      } else {
        pb.playheadSec = clamp(next, 0, DAY_SEC - 0.01);
      }
    } else {
      pb.playheadSec = Math.min(DAY_SEC - 0.01, pb.playheadSec + dt * pb.rate);
    }

    if (pb.playheadSec >= DAY_SEC - 0.02) {
      stopPlaybackLoop();
      return;
    }
    syncVideosToPlayhead(false);
    pb.rafId = requestAnimationFrame(tickPlayback);
  }

  function togglePlay() {
    if (!pb.selectedCams.length) return;
    if (pb.playing) {
      stopPlaybackLoop();
      return;
    }
    pb.playing = true;
    pb.lastFrameMs = performance.now();
    syncVideosToPlayhead(true);
    for (const slot of pb.videoEls.values()) {
      if (slot.segId !== null) slot.video.play().catch(() => {});
    }
    if (!pb.rafId) pb.rafId = requestAnimationFrame(tickPlayback);
    updateTransportUi();
  }

  function stepFrame(dir) {
    stopPlaybackLoop();
    pb.playheadSec = clamp(pb.playheadSec + dir * FRAME_STEP_S, 0, DAY_SEC - FRAME_STEP_S);
    syncVideosToPlayhead(true);
  }

  function setSpeed(rate) {
    pb.rate = clamp(Number(rate) || 1, 0.25, 16);
    let actual = pb.rate;
    for (const slot of pb.videoEls.values()) {
      if (slot.video) actual = applyRate(slot.video, pb.rate);
    }
    pb.rate = actual;
    updateTransportUi();
  }

  function updateTransportUi() {
    if (!pb.root) return;
    const playBtn = pb.root.querySelector('[data-pb-play]');
    if (playBtn) playBtn.textContent = pb.playing ? 'Pause' : 'Play';
    const clock = pb.root.querySelector('[data-pb-clock]');
    if (clock) clock.textContent = `${pb.date} ${fmtDayClock(pb.playheadSec)} UTC`;
    const head = pb.root.querySelector('[data-pb-playhead]');
    if (head) head.style.left = `${(pb.playheadSec / DAY_SEC) * 100}%`;
    const rateNote = pb.root.querySelector('[data-pb-rate-readout]');
    if (rateNote) rateNote.textContent = `${Number(pb.rate).toFixed(pb.rate % 1 ? 1 : 0)}x`;
    pb.root.querySelectorAll('[data-pb-speed]').forEach((b) => {
      b.classList.toggle('active', Math.abs(Number(b.dataset.pbSpeed) - pb.rate) < 0.05);
    });
    const muteBtn = pb.root.querySelector('[data-pb-mute]');
    if (muteBtn) {
      muteBtn.innerHTML = pb.muted ? ICON.mute : ICON.vol;
      const lbl = pb.muted ? 'Unmute audio' : 'Mute audio';
      muteBtn.setAttribute('title', lbl);
      muteBtn.setAttribute('aria-label', lbl);
    }
    const band = pb.root.querySelector('[data-pb-trim-band]');
    if (band) {
      if (pb.trimIn != null && pb.trimOut != null && pb.trimOut > pb.trimIn) {
        band.classList.remove('hidden');
        band.style.left = `${(pb.trimIn / DAY_SEC) * 100}%`;
        band.style.width = `${((pb.trimOut - pb.trimIn) / DAY_SEC) * 100}%`;
      } else {
        band.classList.add('hidden');
      }
    }
    const trimInfo = pb.root.querySelector('[data-pb-trim-info]');
    if (trimInfo) {
      const iTxt = pb.trimIn != null ? fmtDayClock(pb.trimIn) : '—';
      const oTxt = pb.trimOut != null ? fmtDayClock(pb.trimOut) : '—';
      const dur = (pb.trimIn != null && pb.trimOut != null && pb.trimOut > pb.trimIn)
        ? ` (${Math.round(pb.trimOut - pb.trimIn)}s)` : '';
      trimInfo.textContent = `In: ${iTxt} · Out: ${oTxt}${dur}`;
    }
  }

  function renderCalendar() {
    const grid = pb.root && pb.root.querySelector('[data-pb-cal-grid]');
    const title = pb.root && pb.root.querySelector('[data-pb-cal-title]');
    if (!grid || !title) return;
    title.textContent = fmtMonthTitle(pb.month);
    const [y, m] = pb.month.split('-').map(Number);
    const first = new Date(Date.UTC(y, m - 1, 1));
    const offset = (first.getUTCDay() + 6) % 7; // Mon=0..Sun=6
    const daysInMonth = new Date(Date.UTC(y, m, 0)).getUTCDate();
    let html = WEEKDAYS.map((d) => `<div class="pb-cal-dow">${d}</div>`).join('');
    for (let i = 0; i < offset; i++) html += '<div class="pb-cal-pad"></div>';
    for (let day = 1; day <= daysInMonth; day++) {
      const dateStr = `${pb.month}-${pad2(day)}`;
      const stats = pb.calDays.get(dateStr) || { recording_count: 0, event_count: 0 };
      const cls = ['pb-cal-day'];
      if (stats.recording_count > 0) cls.push('has-rec');
      if (dateStr === pb.date) cls.push('selected');
      const dots = (stats.recording_count > 0 || stats.event_count > 0)
        ? `<span class="pb-cal-dots">${stats.recording_count > 0 ? '<i class="pb-cal-dot"></i>' : ''}${stats.event_count > 0 ? '<i class="pb-cal-dot ev"></i>' : ''}</span>`
        : '';
      const aria = `${dateStr}: ${stats.recording_count} recordings, ${stats.event_count} events`;
      html += `<button type="button" class="${cls.join(' ')}" data-pb-day="${esc(dateStr)}" aria-label="${esc(aria)}">${day}${dots}</button>`;
    }
    grid.innerHTML = html;
    grid.querySelectorAll('[data-pb-day]').forEach((btn) => {
      btn.addEventListener('click', () => {
        pb.date = btn.dataset.pbDay;
        pb.trimIn = null;
        pb.trimOut = null;
        pb.trimResult = null;
        stopPlaybackLoop();
        renderCalendar();
        loadTimeline();
      });
    });
  }

  function renderCameraSelector() {
    const wrap = pb.root && pb.root.querySelector('[data-pb-cams]');
    if (!wrap) return;
    if (!camerasCache.length) {
      wrap.innerHTML = '<div class="pb-muted">No cameras available</div>';
      return;
    }
    wrap.innerHTML = camerasCache.map((c) => {
      const idx = pb.selectedCams.indexOf(c.id);
      const checked = idx >= 0;
      const disabled = !checked && pb.selectedCams.length >= MAX_SYNC_CAMS;
      return `<label class="pb-cam-opt${checked ? ' active' : ''}">
        <input type="checkbox" data-pb-cam="${esc(c.id)}" ${checked ? 'checked' : ''} ${disabled ? 'disabled' : ''}>
        <span>${esc(c.name)}</span>
        ${checked ? `<em>${idx === 0 ? 'PRI' : 'S' + idx}</em>` : ''}
      </label>`;
    }).join('');
    wrap.querySelectorAll('[data-pb-cam]').forEach((chk) => {
      chk.addEventListener('change', () => {
        const id = chk.dataset.pbCam;
        if (chk.checked) {
          if (pb.selectedCams.length >= MAX_SYNC_CAMS) {
            chk.checked = false;
            showToast(`Up to ${MAX_SYNC_CAMS} synchronized cameras allowed`, 'err');
            return;
          }
          if (!pb.selectedCams.includes(id)) pb.selectedCams.push(id);
        } else {
          pb.selectedCams = pb.selectedCams.filter((x) => x !== id);
        }
        stopPlaybackLoop();
        renderCameraSelector();
        renderVideoGrid();
        loadCalendar();
        loadTimeline();
      });
    });
  }

  function renderVideoGrid() {
    const grid = pb.root && pb.root.querySelector('[data-pb-video-grid]');
    if (!grid) return;
    pb.videoEls.clear();
    const cams = pb.selectedCams.slice(0, MAX_SYNC_CAMS);
    grid.dataset.count = String(Math.max(1, cams.length));
    if (!cams.length) {
      grid.innerHTML = '<div class="pb-tile"><div class="pb-tile-msg">Select up to 4 cameras to play back</div></div>';
      return;
    }
    grid.innerHTML = cams.map((id, i) => `
      <div class="pb-tile" data-pb-tile="${esc(id)}">
        <video playsinline preload="metadata" ${i > 0 || pb.muted ? 'muted' : ''}></video>
        <div class="pb-tile-hud">
          <span class="pb-tile-label">${i === 0 ? 'PRIMARY · ' : ''}${esc(camName(id))}</span>
        </div>
        <div class="pb-tile-msg">Loading…</div>
      </div>`).join('');
    cams.forEach((id) => {
      const tile = Array.from(grid.querySelectorAll('.pb-tile')).find((el) => el.dataset.pbTile === id);
      if (!tile) return;
      const video = tile.querySelector('video');
      const msg = tile.querySelector('.pb-tile-msg');
      const slot = { video, msg, segId: null, pendingSeek: null };
      pb.videoEls.set(id, slot);
      video.addEventListener('loadedmetadata', () => {
        if (slot.pendingSeek != null) {
          const dur = Number.isFinite(video.duration) && video.duration > 0 ? video.duration : slot.pendingSeek + 1;
          try { video.currentTime = clamp(slot.pendingSeek, 0, Math.max(0, dur - 0.01)); } catch (e) { /* ignore */ }
          slot.pendingSeek = null;
        }
        applyRate(video, pb.rate);
        if (pb.playing) video.play().catch(() => {});
        setVideoSlotMessage(slot, '');
      });
      video.addEventListener('ended', () => {
        if (id === pb.selectedCams[0] && pb.playing) {
          const track = pb.tracks.find((t) => t.camera_id === id);
          const cur = findSegmentAt(track, pb.playheadSec);
          if (cur) {
            pb.playheadSec = Math.min(DAY_SEC - 0.01, cur._endSec + 0.02);
            syncVideosToPlayhead(true);
          }
        }
      });
      video.addEventListener('error', () => {
        if (!slot.segId) return;
        const refreshKey = `${id}:${slot.segId}`;
        if (pb.refreshedSegs.has(refreshKey)) {
          setVideoSlotMessage(slot, 'Playback error');
          return;
        }
        pb.refreshedSegs.add(refreshKey);
        setVideoSlotMessage(slot, 'Refreshing expired URL…');
        refreshSignedUrl(id, pb.date, slot.segId).then((fresh) => {
          if (!fresh || pb.videoEls.get(id) !== slot) {
            setVideoSlotMessage(slot, 'Playback error');
            return;
          }
          const track = pb.tracks.find((t) => t.camera_id === id);
          const seg = track && track.segments.find((s) => Number(s.id) === Number(slot.segId));
          if (seg) {
            seg.url = fresh;
            loadSegmentIntoSlot(id, seg, Math.max(0, pb.playheadSec - seg._rawStartSec), pb.playing);
          }
        });
      });
    });
  }

  function renderTimelineTracks() {
    const wrap = pb.root && pb.root.querySelector('[data-pb-tl-wrap]');
    if (!wrap) return;
    const baseMs = dayStartMs(pb.date);
    let rulerTicks = '';
    for (let h = 0; h <= 24; h += 2) {
      rulerTicks += `<span class="pb-tl-hr" style="left:${(h / 24) * 100}%">${pad2(h)}</span>`;
    }
    const tracksHtml = pb.selectedCams.map((camId) => {
      const track = pb.tracks.find((t) => t.camera_id === camId) || { camera_id: camId, camera_name: camName(camId), segments: [], events: [], bookmarks: [] };
      const segsHtml = (track.segments || []).map((s) => {
        const left = clamp((s._startSec / DAY_SEC) * 100, 0, 100);
        const width = Math.max(0.2, clamp(((s._endSec - s._startSec) / DAY_SEC) * 100, 0, 100 - left));
        return `<div class="pb-seg${s.locked ? ' locked' : ''}" style="left:${left.toFixed(3)}%;width:${width.toFixed(3)}%"></div>`;
      }).join('');
      const evHtml = (track.events || []).map((ev) => {
        const sec = toDaySec(ev.created_at, baseMs);
        if (!Number.isFinite(sec)) return '';
        const left = clamp((sec / DAY_SEC) * 100, 0, 100);
        return `<div class="pb-ev-mark${CRIT_KINDS.has(ev.kind) ? ' crit' : ''}" style="left:${left.toFixed(3)}%"></div>`;
      }).join('');
      const bmHtml = (track.bookmarks || []).map((bm) => {
        const sec = toDaySec(bm.at, baseMs);
        if (!Number.isFinite(sec)) return '';
        const left = clamp((sec / DAY_SEC) * 100, 0, 100);
        return `<div class="pb-bm-mark" style="left:${left.toFixed(3)}%"></div>`;
      }).join('');
      return `<div class="pb-tl-track-row">
        <div class="pb-tl-label">${esc(track.camera_name || camName(camId))}</div>
        <div class="pb-tl-track" data-pb-track="${esc(camId)}">${segsHtml}${evHtml}${bmHtml}</div>
      </div>`;
    }).join('');
    wrap.innerHTML = `
      <div class="pb-tl-ruler-row">
        <div class="pb-tl-label pb-muted">${esc(pb.date)}</div>
        <div class="pb-tl-ruler" data-pb-track="${esc(pb.selectedCams[0] || '')}">${rulerTicks}</div>
      </div>
      ${tracksHtml || '<div class="pb-empty">No cameras selected</div>'}
      <div class="pb-tl-lines">
        <div class="pb-trim-band hidden" data-pb-trim-band></div>
        <div class="pb-playhead" data-pb-playhead></div>
      </div>
      <div class="pb-sb-tip hidden" data-pb-sb-tip>
        <div class="pb-sb-frame" data-pb-sb-frame></div>
        <div class="pb-sb-time" data-pb-sb-time></div>
      </div>`;
    wireTimelineInteractions(wrap);
    updateTransportUi();
  }

  function wireTimelineInteractions(wrap) {
    const tip = wrap.querySelector('[data-pb-sb-tip]');
    const frame = wrap.querySelector('[data-pb-sb-frame]');
    const tipTime = wrap.querySelector('[data-pb-sb-time]');

    let hoverSeq = 0;

    function hideTip() {
      hoverSeq++;
      if (pb.sbTimer) { clearTimeout(pb.sbTimer); pb.sbTimer = null; }
      if (tip) tip.classList.add('hidden');
    }

    function secFromPointer(target, clientX) {
      const rect = target.getBoundingClientRect();
      if (rect.width <= 0) return 0;
      return clamp((clientX - rect.left) / rect.width, 0, 1) * DAY_SEC;
    }

    function seekTo(sec) {
      pb.playheadSec = clamp(sec, 0, DAY_SEC - 0.01);
      syncVideosToPlayhead(true);
    }

    function showStoryboard(trackEl, clientX) {
      if (!tip || !frame || !tipTime) return;
      const camId = trackEl.dataset.pbTrack;
      const sec = secFromPointer(trackEl, clientX);
      const track = pb.tracks.find((t) => t.camera_id === camId);
      const seg = findSegmentAt(track, sec);
      if (!seg) { hideTip(); return; }
      const wrapRect = wrap.getBoundingClientRect();
      const tipX = clamp(clientX - wrapRect.left - 84, 0, Math.max(0, wrapRect.width - 172));
      const seq = pb.tlSeq;
      const myHover = ++hoverSeq;
      const renderFrame = (entry) => {
        if (myHover !== hoverSeq || !entry || entry.state !== 'ready' || !entry.objectUrl) {
          if (myHover === hoverSeq) hideTip();
          return;
        }
        const { cols, rows, interval_s } = entry.meta;
        const rel = Math.max(0, sec - seg._rawStartSec);
        const idx = clamp(Math.floor(rel / interval_s), 0, cols * rows - 1);
        const col = idx % cols;
        const row = Math.floor(idx / cols);
        const dispW = 160;
        const dispH = Math.round(160 * (entry.tileH / entry.tileW));
        frame.style.width = `${dispW}px`;
        frame.style.height = `${dispH}px`;
        frame.style.backgroundImage = `url("${entry.objectUrl}")`;
        frame.style.backgroundSize = `${cols * dispW}px ${rows * dispH}px`;
        frame.style.backgroundPosition = `-${col * dispW}px -${row * dispH}px`;
        tipTime.textContent = `${fmtDayClock(sec)} UTC`;
        tip.style.left = `${tipX}px`;
        tip.classList.remove('hidden');
      };
      const cached = pb.storyboards.get(Number(seg.id));
      if (cached && cached.state === 'ready') { renderFrame(cached); return; }
      if (cached && cached.state === 'failed') { hideTip(); return; }
      if (pb.sbTimer) clearTimeout(pb.sbTimer);
      pb.sbTimer = setTimeout(() => {
        ensureStoryboard(seg.id, seq).then((entry) => {
          if (seq === pb.tlSeq && myHover === hoverSeq && entry && entry.state === 'ready') renderFrame(entry);
        });
      }, 90);
    }

    wrap.querySelectorAll('[data-pb-track]').forEach((el) => {
      el.addEventListener('pointerdown', (e) => {
        pb.scrubbing = true;
        try { el.setPointerCapture(e.pointerId); } catch (err) { /* ignore */ }
        seekTo(secFromPointer(el, e.clientX));
      });
      el.addEventListener('pointermove', (e) => {
        if (pb.scrubbing) seekTo(secFromPointer(el, e.clientX));
        else showStoryboard(el, e.clientX);
      });
      el.addEventListener('pointerup', () => { pb.scrubbing = false; });
      el.addEventListener('pointercancel', () => { pb.scrubbing = false; });
      el.addEventListener('pointerleave', () => { if (!pb.scrubbing) hideTip(); });
    });
  }

  function renderTrimResult() {
    const box = pb.root && pb.root.querySelector('[data-pb-trim-result]');
    if (!box) return;
    if (!pb.trimResult) { box.classList.add('hidden'); box.innerHTML = ''; return; }
    const { rec, signedUrl } = pb.trimResult;
    const linkHtml = signedUrl
      ? `<a class="button secondary mini" href="${esc(signedUrl)}" download>Download clip</a>`
      : '<span class="pb-muted">Signed link pending — refresh list</span>';
    const attachHtml = canEditCases()
      ? '<button type="button" class="mini" data-pb-trim-attach>Attach to Case</button>'
      : '';
    box.classList.remove('hidden');
    box.innerHTML = `
      <strong>Trimmed clip #${Number(rec.id)}</strong>
      <span class="pb-muted">${esc(fmtBytes(rec.size))}</span>
      <span class="pb-mono-clip" title="SHA-256">SHA-256: ${esc(shortHash(rec.checksum))}</span>
      ${rec.checksum ? `<button type="button" class="mini secondary" data-pb-trim-copy>Copy Hash</button>` : ''}
      ${linkHtml}
      ${attachHtml}`;
    const copyBtn = box.querySelector('[data-pb-trim-copy]');
    if (copyBtn) copyBtn.addEventListener('click', () => copyHash(rec.checksum));
    const attachBtn = box.querySelector('[data-pb-trim-attach]');
    if (attachBtn) {
      attachBtn.addEventListener('click', () => attachToCaseModal({
        item_type: 'recording',
        recording_id: rec.id,
        note: `Trimmed from ${camName(rec.camera_id)} (${rec.started_at})`,
      }));
    }
  }

  async function runTrimExport() {
    const status = pb.root && pb.root.querySelector('[data-pb-trim-status]');
    const camId = pb.selectedCams[0];
    if (!camId) { setStatus(status, 'Select a camera first', 'err'); return; }
    if (pb.trimIn == null || pb.trimOut == null || pb.trimOut <= pb.trimIn) {
      setStatus(status, 'Set both In and Out points (Out > In)', 'err');
      return;
    }
    const dur = pb.trimOut - pb.trimIn;
    if (dur < 1 || dur > 3600) {
      setStatus(status, 'Trim duration must be 1 to 3600 seconds', 'err');
      return;
    }
    const baseMs = dayStartMs(pb.date);
    const wm = !!pb.root.querySelector('[data-pb-watermark]').checked;
    const btn = pb.root.querySelector('[data-pb-trim-export]');
    btn.disabled = true;
    setStatus(status, 'Exporting trim…');
    try {
      const res = await api('/api/recordings/trim', {
        method: 'POST',
        body: JSON.stringify({
          camera_id: camId,
          start_iso: secToIso(pb.trimIn, baseMs),
          end_iso: secToIso(pb.trimOut, baseMs),
          watermark: wm,
        }),
      });
      const rec = await res.json();
      const signedUrl = rec.media_url || await refreshSignedUrl(rec.camera_id, null, rec.id);
      pb.trimResult = { rec, signedUrl };
      renderTrimResult();
      setStatus(status, `Exported clip #${rec.id}`, 'ok');
    } catch (e) {
      setStatus(status, e.message, 'err');
    } finally {
      btn.disabled = false;
    }
  }

  async function loadCalendar() {
    const seq = ++pb.calSeq;
    const camParam = pb.selectedCams.length === 1 ? `&camera_id=${encodeURIComponent(pb.selectedCams[0])}` : '';
    try {
      const res = await api(`/api/recordings/calendar?month=${encodeURIComponent(pb.month)}${camParam}`);
      const data = await res.json();
      if (seq !== pb.calSeq) return;
      pb.calDays.clear();
      for (const d of (data.days || [])) pb.calDays.set(d.date, d);
      renderCalendar();
    } catch (e) {
      if (seq === pb.calSeq) {
        const s = pb.root && pb.root.querySelector('[data-pb-status]');
        setStatus(s, e.message, 'err');
      }
    }
  }

  async function loadTimeline() {
    const seq = ++pb.tlSeq;
    clearStoryboards();
    pb.refreshedSegs.clear();
    const status = pb.root && pb.root.querySelector('[data-pb-status]');
    if (!pb.selectedCams.length) {
      pb.tracks = [];
      renderTimelineTracks();
      renderVideoGrid();
      return;
    }
    setStatus(status, 'Loading timeline…');
    try {
      const q = `camera_ids=${encodeURIComponent(pb.selectedCams.join(','))}&date=${encodeURIComponent(pb.date)}`;
      const res = await api(`/api/recordings/timeline?${q}`);
      const data = await res.json();
      if (seq !== pb.tlSeq) return;
      const baseMs = dayStartMs(pb.date);
      pb.tracks = (data.tracks || []).map((t) => ({
        camera_id: t.camera_id,
        camera_name: t.camera_name,
        events: t.events || [],
        bookmarks: t.bookmarks || [],
        segments: (t.segments || []).map((s) => {
          const rawStart = toDaySec(s.started_at, baseMs);
          const rawEnd = toDaySec(s.ended_at, baseMs);
          return {
            ...s,
            _rawStartSec: Number.isFinite(rawStart) ? rawStart : 0,
            _startSec: clamp(rawStart, 0, DAY_SEC),
            _endSec: clamp(rawEnd, 0, DAY_SEC),
          };
        }).filter((s) => s._endSec > s._startSec),
      }));
      // Jump playhead to the first available segment if current position is empty.
      const anyHere = pb.tracks.some((t) => findSegmentAt(t, pb.playheadSec));
      if (!anyHere) {
        const firstSeg = pb.tracks.flatMap((t) => t.segments).sort((a, b) => a._startSec - b._startSec)[0];
        if (firstSeg) pb.playheadSec = firstSeg._startSec;
      }
      renderTimelineTracks();
      renderTrimResult();
      syncVideosToPlayhead(true);
      const totalSegs = pb.tracks.reduce((n, t) => n + t.segments.length, 0);
      setStatus(status, `${totalSegs} segment${totalSegs === 1 ? '' : 's'} on ${pb.date}`, totalSegs ? 'ok' : '');
    } catch (e) {
      if (seq === pb.tlSeq) setStatus(status, e.message, 'err');
    }
  }

  async function loadRecordingsEnhanced(containerEl) {
    injectStyles();
    const target = resolveEl(containerEl, '#recordings-workbench');
    if (!target) return;
    pb.root = target;
    pb.renderSeq++;
    stopPlaybackLoop();
    clearStoryboards();

    if (!pb.selectedCams.length && camerasCache.length) {
      pb.selectedCams = [camerasCache[0].id];
    } else {
      pb.selectedCams = pb.selectedCams.filter((id) => camerasCache.some((c) => c.id === id)).slice(0, MAX_SYNC_CAMS);
      if (!pb.selectedCams.length && camerasCache.length) pb.selectedCams = [camerasCache[0].id];
    }

    const trimAllowed = can('manage_cameras');
    target.innerHTML = `
      <div class="pb-workbench">
        <div class="pb-top">
          <div class="pb-side">
            <div class="panel" style="margin-bottom:0">
              <div class="pb-cal-head">
                <button type="button" class="pb-icon-btn" data-cal-nav="-1" title="Previous month" aria-label="Previous month">${ICON.prev}</button>
                <strong data-pb-cal-title></strong>
                <button type="button" class="pb-icon-btn" data-cal-nav="1" title="Next month" aria-label="Next month">${ICON.next}</button>
              </div>
              <div class="pb-cal-grid" data-pb-cal-grid></div>
              <div class="pb-cal-legend">
                <span><i class="pb-cal-dot"></i>Recordings</span>
                <span><i class="pb-cal-dot ev"></i>Events</span>
              </div>
            </div>
            <div class="panel" style="margin-bottom:0">
              <div class="section-head">
                <h4>Sync Cameras (up to 4)</h4>
                <button type="button" class="mini secondary" data-pb-reload>Reload</button>
              </div>
              <div class="pb-cam-list" data-pb-cams></div>
            </div>
          </div>
          <div class="panel pb-player-card" style="margin-bottom:0">
            <div class="pb-video-grid" data-pb-video-grid data-count="1"></div>
            <div class="pb-transport">
              <button type="button" data-pb-play>Play</button>
              <button type="button" class="secondary" data-pb-step="-1">-1 frame</button>
              <button type="button" class="secondary" data-pb-step="1">+1 frame</button>
              <div class="pb-speed-group" role="group" aria-label="Playback speed">
                ${SPEED_STEPS.map((r) => `<button type="button" class="pb-pill" data-pb-speed="${r}">${r}x</button>`).join('')}
              </div>
              <span class="pb-muted">Actual: <strong class="mono" data-pb-rate-readout>1x</strong></span>
              <span class="pb-spacer"></span>
              <span class="pb-clock" data-pb-clock>${esc(pb.date)} 00:00:00 UTC</span>
              <button type="button" class="pb-icon-btn" data-pb-mute title="Unmute audio" aria-label="Unmute audio">${ICON.mute}</button>
              <button type="button" class="pb-icon-btn" data-pb-fs title="Toggle fullscreen" aria-label="Toggle fullscreen">${ICON.fs}</button>
            </div>
            <span class="status" data-pb-status></span>
          </div>
        </div>
        <div class="panel pb-tl-panel" style="margin-bottom:0">
          <div class="pb-tl-wrap" data-pb-tl-wrap></div>
          <div class="pb-tl-legend">
            <span><i style="background:var(--accent)"></i>Normal</span>
            <span><i style="background:var(--accent-2)"></i>Locked</span>
            <span><i style="background:var(--warn)"></i>Event</span>
            <span><i style="background:var(--ok)"></i>Bookmark</span>
            <span><i style="background:var(--crit)"></i>Playhead</span>
          </div>
          ${trimAllowed ? `
          <div class="pb-trim-bar">
            <button type="button" class="secondary mini" data-pb-set-in>Set In</button>
            <button type="button" class="secondary mini" data-pb-set-out>Set Out</button>
            <button type="button" class="secondary mini" data-pb-clear-trim>Clear</button>
            <span class="mono pb-muted" data-pb-trim-info>In: — · Out: —</span>
            <label class="inline-label"><input type="checkbox" data-pb-watermark> Watermark</label>
            <button type="button" class="mini" data-pb-trim-export>Export Trim</button>
            <span class="status" data-pb-trim-status></span>
          </div>
          <div class="pb-trim-result hidden" data-pb-trim-result></div>` : ''}
        </div>
      </div>`;

    target.querySelectorAll('[data-cal-nav]').forEach((btn) => {
      btn.addEventListener('click', () => {
        pb.month = shiftMonth(pb.month, Number(btn.dataset.calNav));
        loadCalendar();
      });
    });
    target.querySelector('[data-pb-reload]').addEventListener('click', () => { loadCalendar(); loadTimeline(); });
    target.querySelector('[data-pb-play]').addEventListener('click', togglePlay);
    target.querySelectorAll('[data-pb-step]').forEach((b) => {
      b.addEventListener('click', () => stepFrame(Number(b.dataset.pbStep)));
    });
    target.querySelectorAll('[data-pb-speed]').forEach((b) => {
      b.addEventListener('click', () => setSpeed(Number(b.dataset.pbSpeed)));
    });
    target.querySelector('[data-pb-mute]').addEventListener('click', () => {
      pb.muted = !pb.muted;
      syncVideosToPlayhead(false);
    });
    target.querySelector('[data-pb-fs]').addEventListener('click', () => {
      const vg = target.querySelector('[data-pb-video-grid]');
      if (!vg) return;
      if (document.fullscreenElement === vg) document.exitFullscreen().catch(() => {});
      else if (vg.requestFullscreen) vg.requestFullscreen().catch(() => {});
    });
    if (trimAllowed) {
      target.querySelector('[data-pb-set-in]').addEventListener('click', () => { pb.trimIn = pb.playheadSec; updateTransportUi(); });
      target.querySelector('[data-pb-set-out]').addEventListener('click', () => { pb.trimOut = pb.playheadSec; updateTransportUi(); });
      target.querySelector('[data-pb-clear-trim]').addEventListener('click', () => { pb.trimIn = null; pb.trimOut = null; pb.trimResult = null; renderTrimResult(); updateTransportUi(); });
      target.querySelector('[data-pb-trim-export]').addEventListener('click', runTrimExport);
    }

    renderCalendar();
    renderCameraSelector();
    renderVideoGrid();
    renderTimelineTracks();
    await Promise.allSettled([loadCalendar(), loadTimeline()]);
  }

  // ---- Detections gallery & 16x9 heatmap ----

  const det = {
    root: null,
    days: 7,
    cameraId: '',
    kind: 'all',
    q: '',
    lastHeatmap: null,
    snapshotUrls: [],
    renderSeq: 0,
  };

  function clearDetSnapshots() {
    for (const u of det.snapshotUrls) URL.revokeObjectURL(u);
    det.snapshotUrls = [];
  }

  function heatColor(v, isDark) {
    if (v <= 0) return isDark ? 'rgba(32, 43, 55, 0.55)' : 'rgba(238, 242, 246, 0.85)';
    const t = clamp(v, 0, 1);
    const stops = [
      [15, 118, 110],  // clinical teal
      [217, 119, 6],   // amber
      [190, 18, 60],   // crimson
    ];
    const p = t < 0.5 ? t * 2 : (t - 0.5) * 2;
    const a = t < 0.5 ? stops[0] : stops[1];
    const b = t < 0.5 ? stops[1] : stops[2];
    const r = Math.round(a[0] + (b[0] - a[0]) * p);
    const g = Math.round(a[1] + (b[1] - a[1]) * p);
    const bl = Math.round(a[2] + (b[2] - a[2]) * p);
    const alpha = (0.28 + t * 0.72).toFixed(2);
    return `rgba(${r},${g},${bl},${alpha})`;
  }

  function drawHeatmap(data) {
    const canvas = det.root && det.root.querySelector('[data-dt-heatmap]');
    if (!canvas || !data) return;
    const cols = Number(data.cols) || 16;
    const rows = Number(data.rows) || 9;
    const grid = Array.isArray(data.grid) ? data.grid : [];
    const dpr = Math.min(2, window.devicePixelRatio || 1);
    const cssW = 640;
    const cssH = 360;
    canvas.width = cssW * dpr;
    canvas.height = cssH * dpr;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;
    ctx.scale(dpr, dpr);

    const cs = getComputedStyle(document.documentElement);
    const isDark = document.documentElement.dataset.theme === 'dark';
    const bg = cs.getPropertyValue('--surface').trim() || '#ffffff';
    const muted = cs.getPropertyValue('--muted').trim() || '#4d5c71';
    const rule = cs.getPropertyValue('--hairline').trim() || '#e2e8f0';

    ctx.fillStyle = bg;
    ctx.fillRect(0, 0, cssW, cssH);
    const padL = 34, padB = 22, padT = 8, padR = 24;
    const plotW = cssW - padL - padR;
    const plotH = cssH - padT - padB;
    const cw = plotW / cols;
    const ch = plotH / rows;

    for (let r = 0; r < rows; r++) {
      const row = grid[r] || [];
      for (let c = 0; c < cols; c++) {
        ctx.fillStyle = heatColor(Number(row[c]) || 0, isDark);
        ctx.fillRect(padL + c * cw, padT + r * ch, cw, ch);
      }
    }
    ctx.strokeStyle = rule;
    ctx.lineWidth = 1;
    for (let c = 0; c <= cols; c++) {
      const x = Math.round(padL + c * cw) + 0.5;
      ctx.beginPath(); ctx.moveTo(x, padT); ctx.lineTo(x, padT + plotH); ctx.stroke();
    }
    for (let r = 0; r <= rows; r++) {
      const y = Math.round(padT + r * ch) + 0.5;
      ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(padL + plotW, y); ctx.stroke();
    }
    ctx.fillStyle = muted;
    ctx.font = '10px ui-monospace, Consolas, monospace';
    ctx.textAlign = 'center';
    for (let c = 0; c <= cols; c += 4) {
      const pct = `${Math.round((c / cols) * 100)}%`;
      ctx.fillText(pct, padL + c * cw, cssH - 6);
    }
    ctx.textAlign = 'right';
    ctx.textBaseline = 'middle';
    for (let r = 0; r <= rows; r += 3) {
      const pct = `${Math.round((r / rows) * 100)}%`;
      ctx.fillText(pct, padL - 5, padT + r * ch);
    }
  }

  async function refreshDetectionsData() {
    if (!det.root) return;
    const seq = ++det.renderSeq;
    clearDetSnapshots();
    const status = det.root.querySelector('[data-dt-status]');
    setStatus(status, 'Loading detections…');

    const camQ = det.cameraId ? `&camera_id=${encodeURIComponent(det.cameraId)}` : '';
    const kindQ = det.kind && det.kind !== 'all' ? `&kind=${encodeURIComponent(det.kind)}` : '';
    const qParam = det.q.trim() ? `&q=${encodeURIComponent(det.q.trim())}` : '';

    try {
      const [sumRes, hmRes, listRes] = await Promise.all([
        api(`/api/analytics/summary?days=${det.days}${camQ}`),
        api(`/api/analytics/heatmap?days=${det.days}${camQ}`),
        api(`/api/detections?limit=200${camQ}${kindQ}${qParam}`),
      ]);
      const [summary, heatmap, detections] = await Promise.all([sumRes.json(), hmRes.json(), listRes.json()]);
      if (seq !== det.renderSeq) return;

      // Summary bar
      const sumEl = det.root.querySelector('[data-dt-summary]');
      if (sumEl) {
        const topCam = (summary.by_camera || [])[0];
        const kindEntries = Object.entries(summary.by_kind || {}).sort((a, b) => b[1] - a[1]).slice(0, 4);
        sumEl.innerHTML = `
          <div class="dt-kpi"><dt>Total (${det.days}d)</dt><dd>${Number(summary.total_events) || 0}</dd></div>
          <div class="dt-kpi"><dt>Top Camera</dt><dd>${topCam ? esc(topCam.camera_name || camName(topCam.camera_id)) : '—'}</dd>${topCam ? `<small>${Number(topCam.total)} events</small>` : ''}</div>
          ${kindEntries.map(([k, n]) => `<div class="dt-kpi"><dt>${esc(k)}</dt><dd>${Number(n)}</dd></div>`).join('')}`;
      }

      // Heatmap
      det.lastHeatmap = heatmap;
      drawHeatmap(heatmap);
      const hmMeta = det.root.querySelector('[data-dt-hm-meta]');
      if (hmMeta) {
        hmMeta.textContent = `${Number(heatmap.located_events) || 0} located / ${Number(heatmap.total_events) || 0} total events (${det.days}d)`;
      }
      const hmNote = det.root.querySelector('[data-dt-hm-note]');
      if (hmNote) {
        const est = Number(heatmap.estimated_events) || 0;
        hmNote.classList.toggle('hidden', est <= 0);
        hmNote.textContent = est > 0
          ? `${est} of ${Number(heatmap.located_events) || est} plotted positions are estimated from zone centers or motion spread.`
          : '';
      }

      // Filter detections client-side by days so cards align with summary & heatmap.
      const cutoffMs = Date.now() - det.days * DAY_SEC * 1000;
      const filtered = (detections || []).filter((d) => {
        const t = Date.parse(d.created_at);
        return !Number.isFinite(t) || t >= cutoffMs;
      });

      const cardsEl = det.root.querySelector('[data-dt-cards]');
      const allowAttach = canEditCases();
      if (!filtered.length) {
        cardsEl.innerHTML = '<div class="pb-empty panel">No detections matching current filters.</div>';
      } else {
        cardsEl.innerHTML = filtered.map((d) => {
          const conf = d.confidence != null ? ` · ${Math.round(Number(d.confidence) * 100)}%` : '';
          const lbl = d.label ? `<span class="badge">${esc(d.label)}${esc(conf)}</span>` : (conf ? `<span class="badge">${esc(conf.slice(3))}</span>` : '');
          const attachBtn = allowAttach
            ? `<button type="button" class="mini" data-dt-attach="${Number(d.id)}" data-dt-kind="${esc(d.kind)}" data-dt-cam="${esc(d.camera_name || camName(d.camera_id))}">Attach to Case</button>`
            : '';
          return `<article class="dt-card">
            <div class="dt-snap" data-dt-snap="${d.snapshot_url ? esc(d.snapshot_url) : ''}">${ICON.cam}</div>
            <div class="dt-card-body">
              <div class="dt-card-head">
                <span class="badge ${kindBadgeCls(d.kind)}">${esc(d.kind)}</span>
                ${lbl}
              </div>
              <strong>${esc(d.camera_name || camName(d.camera_id))}</strong>
              <div class="dt-card-meta mono">${esc(fmtClock(d.created_at))} UTC</div>
              ${d.detail ? `<div class="dt-card-detail">${esc(d.detail)}</div>` : ''}
              ${attachBtn ? `<div class="dt-card-foot">${attachBtn}</div>` : ''}
            </div>
          </article>`;
        }).join('');

        cardsEl.querySelectorAll('[data-dt-attach]').forEach((btn) => {
          btn.addEventListener('click', () => attachToCaseModal({
            item_type: 'event',
            event_id: Number(btn.dataset.dtAttach),
            note: `${btn.dataset.dtKind} on ${btn.dataset.dtCam}`,
          }));
        });

        // Deduplicate snapshot fetches per unique snapshot_url in this batch.
        const urlMap = new Map();
        cardsEl.querySelectorAll('[data-dt-snap]').forEach((box) => {
          const u = box.dataset.dtSnap;
          if (!u) return;
          if (!urlMap.has(u)) urlMap.set(u, []);
          urlMap.get(u).push(box);
        });
        for (const [u, boxes] of urlMap.entries()) {
          authBlob(u).then((blob) => {
            const objUrl = URL.createObjectURL(blob);
            if (seq !== det.renderSeq) { URL.revokeObjectURL(objUrl); return; }
            det.snapshotUrls.push(objUrl);
            for (const box of boxes) {
              box.innerHTML = `<img src="${esc(objUrl)}" alt="Detection snapshot">`;
            }
          }).catch(() => { /* keep placeholder icon */ });
        }
      }
      const capNote = (detections || []).length >= 200 ? ' (latest 200 scanned)' : '';
      setStatus(status, `${filtered.length} detections${capNote}`, 'ok');
    } catch (e) {
      if (seq === det.renderSeq) setStatus(status, e.message, 'err');
    }
  }

  async function loadDetectionsTab(containerEl) {
    injectStyles();
    const target = resolveEl(containerEl, '#tab-detections');
    if (!target) return;
    det.root = target;

    const camOpts = ['<option value="">All cameras</option>']
      .concat(camerasCache.map((c) => `<option value="${esc(c.id)}"${det.cameraId === c.id ? ' selected' : ''}>${esc(c.name)}</option>`))
      .join('');

    target.innerHTML = `
      <div class="toolbar">
        <label class="inline-label">Camera <select data-dt-cam>${camOpts}</select></label>
        <div class="pb-speed-group" role="group" aria-label="Time range">
          ${[1, 7, 30].map((d) => `<button type="button" class="pb-pill${det.days === d ? ' active' : ''}" data-dt-days="${d}">${d}d</button>`).join('')}
        </div>
        <input type="search" data-dt-search placeholder="Filter detail or label…" value="${esc(det.q)}" style="max-width:220px">
        <button type="button" class="secondary" data-dt-refresh>Refresh</button>
        <span class="status" data-dt-status></span>
      </div>
      <dl class="dt-summary" data-dt-summary></dl>
      <div class="dt-chips" data-dt-chips>
        ${DETECTION_KINDS.map((k) => `<button type="button" class="pb-pill${det.kind === k ? ' active' : ''}" data-dt-kind="${k}">${esc(k)}</button>`).join('')}
      </div>
      <div class="panel dt-hm-wrap">
        <div class="section-head">
          <h3>Spatial Activity Heatmap (16×9)</h3>
          <span class="pb-muted mono" data-dt-hm-meta>—</span>
        </div>
        <canvas class="dt-hm-canvas" data-dt-heatmap aria-label="16 by 9 detection activity heatmap"></canvas>
        <div class="dt-hm-legend">
          <span>Low</span><span class="dt-hm-ramp"></span><span>High</span>
        </div>
        <div class="dt-hm-note hidden" data-dt-hm-note></div>
      </div>
      <div class="dt-cards" data-dt-cards></div>`;

    target.querySelector('[data-dt-cam]').addEventListener('change', (e) => { det.cameraId = e.target.value; refreshDetectionsData(); });
    target.querySelectorAll('[data-dt-days]').forEach((b) => {
      b.addEventListener('click', () => {
        det.days = Number(b.dataset.dtDays);
        target.querySelectorAll('[data-dt-days]').forEach((x) => x.classList.toggle('active', x === b));
        refreshDetectionsData();
      });
    });
    target.querySelectorAll('[data-dt-kind]').forEach((b) => {
      b.addEventListener('click', () => {
        det.kind = b.dataset.dtKind;
        target.querySelectorAll('[data-dt-kind]').forEach((x) => x.classList.toggle('active', x === b));
        refreshDetectionsData();
      });
    });
    const search = target.querySelector('[data-dt-search]');
    search.addEventListener('keydown', (e) => { if (e.key === 'Enter') { det.q = search.value; refreshDetectionsData(); } });
    target.querySelector('[data-dt-refresh]').addEventListener('click', () => { det.q = search.value; refreshDetectionsData(); });

    await refreshDetectionsData();
  }

  // ---- Cases & Chain-of-Custody ----

  const cs = {
    root: null,
    cases: [],
    statusFilter: 'all',
    selectedId: null,
    detail: null,
    audit: null,
    showNewForm: false,
    renderSeq: 0,
  };

  async function refreshCaseList() {
    if (!cs.root) return;
    const res = await api('/api/cases');
    cs.cases = await res.json();
    renderCaseList();
  }

  function renderCaseList() {
    const listEl = cs.root && cs.root.querySelector('[data-cs-list]');
    if (!listEl) return;
    const filtered = cs.cases.filter((c) => cs.statusFilter === 'all' || c.status === cs.statusFilter);
    if (!filtered.length) {
      listEl.innerHTML = '<div class="pb-empty">No cases found.</div>';
      return;
    }
    listEl.innerHTML = filtered.map((c) => {
      const tags = String(c.tags || '').split(',').map((t) => t.trim()).filter(Boolean)
        .map((t) => `<span class="cs-tag">${esc(t)}</span>`).join('');
      return `<button type="button" class="cs-item${Number(c.id) === Number(cs.selectedId) ? ' active' : ''}" data-cs-pick="${Number(c.id)}">
        <div class="cs-item-head">
          <span class="cs-item-title">#${Number(c.id)} ${esc(c.title)}</span>
          <span class="badge ${statusBadgeCls(c.status)}">${esc(c.status)}</span>
        </div>
        ${tags ? `<div class="cs-tags">${tags}</div>` : ''}
        <div class="cs-item-meta"><span>${esc(c.created_by)}</span><span class="mono">${esc(fmtClock(c.updated_at).slice(0, 16))}</span></div>
      </button>`;
    }).join('');
    listEl.querySelectorAll('[data-cs-pick]').forEach((btn) => {
      btn.addEventListener('click', () => {
        cs.selectedId = Number(btn.dataset.csPick);
        renderCaseList();
        loadCaseDetail(cs.selectedId);
      });
    });
  }

  async function loadCaseDetail(caseId) {
    const pane = cs.root && cs.root.querySelector('[data-cs-detail]');
    if (!pane) return;
    if (!caseId) {
      pane.innerHTML = '<div class="pb-empty">Select a case to inspect details, attached evidence, and chain-of-custody audit trail.</div>';
      return;
    }
    const seq = ++cs.renderSeq;
    pane.innerHTML = '<div class="pb-empty">Loading case…</div>';
    try {
      const [detRes, audRes] = await Promise.all([
        api(`/api/cases/${caseId}`),
        api(`/api/cases/${caseId}/audit`),
      ]);
      const [detail, audit] = await Promise.all([detRes.json(), audRes.json()]);
      if (seq !== cs.renderSeq) return;
      cs.detail = detail;
      cs.audit = audit;
      renderCaseDetail();
    } catch (e) {
      if (seq === cs.renderSeq) pane.innerHTML = `<div class="error">${esc(e.message)}</div>`;
    }
  }

  function renderCaseDetail() {
    const pane = cs.root && cs.root.querySelector('[data-cs-detail]');
    if (!pane || !cs.detail) return;
    const c = cs.detail.case;
    const items = cs.detail.items || [];
    const auditEntries = (cs.audit && cs.audit.entries) || [];
    const valid = !!(cs.audit ? cs.audit.valid : cs.detail.audit_valid);
    const canDelete = can('manage_system') || (currentUser && currentUser.username === c.created_by);
    const allowEditItems = canEditCases();

    const itemsRows = items.length ? items.map((it) => {
      const ref = it.recording_id != null ? `rec #${Number(it.recording_id)}`
        : (it.event_id != null ? `evt #${Number(it.event_id)}` : '—');
      const hashCell = it.sha256
        ? `<span class="pb-mono-clip">${esc(shortHash(it.sha256))}</span> <button type="button" class="mini secondary" data-cs-copy-hash="${esc(it.sha256)}">Copy</button>`
        : '<span class="pb-muted">—</span>';
      return `<tr>
        <td><span class="badge">${esc(it.item_type)}</span></td>
        <td class="mono">${esc(ref)}</td>
        <td>${esc(it.note || '—')}</td>
        <td>${hashCell}</td>
        <td>${esc(it.added_by)}</td>
        <td class="mono">${esc(fmtClock(it.created_at))}</td>
        <td>${allowEditItems ? `<button type="button" class="mini danger" data-cs-rm-item="${Number(it.id)}">Remove</button>` : ''}</td>
      </tr>`;
    }).join('') : '<tr><td colspan="7" class="pb-empty">No attached items.</td></tr>';

    const auditRows = auditEntries.length ? auditEntries.map((a) => `<tr>
      <td class="mono">${esc(fmtClock(a.created_at))}</td>
      <td><span class="badge">${esc(a.action)}</span></td>
      <td>${esc(a.actor)}</td>
      <td class="pb-mono-clip">${esc(a.detail || '—')}</td>
      <td class="pb-mono-clip">${esc(shortHash(a.entry_hash))}</td>
    </tr>`).join('') : '<tr><td colspan="5" class="pb-empty">No audit entries found.</td></tr>';

    pane.innerHTML = `
      <div class="section-head">
        <div>
          <h3 style="display:inline-flex;align-items:center;gap:8px">
            Case #${Number(c.id)}: ${esc(c.title)}
            <span class="badge ${statusBadgeCls(c.status)}">${esc(c.status)}</span>
          </h3>
        </div>
        <div class="form-actions">
          <span class="cs-integrity">
            <span class="badge ${valid ? 'ok' : 'crit'}">${valid ? 'Chain valid' : 'Chain broken'}</span>
          </span>
          <button type="button" class="secondary mini" data-cs-export>Export Manifest</button>
          <button type="button" class="secondary mini" data-cs-reload>Refresh</button>
        </div>
      </div>

      <form class="form-grid compact-form" data-cs-edit-form>
        <label>Title <input name="title" required maxlength="200" value="${esc(c.title)}"></label>
        <label>Status
          <select name="status">
            <option value="open"${c.status === 'open' ? ' selected' : ''}>open</option>
            <option value="closed"${c.status === 'closed' ? ' selected' : ''}>closed</option>
            <option value="archived"${c.status === 'archived' ? ' selected' : ''}>archived</option>
          </select>
        </label>
        <label>Tags (comma separated) <input name="tags" maxlength="500" value="${esc(c.tags)}"></label>
        <label class="full">Description <textarea name="description" maxlength="10000">${esc(c.description)}</textarea></label>
        <div class="form-actions full">
          <button type="submit">Save Changes</button>
          ${canDelete ? '<button type="button" class="danger" data-cs-delete>Delete Case</button>' : ''}
          <span class="status" data-cs-detail-status></span>
        </div>
      </form>

      <div class="cs-section">
        <h4>Attached Evidence &amp; Notes (${items.length})</h4>
        ${allowEditItems ? `
        <form class="cs-add-item" data-cs-item-form>
          <select name="item_type">
            <option value="note">note</option>
            <option value="recording">recording</option>
            <option value="event">event</option>
          </select>
          <input name="target_id" type="number" min="1" placeholder="ID (optional)" disabled>
          <input name="note" maxlength="10000" placeholder="Note or evidence description">
          <button type="submit">Add</button>
        </form>` : ''}
        <div class="cs-table-wrap">
          <table>
            <thead><tr><th>Type</th><th>Ref</th><th>Note</th><th>SHA-256</th><th>Added by</th><th>Time (UTC)</th><th></th></tr></thead>
            <tbody>${itemsRows}</tbody>
          </table>
        </div>
      </div>

      <div class="cs-section">
        <div class="section-head">
          <h4>Chain-of-Custody Audit Log (${auditEntries.length})</h4>
          <span class="badge ${valid ? 'ok' : 'crit'}">${valid ? 'Integrity verified' : 'Integrity mismatch'}</span>
        </div>
        <div class="cs-table-wrap">
          <table>
            <thead><tr><th>Time (UTC)</th><th>Action</th><th>Actor</th><th>Detail</th><th>Entry Hash</th></tr></thead>
            <tbody>${auditRows}</tbody>
          </table>
        </div>
      </div>`;

    const st = pane.querySelector('[data-cs-detail-status]');
    pane.querySelector('[data-cs-reload]').addEventListener('click', () => loadCaseDetail(c.id));
    pane.querySelector('[data-cs-export]').addEventListener('click', async () => {
      try {
        const blob = await authBlob(`/api/cases/${c.id}/export`);
        downloadBlob(blob, `case-${c.id}-manifest.json`);
        setStatus(st, 'Manifest exported', 'ok');
        loadCaseDetail(c.id);
      } catch (e) { setStatus(st, e.message, 'err'); }
    });
    pane.querySelector('[data-cs-edit-form]').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      try {
        await api(`/api/cases/${c.id}`, {
          method: 'PUT',
          body: JSON.stringify({
            title: String(fd.get('title') || '').trim(),
            status: String(fd.get('status') || 'open'),
            tags: String(fd.get('tags') || '').trim(),
            description: String(fd.get('description') || ''),
          }),
        });
        showToast('Case updated', 'ok');
        await refreshCaseList();
        await loadCaseDetail(c.id);
      } catch (err) { setStatus(st, err.message, 'err'); }
    });
    const delBtn = pane.querySelector('[data-cs-delete]');
    if (delBtn) {
      delBtn.addEventListener('click', async () => {
        if (!confirm(`Delete case #${c.id} "${c.title}"? The audit trail will be retained.`)) return;
        try {
          await api(`/api/cases/${c.id}`, { method: 'DELETE' });
          showToast(`Deleted case #${c.id}`, 'ok');
          cs.selectedId = null;
          cs.detail = null;
          cs.audit = null;
          await refreshCaseList();
          await loadCaseDetail(null);
        } catch (err) { setStatus(st, err.message, 'err'); }
      });
    }
    pane.querySelectorAll('[data-cs-copy-hash]').forEach((b) => {
      b.addEventListener('click', () => copyHash(b.dataset.csCopyHash));
    });
    pane.querySelectorAll('[data-cs-rm-item]').forEach((b) => {
      b.addEventListener('click', async () => {
        if (!confirm('Remove this item from the case?')) return;
        try {
          await api(`/api/cases/${c.id}/items/${b.dataset.csRmItem}`, { method: 'DELETE' });
          await loadCaseDetail(c.id);
        } catch (err) { setStatus(st, err.message, 'err'); }
      });
    });
    const itemForm = pane.querySelector('[data-cs-item-form]');
    if (itemForm) {
      const typeSel = itemForm.querySelector('[name="item_type"]');
      const idInp = itemForm.querySelector('[name="target_id"]');
      const syncIdInput = () => {
        const isNote = typeSel.value === 'note';
        idInp.disabled = isNote;
        idInp.required = !isNote;
        idInp.placeholder = isNote ? '—' : (typeSel.value === 'recording' ? 'Recording ID' : 'Event ID');
        if (isNote) idInp.value = '';
      };
      typeSel.addEventListener('change', syncIdInput);
      syncIdInput();
      itemForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        const fd = new FormData(itemForm);
        const item_type = String(fd.get('item_type') || 'note');
        const body = { item_type, note: String(fd.get('note') || '').trim() };
        const rawId = Number(fd.get('target_id'));
        if (item_type === 'recording') body.recording_id = rawId;
        if (item_type === 'event') body.event_id = rawId;
        try {
          await api(`/api/cases/${c.id}/items`, { method: 'POST', body: JSON.stringify(body) });
          await loadCaseDetail(c.id);
        } catch (err) { setStatus(st, err.message, 'err'); }
      });
    }
  }

  async function loadCasesTab(containerEl) {
    injectStyles();
    const target = resolveEl(containerEl, '#tab-cases');
    if (!target) return;
    cs.root = target;

    if (!can('manage_cameras')) {
      target.innerHTML = `<div class="panel"><h3>Access Restricted</h3><p class="pb-muted">Viewing and managing cases requires the <code>manage_cameras</code> capability.</p></div>`;
      return;
    }

    target.innerHTML = `
      <div class="cs-layout">
        <div class="panel" style="margin-bottom:0">
          <div class="section-head">
            <h3>Cases</h3>
            <button type="button" class="mini" data-cs-toggle-new>+ New Case</button>
          </div>
          <div class="pb-speed-group" role="group" aria-label="Case status filter">
            ${['all', 'open', 'closed', 'archived'].map((s) => `<button type="button" class="pb-pill${cs.statusFilter === s ? ' active' : ''}" data-cs-status="${s}">${s}</button>`).join('')}
          </div>
          <form class="cs-new-form${cs.showNewForm ? '' : ' hidden'}" data-cs-new-form>
            <label>Title <input name="title" required maxlength="200" placeholder="Incident title"></label>
            <label>Tags <input name="tags" maxlength="500" placeholder="north-gate, review"></label>
            <label>Description <textarea name="description" maxlength="10000" rows="2"></textarea></label>
            <div class="form-actions">
              <button type="submit" class="mini">Create</button>
              <button type="button" class="mini secondary" data-cs-new-cancel>Cancel</button>
              <span class="status" data-cs-new-status></span>
            </div>
          </form>
          <div class="cs-list" data-cs-list><div class="pb-empty">Loading cases…</div></div>
        </div>
        <div class="panel" style="margin-bottom:0" data-cs-detail>
          <div class="pb-empty">Select a case to inspect details, attached evidence, and chain-of-custody audit trail.</div>
        </div>
      </div>`;

    const newForm = target.querySelector('[data-cs-new-form]');
    target.querySelector('[data-cs-toggle-new]').addEventListener('click', () => {
      cs.showNewForm = !cs.showNewForm;
      newForm.classList.toggle('hidden', !cs.showNewForm);
    });
    target.querySelector('[data-cs-new-cancel]').addEventListener('click', () => {
      cs.showNewForm = false;
      newForm.classList.add('hidden');
    });
    target.querySelectorAll('[data-cs-status]').forEach((btn) => {
      btn.addEventListener('click', () => {
        cs.statusFilter = btn.dataset.csStatus;
        target.querySelectorAll('[data-cs-status]').forEach((x) => x.classList.toggle('active', x === btn));
        renderCaseList();
      });
    });
    newForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(newForm);
      const st = newForm.querySelector('[data-cs-new-status]');
      try {
        const res = await api('/api/cases', {
          method: 'POST',
          body: JSON.stringify({
            title: String(fd.get('title') || '').trim(),
            tags: String(fd.get('tags') || '').trim(),
            description: String(fd.get('description') || ''),
          }),
        });
        const created = await res.json();
        newForm.reset();
        cs.showNewForm = false;
        newForm.classList.add('hidden');
        cs.selectedId = created.id;
        showToast(`Created case #${created.id}`, 'ok');
        await refreshCaseList();
        await loadCaseDetail(created.id);
      } catch (err) { setStatus(st, err.message, 'err'); }
    });

    try {
      await refreshCaseList();
      if (!cs.selectedId && cs.cases.length) cs.selectedId = cs.cases[0].id;
      renderCaseList();
      await loadCaseDetail(cs.selectedId);
    } catch (e) {
      target.querySelector('[data-cs-list]').innerHTML = `<div class="error">${esc(e.message)}</div>`;
    }
  }

  // ---- Attach to Case modal ----

  let modalEl = null;

  async function attachToCaseModal({ item_type, recording_id, event_id, note } = {}) {
    injectStyles();
    if (!canEditCases()) {
      showToast('Permission required to attach items to cases', 'err');
      return;
    }
    if (modalEl) { modalEl.remove(); modalEl = null; }
    const dlg = document.createElement('dialog');
    dlg.className = 'rc-dialog';
    const refText = item_type === 'recording' ? `Recording #${Number(recording_id)}`
      : (item_type === 'event' ? `Event #${Number(event_id)}` : 'Note');
    const canList = can('manage_cameras');
    dlg.innerHTML = `
      <div class="rc-dialog-head">
        <h2>Attach to Case</h2>
        <button type="button" class="pb-icon-btn" data-m-close title="Close" aria-label="Close">${ICON.close}</button>
      </div>
      <div class="rc-dialog-body">
        <p class="pb-muted" style="margin:0 0 10px">Item: <strong>${esc(refText)}</strong></p>
        <form class="form-grid compact-form" data-m-form>
          ${canList ? `
          <label class="full">Open Case
            <select name="case_id" data-m-cases><option value="">Loading cases…</option></select>
          </label>` : `
          <label class="full">Existing Case ID (leave blank to create new)
            <input name="case_id" type="number" min="1" placeholder="e.g. 1">
          </label>`}
          <label class="full">Or create new case title
            <input name="new_title" maxlength="200" placeholder="Optional: new case title">
          </label>
          <label class="full">Note
            <textarea name="note" maxlength="10000" rows="2">${esc(note || '')}</textarea>
          </label>
          <div class="form-actions full">
            <button type="submit">Attach</button>
            <button type="button" class="secondary" data-m-cancel>Cancel</button>
            <span class="status" data-m-status></span>
          </div>
        </form>
      </div>`;
    document.body.appendChild(dlg);
    modalEl = dlg;

    const close = () => {
      try { dlg.close(); } catch (e) { /* ignore */ }
      dlg.remove();
      if (modalEl === dlg) modalEl = null;
    };
    dlg.querySelector('[data-m-close]').addEventListener('click', close);
    dlg.querySelector('[data-m-cancel]').addEventListener('click', close);
    dlg.addEventListener('cancel', (e) => { e.preventDefault(); close(); });

    if (canList) {
      try {
        const res = await api('/api/cases');
        const rows = await res.json();
        const open = (rows || []).filter((c) => c.status === 'open');
        const sel = dlg.querySelector('[data-m-cases]');
        if (sel) {
          sel.innerHTML = open.length
            ? open.map((c) => `<option value="${Number(c.id)}">#${Number(c.id)} ${esc(c.title)}</option>`).join('')
            : '<option value="">No open cases — enter new title below</option>';
        }
      } catch (e) {
        const sel = dlg.querySelector('[data-m-cases]');
        if (sel) sel.innerHTML = '<option value="">Failed to load cases</option>';
      }
    }

    dlg.querySelector('[data-m-form]').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      const st = dlg.querySelector('[data-m-status]');
      const newTitle = String(fd.get('new_title') || '').trim();
      let caseId = Number(fd.get('case_id')) || 0;
      try {
        if (newTitle) {
          const cRes = await api('/api/cases', {
            method: 'POST',
            body: JSON.stringify({ title: newTitle, description: '', tags: '' }),
          });
          caseId = (await cRes.json()).id;
        }
        if (!caseId) { setStatus(st, 'Select an open case or enter a new case title', 'err'); return; }
        const body = { item_type: item_type || 'note', note: String(fd.get('note') || '').trim() };
        if (body.item_type === 'recording') body.recording_id = Number(recording_id);
        if (body.item_type === 'event') body.event_id = Number(event_id);
        await api(`/api/cases/${caseId}/items`, { method: 'POST', body: JSON.stringify(body) });
        showToast(`Attached to case #${caseId}`, 'ok');
        close();
        if (cs.root && !cs.root.classList.contains('hidden')) {
          await refreshCaseList();
          if (Number(cs.selectedId) === Number(caseId)) await loadCaseDetail(caseId);
        }
      } catch (err) {
        setStatus(st, err.message, 'err');
      }
    });

    if (typeof dlg.showModal === 'function') dlg.showModal();
    else dlg.setAttribute('open', '');
  }

  // ---- init ----

  let themeObserver = null;

  function init() {
    injectStyles();
    if (!themeObserver && typeof MutationObserver !== 'undefined') {
      themeObserver = new MutationObserver(() => {
        if (det.lastHeatmap && det.root && det.root.isConnected) drawHeatmap(det.lastHeatmap);
      });
      themeObserver.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
    }
  }

  function cleanup() {
    stopPlaybackLoop();
    pb.videoEls.forEach((slot) => {
      try { slot.video.pause(); slot.video.removeAttribute('src'); slot.video.load(); } catch (e) { /* ignore */ }
    });
    clearStoryboards();
    clearDetSnapshots();
    if (modalEl) {
      try { if (typeof modalEl.close === 'function') modalEl.close(); } catch (e) { /* ignore */ }
      modalEl.remove();
      modalEl = null;
    }
  }

  window.RcamPlayback = {
    init,
    loadRecordingsEnhanced,
    loadDetectionsTab,
    loadCasesTab,
    attachToCaseModal,
    refreshSignedUrl,
    cleanup,
  };
})();
