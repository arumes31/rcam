'use strict';

// Operator operations: live event stream, alarm queue, instant replay, live hub,
// guard tours, saved workspace and command palette.
// Uses the app.js globals ($, esc, api, can, ...) at call time only.
(() => {
  const BACKGROUND = { 'X-Rcam-Background': '1' }; // must not keep an idle session alive
  const RETRY_MIN_MS = 2000;
  const RETRY_MAX_MS = 30000;
  const SILENCE_MS = 45000; // the server sends a keep-alive every 15 s
  const ALARM_LIMIT = 300;
  const TOAST_PREF = 'rcam_ops_toasts';
  const CRITICAL_KINDS = new Set(['intrusion', 'smoke', 'glass_break', 'audio_alarm', 'tamper', 'camera_lost']);
  const STATUS_CLASS = { open: 'crit', acked: 'ok', snoozed: 'warn', closed: '' };
  const STATUS_TEXT = { open: 'Open', acked: 'Acknowledged', snoozed: 'Snoozed', closed: 'Closed' };
  const FEED_TEXT = { on: 'Feed live', wait: 'Feed reconnecting', off: 'Feed offline' };

  // ---- styles ----

  const STYLES = `
.ops-sr { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }
.ops-search kbd { padding: 0 5px; background: var(--surface-2); border: 1px solid var(--border); border-radius: var(--radius); color: var(--muted); font: 600 11px/1.5 var(--mono); }
.ops-feed { display: inline-flex; align-items: center; gap: 6px; padding: 2px 8px; border: 1px solid var(--border); border-radius: var(--radius); background: var(--surface); color: var(--muted); font-size: 11.5px; white-space: nowrap; }
.ops-feed i { flex: none; width: 7px; height: 7px; border-radius: 50%; background: var(--tick); }
.ops-feed[data-state="on"] i { background: var(--ok); }
.ops-feed[data-state="wait"] i { background: var(--warn); }
.ops-nav-badge { position: absolute; right: 12px; padding: 0 6px; border-radius: var(--radius); background: var(--crit); color: var(--surface); font: 600 11px/1.6 var(--font); font-variant-numeric: tabular-nums; }
.rail-collapsed .ops-nav-badge { top: 1px; right: 1px; padding: 0 3px; font-size: 9.5px; }

.ops-livebar { display: flex; flex-wrap: wrap; align-items: center; gap: 6px 16px; margin-bottom: var(--gap); padding: 7px 10px; background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); }
.ops-group { display: flex; flex-wrap: wrap; align-items: center; gap: 4px 6px; color: var(--muted); font-size: 12px; }
.ops-group .mini { margin: 0; }

.ops-filters { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 14px; margin-bottom: 10px; }
.ops-filters label { display: inline-flex; align-items: center; gap: 6px; color: var(--muted); font-size: 12px; }
.ops-filters [type="search"] { width: 230px; }
.ops-scroll { overflow-x: auto; }
.ops-scroll td { vertical-align: top; }
.ops-alarms td { overflow-wrap: anywhere; }
.ops-alarms .ops-time { white-space: nowrap; }
.ops-alarms .ops-act { min-width: 250px; }
.ops-alarms .ops-act input { width: 100%; margin-bottom: 4px; }
.ops-sub { display: block; color: var(--muted); font-size: 11.5px; }

.rc-dialog.ops-wide { width: 860px; }
.ops-video { display: block; width: 100%; max-height: 62vh; background: var(--well); }
.ops-warm { display: grid; grid-template-columns: repeat(auto-fill, minmax(180px, 1fr)); gap: 4px 12px; max-height: 180px; margin: 10px 0; padding: 8px 10px; overflow: auto; border: 1px solid var(--border); border-radius: var(--radius); }
.ops-warm legend { padding: 0 4px; color: var(--muted); font-size: 12px; }
.ops-warm label { display: flex; align-items: center; gap: 6px; min-width: 0; font-size: 12.5px; overflow-wrap: anywhere; }
.ops-step { display: flex; flex-wrap: wrap; align-items: end; gap: 6px 10px; margin: 8px 0; padding: 8px; border: 1px solid var(--hairline); border-radius: var(--radius); }
.ops-step label { display: flex; flex: 1 1 150px; flex-direction: column; gap: 3px; min-width: 0; color: var(--muted); font-size: 12px; }

.ops-tour { position: fixed; left: 50%; bottom: 44px; z-index: 90; display: flex; align-items: center; gap: 12px; width: max-content; max-width: calc(100vw - 24px); padding: 8px 12px; transform: translateX(-50%); background: var(--surface); color: var(--text); border: 1px solid var(--border); border-left: 4px solid var(--accent); border-radius: var(--radius); box-shadow: var(--shadow-lift); }

.rc-dialog.ops-palette { width: 560px; margin-top: 12vh; overflow: hidden; }
.ops-palette input { width: 100%; height: 42px; padding: 0 14px; border: 0; border-bottom: 1px solid var(--border); font-size: 14px; }
.ops-options { max-height: 50vh; padding: 4px; overflow: auto; }
.ops-option { display: flex; justify-content: space-between; gap: 12px; padding: 7px 10px; border-radius: var(--radius); cursor: pointer; overflow-wrap: anywhere; }
.ops-option small { flex: none; color: var(--muted); font-size: 11.5px; }
.ops-option:hover { background: var(--surface-2); }
.ops-option[aria-selected="true"] { background: var(--accent-tint); color: var(--accent); }
.ops-options .hint { padding: 8px 10px; }

@media (max-width: 1600px) {
  .ops-search kbd { display: none; }
  .ops-feed { padding: 0; border: 0; background: none; }
  .ops-feed span { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); }
}
/* Makes room for the two added topbar items; the Account dialog names the user. */
@media (max-width: 1100px) {
  .px-user { flex-wrap: wrap; gap: 4px; }
  .px-user > button:not(.px-icon-btn) { padding: 4px 6px; }
  .px-user .whoami { display: none; }
}
`;

  function injectStyles() {
    if (document.getElementById('rcam-ops-styles')) return;
    const el = document.createElement('style');
    el.id = 'rcam-ops-styles';
    el.textContent = STYLES;
    document.head.appendChild(el);
  }

  // ---- shared helpers ----

  const getJson = async (path, opts) => (await api(path, opts)).json();
  const sendJson = (method, path, body) => getJson(path, { method, body: JSON.stringify(body) });
  const clock = (iso) => esc(fmtClock(iso).slice(0, 19));
  const kindText = (kind) => EVENT_LABELS[kind] || String(kind).replace(/_/g, ' ');

  let toastText = '';
  let toastTimer = null;

  // showToast() stays until hidden; take down only our own message.
  function notify(msg, cls) {
    clearTimeout(toastTimer);
    toastText = msg;
    showToast(msg, cls);
    toastTimer = setTimeout(() => {
      if (toastEl && toastEl.textContent === msg) hideToast();
    }, 6000);
  }

  // A pending dual-authorization prompt must not be replaced by an event.
  function notifyEvent(msg) {
    const foreign = toastEl && !toastEl.classList.contains('hidden') && toastEl.textContent !== toastText;
    if (!foreign) notify(msg, 'err');
  }

  const attempt = (action) => Promise.resolve().then(action).catch((e) => {
    if (currentUser) notify(e.message, 'err');
  });

  function openDialog(title, className, onClose) {
    injectStyles();
    const dlg = document.createElement('dialog');
    dlg.className = `rc-dialog ops-dialog ${className || ''}`;
    dlg.setAttribute('aria-label', title);
    dlg.innerHTML = `<div class="rc-dialog-head"><h2>${esc(title)}</h2>` +
      '<button type="button" class="secondary" data-close>Close</button></div><div class="rc-dialog-body"></div>';
    dlg.querySelector('[data-close]').addEventListener('click', () => dlg.close());
    dlg.addEventListener('close', () => {
      dlg.remove();
      if (onClose) onClose();
    });
    document.body.appendChild(dlg);
    dlg.showModal();
    return dlg;
  }

  const closeDialogs = () => document.querySelectorAll('.ops-dialog').forEach((d) => d.close());

  function tabButton(name) {
    const btn = $(`#rc-nav [data-tab="${name}"]`);
    return btn && !btn.classList.contains('hidden') ? btn : null;
  }

  // ---- live event stream ----

  let stream = null; // AbortController of the running stream
  let refreshTimer = null;

  // Returns a push(text) function; text may be cut at any position.
  function sseParser(onMessage) {
    let buf = '';
    let id = null, event = '', data = [];
    return (text) => {
      const lines = (buf + text).split(/\r\n|\n|\r(?!$)/);
      buf = lines.pop();
      for (const line of lines) {
        if (!line) {
          if (data.length || id !== null) onMessage({ id, event: event || 'message', data: data.join('\n') });
          id = null; event = ''; data = [];
          continue;
        }
        const colon = line.indexOf(':');
        const field = colon < 0 ? line : line.slice(0, colon);
        const value = colon < 0 ? '' : line.slice(colon + 1).replace(/^ /, '');
        if (field === 'id') id = value;
        else if (field === 'event') event = value;
        else if (field === 'data') data.push(value);
      }
    };
  }

  function setFeed(state) {
    const el = $('#ops-feed');
    if (!el || el.dataset.state === state) return;
    el.dataset.state = state;
    el.querySelector('span').textContent = FEED_TEXT[state];
  }

  function onStreamMessage(msg) {
    if (!['event', 'alarm', 'resync'].includes(msg.event)) return;
    scheduleRefresh();
    if (msg.event !== 'event' || localStorage.getItem(TOAST_PREF) === '0') return;
    let ev;
    try { ev = JSON.parse(msg.data); } catch (e) { return; }
    if (ev && CRITICAL_KINDS.has(ev.kind)) {
      notifyEvent(`${kindText(ev.kind)}: ${camName(ev.camera_id)}, ${fmtClock(ev.created_at).slice(11, 19)} UTC` +
        (ev.detail ? `. ${ev.detail}` : ''));
    }
  }

  async function runStream(ctl, sessionToken) {
    const active = () => !ctl.signal.aborted && token() === sessionToken;
    let lastId = null;
    let delay = RETRY_MIN_MS;
    while (active()) {
      // On plain HTTP/1.1 browsers cap connections at 6/origin; leave headroom
      // for ordinary API calls when 5+ live camera streams are open.
      if (location.protocol === 'http:' && document.querySelectorAll('#live-grid video').length >= 5) {
        setFeed('wait');
        await new Promise((resolve) => {
          const timer = setTimeout(resolve, 5000);
          ctl.signal.addEventListener('abort', () => { clearTimeout(timer); resolve(); }, { once: true });
        });
        continue;
      }
      const conn = new AbortController();
      const abort = () => conn.abort();
      ctl.signal.addEventListener('abort', abort);
      let watchdog = setTimeout(abort, SILENCE_MS);
      try {
        const headers = { Authorization: `Bearer ${sessionToken}`, Accept: 'text/event-stream', ...BACKGROUND };
        if (lastId !== null) headers['Last-Event-ID'] = lastId;
        const res = await fetch('/api/events/stream', { headers, cache: 'no-store', signal: conn.signal });
        if (!active()) return;
        if (res.status === 401) {
          cleanup();
          showLogin();
          return;
        }
        if (!res.ok || !res.body) throw new Error('HTTP ' + res.status);
        setFeed('on');
        scheduleRefresh(); // covers alarms missed while disconnected
        const reader = res.body.getReader();
        const decoder = new TextDecoder();
        const push = sseParser((msg) => {
          if (msg.id) lastId = msg.id;
          onStreamMessage(msg);
        });
        for (;;) {
          const { done, value } = await reader.read();
          if (done || !active()) break;
          clearTimeout(watchdog);
          watchdog = setTimeout(abort, SILENCE_MS);
          delay = RETRY_MIN_MS;
          push(decoder.decode(value, { stream: true }));
        }
      } catch (e) {
        // Network loss, server restart or silence: retry below.
      } finally {
        clearTimeout(watchdog);
        ctl.signal.removeEventListener('abort', abort);
        conn.abort();
      }
      if (!active()) break;
      setFeed('wait');
      await new Promise((resolve) => {
        const timer = setTimeout(resolve, delay);
        ctl.signal.addEventListener('abort', () => { clearTimeout(timer); resolve(); }, { once: true });
      });
      delay = Math.min(delay * 2, RETRY_MAX_MS);
    }
    if (stream === ctl) setFeed('off');
  }

  function startStream() {
    if (stream) stream.abort();
    stream = new AbortController();
    runStream(stream, token());
  }

  // Bursts of events cause one refresh.
  function scheduleRefresh() {
    if (refreshTimer) return;
    refreshTimer = setTimeout(() => {
      refreshTimer = null;
      if (!currentUser) return;
      refreshUnread();
      if (alarmsVisible()) loadAlarms(true);
    }, 1500);
  }

  // ---- unread badge ----

  function setBadge(count) {
    const btn = $('[data-tab="alarms"]');
    if (!btn) return;
    let el = btn.querySelector('.ops-nav-badge');
    if (!count) {
      if (el) el.remove();
      return;
    }
    if (!el) {
      el = document.createElement('b');
      el.className = 'ops-nav-badge';
      btn.appendChild(el);
    }
    el.innerHTML = `${count > 99 ? '99+' : count}<span class="ops-sr"> unread</span>`;
  }

  // Unread = open alarms newer than the last visit to the queue.
  async function refreshUnread() {
    const user = currentUser;
    if (!user || !$('[data-tab="alarms"]')) return;
    let alarms;
    try { ({ alarms } = await getJson('/api/alarms?limit=100', { headers: BACKGROUND })); } catch (e) { return; }
    if (user !== currentUser) return;
    const key = 'rcam_ops_seen_' + user.username;
    const newest = alarms.length ? alarms[0].event_id : 0;
    let seen = Number(localStorage.getItem(key)) || 0;
    if (alarmsVisible()) {
      seen = newest;
      localStorage.setItem(key, String(seen));
    } else if (newest < seen) {
      seen = 0; // event ids restarted after a purge
      localStorage.setItem(key, '0');
    }
    setBadge(alarms.filter((a) => a.status === 'open' && a.event_id > seen).length);
  }

  // ---- alarm queue ----

  let alarmsRoot = null;
  let alarmRows = [];
  let alarmSeq = 0;
  const noteDrafts = new Map(); // event id -> text, survives live re-rendering

  const alarmsVisible = () => !!(alarmsRoot && alarmsRoot.isConnected && alarmsRoot.getClientRects().length);
  const inAlarms = (sel) => alarmsRoot.querySelector(sel);

  function alarmStateNote(a) {
    if (a.status === 'closed') return `by ${esc(a.closed_by)}, ${clock(a.closed_at)}`;
    if (a.status === 'snoozed') return `until ${clock(a.snoozed_until)}`;
    return a.acked_by ? `acknowledged by ${esc(a.acked_by)}, ${clock(a.acked_at)}` : '';
  }

  function alarmActions(a) {
    if (a.status === 'closed') return '';
    const btn = (act, text, extra) =>
      `<button type="button" class="mini" data-act="${act}" data-focus="${a.event_id}-${act}${extra || ''}"${extra ? ` data-minutes="${extra}"` : ''}>${text}</button>`;
    return `<input type="text" maxlength="1000" data-note data-focus="${a.event_id}-note" aria-label="Note for alarm ${a.event_id}" ` +
      `placeholder="${a.note ? 'Replace note (optional)' : 'Note (optional)'}" value="${esc(noteDrafts.get(a.event_id) || '')}">` +
      `<div class="ops-group">${a.status === 'acked' ? '' : btn('ack', 'Ack')}` +
      `<span class="ops-group" role="group" aria-label="Snooze">Snooze ${btn('snooze', '15m', 15)}${btn('snooze', '1h', 60)}${btn('snooze', '4h', 240)}</span>` +
      `${btn('close', 'Close')}</div>`;
  }

  function renderAlarms() {
    const query = inAlarms('[data-search]').value.trim().toLowerCase();
    const rows = alarmRows.filter((a) => !query ||
      [kindText(a.kind), a.kind, a.camera_name, a.camera_id, a.detail, a.note].join(' ').toLowerCase().includes(query));
    // Keep keyboard focus and caret when a live update replaces the rows.
    const focused = inAlarms('tbody').contains(document.activeElement) ? document.activeElement : null;
    const focusKey = focused && focused.dataset.focus;
    const caret = focused && focused.matches('input') ? [focused.selectionStart, focused.selectionEnd] : null;
    inAlarms('tbody').innerHTML = rows.map((a) =>
      `<tr data-id="${a.event_id}"><td class="ops-time">${clock(a.created_at)}</td>` +
      `<td>${esc(a.camera_name || a.camera_id)}</td><td>${esc(kindText(a.kind))}</td><td>${esc(a.detail)}</td>` +
      `<td><span class="badge ${STATUS_CLASS[a.status] || ''}">${esc(STATUS_TEXT[a.status] || a.status)}</span>` +
      `<span class="ops-sub">${alarmStateNote(a)}</span></td>` +
      `<td>${esc(a.note)}</td><td class="ops-act">${alarmActions(a)}</td></tr>`).join('') ||
      `<tr><td colspan="7" class="hint">${alarmRows.length ? 'No alarm matches the search.' : 'No alarms with this filter.'}</td></tr>`;
    const again = focusKey && inAlarms(`[data-focus="${focusKey}"]`);
    if (again) {
      again.focus({ preventScroll: true });
      if (caret) again.setSelectionRange(...caret);
    }
    inAlarms('[data-count]').textContent = `${rows.length} shown` +
      (alarmRows.length === ALARM_LIMIT ? `; filter and search cover the newest ${ALARM_LIMIT}` : '');
  }

  async function loadAlarms(background) {
    const seq = ++alarmSeq;
    const params = new URLSearchParams({ limit: ALARM_LIMIT });
    const status = inAlarms('[data-status]').value;
    const camera = inAlarms('[data-camera]').value;
    if (status !== 'all') params.set('status', status);
    if (camera) params.set('camera_id', camera);
    try {
      const data = await getJson('/api/alarms?' + params, background ? { headers: BACKGROUND } : {});
      if (seq !== alarmSeq) return;
      alarmRows = data.alarms;
      renderAlarms();
    } catch (e) {
      if (seq === alarmSeq && !background) setStatus(inAlarms('[data-msg]'), e.message, 'err');
    }
  }

  async function triage(row, act, minutes) {
    const id = Number(row.dataset.id);
    const note = (noteDrafts.get(id) || '').trim();
    const body = {};
    if (note) body.note = note; // an omitted note keeps the stored one
    if (minutes) body.minutes = minutes;
    row.querySelectorAll('button').forEach((b) => { b.disabled = true; });
    let msg, cls = 'ok';
    try {
      await sendJson('POST', `/api/alarms/${id}/${act}`, body);
      noteDrafts.delete(id);
      msg = `Alarm ${id} ${{ ack: 'acknowledged', close: 'closed', snooze: `snoozed for ${minutes} minutes` }[act]}`;
    } catch (e) {
      cls = 'err';
      // api() drops the status code; this is the text of the 409 answer.
      msg = /^alarm is already /.test(e.message)
        ? `Not changed: ${e.message}, probably by another operator. The list was reloaded.`
        : e.message;
    }
    if (!alarmsRoot) return; // signed out meanwhile
    await loadAlarms();
    if (!alarmsRoot) return;
    setStatus(inAlarms('[data-msg]'), msg, cls);
    refreshUnread();
  }

  async function loadAlarmsTab(container) {
    if (!container) return;
    injectStyles();
    if (alarmsRoot !== container || !container.querySelector('.ops-alarms')) {
      alarmsRoot = container;
      container.innerHTML = '<section class="panel"><div class="section-head"><h3>Alarm queue</h3><button type="button" class="secondary" data-reload>Refresh</button></div>' +
        '<div class="ops-filters">' +
        '<label>Status <select data-status><option value="open">Open</option><option value="acked">Acknowledged</option><option value="snoozed">Snoozed</option><option value="closed">Closed</option><option value="all">All</option></select></label>' +
        '<label>Camera <select data-camera></select></label>' +
        '<label>Search <input type="search" data-search placeholder="Event, camera, detail, note"></label>' +
        '<label><input type="checkbox" data-toasts> Pop-ups for critical events</label>' +
        '<span class="status" data-count></span><span class="status" role="status" data-msg></span></div>' +
        '<div class="ops-scroll"><table class="ops-alarms"><thead><tr>' +
        ['Time (UTC)', 'Camera', 'Event', 'Detail', 'Status', 'Note', 'Actions'].map((h) => `<th scope="col">${h}</th>`).join('') +
        '</tr></thead><tbody></tbody></table></div></section>';
      const reload = () => { setStatus(inAlarms('[data-msg]'), ''); return loadAlarms(); };
      inAlarms('[data-reload]').addEventListener('click', reload);
      inAlarms('[data-status]').addEventListener('change', reload);
      inAlarms('[data-camera]').addEventListener('change', reload);
      inAlarms('[data-search]').addEventListener('input', renderAlarms);
      inAlarms('[data-toasts]').addEventListener('change', (ev) => {
        localStorage.setItem(TOAST_PREF, ev.target.checked ? '1' : '0');
      });
      inAlarms('tbody').addEventListener('input', (ev) => {
        if (ev.target.matches('[data-note]')) noteDrafts.set(Number(ev.target.closest('tr').dataset.id), ev.target.value);
      });
      inAlarms('tbody').addEventListener('click', (ev) => {
        const btn = ev.target.closest('[data-act]');
        if (btn) triage(btn.closest('tr'), btn.dataset.act, Number(btn.dataset.minutes) || 0);
      });
    }
    inAlarms('[data-toasts]').checked = localStorage.getItem(TOAST_PREF) !== '0';
    populateCameraSelect(inAlarms('[data-camera]'), camerasCache, true);
    setStatus(inAlarms('[data-msg]'), '');
    await Promise.all([loadAlarms(), refreshUnread()]);
  }

  // ---- instant replay ----

  async function openReplay(seconds) {
    const camId = selectedCamId;
    if (!camId) throw new Error('Select a camera first');
    const ctl = new AbortController();
    let url = null;
    const name = camName(camId);
    const dlg = openDialog(`Instant replay: ${name}`, 'ops-wide', () => {
      ctl.abort();
      video.pause();
      video.removeAttribute('src');
      video.load();
      if (url) URL.revokeObjectURL(url);
    });
    dlg.querySelector('.rc-dialog-body').innerHTML =
      '<video class="ops-video" controls autoplay playsinline></video>' +
      '<div class="form-actions"><button type="button" class="secondary" data-download disabled>Download</button><span class="status" role="status"></span></div>';
    const video = dlg.querySelector('video');
    const status = dlg.querySelector('.status');
    setStatus(status, 'Loading replay…');
    try {
      const res = await api(`/api/cameras/${encodeURIComponent(camId)}/replay?seconds=${seconds}`, { signal: ctl.signal });
      const blob = await res.blob();
      if (ctl.signal.aborted) return;
      const start = res.headers.get('X-Rcam-Replay-Start') || '';
      const length = Number(res.headers.get('X-Rcam-Replay-Seconds')) || 0;
      setStatus(status, `${length.toFixed(1)} s from ${fmtClock(start).slice(0, 19)} UTC` +
        (length && length < seconds - 5 ? `. The buffer held less than the requested ${seconds} s.` : ''));
      // Timestamps of a buffered live stream do not start at zero.
      video.addEventListener('loadedmetadata', () => {
        const range = video.seekable;
        if (range.length && video.currentTime < range.start(0)) video.currentTime = range.start(0);
      });
      video.addEventListener('error', () => {
        if (!ctl.signal.aborted) setStatus(status, 'This browser cannot play the camera codec. Download the clip instead.', 'err');
      });
      url = URL.createObjectURL(blob);
      video.src = url;
      const btn = dlg.querySelector('[data-download]');
      btn.disabled = false;
      btn.addEventListener('click', () => {
        const stamp = (start || new Date().toISOString()).slice(0, 19).replace(/:/g, '-');
        downloadBlob(blob, `${name.replace(/[^\w.-]+/g, '_')}-replay-${stamp}.mp4`);
      });
    } catch (e) {
      if (ctl.signal.aborted) return;
      setStatus(status, /no replay buffer/.test(e.message)
        ? 'No footage is buffered for this camera. Open it in Live first, or keep it warm in the live hub settings.'
        : e.message, 'err');
    }
  }

  // ---- live hub ----

  async function loadSessions(dlg) {
    const el = dlg.querySelector('[data-sessions]');
    try {
      const rows = await getJson('/api/live/sessions');
      el.innerHTML = rows.length
        ? '<table><thead><tr>' + ['Camera', 'Stream', 'Audio', 'Viewers', 'Uptime', 'Buffer', 'Restarts'].map((h) => `<th scope="col">${h}</th>`).join('') + '</tr></thead><tbody>' +
          rows.map((s) => `<tr><td>${esc(camName(s.camera_id))}</td><td>${esc(s.stream)}</td><td>${s.audio ? 'Yes' : 'No'}</td>` +
            `<td>${esc(s.viewers)}</td><td>${fmtSec(s.uptime_seconds)}</td>` +
            `<td>${Number(s.ring_seconds).toFixed(1)} s, ${fmtBytes(s.ring_bytes)}</td><td>${esc(s.restarts)}</td></tr>`).join('') + '</tbody></table>'
        : '<p class="hint">No live stream is running.</p>';
    } catch (e) {
      el.innerHTML = `<p class="error">${esc(e.message)}</p>`;
    }
  }

  async function openHub() {
    const dlg = openDialog('Live hub', 'ops-wide');
    const body = dlg.querySelector('.rc-dialog-body');
    body.innerHTML = '<section><div class="section-head"><h3>Active sessions</h3><button type="button" class="mini" data-reload>Refresh</button></div>' +
      '<div class="ops-scroll" data-sessions></div></section><section><h3>Settings</h3><div data-settings><p class="hint">Loading…</p></div></section>';
    body.querySelector('[data-reload]').addEventListener('click', () => loadSessions(dlg));
    loadSessions(dlg);
    const host = body.querySelector('[data-settings]');
    let s;
    try {
      [s] = await Promise.all([getJson('/api/live/settings'), refreshCameraCache()]);
    } catch (e) {
      host.innerHTML = `<p class="error">${esc(e.message)}</p>`;
      return;
    }
    const field = (name, label, min, max) =>
      `<label>${label}<input type="number" name="${name}" required min="${min}" max="${max}" step="1" value="${esc(s[name])}"></label>`;
    host.innerHTML = '<form><div class="form-grid">' +
      field('replay_seconds', 'Replay buffer (5 to 120 s)', 5, 120) +
      field('linger_seconds', 'Linger after last viewer (0 to 300 s)', 0, 300) +
      field('max_ring_mb_per_stream', 'Buffer per stream (1 to 256 MB)', 1, 256) +
      field('max_ring_mb_total', 'Buffer for all streams (up to 16384 MB)', 1, 16384) +
      '</div><fieldset class="ops-warm"><legend>Warm cameras: always connected, so replay is ready (up to 32)</legend>' +
      (camerasCache.map((c) => `<label><input type="checkbox" name="warm" value="${esc(c.id)}"${s.warm_camera_ids.includes(c.id) ? ' checked' : ''}> ${esc(c.name)}</label>`).join('') || '<span class="hint">No cameras yet.</span>') +
      '</fieldset><div class="form-actions"><button type="submit">Save settings</button><span class="status" role="status"></span></div></form>';
    const form = host.querySelector('form');
    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const status = form.querySelector('.status');
      const btn = form.querySelector('[type="submit"]');
      const settings = { warm_camera_ids: [...form.querySelectorAll('[name="warm"]:checked')].map((c) => c.value) };
      for (const input of form.querySelectorAll('[type="number"]')) settings[input.name] = Number(input.value);
      btn.disabled = true;
      setStatus(status, 'Saving…');
      try {
        await sendJson('PUT', '/api/live/settings', settings);
        setStatus(status, 'Saved', 'ok');
        loadSessions(dlg);
      } catch (e) {
        setStatus(status, e.message, 'err');
      } finally {
        btn.disabled = false;
      }
    });
  }

  // ---- guard tours ----

  let tour = null; // { name, steps, skipped, index, timer, density, banner }

  function showTourText(extra) {
    const step = tour.steps[tour.index];
    tour.banner.querySelector('span').textContent =
      `Guard tour ${tour.name}: step ${tour.index + 1} of ${tour.steps.length}, ${camName(step.camera_id)}, ${step.dwell_seconds} s` +
      (tour.skipped ? `. ${tour.skipped} step(s) skipped, no access` : '') + (extra ? `. ${extra}` : '');
  }

  function stopTour() {
    if (!tour) return;
    const { timer, density, banner } = tour;
    clearTimeout(timer);
    banner.remove();
    tour = null;
    if (density !== liveDensity && currentUser) {
      liveDensity = density;
      applyDensityButtons();
      if (activeTab === 'live') loadLive();
    }
  }

  function nextTourStep() {
    if (!tour) return;
    const run = tour;
    run.index += 1;
    if (run.index >= run.steps.length) {
      stopTour();
      notify(`Guard tour ${run.name} finished`, 'ok');
      return;
    }
    const step = run.steps[run.index];
    if (activeTab !== 'live') switchTab('live');
    selectCamera(step.camera_id);
    showTourText();
    const current = () => tour === run && run.steps[run.index] === step;
    const tile = () => [...document.querySelectorAll('#live-grid .tile')].find((t) => t.dataset.cam === step.camera_id);
    const show = () => { const t = tile(); if (t) t.scrollIntoView({ block: 'nearest' }); return !!t; };
    // Tiles appear a moment after the wall is loaded.
    if (!show()) setTimeout(() => { if (current() && !show()) showTourText('Not in the current live layout'); }, 1500);
    if (step.preset_id != null) {
      api(`/api/ptz/presets/${step.preset_id}/goto`, { method: 'POST' })
        .catch((e) => { if (current()) showTourText(`Preset failed: ${e.message}`); });
    }
    run.timer = setTimeout(nextTourStep, step.dwell_seconds * 1000);
  }

  async function startTour(id) {
    const data = await getJson(`/api/guard-tours/${id}/run`, { method: 'POST' });
    stopTour();
    closeDialogs();
    const banner = document.createElement('div');
    banner.className = 'ops-tour';
    banner.innerHTML = '<span role="status"></span><button type="button" class="danger">Stop</button>';
    banner.querySelector('button').addEventListener('click', stopTour);
    document.body.appendChild(banner);
    tour = { name: data.name, steps: data.steps, skipped: data.hidden_steps, index: -1, timer: null, density: liveDensity, banner };
    // A fixed density hides cameras beyond its limit; restored by stopTour().
    if (liveDensity !== 'auto') {
      liveDensity = 'auto';
      applyDensityButtons();
      switchTab('live');
    }
    nextTourStep();
  }

  function addTourStep(list) {
    const row = document.createElement('div');
    row.className = 'ops-step';
    row.innerHTML = `<label>Camera<select data-cam required>${camOptionsHtml(selectedCamId)}</select></label>` +
      '<label>Dwell (3 to 600 s)<input type="number" data-dwell required min="3" max="600" step="1" value="10"></label>' +
      '<label>PTZ preset<select data-preset></select></label><button type="button" class="secondary" data-remove>Remove</button>';
    const cam = row.querySelector('[data-cam]');
    const preset = row.querySelector('[data-preset]');
    const loadPresets = async () => {
      const id = cam.value;
      preset.innerHTML = '<option value="">None</option>';
      if (!id) return;
      const rows = await getJson(`/api/cameras/${encodeURIComponent(id)}/ptz/presets`).catch(() => []);
      if (cam.value === id) {
        preset.innerHTML += rows.map((p) => `<option value="${esc(p.id)}">${esc(p.name)}</option>`).join('');
      }
    };
    cam.addEventListener('change', loadPresets);
    row.querySelector('[data-remove]').addEventListener('click', () => row.remove());
    list.appendChild(row);
    loadPresets();
  }

  async function loadTours(dlg) {
    const el = dlg.querySelector('[data-tours]');
    let tours;
    try { tours = await getJson('/api/guard-tours'); } catch (e) {
      el.innerHTML = `<p class="error">${esc(e.message)}</p>`;
      return;
    }
    el.innerHTML = tours.length
      ? '<table><thead><tr>' + ['Name', 'Steps', 'Created by', 'Last run (UTC)', 'Actions'].map((h) => `<th scope="col">${h}</th>`).join('') + '</tr></thead><tbody>' +
        tours.map((t) => `<tr data-id="${esc(t.id)}"><td>${esc(t.name)}</td>` +
          `<td>${t.steps.length}${t.hidden_steps ? `<span class="ops-sub">${esc(t.hidden_steps)} without access</span>` : ''}</td>` +
          `<td>${esc(t.created_by)}</td><td>${t.last_run_at ? `${clock(t.last_run_at)}<span class="ops-sub">by ${esc(t.last_run_by)}</span>` : 'Never'}</td>` +
          `<td><button type="button" class="mini" data-run${t.steps.length ? '' : ' disabled'}>Run</button><button type="button" class="mini danger" data-delete>Delete</button></td></tr>`).join('') + '</tbody></table>'
      : '<p class="hint">No guard tours yet.</p>';
  }

  async function openTours() {
    const dlg = openDialog('Guard tours', 'ops-wide');
    const body = dlg.querySelector('.rc-dialog-body');
    body.innerHTML = '<section><div class="ops-scroll" data-tours></div><span class="status" role="status" data-list-msg></span></section>' +
      '<section><h3>New tour</h3><form><label class="ops-group">Name <input name="tour" required maxlength="100"></label><div data-steps></div>' +
      '<div class="form-actions"><button type="button" class="secondary" data-add>Add step</button><button type="submit">Create tour</button><span class="status" role="status" data-form-msg></span></div></form></section>';
    const form = body.querySelector('form');
    const steps = body.querySelector('[data-steps]');
    const listMsg = body.querySelector('[data-list-msg]');
    const formMsg = body.querySelector('[data-form-msg]');
    addTourStep(steps);
    body.querySelector('[data-add]').addEventListener('click', () => addTourStep(steps));
    body.querySelector('[data-tours]').addEventListener('click', async (ev) => {
      const btn = ev.target.closest('button');
      if (!btn) return;
      const row = btn.closest('tr');
      const id = row.dataset.id;
      const remove = btn.hasAttribute('data-delete');
      if (remove && !confirm(`Delete guard tour "${row.cells[0].textContent}"?`)) return;
      btn.disabled = true;
      try {
        if (!remove) {
          await startTour(id);
          return;
        }
        await api(`/api/guard-tours/${id}`, { method: 'DELETE' });
        setStatus(listMsg, 'Tour deleted', 'ok');
        await loadTours(dlg);
      } catch (e) {
        btn.disabled = false;
        setStatus(listMsg, e.message, 'err');
      }
    });
    form.addEventListener('submit', async (ev) => {
      ev.preventDefault();
      const list = [...steps.children].map((row) => {
        const step = { camera_id: row.querySelector('[data-cam]').value, dwell_seconds: Number(row.querySelector('[data-dwell]').value) };
        const preset = row.querySelector('[data-preset]').value;
        if (preset) step.preset_id = Number(preset);
        return step;
      });
      const btn = form.querySelector('[type="submit"]');
      btn.disabled = true;
      try {
        await sendJson('POST', '/api/guard-tours', { name: form.elements.tour.value.trim(), steps: list });
        form.reset();
        steps.innerHTML = '';
        addTourStep(steps);
        setStatus(formMsg, 'Tour created', 'ok');
        await loadTours(dlg);
      } catch (e) {
        setStatus(formMsg, e.message, 'err');
      } finally {
        btn.disabled = false;
      }
    });
    await loadTours(dlg);
  }

  // ---- workspace ----

  function showWorkspaceTime(ws) {
    const el = $('#ops-workspace-time');
    if (el) el.textContent = ws && ws.saved_at ? `Saved ${fmtClock(ws.saved_at).slice(0, 16)} UTC` : 'Not saved yet';
  }

  async function saveWorkspace() {
    const ws = await sendJson('PUT', '/api/me/workspace', {
      version: 1,
      saved_at: new Date().toISOString(),
      tab: activeTab,
      layout: $('#live-layout').value,
      // A running tour changes the density only for its duration.
      density: tour ? tour.density : liveDensity,
      camera_id: selectedCamId,
    });
    showWorkspaceTime(ws);
    notify('Workspace saved', 'ok');
  }

  async function restoreWorkspace() {
    const ws = await getJson('/api/me/workspace');
    showWorkspaceTime(ws);
    if (!ws || !ws.saved_at) throw new Error('No saved workspace yet');
    stopTour();
    await loadLiveLayouts(); // also refreshes the camera list
    const missing = [];
    const layout = $('#live-layout');
    if ([...layout.options].some((o) => o.value === ws.layout)) layout.value = ws.layout;
    else missing.push('layout');
    if ([...document.querySelectorAll('#px-density [data-density]')].some((b) => b.dataset.density === ws.density)) {
      liveDensity = ws.density;
      localStorage.setItem('rcam_density', liveDensity);
      applyDensityButtons();
    }
    if (camerasCache.some((c) => c.id === ws.camera_id)) selectCamera(ws.camera_id);
    else if (ws.camera_id) missing.push('camera');
    switchTab(tabButton(ws.tab) ? ws.tab : 'live');
    notify(missing.length ? `Workspace restored. No longer available: ${missing.join(', ')}` : 'Workspace restored', missing.length ? '' : 'ok');
  }

  // ---- live bar ----

  function mountLiveBar(container) {
    const host = container || $('#tab-live');
    if (!host) return;
    injectStyles();
    const old = document.getElementById('ops-livebar');
    if (old) old.remove();
    const bar = document.createElement('div');
    bar.id = 'ops-livebar';
    bar.className = 'ops-livebar';
    bar.innerHTML = '<div class="ops-group" role="group" aria-label="Instant replay of the selected camera">Instant replay ' +
      [15, 30, 60, 120].map((s) => `<button type="button" class="mini" data-replay="${s}">${s}s</button>`).join('') + '</div>' +
      (can('manage_cameras') || can('manage_system')
        ? '<div class="ops-group">' + (can('manage_cameras') ? '<button type="button" class="mini" data-tours>Guard tours</button>' : '') +
          (can('manage_system') ? '<button type="button" class="mini" data-hub>Live hub</button>' : '') + '</div>' : '') +
      '<div class="ops-group" role="group" aria-label="Workspace">Workspace <button type="button" class="mini" data-save>Save</button>' +
      '<button type="button" class="mini" data-restore>Restore</button><span id="ops-workspace-time"></span></div>';
    bar.addEventListener('click', (ev) => {
      const btn = ev.target.closest('button');
      if (!btn) return;
      const d = btn.dataset;
      attempt(() => {
        if (d.replay) return openReplay(Number(d.replay));
        if ('tours' in d) return openTours();
        if ('hub' in d) return openHub();
        return 'save' in d ? saveWorkspace() : restoreWorkspace();
      });
    });
    const toolbar = host.querySelector(':scope > .toolbar');
    if (toolbar) toolbar.after(bar);
    else host.appendChild(bar);
    getJson('/api/me/workspace').then(showWorkspaceTime).catch(() => {});
  }

  // ---- command palette ----

  function paletteItems() {
    const items = [
      { group: 'Action', label: 'Instant Replay 30s', run: () => openReplay(30) },
      { group: 'Action', label: 'Toggle Theme', run: () => $('#theme-toggle').click() },
      { group: 'Action', label: 'Save Workspace', run: saveWorkspace },
      { group: 'Action', label: 'Refresh', run: () => switchTab(activeTab || 'live') },
    ];
    if (tabButton('alarms')) items.push({ group: 'Action', label: 'Open Alarms', run: () => switchTab('alarms') });
    // The navigation is the source of truth for existing and permitted tabs.
    for (const btn of document.querySelectorAll('#rc-nav [data-tab]:not(.hidden)')) {
      const label = (btn.querySelector('span') || btn).textContent.trim();
      items.push({ group: 'Tab', label, run: () => switchTab(btn.dataset.tab) });
    }
    for (const cam of camerasCache) {
      items.push({
        group: 'Camera',
        label: cam.name,
        run: () => {
          if (activeTab !== 'live') switchTab('live');
          selectCamera(cam.id);
        },
      });
    }
    return items;
  }

  function openCommandPalette() {
    if (!currentUser || document.querySelector('dialog[open]')) return;
    const all = paletteItems();
    let shown = [];
    let index = 0;
    const dlg = openDialog('Command palette', 'ops-palette');
    dlg.innerHTML = '<input type="text" role="combobox" aria-expanded="true" aria-autocomplete="list" aria-controls="ops-options" ' +
      'aria-label="Search tabs, cameras and actions" placeholder="Search tabs, cameras and actions" autocomplete="off" spellcheck="false">' +
      '<div id="ops-options" class="ops-options" role="listbox" aria-label="Results"></div>';
    const input = dlg.querySelector('input');
    const list = dlg.querySelector('.ops-options');
    const select = (i) => {
      index = i;
      [...list.querySelectorAll('.ops-option')].forEach((el, n) => {
        el.setAttribute('aria-selected', String(n === i));
        if (n === i) el.scrollIntoView({ block: 'nearest' });
      });
      if (shown.length) input.setAttribute('aria-activedescendant', 'ops-option-' + i);
      else input.removeAttribute('aria-activedescendant');
    };
    const render = () => {
      const words = input.value.toLowerCase().split(/\s+/).filter(Boolean);
      shown = all.filter((it) => words.every((w) => `${it.label} ${it.group}`.toLowerCase().includes(w)));
      list.innerHTML = shown.map((it, i) =>
        `<div class="ops-option" role="option" id="ops-option-${i}" data-index="${i}"><span>${esc(it.label)}</span><small>${it.group}</small></div>`).join('') ||
        '<p class="hint">Nothing found.</p>';
      select(0);
    };
    const run = (item) => {
      if (!item) return;
      dlg.close();
      attempt(item.run);
    };
    input.addEventListener('input', render);
    input.addEventListener('keydown', (ev) => {
      if (ev.isComposing) return;
      const step = { ArrowDown: 1, ArrowUp: -1 }[ev.key];
      if (step && shown.length) {
        ev.preventDefault();
        select((index + step + shown.length) % shown.length);
      } else if (ev.key === 'Enter') {
        ev.preventDefault();
        run(shown[index]);
      }
    });
    list.addEventListener('click', (ev) => {
      const el = ev.target.closest('.ops-option');
      if (el) run(shown[Number(el.dataset.index)]);
    });
    render();
    input.focus();
  }

  function onKeydown(ev) {
    if (!(ev.ctrlKey || ev.metaKey) || ev.altKey || ev.shiftKey || ev.key.toLowerCase() !== 'k' || !currentUser) return;
    ev.preventDefault();
    const open = $('.ops-palette');
    if (open) open.close();
    else openCommandPalette();
  }

  // ---- init ----

  let started = false;

  function mountTopbar() {
    const anchor = $('#profile-open');
    if (!anchor || $('#ops-search')) return;
    const btn = document.createElement('button');
    btn.id = 'ops-search';
    btn.type = 'button';
    btn.className = 'secondary ops-search';
    btn.innerHTML = 'Search <kbd>Ctrl+K</kbd>';
    btn.addEventListener('click', openCommandPalette);
    const feed = document.createElement('span');
    feed.id = 'ops-feed';
    feed.className = 'ops-feed';
    feed.setAttribute('role', 'status');
    feed.dataset.state = 'off';
    feed.innerHTML = `<i aria-hidden="true"></i><span>${FEED_TEXT.off}</span>`;
    anchor.before(btn, feed);
  }

  let alarmPollTimer = null;

  // Call after every sign-in; the stream belongs to one session.
  function init() {
    injectStyles();
    mountTopbar();
    if (!started) {
      started = true;
      document.addEventListener('keydown', onKeydown);
    }
    startStream();
    if (alarmPollTimer) clearInterval(alarmPollTimer);
    // Expired snoozes emit no SSE event, so refresh the visible queue periodically.
    alarmPollTimer = setInterval(() => {
      if (!currentUser) return;
      refreshUnread();
      if (alarmsVisible()) loadAlarms(true);
    }, 30000);
  }

  // Call on sign-out.
  function cleanup() {
    if (stream) stream.abort();
    stream = null;
    clearTimeout(refreshTimer);
    refreshTimer = null;
    clearTimeout(toastTimer);
    toastTimer = null;
    toastText = '';
    clearInterval(alarmPollTimer);
    alarmPollTimer = null;
    stopTour();
    closeDialogs();
    setFeed('off');
    setBadge(0);
    noteDrafts.clear();
    alarmSeq++;
    alarmRows = [];
    if (alarmsRoot) alarmsRoot.innerHTML = '';
    alarmsRoot = null;
    const bar = document.getElementById('ops-livebar');
    if (bar) bar.remove();
  }

  window.RcamOps = { init, loadAlarmsTab, mountLiveBar, openCommandPalette, cleanup };
})();
