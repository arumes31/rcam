'use strict';

// Review workbench (queue, evidence tools, bookmark search, activity density)
// and the watchlist / occupancy / retention panel. Uses app.js globals ($, esc,
// api, can, camName, camOptionsHtml, showToast, setStatus, downloadBlob, ...)
// at call time only.
(() => {
  const KINDS = [
    'motion', 'person', 'vehicle', 'pet', 'package', 'plate', 'plate_block', 'plate_vip',
    'plate_allow', 'face', 'intrusion', 'loitering', 'crowd', 'vacancy', 'smoke',
    'doorbell_ring', 'audio_alarm', 'glass_break', 'bark', 'cry', 'analytics',
  ];
  const REVIEW_STATUS = {
    unreviewed: ['Unreviewed', ''],
    reviewed: ['Reviewed', 'ok'],
    flagged: ['Flagged', 'crit'],
    false_alarm: ['False alarm', 'warn'],
  };
  const VERDICTS = { '': 'No verdict', confirmed: 'Confirmed', false_positive: 'False positive' };
  const LIST_KINDS = { allow: ['Allow', 'ok'], vip: ['VIP', 'accent'], block: ['Block', 'crit'] };
  const WEEKDAYS = ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat']; // order of the density API
  const SUBTABS = { queue: 'Queue', evidence: 'Evidence tools', bookmarks: 'Bookmark search', density: 'Activity density' };
  const RETENTION = {
    event_days: ['Events (days)', 3650],
    count_days: ['Counts (days)', 3650],
    snapshot_days: ['Snapshots (days)', 3650],
    snapshot_max_mb: ['Snapshot storage (MB)', Number.MAX_SAFE_INTEGER],
  };
  const MAX_ROWS = 500; // server-side page limit
  const MAX_BOXES = 20;
  const MIN_BOX = 0.005;
  const FRAME_CACHE_MAX = 600;
  const FRAME_PARALLEL = 3; // leaves browser connections free for other requests
  const FRAME_RETRY_MS = 30000;
  const FRAME_RETRIES = 10;

  // ---- styles ----

  const STYLES = `
.fx-subtabs { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: var(--gap); }
.fx-subtabs button[aria-current="true"] { background: var(--accent); border-color: var(--accent); color: var(--accent-ink); }
.fx-root .panel, .fx-watch .panel { min-width: 0; }
.fx-scroll { overflow-x: auto; }
.fx-empty { padding: 20px 12px; text-align: center; color: var(--muted); }
.fx-sr { position: absolute; width: 1px; height: 1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; }
.fx-kpis { display: grid; grid-template-columns: repeat(auto-fill, minmax(230px, 1fr)); gap: 1px; max-height: 190px; margin-bottom: var(--gap); overflow-y: auto; background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); }
.fx-kpi { min-width: 0; padding: 8px 12px; box-shadow: 0 0 0 1px var(--hairline); }
.fx-kpi h4 { margin: 0 0 4px; overflow: hidden; font-size: 12px; font-weight: 600; text-overflow: ellipsis; white-space: nowrap; }
.fx-kpi dl { display: flex; gap: 14px; margin: 0; }
.fx-kpi dt { color: var(--muted); font-size: 11px; }
.fx-kpi dd { margin: 0; font-size: 16px; font-weight: 600; line-height: 1.25; }
.fx-kpi .crit { color: var(--crit); }
.fx-queue { display: grid; grid-template-columns: repeat(auto-fill, minmax(230px, 1fr)); gap: 10px; margin: 10px 0; padding: 0; list-style: none; }
.fx-queue > .fx-empty { grid-column: 1 / -1; }
.fx-card { display: flex; flex-direction: column; min-width: 0; background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); }
.fx-card:has([data-pick]:checked) { border-color: var(--accent); background: var(--accent-tint); }
.fx-card-body { display: flex; flex: 1; flex-direction: column; align-items: flex-start; gap: 3px; padding: 8px 10px; }
.fx-card-body .card-meta { margin: 0; }
.fx-card-body .mini { margin-top: auto; }
.fx-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; width: 100%; }
.fx-row label { display: flex; align-items: center; gap: 6px; font-weight: 600; }
.fx-thumb { display: flex; flex-direction: column; align-items: center; justify-content: center; gap: 6px; aspect-ratio: 16 / 9; padding: 0 8px; overflow: hidden; background: var(--well); color: #b6c2cf; font-size: 11.5px; text-align: center; }
.fx-thumb:has(img) { padding: 0; }
.fx-thumb img { width: 100%; height: 100%; object-fit: contain; cursor: pointer; }
.fx-detail { margin: 0; }
.fx-detail > div { display: grid; grid-template-columns: 120px minmax(0, 1fr); gap: 10px; padding: 4px 0; border-bottom: 1px solid var(--hairline); }
.fx-detail dt { color: var(--muted); }
.fx-detail dd { margin: 0; overflow-wrap: anywhere; }
.rc-dialog.fx-wide { width: 860px; }
.fx-pic { margin: 0 0 12px; text-align: center; background: var(--well); color: #b6c2cf; }
.fx-pic > div { position: relative; display: inline-block; vertical-align: top; }
.fx-pic img { display: block; max-width: 100%; max-height: 48vh; }
.fx-pic p { margin: 0; padding: 40px 12px; }
.fx-pic figcaption { padding: 4px 8px; font-size: 11.5px; }
.fx-bbox { position: absolute; border: 2px solid #5eead4; outline: 1px solid #05080c; pointer-events: none; }
.fx-stage { position: relative; width: fit-content; max-width: 100%; margin: 10px auto; overflow: hidden; background: var(--well); cursor: crosshair; touch-action: none; user-select: none; }
.fx-stage video { display: block; max-width: 100%; max-height: 46vh; pointer-events: none; }
.fx-stage.fx-blind { width: 100%; aspect-ratio: 16 / 9; }
.fx-stage.fx-blind video { display: none; }
.fx-redact-box { position: absolute; background: rgba(5, 8, 12, 0.6); border: 2px solid #fda4af; color: #fff; font: 600 12px var(--mono); pointer-events: none; }
.fx-redact-box span { padding: 1px 4px; background: #05080c; }
.fx-boxes input { width: 84px; }
.fx-seek { width: 100%; }
.fx-heatmaps { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 640px), 1fr)); gap: 20px; }
.fx-heatmaps section { min-width: 0; }
.fx-heat { min-width: 600px; table-layout: fixed; border-collapse: separate; border-spacing: 2px; }
.fx-heat th { padding: 0; border: 0; font-size: 11px; font-weight: 500; text-align: center; }
.fx-heat th:first-child { width: 34px; text-align: left; }
.fx-heat tbody td, .fx-heat tbody tr:hover td { height: 24px; padding: 0; border: 0; }
.fx-heat tbody td:hover { outline: 2px solid var(--text); }
.fx-l0, .fx-heat tbody tr td.fx-l0 { background: var(--surface-2); }
.fx-l1, .fx-heat tbody tr td.fx-l1 { background: color-mix(in srgb, var(--accent) 28%, var(--surface-2)); }
.fx-l2, .fx-heat tbody tr td.fx-l2 { background: color-mix(in srgb, var(--accent) 52%, var(--surface-2)); }
.fx-l3, .fx-heat tbody tr td.fx-l3 { background: color-mix(in srgb, var(--accent) 76%, var(--surface-2)); }
.fx-l4, .fx-heat tbody tr td.fx-l4 { background: var(--accent); }
.fx-legend { display: flex; flex-wrap: wrap; align-items: center; gap: 4px; margin-top: 6px; color: var(--muted); font-size: 11.5px; }
.fx-legend i { width: 18px; height: 11px; }
.fx-readout { margin-left: auto; color: var(--text); font-weight: 600; }
.fx-watch > details > summary { cursor: pointer; font-size: 13.5px; font-weight: 600; }
.fx-watch > details[open] > summary { margin-bottom: 10px; }
.fx-watch form { margin-bottom: 10px; }
.fx-bar { height: 8px; margin: 6px 0; overflow: hidden; background: var(--surface-2); border: 1px solid var(--hairline); }
.fx-bar > i { display: block; height: 100%; background: var(--accent); }
.fx-bar.warn > i { background: var(--warn); }
.fx-bar.crit > i { background: var(--crit); }
`;

  function injectStyles() {
    if (document.getElementById('rcam-forensics-styles')) return;
    const el = document.createElement('style');
    el.id = 'rcam-forensics-styles';
    el.textContent = STYLES;
    document.head.appendChild(el);
  }

  // ---- shared helpers ----

  const clamp = (v, lo, hi) => Math.min(hi, Math.max(lo, v));
  const utc = (iso) => (iso ? `${fmtClock(iso)} UTC` : '—');
  const utcMs = (ms) => (ms > 0 ? utc(new Date(ms).toISOString().replace(/\.\d+Z$/, 'Z')) : '—');
  const percent = (v) => (v == null ? '—' : `${(v * 100).toFixed(1)} %`);
  const formValues = (form) => Object.fromEntries(new FormData(form));
  const getJson = async (path) => (await api(path)).json();
  const sendJson = (method, path, body) => api(path, { method, body: JSON.stringify(body) });
  const badge = ([label, cls]) => `<span class="badge ${cls}">${esc(label)}</span>`;
  const emptyRow = (cols, text) => `<tr><td colspan="${cols}" class="fx-empty">${esc(text)}</td></tr>`;

  function kindLabel(kind) {
    const text = String(kind || '').replace(/_/g, ' ');
    return EVENT_LABELS[kind] || text.charAt(0).toUpperCase() + text.slice(1);
  }

  function query(params) {
    const q = new URLSearchParams(Object.entries(params).filter(([, v]) => v != null && v !== ''));
    return q.size ? `?${q}` : '';
  }

  const cameraSelect = (name) =>
    `<select name="${name}"><option value="">All cameras</option>${camOptionsHtml()}</select>`;
  const kindOptions = () => '<option value="">All kinds</option>' +
    KINDS.map((k) => `<option value="${k}">${esc(kindLabel(k))}</option>`).join('');
  const options = (map) => Object.entries(map)
    .map(([value, label]) => `<option value="${value}">${esc([].concat(label)[0])}</option>`).join('');

  // Only the newest request per key may render; cleanup() invalidates them all.
  const turns = {};
  function takeTurn(key) {
    const mine = turns[key] = (turns[key] || 0) + 1;
    return () => turns[key] === mine;
  }

  function toastFor(msg, cls) {
    showToast(msg, cls);
    setTimeout(() => {
      const el = $('.toast');
      if (el && el.textContent === msg) hideToast();
    }, 6000);
  }

  // Run `fn` with the button disabled; errors go to `status`.
  async function busy(btn, status, fn) {
    if (btn) btn.disabled = true;
    try {
      await fn();
    } catch (e) {
      setStatus(status, e.message, 'err');
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  function onSubmit(form, fn) {
    const status = form.querySelector('.status');
    form.addEventListener('submit', (ev) => {
      ev.preventDefault();
      setStatus(status, 'Working…');
      busy(form.querySelector('[type="submit"]'), status, () => fn(formValues(form), status));
    });
  }

  function openDialog(title, body) {
    injectStyles();
    const dlg = document.createElement('dialog');
    dlg.className = 'rc-dialog fx-wide fx-dialog';
    dlg.setAttribute('aria-label', title);
    dlg.innerHTML = `<div class="rc-dialog-head"><h2>${esc(title)}</h2>
      <button type="button" class="secondary" data-close>Close</button></div>
      <div class="rc-dialog-body">${body}</div>`;
    dlg.querySelector('[data-close]').addEventListener('click', () => dlg.close());
    dlg.addEventListener('close', () => dlg.remove());
    document.body.appendChild(dlg);
    dlg.showModal();
    return dlg;
  }

  // ---- event frames ----

  const frames = new Map(); // "id:width" -> Promise<blob URL>
  let frameWaiting = [];
  let frameActive = 0;
  let frameObserver = null;

  // Also covers a fetch that is still running.
  function dropFrame(key) {
    const pending = frames.get(key);
    frames.delete(key);
    if (pending) pending.then((url) => URL.revokeObjectURL(url), () => {});
  }

  function frameUrl(id, width) {
    const key = `${id}:${width}`;
    if (!frames.has(key)) {
      const pending = api(`/api/events/${id}/frame?w=${width}`)
        .then((res) => res.blob())
        .then((blob) => URL.createObjectURL(blob));
      frames.set(key, pending);
      pending.catch(() => { if (frames.get(key) === pending) frames.delete(key); });
      if (frames.size > FRAME_CACHE_MAX) dropFrame(frames.keys().next().value);
    }
    return frames.get(key);
  }

  function watchThumbs(root) {
    if (!frameObserver) {
      frameObserver = new IntersectionObserver((entries) => {
        for (const e of entries) {
          if (!e.isIntersecting) continue;
          frameObserver.unobserve(e.target);
          frameWaiting.push(e.target);
        }
        pumpFrames();
      }, { rootMargin: '200px' });
    }
    frameObserver.disconnect();
    frameWaiting = [];
    root.querySelectorAll('[data-frame]').forEach((el) => frameObserver.observe(el));
  }

  function pumpFrames() {
    while (frameActive < FRAME_PARALLEL && frameWaiting.length) {
      const el = frameWaiting.shift();
      if (!el.isConnected) continue;
      frameActive++;
      loadThumb(el).finally(() => { frameActive--; pumpFrames(); });
    }
  }

  async function loadThumb(el) {
    el.textContent = 'Loading frame…';
    try {
      const url = await frameUrl(el.dataset.frame, 320);
      el.innerHTML = `<img src="${esc(url)}" alt="Frame of event ${esc(el.dataset.frame)}">`;
    } catch (e) {
      const tries = Number(el.dataset.tries) || 0;
      // The server indexes a segment only once it is complete.
      const pending = /not indexed yet/.test(e.message) && tries < FRAME_RETRIES;
      el.innerHTML = `<span>${pending ? 'Footage is still being recorded' : esc(e.message)}</span>
        <button type="button" class="mini" data-retry>Retry</button>`;
      if (pending) {
        el.dataset.tries = tries + 1;
        // Observing again loads the frame only while it is on screen.
        setTimeout(() => {
          if (el.isConnected && frameObserver && el.querySelector('[data-retry]')) frameObserver.observe(el);
        }, FRAME_RETRY_MS);
      }
    }
  }

  // ---- event detail ----

  function detailRows(ev) {
    const attributes = Object.entries(ev.attributes || {})
      .map(([k, v]) => `${k}: ${typeof v === 'string' ? v : JSON.stringify(v)}`).join(', ');
    const plate = ev.plate && ev.plate_raw && ev.plate_raw !== ev.plate ? `${ev.plate} (read as ${ev.plate_raw})` : ev.plate;
    const face = ev.face_profile_id == null ? ev.face : `${ev.face || 'Unnamed'} (profile #${ev.face_profile_id})`;
    return [
      ['Camera', camName(ev.camera_id)],
      ['Kind', kindLabel(ev.kind)],
      ['Event time', utc(ev.created_at)],
      ['Frame captured', utcMs(ev.captured_ms)],
      ['Label', ev.label],
      ['Confidence', percent(ev.confidence)],
      ['Bounding box', ev.bbox && ['x', 'y', 'w', 'h'].map((n, i) => `${n} ${ev.bbox[i].toFixed(3)}`).join(', ')],
      ['Plate', plate],
      ['Face', face],
      ['Zone', ev.zone_id == null ? '' : `#${ev.zone_id}`],
      ['Object ID', ev.object_id],
      ['Attributes', attributes],
      ['Detail', ev.detail],
    ].map(([k, v]) => `<div><dt>${k}</dt><dd>${esc(v || '—')}</dd></div>`).join('');
  }

  async function showEventPicture(fig, ev) {
    const show = (src, caption) => {
      const [x, y, w, h] = (ev.bbox || []).map((v) => `${v * 100}%`);
      fig.innerHTML = `<div><img src="${esc(src)}" alt="Event ${Number(ev.id)}">${ev.bbox
        ? `<div class="fx-bbox" style="left:${x};top:${y};width:${w};height:${h}"></div>` : ''}</div>
        <figcaption>${caption}</figcaption>`;
      return fig.querySelector('img');
    };
    const showFrame = async () => {
      fig.innerHTML = '<p>Loading frame…</p>';
      try {
        show(await frameUrl(ev.id, 640), 'Recorded frame. It can differ from the analyzed frame by up to a second.');
      } catch (e) {
        fig.innerHTML = `<p>${esc(e.message)}</p>`;
      }
    };
    if (ev.snapshot_url) show(ev.snapshot_url, 'Detection snapshot').addEventListener('error', showFrame, { once: true });
    else await showFrame();
  }

  async function openEvent(id) {
    const dlg = openDialog(`Event #${Number(id)}`, '<p class="status" role="status">Loading…</p>');
    const body = dlg.querySelector('.rc-dialog-body');
    try {
      const ev = await getJson(`/api/events/${Number(id)}`);
      body.innerHTML = `<figure class="fx-pic"></figure><dl class="fx-detail">${detailRows(ev)}</dl>
        <section><h3>Verdict</h3>
        ${can('manage_cameras') ? `<form class="form-actions">
          <select name="verdict" aria-label="Verdict">${options(VERDICTS)}</select>
          <button type="submit">Save verdict</button><span class="status" role="status"></span></form>`
    : `<p>${esc(VERDICTS[ev.verdict] || ev.verdict)}</p>`}
        ${ev.verdict_by ? `<p class="hint" data-by>Last set by ${esc(ev.verdict_by)}</p>` : ''}</section>`;
      const form = body.querySelector('form');
      if (form) {
        form.elements.verdict.value = ev.verdict;
        onSubmit(form, async ({ verdict }, status) => {
          await sendJson('POST', `/api/events/${Number(id)}/verdict`, { verdict });
          const by = body.querySelector('[data-by]');
          if (by) by.textContent = `Last set by ${currentUser.username}`;
          setStatus(status, 'Verdict saved', 'ok');
        });
      }
      await showEventPicture(body.querySelector('.fx-pic'), ev);
    } catch (e) {
      body.innerHTML = `<p class="status err" role="alert">${esc(e.message)}</p>`;
    }
  }

  // ---- review queue ----

  const review = { root: null, sub: 'queue', items: [], next: null, cursors: [null], undo: null, marking: false };
  const pane = (name) => review.root.querySelector(`[data-pane="${name}"]`);

  function buildQueue(el) {
    const editable = can('manage_cameras');
    el.innerHTML = `<div class="fx-kpis" data-kpis></div>
      <div class="panel">
        <form class="toolbar" data-filters>
          <label class="inline-label">Camera ${cameraSelect('camera_id')}</label>
          <label class="inline-label">Kind <select name="kind">${kindOptions()}</select></label>
          <label class="inline-label">Status <select name="status">${options(REVIEW_STATUS)}<option value="all">All</option></select></label>
          <label class="inline-label">Per page <select name="limit">${[25, 50, 100, 200, MAX_ROWS]
    .map((n) => `<option${n === 50 ? ' selected' : ''}>${n}</option>`).join('')}</select></label>
          <button type="button" class="secondary" data-refresh>Refresh</button>
        </form>
        ${editable ? `<div class="toolbar">
          <label class="inline-label"><input type="checkbox" data-all> Select page</label>
          <span class="status" data-count></span>
          <button type="button" data-mark="reviewed">Mark reviewed</button>
          <button type="button" class="danger" data-mark="flagged">Mark flagged</button>
          <button type="button" class="secondary" data-mark="false_alarm">Mark false alarm</button>
          <button type="button" class="secondary" data-mark="unreviewed">Mark unreviewed</button>
          <button type="button" class="secondary" data-undo>Undo</button>
        </div>` : ''}
        <p class="status" role="status" data-status></p>
        <ul class="fx-queue" data-list></ul>
        <div class="toolbar">
          <button type="button" class="secondary" data-page="newer">Newer</button>
          <button type="button" class="secondary" data-page="older">Older</button>
          <span class="status" data-pageno></span>
        </div>
      </div>`;
    const list = el.querySelector('[data-list]');
    const filters = el.querySelector('[data-filters]');
    filters.addEventListener('submit', (ev) => ev.preventDefault());
    filters.addEventListener('change', () => { review.cursors = [null]; loadQueue(); });
    el.querySelector('[data-refresh]').addEventListener('click', () => { loadSummary(); loadQueue(); });
    el.addEventListener('change', (ev) => {
      if (ev.target.matches('[data-all]')) {
        list.querySelectorAll('[data-pick]').forEach((box) => { box.checked = ev.target.checked; });
      }
      syncQueueButtons();
    });
    el.addEventListener('click', (ev) => {
      const t = ev.target;
      const thumb = t.closest('[data-frame]');
      const btn = t.closest('button');
      if (thumb && t.matches('img')) openEvent(thumb.dataset.frame);
      else if (!btn) return;
      else if (btn.dataset.retry != null) { frameWaiting.push(thumb); pumpFrames(); }
      else if (btn.dataset.open) openEvent(btn.dataset.open);
      else if (btn.dataset.mark) markSelected(btn.dataset.mark);
      else if (btn.dataset.undo != null) undoMark();
      else if (btn.dataset.page === 'older') { review.cursors.push(review.next); loadQueue(); }
      else if (btn.dataset.page === 'newer') { review.cursors.pop(); loadQueue(); }
    });
  }

  function syncQueueButtons() {
    const el = pane('queue');
    el.querySelector('[data-page="newer"]').disabled = review.cursors.length < 2;
    el.querySelector('[data-page="older"]').disabled = review.next == null;
    el.querySelector('[data-pageno]').textContent = `Page ${review.cursors.length}`;
    const all = el.querySelector('[data-all]');
    if (!all) return;
    const picked = el.querySelectorAll('[data-pick]:checked').length;
    all.checked = picked > 0 && picked === review.items.length;
    all.indeterminate = picked > 0 && picked < review.items.length;
    el.querySelector('[data-count]').textContent = `${picked} selected`;
    el.querySelectorAll('[data-mark]').forEach((b) => { b.disabled = !picked || review.marking; });
    el.querySelector('[data-undo]').disabled = !review.undo || review.marking;
  }

  function queueCard(item) {
    const id = Number(item.id);
    const title = `${esc(kindLabel(item.kind))} #${id}`;
    return `<li class="fx-card">
      <div class="fx-thumb" data-frame="${id}">Frame</div>
      <div class="fx-card-body">
        <div class="fx-row">${can('manage_cameras')
    ? `<label><input type="checkbox" data-pick value="${id}"> ${title}</label>` : `<strong>${title}</strong>`}
          ${badge(REVIEW_STATUS[item.status] || [item.status, ''])}</div>
        <p class="card-meta">${esc(item.camera_name || item.camera_id)}</p>
        <p class="card-meta">${esc(utc(item.created_at))}</p>
        ${item.detail ? `<p class="card-meta">${esc(item.detail)}</p>` : ''}
        ${item.note ? `<p class="card-meta">Note: ${esc(item.note)}</p>` : ''}
        ${item.reviewed_by ? `<p class="card-meta">By ${esc(item.reviewed_by)}, ${esc(utc(item.reviewed_at))}</p>` : ''}
        <button type="button" class="mini" data-open="${id}">Details</button>
      </div></li>`;
  }

  async function loadQueue() {
    if (!review.root) return;
    const current = takeTurn('queue');
    const el = pane('queue');
    const list = el.querySelector('[data-list]');
    const filters = formValues(el.querySelector('[data-filters]'));
    list.setAttribute('aria-busy', 'true');
    try {
      const data = await getJson('/api/review/queue' + query({ ...filters, before_id: review.cursors.at(-1) }));
      if (!current()) return;
      review.items = data.items;
      review.next = data.next_before_id;
      list.innerHTML = data.items.map(queueCard).join('') || '<li class="fx-empty">No events match these filters.</li>';
      watchThumbs(list);
    } catch (e) {
      if (!current()) return;
      review.items = [];
      review.next = null;
      list.innerHTML = `<li class="fx-empty" role="alert">${esc(e.message)}</li>`;
    }
    list.removeAttribute('aria-busy');
    syncQueueButtons();
  }

  async function loadSummary() {
    if (!review.root) return;
    const current = takeTurn('summary');
    const el = pane('queue').querySelector('[data-kpis]');
    try {
      // shortcut: the summary API has no reviewed count, so the newest 500
      // reviewed events are counted; use a server count once it exists.
      const [sum, done] = await Promise.all([
        getJson('/api/review/summary'),
        getJson(`/api/review/queue?status=reviewed&limit=${MAX_ROWS}`),
      ]);
      if (!current()) return;
      const more = done.next_before_id == null ? '' : '+';
      const reviewed = (id) => done.items.filter((i) => !id || i.camera_id === id).length + more;
      const tile = (name, row) => `<div class="fx-kpi"><h4>${esc(name)}</h4><dl>
        <div><dt>Unreviewed</dt><dd>${Number(row.unreviewed)}</dd></div>
        <div><dt>Reviewed</dt><dd>${reviewed(row.camera_id)}</dd></div>
        <div><dt>Flagged</dt><dd${row.flagged ? ' class="crit"' : ''}>${Number(row.flagged)}</dd></div></dl></div>`;
      el.innerHTML = tile('All cameras', sum) +
        sum.by_camera.map((c) => tile(c.camera_name || c.camera_id, c)).join('');
    } catch (e) {
      if (current()) el.innerHTML = `<p class="fx-kpi status err">${esc(e.message)}</p>`;
    }
  }

  // The API overwrites the note, so entries are sent per status and note.
  // Returns the ids that were stored and the error that stopped the rest.
  async function applyMarks(entries) {
    const groups = new Map();
    for (const e of entries) {
      const key = JSON.stringify([e.status, e.note]);
      groups.set(key, [...(groups.get(key) || []), e.id]);
    }
    const done = new Set();
    for (const [key, ids] of groups) {
      const [status, note] = JSON.parse(key);
      try {
        await sendJson('POST', '/api/review/mark', { ids, status, note });
      } catch (error) {
        return { done, error };
      }
      ids.forEach((id) => done.add(id));
    }
    return { done, error: null };
  }

  async function runMarks(entries, doneText, nextUndo) {
    if (review.marking || !entries.length) return;
    review.marking = true;
    syncQueueButtons();
    const { done, error } = await applyMarks(entries);
    review.marking = false;
    if (!review.root) return; // signed out meanwhile
    review.undo = nextUndo(done);
    const status = pane('queue').querySelector('[data-status]');
    if (error) setStatus(status, `${done.size} of ${entries.length} updated: ${error.message}`, 'err');
    else setStatus(status, `${done.size} event(s) ${doneText}`, 'ok');
    await Promise.all([loadQueue(), loadSummary()]);
  }

  function markSelected(status) {
    const ids = new Set([...pane('queue').querySelectorAll('[data-pick]:checked')].map((b) => Number(b.value)));
    const before = review.items.filter((i) => ids.has(i.id)).map(({ id, status: old, note }) => ({ id, status: old, note }));
    const previousUndo = review.undo;
    return runMarks(before.map((i) => ({ ...i, status })), `marked ${REVIEW_STATUS[status][0].toLowerCase()}`,
      (done) => (done.size ? before.filter((i) => done.has(i.id)) : previousUndo));
  }

  function undoMark() {
    const entries = review.undo || [];
    return runMarks(entries, 'restored', (done) => {
      const rest = entries.filter((i) => !done.has(i.id));
      return rest.length ? rest : null;
    });
  }

  // ---- recording picker ----

  // Camera, recording and id fields. `onPick(id, recording)` also runs after a
  // list has loaded; `recording` is undefined when the list does not hold it.
  function mountRecordingPicker(host, initialId, onPick) {
    host.className = 'form-grid compact-form';
    host.innerHTML = `<label>Camera ${cameraSelect('picker_camera')}</label>
      <label>Recording <select name="picker_recording"></select></label>
      <label>Recording ID <input name="recording_id" type="number" min="1" step="1" required></label>`;
    const [camera, select] = host.querySelectorAll('select');
    const input = host.querySelector('input');
    let recs = [];
    let seq = 0;
    if (initialId) input.value = initialId;
    const pick = () => {
      const id = Number(input.value) || 0;
      const rec = recs.find((r) => r.id === id);
      select.value = rec ? id : '';
      onPick(id, rec);
    };
    const load = async (keepUnknown) => {
      const mine = ++seq;
      select.innerHTML = '<option value="">Loading…</option>';
      let hint = 'Choose a recording';
      let rows = [];
      try {
        rows = await getJson('/api/recordings' + query({ camera_id: camera.value, limit: 1000 }));
        if (!rows.length) hint = 'No recordings';
      } catch (e) {
        hint = `Could not load: ${e.message}`;
      }
      if (mine !== seq) return;
      recs = rows;
      select.innerHTML = `<option value="">${esc(hint)}</option>` + recs.map((r) =>
        `<option value="${Number(r.id)}">#${Number(r.id)} · ${esc(camName(r.camera_id))} · ${esc(utc(r.started_at))}${r.stream === 'main' ? '' : ` · ${esc(r.stream)}`}</option>`).join('');
      if (!keepUnknown && !recs.some((r) => r.id === Number(input.value))) input.value = '';
      pick();
    };
    camera.addEventListener('change', () => load(false));
    select.addEventListener('change', () => { input.value = select.value; pick(); });
    input.addEventListener('change', pick);
    load(true);
  }

  // ---- evidence tools ----

  // Keep passwords out of URLs and access logs; refuse characters HTTP headers cannot carry.
  function passwordRequest(path, password) {
    if (!password) return [path, {}];
    if (/^[\x21-\x7e]([\x20-\x7e]*[\x21-\x7e])?$/.test(password)) {
      return [path, { headers: { 'X-Download-Password': password } }];
    }
    throw new Error('Download password must use printable ASCII without leading or trailing spaces');
  }

  // Without `status` the outcome is shown as a toast. Resolves to success.
  async function downloadCaseBundle(caseId, password, status) {
    const report = (msg, cls) => (status ? setStatus(status, msg, cls) : toastFor(msg, cls));
    const id = Number(caseId);
    if (!id) { report('Choose a case first', 'err'); return false; }
    report('Building the bundle…');
    try {
      const res = await api(...passwordRequest(`/api/cases/${id}/bundle`, password));
      downloadBlob(await res.blob(), `case-${id}-evidence.zip`);
      report(`Bundle of case #${id} downloaded`, 'ok');
      return true;
    } catch (e) {
      report(e.message, 'err');
      return false;
    }
  }

  function buildEvidence(el) {
    const editable = can('manage_cameras');
    el.innerHTML = `${editable ? `<div class="panel"><h3>Case ZIP bundle</h3>
        <p class="hint">Attached recordings, manifest, audit trail and SHA-256 checksums in one archive.</p>
        <form class="form-grid" data-bundle>
          <label>Case <select name="case_id" required></select></label>
          <label>Download password (if footage is protected) <input name="password" type="password" autocomplete="off"></label>
          <div class="form-actions full"><button type="submit">Download bundle</button><span class="status" role="status"></span></div>
        </form></div>
      <div class="panel"><h3>Redacted clip export</h3>
        <p class="hint">Blur fixed areas of a recording. The original stays unchanged.</p>
        <button type="button" data-redact>Create redacted clip</button></div>` : ''}
      <div class="panel"><h3>Recording hold</h3>
        <p class="hint">A recording attached to a case is held and cannot be deleted.</p>
        <form data-hold><div data-picker></div>
          <div class="form-actions" style="margin-top:10px"><button type="submit">Check hold</button><span class="status" role="status"></span></div>
        </form><div data-result></div></div>`;
    const hold = el.querySelector('[data-hold]');
    const result = el.querySelector('[data-result]');
    mountRecordingPicker(hold.querySelector('[data-picker]'), null, () => {
      result.innerHTML = '';
      setStatus(hold.querySelector('.status'), '');
    });
    onSubmit(hold, async ({ recording_id: id }, status) => {
      result.innerHTML = '';
      const data = await getJson(`/api/recordings/${Number(id)}/hold`);
      // The selection may have changed while the request was running.
      if (hold.elements.recording_id.value !== id) return;
      setStatus(status, '');
      result.innerHTML = `<p>Recording #${Number(id)} ${data.held ? badge(['Held', 'warn']) : badge(['Not held', 'ok'])}</p>
        ${data.cases.length ? `<ul>${data.cases.map((c) => `<li>Case #${Number(c.id)}: ${esc(c.title)}</li>`).join('')}</ul>` : ''}
        ${data.hidden_case_count ? `<p class="hint">${Number(data.hidden_case_count)} more case(s) you cannot open.</p>` : ''}`;
    });
    if (!editable) return;
    el.querySelector('[data-redact]').addEventListener('click', () => openRedactDialog());
    onSubmit(el.querySelector('[data-bundle]'), (v, status) => downloadCaseBundle(v.case_id, v.password, status));
  }

  async function loadCases() {
    const select = pane('evidence').querySelector('[name="case_id"]');
    if (!select) return;
    const current = takeTurn('cases');
    const previous = select.value;
    let html;
    try {
      const cases = await getJson('/api/cases');
      html = `<option value="">${cases.length ? 'Choose a case' : 'No cases'}</option>` + cases.map((c) =>
        `<option value="${Number(c.id)}">#${Number(c.id)} ${esc(c.title)} (${esc(c.status)})</option>`).join('');
    } catch (e) {
      html = `<option value="">Could not load: ${esc(e.message)}</option>`;
    }
    if (!current()) return;
    select.innerHTML = html;
    if ([...select.options].some((o) => o.value === previous)) select.value = previous;
  }

  // ---- redaction dialog ----

  // Four decimals, inside the frame and at least the server's minimum size.
  function normalizeBox(b) {
    const round = (v) => Math.round((Number(v) || 0) * 1e4) / 1e4;
    const x = clamp(round(b.x), 0, 1 - MIN_BOX);
    const y = clamp(round(b.y), 0, 1 - MIN_BOX);
    return { x, y, w: round(clamp(round(b.w), MIN_BOX, 1 - x)), h: round(clamp(round(b.h), MIN_BOX, 1 - y)) };
  }

  function openRedactDialog(recordingId) {
    if (!can('manage_cameras')) {
      toastFor('Your role cannot export redacted clips', 'err');
      return;
    }
    const dlg = openDialog('Redacted clip export', `<form>
      <div data-picker></div>
      <div class="fx-stage fx-blind" data-stage><video muted playsinline preload="metadata"></video><div data-overlay></div></div>
      <input type="range" class="fx-seek" data-seek min="0" max="0" step="0.1" value="0" aria-label="Preview position" disabled>
      <p class="hint" data-hint></p>
      <div class="fx-scroll"><table class="fx-boxes"><caption class="fx-sr">Blur boxes, as fractions of the frame</caption>
        <thead><tr><th>Box</th><th>X</th><th>Y</th><th>Width</th><th>Height</th><th></th></tr></thead><tbody></tbody></table></div>
      <div class="form-actions"><button type="button" class="secondary" data-add>Add box</button></div>
      <div class="form-grid" style="margin-top:12px">
        <label>Download password (if the recording is protected) <input name="password" type="password" autocomplete="off"></label>
        <label class="check"><input name="watermark" type="checkbox"> Burn in watermark</label>
        <p class="hint full">Boxes stay in place for the whole clip, so check moving subjects along the timeline. Audio is kept.</p>
        <div class="form-actions full"><button type="submit">Export redacted clip</button><span class="status" role="status"></span></div>
      </div></form><div data-result></div>`);
    const q = (sel) => dlg.querySelector(sel);
    const [stage, overlay, video, seek, rows, status] =
      ['[data-stage]', '[data-overlay]', 'video', '[data-seek]', 'tbody', '.status'].map(q);
    let boxes = [];
    let shownId = null;

    const drawOverlay = (draft) => {
      overlay.innerHTML = boxes.concat(draft || []).map((b, i) =>
        `<div class="fx-redact-box" style="left:${b.x * 100}%;top:${b.y * 100}%;width:${b.w * 100}%;height:${b.h * 100}%"><span>${i + 1}</span></div>`).join('');
    };
    const renderBoxes = () => {
      rows.innerHTML = boxes.map((b, i) => `<tr data-i="${i}"><td>${i + 1}</td>${['x', 'y', 'w', 'h'].map((k) =>
        `<td><input type="number" min="0" max="1" step="any" data-k="${k}" value="${b[k]}" aria-label="Box ${i + 1} ${k}"></td>`).join('')}
        <td><button type="button" class="mini danger" data-remove>Remove</button></td></tr>`).join('') ||
        emptyRow(6, 'Drag on the picture or choose Add box.');
      q('[data-add]').disabled = boxes.length >= MAX_BOXES;
      drawOverlay();
    };
    const addBox = (b) => {
      if (boxes.length >= MAX_BOXES) { setStatus(status, `At most ${MAX_BOXES} boxes`, 'err'); return; }
      boxes.push(normalizeBox(b));
      renderBoxes();
    };
    const blind = (text) => {
      stage.classList.add('fx-blind');
      seek.disabled = true;
      q('[data-hint]').textContent = text;
    };

    video.addEventListener('loadedmetadata', () => {
      if (!video.videoWidth) { blind('This browser cannot show the video. Boxes are placed without a picture.'); return; }
      stage.classList.remove('fx-blind');
      seek.max = Number.isFinite(video.duration) ? video.duration : 0;
      seek.value = 0;
      seek.disabled = false;
      q('[data-hint]').textContent = 'Drag on the picture to add a box.';
    });
    video.addEventListener('error', () => {
      if (video.hasAttribute('src')) blind('The preview cannot be played. Boxes are placed without a picture.');
    });
    seek.addEventListener('input', () => { video.currentTime = Number(seek.value); });
    dlg.addEventListener('close', () => { video.removeAttribute('src'); video.load(); });

    stage.addEventListener('pointerdown', (ev) => {
      if (ev.button !== 0) return;
      const r = stage.getBoundingClientRect();
      const at = (e) => [clamp((e.clientX - r.left) / r.width, 0, 1), clamp((e.clientY - r.top) / r.height, 0, 1)];
      const [x0, y0] = at(ev);
      let draft = null;
      const move = (e) => {
        const [x, y] = at(e);
        draft = { x: Math.min(x, x0), y: Math.min(y, y0), w: Math.abs(x - x0), h: Math.abs(y - y0) };
        drawOverlay(draft);
      };
      const end = (e) => {
        for (const [name, fn] of [['pointermove', move], ['pointerup', end], ['pointercancel', end]]) stage.removeEventListener(name, fn);
        // A plain click is not a box.
        if (e.type === 'pointerup' && draft && draft.w >= MIN_BOX && draft.h >= MIN_BOX) addBox(draft);
        else drawOverlay();
      };
      stage.setPointerCapture(ev.pointerId);
      stage.addEventListener('pointermove', move);
      stage.addEventListener('pointerup', end);
      stage.addEventListener('pointercancel', end);
    });
    q('[data-add]').addEventListener('click', () => addBox({ x: 0.4, y: 0.4, w: 0.2, h: 0.2 }));
    rows.addEventListener('click', (ev) => {
      if (!ev.target.closest('[data-remove]')) return;
      boxes.splice(Number(ev.target.closest('tr').dataset.i), 1);
      renderBoxes();
      q('[data-add]').focus();
    });
    rows.addEventListener('change', (ev) => {
      const tr = ev.target.closest('tr');
      const box = boxes[tr.dataset.i] = normalizeBox({ ...boxes[tr.dataset.i], [ev.target.dataset.k]: ev.target.value });
      // In place: replacing the row would drop the keyboard focus.
      tr.querySelectorAll('input').forEach((input) => { input.value = box[input.dataset.k]; });
      drawOverlay();
    });

    renderBoxes();
    mountRecordingPicker(q('[data-picker]'), recordingId, (id, rec) => {
      if (id !== shownId) {
        shownId = id;
        boxes = []; // they belong to another picture
        video.removeAttribute('src');
        video.load();
        renderBoxes();
        blind('');
      }
      if (rec && !video.hasAttribute('src')) video.src = rec.media_url;
      else if (id && !rec) blind('No preview: not among the 1000 newest recordings. Choose its camera to look further back.');
    });

    onSubmit(q('form'), async (v) => {
      if (!boxes.length) throw new Error('Add at least one box');
      const result = q('[data-result]');
      result.innerHTML = '';
      setStatus(status, 'Exporting. Long clips can take several minutes…');
      let out;
      try {
        out = await (await sendJson('POST', '/api/recordings/redact', {
          recording_id: Number(v.recording_id),
          boxes,
          watermark: v.watermark === 'on',
          password: v.password || null,
        })).json();
      } catch (e) {
        if (!dlg.isConnected && currentUser) toastFor(`Redacted export failed: ${e.message}`, 'err');
        throw e;
      }
      if (!dlg.isConnected) {
        if (currentUser) toastFor(`Redacted clip saved as recording #${out.id}`, 'ok');
        return;
      }
      setStatus(status, 'Export finished', 'ok');
      result.innerHTML = `<section><h3>Recording #${Number(out.id)}</h3>
        <p>Redacted copy of recording #${Number(out.source_id)}, ${(out.size / 1048576).toFixed(1)} MB. It is locked against automatic deletion.</p>
        <p class="mono">SHA-256 ${esc(out.checksum)}</p>
        <div class="form-actions">
          <a class="button" href="${esc(out.media_url)}" download="${esc(out.path.split('/').pop())}">Download clip</a>
          <a class="button secondary" href="${esc(out.media_url)}" target="_blank" rel="noopener">Open clip</a>
        </div></section>`;
      result.scrollIntoView({ block: 'nearest' });
    });
  }

  // ---- bookmark search ----

  // `datetime-local` has no zone; the field is labelled UTC.
  const toRfc3339 = (v) => (v ? `${v.length === 16 ? `${v}:00` : v}Z` : '');

  function buildBookmarks(el) {
    el.innerHTML = `<div class="panel"><h3>Bookmark search</h3>
      <form class="form-grid">
        <label>Label contains <input name="q" type="search"></label>
        <label>Camera ${cameraSelect('camera_id')}</label>
        <label>Footage from (UTC) <input name="from" type="datetime-local" step="1"></label>
        <label>Footage before (UTC) <input name="to" type="datetime-local" step="1"></label>
        <div class="form-actions full"><button type="submit">Search</button><span class="status" role="status"></span></div>
      </form>
      <div class="fx-scroll"><table><thead><tr><th>Footage time</th><th>Camera</th><th>Label</th><th>Recording</th><th>Position</th><th>Created by</th><th>Created</th></tr></thead>
        <tbody></tbody></table></div></div>`;
    const rows = el.querySelector('tbody');
    const form = el.querySelector('form');
    onSubmit(form, async (v, status) => {
      const { items } = await getJson('/api/bookmarks/search' + query({
        q: v.q, camera_id: v.camera_id, from: toRfc3339(v.from), to: toRfc3339(v.to), limit: MAX_ROWS,
      }));
      rows.innerHTML = items.map((b) => `<tr><td>${esc(utc(b.at))}</td><td>${esc(b.camera_name || b.camera_id)}</td>
        <td>${esc(b.label)}</td><td>#${Number(b.recording_id)}</td><td>${esc(fmtSec(b.at_seconds))}</td>
        <td>${esc(b.created_by)}</td><td>${esc(utc(b.created_at))}</td></tr>`).join('') || emptyRow(7, 'No bookmarks match.');
      setStatus(status, items.length === MAX_ROWS ? `Newest ${MAX_ROWS} shown; narrow the search for more` : `${items.length} found`);
    });
    form.requestSubmit();
  }

  // ---- activity density ----

  function heatmap(title, unit, matrix) {
    const max = Math.max(...matrix.flat());
    const hours = [...Array(24).keys()].map((h) => String(h).padStart(2, '0'));
    const cells = (row, d) => row.map((n, h) =>
      `<td class="fx-l${n ? Math.ceil(n / max * 4) : 0}" data-tip="${WEEKDAYS[d]} ${hours[h]}:00–${hours[h]}:59 UTC: ${Number(n)} ${unit}"><span class="fx-sr">${Number(n)}</span></td>`).join('');
    return `<section><h4>${title}</h4>
      <div class="fx-scroll" tabindex="0" role="region" aria-label="${title}"><table class="fx-heat">
        <caption class="fx-sr">${title} per weekday and hour, UTC</caption>
        <thead><tr><th><span class="fx-sr">Day</span></th>${hours.map((h) => `<th scope="col">${h}</th>`).join('')}</tr></thead>
        <tbody>${matrix.map((row, d) => `<tr><th scope="row">${WEEKDAYS[d]}</th>${cells(row, d)}</tr>`).join('')}</tbody></table></div>
      <div class="fx-legend"><span>0</span>${[0, 1, 2, 3, 4].map((l) => `<i class="fx-l${l}"></i>`).join('')}<span>${max}</span>
        <span class="fx-readout" data-readout>Point at a cell for its value</span></div></section>`;
  }

  function buildDensity(el) {
    el.innerHTML = `<div class="panel"><h3>Activity by weekday and hour (UTC)</h3>
      <form class="toolbar">
        <label class="inline-label">Camera ${cameraSelect('camera_id')}</label>
        <label class="inline-label">Period <select name="days">${[7, 14, 30, 90, 180, 366]
    .map((n) => `<option value="${n}"${n === 30 ? ' selected' : ''}>${n} days</option>`).join('')}</select></label>
        <span class="status" role="status"></span>
      </form><div class="fx-heatmaps"></div></div>`;
    el.querySelector('form').addEventListener('submit', (ev) => ev.preventDefault());
    el.querySelector('form').addEventListener('change', loadDensity);
    el.addEventListener('pointerover', (ev) => {
      const cell = ev.target.closest('[data-tip]');
      if (cell) cell.closest('section').querySelector('[data-readout]').textContent = cell.dataset.tip;
    });
  }

  async function loadDensity() {
    const current = takeTurn('density');
    const el = pane('density');
    const status = el.querySelector('.status');
    setStatus(status, 'Loading…');
    try {
      const data = await getJson('/api/recordings/density' + query(formValues(el.querySelector('form'))));
      if (!current()) return;
      el.querySelector('.fx-heatmaps').innerHTML =
        heatmap('Recordings', 'recording(s)', data.recordings) + heatmap('Events', 'event(s)', data.events);
      setStatus(status, `Since ${utc(data.from)}`);
    } catch (e) {
      if (!current()) return;
      el.querySelector('.fx-heatmaps').innerHTML = '';
      setStatus(status, e.message, 'err');
    }
  }

  // ---- review tab ----

  const PANES = {
    queue: { build: buildQueue, load: () => Promise.all([loadSummary(), loadQueue()]) },
    evidence: { build: buildEvidence, load: loadCases },
    bookmarks: { build: buildBookmarks },
    density: { build: buildDensity, load: loadDensity },
  };

  function showSubtab(name) {
    review.sub = name;
    review.root.querySelectorAll('[data-sub]').forEach((b) => b.setAttribute('aria-current', String(b.dataset.sub === name)));
    review.root.querySelectorAll('[data-pane]').forEach((p) => p.classList.toggle('hidden', p.dataset.pane !== name));
    const el = pane(name);
    if (!el.firstChild) PANES[name].build(el);
    return PANES[name].load && PANES[name].load();
  }

  async function loadReviewTab(container) {
    if (!container) return;
    injectStyles();
    if (review.root !== container || !container.firstChild) {
      review.root = container;
      container.classList.add('fx-root');
      container.innerHTML = `<nav class="fx-subtabs" aria-label="Review">${Object.entries(SUBTABS).map(([k, label]) =>
        `<button type="button" class="secondary" data-sub="${k}">${label}</button>`).join('')}</nav>
        ${Object.keys(SUBTABS).map((k) => `<div data-pane="${k}" class="hidden"></div>`).join('')}`;
      container.querySelector('nav').addEventListener('click', (ev) => {
        const btn = ev.target.closest('[data-sub]');
        if (btn) showSubtab(btn.dataset.sub);
      });
    }
    await showSubtab(review.sub);
  }

  // ---- watchlists, occupancy, retention and export ----

  let watchRoot = null;
  let plates = [];

  function buildWatch(host) {
    const editable = can('manage_cameras');
    host.innerHTML = `${editable ? `<details class="panel" open data-plates><summary>Plate watchlists</summary>
        <form class="form-grid">
          <input type="hidden" name="id">
          <label>Plate <input name="plate" required autocomplete="off"></label>
          <label>List <select name="list_kind">${options(LIST_KINDS)}</select></label>
          <label>Label <input name="label" maxlength="200"></label>
          <div class="form-actions full"><button type="submit">Save plate</button>
            <button type="button" class="secondary hidden" data-cancel>Cancel edit</button><span class="status" role="status"></span></div>
        </form>
        <p class="hint">Plates are stored as capital letters and digits only, at most 16 characters.</p>
        <div class="fx-scroll"><table><thead><tr><th>Plate</th><th>List</th><th>Label</th><th>Added by</th><th>Added</th><th></th></tr></thead><tbody></tbody></table></div>
      </details>` : ''}
      <details class="panel" data-history><summary>Plate match history</summary>
        <form class="toolbar">
          <label class="inline-label">Plate <input name="plate" type="search"></label>
          <label class="inline-label">Camera ${cameraSelect('camera_id')}</label>
          <label class="inline-label">Rows <select name="limit"><option>100</option><option>500</option><option>1000</option></select></label>
          <button type="submit">Load history</button><span class="status" role="status"></span>
        </form>
        <div class="fx-scroll"><table><thead><tr><th>Time</th><th>Camera</th><th>Plate</th><th>Read as</th><th>List</th><th>Confidence</th><th></th></tr></thead><tbody></tbody></table></div>
      </details>
      <details class="panel" open data-areas><summary>Occupancy counters</summary>
        ${editable ? `<form class="form-grid">
          <label>Area name <input name="area_name" required maxlength="100"></label>
          <label>Camera <select name="camera_id" required>${camOptionsHtml()}</select></label>
          <label>Capacity (0 = no limit) <input name="max_capacity" type="number" min="0" max="1000000" step="1" value="0" required></label>
          <div class="form-actions full"><button type="submit">Add area</button><span class="status" role="status"></span></div>
        </form>` : ''}
        <div class="toolbar"><button type="button" class="secondary" data-refresh>Refresh</button><span class="status" role="status" data-status></span></div>
        <div class="cards"></div>
      </details>
      ${can('manage_system') ? `<details class="panel" data-retention><summary>Analytics retention</summary>
        <p class="hint">0 keeps data forever or removes the size limit. Expired data is deleted permanently; case evidence is kept.</p>
        <form class="form-grid">${Object.entries(RETENTION).map(([k, [label, max]]) =>
    `<label>${label} <input name="${k}" type="number" min="0" max="${max}" step="1" required></label>`).join('')}
          <div class="form-actions full"><button type="submit">Save retention</button><span class="status" role="status"></span></div>
        </form></details>` : ''}
      <details class="panel" data-export><summary>Analytics export</summary>
        <form class="form-grid">
          <label>Format <select name="format"><option value="csv">CSV</option><option value="json">JSON</option></select></label>
          <label>Camera ${cameraSelect('camera_id')}</label>
          <label>Kind <select name="kind">${kindOptions()}</select></label>
          <label>Days <input name="days" type="number" min="1" max="366" step="1" value="7" required></label>
          <div class="form-actions full"><button type="submit">Download export</button><span class="status" role="status"></span></div>
        </form></details>`;
    if (editable) bindPlates(host.querySelector('[data-plates]'));
    bindHistory(host.querySelector('[data-history]'));
    bindAreas(host.querySelector('[data-areas]'));
    if (can('manage_system')) bindRetention(host.querySelector('[data-retention]'));
    onSubmit(host.querySelector('[data-export] form'), async (v, status) => {
      const res = await api('/api/analytics/export' + query(v));
      const name = /filename="([^"]+)"/.exec(res.headers.get('Content-Disposition') || '');
      downloadBlob(await res.blob(), name ? name[1] : `rcam-analytics.${v.format}`);
      setStatus(status, 'Export downloaded', 'ok');
    });
  }

  function bindPlates(el) {
    const form = el.querySelector('form');
    const status = form.querySelector('.status');
    const cancel = el.querySelector('[data-cancel]');
    const edit = (p) => {
      form.reset();
      form.elements.id.value = p ? p.id : ''; // reset() skips hidden inputs
      if (p) for (const k of ['plate', 'list_kind', 'label']) form.elements[k].value = p[k];
      cancel.classList.toggle('hidden', !p);
      form.elements.plate.focus();
    };
    cancel.addEventListener('click', () => { edit(null); setStatus(status, ''); });
    onSubmit(form, async ({ id, ...body }) => {
      const res = await sendJson(id ? 'PUT' : 'POST', '/api/watchlists/plates' + (id ? `/${Number(id)}` : ''), body);
      const saved = await res.json();
      edit(null);
      setStatus(status, `Saved as ${saved.plate}`, 'ok');
      await loadPlates();
    });
    el.querySelector('tbody').addEventListener('click', (ev) => {
      const btn = ev.target.closest('button');
      const plate = btn && plates.find((p) => p.id === Number(btn.closest('tr').dataset.id));
      if (!plate) return;
      if (btn.dataset.act === 'edit') { edit(plate); return; }
      if (!confirm(`Delete plate "${plate.plate}" from the watchlist?`)) return;
      busy(btn, status, async () => {
        await api(`/api/watchlists/plates/${plate.id}`, { method: 'DELETE' });
        if (Number(form.elements.id.value) === plate.id) edit(null);
        setStatus(status, `${plate.plate} deleted`, 'ok');
        await loadPlates();
      });
    });
  }

  async function loadPlates() {
    const el = watchRoot && watchRoot.querySelector('[data-plates] tbody');
    if (!el) return;
    const current = takeTurn('plates');
    try {
      const rows = await getJson('/api/watchlists/plates');
      if (!current()) return;
      plates = rows;
      el.innerHTML = rows.map((p) => `<tr data-id="${Number(p.id)}"><td class="mono">${esc(p.plate)}</td>
        <td>${badge(LIST_KINDS[p.list_kind] || [p.list_kind, ''])}</td><td>${esc(p.label)}</td><td>${esc(p.created_by)}</td><td>${esc(utc(p.created_at))}</td>
        <td><button type="button" class="mini" data-act="edit">Edit</button><button type="button" class="mini danger" data-act="delete">Delete</button></td></tr>`).join('') ||
        emptyRow(6, 'No plates on a watchlist yet.');
    } catch (e) {
      if (current()) el.innerHTML = emptyRow(6, e.message);
    }
  }

  function bindHistory(el) {
    const form = el.querySelector('form');
    const rows = el.querySelector('tbody');
    onSubmit(form, async (v, status) => {
      const items = await getJson('/api/watchlists/plates/history' + query(v));
      rows.innerHTML = items.map((m) => `<tr><td>${esc(utcMs(m.captured_ms))}</td><td>${esc(m.camera_name || m.camera_id)}</td>
        <td class="mono">${esc(m.plate)}</td><td class="mono">${esc(m.plate_raw)}</td>
        <td>${m.list_kind ? badge(LIST_KINDS[m.list_kind] || [m.list_kind, '']) : 'Not listed'}</td><td>${percent(m.confidence)}</td>
        <td><button type="button" class="mini" data-open="${Number(m.event_id)}">Details</button></td></tr>`).join('') ||
        emptyRow(7, 'No plate reads match.');
      setStatus(status, `${items.length} shown`);
    });
    rows.addEventListener('click', (ev) => {
      const btn = ev.target.closest('[data-open]');
      if (btn) openEvent(btn.dataset.open);
    });
    el.addEventListener('toggle', () => { if (el.open && !rows.firstChild) form.requestSubmit(); });
  }

  function areaCard(a) {
    const max = Number(a.max_capacity);
    const count = Number(a.current_count);
    const ratio = max ? count / max : 0;
    const [state, cls] = ratio >= 1 ? ['At capacity', 'crit'] : ratio >= 0.8 ? ['Near capacity', 'warn'] : ['', ''];
    return `<div class="card" data-id="${Number(a.id)}" data-name="${esc(a.area_name)}">
      <div class="card-head"><span class="card-title">${esc(a.area_name)}</span>${state ? badge([state, cls]) : ''}</div>
      <div><strong>${count}</strong> ${max ? `of ${max}` : '(no limit)'}</div>
      ${max ? `<div class="fx-bar ${cls}" role="meter" aria-label="Occupancy of ${esc(a.area_name)}" aria-valuemin="0" aria-valuemax="${max}" aria-valuenow="${clamp(count, 0, max)}" aria-valuetext="${count} of ${max}"><i style="width:${clamp(ratio * 100, 0, 100)}%"></i></div>` : ''}
      <p class="card-meta">${esc(camName(a.camera_id))}, updated ${esc(utc(a.updated_at))}</p>
      ${can('manage_cameras') ? `<div class="card-actions"><button type="button" class="mini" data-act="reset">Reset to 0</button>
        <button type="button" class="mini danger" data-act="delete">Delete</button></div>` : ''}</div>`;
  }

  function bindAreas(el) {
    const status = el.querySelector('[data-status]');
    const form = el.querySelector('form');
    if (form) {
      onSubmit(form, async (v, formStatus) => {
        await sendJson('POST', '/api/analytics/occupancy', { ...v, max_capacity: Number(v.max_capacity) });
        form.reset();
        setStatus(formStatus, 'Area added', 'ok');
        await loadAreas();
      });
    }
    el.querySelector('[data-refresh]').addEventListener('click', loadAreas);
    el.querySelector('.cards').addEventListener('click', (ev) => {
      const btn = ev.target.closest('[data-act]');
      if (!btn) return;
      const { id, name } = btn.closest('.card').dataset;
      const reset = btn.dataset.act === 'reset';
      if (!confirm(reset ? `Reset the count of "${name}" to 0?` : `Delete occupancy area "${name}"?`)) return;
      busy(btn, status, async () => {
        await api(`/api/analytics/occupancy/${id}${reset ? '/reset' : ''}`, { method: reset ? 'POST' : 'DELETE' });
        await loadAreas();
      });
    });
  }

  async function loadAreas() {
    if (!watchRoot) return;
    const current = takeTurn('areas');
    const el = watchRoot.querySelector('[data-areas]');
    const status = el.querySelector('[data-status]');
    try {
      const rows = await getJson('/api/analytics/occupancy');
      if (!current()) return;
      el.querySelector('.cards').innerHTML = rows.map(areaCard).join('') || '<p class="hint">No occupancy areas yet.</p>';
      setStatus(status, '');
    } catch (e) {
      if (current()) setStatus(status, e.message, 'err');
    }
  }

  function bindRetention(el) {
    const form = el.querySelector('form');
    const status = form.querySelector('.status');
    let saved = null;
    const fill = (cfg) => {
      saved = cfg;
      for (const k of Object.keys(RETENTION)) form.elements[k].value = cfg[k];
    };
    onSubmit(form, async (v) => {
      if (!saved) throw new Error('Load the current values first: close and reopen this section');
      const cfg = Object.fromEntries(Object.keys(RETENTION).map((k) => [k, Number(v[k])]));
      const stricter = Object.keys(cfg).some((k) => cfg[k] > 0 && (saved[k] === 0 || cfg[k] < saved[k]));
      if (stricter && !confirm('The new limits permanently delete older analytics data. Continue?')) {
        setStatus(status, 'Not saved');
        return;
      }
      fill(await (await sendJson('PUT', '/api/analytics/retention', cfg)).json());
      setStatus(status, 'Retention saved', 'ok');
    });
    el.addEventListener('toggle', () => {
      if (!el.open || saved) return;
      setStatus(status, 'Loading…');
      busy(form.querySelector('[type="submit"]'), status, async () => {
        fill(await getJson('/api/analytics/retention'));
        setStatus(status, '');
      });
    });
  }

  async function loadWatchlistsPanel(container) {
    if (!container) return;
    injectStyles();
    // Appended, because the container may be the analytics tab with its own panels.
    let host = container.querySelector('.fx-watch');
    if (!host) {
      host = document.createElement('div');
      host.className = 'fx-watch';
      container.appendChild(host);
      buildWatch(host);
    }
    watchRoot = host;
    await Promise.all([loadPlates(), loadAreas()]);
  }

  // ---- lifecycle ----

  function init() {
    injectStyles();
  }

  // On logout: nothing of this user may stay in memory or in the page.
  function cleanup() {
    for (const key of Object.keys(turns)) turns[key]++;
    if (frameObserver) frameObserver.disconnect();
    frameWaiting = [];
    [...frames.keys()].forEach(dropFrame);
    document.querySelectorAll('.fx-dialog').forEach((dlg) => { dlg.close(); dlg.remove(); });
    if (review.root) review.root.innerHTML = '';
    Object.assign(review, { root: null, sub: 'queue', items: [], next: null, cursors: [null], undo: null });
    if (watchRoot) watchRoot.remove();
    watchRoot = null;
    plates = [];
  }

  window.RcamForensics = { init, loadReviewTab, loadWatchlistsPanel, openRedactDialog, downloadCaseBundle, cleanup };
})();
