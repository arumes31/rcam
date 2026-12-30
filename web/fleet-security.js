'use strict';

// Fleet & security workspace: camera fleet, storage, access control, schedules
// and integrations. Uses the app.js globals ($, esc, api, can, ...) at call
// time only.
(() => {
  // ---- styles ----

  const STYLES = `
.fl-nav { display: flex; gap: 2px; margin-bottom: var(--gap); overflow-x: auto; background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); }
.fl-nav button { min-height: 36px; padding: 6px 16px; background: transparent; border: 0; border-bottom: 3px solid transparent; border-radius: 0; color: var(--muted); }
.fl-nav button:hover { background: var(--bg); color: var(--text); }
.fl-nav button[aria-current="true"] { border-bottom-color: var(--accent); color: var(--accent); }
.fl-cols { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(460px, 100%), 1fr)); gap: 0 var(--gap); align-items: start; }
.fl-cols > .panel { min-width: 0; }
.fl-cols > .fl-wide { grid-column: 1 / -1; }
.fl-set { min-width: 0; margin: 0; padding: 0; border: 0; }
.fl-set > .form-actions, .panel > .form-actions { margin: 10px 0; }
.fl-sub { margin: 16px 0 8px; padding-top: 12px; border-top: 1px solid var(--hairline); }
.fl-scroll { max-height: 420px; overflow: auto; }
.fl-scroll th { white-space: nowrap; }
.fl-scroll td { overflow-wrap: anywhere; min-width: 70px; }
.fl-num { font-variant-numeric: tabular-nums; white-space: nowrap; }
.fl-pick { display: grid; grid-template-columns: repeat(auto-fill, minmax(190px, 1fr)); gap: 4px 12px; max-height: 170px; margin: 8px 0 12px; padding: 8px 10px; overflow: auto; background: var(--bg); border: 1px solid var(--border); border-radius: var(--radius); }
.fl-pick label { display: flex; align-items: center; gap: 6px; min-width: 0; font-size: 12.5px; overflow-wrap: anywhere; }
.fl-note { margin: 8px 0; padding: 8px 11px; background: var(--warn-tint); border: 1px solid var(--border); border-left: 3px solid var(--warn); border-radius: var(--radius); font-size: 12.5px; overflow-wrap: anywhere; }
.fl-note.crit { background: var(--crit-tint); border-left-color: var(--crit); }
.fl-note.ok { background: var(--ok-tint); border-left-color: var(--ok); }
.fl-secret { display: block; margin: 6px 0; padding: 7px 9px; background: var(--surface); border: 1px solid var(--border); font: 600 13px var(--mono); overflow-wrap: anywhere; user-select: all; }
.fl-facts { display: grid; grid-template-columns: max-content 1fr; gap: 4px 14px; margin: 10px 0; font-size: 12.5px; }
.fl-facts dt { color: var(--muted); }
.fl-facts dd { margin: 0; min-width: 0; overflow-wrap: anywhere; }
.fl-dialog { width: 780px; }
[data-theme="dark"] .fl-nav button:hover { background: var(--surface-2); }
`;

  const SECTIONS = [
    ['fleet', 'Camera Fleet', 'manage_cameras', renderFleet],
    ['storage', 'Storage', 'manage_cameras', renderStorage],
    ['security', 'Security & Access', 'manage_system', renderSecurity],
    ['integrations', 'Schedules & Integrations', 'manage_system', renderIntegrations],
  ];

  let root = null;
  let notices = null;
  let section = 'fleet';
  let groups = [];

  // ---- pure helpers (covered by the self-check at the end) ----

  function duration(sec) {
    if (sec == null) return '—';
    const s = Math.max(0, Math.round(sec));
    const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
    if (d) return `${d}d ${h}h`;
    if (h) return `${h}h ${m}m`;
    return m ? `${m}m ${s % 60}s` : `${s}s`;
  }

  function slaClass(pct) {
    if (pct == null) return '';
    return pct >= 99.9 ? 'ok' : pct >= 99 ? 'warn' : 'crit';
  }

  // Form values <-> bulk patch. '' keeps a field; group values are prefixed
  // with '=' so that "remove from group" differs from "no change".
  function toPatch(v) {
    const p = {};
    if (v.recording) p.recording = v.recording === 'on';
    if (v.motion) p.motion_enabled = v.motion === 'on';
    if (v.sensitivity !== '') p.motion_sensitivity = Number(v.sensitivity);
    if (v.retention !== '') p.retention_days = Number(v.retention);
    if (v.group) p.group_id = v.group.slice(1);
    if (v.transport) p.transport = v.transport;
    if (v.schedule) p.schedule = v.schedule === 'custom' ? v.digits : '';
    return p;
  }

  function fromPatch(p) {
    const flag = (b) => (b == null ? '' : b ? 'on' : 'off');
    const text = (n) => (n == null ? '' : String(n));
    return {
      recording: flag(p.recording),
      motion: flag(p.motion_enabled),
      sensitivity: text(p.motion_sensitivity),
      retention: text(p.retention_days),
      group: p.group_id == null ? '' : '=' + p.group_id,
      transport: p.transport || '',
      schedule: p.schedule == null ? '' : p.schedule ? 'custom' : 'always',
      digits: p.schedule || '',
    };
  }

  // ---- requests ----

  // `_retried` makes api() hand over 202 answers: a camera reboot also answers
  // 202, and a pending approval must show its token.
  async function request(path, method = 'GET', body) {
    const opts = { method, _retried: true };
    if (body !== undefined) opts.body = JSON.stringify(body);
    const res = await api(path, opts);
    if (res.status !== 202) return res;
    const pending = await res.clone().json().catch(() => null);
    if (!pending || !pending.dual_auth_required) return res;
    const note = document.createElement('div');
    note.className = 'fl-note';
    note.innerHTML = `<strong>Second approval required</strong> (dual_auth_required) for
      <span class="mono">${esc(pending.action)}</span>, request #${esc(pending.request_id)}: ${esc(pending.message)}.
      Another administrator must approve it before ${esc(when(pending.expires_at))}. It then continues automatically while this page stays open.
      <div>Request token: <code class="fl-secret">${esc(pending.token)}</code></div>`;
    if (notices) notices.appendChild(note);
    try {
      return await waitDualAuth(path, opts, pending);
    } finally {
      note.remove();
    }
  }

  async function json(path, method, body) {
    const res = await request(path, method, body);
    return res.status === 204 ? null : res.json();
  }

  // Disable `control` (button or fieldset) while `work` runs; its return value
  // becomes the status text.
  async function run(control, status, work) {
    const focused = document.activeElement;
    control.disabled = true;
    setStatus(status, 'Working…');
    try {
      setStatus(status, (await work()) || '', 'ok');
    } catch (e) {
      setStatus(status, e.message, 'err');
    } finally {
      control.disabled = false;
      if (focused && focused.isConnected && document.activeElement === document.body) focused.focus();
    }
  }

  // Only the newest load may write to the box.
  async function fill(box, load) {
    const seq = box.flSeq = (box.flSeq || 0) + 1;
    box.innerHTML = '<p class="hint">Loading…</p>';
    let html;
    try {
      html = await load();
    } catch (e) {
      html = `<p class="error" role="alert">${esc(e.message)}</p>`;
    }
    if (box.flSeq !== seq) return false;
    box.innerHTML = html;
    return true;
  }

  // ---- markup ----

  const STATUS = '<span class="status" role="status"></span>';

  function when(iso) {
    const t = new Date(iso || NaN);
    return Number.isNaN(t.getTime()) ? '—' : t.toLocaleString();
  }

  const badge = (text, cls = '') => `<span class="badge ${cls}">${esc(text)}</span>`;
  const num = (text) => `<span class="fl-num">${esc(text)}</span>`;
  const option = (value, label, selected) =>
    `<option value="${esc(value)}"${selected ? ' selected' : ''}>${esc(label)}</option>`;
  const options = (pairs, selected) => pairs.map(([v, l]) => option(v, l, v === selected)).join('');
  const facts = (pairs) => `<dl class="fl-facts">${pairs.map(([k, html]) => `<dt>${esc(k)}</dt><dd>${html}</dd>`).join('')}</dl>`;
  const delBtn = (id, name) =>
    `<button type="button" class="mini danger" data-del="${esc(id)}" data-name="${esc(name)}" aria-label="Delete ${esc(name)}">Delete</button>`;

  // `rows` holds finished HTML cells.
  function table(heads, rows, empty) {
    if (!rows.length) return `<p class="hint">${esc(empty)}</p>`;
    return `<div class="fl-scroll"><table><thead><tr>${heads.map((h) => `<th scope="col">${esc(h)}</th>`).join('')}</tr></thead>` +
      `<tbody>${rows.map((r) => `<tr>${r.map((c) => `<td>${c}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`;
  }

  // Adds a panel and returns a query function for its content.
  function panel(pane, title, html, wide) {
    const el = document.createElement('section');
    el.className = 'panel' + (wide ? ' fl-wide' : '');
    el.innerHTML = `<h3>${esc(title)}</h3>${html}`;
    pane.appendChild(el);
    return (sel) => el.querySelector(sel);
  }

  function onSubmit(form, work) {
    form.addEventListener('submit', (ev) => {
      ev.preventDefault();
      run(form.querySelector('fieldset'), form.querySelector('.status'), () => work(form.elements));
    });
  }

  function onDelete(box, status, path, question, reload) {
    box.addEventListener('click', (ev) => {
      const btn = ev.target.closest('[data-del]');
      if (!btn || !confirm(question(btn.dataset.name))) return;
      run(btn, status, async () => {
        await json(path + btn.dataset.del, 'DELETE');
        await reload();
        return 'Removed';
      });
    });
  }

  // The app-wide grid only sets `title` on its cells; add the accessible name.
  function scheduleGrid(el, maxDigit, onChange) {
    const label = () => el.querySelectorAll('.sched-cell').forEach((c) => c.setAttribute('aria-label', c.title));
    const grid = makeScheduleGrid(el, '', maxDigit, () => { label(); if (onChange) onChange(); });
    label();
    return { get: grid.get, set: (s) => { grid.set(s); label(); } };
  }

  // The clipboard API is missing on plain-HTTP installs: select the text there.
  async function copyFrom(el, status) {
    try {
      await navigator.clipboard.writeText(el.textContent);
      setStatus(status, 'Copied to clipboard', 'ok');
    } catch (e) {
      getSelection().selectAllChildren(el);
      setStatus(status, 'Text selected: press Ctrl+C to copy');
    }
  }

  const camOptions = () => option('', 'Select a camera…', true) + camOptionsHtml();

  function closeModal() {
    const dlg = document.getElementById('rcam-fleet-dialog');
    if (dlg) dlg.remove();
  }

  function openModal(title) {
    closeModal();
    const dlg = document.createElement('dialog');
    dlg.id = 'rcam-fleet-dialog';
    dlg.className = 'rc-dialog fl-dialog';
    dlg.setAttribute('aria-labelledby', 'rcam-fleet-dialog-title');
    dlg.innerHTML = `<div class="rc-dialog-head"><h2 id="rcam-fleet-dialog-title">${esc(title)}</h2>
      <button type="button" class="secondary">Close</button></div><div class="rc-dialog-body"></div>`;
    dlg.querySelector('button').addEventListener('click', () => dlg.close());
    dlg.addEventListener('close', () => dlg.remove());
    document.body.appendChild(dlg);
    dlg.showModal();
    return dlg.querySelector('.rc-dialog-body');
  }

  // ---- camera fleet ----

  const RANGES = [['1', 'Last 24 hours'], ['7', 'Last 7 days'], ['30', 'Last 30 days'], ['90', 'Last 90 days'], ['365', 'Last 365 days']];
  const since = (days) => Math.floor(Date.now() / 1000) - days * 86400;
  const stateBadge = (s) => badge(s, s === 'online' ? 'ok' : s === 'offline' ? 'crit' : '');

  function renderFleet(pane) {
    uptimePanel(pane);
    bulkPanel(pane);
    devicePanel(pane);
    probePanel(pane);
  }

  function uptimePanel(pane) {
    const q = panel(pane, 'Uptime SLA', `
      <div class="toolbar">
        <label class="inline-label">Range <select class="fl-range">${options(RANGES, '30')}</select></label>
        <button type="button" class="secondary fl-refresh">Refresh</button>
        <span class="hint">SLA: ${badge('99.9 % or more', 'ok')} ${badge('99 % or more', 'warn')} ${badge('below 99 %', 'crit')} Unmonitored time does not count.</span>
      </div>
      <div class="fl-box"></div>`, true);
    const box = q('.fl-box'), range = q('.fl-range');
    const load = () => fill(box, async () => {
      const { cameras } = await json(`/api/cameras/uptime?from=${since(range.value)}`);
      return table(
        ['Camera', 'State', 'Since', 'SLA', 'Online', 'Offline', 'Unmonitored', 'Outages', 'Longest outage', 'Online per outage', 'History'],
        cameras.map((c) => [
          esc(c.name), stateBadge(c.state), num(when(c.state_since)),
          c.uptime_pct == null ? badge('no data') : badge(c.uptime_pct.toFixed(3) + ' %', slaClass(c.uptime_pct)),
          num(duration(c.online_seconds)), num(duration(c.offline_seconds)), num(duration(c.unmonitored_seconds)),
          num(c.outages), num(duration(c.longest_outage_seconds)), num(duration(c.mtbf_seconds)),
          `<button type="button" class="mini" data-history="${esc(c.camera_id)}" data-name="${esc(c.name)}">Connection history</button>`,
        ]), 'No cameras to report.');
    });
    range.addEventListener('change', load);
    q('.fl-refresh').addEventListener('click', load);
    box.addEventListener('click', (ev) => {
      const btn = ev.target.closest('[data-history]');
      if (!btn) return;
      const label = range.selectedOptions[0].textContent;
      fill(openModal(`Connection history: ${btn.dataset.name}`), async () => {
        const { spans } = await json(`/api/cameras/${encodeURIComponent(btn.dataset.history)}/connection-history?limit=200&from=${since(range.value)}`);
        return `<p class="hint">${esc(label)}, newest first${spans.length === 200 ? '; only the latest 200 entries are shown' : ''}.</p>` +
          table(['State', 'Reason', 'Started', 'Ended', 'Duration'], spans.map((s) => [
            stateBadge(s.state), esc(s.reason || '—'), num(when(s.started_at)),
            s.ended_at ? num(when(s.ended_at)) : badge('ongoing', 'accent'), num(duration(s.seconds)),
          ]), 'No connection changes were recorded in this range.');
      });
    });
    load();
  }

  const FIELD_LABELS = {
    recording: 'Recording', motion_enabled: 'Motion detection', motion_sensitivity: 'Motion sensitivity',
    retention_days: 'Retention days', group_id: 'Group', transport: 'Transport', schedule: 'Schedule',
  };

  function patchValue(field, v) {
    if (typeof v === 'boolean') return v ? 'on' : 'off';
    if (field === 'schedule') return v ? 'custom weekly plan' : 'always';
    if (field === 'retention_days') return v ? String(v) : 'default';
    if (field === 'group_id') return v ? (groups.find((g) => g.id === v) || { name: v }).name : 'none';
    return String(v);
  }

  function bulkPanel(pane) {
    const onOff = options([['', 'No change'], ['on', 'On'], ['off', 'Off']]);
    const q = panel(pane, 'Bulk camera edit and templates', `
      <form class="fl-bulk"><fieldset class="fl-set">
        <div class="toolbar">
          <strong class="fl-count" role="status"></strong>
          <button type="button" class="mini" data-pick="1">Select all</button>
          <button type="button" class="mini" data-pick="">Clear selection</button>
        </div>
        <div class="fl-pick" role="group" aria-label="Cameras to change">${camerasCache.map((c) =>
    `<label><input type="checkbox" value="${esc(c.id)}"> ${esc(c.name)}</label>`).join('') || '<span class="hint">No cameras.</span>'}</div>
        <div class="form-grid">
          <label>Recording <select name="recording">${onOff}</select></label>
          <label>Motion detection <select name="motion">${onOff}</select></label>
          <label>Motion sensitivity (1-100) <input type="number" name="sensitivity" min="1" max="100" placeholder="No change"></label>
          <label>Retention days (0 = default) <input type="number" name="retention" min="0" max="3650" placeholder="No change"></label>
          <label>Group <select name="group">${options([['', 'No change'], ['=', 'Remove from group'], ...groups.map((g) => ['=' + g.id, g.name])])}</select></label>
          <label>Transport <select name="transport">${options([['', 'No change'], ['tcp', 'TCP'], ['udp', 'UDP']])}</select></label>
          <label>Recording schedule <select name="schedule">${options([['', 'No change'], ['always', 'Always'], ['custom', 'Custom weekly plan']])}</select></label>
        </div>
        <div class="sched-box fl-plan hidden">
          <div class="sched-scroll"><div class="fl-grid"></div></div>
          <p class="hint">Click a half-hour slot to switch between off, continuous and motion.</p>
        </div>
        <div class="form-actions">
          <button type="submit" class="secondary">Preview changes</button>
          <button type="button" class="fl-apply" disabled>Apply to cameras</button>
          ${STATUS}
        </div>
        <div class="fl-result"></div>
        <h4 class="fl-sub">Camera templates</h4>
        <p class="hint">A template stores the settings above. Load one into the form, then preview and apply it to the selected cameras.</p>
        <div class="toolbar">
          <label class="inline-label">Template name <input type="text" name="template" maxlength="100"></label>
          <button type="button" class="secondary fl-save">Save settings as template</button>
        </div>
      </fieldset></form>
      <span class="status fl-tpl-status" role="status"></span>
      <div class="fl-templates"></div>`, true);
    const form = q('.fl-bulk'), f = form.elements, pick = q('.fl-pick'), apply = q('.fl-apply');
    const result = q('.fl-result'), status = form.querySelector('.status');
    let previewed = null;
    let templates = [];

    const boxes = () => [...pick.querySelectorAll('input')];
    const changed = () => {
      previewed = null;
      apply.disabled = true;
      result.innerHTML = '';
      setStatus(status, '');
      q('.fl-plan').classList.toggle('hidden', f.schedule.value !== 'custom');
      q('.fl-count').textContent = `${boxes().filter((b) => b.checked).length} of ${boxes().length} cameras selected`;
    };
    const grid = scheduleGrid(q('.fl-grid'), 2, changed);
    const readPatch = () => {
      const v = { digits: grid.get() };
      for (const k of ['recording', 'motion', 'sensitivity', 'retention', 'group', 'transport', 'schedule']) v[k] = f[k].value;
      const patch = toPatch(v);
      if (!Object.keys(patch).length) throw new Error('Change at least one setting');
      return patch;
    };
    const describe = (patch) => Object.entries(patch).map(([k, v]) => `${FIELD_LABELS[k] || k}: ${patchValue(k, v)}`).join(', ');

    form.addEventListener('input', (ev) => { if (ev.target !== f.template) changed(); });
    form.addEventListener('click', (ev) => {
      const btn = ev.target.closest('[data-pick]');
      if (!btn) return;
      boxes().forEach((b) => { b.checked = !!btn.dataset.pick; });
      changed();
    });

    const showResult = (r) => {
      const { count, bytes } = r.recordings_expiring;
      result.innerHTML = (count ? `<div class="fl-note crit">The shorter retention removes ${esc(count)} recordings (${esc(fmtBytes(bytes))}) at the next cleanup.</div>` : '') +
        table(['Camera', r.dry_run ? 'Planned changes' : 'Changes made'], r.changes.map((c) => [
          esc(c.name),
          Object.entries(c.fields).map(([k, [from, to]]) =>
            esc(`${FIELD_LABELS[k] || k}: ${patchValue(k, from)} → ${patchValue(k, to)}`)).join('<br>'),
        ]), 'The selected cameras already have these settings.');
    };
    onSubmit(form, async () => {
      const body = { camera_ids: boxes().filter((b) => b.checked).map((b) => b.value), patch: readPatch() };
      if (!body.camera_ids.length) throw new Error('Select at least one camera');
      changed();
      const r = await json('/api/cameras/bulk', 'POST', { ...body, dry_run: true });
      showResult(r);
      if (r.updated) previewed = { body, count: r.recordings_expiring.count, updated: r.updated };
      apply.disabled = !previewed;
      return `${r.updated} cameras would change`;
    });
    apply.addEventListener('click', () => {
      const p = previewed;
      const loss = p.count ? ` ${p.count} recordings will be removed at the next cleanup.` : '';
      if (!confirm(`Change ${p.updated} cameras?${loss}`)) return;
      run(form.querySelector('fieldset'), status, async () => {
        const r = await json('/api/cameras/bulk', 'POST', { ...p.body, dry_run: false });
        changed();
        showResult(r);
        await refreshCameraCache();
        return `${r.updated} cameras changed`;
      });
    });

    const tplStatus = q('.fl-tpl-status'), tplBox = q('.fl-templates');
    const loadTemplates = () => fill(tplBox, async () => {
      templates = await json('/api/camera-templates');
      return table(['Template', 'Settings', 'Created', 'Actions'], templates.map((t) => [
        esc(t.name), esc(describe(t.patch)), `${esc(t.created_by)}, ${num(when(t.created_at))}`,
        `<button type="button" class="mini" data-load="${esc(t.id)}" aria-label="Load into form: ${esc(t.name)}">Load into form</button>${delBtn(t.id, t.name)}`,
      ]), 'No templates yet.');
    });
    q('.fl-save').addEventListener('click', () => {
      if (!form.reportValidity()) return;
      run(form.querySelector('fieldset'), tplStatus, async () => {
        const t = await json('/api/camera-templates', 'POST', { name: f.template.value, patch: readPatch() });
        f.template.value = '';
        await loadTemplates();
        return `Template ${t.name} saved`;
      });
    });
    tplBox.addEventListener('click', (ev) => {
      const btn = ev.target.closest('[data-load]');
      const t = btn && templates.find((x) => String(x.id) === btn.dataset.load);
      if (!t || form.querySelector('fieldset').disabled) return;
      const v = fromPatch(t.patch);
      grid.set(v.digits);
      delete v.digits;
      for (const [k, val] of Object.entries(v)) f[k].value = val;
      // A deleted group is not in the list; do not turn it into "no change".
      const lost = v.group && f.group.value !== v.group;
      if (lost) f.group.value = '';
      changed();
      setStatus(tplStatus, lost ? `Loaded ${t.name}, but its camera group no longer exists` : `Loaded ${t.name} into the form`, lost ? 'err' : 'ok');
      form.scrollIntoView({ block: 'nearest' });
    });
    onDelete(tplBox, tplStatus, '/api/camera-templates/', (n) => `Delete the template "${n}"? Cameras keep their settings.`, loadTemplates);
    changed();
    loadTemplates();
  }

  function devicePanel(pane) {
    const q = panel(pane, 'ONVIF device controls', `
      <fieldset class="fl-set">
        <div class="toolbar">
          <label class="inline-label">Camera <select class="fl-cam">${camOptions()}</select></label>
          <button type="button" class="secondary fl-read">Read device status</button>
        </div>
        ${STATUS}
        <div class="fl-info"></div>
        <h4 class="fl-sub">Clock sync</h4>
        <div class="form-grid">
          <label>Source <select class="fl-mode">${options([['server', 'Set to server time now'], ['ntp', 'Use an NTP server']])}</select></label>
          <label class="fl-ntp hidden">NTP server <input type="text" maxlength="253" placeholder="192.168.1.1" autocomplete="off"></label>
          <label>POSIX time zone (optional) <input type="text" class="fl-tz" maxlength="64" placeholder="Keep the camera's zone" autocomplete="off"></label>
        </div>
        <div class="form-actions"><button type="button" class="fl-clock">Sync clock</button></div>
        <h4 class="fl-sub">Reboot</h4>
        <p class="hint">The camera stops streaming and recording until it is back. Type the exact camera name to confirm.</p>
        <div class="toolbar">
          <label class="inline-label">Camera name <input type="text" class="fl-name" autocomplete="off"></label>
          <button type="button" class="danger fl-reboot" disabled>Reboot camera</button>
        </div>
      </fieldset>`);
    const set = q('.fl-set'), status = q('.status'), cam = q('.fl-cam'), mode = q('.fl-mode'), name = q('.fl-name');
    const selected = () => camerasCache.find((c) => c.id === cam.value);
    const act = (work) => {
      if (!cam.value) { setStatus(status, 'Select a camera first', 'err'); cam.focus(); return; }
      run(set, status, () => work(`/api/cameras/${encodeURIComponent(cam.value)}/device`));
    };
    const nameMatches = () => { q('.fl-reboot').disabled = !selected() || name.value !== selected().name; };
    cam.addEventListener('change', () => {
      q('.fl-info').innerHTML = '';
      name.value = '';
      nameMatches();
      setStatus(status, '');
    });
    name.addEventListener('input', nameMatches);
    mode.addEventListener('change', () => q('.fl-ntp').classList.toggle('hidden', mode.value !== 'ntp'));
    q('.fl-read').addEventListener('click', () => act(async (path) => {
      q('.fl-info').innerHTML = '';
      const d = await json(path);
      const c = d.clock, skew = c && c.skew_seconds;
      const off = Math.abs(skew || 0);
      q('.fl-info').innerHTML = facts([
        ['Manufacturer', esc(d.info.manufacturer || '—')], ['Model', esc(d.info.model || '—')],
        ['Firmware', esc(d.info.firmware || '—')], ['Serial number', esc(d.info.serial || '—')],
        ['Device clock', c ? num(when(c.device_utc)) : 'not reported'],
        ['Clock difference', skew == null ? 'unknown' : badge(`${skew > 0 ? '+' : ''}${skew} s`, off > 60 ? 'crit' : off > 2 ? 'warn' : 'ok')],
        ['Clock source', esc((c && c.source) || '—')], ['Time zone', esc((c && c.timezone) || '—')],
        ['NTP servers', d.ntp ? esc(d.ntp.servers.join(', ') || 'none') + (d.ntp.from_dhcp ? ' (from DHCP)' : '') : 'not reported'],
      ]);
      return `Read at ${when(d.fetched_at)}`;
    }));
    q('.fl-clock').addEventListener('click', () => act(async (path) => {
      const body = { mode: mode.value };
      if (mode.value === 'ntp') body.ntp_server = q('.fl-ntp input').value.trim();
      if (q('.fl-tz').value.trim()) body.timezone = q('.fl-tz').value.trim();
      const r = await json(path + '/clock', 'PUT', body);
      const before = r.previous_skew_seconds == null ? '' : ` It was off by ${r.previous_skew_seconds} s.`;
      return `Clock set.${before}${r.warning ? ' ' + r.warning : ''}`;
    }));
    q('.fl-reboot').addEventListener('click', () => act(async (path) => {
      const r = await json(path + '/reboot', 'POST', { confirm: name.value });
      name.value = '';
      nameMatches();
      return r.acknowledged ? 'The camera confirmed the reboot' : 'Reboot sent; the camera went down before it confirmed';
    }));
  }

  function probePanel(pane) {
    const q = panel(pane, 'Quick-add source probe', `
      <p class="hint">Test a stream before you add the camera. Nothing is saved.</p>
      <form><fieldset class="fl-set">
        <div class="form-grid">
          <label class="full">Stream URL <input type="text" name="url" required placeholder="rtsp://user:password@192.168.1.20:554/stream1" autocomplete="off" spellcheck="false"></label>
          <label>Transport <select name="transport">${options([['tcp', 'TCP'], ['udp', 'UDP']])}</select></label>
        </div>
        <div class="form-actions"><button type="submit">Test source</button>${STATUS}</div>
      </fieldset></form><div class="fl-box"></div>`);
    onSubmit(q('form'), async (f) => {
      q('.fl-box').innerHTML = '';
      const r = await json('/api/cameras/test-source', 'POST', { url: f.url.value.trim(), transport: f.transport.value });
      if (!r.ok) throw new Error(r.message);
      q('.fl-box').innerHTML = facts([
        ['Video codec', esc(r.codec)], ['Resolution', num(`${r.width} × ${r.height}`)],
        ['Frame rate', r.fps > 0 ? num(`${Number(r.fps.toFixed(2))} fps`) : 'not reported'],
        ['Bitrate', r.bitrate_kbps ? num(`${r.bitrate_kbps} kbit/s`) : 'not reported'],
        // The probe reports only whether audio exists, not its codec.
        ['Audio', r.has_audio ? badge('present', 'ok') : badge('none')],
        ['Probe latency', num(`${r.probe_ms} ms`)],
      ]) + r.warnings.map((w) => `<div class="fl-note">${esc(w)}</div>`).join('');
      return 'The source works';
    });
  }

  // ---- storage ----

  function volumeState(v) {
    const [text, cls] = { online: ['online', 'ok'], offline: ['offline', 'crit'], read_only: ['read-only', 'warn'] }[v.state] || [v.state, ''];
    return badge(text, cls) + (v.reason ? ` ${esc(v.reason)}` : '');
  }
  const space = (v) => (v.total_bytes == null ? 'unknown' : num(`${fmtBytes(v.free_bytes)} of ${fmtBytes(v.total_bytes)}`));

  function renderStorage(pane) {
    if (can('manage_system')) {
      volumePanels(pane);
      dryRunPanel(pane, {
        title: 'Retention plan', path: '/api/storage/retention/run',
        hint: 'Finds recordings past their age, quota or storage limit. Locked, protected and case recordings are kept.',
        count: (r) => (r.volumes_offline.length ? 0 : r.expired + r.orphans + r.over_quota + r.over_budget + r.orphan_storyboards),
        question: (r) => `Permanently delete about ${r.expired + r.orphans + r.over_quota + r.over_budget} recordings (${fmtBytes(r.bytes)}) and ${r.orphan_storyboards} orphaned storyboards? This cannot be undone.`,
        render: (r) => (r.volumes_offline.length ? `<div class="fl-note crit">Skipped or stopped early: volume ${esc(r.volumes_offline.join(', '))} is not available.</div>` : '') +
          facts([
            ['Past retention', num(r.expired)], ['File missing', num(r.orphans)], ['Over camera quota', num(r.over_quota)],
            ['Over storage limit', num(r.over_budget)], ['Orphaned storyboards', num(r.orphan_storyboards)],
            [r.dry_run ? 'Space to free' : 'Space freed', num(fmtBytes(r.bytes))],
            ...(r.dry_run ? [] : [['Recordings deleted', num(r.deleted)], ['Failed', r.failed ? badge(r.failed, 'crit') : num(0)]]),
            ['Sample recording IDs', `<span class="mono">${esc(r.sample_ids.join(', ') || '—')}</span>`],
          ]),
      });
      dryRunPanel(pane, {
        title: 'Orphan reclaim', path: '/api/storage/reclaim-orphans',
        hint: 'Finds recording folders of cameras that no longer exist. Folders with locked or archived recordings are kept.',
        count: (r) => r.items.filter((i) => i.status === 'orphan').length,
        question: (r) => `Permanently delete ${r.items.filter((i) => i.status === 'orphan').length} folders (${fmtBytes(r.bytes)})? This cannot be undone.` +
          (r.case_items_without_recording ? ` ${r.case_items_without_recording} case items have lost their recording; these folders may hold that evidence.` : ''),
        render: (r) => (r.case_items_without_recording ? `<div class="fl-note crit">${esc(r.case_items_without_recording)} case items have no recording any more. Check these folders for evidence before you delete them.</div>` : '') +
          facts([[r.dry_run ? 'Space to free' : 'Space freed', num(fmtBytes(r.bytes))], ...(r.dry_run ? [] : [['Folders deleted', num(r.deleted)]])]) +
          table(['Camera folder', 'Size', 'Status'], r.items.map((i) => [
            `<span class="mono">${esc(i.camera_id)}</span>`, num(fmtBytes(i.bytes)),
            badge(i.status, { orphan: 'warn', deleted: 'ok', failed: 'crit' }[i.status]),
          ]), 'No orphaned folders.'),
      });
    }
    gapsPanel(pane);
    policyPanel(pane);
    repairPanel(pane);
  }

  function volumePanels(pane) {
    const v = panel(pane, 'Recording volume', `
      <div class="fl-box"></div>
      <h4 class="fl-sub">Adopt the mounted volume</h4>
      <p class="hint">Use this only after you replaced the disk on purpose. rcam then treats the mounted volume as its own, and retention may remove index entries whose files are not on it.</p>
      <form><fieldset class="fl-set">
        <label class="inline-label"><input type="checkbox" name="confirm" required> The correct volume is mounted</label>
        <div class="form-actions"><button type="submit" class="danger">Adopt volume</button>${STATUS}</div>
      </fieldset></form>`);
    const p = panel(pane, 'Storage pools', `
      <div class="fl-note">Pools are capacity definitions only. Recordings are still written to the default volume, also for cameras with an assigned pool.</div>
      <div class="fl-box"></div>
      <span class="status fl-list-status" role="status"></span>
      <h4 class="fl-sub">Add a pool</h4>
      <form><fieldset class="fl-set">
        <div class="form-grid">
          <label>Name <input type="text" name="title" required maxlength="64"></label>
          <label>Server path <input type="text" name="path" required placeholder="/mnt/archive" spellcheck="false"></label>
          <label>Tier <select name="tier">${options([['hot', 'Hot'], ['cold', 'Cold']])}</select></label>
          <label>Capacity in GB (0 = not set) <input type="number" name="max_gb" min="0" value="0" required></label>
        </div>
        <div class="form-actions"><button type="submit">Add pool</button>${STATUS}</div>
      </fieldset></form>`);
    // One request covers both panels.
    const load = async () => {
      const data = json('/api/storage/volumes');
      await Promise.all([
        fill(v('.fl-box'), async () => {
          const d = (await data).default;
          return facts([['State', volumeState(d)], ['Path', `<span class="mono">${esc(d.path)}</span>`], ['Free space', space(d)]]);
        }),
        fill(p('.fl-box'), async () => table(['Pool', 'Tier', 'Path', 'State', 'Free space', 'Capacity', 'Actions'],
          (await data).pools.map((x) => [
            esc(x.name), badge(x.tier), `<span class="mono">${esc(x.path)}</span>`, volumeState(x), space(x),
            num(x.max_gb ? `${x.max_gb} GB` : 'not set'), delBtn(x.id, x.name),
          ]), 'No storage pools.')),
      ]);
    };
    onSubmit(v('form'), async (f) => {
      if (!confirm('Adopt the volume that is mounted now?')) return '';
      const r = await json('/api/storage/volumes/default/adopt', 'POST', { confirm: f.confirm.checked });
      f.confirm.checked = false;
      await load();
      if (r.state !== 'online') throw new Error(`Marker written, but the volume is ${r.state}: ${r.reason}`);
      return 'Volume adopted';
    });
    onSubmit(p('form'), async (f) => {
      const r = await json('/api/storage/pools', 'POST', {
        name: f.title.value, path: f.path.value, tier: f.tier.value, max_gb: Number(f.max_gb.value),
      });
      p('form').reset();
      await load();
      return `Pool ${r.name} added`;
    });
    onDelete(p('.fl-box'), p('.fl-list-status'), '/api/storage/pools/', (n) => `Delete the pool definition "${n}"? Files on the disk are kept.`, load);
    load();
  }

  // Execute stays locked until a dry run found something to delete.
  function dryRunPanel(pane, o) {
    const q = panel(pane, o.title, `
      <p class="hint">${esc(o.hint)}</p>
      <div class="form-actions">
        <button type="button" class="fl-dry">Dry run</button>
        <button type="button" class="danger fl-exec" disabled>Execute</button>
        ${STATUS}
      </div>
      <div class="fl-box"></div>`);
    const dry = q('.fl-dry'), exec = q('.fl-exec');
    let plan = null;
    const start = (dryRun) => {
      exec.disabled = true;
      run(dry, q('.status'), async () => {
        plan = null;
        q('.fl-box').innerHTML = '';
        const r = await json(o.path, 'POST', { dry_run: dryRun });
        q('.fl-box').innerHTML = o.render(r);
        if (!dryRun) return 'Finished';
        plan = o.count(r) ? r : null;
        exec.disabled = !plan;
        return plan ? 'Dry run finished; nothing was deleted' : 'Dry run finished; nothing to delete';
      });
    };
    dry.addEventListener('click', () => start(true));
    exec.addEventListener('click', () => { if (confirm(o.question(plan))) start(false); });
  }

  function gapsPanel(pane) {
    const q = panel(pane, 'Recording gaps', `
      <div class="toolbar">
        <label class="inline-label">Camera <select class="fl-cam">${option('', 'All cameras', true)}${camOptionsHtml()}</select></label>
        <label class="inline-label">Range <select class="fl-range">${options(RANGES, '7')}</select></label>
        <button type="button" class="secondary fl-refresh">Refresh</button>
      </div>
      <div class="fl-box"></div>`, true);
    const load = () => fill(q('.fl-box'), async () => {
      const from = new Date(since(q('.fl-range').value) * 1000).toISOString();
      const params = new URLSearchParams({ from, limit: 200, camera_id: q('.fl-cam').value });
      const { gaps } = await json(`/api/recordings/gaps?${params}`);
      return (gaps.length === 200 ? '<p class="hint">Only the latest 200 gaps are shown.</p>' : '') +
        table(['Camera', 'Started', 'Ended', 'Duration', 'Reason'], gaps.map((g) => [
          esc(camName(g.camera_id)), num(when(g.started_at)),
          g.ended_at ? num(when(g.ended_at)) : badge('ongoing', 'crit'),
          num(duration(((g.ended_at ? Date.parse(g.ended_at) : Date.now()) - Date.parse(g.started_at)) / 1000)),
          esc(g.reason.replace(/_/g, ' ')),
        ]), 'No recording gaps in this range.');
    });
    q('.fl-cam').addEventListener('change', load);
    q('.fl-range').addEventListener('change', load);
    q('.fl-refresh').addEventListener('click', load);
    load();
  }

  function policyPanel(pane) {
    const q = panel(pane, 'Camera storage policy', `
      <div class="toolbar"><label class="inline-label">Camera <select class="fl-cam">${camOptions()}</select></label></div>
      <div class="fl-box"></div>`);
    const cam = q('.fl-cam'), box = q('.fl-box');
    const text = (v) => esc(v == null ? '' : v);
    cam.addEventListener('change', async () => {
      if (!cam.value) { fill(box, async () => ''); return; }
      const path = `/api/cameras/${encodeURIComponent(cam.value)}/storage-policy`;
      // The form exists only after a successful load, so a failed load cannot
      // overwrite the stored policy with blanks.
      const current = await fill(box, async () => {
        const [p, pools] = await Promise.all([
          json(path), can('manage_system') ? json('/api/storage/pools').then((r) => r.pools) : [],
        ]);
        const list = pools.map((x) => [String(x.id), `${x.name} (${x.tier})`]);
        const pool = p.pool_id == null ? '' : String(p.pool_id);
        if (pool && !list.some(([id]) => id === pool)) list.push([pool, `Pool #${pool}`]);
        return `<form><fieldset class="fl-set">
          <div class="form-grid">
            <label>Continuous retention days <input type="number" name="continuous" min="1" max="3650" placeholder="Camera default" value="${text(p.continuous_retention_days)}"></label>
            <label>Event retention days <input type="number" name="event" min="1" max="3650" placeholder="Same as continuous" value="${text(p.event_retention_days)}"></label>
            <label>Maximum bitrate (kbit/s) <input type="number" name="bitrate" min="64" max="1000000" placeholder="No limit" value="${text(p.max_bitrate_kbps)}"></label>
            <label>Storage pool (definition only) <select name="pool">${options([['', 'Default volume'], ...list], pool)}</select></label>
            <label class="full">Backup stream URL <input type="text" name="backup" maxlength="500" placeholder="None" autocomplete="off" spellcheck="false" value="${text(p.backup_rtsp_url)}"></label>
          </div>
          <p class="hint">A shorter retention removes older recordings at the next cleanup.</p>
          <div class="form-actions"><button type="submit">Save policy</button>${STATUS}</div>
        </fieldset></form>`;
      });
      const form = current && box.querySelector('form');
      if (!form) return;
      onSubmit(form, async (f) => {
        const n = (el) => (el.value === '' ? null : Number(el.value));
        await json(path, 'PUT', {
          continuous_retention_days: n(f.continuous), event_retention_days: n(f.event),
          max_bitrate_kbps: n(f.bitrate), pool_id: n(f.pool), backup_rtsp_url: f.backup.value.trim() || null,
        });
        return 'Policy saved';
      });
    });
  }

  function repairPanel(pane) {
    const q = panel(pane, 'Recording repair', `
      <p class="hint">Rebuilds the container of a damaged recording without re-encoding. This replaces the file and its checksum. Locked, protected and case recordings are refused.</p>
      <form><fieldset class="fl-set">
        <label class="inline-label">Recording ID <input type="number" name="rec" min="1" required></label>
        <div class="form-actions"><button type="submit">Repair recording</button>${STATUS}</div>
      </fieldset></form><div class="fl-box"></div>`);
    onSubmit(q('form'), async (f) => {
      const id = Number(f.rec.value);
      if (!confirm(`Repair recording ${id}? The file and its checksum are replaced.`)) return '';
      q('.fl-box').innerHTML = '';
      const r = await json(`/api/recordings/${id}/repair`, 'POST');
      q('.fl-box').innerHTML = facts([
        ['Recording', num(r.id)], ['Health', badge(r.health, 'ok')], ['Duration', num(duration(r.duration_s))],
        ['Size', num(fmtBytes(r.size))], ['SHA-256', `<span class="mono">${esc(r.checksum)}</span>`],
      ]);
      return 'Recording repaired';
    });
  }

  // ---- security & access ----

  function renderSecurity(pane) {
    keysPanel(pane);
    if (can('manage_users')) {
      accessPanel(pane);
      lockoutsPanel(pane);
      totpPanel(pane);
    } else {
      panel(pane, 'Access rules, lockouts and 2FA reset', '<p class="hint">Only administrators who can manage users may use these controls.</p>');
    }
    logsPanel(pane);
    backupPanel(pane);
  }

  function keysPanel(pane) {
    const q = panel(pane, 'API keys', `
      <div class="fl-new"></div>
      <div class="fl-box"></div>
      <span class="status fl-list-status" role="status"></span>
      <h4 class="fl-sub">Create a key</h4>
      <form><fieldset class="fl-set">
        <div class="form-grid">
          <label>Name <input type="text" name="title" required maxlength="100"></label>
          <label>Scope <select name="scope">${options([
    ['metrics', 'metrics: monitoring only'], ['read', 'read: view, and metrics'],
    ['control', 'control: operate cameras, and read'], ['admin', 'admin: change settings, and control']], 'read')}</select></label>
          <label>Expires after days (blank = never) <input type="number" name="days" min="1" max="3650" value="90"></label>
        </div>
        <p class="hint">A key acts with your account's current role and camera permissions, limited by its scope.</p>
        <div class="form-actions"><button type="submit">Create key</button>${STATUS}</div>
      </fieldset></form>`, true);
    const box = q('.fl-box');
    const load = () => fill(box, async () => table(['Name', 'Key', 'Owner', 'Scopes', 'Created', 'Expires', 'Last used', 'Actions'],
      (await json('/api/keys')).map((k) => [
        esc(k.name), `<span class="mono">${esc(k.prefix)}…</span>`, esc(k.username),
        k.scopes.map((s) => badge(s, s === 'admin' ? 'crit' : s === 'control' ? 'warn' : 'accent')).join(' '), num(when(k.created_at)),
        !k.expires_at ? 'never' : Date.parse(k.expires_at) <= Date.now() ? badge('expired', 'crit') : num(when(k.expires_at)),
        k.last_used_at ? num(when(k.last_used_at)) : 'never', delBtn(k.id, k.name),
      ]), 'No API keys.'));
    onSubmit(q('form'), async (f) => {
      const body = { name: f.title.value, scopes: [f.scope.value] };
      if (f.days.value) body.expires_in_days = Number(f.days.value);
      const k = await json('/api/keys', 'POST', body);
      q('.fl-new').innerHTML = `<div class="fl-note ok"><strong>New key: ${esc(k.name)}</strong>
        <div>Copy it now. It cannot be shown again.</div>
        <code class="fl-secret">${esc(k.key)}</code>
        <div class="form-actions"><button type="button" class="fl-copy">Copy key</button>
        <button type="button" class="secondary fl-done">I have saved it</button>${STATUS}</div></div>`;
      q('.fl-copy').addEventListener('click', () => copyFrom(q('.fl-new .fl-secret'), q('.fl-new .status')));
      q('.fl-done').addEventListener('click', () => { q('.fl-new').innerHTML = ''; });
      q('.fl-new').scrollIntoView({ block: 'nearest' });
      q('form').reset();
      await load();
      return 'Key created';
    });
    onDelete(box, q('.fl-list-status'), '/api/keys/', (n) => `Delete the API key "${n}"? Programs that use it stop working at once.`, load);
    load();
  }

  function accessPanel(pane) {
    const q = panel(pane, 'Access rules and lockout policy', '<div class="fl-box"></div>');
    fill(q('.fl-box'), async () => {
      const c = await json('/api/security/access');
      return `<form><fieldset class="fl-set">
        <div class="form-grid">
          <label>Allowed addresses <textarea name="allow" rows="4" class="mono" spellcheck="false" placeholder="192.168.0.0/16">${esc(c.allow.join('\n'))}</textarea></label>
          <label>Blocked addresses <textarea name="block" rows="4" class="mono" spellcheck="false" placeholder="203.0.113.0/24">${esc(c.block.join('\n'))}</textarea></label>
        </div>
        <p class="hint">One address or CIDR range per line. If the allowed list has entries, all other addresses are refused. Rules that would block your own address are not saved.</p>
        <div class="form-grid">
          <label>Failed sign-ins before lockout <input type="number" name="max" min="3" max="100" required value="${esc(c.max_failures)}"></label>
          <label>Counting window (seconds) <input type="number" name="window" min="60" max="86400" required value="${esc(c.window_seconds)}"></label>
          <label>Lockout duration (seconds) <input type="number" name="lockout" min="60" max="86400" required value="${esc(c.lockout_seconds)}"></label>
        </div>
        <div class="form-actions"><button type="submit">Save access rules</button>${STATUS}</div>
      </fieldset></form>`;
    }).then(() => {
      const form = q('form');
      if (!form) return;
      onSubmit(form, async (f) => {
        const list = (el) => el.value.split(/[\s,]+/).filter(Boolean);
        const c = await json('/api/security/access', 'PUT', {
          max_failures: Number(f.max.value), window_seconds: Number(f.window.value), lockout_seconds: Number(f.lockout.value),
          allow: list(f.allow), block: list(f.block),
        });
        f.allow.value = c.allow.join('\n');
        f.block.value = c.block.join('\n');
        return 'Access rules saved';
      });
    });
  }

  function lockoutsPanel(pane) {
    const q = panel(pane, 'Active lockouts', `
      <div class="toolbar"><button type="button" class="secondary fl-refresh">Refresh</button>${STATUS}</div>
      <div class="fl-box"></div>`);
    const load = () => fill(q('.fl-box'), async () => table(['Type', 'Address', 'User', 'Failures', 'Locked until', 'Actions'],
      (await json('/api/security/lockouts')).map((l) => [
        badge(l.kind === 'ip' ? 'address' : 'sign-in'), `<span class="mono">${esc(l.ip || '—')}</span>`, esc(l.username || '—'), num(l.failures),
        num(`${when(l.until)} (${duration(l.retry_after)})`),
        `<button type="button" class="mini" data-clear="${esc(l.id)}" aria-label="Clear lockout of ${esc(l.username || l.ip)}">Clear lockout</button>`,
      ]), 'No active lockouts.'));
    q('.fl-refresh').addEventListener('click', load);
    q('.fl-box').addEventListener('click', (ev) => {
      const btn = ev.target.closest('[data-clear]');
      if (!btn) return;
      run(btn, q('.status'), async () => {
        await json('/api/security/lockouts/' + btn.dataset.clear, 'DELETE');
        await load();
        return 'Lockout cleared';
      });
    });
    load();
  }

  function totpPanel(pane) {
    const q = panel(pane, 'Reset two-factor sign-in', `
      <p class="hint">For a user who lost the authenticator and the recovery codes. The user is signed out everywhere and then signs in with the password only.</p>
      <div class="fl-box"></div>`);
    fill(q('.fl-box'), async () => {
      const users = (await json('/api/users')).filter((u) => u.id !== currentUser.id);
      if (!users.length) return '<p class="hint">There are no other users. Use a recovery code to disable your own 2FA.</p>';
      return `<form><fieldset class="fl-set">
        <label class="inline-label">User <select name="user" required>${options([['', 'Select a user…'], ...users.map((u) => [String(u.id), `${u.username} (${u.role})`])], '')}</select></label>
        <div class="form-actions"><button type="submit" class="danger">Reset 2FA</button>${STATUS}</div>
      </fieldset></form>`;
    }).then(() => {
      const form = q('form');
      if (!form) return;
      onSubmit(form, async (f) => {
        const name = f.user.selectedOptions[0].textContent;
        if (!confirm(`Remove two-factor sign-in from ${name} and end all of their sessions?`)) return '';
        await json(`/api/users/${f.user.value}/totp/reset`, 'POST');
        f.user.value = '';
        return `2FA was reset for ${name}`;
      });
    });
  }

  function logsPanel(pane) {
    const q = panel(pane, 'Log integrity', `
      <p class="hint">Checks that no system log entry was changed or removed.</p>
      <div class="form-actions"><button type="button" class="fl-verify">Verify system log</button>${STATUS}</div>
      <div class="fl-box"></div>`);
    q('.fl-verify').addEventListener('click', () => run(q('.fl-verify'), q('.status'), async () => {
      q('.fl-box').innerHTML = '';
      const r = await json('/api/logs/verify');
      q('.fl-box').innerHTML = facts([
        ['Result', r.valid ? badge('valid', 'ok') : badge('broken', 'crit')], ['Entries checked', num(r.checked)],
        ['Pruned by rotation', num(r.pruned)], ['Broken at log ID', r.broken_at == null ? '—' : badge(r.broken_at, 'crit')],
      ]);
      return '';
    }));
  }

  function backupPanel(pane) {
    const q = panel(pane, 'Configuration backup', `
      <p class="hint">The export has no passwords, tokens or other secrets.</p>
      <div class="form-actions"><button type="button" class="fl-export">Export configuration</button><span class="status fl-export-status" role="status"></span></div>
      <h4 class="fl-sub">Restore</h4>
      <p class="hint">Adds and updates entries from an export. Entries that are not in the file are kept.</p>
      <form><fieldset class="fl-set">
        <div class="form-grid">
          <label class="full">Export file <input type="file" name="file" accept=".json,application/json"></label>
          <label class="full">Or paste the JSON <textarea name="bundle" rows="5" class="mono" required spellcheck="false"></textarea></label>
        </div>
        <div class="form-actions">
          <button type="submit" class="secondary">Check file</button>
          <button type="button" class="danger fl-restore" disabled>Restore configuration</button>${STATUS}
        </div>
      </fieldset></form><div class="fl-box"></div>`, true);
    const form = q('form'), f = form.elements, restore = q('.fl-restore'), status = form.querySelector('.status');
    let checked = null;
    const reset = () => { checked = null; restore.disabled = true; q('.fl-box').innerHTML = ''; setStatus(status, ''); };
    q('.fl-export').addEventListener('click', () => run(q('.fl-export'), q('.fl-export-status'), async () => {
      downloadBlob(await (await request('/api/system/config/export')).blob(), `rcam-config-${new Date().toISOString().slice(0, 10)}.json`);
      return 'Configuration exported';
    }));
    f.bundle.addEventListener('input', reset);
    f.file.addEventListener('change', () => {
      const file = f.file.files[0];
      reset();
      if (file) run(form.querySelector('fieldset'), status, async () => { f.bundle.value = await file.text(); return `Loaded ${file.name}`; });
    });
    const show = (r) => {
      q('.fl-box').innerHTML =
        table(['Table', r.dry_run ? 'To add' : 'Added', r.dry_run ? 'To update' : 'Updated', 'Unchanged'],
          Object.entries(r.plan).map(([name, c]) => [`<span class="mono">${esc(name)}</span>`, num(c.add), num(c.update), num(c.unchanged)]), 'The file has no tables.') +
        facts([['Settings changed', `<span class="mono">${esc(r.settings.join(', ') || 'none')}</span>`]]) +
        (r.missing_secrets.length ? `<div class="fl-note"><strong>${esc(r.missing_secrets.length)} secrets are missing.</strong>
          Enter them again after the restore. The affected entries ${r.dry_run ? 'will be' : 'were'} turned off where possible.
          <ul>${r.missing_secrets.map((s) => `<li class="mono">${esc(s)}</li>`).join('')}</ul></div>` : '');
    };
    onSubmit(form, async () => {
      reset();
      let bundle;
      try { bundle = JSON.parse(f.bundle.value); } catch (e) { throw new Error('This is not valid JSON: ' + e.message); }
      show(await json('/api/system/config/restore', 'POST', { dry_run: true, bundle }));
      checked = bundle;
      restore.disabled = false;
      return 'The file is valid; nothing was changed';
    });
    restore.addEventListener('click', () => {
      if (!confirm('Restore this configuration? Existing entries with the same ID are overwritten.')) return;
      const bundle = checked;
      run(form.querySelector('fieldset'), status, async () => {
        const r = await json('/api/system/config/restore', 'POST', { dry_run: false, bundle });
        reset();
        show(r);
        await refreshCameraCache();
        return 'Configuration restored';
      });
    });
  }

  // ---- schedules & integrations ----

  function renderIntegrations(pane) {
    holidaysPanel(pane);
    mqttPanel(pane);
    windowsPanel(pane);
    deliveriesPanel(pane);
    secretPanel(pane);
    observabilityPanel(pane);
  }

  function holidaysPanel(pane) {
    const q = panel(pane, 'Holiday calendar', `
      <div class="fl-box"></div>
      <span class="status fl-list-status" role="status"></span>
      <h4 class="fl-sub">Add a holiday</h4>
      <form><fieldset class="fl-set">
        <div class="form-grid">
          <label>Date <input type="date" name="date" required></label>
          <label>Name <input type="text" name="title" required maxlength="100"></label>
          <label class="check"><input type="checkbox" name="yearly"> Repeat every year</label>
        </div>
        <div class="form-actions"><button type="submit">Add holiday</button>${STATUS}</div>
      </fieldset></form>`);
    const load = () => fill(q('.fl-box'), async () => table(['Date', 'Name', 'Repeats', 'Actions'],
      (await json('/api/schedules/holidays')).map((h) => [
        num(h.date), esc(h.name), h.recurring ? badge('every year', 'accent') : 'once', delBtn(h.id, h.name),
      ]), 'No holidays.'));
    onSubmit(q('form'), async (f) => {
      const h = await json('/api/schedules/holidays', 'POST', {
        date: f.yearly.checked ? f.date.value.slice(-5) : f.date.value, name: f.title.value,
      });
      q('form').reset();
      await load();
      return `${h.name} added`;
    });
    onDelete(q('.fl-box'), q('.fl-list-status'), '/api/schedules/holidays/', (n) => `Delete the holiday "${n}"?`, load);
    load();
  }

  function windowsPanel(pane) {
    const q = panel(pane, 'Maintenance windows', `
      <p class="hint">Alerts of the covered cameras are muted while a window is active. Recording continues.</p>
      <div class="fl-box"></div>
      <span class="status fl-list-status" role="status"></span>
      <h4 class="fl-sub">Add a window</h4>
      <form><fieldset class="fl-set">
        <div class="form-grid">
          <label>Name <input type="text" name="title" required maxlength="100"></label>
          <label>Applies to <select name="scope">${options([['all', 'All cameras'], ['cameras', 'Selected cameras'], ['group', 'A camera group']])}</select></label>
          <label>Timing <select name="timing">${options([['once', 'One time'], ['weekly', 'Every week']])}</select></label>
        </div>
        <fieldset class="fl-set" data-when="cameras"><label class="inline-label">Cameras <select name="cameras" multiple required size="5">${camOptionsHtml()}</select></label></fieldset>
        <fieldset class="fl-set" data-when="group"><label class="inline-label">Group <select name="group" required>${options(groups.map((g) => [g.id, g.name]))}</select></label></fieldset>
        <fieldset class="fl-set" data-when="once"><div class="form-grid">
          <label>Start (your local time) <input type="datetime-local" name="start" required></label>
          <label>End (at most 30 days later) <input type="datetime-local" name="end" required></label>
        </div></fieldset>
        <fieldset class="fl-set" data-when="weekly"><div class="sched-box">
          <div class="sched-scroll"><div class="fl-grid"></div></div>
          <p class="hint">Mark the half-hour slots with maintenance, in server local time.</p>
        </div></fieldset>
        <div class="form-actions"><button type="submit">Add window</button>${STATUS}</div>
      </fieldset></form>`, true);
    const form = q('form'), f = form.elements;
    const grid = scheduleGrid(q('.fl-grid'), 1);
    // Disabled fieldsets keep hidden required fields from blocking the form.
    const sync = () => form.querySelectorAll('[data-when]').forEach((s) => {
      const on = s.dataset.when === f.scope.value || s.dataset.when === f.timing.value;
      s.disabled = !on;
      s.classList.toggle('hidden', !on);
    });
    form.addEventListener('change', sync);
    sync();
    const scope = (w) => (w.scope === 'all' ? 'All cameras' : w.scope === 'group'
      ? 'Group: ' + patchValue('group_id', w.group_id) : w.camera_ids.map(camName).join(', '));
    const state = (w) => {
      if (!w.enabled) return badge('disabled');
      if (w.active) return badge('active', 'warn');
      return w.end_at && Date.parse(w.end_at) <= Date.now() ? badge('ended') : badge('planned', 'accent');
    };
    const load = () => fill(q('.fl-box'), async () => table(['Name', 'State', 'Applies to', 'Time', 'Created by', 'Actions'],
      (await json('/api/maintenance-windows')).map((w) => [
        esc(w.name), state(w), esc(scope(w)),
        w.start_at ? num(`${when(w.start_at)} – ${when(w.end_at)}`) : `every week, ${esc(duration((w.schedule.match(/1/g) || []).length * 1800))}`,
        esc(w.created_by), delBtn(w.id, w.name),
      ]), 'No maintenance windows.'));
    onSubmit(form, async () => {
      const body = { name: f.title.value, scope: f.scope.value };
      if (body.scope === 'cameras') body.camera_ids = [...f.cameras.selectedOptions].map((o) => o.value);
      if (body.scope === 'group') body.group_id = f.group.value;
      if (f.timing.value === 'once') {
        body.start_at = new Date(f.start.value).toISOString();
        body.end_at = new Date(f.end.value).toISOString();
      } else {
        body.schedule = grid.get();
        if (!body.schedule.includes('1')) throw new Error('Mark at least one time slot');
      }
      const w = await json('/api/maintenance-windows', 'POST', body);
      form.reset();
      grid.set('');
      sync();
      await load();
      return `${w.name} added`;
    });
    onDelete(q('.fl-box'), q('.fl-list-status'), '/api/maintenance-windows/', (n) => `Delete the maintenance window "${n}"?`, load);
    load();
  }

  function deliveriesPanel(pane) {
    const q = panel(pane, 'Webhook deliveries', `
      <div class="toolbar">
        <label class="inline-label">Status <select class="fl-filter">${options([['', 'All'], ['pending', 'Pending'], ['sent', 'Sent'], ['dead', 'Failed']])}</select></label>
        <button type="button" class="secondary fl-refresh">Refresh</button>${STATUS}
      </div>
      <div class="fl-box"></div>`, true);
    const load = () => fill(q('.fl-box'), async () => table(
      ['ID', 'Target', 'Format', 'Status', 'Attempts', 'Last answer', 'Next attempt', 'Created', 'Actions'],
      (await json(`/api/notifications/deliveries?limit=100&status=${q('.fl-filter').value}`)).map((d) => [
        num(d.id), `<span class="mono">${esc(d.url)}</span>`, esc(d.preset),
        badge(d.status === 'dead' ? 'failed' : d.status, { sent: 'ok', pending: 'warn', dead: 'crit' }[d.status]), num(d.attempts),
        esc([d.last_status && `HTTP ${d.last_status}`, d.last_error].filter(Boolean).join(': ') || '—'),
        d.status === 'pending' ? num(when(d.next_attempt_at)) : '—', num(when(d.created_at)),
        d.status === 'sent' ? '' : `<button type="button" class="mini" data-retry="${esc(d.id)}" aria-label="Retry now: delivery ${esc(d.id)}">Retry now</button>`,
      ]), 'No deliveries.'));
    q('.fl-filter').addEventListener('change', load);
    q('.fl-refresh').addEventListener('click', load);
    q('.fl-box').addEventListener('click', (ev) => {
      const btn = ev.target.closest('[data-retry]');
      if (!btn) return;
      run(btn, q('.status'), async () => {
        const r = await json(`/api/notifications/deliveries/${btn.dataset.retry}/retry`, 'POST');
        await load();
        return `Delivery ${r.id} is queued again`;
      });
    });
    load();
  }

  function secretPanel(pane) {
    const q = panel(pane, 'Webhook signing secret', `
      <p class="hint">Receivers use it to verify the <span class="mono">X-Rcam-Signature-256</span> header. Each view is written to the system log.</p>
      <code class="fl-secret">••••••••••••••••</code>
      <div class="form-actions">
        <button type="button" class="secondary fl-reveal">Reveal</button>
        <button type="button" class="secondary fl-copy" disabled>Copy</button>${STATUS}
      </div>`);
    const box = q('.fl-secret'), reveal = q('.fl-reveal'), copy = q('.fl-copy');
    const hidden = box.textContent;
    reveal.addEventListener('click', () => run(reveal, q('.status'), async () => {
      const show = copy.disabled;
      box.textContent = show ? (await json('/api/notifications/signing-secret')).secret : hidden;
      copy.disabled = !show;
      reveal.textContent = show ? 'Hide' : 'Reveal';
    }));
    copy.addEventListener('click', () => copyFrom(box, q('.status')));
  }

  function mqttPanel(pane) {
    const q = panel(pane, 'MQTT', '<div class="fl-box"></div>');
    fill(q('.fl-box'), async () => {
      const m = await json('/api/integrations/mqtt');
      const check = (name, label, on) => `<label class="check"><input type="checkbox" name="${name}"${on ? ' checked' : ''}> ${label}</label>`;
      return `<form><fieldset class="fl-set">
        <div class="form-grid">
          ${check('enabled', 'Publish events to MQTT', m.enabled)}
          ${check('discovery', 'Publish device discovery', m.discovery_enabled)}
          <label>Broker host <input type="text" name="host" maxlength="253" value="${esc(m.host)}" autocomplete="off"></label>
          <label>Port <input type="number" name="port" min="1" max="65535" required value="${esc(m.port)}"></label>
          <label>Username <input type="text" name="user" value="${esc(m.username)}" autocomplete="off"></label>
          <label>Password <input type="password" name="pass" autocomplete="new-password" placeholder="${m.password ? 'Stored; blank keeps it' : 'None'}"></label>
          <label>Client ID <input type="text" name="client" required maxlength="14" pattern="[A-Za-z0-9_\\-]+" value="${esc(m.client_id)}"></label>
          <label>Base topic <input type="text" name="topic" required maxlength="100" value="${esc(m.base_topic)}"></label>
          <label>Discovery prefix <input type="text" name="prefix" required maxlength="100" value="${esc(m.discovery_prefix)}"></label>
        </div>
        <p class="hint">The connection is not encrypted; use a broker on a trusted network. A blank username also removes the stored password.</p>
        <div class="form-actions">
          <button type="submit">Save MQTT settings</button>
          <button type="button" class="secondary fl-test">Test saved settings</button>${STATUS}
        </div>
      </fieldset></form>`;
    }).then(() => {
      const form = q('form');
      if (!form) return;
      onSubmit(form, async (f) => {
        const m = await json('/api/integrations/mqtt', 'PUT', {
          enabled: f.enabled.checked, host: f.host.value, port: Number(f.port.value), tls: false,
          username: f.user.value, password: f.pass.value, client_id: f.client.value, base_topic: f.topic.value,
          discovery_enabled: f.discovery.checked, discovery_prefix: f.prefix.value,
        });
        f.pass.value = '';
        f.pass.placeholder = m.password ? 'Stored; blank keeps it' : 'None';
        return 'MQTT settings saved';
      });
      q('.fl-test').addEventListener('click', () => run(form.querySelector('fieldset'), form.querySelector('.status'), async () =>
        `Test message sent to ${(await json('/api/integrations/mqtt/test', 'POST')).topic}`));
    });
  }

  function observabilityPanel(pane) {
    // A new tab sends no session token, so only the public probes get a link.
    const rows = [['/healthz', 'Liveness probe', true], ['/readyz', 'Readiness probe', true],
      ['/metrics', 'Prometheus metrics (sign-in or a metrics key)'], ['/api/openapi.json', 'OpenAPI description (sign-in or a read key)']];
    const q = panel(pane, 'Observability and API documentation', table(['Endpoint', 'Purpose', 'Actions'], rows.map(([path, label, open]) => [
      `<span class="mono">${path}</span>`, label,
      `<button type="button" class="mini" data-preview="${path}" aria-label="Preview ${path}">Preview</button>` +
      (open ? ` <a href="${path}" target="_blank" rel="noopener">Open in new tab</a>` : ''),
    ]), '') + `<div class="form-actions">${STATUS}</div><pre class="result-box mono hidden" tabindex="0" aria-label="Preview"></pre>`);
    q('table').addEventListener('click', (ev) => {
      const btn = ev.target.closest('[data-preview]');
      if (!btn) return;
      run(btn, q('.status'), async () => {
        // Not api(): a failing probe answers 503 with the useful details.
        const res = await fetch(btn.dataset.preview, { headers: { Authorization: 'Bearer ' + token() } });
        const text = await res.text();
        let out = text;
        try { out = JSON.stringify(JSON.parse(text), null, 2); } catch (e) { /* plain text */ }
        q('pre').textContent = out;
        q('pre').classList.remove('hidden');
        if (!res.ok) throw new Error(`${btn.dataset.preview}: HTTP ${res.status}`);
        return `${btn.dataset.preview}: HTTP ${res.status}`;
      });
    });
  }

  // ---- entry points ----

  function init() {
    if (document.getElementById('rcam-fleet-styles')) return;
    const el = document.createElement('style');
    el.id = 'rcam-fleet-styles';
    el.textContent = STYLES;
    document.head.appendChild(el);
  }

  async function loadFleetTab(container) {
    if (!container) return;
    init();
    const allowed = SECTIONS.filter(([, , cap]) => can(cap));
    const host = root = document.createElement('div');
    if (!allowed.length) {
      host.innerHTML = '<p class="hint">Your role has no access to fleet management.</p>';
      container.replaceChildren(host);
      return;
    }
    host.innerHTML = `<nav class="fl-nav" aria-label="Fleet sections">${allowed.map(([id, label]) =>
      `<button type="button" data-section="${id}">${esc(label)}</button>`).join('')}</nav>`;
    // Kept across reloads: it may show a request that still waits for approval.
    if (!notices) {
      notices = document.createElement('div');
      notices.setAttribute('role', 'status');
    }
    const body = document.createElement('div');
    body.innerHTML = '<p class="hint">Loading…</p>';
    host.append(notices, body);
    container.replaceChildren(host);

    const show = (id) => {
      const [name, , , render] = allowed.find(([x]) => x === id) || allowed[0];
      section = name;
      host.querySelectorAll('[data-section]').forEach((b) => b.setAttribute('aria-current', String(b.dataset.section === name)));
      const pane = document.createElement('div');
      pane.className = 'fl-cols';
      body.replaceChildren(pane);
      render(pane);
    };
    let ready = false;
    host.querySelector('nav').addEventListener('click', (ev) => {
      const btn = ev.target.closest('[data-section]');
      if (!btn) return;
      section = btn.dataset.section;
      if (ready) show(section);
    });
    const [list] = await Promise.all([
      json('/api/camera-groups').catch((e) => { showToast(`Camera groups: ${e.message}`, 'err'); return []; }),
      refreshCameraCache().catch(() => {}),
    ]);
    if (root !== host) return;
    groups = list;
    ready = true;
    show(section);
  }

  // Also removes revealed keys and secrets from the page.
  function cleanup() {
    closeModal();
    if (root) root.remove();
    root = notices = null;
    groups = [];
  }

  if (typeof window !== 'undefined') {
    window.RcamFleet = { init, loadFleetTab, cleanup };
  } else {
    // Self-check: node web/fleet-security.js
    const same = (a, b) => { if (JSON.stringify(a) !== JSON.stringify(b)) throw new Error(`${JSON.stringify(a)} != ${JSON.stringify(b)}`); };
    const full = {
      recording: false, motion_enabled: true, motion_sensitivity: 40, retention_days: 0,
      group_id: '', transport: 'udp', schedule: '012'.repeat(112),
    };
    same(toPatch(fromPatch(full)), full);
    same(toPatch(fromPatch({})), {});
    same(toPatch(fromPatch({ group_id: 'g1', schedule: '' })), { group_id: 'g1', schedule: '' });
    same([99.9, 99.899, 99, 98.9, null].map(slaClass), ['ok', 'warn', 'warn', 'crit', '']);
    same([0, 65, 3600, 90000, null].map(duration), ['0s', '1m 5s', '1h 0m', '1d 1h', '—']);
    console.log('fleet self-check ok');
  }
})();
