'use strict';

// Dashboard, profile/2FA, camera hardware panel, theme, rail and shortcuts.
// Uses the app.js globals ($, esc, api, can, ...) at call time only, so this
// file must be loaded before app.js calls RcamDash.init().
(() => {
  const MASK = '********';
  const THEME_COLORS = { light: '#f4f6f8', dark: '#0e141b' };

  // ---- styles ----

  const CSS = `
:root[data-theme="dark"] {
  color-scheme: dark;
  --bg: #0e141b; --surface: #161e27; --surface-2: #202b37; --well: #05080c;
  --border: #35424f; --hairline: #26313c; --tick: #5d6e80;
  --text: #e3e9ef; --muted: #9dacbb;
  --accent: #4fb8ab; --accent-hover: #74cdc2; --accent-tint: #15332f; --accent-ink: #04211d;
  --accent-2: #6db5e0; --accent-2-tint: #14303f;
  --ok: #79cb92; --ok-tint: #15301f; --warn: #e5b061; --warn-tint: #37280f;
  --crit: #f58ba0; --crit-tint: #3b1a23;
  --shadow-lift: 0 20px 50px rgba(0, 0, 0, 0.55);
}
[data-theme="dark"] ::selection { background: #1f5a53; }
[data-theme="dark"] .px-nav .tab:not(.active), [data-theme="dark"] .hud-btn:not(.on):not(.crit), [data-theme="dark"] .badge:not(.ok):not(.warn):not(.crit):not(.accent) { color: var(--text); }
[data-theme="dark"] tbody tr:hover td { background: var(--surface-2); }
[data-theme="dark"] :is(.badge, .error, .hud-btn.crit, button.danger, .mini.danger) { border-color: var(--border); }
[data-theme="dark"] :is(button.danger, .mini.danger):hover, [data-theme="dark"] .hud-btn.on, [data-theme="dark"] .map-marker { color: var(--accent-ink); }
[data-theme="dark"] :is(input, textarea)::placeholder, [data-theme="dark"] button:disabled { color: var(--muted); }
[data-theme="dark"] .tile-hud { background: rgba(22, 30, 39, 0.94); }
[data-theme="dark"] .sched-cell:not(.d1):not(.d2), [data-theme="dark"] .swatch:not(.d1):not(.d2) { background: var(--surface-2); }
[data-theme="dark"] .toast { background: var(--surface-2); color: var(--text); border-color: var(--border); border-left-color: var(--accent); }

.px-shell.rail-collapsed { --rail: 54px; }
.rail-collapsed .px-brand > span, .rail-collapsed .px-nav .tab > span, .rail-collapsed .px-tree-head, .rail-collapsed .px-tree { display: none; }
.rail-collapsed .px-nav .tab { justify-content: center; }
#live-grid:fullscreen { padding: 8px; overflow: auto; background: var(--bg); }

.dash-kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 1px; margin-bottom: var(--gap); background: var(--hairline); border: 1px solid var(--border); border-radius: var(--radius); }
.dash-kpi { padding: 10px 14px; background: var(--surface); }
.dash-kpi dt { color: var(--muted); font-size: 12px; }
.dash-kpi dd { margin: 2px 0 0; font-size: 19px; font-weight: 600; line-height: 1.3; }
.dash-kpi small { display: block; color: var(--muted); font-size: 11.5px; font-weight: 400; }
.dash-bar { display: block; height: 6px; margin-top: 6px; overflow: hidden; background: var(--surface-2); border: 1px solid var(--hairline); }
.dash-bar > i { display: block; height: 100%; background: var(--accent); }
.dash-bar.warn > i { background: var(--warn); }
.dash-bar.crit > i { background: var(--crit); }
.dash-scroll { overflow-x: auto; }
.dash-share { min-width: 120px; }

.rc-dialog { width: 480px; max-width: calc(100vw - 24px); max-height: calc(100vh - 24px); padding: 0; overflow: auto; background: var(--surface); color: var(--text); border: 1px solid var(--border); border-top: 3px solid var(--accent); border-radius: var(--radius); box-shadow: var(--shadow-lift); }
.rc-dialog::backdrop { background: rgba(5, 8, 12, 0.55); }
.rc-dialog-head { display: flex; align-items: center; justify-content: space-between; gap: 10px; padding: 12px 16px; border-bottom: 1px solid var(--hairline); }
.rc-dialog-head h2 { margin: 0; font-size: 15px; font-weight: 600; }
.rc-dialog-body { padding: 14px 16px; }
.rc-dialog-body section + section { margin-top: 16px; padding-top: 14px; border-top: 1px solid var(--hairline); }
.rc-dialog-body h3 { margin: 0 0 8px; font-size: 13.5px; font-weight: 600; }
.rc-dialog .form-actions { margin-top: 10px; }
.rc-qr { width: 220px; margin: 10px 0; }
.rc-qr svg { display: block; width: 100%; height: auto; }
.rc-codes { display: grid; grid-template-columns: 1fr 1fr; gap: 4px 16px; margin: 10px 0; padding: 10px 12px; list-style: none; background: var(--bg); border: 1px solid var(--border); font: 600 14px var(--mono); user-select: all; }
.rc-secret { display: block; margin: 4px 0; padding: 7px 9px; background: var(--bg); border: 1px solid var(--border); user-select: all; }
.rc-fieldset { min-width: 0; margin: 0; padding: 0; border: 0; }
.rc-fieldset .form-actions, .rc-fieldset .px-slider-list + .form-grid { margin-top: 10px; }
.rc-toggle[aria-pressed="false"] { background: var(--surface); border-color: var(--border); color: var(--text); }
.rc-toggle[aria-pressed="false"]:hover { border-color: var(--accent); background: var(--accent-tint); color: var(--accent); }
.rc-keys th, .rc-keys td { padding: 5px 8px; }
.rc-keys kbd { display: inline-block; min-width: 22px; padding: 1px 6px; text-align: center; background: var(--surface-2); border: 1px solid var(--border); border-radius: var(--radius); font: 600 12px var(--mono); }
`;

  function injectStyles() {
    if (document.getElementById('rcam-dash-styles')) return;
    const el = document.createElement('style');
    el.id = 'rcam-dash-styles';
    el.textContent = CSS;
    document.head.appendChild(el);
  }

  // ---- QR code (byte mode, EC level L, versions 1-10) ----

  const QR_TOTAL = [0, 26, 44, 70, 100, 134, 172, 196, 242, 292, 346];
  const QR_ECC = [0, 7, 10, 15, 20, 26, 18, 20, 24, 30, 18]; // per block
  const QR_BLOCKS = [0, 1, 1, 1, 1, 1, 2, 2, 2, 2, 4];
  const QR_ALIGN = [[], [], [6, 18], [6, 22], [6, 26], [6, 30], [6, 34], [6, 22, 38], [6, 24, 42], [6, 26, 46], [6, 28, 50]];
  const QR_MASKS = [
    (x, y) => (x + y) % 2,
    (x, y) => y % 2,
    (x) => x % 3,
    (x, y) => (x + y) % 3,
    (x, y) => (Math.floor(x / 3) + Math.floor(y / 2)) % 2,
    (x, y) => (x * y) % 2 + (x * y) % 3,
    (x, y) => ((x * y) % 2 + (x * y) % 3) % 2,
    (x, y) => ((x + y) % 2 + (x * y) % 3) % 2,
  ];

  // Multiplication in GF(256) modulo x^8 + x^4 + x^3 + x^2 + 1.
  function gfMul(a, b) {
    let z = 0;
    for (let i = 7; i >= 0; i--) {
      z = (z << 1) ^ ((z >>> 7) * 0x11d);
      z ^= ((b >>> i) & 1) * a;
    }
    return z;
  }

  function rsDivisor(degree) {
    const r = new Array(degree).fill(0);
    r[degree - 1] = 1;
    let root = 1;
    for (let i = 0; i < degree; i++) {
      for (let j = 0; j < degree; j++) r[j] = gfMul(r[j], root) ^ (j + 1 < degree ? r[j + 1] : 0);
      root = gfMul(root, 2);
    }
    return r;
  }

  function rsRemainder(data, divisor) {
    const r = new Array(divisor.length).fill(0);
    for (const b of data) {
      const factor = b ^ r.shift();
      r.push(0);
      divisor.forEach((c, i) => { r[i] ^= gfMul(c, factor); });
    }
    return r;
  }

  // Data and error correction codewords in their final interleaved order.
  function qrCodewords(bytes, ver) {
    const nBlocks = QR_BLOCKS[ver], nEcc = QR_ECC[ver];
    const capacity = QR_TOTAL[ver] - nBlocks * nEcc;
    const bits = [];
    const push = (value, len) => { for (let i = len - 1; i >= 0; i--) bits.push((value >>> i) & 1); };
    push(4, 4);
    push(bytes.length, ver < 10 ? 8 : 16);
    bytes.forEach((b) => push(b, 8));
    push(0, Math.min(4, capacity * 8 - bits.length));
    push(0, (8 - bits.length % 8) % 8);
    for (let pad = 0xec; bits.length < capacity * 8; pad ^= 0xec ^ 0x11) push(pad, 8);
    const data = [];
    for (let i = 0; i < bits.length; i += 8) data.push(parseInt(bits.slice(i, i + 8).join(''), 2));

    const divisor = rsDivisor(nEcc);
    const shortLen = Math.floor(capacity / nBlocks);
    const firstLong = nBlocks - capacity % nBlocks;
    const blocks = [];
    for (let b = 0, at = 0; b < nBlocks; b++) {
      const len = shortLen + (b >= firstLong ? 1 : 0);
      const part = data.slice(at, at + len);
      blocks.push({ part, ecc: rsRemainder(part, divisor) });
      at += len;
    }
    const out = [];
    for (let i = 0; i <= shortLen; i++) for (const b of blocks) if (i < b.part.length) out.push(b.part[i]);
    for (let i = 0; i < nEcc; i++) for (const b of blocks) out.push(b.ecc[i]);
    return out;
  }

  function qrPenalty(m) {
    const n = m.length;
    const rows = m.map((r) => r.join(''));
    const cols = m.map((_, x) => m.map((r) => r[x]).join(''));
    let p = 0;
    for (const line of rows.concat(cols)) {
      for (const run of line.match(/0{5,}|1{5,}/g) || []) p += run.length - 2;
      p += 40 * (line.match(/(?=10111010000|00001011101)/g) || []).length;
    }
    let dark = 0;
    for (let y = 0; y < n; y++) {
      for (let x = 0; x < n; x++) {
        const c = m[y][x];
        dark += c;
        if (x && y && c === m[y][x - 1] && c === m[y - 1][x] && c === m[y - 1][x - 1]) p += 3;
      }
    }
    return p + 10 * Math.floor(Math.abs(dark * 20 - n * n * 10) / (n * n));
  }

  // Rows of 0/1 modules without quiet zone.
  function qrMatrix(text) {
    const bytes = new TextEncoder().encode(text);
    let ver = 1;
    while (ver <= 10 && bytes.length > QR_TOTAL[ver] - QR_BLOCKS[ver] * QR_ECC[ver] - (ver < 10 ? 2 : 3)) ver++;
    if (ver > 10) throw new Error('text is too long for the QR code');
    const n = 17 + 4 * ver;
    const m = Array.from({ length: n }, () => new Array(n).fill(0));
    const fixed = Array.from({ length: n }, () => new Array(n).fill(false));
    const set = (x, y, dark) => {
      if (x < 0 || y < 0 || x >= n || y >= n) return;
      m[y][x] = dark ? 1 : 0;
      fixed[y][x] = true;
    };
    const rings = (cx, cy, radius, light) => {
      for (let dy = -radius; dy <= radius; dy++) {
        for (let dx = -radius; dx <= radius; dx++) set(cx + dx, cy + dy, !light.includes(Math.max(Math.abs(dx), Math.abs(dy))));
      }
    };
    for (let i = 0; i < n; i++) { set(6, i, i % 2 === 0); set(i, 6, i % 2 === 0); }
    for (const [x, y] of [[3, 3], [n - 4, 3], [3, n - 4]]) rings(x, y, 4, [2, 4]);
    const align = QR_ALIGN[ver];
    for (const x of align) {
      for (const y of align) {
        if ((x === 6 && y === 6) || (x === 6 && y === n - 7) || (x === n - 7 && y === 6)) continue;
        rings(x, y, 2, [1]);
      }
    }
    const drawFormat = (mask) => {
      const data = (1 << 3) | mask; // 1 = level L
      let rem = data;
      for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
      const bits = ((data << 10) | rem) ^ 0x5412;
      const bit = (i) => (bits >>> i) & 1;
      for (let i = 0; i < 6; i++) set(8, i, bit(i));
      set(8, 7, bit(6)); set(8, 8, bit(7)); set(7, 8, bit(8));
      for (let i = 9; i < 15; i++) set(14 - i, 8, bit(i));
      for (let i = 0; i < 8; i++) set(n - 1 - i, 8, bit(i));
      for (let i = 8; i < 15; i++) set(8, n - 15 + i, bit(i));
      set(8, n - 8, true);
    };
    drawFormat(0);
    if (ver >= 7) {
      let rem = ver;
      for (let i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
      const bits = (ver << 12) | rem;
      for (let i = 0; i < 18; i++) {
        const a = n - 11 + i % 3, b = Math.floor(i / 3), dark = (bits >>> i) & 1;
        set(a, b, dark);
        set(b, a, dark);
      }
    }
    const words = qrCodewords(bytes, ver);
    let i = 0;
    for (let right = n - 1; right >= 1; right -= 2) {
      if (right === 6) right = 5; // skip the vertical timing column
      for (let v = 0; v < n; v++) {
        const y = ((right + 1) & 2) === 0 ? n - 1 - v : v;
        for (const x of [right, right - 1]) {
          if (fixed[y][x] || i >= words.length * 8) continue;
          m[y][x] = (words[i >>> 3] >>> (7 - (i & 7))) & 1;
          i++;
        }
      }
    }
    const applyMask = (mask) => {
      for (let y = 0; y < n; y++) {
        for (let x = 0; x < n; x++) if (!fixed[y][x] && QR_MASKS[mask](x, y) === 0) m[y][x] ^= 1;
      }
    };
    let best = 0, bestPenalty = Infinity;
    for (let mask = 0; mask < 8; mask++) {
      applyMask(mask);
      drawFormat(mask);
      const p = qrPenalty(m);
      if (p < bestPenalty) { best = mask; bestPenalty = p; }
      applyMask(mask); // XOR again to undo
    }
    applyMask(best);
    drawFormat(best);
    return m;
  }

  // Always black on white with a 4-module quiet zone, so it scans in any theme.
  function renderTotpQrSvg(uri) {
    const m = qrMatrix(uri);
    const size = m.length + 8;
    let d = '';
    m.forEach((row, y) => {
      for (const run of row.join('').matchAll(/1+/g)) d += `M${run.index + 4} ${y + 4}h${run[0].length}v1h-${run[0].length}z`;
    });
    return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${size} ${size}" role="img" aria-label="QR code for authenticator app" shape-rendering="crispEdges">` +
      `<rect width="${size}" height="${size}" fill="#fff"/><path d="${d}" fill="#000"/></svg>`;
  }

  // ---- shared helpers ----

  const jsonOpts = (method, body) => ({ method, body: JSON.stringify(body) });

  // Wrong passwords and codes answer 401, which api() would treat as an expired
  // session. Probe the session to tell the two apart.
  async function credentialPost(path, body) {
    const res = await fetch(path, {
      method: 'POST',
      headers: { Authorization: 'Bearer ' + token(), 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    if (res.ok) return;
    const err = await res.json().catch(() => ({}));
    if (res.status === 401) await api('/api/me');
    throw new Error(err.error || 'HTTP ' + res.status);
  }

  // The clipboard API is missing on plain HTTP, so fall back to a selection.
  async function copyFrom(el, statusEl) {
    const text = el.dataset.copy || el.textContent;
    try {
      await navigator.clipboard.writeText(text);
    } catch (e) {
      getSelection().selectAllChildren(el);
      if (!document.execCommand('copy')) {
        setStatus(statusEl, 'Copy is blocked; the text is selected, press Ctrl+C', 'err');
        return;
      }
    }
    setStatus(statusEl, 'Copied', 'ok');
  }

  // Runs an action with its controls locked and shows failures inline.
  async function guarded(fieldset, statusEl, busyText, action) {
    fieldset.disabled = true;
    setStatus(statusEl, busyText);
    try {
      await action();
    } catch (e) {
      if (e.message === 'unauthorized') closeProfileModal();
      setStatus(statusEl, e.message, 'err');
    } finally {
      fieldset.disabled = false;
    }
  }

  function getDialog(id, title) {
    let dlg = document.getElementById(id);
    if (!dlg) {
      injectStyles();
      dlg = document.createElement('dialog');
      dlg.id = id;
      dlg.className = 'rc-dialog';
      dlg.setAttribute('role', 'dialog');
      dlg.setAttribute('aria-modal', 'true');
      dlg.setAttribute('aria-labelledby', id + '-title');
      dlg.innerHTML = `<div class="rc-dialog-head"><h2 id="${id}-title">${esc(title)}</h2>` +
        '<button type="button" class="secondary" data-close>Close</button></div><div class="rc-dialog-body"></div>';
      document.body.appendChild(dlg);
    }
    return dlg;
  }

  // ---- dashboard ----

  let dashSeq = 0;

  function fmtUptime(sec) {
    if (sec == null) return 'n/a';
    return `${Math.floor(sec / 86400)}d ${Math.floor(sec % 86400 / 3600)}h ${Math.floor(sec % 3600 / 60)}m`;
  }

  function bar(pct, graded) {
    const p = Math.max(0, Math.min(100, Number(pct) || 0));
    const cls = graded && p >= 95 ? ' crit' : graded && p >= 85 ? ' warn' : '';
    return `<span class="dash-bar${cls}" aria-hidden="true"><i style="width:${p.toFixed(1)}%"></i></span>`;
  }

  const kpi = (label, value, note, extra) =>
    `<div class="dash-kpi"><dt>${label}</dt><dd>${esc(value)}${note ? `<small>${esc(note)}</small>` : ''}${extra || ''}</dd></div>`;

  function camState(c) {
    if (c.running) return '<span class="badge ok">Recording</span>';
    if (c.motion_running) return '<span class="badge accent">Motion watch</span>';
    return '<span class="badge">Stopped</span>';
  }

  function table(headers, rows, emptyText) {
    if (!rows.length) return `<p class="hint">${emptyText}</p>`;
    return `<div class="dash-scroll"><table><thead><tr>${headers.map((h) => `<th scope="col">${h}</th>`).join('')}</tr></thead><tbody>${rows.join('')}</tbody></table></div>`;
  }

  const panel = (title, body) => `<section class="panel"><h3>${title}</h3>${body}</section>`;

  function kpiHtml(m) {
    const cams = m.cameras || [];
    const memPct = m.memory_total_bytes ? m.memory_used_bytes / m.memory_total_bytes * 100 : 0;
    const used = m.disk_usage_bytes || 0, max = m.max_storage_bytes || 0;
    return '<dl class="dash-kpis">' +
      kpi('CPU', m.cpu_pct == null ? 'n/a' : `${m.cpu_pct}%`, '', m.cpu_pct == null ? '' : bar(m.cpu_pct, true)) +
      (m.memory_total_bytes
        ? kpi('Memory', fmtBytes(m.memory_used_bytes), `of ${fmtBytes(m.memory_total_bytes)}`, bar(memPct, true))
        : kpi('Memory', 'n/a')) +
      (max
        ? kpi('Storage free', fmtBytes(Math.max(0, max - used)), `of ${fmtBytes(max)} budget`, bar(used / max * 100, true))
        : kpi('Storage used', fmtBytes(used), 'No storage budget set')) +
      kpi('Uptime', fmtUptime(m.uptime_seconds)) +
      kpi('Cameras online', `${cams.filter((c) => c.running || c.motion_running).length}/${cams.length}`,
        `${cams.filter((c) => c.running).length} recording`) +
      kpi('Recordings', String(m.total_recordings || 0),
        m.estimated_retention_days == null ? '' : `about ${m.estimated_retention_days} days until full`) +
      (m.events_24h == null ? '' : kpi('Events, 24 h', String(m.events_24h))) +
      '</dl>';
  }

  function storageHtml(m) {
    const cams = m.cameras || [];
    const total = cams.reduce((sum, c) => sum + c.bytes, 0);
    return panel('Storage by camera', table(
      ['Camera', 'State', 'Recordings', 'Total', 'Last 24 h', 'Est. retention', 'Share'],
      cams.map((c) => {
        const share = total ? c.bytes / total * 100 : 0;
        return `<tr><td>${esc(c.name)}</td><td>${camState(c)}</td><td>${esc(c.recording_count)}</td>` +
          `<td>${fmtBytes(c.bytes)}</td><td>${fmtBytes(c.bytes_24h)}</td>` +
          `<td>${c.retention_days == null ? 'n/a' : esc(c.retention_days) + ' days'}</td>` +
          `<td class="dash-share">${share.toFixed(1)}%${bar(share)}</td></tr>`;
      }),
      'No cameras yet. Add one under "Cameras".'));
  }

  function smartHtml(disks) {
    return panel('Disk health (SMART)', table(
      ['Model', 'Device', 'Health', 'Temperature', 'Power-on time'],
      (disks || []).map((d) => `<tr><td>${esc(d.model)}</td><td class="mono">${esc(d.device)}</td>` +
        `<td><span class="badge ${d.healthy ? 'ok">Healthy' : 'crit">Failing'}</span></td>` +
        `<td>${d.temperature_c == null ? 'n/a' : esc(d.temperature_c) + ' °C'}</td>` +
        `<td>${d.power_on_hours == null ? 'n/a' : esc(d.power_on_hours) + ' h'}</td></tr>`),
      'No SMART data. The server needs smartctl and access to the disks to report their health.'));
  }

  function activityHtml(events) {
    if (!events) return panel('Recent activity', '<p class="hint">Events could not be loaded.</p>');
    return panel('Recent activity', table(
      ['Time (UTC)', 'Camera', 'Event', 'Detail'],
      events.map((ev) => {
        const cls = ev.kind === 'camera_lost' || ev.kind === 'action_rule' ? ' crit'
          : ev.kind === 'camera_resumed' || ev.kind === 'camera_enabled' ? ' ok'
            : ev.kind === 'motion' ? ' accent' : '';
        const label = EVENT_LABELS[ev.kind] || String(ev.kind).replace(/_/g, ' ');
        return `<tr><td class="mono">${esc(fmtClock(ev.created_at))}</td><td>${esc(camName(ev.camera_id))}</td>` +
          `<td><span class="badge${cls}">${esc(label)}</span></td><td>${esc(ev.detail)}</td></tr>`;
      }),
      'No events yet.'));
  }

  async function statusSummaryHtml(notice) {
    const st = await (await api('/api/status')).json();
    return panel('System health', `<p class="hint">${esc(notice)}</p>`) +
      panel('Camera status', table(['Camera', 'State'],
        (st.cameras || []).map((c) => `<tr><td>${esc(c.name)}</td><td>${camState(c)}</td></tr>`),
        'No cameras are available to you.'));
  }

  async function dashboardHtml() {
    if (!can('manage_system')) {
      return statusSummaryHtml('Host metrics, storage and disk health are visible to system administrators only.');
    }
    const [metrics, events] = await Promise.allSettled([
      api('/api/health/metrics').then((r) => r.json()),
      api('/api/events?limit=12').then((r) => r.json()),
    ]);
    if (metrics.status === 'rejected') {
      if (metrics.reason.message === 'unauthorized') throw metrics.reason;
      return statusSummaryHtml(`Health metrics are unavailable: ${metrics.reason.message}`);
    }
    const m = metrics.value;
    return kpiHtml(m) + storageHtml(m) + smartHtml(m.smart_disks) + activityHtml(events.value);
  }

  async function loadDashboard(containerEl) {
    const el = containerEl || $('#tab-dashboard');
    if (!el) return;
    injectStyles();
    if (!el.querySelector('.dash-body')) {
      el.innerHTML = '<div class="toolbar"><button type="button" class="secondary dash-refresh">Refresh</button>' +
        '<span class="status" role="status"></span></div><div class="dash-body"></div>';
      el.querySelector('.dash-refresh').addEventListener('click', () => loadDashboard(el));
    }
    const seq = ++dashSeq;
    const btn = el.querySelector('.dash-refresh');
    const status = el.querySelector('.status');
    btn.disabled = true;
    setStatus(status, 'Loading…');
    try {
      const html = await dashboardHtml();
      if (seq !== dashSeq) return;
      el.querySelector('.dash-body').innerHTML = html;
      setStatus(status, `Updated ${new Date().toLocaleTimeString()}`);
    } catch (e) {
      if (seq === dashSeq) setStatus(status, `Dashboard could not be loaded: ${e.message}`, 'err');
    } finally {
      if (seq === dashSeq) btn.disabled = false;
    }
  }

  // ---- profile and 2FA ----

  let unsavedCodes = false;

  const mayCloseProfile = () => !unsavedCodes ||
    confirm('Close without saving the recovery codes? They cannot be shown again.');

  function closeProfileModal() {
    const dlg = document.getElementById('rcam-profile');
    if (!dlg) return;
    unsavedCodes = false;
    dlg.close();
    dlg.querySelector('.rc-dialog-body').innerHTML = ''; // drop secrets from the DOM
  }

  async function openProfileModal() {
    const isNew = !document.getElementById('rcam-profile');
    const dlg = getDialog('rcam-profile', 'Profile and security');
    if (isNew) {
      dlg.querySelector('[data-close]').addEventListener('click', () => { if (mayCloseProfile()) closeProfileModal(); });
      dlg.addEventListener('cancel', (ev) => {
        ev.preventDefault();
        if (mayCloseProfile()) closeProfileModal();
      });
    }
    if (dlg.open) return;
    const body = dlg.querySelector('.rc-dialog-body');
    const root = document.createElement('div');
    root.innerHTML = '<p class="hint">Loading…</p>';
    body.replaceChildren(root);
    dlg.showModal();
    let me;
    try {
      me = await (await api('/api/me')).json();
    } catch (e) {
      if (e.message === 'unauthorized') closeProfileModal();
      else root.innerHTML = `<p class="error" role="alert">${esc(e.message)}</p>`;
      return;
    }
    root.innerHTML = `
      <section>
        <table><tbody>
          <tr><th scope="row">Username</th><td>${esc(me.username)}</td></tr>
          <tr><th scope="row">Role</th><td>${esc(me.role)}</td></tr>
          <tr><th scope="row">Two-factor sign-in</th><td class="rc-2fa-state"></td></tr>
        </tbody></table>
      </section>
      <section>
        <h3>Change password</h3>
        <form class="rc-pw"><fieldset class="rc-fieldset">
          <input type="text" autocomplete="username" value="${esc(me.username)}" readonly hidden>
          <div class="form-grid">
            <label class="full">Current password <input type="password" name="current" autocomplete="current-password" required></label>
            <label>New password (at least 8 characters) <input type="password" name="next" autocomplete="new-password" minlength="8" required></label>
            <label>Repeat new password <input type="password" name="confirm" autocomplete="new-password" required></label>
          </div>
          <div class="form-actions"><button type="submit">Change password</button><span class="status" role="status"></span></div>
        </fieldset></form>
      </section>
      <section><h3>Two-factor authentication (2FA)</h3><div class="rc-2fa"></div></section>`;

    const form = root.querySelector('.rc-pw');
    form.addEventListener('submit', (ev) => {
      ev.preventDefault();
      const status = form.querySelector('.status');
      const { current, next, confirm: repeat } = form.elements;
      if (next.value !== repeat.value) {
        setStatus(status, 'The new passwords do not match', 'err');
        repeat.focus();
        return;
      }
      guarded(form.querySelector('fieldset'), status, 'Saving…', async () => {
        await credentialPost('/api/me/password', { current_password: current.value, new_password: next.value });
        form.reset();
        setStatus(status, 'Password changed. Your other sessions were signed out.', 'ok');
      });
    });
    renderTotp(root, me.totp_enabled);
  }

  function renderTotp(root, enabled) {
    root.querySelector('.rc-2fa-state').innerHTML = enabled
      ? '<span class="badge ok">Enabled</span>' : '<span class="badge warn">Disabled</span>';
    const box = root.querySelector('.rc-2fa');
    if (!enabled) {
      box.innerHTML = '<p class="hint">Require a code from an authenticator app each time you sign in.</p>' +
        '<fieldset class="rc-fieldset"><div class="form-actions"><button type="button">Enable 2FA</button><span class="status" role="status"></span></div></fieldset>';
      box.querySelector('button').addEventListener('click', () => {
        guarded(box.querySelector('fieldset'), box.querySelector('.status'), 'Preparing…', async () => {
          renderTotpSetup(root, await (await api('/api/me/totp/setup', { method: 'POST' })).json());
        });
      });
      return;
    }
    box.innerHTML = `<form><fieldset class="rc-fieldset">
        <div class="form-grid"><label>Authenticator code or recovery code
          <input name="code" autocomplete="one-time-code" autocapitalize="characters" spellcheck="false" required></label></div>
        <div class="form-actions"><button type="submit" class="danger">Disable 2FA</button><span class="status" role="status"></span></div>
      </fieldset></form>`;
    const form = box.querySelector('form');
    form.addEventListener('submit', (ev) => {
      ev.preventDefault();
      guarded(form.querySelector('fieldset'), form.querySelector('.status'), 'Checking…', async () => {
        await credentialPost('/api/me/totp/disable', { code: form.elements.code.value.trim() });
        renderTotp(root, false);
      });
    });
  }

  function renderTotpSetup(root, setup) {
    let qr;
    try {
      qr = `<div class="rc-qr">${renderTotpQrSvg(setup.otpauth_uri)}</div>`;
    } catch (e) {
      qr = '<p class="hint">Your username is too long for a QR code. Enter the key by hand.</p>';
    }
    const box = root.querySelector('.rc-2fa');
    box.innerHTML = `<p class="hint">Scan the code with your authenticator app, then enter the 6-digit code it shows.</p>${qr}
      <div class="hint">Or enter this key by hand:<code class="mono rc-secret">${esc(setup.secret)}</code></div>
      <div class="form-actions"><button type="button" class="secondary rc-copy">Copy key</button><span class="status rc-copy-status" role="status"></span></div>
      <form><fieldset class="rc-fieldset">
        <div class="form-grid"><label>Verification code
          <input name="code" inputmode="numeric" autocomplete="one-time-code" pattern="\\s*[0-9]{6}\\s*" placeholder="6 digits" required></label></div>
        <div class="form-actions"><button type="submit">Verify and enable</button>
          <button type="button" class="secondary rc-cancel">Cancel</button><span class="status rc-verify-status" role="status"></span></div>
      </fieldset></form>`;
    box.querySelector('.rc-copy').addEventListener('click', () =>
      copyFrom(box.querySelector('.rc-secret'), box.querySelector('.rc-copy-status')));
    box.querySelector('.rc-cancel').addEventListener('click', () => renderTotp(root, false));
    const form = box.querySelector('form');
    form.elements.code.focus();
    form.addEventListener('submit', (ev) => {
      ev.preventDefault();
      guarded(form.querySelector('fieldset'), form.querySelector('.rc-verify-status'), 'Verifying…', async () => {
        const res = await api('/api/me/totp/enable', jsonOpts('POST', { code: form.elements.code.value.trim() }));
        renderRecoveryCodes(root, (await res.json()).recovery_codes || []);
      });
    });
  }

  function renderRecoveryCodes(root, codes) {
    unsavedCodes = root.isConnected;
    root.querySelector('.rc-2fa-state').innerHTML = '<span class="badge ok">Enabled</span>';
    const box = root.querySelector('.rc-2fa');
    box.innerHTML = `<p class="error" role="alert"><strong>Save these recovery codes now.</strong> They are shown only once. Each code signs you in one time if you lose your authenticator.</p>
      <ul class="rc-codes">${codes.map((c) => `<li>${esc(c)}</li>`).join('')}</ul>
      <div class="form-actions"><button type="button" class="secondary rc-copy">Copy codes</button>
        <button type="button" class="rc-done">I have saved the codes</button><span class="status" role="status"></span></div>`;
    const list = box.querySelector('.rc-codes');
    list.dataset.copy = codes.join('\n');
    box.querySelector('.rc-copy').addEventListener('click', () => copyFrom(list, box.querySelector('.status')));
    box.querySelector('.rc-done').addEventListener('click', () => {
      unsavedCodes = false;
      renderTotp(root, true);
    });
  }

  // ---- camera hardware panel ----

  const options = (pairs, selected) => pairs.map(([value, label]) =>
    `<option value="${esc(value)}"${String(value) === String(selected) ? ' selected' : ''}>${esc(label)}</option>`).join('');

  const HW_URLS = [
    ['deterrence_webhook_url', 'Deterrence webhook URL'],
    ['doorbell_webhook_url', 'Doorbell webhook URL'],
    ['talkback_webhook_url', 'Talkback webhook URL'],
    ['whep_url', 'WebRTC (WHEP) URL'],
  ];
  const SLIDERS = [['brightness', 'Brightness'], ['contrast', 'Contrast'], ['saturation', 'Saturation'], ['sharpness', 'Sharpness']];
  const IMAGING_MODES = [
    ['ir_cut_filter', 'IR cut filter', ['AUTO', 'ON', 'OFF']],
    ['exposure_mode', 'Exposure mode', ['AUTO', 'MANUAL']],
    ['wdr_mode', 'Wide dynamic range', ['ON', 'OFF']],
  ];

  async function loadHardwarePanel(cameraId, containerEl) {
    if (!cameraId || !containerEl) return;
    injectStyles();
    const base = `/api/cameras/${encodeURIComponent(cameraId)}`;
    const root = document.createElement('div');
    root.innerHTML = '<p class="hint">Loading hardware settings…</p>';
    containerEl.replaceChildren(root);
    let cfg, deterrence;
    try {
      [cfg, deterrence] = await Promise.all([
        api(base + '/hardware-config').then((r) => r.json()),
        api(base + '/deterrence').then((r) => r.json()),
      ]);
    } catch (e) {
      root.innerHTML = `<p class="error" role="alert">Hardware settings could not be loaded: ${esc(e.message)}</p>`;
      return;
    }
    if (root.parentNode !== containerEl) return; // another camera was opened meanwhile
    // The server masks URLs for users without full control of this camera, and
    // rejects their changes.
    const masked = HW_URLS.some(([key]) => cfg[key] === MASK);
    const canEdit = can('manage_cameras') && !masked;
    root.innerHTML = `
      <section class="panel rc-hw-config"></section>
      <section class="panel rc-hw-deter"></section>
      <section class="panel rc-hw-bell"></section>
      <details class="panel rc-hw-imaging"><summary>ONVIF imaging</summary><div class="rc-imaging-body"></div></details>`;
    renderHardwareConfig(root.querySelector('.rc-hw-config'), base, cameraId, cfg, canEdit);
    renderDeterrence(root.querySelector('.rc-hw-deter'), base, deterrence, !cfg.deterrence_webhook_url, canEdit);
    renderDoorbell(root.querySelector('.rc-hw-bell'), base);
    // The camera itself is queried, which can take seconds: only on demand.
    const details = root.querySelector('.rc-hw-imaging');
    details.addEventListener('toggle', () => {
      if (details.open) loadImaging(details.querySelector('.rc-imaging-body'), base, canEdit);
    }, { once: true });
  }

  function renderHardwareConfig(el, base, cameraId, cfg, canEdit) {
    const cams = camerasCache.filter((c) => c.id !== cameraId).map((c) => [c.id, c.name]);
    if (cfg.linked_camera_id && !cams.some(([id]) => id === cfg.linked_camera_id)) {
      cams.push([cfg.linked_camera_id, `Unavailable camera (${cfg.linked_camera_id.slice(0, 8)})`]);
    }
    el.innerHTML = `<h3>Hardware</h3>${canEdit ? '' : '<p class="hint">Read only: changes need full control of this camera.</p>'}
      <form><fieldset class="rc-fieldset"${canEdit ? '' : ' disabled'}>
        <div class="form-grid">
          <label>Rotation <select name="rotation_deg">${options([[0, 'None'], [90, '90° clockwise'], [180, '180°'], [270, '270° clockwise']], cfg.rotation_deg)}</select></label>
          <label>Lens role <select name="lens_role">${options([['', 'Not set'], ['wide', 'Wide'], ['telephoto', 'Telephoto'], ['panorama', 'Panorama']], cfg.lens_role)}</select></label>
          <label>Linked camera <select name="linked_camera_id">${options([['', 'None'], ...cams], cfg.linked_camera_id)}</select></label>
          ${HW_URLS.map(([key, label]) => `<label>${label} <input type="url" name="${key}" maxlength="500" value="${esc(cfg[key])}"></label>`).join('')}
        </div>
        <div class="form-actions"><button type="submit">Save hardware</button><span class="status" role="status"></span></div>
      </fieldset></form>`;
    const form = el.querySelector('form');
    form.addEventListener('submit', (ev) => {
      ev.preventDefault();
      const next = { ...cfg };
      for (const key of ['lens_role', 'linked_camera_id', ...HW_URLS.map(([k]) => k)]) next[key] = form.elements[key].value.trim();
      next.rotation_deg = Number(form.elements.rotation_deg.value);
      guarded(form.querySelector('fieldset'), form.querySelector('.status'), 'Saving…', async () => {
        await api(base + '/hardware-config', jsonOpts('PUT', next));
        setStatus(form.querySelector('.status'), 'Saved', 'ok');
      });
    });
  }

  function renderDeterrence(el, base, initial, noWebhook, canEdit) {
    const outputs = [['siren', 'Siren'], ['spotlight', 'Spotlight'], ['status_led', 'Status LED']];
    let state = initial;
    let timer = null;
    el.innerHTML = `<h3>Active deterrence</h3>
      ${noWebhook ? '<p class="hint">No deterrence webhook is set, so changes are recorded but no device is switched.</p>' : ''}
      <fieldset class="rc-fieldset">
        <div class="toolbar">
          ${outputs.map(([key, label]) => `<button type="button" class="rc-toggle" data-out="${key}">${label}</button>`).join('')}
          <label class="inline-label">Siren and spotlight duration
            <select>${options([[15, '15 s'], [30, '30 s'], [60, '60 s'], [120, '120 s'], [0, 'Unlimited']], 30)}</select></label>
        </div>
      </fieldset>
      <p class="hint rc-deter-state" aria-live="polite"></p><span class="status" role="status"></span>`;
    const fieldset = el.querySelector('fieldset');
    const status = el.querySelector('.status');

    function show() {
      el.querySelectorAll('[data-out]').forEach((b) => b.setAttribute('aria-pressed', String(!!state[b.dataset.out])));
      const until = state.until_at ? `. Siren and spotlight switch off at ${new Date(state.until_at).toLocaleTimeString()}` : '';
      el.querySelector('.rc-deter-state').textContent =
        outputs.map(([key, label]) => `${label} ${state[key] ? 'on' : 'off'}`).join(', ') + until;
      clearTimeout(timer);
      if (state.until_at) timer = setTimeout(refresh, Math.max(5000, Date.parse(state.until_at) - Date.now() + 2000));
    }
    // Picks up the server switching the outputs off when the duration ends.
    async function refresh() {
      if (!el.isConnected) return;
      try { state = await (await api(base + '/deterrence')).json(); } catch (e) { return; }
      show();
    }
    el.querySelectorAll('[data-out]').forEach((btn) => btn.addEventListener('click', () => {
      const key = btn.dataset.out;
      const req = { [key]: !state[key] };
      // Without a duration the server keeps a running timer.
      if (req[key] && key !== 'status_led') req.duration_s = Number(el.querySelector('select').value);
      guarded(fieldset, status, 'Sending…', async () => {
        state = await (await api(base + '/deterrence', jsonOpts('POST', req))).json();
        show();
        setStatus(status, '');
      }).then(() => btn.focus());
    }));
    fieldset.disabled = !canEdit;
    show();
  }

  function renderDoorbell(el, base) {
    el.innerHTML = `<h3>Doorbell</h3><fieldset class="rc-fieldset">
        <div class="toolbar">
          <label class="inline-label">Message (optional) <input type="text" maxlength="120"></label>
          <button type="button" data-act="ring">Ring</button>
          <button type="button" class="secondary" data-act="chime">Chime</button>
          <span class="status" role="status"></span>
        </div></fieldset>`;
    const status = el.querySelector('.status');
    el.querySelectorAll('[data-act]').forEach((btn) => btn.addEventListener('click', () => {
      const req = { action: btn.dataset.act };
      const message = el.querySelector('input').value.trim();
      if (message) req.message = message;
      guarded(el.querySelector('fieldset'), status, 'Sending…', async () => {
        const res = await (await api(base + '/doorbell', jsonOpts('POST', req))).json();
        if (res.delivered) setStatus(status, `${btn.textContent} sent`, 'ok');
        else setStatus(status, 'Logged, but no doorbell webhook is set, so no device was reached');
      }).then(() => btn.focus());
    }));
  }

  async function loadImaging(el, base, canEdit) {
    el.innerHTML = '<p class="hint">Asking the camera…</p>';
    let data;
    try {
      data = await (await api(base + '/onvif/imaging')).json();
    } catch (e) {
      el.innerHTML = `<p class="hint"><strong>${/no ONVIF host/i.test(e.message) ? 'Not configured' : 'Not available'}.</strong> ${esc(e.message)}</p>` +
        '<button type="button" class="secondary">Try again</button>';
      el.querySelector('button').addEventListener('click', () => loadImaging(el, base, canEdit));
      return;
    }
    const encoders = (data.video_encoders || []).map((v) => [
      v.encoding || 'Unknown codec',
      v.width && v.height ? `${v.width}×${v.height}` : '',
      v.fps_limit ? `${v.fps_limit} fps` : '',
      v.bitrate_limit ? `${v.bitrate_limit} kbit/s` : '',
      v.gov_length ? `GOP ${v.gov_length}` : '',
    ].filter(Boolean).join(', '));
    // Settings the camera does not report are locked rather than guessed.
    el.innerHTML = `<form><fieldset class="rc-fieldset"${canEdit ? '' : ' disabled'}>
        <div class="px-slider-list">${SLIDERS.map(([key, label]) => {
          const v = data[key];
          return `<label class="px-slider"><span>${label}</span><input type="range" name="${key}" min="0" max="100" value="${v == null ? 50 : esc(v)}"${v == null ? ' disabled' : ''}><output>${v == null ? 'n/a' : esc(v)}</output></label>`;
        }).join('')}</div>
        <div class="form-grid">${IMAGING_MODES.map(([key, label, values]) => {
          const v = data[key];
          const list = v == null ? [['', 'Not reported']] : [...new Set([...values, v])].map((x) => [x, x]);
          return `<label>${label} <select name="${key}"${v == null ? ' disabled' : ''}>${options(list, v)}</select></label>`;
        }).join('')}</div>
        <div class="form-actions"><button type="submit">Save imaging</button><span class="status" role="status"></span></div>
      </fieldset></form>
      <h4>Video encoders</h4>
      ${encoders.length ? encoders.map((t) => `<div class="mono">${esc(t)}</div>`).join('') : '<p class="hint">The camera reported no encoder details.</p>'}`;
    const form = el.querySelector('form');
    const status = form.querySelector('.status');
    // Only touched settings are sent: a device may use a range other than 0-100.
    const changed = {};
    form.addEventListener('input', (ev) => {
      const { name, value, type } = ev.target;
      changed[name] = type === 'range' ? Number(value) : value;
      if (type === 'range') ev.target.nextElementSibling.textContent = value;
      setStatus(status, 'Unsaved changes');
    });
    form.addEventListener('submit', (ev) => {
      ev.preventDefault();
      if (!Object.keys(changed).length) { setStatus(status, 'No changes to save'); return; }
      guarded(form.querySelector('fieldset'), status, 'Saving…', async () => {
        await api(base + '/onvif/imaging', jsonOpts('PUT', changed));
        for (const key of Object.keys(changed)) delete changed[key];
        setStatus(status, 'Saved', 'ok');
      });
    });
  }

  // ---- theme and rail ----

  // Icon-only buttons carry a tooltip; buttons with visible text must not.
  function labelIconButton(btn, text) {
    if (btn.textContent.trim()) return;
    btn.title = text;
    btn.setAttribute('aria-label', text);
  }

  function applyTheme(theme) {
    const t = theme === 'dark' ? 'dark' : 'light';
    injectStyles();
    localStorage.setItem('rcam_theme', t);
    document.documentElement.dataset.theme = t;
    const meta = $('meta[name="theme-color"]');
    if (meta) meta.content = THEME_COLORS[t];
    const btn = $('#theme-toggle');
    if (btn) {
      btn.setAttribute('aria-pressed', String(t === 'dark'));
      labelIconButton(btn, 'Dark theme');
    }
  }

  function toggleTheme() {
    applyTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark');
  }

  function applyRail(collapsed) {
    const shell = $('.px-shell');
    if (!shell) return;
    shell.classList.toggle('rail-collapsed', collapsed);
    shell.querySelectorAll('.px-nav .tab').forEach((tab) => {
      if (collapsed) {
        tab.title = tab.textContent.trim();
        tab.setAttribute('aria-label', tab.title);
      } else {
        tab.removeAttribute('title');
        tab.removeAttribute('aria-label');
      }
    });
    const btn = $('#rail-toggle');
    if (btn) {
      btn.setAttribute('aria-expanded', String(!collapsed));
      labelIconButton(btn, collapsed ? 'Expand sidebar' : 'Collapse sidebar');
    }
  }

  function toggleRail() {
    const shell = $('.px-shell');
    if (!shell) return;
    const collapsed = !shell.classList.contains('rail-collapsed');
    localStorage.setItem('rcam_rail_collapsed', collapsed ? '1' : '0');
    applyRail(collapsed);
  }

  // ---- keyboard shortcuts ----

  const SHORTCUT_TABS = ['dashboard', 'live', 'recordings', 'detections', 'cases'];
  const SHORTCUTS = [
    ['1', 'Dashboard'], ['2', 'Live'], ['3', 'Recordings'], ['4', 'Detections'], ['5', 'Cases'],
    ['Space', 'Play or pause'], ['K', 'Play or pause'], ['J', 'Back 10 seconds'], ['L', 'Forward 10 seconds'],
    ['F', 'Full screen'], ['?', 'Show or hide this help'], ['Esc', 'Close the open window'],
  ];

  function showShortcutsHelp() {
    const isNew = !document.getElementById('rcam-shortcuts');
    const dlg = getDialog('rcam-shortcuts', 'Keyboard shortcuts');
    if (isNew) {
      dlg.querySelector('[data-close]').addEventListener('click', () => dlg.close());
      dlg.querySelector('.rc-dialog-body').innerHTML = '<table class="rc-keys"><tbody>' +
        SHORTCUTS.map(([key, text]) => `<tr><th scope="row"><kbd>${key}</kbd></th><td>${text}</td></tr>`).join('') + '</tbody></table>';
    }
    if (dlg.open) dlg.close();
    else dlg.showModal();
  }

  // Selected live tile first, then whatever is playing, then any visible video.
  function activeVideo() {
    const visible = [...document.querySelectorAll('video')].filter((v) => v.getClientRects().length);
    return visible.find((v) => v.closest('.is-selected')) || visible.find((v) => !v.paused) || visible[0] || null;
  }

  function togglePlay(v) {
    if (v.paused) v.play().catch(() => {});
    else v.pause();
  }

  function seekBy(v, delta) {
    const r = v.seekable;
    if (r.length) v.currentTime = Math.max(r.start(0), Math.min(r.end(r.length - 1), v.currentTime + delta));
  }

  function toggleFullscreen(v) {
    if (document.fullscreenElement) { document.exitFullscreen().catch(() => {}); return; }
    const wall = $('#live-grid');
    const target = wall && wall.getClientRects().length ? wall : v && (v.closest('.video-wrap') || v);
    if (target) target.requestFullscreen().catch(() => {});
  }

  function onKeydown(ev) {
    if (ev.defaultPrevented || ev.ctrlKey || ev.altKey || ev.metaKey || !currentUser) return;
    const t = ev.target;
    if (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName)) return;
    const help = document.getElementById('rcam-shortcuts');
    if (ev.key === '?' && (!document.querySelector('dialog[open]') || (help && help.open))) {
      ev.preventDefault();
      showShortcutsHelp();
      return;
    }
    // Escape is handled natively by <dialog>.
    if (document.querySelector('dialog[open], [aria-modal="true"]:not(dialog):not(.hidden)')) return;

    const tab = SHORTCUT_TABS[Number(ev.key) - 1];
    if (tab) {
      const btn = $(`.tab[data-tab="${tab}"]`);
      if (typeof window.switchTab === 'function' && $('#tab-' + tab) && !(btn && btn.classList.contains('hidden'))) window.switchTab(tab);
      return;
    }
    const key = ev.key.toLowerCase();
    if (![' ', 'k', 'j', 'l', 'f'].includes(key)) return;
    // Space keeps activating a focused control.
    if (key === ' ' && t.closest('button, a, summary, [role="button"]')) return;
    const v = activeVideo();
    if (key === 'f') {
      if (!ev.repeat) toggleFullscreen(v);
    } else if (v) {
      ev.preventDefault();
      if (key === 'j') seekBy(v, -10);
      else if (key === 'l') seekBy(v, 10);
      else if (!ev.repeat) togglePlay(v);
    }
  }

  // ---- init ----

  let started = false;

  function init() {
    if (started) return;
    started = true;
    injectStyles();
    applyTheme(localStorage.getItem('rcam_theme'));
    applyRail(localStorage.getItem('rcam_rail_collapsed') === '1');
    for (const [sel, handler] of [
      ['#theme-toggle', toggleTheme],
      ['#rail-toggle', toggleRail],
      ['#profile-open', openProfileModal],
      ['#shortcuts-open', showShortcutsHelp],
    ]) {
      const btn = $(sel);
      if (btn) btn.addEventListener('click', () => handler());
    }
    document.addEventListener('keydown', onKeydown);
  }

  const RcamDash = {
    init, loadDashboard, openProfileModal, closeProfileModal, loadHardwarePanel,
    toggleTheme, applyTheme, toggleRail, showShortcutsHelp, renderTotpQrSvg,
  };

  if (typeof window !== 'undefined') {
    window.RcamDash = RcamDash;
  } else {
    // Self-check: node web/dashboard-account.js
    const uri = 'otpauth://totp/rcam:admin?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=rcam&algorithm=SHA1&digits=6&period=30';
    const m = qrMatrix(uri);
    const n = m.length;
    const finder = ['1111111', '1000001', '1011101', '1011101', '1011101', '1000001', '1111111'].join();
    for (const [x, y] of [[0, 0], [n - 7, 0], [0, n - 7]]) {
      const got = m.slice(y, y + 7).map((r) => r.slice(x, x + 7).join('')).join();
      if (got !== finder) throw new Error(`finder pattern broken at ${x},${y}`);
    }
    // Known remainder for the "HELLO WORLD" 1-M example of the QR tutorial literature.
    const ecc = rsRemainder([32, 91, 11, 120, 209, 114, 220, 77, 67, 64, 236, 17, 236, 17, 236, 17], rsDivisor(10)).join();
    if (ecc !== '196,35,39,119,235,215,231,226,93,23') throw new Error('Reed-Solomon mismatch: ' + ecc);
    if (!renderTotpQrSvg(uri).startsWith('<svg')) throw new Error('no svg');
    console.log(`QR self-check ok: ${n}x${n} modules`);
  }
})();
