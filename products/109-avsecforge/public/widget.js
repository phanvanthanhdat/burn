'use strict';

(() => {
  const scriptEl = document.currentScript;
  const programId = (scriptEl && scriptEl.getAttribute('data-program')) || 'prog_a350_fms';
  const baseUrl =
    (scriptEl && scriptEl.getAttribute('data-base-url')) ||
    (scriptEl && scriptEl.src ? new URL(scriptEl.src).origin : window.location.origin);

  const host = document.createElement('div');
  const shadow = host.attachShadow({ mode: 'open' });

  const style = document.createElement('style');
  style.textContent =
    '.avsec-badge{display:inline-flex;align-items:center;gap:10px;padding:8px 14px;border-radius:999px;font-family:system-ui,sans-serif;font-size:13px;background:#0b1729;color:#e2ecf8;border:1px solid rgba(56,189,248,0.4)}' +
    '.dot{width:10px;height:10px;border-radius:50%;background:#f59e0b}' +
    '.dot.pass{background:#10b981}.dot.blocked{background:#ef4444}' +
    '.meta{color:#93c5fd;font-weight:600}';
  shadow.appendChild(style);

  const wrap = document.createElement('div');
  wrap.className = 'avsec-badge';
  const dot = document.createElement('span');
  dot.className = 'dot';
  const label = document.createElement('span');
  label.textContent = `AvSecForge (${programId}): Checking EASA Part-IS posture...`;
  const meta = document.createElement('span');
  meta.className = 'meta';

  wrap.appendChild(dot);
  wrap.appendChild(label);
  wrap.appendChild(meta);
  shadow.appendChild(wrap);

  if (scriptEl && scriptEl.parentNode) {
    scriptEl.parentNode.insertBefore(host, scriptEl.nextSibling);
  } else if (document.body) {
    document.body.appendChild(host);
  }

  fetch(`${baseUrl.replace(/\/$/, '')}/api/public/posture/${encodeURIComponent(programId)}`)
    .then((r) => r.json())
    .then((data) => {
      const dec = String(data.decision || 'UNKNOWN').toUpperCase();
      dot.className = dec === 'PASS' ? 'dot pass' : 'dot blocked';
      label.textContent = `${data.programName || programId} · ${data.orgApprovalNumber || ''} · Part-IS/DO-326A: ${dec}`;
      meta.textContent = `${data.readinessScore ?? 0}% · ${data.activeFlsPartNumber || ''}`;
    })
    .catch(() => {
      label.textContent = 'AvSecForge Posture Unavailable';
    });
})();
