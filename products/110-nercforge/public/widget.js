'use strict';

(() => {
  const scriptEl = document.currentScript;
  const facilityId = (scriptEl && scriptEl.getAttribute('data-facility')) || 'fac_wecc_cc';
  const baseUrl =
    (scriptEl && scriptEl.getAttribute('data-base-url')) ||
    (scriptEl && scriptEl.src ? new URL(scriptEl.src).origin : window.location.origin);

  const host = document.createElement('div');
  const shadow = host.attachShadow({ mode: 'open' });

  const style = document.createElement('style');
  style.textContent =
    '.nerc-badge{display:inline-flex;align-items:center;gap:10px;padding:8px 14px;border-radius:999px;font-family:system-ui,sans-serif;font-size:13px;background:#0a1219;color:#e6eff8;border:1px solid rgba(245,158,11,0.45)}' +
    '.dot{width:10px;height:10px;border-radius:50%;background:#f59e0b}' +
    '.dot.pass{background:#10b981}.dot.blocked{background:#ef4444}' +
    '.meta{color:#fbbf24;font-weight:600}';
  shadow.appendChild(style);

  const wrap = document.createElement('div');
  wrap.className = 'nerc-badge';
  const dot = document.createElement('span');
  dot.className = 'dot';
  const label = document.createElement('span');
  label.textContent = `NERCForge (${facilityId}): Checking NERC CIP BES posture...`;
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

  fetch(`${baseUrl.replace(/\/$/, '')}/api/public/posture/${encodeURIComponent(facilityId)}`)
    .then((r) => r.json())
    .then((data) => {
      const dec = String(data.decision || 'UNKNOWN').toUpperCase();
      dot.className = dec === 'PASS' ? 'dot pass' : 'dot blocked';
      label.textContent = `${data.facilityName || facilityId} · ${data.ncrId || ''} · NERC CIP (${data.impactRating || ''}): ${dec}`;
      meta.textContent = `${data.readinessScore ?? 0}% · ${data.espId || ''}`;
    })
    .catch(() => {
      label.textContent = 'NERCForge BES Posture Unavailable';
    });
})();
