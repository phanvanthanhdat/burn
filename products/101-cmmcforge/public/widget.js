'use strict';

(function mountCmmcForgeWidget() {
  const script = document.currentScript;
  const baseUrl = (script && script.getAttribute('data-base-url')) || '';
  const enclaveId = (script && script.getAttribute('data-enclave-id')) || '';
  const mountId = (script && script.getAttribute('data-mount-id')) || '';

  const host = mountId ? document.getElementById(mountId) : document.createElement('div');
  if (!mountId && script && script.parentNode) {
    script.parentNode.insertBefore(host, script.nextSibling);
  }
  if (!host) return;

  const shadow = host.attachShadow ? host.attachShadow({ mode: 'open' }) : host;
  const style = document.createElement('style');
  style.textContent = [
    '.cmmc-badge { font-family: system-ui, sans-serif; display: inline-flex; align-items: center; gap: 10px;',
    'padding: 10px 14px; border-radius: 10px; background: #0f172a; color: #f8fafc; border: 1px solid #334155; font-size: 13px; }',
    '.dot { width: 10px; height: 10px; border-radius: 50%; background: #22c55e; }',
    '.dot.blocked { background: #ef4444; }',
    '.meta { color: #94a3b8; font-size: 11px; }',
  ].join(' ');
  shadow.appendChild(style);

  const box = document.createElement('div');
  box.className = 'cmmc-badge';
  const dot = document.createElement('span');
  dot.className = 'dot';
  const textWrap = document.createElement('div');
  const titleEl = document.createElement('div');
  titleEl.textContent = 'CMMC 2.0 Posture Loading...';
  const metaEl = document.createElement('div');
  metaEl.className = 'meta';
  textWrap.appendChild(titleEl);
  textWrap.appendChild(metaEl);
  box.appendChild(dot);
  box.appendChild(textWrap);
  shadow.appendChild(box);

  const qs = enclaveId ? `?enclaveId=${encodeURIComponent(enclaveId)}` : '';
  fetch(`${baseUrl}/api/widget/posture${qs}`)
    .then((r) => r.json())
    .then((data) => {
      if (data.decision !== 'PASS') dot.className = 'dot blocked';
      titleEl.textContent = `CMMC 2.0 ${data.targetLevel} — ${data.decision} (SPRS ${data.sprsScore}/110)`;
      metaEl.textContent = `CAGE ${data.cageCode} | ${data.metCount}/${data.totalControls} NIST 800-171 MET | ${data.certificationStatus}`;
    })
    .catch(() => {
      dot.className = 'dot blocked';
      titleEl.textContent = 'CMMCForge Posture Unavailable';
    });
})();
