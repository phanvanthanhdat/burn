'use strict';

(function initBioSecWidget() {
  const scriptEl = document.currentScript;
  const origin = scriptEl && scriptEl.src ? new URL(scriptEl.src).origin : '';
  const host = document.createElement('div');
  const shadow = host.attachShadow({ mode: 'open' });

  const style = document.createElement('style');
  style.textContent =
    '.bsf-badge{font-family:system-ui,sans-serif;display:inline-flex;align-items:center;gap:8px;padding:8px 12px;border-radius:8px;background:#0a201d;color:#e6f6f2;border:1px solid #1e4b44;font-size:12px}.bsf-dot{width:8px;height:8px;border-radius:50%;background:#10b981}.bsf-dot.warn{background:#f59e0b}';

  const wrap = document.createElement('div');
  wrap.className = 'bsf-badge';
  const dot = document.createElement('span');
  dot.className = 'bsf-dot';
  const label = document.createElement('span');
  label.textContent = 'BioSecForge FSAP Posture: Loading...';
  wrap.append(dot, label);
  shadow.append(style, wrap);

  if (scriptEl && scriptEl.parentNode) {
    scriptEl.parentNode.insertBefore(host, scriptEl.nextSibling);
  } else if (document.body) {
    document.body.appendChild(host);
  }

  fetch(`${origin}/api/public/posture`)
    .then((r) => r.json())
    .then((d) => {
      if (d.status !== 'CLEARED') dot.classList.add('warn');
      label.textContent = `BioSecForge FSAP: ${d.facilitiesPassed}/${d.totalFacilities} Cleared | ${d.totalContainmentSuites} BSL Suites`;
    })
    .catch(() => {
      dot.classList.add('warn');
      label.textContent = 'BioSecForge FSAP Posture Unavailable';
    });
})();
