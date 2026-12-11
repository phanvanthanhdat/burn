'use strict';

(function mountDoraWidget() {
  const script = document.currentScript;
  const baseUrl = (script && script.getAttribute('data-url')) || window.location.origin;
  const targetId = (script && script.getAttribute('data-target')) || 'doraforge-posture-widget';
  const host = document.getElementById(targetId) || document.body.appendChild(document.createElement('div'));
  const shadow = host.attachShadow({ mode: 'open' });

  const style = document.createElement('style');
  style.textContent =
    '.box{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;border:1px solid #334155;border-radius:10px;padding:12px 16px;max-width:340px}' +
    '.title{font-weight:700;color:#38bdf8;font-size:13px;margin-bottom:4px}' +
    '.meta{font-size:12px;color:#cbd5e1}';
  const box = document.createElement('div');
  box.className = 'box';
  const title = document.createElement('div');
  title.className = 'title';
  title.textContent = 'EU DORA (2022/2554) Resilience Posture';
  const meta = document.createElement('div');
  meta.className = 'meta';
  meta.textContent = 'Loading verified DORA posture...';
  box.append(title, meta);
  shadow.append(style, box);

  fetch(`${baseUrl.replace(/\/+$/, '')}/api/public/posture`)
    .then((r) => r.json())
    .then((d) => {
      meta.textContent = `Score: ${d.resilienceScore}/100 | RoI Sealed: ${d.sealedRoiFilings} | CIF Art.30: ${d.compliantCifContracts}/${d.totalCifContracts} | HHI: ${d.hhiBps} bps`;
    })
    .catch(() => {
      meta.textContent = 'DORA posture feed unavailable';
    });
})();
