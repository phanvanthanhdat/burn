'use strict';

(function mountCraPostureWidget() {
  const host = document.createElement('div');
  host.setAttribute('data-craforge-widget', 'true');
  const scriptEl = document.currentScript;
  const baseUrl = (scriptEl && scriptEl.getAttribute('data-base-url')) || '';
  if (scriptEl && scriptEl.parentNode) {
    scriptEl.parentNode.insertBefore(host, scriptEl.nextSibling);
  } else {
    document.body.appendChild(host);
  }

  const shadow = host.attachShadow({ mode: 'open' });
  const style = document.createElement('style');
  style.textContent =
    '.card{font-family:system-ui,sans-serif;background:#0f172a;color:#e2e8f0;border:1px solid #1e293b;border-radius:10px;padding:12px 16px;display:inline-flex;gap:12px;align-items:center}.dot{width:10px;height:10px;border-radius:50%;background:#38bdf8}.meta{font-size:12px;color:#94a3b8}';
  const card = document.createElement('div');
  card.className = 'card';
  const dot = document.createElement('span');
  dot.className = 'dot';
  const textWrap = document.createElement('div');
  const title = document.createElement('div');
  title.textContent = 'EU Cyber Resilience Act (EU 2024/2847) Posture';
  const meta = document.createElement('div');
  meta.className = 'meta';
  meta.textContent = 'Loading verified CE & ENISA posture...';
  textWrap.appendChild(title);
  textWrap.appendChild(meta);
  card.appendChild(dot);
  card.appendChild(textWrap);
  shadow.appendChild(style);
  shadow.appendChild(card);

  fetch(`${baseUrl}/api/public/posture`)
    .then((r) => r.json())
    .then((d) => {
      meta.textContent = `${d.passingProducts}/${d.totalProducts} PDEs Passing | ${d.sealedEuDocs} Sealed EU DoCs | ${d.activeEnisaReports} Active Art. 14 Reports`;
    })
    .catch(() => {
      meta.textContent = 'CRA posture telemetry unavailable';
    });
})();
