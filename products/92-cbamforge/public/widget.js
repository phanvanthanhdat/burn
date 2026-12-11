'use strict';

(function () {
  const scriptEl = document.currentScript;
  const baseUrl = (scriptEl && scriptEl.getAttribute('data-cbamforge-url')) || window.location.origin;
  const year = (scriptEl && scriptEl.getAttribute('data-year')) || '2026';

  const host = document.createElement('div');
  host.setAttribute('data-cbamforge-widget', 'true');
  const shadow = host.attachShadow({ mode: 'open' });

  const box = document.createElement('div');
  box.setAttribute('part', 'cbam-posture-badge');
  const title = document.createElement('strong');
  title.textContent = 'EU CBAM 2023/956 Compliance Posture';
  const body = document.createElement('div');
  body.textContent = 'Loading verified CBAM posture...';
  box.appendChild(title);
  box.appendChild(body);
  shadow.appendChild(box);

  if (scriptEl && scriptEl.parentNode) {
    scriptEl.parentNode.insertBefore(host, scriptEl.nextSibling);
  } else if (document.body) {
    document.body.appendChild(host);
  }

  fetch(`${baseUrl.replace(/\/$/, '')}/api/public/posture?year=${encodeURIComponent(year)}`)
    .then((r) => r.json())
    .then((d) => {
      body.textContent = `Year ${d.reportingYear}: ${d.verifiedImportCount} verified consignments, ${d.declarationsCertified} sealed declarations, freeze=${d.globalFreezeActive ? 'ACTIVE' : 'CLEAR'}`;
    })
    .catch(() => {
      body.textContent = 'CBAM posture unavailable';
    });
})();
