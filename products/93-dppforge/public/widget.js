'use strict';

(function () {
  const scriptEl = document.currentScript;
  const baseUrl = (scriptEl && scriptEl.getAttribute('data-dppforge-url')) || window.location.origin;
  const year = (scriptEl && scriptEl.getAttribute('data-year')) || '2026';

  const host = document.createElement('div');
  host.setAttribute('data-dppforge-widget', 'true');
  const shadow = host.attachShadow({ mode: 'open' });

  const box = document.createElement('div');
  box.setAttribute('part', 'dpp-posture-badge');
  const title = document.createElement('strong');
  title.textContent = 'EU ESPR (2024/1781) Digital Product Passport Posture';
  const body = document.createElement('div');
  body.textContent = 'Loading verified ESPR compliance posture...';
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
      body.textContent = `Year ${d.reportingYear}: ${d.sealedPassports} sealed DPPs, ${d.verifiedAssessments} verified assessments, Annex VII ban breaches=${d.prohibitedUnsoldEvents}, freeze=${d.globalFreezeActive ? 'ACTIVE' : 'CLEAR'}`;
    })
    .catch(() => {
      body.textContent = 'ESPR posture unavailable';
    });
})();
