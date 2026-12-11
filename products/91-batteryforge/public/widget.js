'use strict';

(function () {
  const script = document.currentScript;
  const apiBase = (script && script.getAttribute('data-api-base')) || window.location.origin;
  const host = document.createElement('div');
  const shadow = host.attachShadow({ mode: 'open' });

  const box = document.createElement('div');
  const title = document.createElement('strong');
  title.textContent = 'EU 2023/1542 Digital Battery Passport';
  const line = document.createElement('div');
  line.textContent = 'Loading compliance posture...';

  box.appendChild(title);
  box.appendChild(line);
  shadow.appendChild(box);

  if (script && script.parentNode) {
    script.parentNode.insertBefore(host, script.nextSibling);
  } else {
    document.body.appendChild(host);
  }

  fetch(`${apiBase}/api/public/posture`)
    .then((r) => r.json())
    .then((data) => {
      line.textContent = `${data.marketGatePassed}/${data.totalBatteries} Packs Verified (${data.complianceRatePct}%) • ${data.certifiedPassports} Sealed Passports`;
    })
    .catch(() => {
      line.textContent = 'Compliance posture temporarily unavailable';
    });
})();
