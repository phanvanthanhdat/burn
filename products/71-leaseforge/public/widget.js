'use strict';

(function () {
  if (typeof window === 'undefined' || typeof document === 'undefined') return;
  const script = document.currentScript;
  const baseUrl = (script && script.getAttribute('data-url')) || window.location.origin;
  const entityId = (script && script.getAttribute('data-entity')) || 'ent_us_hq';
  const periodYm = (script && script.getAttribute('data-period')) || '2026-12';

  const host = document.createElement('div');
  const shadow = host.attachShadow({ mode: 'closed' });
  const box = document.createElement('div');
  box.setAttribute('part', 'badge');
  box.textContent = 'LeaseForge ASC 842 / IFRS 16 — Loading posture...';
  shadow.appendChild(box);

  if (script && script.parentNode) {
    script.parentNode.insertBefore(host, script.nextSibling);
  } else {
    document.body.appendChild(host);
  }

  fetch(
    `${baseUrl.replace(/\/+$/, '')}/api/public/posture?entityId=${encodeURIComponent(entityId)}&asOfPeriodYm=${encodeURIComponent(periodYm)}`
  )
    .then((r) => r.json())
    .then((d) => {
      box.textContent = `LeaseForge ${d.standard} | ${d.entityName} | ${d.leaseCount} Leases | Close Gate: ${d.closeGateDecision} | Maturity Match: ${d.reconcilesExactToBalanceSheet ? 'EXACT' : 'CHECK'}`;
    })
    .catch(() => {
      box.textContent = 'LeaseForge Posture Unavailable';
    });
})();
