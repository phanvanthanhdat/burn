'use strict';

(function () {
  const script = document.currentScript;
  const baseUrl = ((script && script.getAttribute('data-rebateforge-url')) || window.location.origin).replace(/\/$/, '');
  const period = (script && script.getAttribute('data-period')) || '2026-Q4';
  const mountId = (script && script.getAttribute('data-mount')) || null;

  const host = mountId ? document.getElementById(mountId) : document.createElement('div');
  if (!mountId && document.body) {
    document.body.appendChild(host);
  }
  if (!host) return;

  const shadow = host.attachShadow({ mode: 'open' });
  const link = document.createElement('link');
  link.rel = 'stylesheet';
  link.href = `${baseUrl}/styles.css`;

  const box = document.createElement('div');
  box.className = 'kpi-card';

  const title = document.createElement('div');
  title.className = 'kpi-label';
  title.textContent = 'RebateForge Verified Channel Program';

  const body = document.createElement('div');
  body.className = 'muted';
  body.textContent = 'Loading live ASC 606 & payout governance posture...';

  box.appendChild(title);
  box.appendChild(body);
  shadow.appendChild(link);
  shadow.appendChild(box);

  fetch(`${baseUrl}/api/public/posture?period=${encodeURIComponent(period)}`)
    .then((r) => r.json())
    .then((data) => {
      const status = data.auditFreezeActive ? 'AUDIT FREEZE' : `${data.clearedPartners}/${data.partnerCount} Cleared`;
      body.textContent = `Period ${data.period} | ${status} | Ed25519 JWKS Keys: ${data.jwksActiveKeys}`;
    })
    .catch(() => {
      body.textContent = 'RebateForge posture endpoint unreachable';
    });
})();
