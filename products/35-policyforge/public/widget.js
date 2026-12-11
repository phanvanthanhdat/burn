'use strict';

(() => {
  const scriptEl = document.currentScript;
  const baseUrl = (scriptEl && scriptEl.getAttribute('data-policyforge-url')) || window.location.origin;
  const mountId = scriptEl && scriptEl.getAttribute('data-mount-id');

  const host = mountId ? document.getElementById(mountId) : document.createElement('div');
  if (!mountId && scriptEl && scriptEl.parentNode) {
    scriptEl.parentNode.insertBefore(host, scriptEl.nextSibling);
  }
  if (!host) return;

  const shadow = host.attachShadow({ mode: 'open' });
  shadow.innerHTML = `
    <style>
      :host { display: inline-block; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
      .pf-badge {
        display: flex; align-items: center; gap: 10px;
        background: #0f172a; color: #f8fafc;
        border: 1px solid #10b981; border-radius: 10px;
        padding: 10px 14px; font-size: 12px; box-shadow: 0 4px 14px rgba(0,0,0,0.22);
      }
      .dot { width: 10px; height: 10px; border-radius: 50%; background: #10b981; flex-shrink: 0; }
      .title { font-weight: 700; font-size: 13px; color: #ecfdf5; }
      .meta { color: #94a3b8; font-size: 11px; margin-top: 2px; }
    </style>
    <div class="pf-badge">
      <div class="dot"></div>
      <div>
        <div class="title" id="pfTitle">Loading Policy Governance Status...</div>
        <div class="meta" id="pfMeta">PolicyForge · Ed25519 Verified</div>
      </div>
    </div>
  `;

  fetch(`${baseUrl.replace(/\/+$/, '')}/api/public/summary`)
    .then((r) => r.json())
    .then((data) => {
      const titleEl = shadow.getElementById('pfTitle');
      const metaEl = shadow.getElementById('pfMeta');
      if (titleEl) {
        titleEl.textContent = `${data.workspaceName} · ${data.compliancePct}% Policy Attested`;
      }
      if (metaEl) {
        metaEl.textContent = `${data.publishedPolicies} Policies (${(data.frameworks || []).join(', ')}) · Audit Chain ${data.auditChainValid ? 'Verified' : 'Check'}`;
      }
    })
    .catch(() => {
      const titleEl = shadow.getElementById('pfTitle');
      if (titleEl) titleEl.textContent = 'Policy Governance Status Unavailable';
    });
})();
