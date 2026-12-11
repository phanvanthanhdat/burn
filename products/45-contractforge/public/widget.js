'use strict';

(function initContractForgeWidget() {
  if (typeof document === 'undefined') return;
  const scriptEl = document.currentScript;
  const baseUrl = (scriptEl && scriptEl.getAttribute('data-base-url')) || (scriptEl ? new URL(scriptEl.src).origin : '');
  const targetSelector = scriptEl && scriptEl.getAttribute('data-target');

  const host = targetSelector ? document.querySelector(targetSelector) : document.createElement('div');
  if (!targetSelector && scriptEl && scriptEl.parentNode) {
    scriptEl.parentNode.insertBefore(host, scriptEl.nextSibling);
  }
  if (!host) return;

  const shadow = host.attachShadow({ mode: 'open' });
  const style = document.createElement('style');
  style.textContent = [
    '.cf-badge{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;display:inline-flex;align-items:center;gap:10px;padding:10px 14px;border-radius:10px;background:#0f172a;color:#f8fafc;border:1px solid #334155;font-size:12px;}',
    '.cf-dot{width:9px;height:9px;border-radius:50%;background:#22c55e;flex-shrink:0;}',
    '.cf-title{font-weight:700;color:#38bdf8;}',
    '.cf-meta{color:#cbd5e1;font-size:11px;}'
  ].join('');

  const wrap = document.createElement('div');
  wrap.className = 'cf-badge';
  wrap.textContent = 'Loading ContractForge Legal Posture...';
  shadow.appendChild(style);
  shadow.appendChild(wrap);

  fetch(`${baseUrl}/api/public/posture`)
    .then((r) => r.json())
    .then((data) => {
      wrap.textContent = '';
      const dot = document.createElement('span');
      dot.className = 'cf-dot';
      const body = document.createElement('div');
      const title = document.createElement('div');
      title.className = 'cf-title';
      title.textContent = `${data.workspaceName || 'ContractForge'} — Verified CLM Governance`;
      const meta = document.createElement('div');
      meta.className = 'cf-meta';
      meta.textContent = `Executed: ${data.contractsExecuted ?? 0} | Avg Risk: ${data.avgRiskScore ?? 0}/100 | Audit Chain: ${data.auditChainVerified ? 'VERIFIED' : 'CHECK'}`;
      body.appendChild(title);
      body.appendChild(meta);
      wrap.appendChild(dot);
      wrap.appendChild(body);
    })
    .catch(() => {
      wrap.textContent = 'ContractForge Posture Unavailable';
    });
})();
