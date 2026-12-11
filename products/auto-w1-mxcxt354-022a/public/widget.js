(function () {
  const script = document.currentScript;
  if (!script) return;
  const facilityId = script.getAttribute('data-facility') || 'fac_gom_deepwater_01';
  const baseUrl = (script.getAttribute('data-base-url') || new URL(script.src).origin).replace(/\/$/, '');

  const host = document.createElement('div');
  script.parentNode.insertBefore(host, script.nextSibling);
  const shadow = host.attachShadow({ mode: 'open' });

  const style = document.createElement('style');
  style.textContent = [
    '.rgsf-badge { font-family: "Segoe UI", system-ui, sans-serif; display: inline-flex; align-items: center; gap: 10px; background: #0f172a; color: #f8fafc; border: 1px solid #334155; border-left: 4px solid #f59e0b; border-radius: 8px; padding: 10px 14px; font-size: 12px; }',
    '.rgsf-title { font-weight: 700; font-size: 13px; }',
    '.rgsf-meta { color: #94a3b8; font-size: 11px; margin-top: 2px; }',
    '.rgsf-pill { padding: 3px 8px; border-radius: 999px; font-weight: 700; font-size: 11px; }',
    '.rgsf-ok { background: rgba(16,185,129,0.2); color: #34d399; }',
    '.rgsf-fail { background: rgba(239,68,68,0.2); color: #f87171; }',
  ].join('\n');

  const wrap = document.createElement('div');
  wrap.className = 'rgsf-badge';
  wrap.textContent = 'Verifying RigSecForge offshore posture...';
  shadow.appendChild(style);
  shadow.appendChild(wrap);

  fetch(`${baseUrl}/api/v1/widget/${encodeURIComponent(facilityId)}`)
    .then((r) => r.json())
    .then((d) => {
      wrap.textContent = '';
      const info = document.createElement('div');
      const title = document.createElement('div');
      title.className = 'rgsf-title';
      title.textContent = `${d.facilityName || facilityId} — RigSecForge`;
      const meta = document.createElement('div');
      meta.className = 'rgsf-meta';
      meta.textContent = `${d.jurisdiction || ''} • ${d.riskTier || ''} • Audit Chain: ${d.auditChainIntact ? 'INTACT' : 'BROKEN'}`;
      info.appendChild(title);
      info.appendChild(meta);

      const pill = document.createElement('span');
      const ok = Boolean(d.auditRegressionGatePassed) && !d.emergencyFreeze;
      pill.className = `rgsf-pill ${ok ? 'rgsf-ok' : 'rgsf-fail'}`;
      pill.textContent = d.emergencyFreeze ? 'FREEZE 451' : `${d.scorePct ?? 0}% ${ok ? 'VERIFIED' : 'BLOCKED'}`;

      wrap.appendChild(info);
      wrap.appendChild(pill);
    })
    .catch(() => {
      wrap.textContent = 'RigSecForge badge unavailable';
    });
})();
