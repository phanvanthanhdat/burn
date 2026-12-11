'use strict';

(function () {
  const scriptEl = document.currentScript;
  if (!scriptEl) return;
  const baseUrl = (scriptEl.getAttribute('data-tariffforge-url') || new URL(scriptEl.src).origin).replace(/\/+$/, '');

  const host = document.createElement('div');
  scriptEl.parentNode.insertBefore(host, scriptEl.nextSibling);
  const shadow = host.attachShadow({ mode: 'open' });

  const style = document.createElement('style');
  style.textContent =
    '.tf-badge{font-family:-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif;display:inline-flex;align-items:center;gap:10px;padding:10px 14px;border-radius:10px;background:#0a101d;color:#e2e8f0;border:1px solid #25344f;font-size:12px}' +
    '.tf-dot{width:10px;height:10px;border-radius:50%;background:#10b981}' +
    '.tf-dot.warn{background:#f59e0b}.tf-dot.bad{background:#ef4444}' +
    '.tf-title{font-weight:700;color:#f8fafc}.tf-sub{color:#94a3b8;font-size:11px}';

  const box = document.createElement('div');
  box.className = 'tf-badge';
  const dot = document.createElement('span');
  dot.className = 'tf-dot';
  const textWrap = document.createElement('div');
  const title = document.createElement('div');
  title.className = 'tf-title';
  title.textContent = 'TariffForge Customs Readiness';
  const sub = document.createElement('div');
  sub.className = 'tf-sub';
  sub.textContent = 'Loading verified trade compliance posture...';

  textWrap.append(title, sub);
  box.append(dot, textWrap);
  shadow.append(style, box);

  fetch(`${baseUrl}/api/public/posture`)
    .then((r) => r.json())
    .then((d) => {
      const savingsUsd = (Number(d.totalFtaSavingsCents || 0) / 100).toLocaleString('en-US', {
        minimumFractionDigits: 0,
        maximumFractionDigits: 0,
      });
      title.textContent = `Trade Compliance: ${d.readinessScore}/100`;
      sub.textContent = `${d.approvedSkus} Approved SKUs • ${d.certifiedOriginCerts} TFCO1 Certs • $${savingsUsd} FTA Savings`;
      if (d.auditFreezeActive) dot.className = 'tf-dot bad';
      else if (d.readinessScore < 85) dot.className = 'tf-dot warn';
    })
    .catch(() => {
      sub.textContent = 'TariffForge status unavailable';
      dot.className = 'tf-dot warn';
    });
})();
