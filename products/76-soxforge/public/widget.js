'use strict';

(function () {
  const scriptEl = document.currentScript;
  if (!scriptEl) return;
  const baseUrl = (scriptEl.getAttribute('data-soxforge-url') || new URL(scriptEl.src).origin).replace(/\/+$/, '');
  const period = scriptEl.getAttribute('data-period') || '2026-FY';

  const host = document.createElement('div');
  scriptEl.parentNode.insertBefore(host, scriptEl.nextSibling);
  const shadow = host.attachShadow({ mode: 'open' });

  const style = document.createElement('style');
  style.textContent =
    '.sf-badge{font-family:-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif;display:inline-flex;align-items:center;gap:10px;padding:10px 14px;border-radius:10px;background:#0b1120;color:#e2e8f0;border:1px solid #26324a;font-size:12px}' +
    '.sf-dot{width:10px;height:10px;border-radius:50%;background:#10b981}' +
    '.sf-dot.warn{background:#f59e0b}.sf-dot.bad{background:#ef4444}' +
    '.sf-title{font-weight:700;color:#f8fafc}.sf-sub{color:#94a3b8;font-size:11px}';

  const box = document.createElement('div');
  box.className = 'sf-badge';
  const dot = document.createElement('span');
  dot.className = 'sf-dot';
  const textWrap = document.createElement('div');
  const title = document.createElement('div');
  title.className = 'sf-title';
  title.textContent = 'SOXForge 404 ICFR Posture';
  const sub = document.createElement('div');
  sub.className = 'sf-sub';
  sub.textContent = 'Loading verified status...';

  textWrap.append(title, sub);
  box.append(dot, textWrap);
  shadow.append(style, box);

  fetch(`${baseUrl}/api/public/posture?period=${encodeURIComponent(period)}`)
    .then((r) => r.json())
    .then((d) => {
      title.textContent = `SOX 404 ICFR: ${d.icfrReadinessScore}/100 (${d.period})`;
      sub.textContent = `${d.icfrOpinion} • ${d.toeEffectivePct}% Key Controls Effective • MW: ${d.openMaterialWeaknesses}`;
      if (d.openMaterialWeaknesses > 0) dot.className = 'sf-dot bad';
      else if (d.icfrReadinessScore < 85) dot.className = 'sf-dot warn';
    })
    .catch(() => {
      sub.textContent = 'SOXForge status unavailable';
      dot.className = 'sf-dot warn';
    });
})();
