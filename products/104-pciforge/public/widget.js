'use strict';

(function initPciForgeWidget() {
  const script = document.currentScript;
  if (!script) return;
  const baseUrl = (script.getAttribute('data-base-url') || '').replace(/\/$/, '');
  const cdeId = script.getAttribute('data-cde-id') || 'cde_paycore_001';

  const host = document.createElement('div');
  host.className = 'pciforge-widget-host';
  script.parentNode.insertBefore(host, script.nextSibling);

  const shadow = host.attachShadow({ mode: 'open' });
  const style = document.createElement('style');
  style.textContent =
    '.pf-badge{font-family:system-ui,sans-serif;display:inline-flex;align-items:center;gap:10px;padding:10px 14px;border-radius:10px;background:#0f172a;color:#f8fafc;border:1px solid #334155;font-size:12px}.pf-dot{width:10px;height:10px;border-radius:999px;background:#22c55e}.pf-dot.block{background:#ef4444}.pf-title{font-weight:700}.pf-meta{color:#94a3b8}';

  const card = document.createElement('div');
  card.className = 'pf-badge';
  const dot = document.createElement('span');
  dot.className = 'pf-dot';
  const body = document.createElement('div');
  const title = document.createElement('div');
  title.className = 'pf-title';
  title.textContent = 'PCI-DSS v4.0.1 Posture';
  const meta = document.createElement('div');
  meta.className = 'pf-meta';
  meta.textContent = 'Checking live attestation...';

  body.append(title, meta);
  card.append(dot, body);
  shadow.append(style, card);

  fetch(`${baseUrl}/api/public/widget/${encodeURIComponent(cdeId)}`)
    .then((r) => r.json())
    .then((data) => {
      if (data.error) throw new Error(data.error);
      if (data.decision !== 'PASS') dot.classList.add('block');
      title.textContent = `${data.cdeName} · ${data.validationInstrument} (${data.decision})`;
      meta.textContent = `Readiness ${data.readinessPct}% · March 2025 ${data.march2025Pct}% · AOC ${data.aocStatus}`;
    })
    .catch(() => {
      dot.classList.add('block');
      meta.textContent = 'PCI posture unavailable';
    });
})();
