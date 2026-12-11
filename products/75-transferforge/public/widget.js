(function () {
  'use strict';

  function mountWidget() {
    const scripts = document.getElementsByTagName('script');
    const current = document.currentScript || scripts[scripts.length - 1];
    const baseUrl = (current && current.getAttribute('data-base-url')) || '';
    const mountId = (current && current.getAttribute('data-mount-id')) || '';
    const host = mountId ? document.getElementById(mountId) : document.createElement('div');
    if (!mountId && current && current.parentNode) {
      current.parentNode.insertBefore(host, current.nextSibling);
    }
    if (!host) return;

    const shadow = host.attachShadow({ mode: 'open' });
    const style = document.createElement('style');
    style.textContent =
      '.tf-badge{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;display:inline-flex;align-items:center;gap:10px;padding:10px 14px;border-radius:10px;background:#0e172a;color:#eaf0fd;border:1px solid #223456;font-size:13px;}' +
      '.tf-dot{width:10px;height:10px;border-radius:50%;background:#10b981;}' +
      '.tf-dot.warn{background:#f59e0b;}' +
      '.tf-meta{font-size:11px;color:#93a7ce;}';

    const card = document.createElement('div');
    card.className = 'tf-badge';
    const dot = document.createElement('span');
    dot.className = 'tf-dot';
    const textWrap = document.createElement('div');
    const title = document.createElement('div');
    title.textContent = 'TransferForge OECD TP Posture';
    const meta = document.createElement('div');
    meta.className = 'tf-meta';
    meta.textContent = 'Verifying live arm-length compliance...';

    textWrap.appendChild(title);
    textWrap.appendChild(meta);
    card.appendChild(dot);
    card.appendChild(textWrap);
    shadow.appendChild(style);
    shadow.appendChild(card);

    fetch(`${baseUrl}/api/public/posture`)
      .then((r) => r.json())
      .then((data) => {
        const pct = (Number(data.complianceScoreBps || 0) / 100).toFixed(1);
        if (Number(data.outOfRangeCount || 0) > 0 || data.globalAuditFreeze) {
          dot.className = 'tf-dot warn';
        }
        meta.textContent = `${pct}% Arm's-Length | ${data.entityCount || 0} Entities | ${data.certifiedPeriodsCount || 0} Certified Local Files`;
      })
      .catch(() => {
        dot.className = 'tf-dot warn';
        meta.textContent = 'TransferForge posture unavailable';
      });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', mountWidget);
  } else {
    mountWidget();
  }
})();
