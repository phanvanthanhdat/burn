(function () {
  /**
   * CCUSSecForge Embeddable Shadow-DOM Carbon & OT Trust Badge Widget
   * Usage: <script src="https://your-host/widget.js" data-facility="fac_gulf_vi_01"></script>
   */
  const scriptEl = document.currentScript;
  const facilityId = scriptEl?.getAttribute('data-facility') || 'fac_gulf_vi_01';
  const baseUrl = scriptEl?.src ? new URL(scriptEl.src).origin : window.location.origin;

  const host = document.createElement('div');
  const shadow = host.attachShadow({ mode: 'open' });
  const style = document.createElement('style');
  style.textContent = `
    .badge {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      display: inline-flex; align-items: center; gap: 10px;
      padding: 10px 14px; border-radius: 10px;
      background: #0f172a; color: #e2e8f0; border: 1px solid #0284c7;
      font-size: 12.5px; line-height: 1.3;
    }
    .dot { width: 10px; height: 10px; border-radius: 50%; background: #22c55e; }
    .dot.warn { background: #ef4444; }
    .meta { color: #94a3b8; font-size: 11px; }
  `;

  const box = document.createElement('div');
  box.className = 'badge';
  box.textContent = 'Loading CCUSSecForge Trust Badge...';
  shadow.append(style, box);

  if (scriptEl?.parentNode) {
    scriptEl.parentNode.insertBefore(host, scriptEl.nextSibling);
  } else {
    document.body.appendChild(host);
  }

  fetch(`${baseUrl}/api/v1/public/badge/${encodeURIComponent(facilityId)}`)
    .then((r) => r.json())
    .then((data) => {
      box.textContent = '';
      const dot = document.createElement('span');
      dot.className = data.emergencyFreezeActive || data.scorePct < 80 ? 'dot warn' : 'dot';
      const wrap = document.createElement('div');
      const strong = document.createElement('strong');
      strong.textContent = `CCUSSecForge Verified • ${data.scorePct ?? 0}% (${data.postureGrade || 'N/A'})`;
      const meta = document.createElement('div');
      meta.className = 'meta';
      meta.textContent = `${data.facilityName || facilityId} • ${data.hazardTier || 'CCUS'}`;
      wrap.append(strong, meta);
      box.append(dot, wrap);
    })
    .catch(() => {
      box.textContent = 'CCUSSecForge Badge Unavailable';
    });
})();
