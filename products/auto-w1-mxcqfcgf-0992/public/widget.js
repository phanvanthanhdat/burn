'use strict';

/**
 * SolarSecForge 1-Line Embeddable Shadow-DOM Trust Badge Widget
 * Usage: <script src="https://your-host/widget.js" data-plant-id="plt_mojave_mesa"></script>
 */
(function () {
  const script = document.currentScript;
  const plantId = (script && script.getAttribute('data-plant-id')) || '';
  const baseUrl = (script && script.getAttribute('data-base-url')) || (script ? new URL(script.src).origin : '');

  const host = document.createElement('div');
  const shadow = host.attachShadow({ mode: 'open' });

  const style = document.createElement('style');
  style.textContent = `
    .badge { font-family: system-ui, sans-serif; display: inline-flex; align-items: center; gap: 10px;
      padding: 8px 14px; border-radius: 10px; background: #0f172a; color: #f8fafc;
      border: 1px solid #334155; font-size: 12px; }
    .dot { width: 10px; height: 10px; border-radius: 999px; background: #10b981; }
    .dot.warn { background: #f43f5e; }
    .title { font-weight: 700; color: #f59e0b; }
    .meta { color: #cbd5e1; font-size: 11px; }
  `;

  const wrap = document.createElement('div');
  wrap.className = 'badge';
  wrap.textContent = 'Loading SolarSecForge Compliance Badge…';
  shadow.append(style, wrap);

  if (script && script.parentNode) {
    script.parentNode.insertBefore(host, script.nextSibling);
  }

  fetch(`${baseUrl}/api/v1/public/widget-badge?plantId=${encodeURIComponent(plantId)}`)
    .then((r) => r.json())
    .then((data) => {
      wrap.innerHTML = '';
      const dot = document.createElement('span');
      dot.className = `dot ${data.certificationReady ? '' : 'warn'}`;
      const body = document.createElement('div');
      const title = document.createElement('div');
      title.className = 'title';
      title.textContent = `SolarSecForge Verified · ${data.plantName || 'Solar Plant'}`;
      const meta = document.createElement('div');
      meta.className = 'meta';
      meta.textContent = `${data.eiaPlantCode || ''} · Readiness ${data.overallScore ?? '—'}% · ${data.certificationReady ? 'READY' : 'ACTION REQUIRED'}`;
      body.append(title, meta);
      wrap.append(dot, body);
    })
    .catch(() => {
      wrap.textContent = 'SolarSecForge Trust Badge unavailable';
    });
})();
