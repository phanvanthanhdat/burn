'use strict';

(function () {
  const envSlug = window.__DRIFTFORGE_WIDGET_ENV__;
  if (!envSlug) return;
  const scriptEl = document.currentScript;
  const baseUrl = scriptEl && scriptEl.src ? new URL(scriptEl.src).origin : window.location.origin;

  const host = document.createElement('div');
  host.setAttribute('data-driftforge-widget', envSlug);
  if (scriptEl && scriptEl.parentNode) {
    scriptEl.parentNode.insertBefore(host, scriptEl.nextSibling);
  } else {
    document.body.appendChild(host);
  }

  const shadow = host.attachShadow({ mode: 'open' });
  const style = document.createElement('style');
  style.textContent = [
    '.df-badge{font-family:system-ui,-apple-system,sans-serif;display:inline-flex;align-items:center;gap:8px;padding:8px 12px;border-radius:999px;background:#0f172a;color:#e2e8f0;border:1px solid #334155;font-size:12px;}',
    '.df-dot{width:8px;height:8px;border-radius:50%;background:#22c55e;}',
    '.df-dot.drifted{background:#ef4444;}',
    '.df-meta{color:#94a3b8;}'
  ].join('');
  const pill = document.createElement('div');
  pill.className = 'df-badge';
  pill.textContent = 'Loading DriftForge posture...';
  shadow.appendChild(style);
  shadow.appendChild(pill);

  fetch(`${baseUrl}/api/widget/${encodeURIComponent(envSlug)}`)
    .then((r) => r.json())
    .then((data) => {
      if (!data || !data.ok || !data.widget) throw new Error('Unavailable');
      const w = data.widget;
      pill.textContent = '';
      const dot = document.createElement('span');
      dot.className = `df-dot${w.driftStatus === 'clean' ? '' : ' drifted'}`;
      const label = document.createElement('strong');
      label.textContent = `${w.envSlug}: ${w.driftStatus === 'clean' ? 'Zero Drift' : `${w.openDriftsCount} Open Drift`}`;
      const meta = document.createElement('span');
      meta.className = 'df-meta';
      meta.textContent = `${(w.complianceFrameworks || []).join('/')} • Verified by DriftForge`;
      pill.appendChild(dot);
      pill.appendChild(label);
      pill.appendChild(meta);
    })
    .catch(() => {
      pill.textContent = `DriftForge (${envSlug}): Posture unavailable`;
    });
})();
