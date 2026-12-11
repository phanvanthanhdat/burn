'use strict';

(function () {
  const scriptEl = document.currentScript;
  const host = (scriptEl && scriptEl.getAttribute('data-host')) || window.location.origin;
  const targetId = scriptEl && scriptEl.getAttribute('data-target');

  const mount = targetId ? document.getElementById(targetId) : document.createElement('div');
  if (!targetId && scriptEl && scriptEl.parentNode) {
    scriptEl.parentNode.insertBefore(mount, scriptEl.nextSibling);
  }
  if (!mount) return;

  const shadow = mount.attachShadow({ mode: 'open' });
  const style = document.createElement('style');
  style.textContent = [
    '.cf-badge{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;display:inline-flex;align-items:center;gap:10px;padding:10px 14px;border-radius:10px;background:#0f172a;color:#f8fafc;border:1px solid #334155;font-size:12px;line-height:1.35;box-shadow:0 4px 12px rgba(0,0,0,0.22);}',
    '.dot{width:10px;height:10px;border-radius:50%;background:#10b981;flex-shrink:0;}',
    '.dot.warn{background:#f59e0b;}',
    '.dot.danger{background:#ef4444;}',
    '.title{font-weight:700;font-size:13px;}',
    '.meta{color:#94a3b8;font-size:11px;}',
    '.tag{color:#fb923c;font-weight:600;font-size:11px;}'
  ].join('');
  shadow.appendChild(style);

  const box = document.createElement('div');
  box.className = 'cf-badge';
  box.textContent = 'Loading ChaosForge DORA/SOC2 Resilience Badge...';
  shadow.appendChild(box);

  const base = host.replace(/\/+$/, '');
  fetch(`${base}/api/v1/public/widget-data`)
    .then((r) => r.json())
    .then((d) => {
      box.textContent = '';
      const dot = document.createElement('span');
      dot.className = d.globalKillSwitchActive
        ? 'dot danger'
        : Number(d.readinessScore) >= 75
          ? 'dot'
          : 'dot warn';

      const body = document.createElement('div');
      const title = document.createElement('div');
      title.className = 'title';
      title.textContent = `${d.organizationName || d.workspaceName || 'Verified Infrastructure'} · Resilience ${d.readinessScore}/100 (${d.grade || 'N/A'})`;

      const metrics = d.metrics || {};
      const meta = document.createElement('div');
      meta.className = 'meta';
      meta.textContent = `${metrics.completedGameDaysCount || 0} Verified GameDays · ${metrics.certificatesIssuedCount || 0} Ed25519 Seals · Audit Chain ${d.auditChainValid ? 'INTACT' : 'ALERT'}`;

      const tag = document.createElement('div');
      tag.className = 'tag';
      tag.textContent = d.globalKillSwitchActive
        ? 'GLOBAL KILL-SWITCH ACTIVE · DORA / SOC2 Verified by ChaosForge'
        : 'EU DORA Art. 24–26 & SOC 2 A1.2–A1.3 · Powered by ChaosForge';

      body.appendChild(title);
      body.appendChild(meta);
      body.appendChild(tag);
      box.appendChild(dot);
      box.appendChild(body);
    })
    .catch(() => {
      box.textContent = 'ChaosForge Resilience Badge unavailable.';
    });
})();
