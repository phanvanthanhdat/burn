'use strict';

(function () {
  const script = document.currentScript;
  if (!script) return;
  const siteId = script.getAttribute('data-site') || 'site_nevada_gold_tsf1';
  const origin = new URL(script.src, window.location.href).origin;

  const host = document.createElement('div');
  host.setAttribute('data-minesecforge-widget', siteId);
  script.parentNode.insertBefore(host, script.nextSibling);

  const shadow = host.attachShadow({ mode: 'open' });
  const style = document.createElement('style');
  style.textContent =
    '.msf-badge{font-family:system-ui,sans-serif;display:inline-flex;align-items:center;gap:8px;padding:8px 12px;border-radius:8px;background:#0f172a;color:#f8fafc;border:1px solid #334155;font-size:12px;}' +
    '.msf-dot{width:9px;height:9px;border-radius:50%;background:#f59e0b;}' +
    '.msf-dot.pass{background:#10b981;}' +
    '.msf-dot.blocked{background:#ef4444;}' +
    '.msf-meta{color:#94a3b8;font-size:11px;}';

  const box = document.createElement('div');
  box.className = 'msf-badge';
  const dot = document.createElement('span');
  dot.className = 'msf-dot';
  const textWrap = document.createElement('div');
  const title = document.createElement('div');
  title.textContent = 'MineSecForge Posture Loading...';
  const meta = document.createElement('div');
  meta.className = 'msf-meta';
  textWrap.append(title, meta);
  box.append(dot, textWrap);
  shadow.append(style, box);

  fetch(`${origin}/api/widget/${encodeURIComponent(siteId)}`)
    .then((r) => r.json())
    .then((data) => {
      const pass = data.gateStatus === 'PASS';
      dot.className = pass ? 'msf-dot pass' : 'msf-dot blocked';
      title.textContent = `GISTM ${data.gistmClass} | ${data.gateStatus} (${data.readinessScore}/100)`;
      meta.textContent = `${data.mshaMineId} / ${data.tsfId} | ${data.certified ? 'Ed25519 MSST1 Verified' : 'Uncertified'}`;
    })
    .catch(() => {
      dot.className = 'msf-dot blocked';
      title.textContent = 'MineSecForge Posture Unavailable';
    });
})();
