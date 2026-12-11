/**
 * H2SecForge Embeddable Zero-Leakage Shadow-DOM Trust Badge Widget.
 * Usage:
 *   <div id="h2-badge"></div>
 *   <script src="https://your-host/widget.js" data-target="h2-badge" data-facility="fac_nordhydro_01"></script>
 */
(function () {
  const script = document.currentScript;
  if (!script) return;
  const facilityId = script.getAttribute('data-facility');
  const targetId = script.getAttribute('data-target');
  const baseUrl = (script.getAttribute('data-base-url') || new URL(script.src).origin).replace(/\/+$/, '');
  if (!facilityId) return;

  const host = targetId ? document.getElementById(targetId) : document.createElement('div');
  if (!host) return;
  if (!targetId && script.parentNode) script.parentNode.insertBefore(host, script.nextSibling);

  const shadow = host.attachShadow({ mode: 'open' });
  const style = document.createElement('style');
  style.textContent = `
    .h2-card { font-family: system-ui, sans-serif; background: #071019; color: #e2e8f0; border: 1px solid #1e3a52; border-radius: 10px; padding: 12px 16px; display: inline-flex; align-items: center; gap: 12px; font-size: 13px; }
    .h2-dot { width: 10px; height: 10px; border-radius: 50%; background: #10b981; }
    .h2-dot.warn { background: #f59e0b; }
    .h2-dot.block { background: #f43f5e; }
    .h2-title { font-weight: 800; color: #22d3ee; }
    .h2-meta { font-size: 11.5px; color: #94a3b8; margin-top: 2px; }
  `;
  const box = document.createElement('div');
  box.className = 'h2-card';
  box.textContent = 'Loading H2SecForge Trust Status...';
  shadow.append(style, box);

  fetch(`${baseUrl}/api/v1/widget/${encodeURIComponent(facilityId)}`)
    .then((r) => r.json())
    .then((d) => {
      box.textContent = '';
      const dot = document.createElement('span');
      dot.className = `h2-dot ${d.emergencyFreeze || d.safetyGateDecision === 'BLOCKED' ? 'block' : d.auditReady ? '' : 'warn'}`;
      const info = document.createElement('div');
      const title = document.createElement('div');
      title.className = 'h2-title';
      title.textContent = `H2SecForge Verified · ${d.facilityName || facilityId}`;
      const meta = document.createElement('div');
      meta.className = 'h2-meta';
      meta.textContent = `Score ${d.complianceScorePct}% · Safety-PLC ${d.safetyGateDecision} · RFNBO ${d.latestRfnboQualified ? 'PASS' : 'N/A'}`;
      info.append(title, meta);
      box.append(dot, info);
    })
    .catch(() => {
      box.textContent = 'H2SecForge Trust Badge Unavailable';
    });
})();
