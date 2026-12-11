'use strict';

(function () {
  const scriptEl = document.currentScript;
  const origin = scriptEl && scriptEl.src ? new URL(scriptEl.src).origin : window.location.origin;

  const host = document.createElement('div');
  host.setAttribute('data-vulnforge-widget', '1');
  if (scriptEl && scriptEl.parentNode) {
    scriptEl.parentNode.insertBefore(host, scriptEl.nextSibling);
  } else {
    document.body.appendChild(host);
  }

  const shadow = host.attachShadow({ mode: 'open' });
  shadow.innerHTML = `
    <style>
      .vf-badge {
        font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
        display: inline-flex;
        align-items: center;
        gap: 10px;
        background: #0f172a;
        color: #e2e8f0;
        border: 1px solid #334155;
        border-radius: 10px;
        padding: 10px 14px;
        font-size: 12.5px;
        box-shadow: 0 4px 14px rgba(0, 0, 0, 0.25);
      }
      .vf-dot { width: 10px; height: 10px; border-radius: 999px; background: #10b981; flex-shrink: 0; }
      .vf-dot.warn { background: #f59e0b; }
      .vf-title { font-weight: 700; color: #f8fafc; }
      .vf-meta { color: #94a3b8; font-size: 11.5px; margin-top: 2px; }
      .vf-score { font-weight: 800; color: #38bdf8; font-size: 15px; padding-left: 8px; border-left: 1px solid #334155; }
    </style>
    <div class="vf-badge">
      <div class="vf-dot" id="dot"></div>
      <div>
        <div class="vf-title" id="title">VulnForge Security Posture</div>
        <div class="vf-meta" id="meta">Verifying SOC2 CC7.1 / PCI-DSS SLA posture...</div>
      </div>
      <div class="vf-score" id="score">--</div>
    </div>
  `;

  fetch(`${origin}/api/public/posture`)
    .then((r) => r.json())
    .then((data) => {
      const dot = shadow.getElementById('dot');
      const title = shadow.getElementById('title');
      const meta = shadow.getElementById('meta');
      const score = shadow.getElementById('score');
      title.textContent = `${data.org || 'Verified Org'} — VulnForge SLA Verified`;
      meta.textContent = `SLA ${data.slaCompliancePct}% • ${data.openKevZero ? 'Zero Open KEV' : 'KEV Remediation Active'} • ${data.verifiedRetestsCount} VFRR1 Proofs`;
      score.textContent = `${data.postureScore}/100`;
      if (!data.openKevZero || data.postureScore < 75) {
        dot.classList.add('warn');
      }
    })
    .catch(() => {
      const meta = shadow.getElementById('meta');
      if (meta) meta.textContent = 'Unable to load posture telemetry';
    });
})();
