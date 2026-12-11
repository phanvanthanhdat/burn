'use strict';

// 1-Line Embeddable Shadow-DOM Maritime Cyber Posture Badge
// Usage: <script src="https://marsec.example.com/widget.js" data-target="#marsec-badge"></script>
(function () {
  const script = document.currentScript;
  const origin = script ? new URL(script.src, window.location.href).origin : window.location.origin;
  const targetSelector = script && script.getAttribute('data-target');
  const host = targetSelector ? document.querySelector(targetSelector) : document.createElement('div');
  if (!targetSelector && script && script.parentNode) {
    script.parentNode.insertBefore(host, script.nextSibling);
  }
  if (!host) return;

  const shadow = host.attachShadow({ mode: 'open' });
  shadow.innerHTML = `<style>
    .ms-badge{font-family:system-ui,sans-serif;display:inline-flex;align-items:center;gap:10px;padding:10px 14px;border-radius:10px;background:#0a192f;color:#e6f1ff;border:1px solid rgba(56,189,248,.35);font-size:12px}
    .ms-dot{width:10px;height:10px;border-radius:50%;background:#10b981}
    .ms-sub{color:#8ea9c9;font-size:11px}
  </style><div class="ms-badge"><span class="ms-dot"></span><div><strong>MarSecForge IACS UR E26/E27</strong><div class="ms-sub" id="msStat">Loading fleet posture...</div></div></div>`;

  fetch(`${origin}/api/public/posture`)
    .then((r) => r.json())
    .then((d) => {
      const el = shadow.getElementById('msStat');
      if (el) {
        el.textContent = `${d.vesselsPassed}/${d.totalVessels} Vessels Sailing-Cleared • ${d.totalCbsSystems} UR E27 CBS Tracked`;
      }
    })
    .catch(() => {
      const el = shadow.getElementById('msStat');
      if (el) el.textContent = 'Posture telemetry unavailable';
    });
})();
