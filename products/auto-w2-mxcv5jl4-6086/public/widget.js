/* DroneSecForge Embeddable Shadow-DOM UAS Compliance Trust Badge Widget */
(() => {
  'use strict';

  class DroneSecBadge extends HTMLElement {
    connectedCallback() {
      const endpoint = this.getAttribute('endpoint') || '/api/v1/badge';
      const shadow = this.attachShadow({ mode: 'open' });
      const style = document.createElement('style');
      style.textContent = `
        .badge {
          display: inline-flex;
          align-items: center;
          gap: 10px;
          padding: 10px 14px;
          border-radius: 10px;
          background: #0f172a;
          color: #e2e8f0;
          border: 1px solid #24324d;
          font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
          font-size: 12px;
        }
        .dot {
          width: 10px;
          height: 10px;
          border-radius: 999px;
          background: #22c55e;
        }
        .dot.warn { background: #ef4444; }
        .title { font-weight: 700; color: #38bdf8; }
        .meta { color: #94a3b8; font-size: 11px; }
      `;
      const wrap = document.createElement('div');
      wrap.className = 'badge';
      const dot = document.createElement('span');
      dot.className = 'dot';
      const textWrap = document.createElement('div');
      const title = document.createElement('div');
      title.className = 'title';
      title.textContent = 'DroneSecForge Verified UAS Fleet';
      const meta = document.createElement('div');
      meta.className = 'meta';
      meta.textContent = 'Loading live compliance posture...';
      textWrap.appendChild(title);
      textWrap.appendChild(meta);
      wrap.appendChild(dot);
      wrap.appendChild(textWrap);
      shadow.appendChild(style);
      shadow.appendChild(wrap);

      fetch(endpoint)
        .then((r) => r.json())
        .then((d) => {
          if (d.globalFreezeActive || !d.readyForCertification) {
            dot.classList.add('warn');
          }
          meta.textContent = `Score: ${d.complianceScorePct}% | Controls: ${d.controlsPassed}/${d.totalControls} | Fleets: ${d.fleetsMonitored} | Freeze: ${d.globalFreezeActive ? 'ACTIVE' : 'CLEAR'}`;
        })
        .catch(() => {
          dot.classList.add('warn');
          meta.textContent = 'Compliance endpoint unreachable';
        });
    }
  }

  if (typeof customElements !== 'undefined' && !customElements.get('dronesec-badge')) {
    customElements.define('dronesec-badge', DroneSecBadge);
  }
})();
