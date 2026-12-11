(function () {
  'use strict';

  /**
   * Embeddable Zero-Dependency Shadow-DOM LNG Cyber-Safety Trust Badge Widget.
   * Usage: <lngsecforge-badge base-url="https://lng.example.com" facility-id="fac_sabine_export"></lngsecforge-badge>
   */
  class LngSecForgeBadge extends HTMLElement {
    connectedCallback() {
      const shadow = this.attachShadow({ mode: 'closed' });
      const baseUrl = (this.getAttribute('base-url') || '').replace(/\/$/, '');
      const facilityId = this.getAttribute('facility-id') || '';

      const style = document.createElement('style');
      style.textContent = `
        .wrap { font-family: system-ui, sans-serif; display: inline-flex; align-items: center; gap: 10px; padding: 10px 14px; border-radius: 10px; background: #0b1628; color: #e6f0ff; border: 1px solid #1e3556; font-size: 12px; }
        .dot { width: 10px; height: 10px; border-radius: 50%; background: #22c55e; }
        .dot.warn { background: #ef4444; }
        .title { font-weight: 700; color: #38bdf8; }
        .meta { color: #94a3b8; font-size: 11px; }
      `;

      const wrap = document.createElement('div');
      wrap.className = 'wrap';
      const dot = document.createElement('span');
      dot.className = 'dot';
      const text = document.createElement('div');
      const title = document.createElement('div');
      title.className = 'title';
      title.textContent = 'LNGSecForge Cryo-Safety Trust Badge';
      const meta = document.createElement('div');
      meta.className = 'meta';
      meta.textContent = 'Verifying PHMSA 193 / USCG 127 / SIGTTO SSL posture...';
      text.append(title, meta);
      wrap.append(dot, text);
      shadow.append(style, wrap);

      const query = facilityId ? `?facilityId=${encodeURIComponent(facilityId)}` : '';
      fetch(`${baseUrl}/api/v1/widget/summary${query}`)
        .then((r) => r.json())
        .then((d) => {
          if (d.error) {
            dot.classList.add('warn');
            meta.textContent = d.error;
            return;
          }
          title.textContent = `${d.facilityName} — ${d.complianceScorePct}%`;
          if (d.emergencyFreeze || !d.auditReady) {
            dot.classList.add('warn');
            meta.textContent = d.emergencyFreeze
              ? 'EMERGENCY FREEZE ACTIVE (HTTP 451)'
              : `${d.riskTier} • Audit Blockers Active`;
          } else {
            meta.textContent = `${d.riskTier} • ${d.frameworksCount} Standards Verified`;
          }
        })
        .catch(() => {
          dot.classList.add('warn');
          meta.textContent = 'Status unavailable';
        });
    }
  }

  if (typeof customElements !== 'undefined' && !customElements.get('lngsecforge-badge')) {
    customElements.define('lngsecforge-badge', LngSecForgeBadge);
  }
})();
