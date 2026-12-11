'use strict';

/**
 * HydroSecForge Embeddable Shadow-DOM Trust Badge Web Component
 * Usage:
 *   <script src="https://hydrosec.example.com/widget.js"></script>
 *   <hydrosec-trust-badge api-base="https://hydrosec.example.com" dam-id="dam_cascade_gorge"></hydrosec-trust-badge>
 */
(function () {
  if (typeof window === 'undefined' || typeof customElements === 'undefined') return;

  class HydroSecTrustBadge extends HTMLElement {
    constructor() {
      super();
      this.attachShadow({ mode: 'open' });
    }

    async connectedCallback() {
      const apiBase = (this.getAttribute('api-base') || '').replace(/\/$/, '');
      const damId = this.getAttribute('dam-id') || '';
      const query = damId ? `?damId=${encodeURIComponent(damId)}` : '';
      this.render({ loading: true });

      try {
        const res = await fetch(`${apiBase}/api/public/trust-badge${query}`);
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Unavailable');
        this.render({ data });
      } catch (err) {
        this.render({ error: err.message });
      }
    }

    render({ loading, data, error }) {
      const root = this.shadowRoot;
      root.textContent = '';

      const style = document.createElement('style');
      style.textContent = `
        :host { display: inline-block; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }
        .badge { background: #07111d; color: #e2e8f0; border: 1px solid #0284c7; border-radius: 10px; padding: 10px 14px; min-width: 260px; box-shadow: 0 6px 20px rgba(2,132,199,0.2); }
        .title { font-size: 12px; font-weight: 800; color: #38bdf8; letter-spacing: 0.04em; text-transform: uppercase; }
        .name { font-size: 14px; font-weight: 700; margin: 4px 0; }
        .meta { font-size: 11.5px; color: #94a3b8; }
        .status { display: inline-block; margin-top: 6px; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; background: #14532d; color: #86efac; }
        .status.warn { background: #7f1d1d; color: #fecaca; }
      `;
      root.appendChild(style);

      const box = document.createElement('div');
      box.className = 'badge';

      const title = document.createElement('div');
      title.className = 'title';
      title.textContent = 'HydroSecForge Verified';
      box.appendChild(title);

      if (loading) {
        const m = document.createElement('div');
        m.className = 'meta';
        m.textContent = 'Verifying FERC Part 12D / OT posture...';
        box.appendChild(m);
      } else if (error) {
        const m = document.createElement('div');
        m.className = 'meta';
        m.textContent = `Status unavailable: ${error}`;
        box.appendChild(m);
      } else if (data) {
        const name = document.createElement('div');
        name.className = 'name';
        name.textContent = data.damName;
        const meta = document.createElement('div');
        meta.className = 'meta';
        meta.textContent = `${data.jurisdiction} · Hazard: ${data.hazardPotential} · Score: ${data.scorePercent}%`;
        const st = document.createElement('div');
        const healthy = !data.emergencyFreezeActive && data.auditChainValid && data.postureVerdict !== 'BLOCKED_SAFETY_INVARIANT_FAILURE';
        st.className = healthy ? 'status' : 'status warn';
        st.textContent = data.emergencyFreezeActive
          ? 'EMERGENCY FREEZE (451)'
          : `${data.postureVerdict} · Chain ${data.auditChainValid ? 'OK' : 'BROKEN'}`;
        box.append(name, meta, st);
      }
      root.appendChild(box);
    }
  }

  if (!customElements.get('hydrosec-trust-badge')) {
    customElements.define('hydrosec-trust-badge', HydroSecTrustBadge);
  }
})();
