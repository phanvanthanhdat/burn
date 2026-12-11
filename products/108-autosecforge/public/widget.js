'use strict';

(function () {
  const currentScript = document.currentScript;
  const baseUrl = (currentScript && currentScript.getAttribute('data-url')) || window.location.origin;

  class AutoSecForgeBadge extends HTMLElement {
    connectedCallback() {
      const root = this.attachShadow({ mode: 'open' });
      const style = document.createElement('style');
      style.textContent =
        '.asf-badge{font-family:system-ui,sans-serif;display:inline-flex;align-items:center;gap:8px;padding:8px 12px;border-radius:8px;background:#0f172a;color:#f8fafc;border:1px solid #38bdf8;font-size:12px}.asf-dot{width:8px;height:8px;border-radius:50%;background:#22c55e}.asf-dot.warn{background:#ef4444}';
      const box = document.createElement('div');
      box.className = 'asf-badge';
      const dot = document.createElement('span');
      dot.className = 'asf-dot';
      const text = document.createElement('span');
      text.textContent = 'Loading UNECE R155/R156 Posture...';
      box.append(dot, text);
      root.append(style, box);

      fetch(`${baseUrl.replace(/\/$/, '')}/api/widget/posture`)
        .then((r) => r.json())
        .then((d) => {
          if (d.globalFreeze || d.blockedPrograms > 0) dot.classList.add('warn');
          text.textContent = `ISO 21434 / UNECE R155-R156: ${d.passedPrograms}/${d.totalPrograms} Programs Cleared`;
        })
        .catch(() => {
          dot.classList.add('warn');
          text.textContent = 'AutoSecForge Posture Unavailable';
        });
    }
  }

  if (typeof customElements !== 'undefined' && !customElements.get('autosecforge-badge')) {
    customElements.define('autosecforge-badge', AutoSecForgeBadge);
  }
})();
