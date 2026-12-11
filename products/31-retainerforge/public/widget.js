(() => {
  'use strict';

  const currentScript = document.currentScript;
  const slug = window.__RETAINERFORGE_WIDGET_SLUG__ || (currentScript && currentScript.getAttribute('data-slug')) || '';
  if (!slug) return;

  const origin = currentScript && currentScript.src ? new URL(currentScript.src).origin : window.location.origin;
  const targetSelector = currentScript && currentScript.getAttribute('data-target');
  const token = (currentScript && currentScript.getAttribute('data-token')) || '';

  const host = targetSelector ? document.querySelector(targetSelector) : document.createElement('div');
  if (!host) return;
  if (!targetSelector && currentScript && currentScript.parentNode) {
    currentScript.parentNode.insertBefore(host, currentScript.nextSibling);
  }

  const shadow = host.shadowRoot || host.attachShadow({ mode: 'open' });

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function fmtMin(minutes) {
    const m = Math.round(Number(minutes || 0));
    const h = Math.floor(Math.abs(m) / 60);
    const r = Math.abs(m) % 60;
    return `${h}h ${String(r).padStart(2, '0')}m`;
  }

  async function render() {
    try {
      const qs = token ? `?token=${encodeURIComponent(token)}` : '';
      const res = await fetch(`${origin}/api/portal/retainer/${encodeURIComponent(slug)}${qs}`);
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Unavailable');

      if (data.pinRequired) {
        shadow.innerHTML = `<style>.rf-box{font-family:system-ui,sans-serif;background:#0f172a;color:#f1f5f9;border:1px solid #334155;border-radius:10px;padding:12px 14px;max-width:340px;font-size:12px}.rf-btn{display:inline-block;margin-top:8px;padding:5px 10px;border-radius:6px;background:#38bdf8;color:#04101f;text-decoration:none;font-weight:700}</style><div class="rf-box"><strong>${esc(data.retainer.clientName)}</strong> — ${esc(data.retainer.name)}<br/><span style="color:#94a3b8">PIN-Protected Retainer Portal</span><br/><a class="rf-btn" href="${origin}/portal?slug=${encodeURIComponent(slug)}" target="_blank">Open Portal</a></div>`;
        return;
      }

      const p = data.period;
      const pct = Math.min(100, Number(p.burnPctOfIncluded || 0));
      const color = p.burnPctOfIncluded >= 100 ? '#f87171' : p.burnPctOfIncluded >= 85 ? '#fbbf24' : '#34d399';
      const portalHref = token
        ? `${origin}/portal?token=${encodeURIComponent(token)}`
        : `${origin}/portal?slug=${encodeURIComponent(slug)}`;

      shadow.innerHTML = `
        <style>
          .rf-card{font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#f1f5f9;border:1px solid #334155;border-radius:12px;padding:14px 16px;max-width:360px;box-shadow:0 8px 24px rgba(0,0,0,.25)}
          .rf-top{display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:8px}
          .rf-title{font-size:13px;font-weight:700}
          .rf-badge{font-size:10px;font-weight:700;padding:2px 7px;border-radius:999px;background:rgba(56,189,248,.16);color:#38bdf8;text-transform:uppercase}
          .rf-track{height:8px;background:#1e293b;border-radius:999px;overflow:hidden;margin:8px 0}
          .rf-fill{height:100%;background:${color};width:${pct}%}
          .rf-meta{display:flex;justify-content:space-between;font-size:11px;color:#94a3b8}
          .rf-link{display:inline-block;margin-top:10px;font-size:11px;color:#38bdf8;text-decoration:none;font-weight:600}
        </style>
        <div class="rf-card">
          <div class="rf-top">
            <div class="rf-title">${esc(data.retainer.clientName)} • ${esc(p.label)}</div>
            <span class="rf-badge">${esc(data.forecast.pacingStatus)}</span>
          </div>
          <div class="rf-track"><div class="rf-fill"></div></div>
          <div class="rf-meta">
            <span>${fmtMin(p.billableMinutes)} / ${fmtMin(p.includedCapacityMinutes)} (${p.burnPctOfIncluded}%)</span>
            <span>Left: <strong>${fmtMin(p.remainingAuthorizedMinutes)}</strong></span>
          </div>
          <a class="rf-link" href="${portalHref}" target="_blank">View Live Retainer Ledger &rarr;</a>
        </div>
      `;
    } catch {
      shadow.innerHTML = '<div style="font-family:system-ui,sans-serif;font-size:11px;color:#94a3b8">Retainer badge unavailable</div>';
    }
  }

  render();
})();
