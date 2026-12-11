(function () {
  'use strict';

  function formatMoney(cents, currency) {
    const sym = currency === 'EUR' ? '€' : currency === 'GBP' ? '£' : '$';
    return sym + (Number(cents || 0) / 100).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  }

  function escapeText(str) {
    return String(str == null ? '' : str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function mountWidget(el) {
    if (!el || el.__pfMounted) return;
    el.__pfMounted = true;
    const baseUrl = (el.getAttribute('data-base-url') || '').replace(/\/+$/, '') || window.location.origin;
    const slug = el.getAttribute('data-proposal') || window.__PROPOSALFORGE_DEFAULT_SLUG__ || '';
    const portalUrl = el.getAttribute('data-portal-url') || '';
    if (!slug) return;

    const shadow = el.attachShadow ? el.attachShadow({ mode: 'open' }) : el;
    shadow.innerHTML = '<div style="font-family:sans-serif;font-size:13px;color:#64748b;">Loading proposal card...</div>';

    fetch(`${baseUrl}/api/public/widget/${encodeURIComponent(slug)}`)
      .then((r) => r.json())
      .then((data) => {
        if (data.error) {
          shadow.innerHTML = `<div style="font-family:sans-serif;font-size:13px;color:#e11d48;">${escapeText(data.error)}</div>`;
          return;
        }
        const accent = data.brandColor || '#4f46e5';
        const cta = portalUrl
          ? `<a href="${escapeText(portalUrl)}" target="_blank" rel="noopener" style="display:inline-block;margin-top:12px;padding:8px 14px;border-radius:8px;background:${escapeText(accent)};color:#fff;text-decoration:none;font-weight:700;font-size:13px;">Open Interactive Deal Room →</a>`
          : '';
        shadow.innerHTML = `
          <div style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#0f172a;color:#f8fafc;border:1px solid rgba(148,163,184,0.25);border-radius:14px;padding:16px 18px;max-width:380px;box-shadow:0 10px 28px rgba(2,6,23,0.35);">
            <div style="display:flex;justify-content:space-between;align-items:center;font-size:11px;color:#94a3b8;margin-bottom:6px;">
              <span>${escapeText(data.workspaceName)} • ${escapeText(data.number)}</span>
              <span style="padding:2px 8px;border-radius:99px;background:rgba(16,185,129,0.2);color:#34d399;font-weight:700;text-transform:uppercase;">${escapeText(data.status)}</span>
            </div>
            <div style="font-size:15px;font-weight:800;margin-bottom:4px;">${escapeText(data.title)}</div>
            <div style="font-size:12px;color:#cbd5e1;margin-bottom:10px;">Prepared for ${escapeText(data.clientCompany)} • ${escapeText(data.selectedOptionName)}</div>
            <div style="display:flex;justify-content:space-between;align-items:baseline;border-top:1px solid rgba(148,163,184,0.18);padding-top:10px;">
              <div>
                <div style="font-size:11px;color:#94a3b8;">Total Contract Value</div>
                <div style="font-size:20px;font-weight:800;color:#fff;">${escapeText(formatMoney(data.grandTotalTcvCents, data.currency))}</div>
              </div>
              <div style="text-align:right;">
                <div style="font-size:11px;color:#94a3b8;">Valid Until</div>
                <div style="font-size:12px;font-weight:600;">${escapeText(String(data.validUntil || '').slice(0, 10))}</div>
              </div>
            </div>
            ${cta}
          </div>`;
      })
      .catch(() => {
        shadow.innerHTML = '<div style="font-family:sans-serif;font-size:13px;color:#e11d48;">Unable to load ProposalForge card.</div>';
      });
  }

  function init() {
    document.querySelectorAll('[data-proposalforge-widget]').forEach(mountWidget);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
  window.ProposalForgeWidget = { mount: mountWidget, init };
})();
