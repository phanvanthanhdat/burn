(function () {
  const cfg = window.__FORMVAULT_BOOTSTRAP__;
  if (!cfg || !cfg.formKey) return;

  const currentScript = document.currentScript;
  const scriptOrigin = currentScript && currentScript.src ? new URL(currentScript.src).origin : window.location.origin;
  const endpoint = `${scriptOrigin}/f/${encodeURIComponent(cfg.formKey)}`;

  function getUtmParams() {
    const sp = new URLSearchParams(window.location.search || '');
    const out = {};
    for (const k of ['utm_source', 'utm_medium', 'utm_campaign', 'utm_term', 'utm_content']) {
      if (sp.get(k)) out[k] = sp.get(k);
    }
    return out;
  }

  function escapeHtml(s) {
    return String(s ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  // Mode A: Enhance existing HTML <form data-formvault="<formKey>">
  function enhanceExistingForms() {
    const forms = document.querySelectorAll(`form[data-formvault="${cfg.formKey}"]`);
    forms.forEach((form) => {
      if (form.dataset.fvBound) return;
      form.dataset.fvBound = '1';
      form.action = endpoint;
      form.method = 'POST';

      const hp = document.createElement('input');
      hp.type = 'text';
      hp.name = cfg.honeypotField || '_gotcha';
      hp.tabIndex = -1;
      hp.autocomplete = 'off';
      hp.style.cssText = 'position:absolute;left:-9999px;opacity:0;height:0;width:0;pointer-events:none;';
      form.appendChild(hp);

      const ts = document.createElement('input');
      ts.type = 'hidden';
      ts.name = '_fv_ts';
      ts.value = cfg.renderToken || '';
      form.appendChild(ts);

      form.addEventListener('submit', async (e) => {
        if (form.dataset.fvNative === 'true') return;
        e.preventDefault();
        const fd = new FormData(form);
        const payload = { ...getUtmParams(), _pageUrl: window.location.href, _referrer: document.referrer || '' };
        fd.forEach((v, k) => {
          payload[k] = v;
        });
        const statusEl = form.querySelector('[data-fv-status]') || document.createElement('div');
        statusEl.setAttribute('data-fv-status', '1');
        if (!statusEl.parentNode) form.appendChild(statusEl);
        statusEl.textContent = 'Submitting securely...';
        try {
          const resp = await fetch(endpoint, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
            body: JSON.stringify(payload)
          });
          const data = await resp.json();
          if (!resp.ok) throw new Error(data.error || 'Submission failed');
          statusEl.textContent = data.message || cfg.thankYouMessage;
          form.reset();
        } catch (err) {
          statusEl.textContent = err.message;
        }
      });
    });
  }

  // Mode B: Render full self-contained widget into <div data-formvault-embed="<formKey>">
  function mountDynamicContainers() {
    const targets = document.querySelectorAll(`[data-formvault-embed="${cfg.formKey}"]`);
    targets.forEach((container) => {
      if (container.dataset.fvMounted) return;
      container.dataset.fvMounted = '1';
      const inputsHtml = (cfg.fields || [])
        .map((f) => {
          const reqAttr = f.required ? 'required' : '';
          const ph = escapeHtml(f.placeholder || '');
          let control = `<input type="${escapeHtml(f.type === 'currency' ? 'number' : f.type)}" name="${escapeHtml(f.name)}" placeholder="${ph}" ${reqAttr} style="width:100%;padding:9px 11px;border:1px solid #cbd5e1;border-radius:8px;box-sizing:border-box;"/>`;
          if (f.type === 'textarea') {
            control = `<textarea name="${escapeHtml(f.name)}" rows="3" placeholder="${ph}" ${reqAttr} style="width:100%;padding:9px 11px;border:1px solid #cbd5e1;border-radius:8px;box-sizing:border-box;"></textarea>`;
          } else if (f.type === 'select') {
            const opts = (f.options || []).map((o) => `<option value="${escapeHtml(o)}">${escapeHtml(o)}</option>`).join('');
            control = `<select name="${escapeHtml(f.name)}" ${reqAttr} style="width:100%;padding:9px 11px;border:1px solid #cbd5e1;border-radius:8px;background:#fff;">${opts}</select>`;
          }
          return `<label style="display:block;margin-bottom:12px;font-size:13px;font-weight:600;color:#1e293b;">${escapeHtml(f.label)}${f.required ? ' *' : ''}<div style="margin-top:4px;">${control}</div></label>`;
        })
        .join('');

      container.innerHTML = `<form data-formvault="${escapeHtml(cfg.formKey)}" style="font-family:system-ui,sans-serif;max-width:480px;padding:20px;border:1px solid #e2e8f0;border-radius:12px;background:#ffffff;box-shadow:0 4px 16px rgba(15,23,42,0.06);">
        <div style="font-size:17px;font-weight:700;margin-bottom:14px;color:#0f172a;">${escapeHtml(cfg.name)}</div>
        ${inputsHtml}
        <button type="submit" style="background:#2563eb;color:#fff;border:none;border-radius:8px;padding:10px 18px;font-weight:600;cursor:pointer;">Submit</button>
        <div data-fv-status="1" style="margin-top:10px;font-size:13px;color:#334155;"></div>
      </form>`;
    });
    enhanceExistingForms();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', mountDynamicContainers);
  } else {
    mountDynamicContainers();
  }
})();
