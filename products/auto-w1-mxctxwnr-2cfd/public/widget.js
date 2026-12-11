(() => {
  const script = document.currentScript;
  if (!script) return;
  const token = script.getAttribute('data-token') || '';
  const baseUrl = (script.getAttribute('data-base-url') || script.src.replace(/\/widget\.js.*$/, '')).replace(/\/$/, '');

  const host = document.createElement('div');
  const shadow = host.attachShadow({ mode: 'open' });
  const style = document.createElement('style');
  style.textContent = `
    .badge { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; display: inline-flex; align-items: center; gap: 10px; background: #071426; color: #e2e8f0; border: 1px solid #1d3a63; border-radius: 10px; padding: 10px 14px; font-size: 12px; }
    .dot { width: 10px; height: 10px; border-radius: 50%; background: #22c55e; flex-shrink: 0; }
    .dot.warn { background: #ef4444; }
    .title { font-weight: 700; color: #38bdf8; }
    .meta { color: #94a3b8; font-size: 11px; }
  `;
  const box = document.createElement('div');
  box.className = 'badge';
  const dot = document.createElement('span');
  dot.className = 'dot';
  const textWrap = document.createElement('div');
  const title = document.createElement('div');
  title.className = 'title';
  title.textContent = 'SubseaSecForge OT Compliance';
  const meta = document.createElement('div');
  meta.className = 'meta';
  meta.textContent = 'Verifying cryptographic posture...';

  textWrap.appendChild(title);
  textWrap.appendChild(meta);
  box.appendChild(dot);
  box.appendChild(textWrap);
  shadow.appendChild(style);
  shadow.appendChild(box);
  script.parentNode.insertBefore(host, script.nextSibling);

  if (!token) {
    dot.classList.add('warn');
    meta.textContent = 'Missing data-token (SSPA1)';
    return;
  }

  fetch(`${baseUrl}/api/portal/view`, { headers: { Authorization: `Bearer ${token}` } })
    .then((r) => r.json().then((d) => ({ ok: r.ok, data: d })))
    .then(({ ok, data }) => {
      if (!ok) {
        dot.classList.add('warn');
        meta.textContent = `Verification unavailable (${data.error || 'AUTH'})`;
        return;
      }
      const p = data.compliance_summary;
      if (p.audit_regression_gate !== 'PASS' || !data.cryptographic_integrity.audit_chain_valid) {
        dot.classList.add('warn');
      }
      meta.textContent = `${p.compliance_score_pct}% Compliant • Gate: ${p.audit_regression_gate} • ${data.cables.length} Subsea Systems`;
    })
    .catch(() => {
      dot.classList.add('warn');
      meta.textContent = 'Unable to reach SubseaSecForge node';
    });
})();
