(() => {
  /**
   * PQCForge Embeddable Shadow-DOM Quantum-Readiness Trust Badge Widget.
   * Usage: <script src="https://pqc.example.com/widget.js" data-token="PQPT1..." data-api="https://pqc.example.com"></script>
   */
  const scriptEl = document.currentScript;
  if (!scriptEl) return;
  const token = scriptEl.getAttribute('data-token') || '';
  const apiBase = (scriptEl.getAttribute('data-api') || window.location.origin).replace(/\/+$/, '');
  const host = document.createElement('div');
  scriptEl.parentNode?.insertBefore(host, scriptEl.nextSibling);

  const shadow = host.attachShadow({ mode: 'open' });
  const style = document.createElement('style');
  style.textContent = `
    .badge { font-family: system-ui, -apple-system, sans-serif; display: inline-flex; align-items: center; gap: 10px;
      padding: 8px 14px; border-radius: 10px; background: #0f172a; color: #f8fafc; border: 1px solid #14b8a6;
      font-size: 12px; text-decoration: none; box-shadow: 0 4px 12px rgba(0,0,0,0.2); }
    .dot { width: 9px; height: 9px; border-radius: 50%; background: #14b8a6; }
    .strong { font-weight: 700; color: #5eead4; }
  `;
  const link = document.createElement('a');
  link.className = 'badge';
  link.href = `${apiBase}/portal?token=${encodeURIComponent(token)}`;
  link.target = '_blank';
  link.rel = 'noopener noreferrer';

  const dot = document.createElement('span');
  dot.className = 'dot';
  const label = document.createElement('span');
  label.textContent = 'PQCForge Quantum-Readiness: Verifying...';
  link.appendChild(dot);
  link.appendChild(label);
  shadow.appendChild(style);
  shadow.appendChild(link);

  if (!token) {
    label.textContent = 'PQCForge Badge: Missing data-token';
    return;
  }

  fetch(`${apiBase}/api/v1/portal/view`, { headers: { 'X-Portal-Token': token } })
    .then((r) => (r.ok ? r.json() : Promise.reject(new Error(`HTTP ${r.status}`))))
    .then((data) => {
      label.textContent = '';
      const strong = document.createElement('span');
      strong.className = 'strong';
      strong.textContent = `PQC Verified (${data.cbomSummary.pqcReadinessPercent}% CBOM)`;
      label.appendChild(strong);
      label.appendChild(document.createTextNode(` • ${data.organization.regulatoryTier} • ${data.compliance.scorePercent}% Controls`));
    })
    .catch(() => {
      label.textContent = 'PQCForge Quantum-Readiness Portal';
    });
})();
