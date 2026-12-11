(() => {
  const $ = (id) => document.getElementById(id);

  function renderTable(id, rows) {
    const tbody = $(id).querySelector('tbody');
    tbody.textContent = '';
    for (const cells of rows) {
      const tr = document.createElement('tr');
      for (const cell of cells) {
        const td = document.createElement('td');
        td.textContent = String(cell ?? '');
        tr.appendChild(td);
      }
      tbody.appendChild(tr);
    }
  }

  async function loadPortal(token, pin) {
    const errEl = $('portalError');
    errEl.classList.add('hidden');
    const headers = { Authorization: `Bearer ${token}` };
    if (pin) headers['X-Portal-Pin'] = pin;

    const res = await fetch('/api/portal/view', { headers });
    const data = await res.json();
    if (!res.ok) {
      errEl.textContent = `Access Denied (${res.status}): ${data.error || 'UNKNOWN'}`;
      errEl.classList.remove('hidden');
      $('portalContent').classList.add('hidden');
      return;
    }

    $('portalContent').classList.remove('hidden');
    $('pRecipient').textContent = data.recipient_org || data.audience || 'REGULATOR';
    $('pScore').textContent = `${data.compliance_summary.compliance_score_pct}%`;
    $('pGate').textContent = data.compliance_summary.audit_regression_gate;
    $('pCrypto').textContent = `Audit:${data.cryptographic_integrity.audit_chain_valid ? 'OK' : 'FAIL'} / Vault:${data.cryptographic_integrity.vault_integrity_valid ? 'OK' : 'FAIL'}`;

    renderTable(
      'pCablesTable',
      data.cables.map((c) => [c.cable_system_id, c.name, `${c.landing_station_a} <-> ${c.landing_station_b}`, c.criticality_tier])
    );
    renderTable(
      'pCertsTable',
      data.certificates.map((c) => [c.prefix, c.jti, c.subject, c.issued_at])
    );
  }

  $('portalAuthForm').addEventListener('submit', (e) => {
    e.preventDefault();
    loadPortal($('tokenInput').value.trim(), $('pinInput').value.trim());
  });

  const params = new URLSearchParams(window.location.search);
  if (params.get('token')) {
    $('tokenInput').value = params.get('token');
    loadPortal(params.get('token'), params.get('pin') || '');
  }
})();
