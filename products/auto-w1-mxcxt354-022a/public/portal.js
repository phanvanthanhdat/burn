(function () {
  const $ = (id) => document.getElementById(id);

  function addKpi(container, label, value) {
    const card = document.createElement('div');
    card.className = 'kpi-card';
    const lbl = document.createElement('div');
    lbl.className = 'kpi-label';
    lbl.textContent = label;
    const val = document.createElement('div');
    val.className = 'kpi-value';
    val.textContent = String(value ?? '--');
    card.appendChild(lbl);
    card.appendChild(val);
    container.appendChild(card);
  }

  $('inspectBtn')?.addEventListener('click', async () => {
    const token = ($('portalTokenInput')?.value || '').trim();
    const pin = ($('portalPinInput')?.value || '').trim();
    const statusBox = $('portalStatus');
    statusBox.textContent = 'Verifying Ed25519 RGPT1 signature and PIN...';

    const res = await fetch('/api/v1/portal/inspect', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token, pin }),
    });
    const data = await res.json();
    if (!res.ok) {
      statusBox.textContent = `ACCESS DENIED (HTTP ${res.status}): ${data.error || 'Unknown error'}`;
      return;
    }

    statusBox.textContent = `VERIFIED SESSION: ${data.portalSession.regulatorName} | Scope: ${data.portalSession.zeroLeakageScope} | Head Hash: ${data.auditIntegrity.headHash}`;

    const summary = $('portalSummary');
    summary.textContent = '';
    addKpi(summary, 'Offshore Unit', data.facility.name);
    addKpi(summary, 'Compliance Score', `${data.posture.scorePct}%`);
    addKpi(summary, 'Audit Chain', data.auditIntegrity.intact ? `INTACT (${data.auditIntegrity.entryCount})` : 'BROKEN');
    addKpi(summary, 'Sealed Evidence', data.activeSealedEvidenceCount);

    const tbody = $('portalControlsBody');
    tbody.textContent = '';
    for (const c of data.posture.controls || []) {
      const tr = document.createElement('tr');
      [c.id, c.domain, c.title, c.standard, c.waivable ? 'Waivable' : 'NON-WAIVABLE'].forEach((val, idx) => {
        const td = document.createElement('td');
        if (idx === 0) td.className = 'mono';
        td.textContent = val;
        tr.appendChild(td);
      });
      const stTd = document.createElement('td');
      const pill = document.createElement('span');
      pill.className = `badge ${c.effectiveStatus === 'PASS' ? 'badge-ok' : c.effectiveStatus === 'WAIVED' ? 'badge-warn' : 'badge-danger'}`;
      pill.textContent = c.effectiveStatus;
      stTd.appendChild(pill);
      tr.appendChild(stTd);
      tbody.appendChild(tr);
    }
  });
})();
