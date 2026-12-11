(() => {
  const qs = new URLSearchParams(window.location.search);
  const tokenInput = document.getElementById('portalTokenInput');
  const pinInput = document.getElementById('portalPinInput');
  const errBox = document.getElementById('portalError');

  errBox.hidden = true;
  if (qs.get('token')) tokenInput.value = qs.get('token');

  async function loadPortal() {
    errBox.hidden = true;
    const token = tokenInput.value.trim();
    const pin = pinInput.value.trim();
    if (!token) return;

    try {
      const resp = await fetch('/api/v1/portal/view', {
        headers: {
          'X-Portal-Token': token,
          ...(pin ? { 'X-Portal-Pin': pin } : {}),
        },
      });
      const data = await resp.json();
      if (!resp.ok) {
        errBox.hidden = false;
        errBox.textContent = `Access Denied: ${data.error || resp.status}`;
        return;
      }

      document.getElementById('orgName').textContent = data.organization.name;
      document.getElementById('orgMeta').textContent = `Audience: ${data.audience} • Tier: ${data.organization.regulatoryTier} • LEI: ${data.organization.lei || 'N/A'} • Frameworks: ${(data.organization.frameworks || []).join(', ')}`;
      document.getElementById('pReadiness').textContent = `${data.cbomSummary.pqcReadinessPercent}%`;
      document.getElementById('pCompliance').textContent = `${data.compliance.scorePercent}%`;
      document.getElementById('pAuditReady').textContent = data.compliance.auditReady ? 'YES' : 'IN PROGRESS';
      document.getElementById('pGate').textContent = data.latestReleaseGate?.decision || 'PENDING';

      const tbody = document.getElementById('pControlsBody');
      tbody.innerHTML = '';
      for (const c of data.controls || []) {
        const tr = document.createElement('tr');
        for (const val of [c.id, c.domain, c.title, c.framework, c.status]) {
          const td = document.createElement('td');
          td.textContent = val;
          tr.appendChild(td);
        }
        tbody.appendChild(tr);
      }
    } catch (err) {
      errBox.hidden = false;
      errBox.textContent = `Portal Error: ${err.message}`;
    }
  }

  document.getElementById('loadPortalBtn').addEventListener('click', loadPortal);
  if (tokenInput.value) loadPortal();
})();
