'use strict';

(() => {
  const params = new URLSearchParams(window.location.search);
  const token = params.get('token') || '';

  const els = {
    title: document.getElementById('portalCustomerTitle'),
    sub: document.getElementById('portalWorkspaceSub'),
    pill: document.getElementById('portalStatusPill'),
    pinForm: document.getElementById('pinUnlockForm'),
    pinInput: document.getElementById('portalPinInput'),
    err: document.getElementById('portalError'),
    content: document.getElementById('portalContent'),
    sloTbody: document.getElementById('portalSloTbody'),
    certsList: document.getElementById('portalCertsList')
  };

  function showErr(msg) {
    els.err.textContent = msg;
    els.err.classList.remove('hidden');
  }

  function createEl(tag, cls, txt) {
    const el = document.createElement(tag);
    if (cls) el.className = cls;
    if (txt !== undefined) el.textContent = String(txt);
    return el;
  }

  function renderPortal(data) {
    els.err.classList.add('hidden');
    els.pinForm.classList.add('hidden');
    els.content.classList.remove('hidden');
    els.title.textContent = `${data.customerName} — Live SLA Statement`;
    els.sub.textContent = `${data.workspaceName} • Evaluated ${data.evaluatedAt}`;
    els.pill.textContent = data.status;
    els.pill.className = data.breached ? 'status-pill status-danger' : 'status-pill status-ok';

    document.getElementById('pGuaranteed').textContent = `${data.guaranteedSlaPercent}%`;
    document.getElementById('pAttainment').textContent = `${data.compositeAttainmentPercent}%`;
    document.getElementById('pHeadroom').textContent = `${data.headroomMinutes}m`;
    document.getElementById('pCreditPct').textContent = `${data.creditPercent}%`;

    els.sloTbody.textContent = '';
    for (const s of data.coveredSlos || []) {
      const tr = document.createElement('tr');
      tr.appendChild(createEl('td', 'mono', s.serviceSlug));
      tr.appendChild(createEl('td', '', s.name));
      tr.appendChild(createEl('td', 'mono', `${s.targetPercent}%`));
      tr.appendChild(createEl('td', 'mono', `${s.currentSliPercent}%`));
      tr.appendChild(createEl('td', 'mono', `${s.budgetRemainingPercent}%`));
      tr.appendChild(createEl('td', '', s.status));
      els.sloTbody.appendChild(tr);
    }

    els.certsList.textContent = '';
    if (!data.certificates || data.certificates.length === 0) {
      els.certsList.appendChild(createEl('div', 'kpi-meta', 'No signed SLOC1 monthly certificates issued yet.'));
      return;
    }
    for (const c of data.certificates) {
      const pre = createEl('pre', 'code-box', `Cert: ${c.certId} (${c.periodLabel || 'Current'})\nEd25519 Token:\n${c.token}`);
      els.certsList.appendChild(pre);
    }
  }

  async function fetchPortal(pin = '') {
    if (!token) {
      showErr('Missing SLCP1 portal token in URL (?token=...)');
      return;
    }
    const res = await fetch('/api/v1/portal/view', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token, pin })
    });
    const data = await res.json();
    if (res.status === 401 && data.pinRequired) {
      if (data.customerName) els.title.textContent = `${data.customerName} — SLA Portal`;
      els.pinForm.classList.remove('hidden');
      if (pin) showErr(data.error || 'Invalid PIN');
      return;
    }
    if (!res.ok) {
      showErr(data.error || 'Unable to unlock SLA portal');
      return;
    }
    renderPortal(data);
  }

  els.pinForm.addEventListener('submit', (e) => {
    e.preventDefault();
    fetchPortal(els.pinInput.value.trim());
  });

  fetchPortal('');
})();
