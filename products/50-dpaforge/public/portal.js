'use strict';

(function () {
  const pathParts = window.location.pathname.split('/');
  const token = decodeURIComponent(pathParts[pathParts.length - 1] || '');
  let unlockedPin = '';

  const bannerEl = document.getElementById('portal-banner');
  const statusPill = document.getElementById('portal-status-pill');
  const pinSection = document.getElementById('pin-gate-section');
  const contentSection = document.getElementById('portal-content-section');

  function showBanner(msg, isError) {
    bannerEl.textContent = msg;
    bannerEl.className = `banner show ${isError ? 'err' : 'ok'}`;
  }

  function renderPortal(data) {
    pinSection.classList.add('hidden');
    contentSection.classList.remove('hidden');
    const a = data.agreement;
    document.getElementById('portal-header-title').textContent = `${a.customerLegalName} — Privacy Portal`;
    document.getElementById('dpa-ref-title').textContent = `${a.referenceCode} (${a.status.toUpperCase()})`;
    statusPill.textContent = a.status.toUpperCase();
    statusPill.className = `status-pill ${a.status === 'executed' ? 'ok' : 'warn'}`;

    document.getElementById('dpa-meta-block').textContent = [
      `Processor: ${data.processor.legalName} (DPO: ${data.processor.dpoEmail})`,
      `Jurisdictions: ${a.jurisdictions.join(', ')}`,
      `Transfer Mechanisms: ${a.transferMechanisms.join(', ')}`,
      `Redline Risk Tier: ${a.redlineRiskTier}`,
      `Document SHA-256: ${a.documentSha256}`,
      a.executionCertId ? `Ed25519 DPAC1 Execution Seal: ${a.executionCertId}` : 'Ed25519 DPAC1 Seal: Pending Execution'
    ].join('\n');

    document.getElementById('dpa-legal-text').textContent = a.renderedLegalText || '';

    const signPanel = document.getElementById('countersign-panel');
    if (a.status === 'customer_signed' || a.status === 'executed') {
      signPanel.classList.add('hidden');
    } else {
      signPanel.classList.remove('hidden');
    }

    const tbody = document.getElementById('portal-notices-tbody');
    tbody.textContent = '';
    const selectEl = document.getElementById('obj-subp-select');
    selectEl.textContent = '';
    const notices = data.openNotices || [];
    if (notices.length === 0) {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 4;
      td.textContent = 'No active subprocessor change notices at this time.';
      tr.appendChild(td);
      tbody.appendChild(tr);
    } else {
      for (const n of notices) {
        const tr = document.createElement('tr');
        const cells = [n.subprocessorName, `${n.noticeWindowDays} days`, n.effectiveAt, n.summary];
        for (const text of cells) {
          const td = document.createElement('td');
          td.textContent = String(text || '');
          tr.appendChild(td);
        }
        tbody.appendChild(tr);

        const opt = document.createElement('option');
        opt.value = n.subprocessorId;
        opt.textContent = n.subprocessorName;
        selectEl.appendChild(opt);
      }
    }
  }

  async function loadInitial() {
    const res = await fetch(`/api/v1/portal/${encodeURIComponent(token)}`);
    const data = await res.json();
    if (!res.ok) {
      statusPill.textContent = 'INVALID';
      statusPill.className = 'status-pill danger';
      showBanner(data.error || 'Portal token invalid or revoked', true);
      return;
    }
    if (data.locked) {
      statusPill.textContent = 'PIN LOCKED';
      statusPill.className = 'status-pill warn';
      document.getElementById('pin-gate-meta').textContent =
        `Agreement ${data.referenceCode} for ${data.customerLegalName} issued by ${data.processorLegalName}.`;
      pinSection.classList.remove('hidden');
    } else {
      renderPortal(data);
    }
  }

  document.getElementById('pin-unlock-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const pin = document.getElementById('portal-pin-input').value.trim();
    const res = await fetch(`/api/v1/portal/${encodeURIComponent(token)}/unlock`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pin })
    });
    const data = await res.json();
    if (!res.ok) {
      showBanner(data.error || 'Invalid PIN', true);
      return;
    }
    unlockedPin = pin;
    showBanner('Portal unlocked.', false);
    renderPortal(data);
  });

  document.getElementById('customer-sign-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const payload = {
      pin: unlockedPin,
      signerName: document.getElementById('cs-name').value.trim(),
      signerTitle: document.getElementById('cs-title').value.trim(),
      signerEmail: document.getElementById('cs-email').value.trim()
    };
    const res = await fetch(`/api/v1/portal/${encodeURIComponent(token)}/sign`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    const data = await res.json();
    if (!res.ok) {
      showBanner(data.error || 'Failed to record customer signature', true);
      return;
    }
    showBanner('Customer DPA signature recorded. Processor counter-sign & DPAC1 seal pending.', false);
    renderPortal(data);
  });

  document.getElementById('portal-objection-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const payload = {
      pin: unlockedPin,
      subprocessorId: document.getElementById('obj-subp-select').value,
      reason: document.getElementById('obj-reason').value.trim(),
      proposedMitigation: document.getElementById('obj-mitigation').value.trim()
    };
    const res = await fetch(`/api/v1/portal/${encodeURIComponent(token)}/objections`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    const data = await res.json();
    if (!res.ok) {
      showBanner(data.error || 'Failed to submit objection', true);
      return;
    }
    showBanner(`GDPR Art. 28(2) objection filed (${data.objection.id}).`, false);
    document.getElementById('obj-reason').value = '';
  });

  document.getElementById('open-a4-btn').addEventListener('click', () => {
    const q = unlockedPin ? `?pin=${encodeURIComponent(unlockedPin)}` : '';
    window.open(`/api/v1/portal/${encodeURIComponent(token)}/dpa.html${q}`, '_blank', 'noopener');
  });

  loadInitial();
})();
