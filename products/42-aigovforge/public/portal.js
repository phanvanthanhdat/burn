(function () {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const params = new URLSearchParams(window.location.search);
  const token = params.get('token') || '';

  function esc(val) {
    return String(val ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function setAlert(msg, isError = false) {
    const el = $('portalAlert');
    el.textContent = msg;
    el.classList.remove('hidden', 'ok', 'err');
    el.classList.add(isError ? 'err' : 'ok');
  }

  function renderPortal(data) {
    $('portalPinCard').classList.add('hidden');
    $('portalContent').classList.remove('hidden');
    $('portalWorkspaceName').textContent = data.workspaceName || 'AI Transparency Portal';
    $('portalCustomerMeta').textContent = `Prepared for ${data.customerName} · Generated ${data.generatedAt} · Frameworks: ${(data.governancePosture.frameworks || []).join(' · ')}`;
    $('portalGradeValue').textContent = `${data.governancePosture.readinessScore}% (${data.governancePosture.grade})`;

    const list = $('portalSystemsList');
    if (!data.systems || data.systems.length === 0) {
      list.innerHTML = '<div class="portal-card"><p>No published AI systems available for this portal scope.</p></div>';
      return;
    }

    list.innerHTML = data.systems
      .map((sys) => {
        const confHtml = sys.conformity
          ? `<p><strong>EU Annex V Conformity (AIGF1):</strong> Verified · Fingerprint <code>${esc(sys.conformity.fingerprint)}</code> · Valid until ${esc(sys.conformity.expiresAt)}</p>
             <button class="btn btn-sm btn-secondary action-load-cert" data-cert="${esc(sys.conformity.certificate)}" type="button">Inspect &amp; Verify AIGF1 Certificate</button>`
          : '<p><strong>Conformity Status:</strong> Standard Art. 50 / Voluntary Governance</p>';
        const rtHtml = sys.redTeamSummary
          ? `<p><strong>Adversarial Red-Team &amp; Safety Score:</strong> ${esc(sys.redTeamSummary.overallSafetyScore)}/100 (Jailbreak Resistance ${esc(sys.redTeamSummary.jailbreakResistancePct)}%) · AIRT1 <code>${esc(sys.redTeamSummary.certificateFingerprint)}</code></p>`
          : '';
        return `<article class="portal-card">
          <h3>${esc(sys.name)} <span class="badge badge-limited">${esc(sys.riskTier)}</span></h3>
          <p>${esc(sys.description)}</p>
          <p><strong>Provider / Model:</strong> ${esc(sys.provider)} · ${esc(sys.baseModel)} (v${esc(sys.modelVersion)}) ${sys.euDatabaseId ? `· EU DB: <code>${esc(sys.euDatabaseId)}</code>` : ''}</p>
          <p><strong>Intended Purpose:</strong> ${esc(sys.intendedPurpose || '—')}</p>
          <p><strong>Art. 14 Human Oversight:</strong> ${esc(sys.humanOversight || '—')}</p>
          <p><strong>Art. 50 User Transparency Notice:</strong> ${esc(sys.transparencyNotice || '—')}</p>
          <p><strong>Art. 27 FRIA Verified:</strong> ${sys.friaVerified ? `YES (AIFR1 <code>${esc(sys.friaCertificateFingerprint)}</code>)` : 'Not Required / N/A'}</p>
          ${rtHtml}
          ${confHtml}
        </article>`;
      })
      .join('');
  }

  async function loadPortal(pin) {
    if (!token) {
      setAlert('Missing transparency portal token in URL (?token=...)', true);
      return;
    }
    const headers = { 'X-Portal-Token': token };
    if (pin) headers['X-Portal-Pin'] = pin;
    const res = await fetch('/api/portal/view', { headers });
    const data = await res.json();
    if (!res.ok) {
      setAlert(data.error || 'Access denied', true);
      return;
    }
    if (data.locked) {
      $('portalPinCard').classList.remove('hidden');
      $('portalContent').classList.add('hidden');
      $('portalPinPrompt').textContent = `${data.workspaceName} protected this AI Transparency Portal for ${data.customerName} with an access PIN.`;
      return;
    }
    $('portalAlert').classList.add('hidden');
    renderPortal(data);
  }

  $('portalPinForm').addEventListener('submit', (ev) => {
    ev.preventDefault();
    loadPortal($('portalPinInput').value.trim());
  });

  $('portalSystemsList').addEventListener('click', (ev) => {
    const btn = ev.target.closest('.action-load-cert');
    if (!btn) return;
    $('portalCertInput').value = btn.dataset.cert || '';
    $('portalCertInput').focus();
  });

  $('portalVerifyForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const res = await fetch('/api/portal/verify-certificate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ certificate: $('portalCertInput').value.trim() })
    });
    const result = await res.json();
    const out = $('portalVerifyOut');
    out.textContent = JSON.stringify(result, null, 2);
    out.classList.remove('hidden');
  });

  loadPortal('');
})();
