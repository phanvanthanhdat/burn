'use strict';

(function initEscrowPortal() {
  let portalToken = '';
  let currentSlug = '';

  const $ = (id) => document.getElementById(id);

  function makeCell(text) {
    const td = document.createElement('td');
    td.textContent = String(text ?? '');
    return td;
  }

  function detectSlug() {
    const match = window.location.pathname.match(/^\/portal\/([a-z0-9-_]+)$/i);
    return match ? match[1] : 'apex-bank-continuity';
  }

  async function loadBundle() {
    const res = await fetch(`/api/portals/${encodeURIComponent(currentSlug)}/bundle`, {
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }

    $('pinGateCard').classList.add('hidden');
    $('portalContent').classList.remove('hidden');

    const kpis = $('portalKpis');
    kpis.replaceChildren();
    const cards = [
      { label: 'Beneficiary', val: data.beneficiary.organizationName },
      { label: 'Protected Application', val: data.agreement.applicationName },
      { label: 'Continuity Readiness', val: `${data.continuityGate.score}/100 (${data.continuityGate.verdict})` },
      { label: 'Verification Tier', val: data.agreement.requiredVerificationLevel },
      { label: 'Statutory Notice Window', val: `${data.agreement.disputeWindowDays} days` },
      { label: 'Split Custody', val: data.agreement.splitCustody ? '2-of-3 Shamir Active' : 'AES-256-GCM Vault' },
    ];
    for (const c of cards) {
      const div = document.createElement('div');
      div.className = 'kpi';
      const l = document.createElement('div');
      l.className = 'kpi-label';
      l.textContent = c.label;
      const v = document.createElement('div');
      v.className = 'kpi-val';
      v.textContent = c.val;
      div.appendChild(l);
      div.appendChild(v);
      kpis.appendChild(div);
    }

    const depTbody = $('portalDepositsTbody');
    depTbody.replaceChildren();
    for (const d of data.deposits || []) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(d.depositNumber));
      tr.appendChild(makeCell(d.releaseTag));
      tr.appendChild(makeCell(`${d.verificationStatus} (${d.verifiedLevel || 'pending'})`));
      tr.appendChild(makeCell(String(d.fileCount)));
      tr.appendChild(makeCell(d.splitCustodyEnabled ? 'Shamir Quorum' : 'Vault KEK'));
      tr.appendChild(makeCell(String(d.manifestSha256 || '').slice(0, 16)));
      tr.appendChild(makeCell(d.certificate ? d.certificate.certId : '-'));
      depTbody.appendChild(tr);
    }

    const trigSelect = $('portalTriggerSelect');
    trigSelect.replaceChildren();
    for (const t of data.agreement.releaseTriggers || []) {
      const opt = document.createElement('option');
      opt.value = t;
      opt.textContent = t;
      trigSelect.appendChild(opt);
    }

    const relTbody = $('portalReleasesTbody');
    relTbody.replaceChildren();
    for (const r of data.releaseRequests || []) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(r.releaseNumber));
      tr.appendChild(makeCell(r.triggerType));
      tr.appendChild(makeCell(r.status));
      tr.appendChild(makeCell(r.requestedAt));
      tr.appendChild(makeCell(r.noticeDeadlineAt));
      tr.appendChild(makeCell(r.certificate ? r.certificate.certId : '-'));
      relTbody.appendChild(tr);
    }
  }

  $('portalSlugInput').value = detectSlug();

  $('unlockPortalBtn').addEventListener('click', async () => {
    $('portalError').textContent = '';
    currentSlug = $('portalSlugInput').value.trim();
    const pin = $('portalPinInput').value.trim();
    try {
      const res = await fetch(`/api/portals/${encodeURIComponent(currentSlug)}/unlock`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ pin }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || `HTTP ${res.status}`);
      }
      portalToken = data.token;
      await loadBundle();
    } catch (err) {
      $('portalError').textContent = `Unlock failed: ${err.message}`;
    }
  });

  $('portalFileReleaseBtn').addEventListener('click', async () => {
    try {
      const res = await fetch(`/api/portals/${encodeURIComponent(currentSlug)}/release-requests`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${portalToken}`,
        },
        body: JSON.stringify({
          triggerType: $('portalTriggerSelect').value,
          evidenceSummary: $('portalEvidenceInput').value.trim(),
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || `HTTP ${res.status}`);
      }
      $('portalReleaseOutput').textContent = JSON.stringify(data, null, 2);
      await loadBundle();
    } catch (err) {
      $('portalReleaseOutput').textContent = `Error: ${err.message}`;
    }
  });
})();
