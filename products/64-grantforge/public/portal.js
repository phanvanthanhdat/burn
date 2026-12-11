(function () {
  'use strict';

  let sessionToken = '';
  let currentSlug = '';

  function el(tag, attrs, text) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (k === 'className') node.className = v;
        else node.setAttribute(k, v);
      }
    }
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function fmtUsd(cents) {
    return '$' + (Number(cents || 0) / 100).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  }

  function setBanner(msg, isError) {
    const box = document.getElementById('portalBanner');
    box.textContent = msg;
    box.className = isError ? 'banner pill-err' : 'banner pill-ok';
  }

  async function loadPortalData() {
    const res = await fetch(`/api/portal/${encodeURIComponent(currentSlug)}/data`, {
      headers: { Authorization: `Bearer ${sessionToken}` }
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.message || `HTTP ${res.status}`);

    document.getElementById('portalLoginCard').classList.add('hidden');
    document.getElementById('portalDataSection').classList.remove('hidden');
    const pill = document.getElementById('portalStatusPill');
    pill.textContent = `Unlocked • ${data.portal.cpaFirmName}`;
    pill.className = 'pill pill-ok';

    document.getElementById('pOrg').textContent = `${data.portal.organizationName} FY${data.portal.fiscalYear}`;
    document.getElementById('pMeta').textContent = `EIN ${data.portal.einMasked} • ${data.portal.jurisdiction} • ${data.taxYearSummary.status}`;
    document.getElementById('pQre').textContent = fmtUsd(data.qre.totalQreCents);
    document.getElementById('pQreMeta').textContent = `Wages ${fmtUsd(data.qre.qualifiedWageCents)} • Contractors ${fmtUsd(data.qre.qualifiedContractorCents)}`;
    document.getElementById('pCredit').textContent = fmtUsd(data.credit.netCreditCents);
    document.getElementById('pCreditMeta').textContent = `Method: ${data.credit.selectedMethod}`;
    document.getElementById('pSecG').textContent = `${(data.sectionG.substantiatedCoverageBps / 100).toFixed(1)}%`;
    document.getElementById('pSecGMeta').textContent = data.sectionG.compliant ? 'Form 6765 Section G Compliant (>=80%)' : 'Below 80% threshold';

    const pBody = document.getElementById('pProjectsBody');
    clearNode(pBody);
    for (const p of data.projects || []) {
      const tr = el('tr');
      tr.appendChild(el('td', { className: 'mono' }, p.code));
      tr.appendChild(el('td', null, p.name));
      tr.appendChild(el('td', null, `${p.qualifiedStatus} (${p.fourPartScore}/100)`));
      tr.appendChild(el('td', null, String(p.evidenceCount)));
      tr.appendChild(el('td', null, fmtUsd(p.totalQreCents)));
      pBody.appendChild(tr);
    }

    const eBody = document.getElementById('pEvidenceBody');
    clearNode(eBody);
    for (const ev of data.evidenceIndex || []) {
      const tr = el('tr');
      tr.appendChild(el('td', null, ev.evidenceType));
      tr.appendChild(el('td', null, ev.title));
      tr.appendChild(el('td', null, ev.recordedAt));
      tr.appendChild(el('td', { className: 'mono' }, String(ev.contentSha256 || '').slice(0, 22) + '...'));
      eBody.appendChild(tr);
    }

    const nBody = document.getElementById('pNotesBody');
    clearNode(nBody);
    for (const n of data.auditorNotes || []) {
      const tr = el('tr');
      tr.appendChild(el('td', null, n.verdict));
      tr.appendChild(el('td', null, n.reviewerName));
      tr.appendChild(el('td', null, n.note));
      tr.appendChild(el('td', null, n.createdAt));
      nBody.appendChild(tr);
    }
  }

  const params = new URLSearchParams(window.location.search);
  if (params.get('slug')) {
    document.getElementById('portalSlugInput').value = params.get('slug');
  }

  document.getElementById('portalAuthForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    currentSlug = document.getElementById('portalSlugInput').value.trim();
    const pin = document.getElementById('portalPinInput').value.trim();
    try {
      const res = await fetch(`/api/portal/${encodeURIComponent(currentSlug)}/auth`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ pin })
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.message || `HTTP ${res.status}`);
      sessionToken = data.token;
      await loadPortalData();
      setBanner('Authenticated via salted scrypt PIN & GFAP1 HMAC session.', false);
    } catch (err) {
      setBanner(err.message, true);
    }
  });

  document.getElementById('portalNoteForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      const res = await fetch(`/api/portal/${encodeURIComponent(currentSlug)}/notes`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${sessionToken}`
        },
        body: JSON.stringify({
          reviewerName: fd.get('reviewerName'),
          verdict: fd.get('verdict'),
          note: fd.get('note')
        })
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.message || `HTTP ${res.status}`);
      e.target.reset();
      await loadPortalData();
      setBanner(`Submitted CPA review note (${data.verdict}).`, false);
    } catch (err) {
      setBanner(err.message, true);
    }
  });
})();
