(function () {
  'use strict';

  let portalToken = null;

  const loginCard = document.getElementById('portalLoginCard');
  const room = document.getElementById('portalRoom');
  const authForm = document.getElementById('portalAuthForm');
  const authStatus = document.getElementById('portalAuthStatus');
  const inquiryForm = document.getElementById('portalInquiryForm');
  const inquiryStatus = document.getElementById('portalInquiryStatus');
  const downloadBtn = document.getElementById('downloadPortalCsvBtn');

  function setStatus(el, msg, isErr) {
    el.textContent = msg;
    el.className = isErr ? 'status-banner error' : 'status-banner ok';
  }

  function renderTextCell(tr, value) {
    const td = document.createElement('td');
    td.textContent = value === null || value === undefined ? '—' : String(value);
    tr.appendChild(td);
  }

  async function loadPortalView() {
    const res = await fetch('/api/portal/view', {
      headers: { 'X-Portal-Token': portalToken },
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.message || 'Unable to load portal');

    document.getElementById('portalPartnerHeading').textContent = data.partnerName;
    document.getElementById('portalPartnerMeta').textContent =
      'Role: ' + data.partnerType + ' | Scoped Region: ' + data.region + ' | Zero-Leakage View';

    const pBody = document.getElementById('portalProductsBody');
    pBody.textContent = '';
    for (const p of data.products || []) {
      const tr = document.createElement('tr');
      renderTextCell(tr, p.name + ' (' + p.sku + ')');
      renderTextCell(tr, p.gtin14);
      renderTextCell(tr, p.facilityGln);
      renderTextCell(tr, p.fdaFfrn);
      renderTextCell(tr, p.ftlCategory);
      renderTextCell(tr, p.gateDecision);
      renderTextCell(tr, p.readinessPct + '%');
      pBody.appendChild(tr);
    }

    const cBody = document.getElementById('portalCteBody');
    cBody.textContent = '';
    for (const e of data.cteEvents || []) {
      const tr = document.createElement('tr');
      renderTextCell(tr, e.cteType);
      renderTextCell(tr, e.tlc || 'PRE-LOT');
      renderTextCell(tr, e.eventDate);
      renderTextCell(tr, e.quantity + ' ' + e.unit);
      renderTextCell(tr, e.locationGln);
      renderTextCell(tr, e.referenceDocNumber || '—');
      cBody.appendChild(tr);
    }

    loginCard.classList.add('hidden');
    room.classList.remove('hidden');
  }

  authForm.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const inviteId = document.getElementById('portalInviteId').value.trim();
      const pin = document.getElementById('portalPin').value.trim();
      const res = await fetch('/api/portal/auth', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ inviteId, pin }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.message || 'Authentication failed');
      portalToken = data.token;
      setStatus(authStatus, 'Authenticated successfully', false);
      await loadPortalView();
    } catch (err) {
      setStatus(authStatus, err.message, true);
    }
  });

  downloadBtn.addEventListener('click', async () => {
    if (!portalToken) return;
    const res = await fetch('/api/portal/fda-sortable.csv', {
      headers: { 'X-Portal-Token': portalToken },
    });
    const text = await res.text();
    const blob = new Blob([text], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'fda-24h-sortable-portal.csv';
    a.click();
    URL.revokeObjectURL(url);
  });

  inquiryForm.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const res = await fetch('/api/portal/inquiries', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Portal-Token': portalToken,
        },
        body: JSON.stringify({
          tlc: document.getElementById('inqTlc').value.trim() || undefined,
          subject: document.getElementById('inqSubject').value.trim(),
          message: document.getElementById('inqMessage').value.trim(),
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.message || 'Failed to submit inquiry');
      setStatus(inquiryStatus, 'Inquiry recorded (ID: ' + data.inquiry.id + ')', false);
      inquiryForm.reset();
    } catch (err) {
      setStatus(inquiryStatus, err.message, true);
    }
  });
})();
