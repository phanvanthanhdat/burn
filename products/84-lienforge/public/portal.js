'use strict';

(function () {
  let portalToken = '';

  const banner = document.getElementById('portalBanner');
  const loginPanel = document.getElementById('loginPanel');
  const workspace = document.getElementById('portalWorkspace');

  function showBanner(msg) {
    banner.textContent = msg;
    banner.classList.remove('hidden');
  }

  function formatCents(val) {
    const n = BigInt(val || 0);
    const neg = n < 0n;
    const abs = neg ? -n : n;
    const dollars = abs / 100n;
    const cents = String(abs % 100n).padStart(2, '0');
    return `${neg ? '-' : ''}$${dollars.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',')}.${cents}`;
  }

  function clearEl(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function makeCell(text) {
    const td = document.createElement('td');
    td.textContent = String(text ?? '');
    return td;
  }

  async function portalApi(path, opts = {}) {
    const headers = { 'Content-Type': 'application/json', ...(opts.headers || {}) };
    if (portalToken) headers.Authorization = `Bearer ${portalToken}`;
    const res = await fetch(path, { ...opts, headers });
    const data = await res.json();
    if (!res.ok) throw new Error(data.message || data.error || `HTTP ${res.status}`);
    return data;
  }

  async function loadSummary() {
    const data = await portalApi('/api/portal/summary');
    document.getElementById('portalProjectHeading').textContent =
      `${data.project.projectCode} — ${data.project.name} (${data.project.stateCode})`;
    document.getElementById('portalMeta').textContent = JSON.stringify(
      {
        subcontract: data.subcontract,
        statutoryForms: data.statutoryForms,
      },
      null,
      2
    );

    const paBody = document.getElementById('portalPayAppsBody');
    const paSel = document.getElementById('portalPayAppSelect');
    clearEl(paBody);
    clearEl(paSel);
    for (const pa of data.payApps || []) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(pa.id));
      tr.appendChild(makeCell(`#${pa.drawNumber}`));
      tr.appendChild(makeCell(pa.throughDate));
      tr.appendChild(makeCell(formatCents(pa.currentPaymentDueCents)));
      tr.appendChild(makeCell(pa.paymentCleared ? 'CLEARED' : 'PENDING'));
      tr.appendChild(makeCell(pa.status));
      paBody.appendChild(tr);

      const opt = document.createElement('option');
      opt.value = pa.id;
      opt.textContent = `${pa.id} (Draw #${pa.drawNumber} — ${formatCents(pa.currentPaymentDueCents)})`;
      paSel.appendChild(opt);
    }

    const wvBody = document.getElementById('portalWaiversBody');
    clearEl(wvBody);
    for (const w of data.waivers || []) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(w.id));
      tr.appendChild(makeCell(`#${w.drawNumber}`));
      tr.appendChild(makeCell(w.waiverType));
      tr.appendChild(makeCell(w.formCode));
      tr.appendChild(makeCell(formatCents(w.waiverAmountCents)));
      tr.appendChild(makeCell(w.status));
      wvBody.appendChild(tr);
    }
  }

  document.getElementById('portalLoginForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const res = await portalApi('/api/portal/auth', {
        method: 'POST',
        body: JSON.stringify({
          inviteId: document.getElementById('portalInviteId').value.trim(),
          pin: document.getElementById('portalPin').value.trim(),
        }),
      });
      portalToken = res.token;
      loginPanel.classList.add('hidden');
      workspace.classList.remove('hidden');
      showBanner(`Authenticated as ${res.vendorName} (${res.stateCode})`);
      await loadSummary();
    } catch (err) {
      showBanner(`Login failed: ${err.message}`);
    }
  });

  document.getElementById('portalWaiverForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const res = await portalApi('/api/portal/waivers', {
        method: 'POST',
        body: JSON.stringify({
          payAppId: document.getElementById('portalPayAppSelect').value,
          waiverType: document.getElementById('portalWaiverType').value,
          signerName: document.getElementById('portalSignerName').value.trim(),
          signerTitle: document.getElementById('portalSignerTitle').value.trim(),
        }),
      });
      showBanner(`Submitted statutory waiver ${res.id} (${res.formCode}) for Controller/CFO review.`);
      await loadSummary();
    } catch (err) {
      showBanner(`Waiver submission blocked: ${err.message}`);
    }
  });
})();
