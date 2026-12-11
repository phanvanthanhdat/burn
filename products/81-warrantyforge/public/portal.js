'use strict';

(function () {
  let portalToken = null;
  const authCard = document.getElementById('portalAuthCard');
  const workspace = document.getElementById('portalWorkspace');
  const toastEl = document.getElementById('portalToast');
  let toastTimer = null;

  function showToast(msg) {
    toastEl.textContent = msg;
    toastEl.classList.add('visible');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toastEl.classList.remove('visible'), 3600);
  }

  function clearEl(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function createEl(tag, cls, text) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function buildTable(tableEl, headers, rows) {
    clearEl(tableEl);
    const thead = document.createElement('thead');
    const trh = document.createElement('tr');
    for (const h of headers) trh.appendChild(createEl('th', '', h));
    thead.appendChild(trh);
    tableEl.appendChild(thead);

    const tbody = document.createElement('tbody');
    if (rows.length === 0) {
      const tr = document.createElement('tr');
      const td = createEl('td', '', 'No items');
      td.colSpan = headers.length;
      tr.appendChild(td);
      tbody.appendChild(tr);
    } else {
      for (const r of rows) {
        const tr = document.createElement('tr');
        for (const c of r) {
          const td = document.createElement('td');
          if (c instanceof Node) td.appendChild(c);
          else td.textContent = String(c ?? '');
          tr.appendChild(td);
        }
        tbody.appendChild(tr);
      }
    }
    tableEl.appendChild(tbody);
  }

  async function portalApi(path, options = {}) {
    const headers = Object.assign(
      portalToken ? { Authorization: `Bearer ${portalToken}` } : {},
      options.body ? { 'Content-Type': 'application/json' } : {}
    );
    const res = await fetch(path, {
      method: options.method || 'GET',
      headers,
      body: options.body ? JSON.stringify(options.body) : undefined,
    });
    const json = await res.json();
    if (!res.ok) throw new Error(json.error || `HTTP ${res.status}`);
    return json;
  }

  async function loadSummary() {
    const data = await portalApi('/api/portal/summary');
    document.getElementById('portalCustomerHeading').textContent = `${data.customer.name} (${data.customer.region})`;

    buildTable(
      document.getElementById('portalSerialsTable'),
      ['Serial #', 'SKU', 'Product', 'Warranty Expiry', 'Extended Expiry', 'Status'],
      data.serials.map((s) => [
        s.serialNumber,
        s.sku,
        s.productName,
        String(s.warrantyExpiryAt || '').slice(0, 10),
        s.extendedExpiryAt ? String(s.extendedExpiryAt).slice(0, 10) : '-',
        createEl('span', 'pill pill-ok', s.status),
      ])
    );

    buildTable(
      document.getElementById('portalClaimsTable'),
      ['RMA #', 'Serial', 'Failure', 'Status', 'Disposition', 'Certificate'],
      data.claims.map((c) => [
        c.rmaNumber,
        c.serialNumber,
        c.failureCode,
        createEl('span', `pill ${c.status === 'CERTIFIED' ? 'pill-ok' : 'pill-warn'}`, c.status),
        c.disposition || 'Pending',
        c.certificateToken ? createEl('span', 'pill pill-info', 'WFCL1 Verified') : '-',
      ])
    );
  }

  document.getElementById('portalAuthForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const auth = await portalApi('/api/portal/auth', {
        method: 'POST',
        body: {
          inviteId: document.getElementById('portalInviteId').value,
          pin: document.getElementById('portalPin').value,
        },
      });
      portalToken = auth.token;
      authCard.classList.add('hidden');
      workspace.classList.remove('hidden');
      showToast(`Signed in as ${auth.customerName}`);
      await loadSummary();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('portalLogoutBtn').addEventListener('click', () => {
    portalToken = null;
    workspace.classList.add('hidden');
    authCard.classList.remove('hidden');
  });

  document.getElementById('portalEntitlementForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const sn = document.getElementById('checkSerialInput').value;
      const ent = await portalApi(`/api/portal/entitlement?serialNumber=${encodeURIComponent(sn)}`);
      const box = document.getElementById('entitlementResult');
      clearEl(box);
      box.appendChild(
        createEl(
          'div',
          'sse-item',
          `${ent.serialNumber}: ${ent.eligible ? 'ELIGIBLE' : 'NOT ELIGIBLE'} | Tier: ${ent.coverageTier} | Coverage: ${(ent.coverageBps / 100).toFixed(0)}% | Days Left: ${ent.daysRemaining}`
        )
      );
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('portalClaimForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const created = await portalApi('/api/portal/claims', {
        method: 'POST',
        body: {
          serialNumber: document.getElementById('pClaimSerial').value,
          failureCode: document.getElementById('pClaimFailure').value,
          invoiceNumber: document.getElementById('pClaimInvoice').value,
          symptomDescription: document.getElementById('pClaimSymptom').value,
        },
      });
      showToast(`Submitted ${created.rmaNumber} (${created.status})`);
      await loadSummary();
    } catch (err) {
      showToast(err.message);
    }
  });
})();
