'use strict';

(function () {
  let portalToken = '';

  function setStatus(msg, isErr = false) {
    const box = document.getElementById('portalStatus');
    box.textContent = msg;
    box.className = isErr ? 'status-banner badge-danger' : 'status-banner badge-ok';
  }

  function el(tag, attrs = {}, children = []) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (k === 'className') node.className = v;
      else if (k === 'textContent') node.textContent = v;
      else node.setAttribute(k, String(v));
    }
    for (const c of children) {
      if (c !== null && c !== undefined) {
        node.appendChild(typeof c === 'string' ? document.createTextNode(c) : c);
      }
    }
    return node;
  }

  async function loadSummary() {
    const res = await fetch('/api/portal/summary', {
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.message || data.error);

    document.getElementById('supplierTitle').textContent = `${data.supplierName} (${data.jurisdictionCode}) — Assigned SKU BOMs`;
    const wrap = document.getElementById('portalBomsWrap');
    wrap.textContent = '';

    const tbody = el(
      'tbody',
      {},
      (data.boms || []).map((b) =>
        el('tr', {}, [
          el('td', { textContent: b.id }),
          el('td', { textContent: b.skuCode }),
          el('td', { textContent: b.productName }),
          el('td', { textContent: `${b.totalWeightGrams} g` }),
          el('td', { textContent: b.recyclabilityGrade }),
          el('td', { textContent: b.status }),
          el('td', { textContent: String((b.supplierAttestations || []).length) }),
        ])
      )
    );
    const thead = el('thead', {}, [
      el('tr', {}, ['BOM ID', 'SKU', 'Product', 'Weight', 'Grade', 'Status', 'Attestations'].map((h) => el('th', { textContent: h }))),
    ]);
    wrap.appendChild(el('table', {}, [thead, tbody]));

    if (data.boms && data.boms.length > 0) {
      document.getElementById('attestBomId').value = data.boms[0].id;
    }
  }

  document.addEventListener('DOMContentLoaded', () => {
    document.getElementById('portalLoginForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      try {
        const res = await fetch('/api/portal/auth', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ inviteId: fd.get('inviteId'), pin: fd.get('pin') }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.message || data.error);
        portalToken = data.token;
        document.getElementById('portalLoginCard').classList.add('hidden');
        document.getElementById('portalWorkspace').classList.remove('hidden');
        setStatus(`Authenticated as ${data.supplier.name} (EPRP1 token active).`);
        await loadSummary();
      } catch (err) {
        setStatus(err.message, true);
      }
    });

    document.getElementById('portalAttestForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      try {
        const res = await fetch('/api/portal/attest', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${portalToken}`,
          },
          body: JSON.stringify(Object.fromEntries(fd.entries())),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.message || data.error);
        setStatus(`Submitted supplier attestation ${data.attestation.id}.`);
        await loadSummary();
      } catch (err) {
        setStatus(err.message, true);
      }
    });
  });
})();
