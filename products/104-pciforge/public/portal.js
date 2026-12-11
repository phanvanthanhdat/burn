'use strict';

(function initPciPortal() {
  let portalToken = null;

  function el(tag, attrs = {}, text = null) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (k === 'className') node.className = v;
      else node.setAttribute(k, v);
    }
    if (text !== null && text !== undefined) node.textContent = String(text);
    return node;
  }

  function showToast(msg, isError = false) {
    const box = document.getElementById('portalToast');
    box.textContent = msg;
    box.className = isError ? 'toast error' : 'toast';
  }

  async function loadPortalView() {
    const res = await fetch('/api/portal/view', {
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);

    document.getElementById('portalLoginCard').classList.add('hidden');
    document.getElementById('portalRoomSection').classList.remove('hidden');
    document.getElementById('portalCdeTitle').textContent = `${data.cde.name} (${data.cde.validationInstrument}) — ${data.portalScope.recipientOrg}`;
    document.getElementById('portalSummaryBox').textContent = JSON.stringify(
      {
        scope: data.portalScope,
        cde: data.cde,
        gate: data.gate,
        paymentPages: data.paymentPages,
        scans: data.scans,
        tpsps: data.tpsps,
      },
      null,
      2
    );

    const rows = (data.rfis || []).map((r) => {
      const tr = el('tr');
      tr.append(
        el('td', {}, r.requirementRef),
        el('td', {}, r.question),
        el('td', {}, `${r.submittedByOrg} (${r.submittedByRole})`),
        el('td', {}, r.status)
      );
      return tr;
    });
    document.getElementById('portalRfisBody').replaceChildren(...rows);
  }

  document.getElementById('portalAuthForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      const res = await fetch('/api/portal/auth', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ inviteId: fd.get('inviteId'), pin: fd.get('pin') }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      portalToken = data.token;
      showToast('Scoped QSA / Acquirer session unlocked');
      await loadPortalView();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('portalRfiForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      const res = await fetch('/api/portal/rfis', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${portalToken}`,
        },
        body: JSON.stringify({
          requirementRef: fd.get('requirementRef'),
          question: fd.get('question'),
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      e.target.reset();
      showToast('Scoped RFI submitted to PCI program team');
      await loadPortalView();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('portalLogoutBtn').addEventListener('click', () => {
    portalToken = null;
    document.getElementById('portalRoomSection').classList.add('hidden');
    document.getElementById('portalLoginCard').classList.remove('hidden');
    showToast('Portal locked');
  });
})();
