'use strict';

(() => {
  let token = null;
  const qs = (sel) => document.querySelector(sel);

  function el(tag, attrs = {}, children = []) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (k === 'className') node.className = v;
      else if (k === 'textContent') node.textContent = v;
      else if (k === 'onClick') node.addEventListener('click', v);
      else node.setAttribute(k, String(v));
    }
    for (const c of children) {
      if (typeof c === 'string') node.appendChild(document.createTextNode(c));
      else if (c) node.appendChild(c);
    }
    return node;
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function showMsg(msg, isError = false) {
    const box = qs('#portalMsg');
    box.textContent = msg;
    box.className = `status-banner ${isError ? 'badge-danger' : 'badge-ok'}`;
  }

  function fmtUsd(cents) {
    return `$${(Number(cents || 0) / 100).toFixed(2)}`;
  }

  async function loadSummary() {
    const res = await fetch('/api/portal/summary', {
      headers: { Authorization: `Bearer ${token}` },
    });
    const data = await res.json();
    if (!res.ok) {
      showMsg(data.error || 'Session expired', true);
      return;
    }
    qs('#portalWorkspace').classList.remove('hidden');
    qs('#ownerHeading').textContent = `${data.owner.name} — Held by ${data.holderName}`;
    const tbody = qs('#portalItemsBody');
    clear(tbody);
    for (const it of data.items || []) {
      const actions = el('div', { className: 'action-row' });
      if (it.status !== 'REMITTED' && it.status !== 'OWNER_CLAIMED') {
        actions.appendChild(
          el('button', {
            className: 'btn btn-sm',
            textContent: 'Confirm Active (Stop Escheat)',
            onClick: async () => {
              const r = await fetch('/api/portal/reactivate', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
                body: JSON.stringify({ itemId: it.id }),
              });
              const out = await r.json();
              if (!r.ok) return showMsg(out.error || 'Reactivation failed', true);
              showMsg(`Account confirmed active for ${it.externalRef}. Dormancy clock reset.`);
              await loadSummary();
            },
          })
        );
        actions.appendChild(
          el('button', {
            className: 'btn btn-sm btn-secondary',
            textContent: 'Claim Direct Reissue',
            onClick: async () => {
              const r = await fetch('/api/portal/claim', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` },
                body: JSON.stringify({ itemId: it.id, payoutMethod: 'ACH_REISSUE' }),
              });
              const out = await r.json();
              if (!r.ok) return showMsg(out.error || 'Claim failed', true);
              showMsg(`Direct reissue initiated for ${it.externalRef} (${out.claimReference}).`);
              await loadSummary();
            },
          })
        );
      }
      tbody.appendChild(
        el('tr', {}, [
          el('td', { className: 'mono', textContent: it.externalRef }),
          el('td', { textContent: it.description }),
          el('td', { textContent: it.reportingState }),
          el('td', { className: 'num', textContent: fmtUsd(it.amountCents) }),
          el('td', { textContent: it.computedStatus }),
          el('td', {}, [actions]),
        ])
      );
    }
  }

  qs('#portalAuthForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const res = await fetch('/api/portal/auth', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ inviteId: fd.get('inviteId'), pin: fd.get('pin') }),
    });
    const data = await res.json();
    if (!res.ok) {
      showMsg(data.error || 'Authentication failed', true);
      return;
    }
    token = data.token;
    showMsg(`Verified identity for ${data.ownerName}`);
    await loadSummary();
  });
})();
