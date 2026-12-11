'use strict';

(function initCounterpartyPortal() {
  function el(id) { return document.getElementById(id); }
  function esc(val) {
    return String(val ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function setStatus(msg, isErr = false) {
    const box = el('portal-status');
    box.textContent = msg;
    box.classList.remove('is-hidden', 'ok', 'err');
    box.classList.add(isErr ? 'err' : 'ok');
  }

  const params = new URLSearchParams(window.location.search);
  if (params.get('token')) {
    el('portal-token').value = params.get('token');
  }

  async function loadPortalContract() {
    const token = el('portal-token').value.trim();
    const pin = el('portal-pin').value.trim();
    const res = await fetch('/api/portal/view', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token, pin })
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);

    const c = data.contract;
    el('portal-contract-title').textContent = `${c.title} (v${c.currentVersion})`;
    el('portal-contract-meta').innerHTML = `<p>Counterparty: <strong>${esc(c.counterparty)}</strong> | Status: <span class="badge badge-info">${esc(c.status)}</span> | Term: ${esc(c.commercialTerms.termMonths)}m (${esc(c.commercialTerms.paymentTerms)}) | SHA-256: <code>${esc(c.contentSha256.slice(0, 16))}...</code></p>`;
    el('portal-contract-body').textContent = c.bodyText;

    el('portal-clauses').innerHTML = `<table><thead><tr><th>Clause</th><th>Alignment</th></tr></thead><tbody>${
      (c.clauseSummary || []).map((cl) => `<tr><td>${esc(cl.title)} (${esc(cl.clauseType)})</td><td><span class="badge ${cl.status === 'ALIGNED' ? 'badge-allow' : 'badge-warn'}">${esc(cl.status)}</span></td></tr>`).join('')
    }</tbody></table>`;

    el('portal-redlines-list').innerHTML = (c.redlineProposals || []).length === 0
      ? '<p>No redlines submitted yet.</p>'
      : `<table><thead><tr><th>Clause</th><th>Proposed Text</th><th>Status</th></tr></thead><tbody>${
        c.redlineProposals.map((p) => `<tr><td>${esc(p.clauseType)}</td><td>${esc(p.proposedText)}</td><td>${esc(p.status)}</td></tr>`).join('')
      }</tbody></table>`;

    el('portal-content').classList.remove('is-hidden');
  }

  el('portal-auth-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await loadPortalContract();
      setStatus('Agreement unlocked securely.');
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  el('portal-redline-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const fd = new FormData(e.target);
      const payload = Object.fromEntries(fd.entries());
      payload.token = el('portal-token').value.trim();
      payload.pin = el('portal-pin').value.trim();
      const res = await fetch('/api/portal/redlines', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      setStatus(`Redline proposal ${data.proposal.id} submitted.`);
      e.target.reset();
      await loadPortalContract();
    } catch (err) {
      setStatus(err.message, true);
    }
  });
})();
