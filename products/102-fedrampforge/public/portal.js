'use strict';

(function initFedRampPortal() {
  let portalToken = null;
  const banner = document.getElementById('portalBanner');
  const loginCard = document.getElementById('portalLoginCard');
  const workspace = document.getElementById('portalWorkspace');
  const summaryCard = document.getElementById('portalSummaryCard');
  const poamsBody = document.getElementById('portalPoamsBody');
  const cryptoBody = document.getElementById('portalCryptoBody');
  const rfisBody = document.getElementById('portalRfisBody');

  function showBanner(msg, type) {
    banner.textContent = msg;
    banner.className = `banner ${type || ''}`;
  }

  function clearEl(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function td(text) {
    const cell = document.createElement('td');
    cell.textContent = text === null || text === undefined ? '' : String(text);
    return cell;
  }

  async function loadSummary() {
    const res = await fetch('/api/portal/summary', {
      headers: { 'X-Portal-Token': portalToken },
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);

    clearEl(summaryCard);
    const h2 = document.createElement('h2');
    h2.textContent = `${data.package.name} (${data.package.fedrampId}) — ${data.package.impactLevel}`;
    const p1 = document.createElement('p');
    p1.textContent = `Role: ${data.portalRole} | Org: ${data.recipientOrg} | Agency: ${data.package.sponsoringAgency}`;
    const p2 = document.createElement('p');
    p2.textContent = `Gate: ${data.gate.decision} | 800-53 Readiness: ${data.gate.readinessPct}% | 20x KSI: ${data.gate.ksiPassPct}% | Scan Coverage: ${data.gate.averageScanCoveragePct}%`;
    summaryCard.append(h2, p1, p2);

    clearEl(poamsBody);
    for (const item of data.poams || []) {
      const tr = document.createElement('tr');
      tr.append(td(item.id), td(item.controlId), td(item.title), td(item.severity), td(String(item.statutoryDueDate).slice(0, 10)), td(item.status));
      poamsBody.appendChild(tr);
    }

    clearEl(cryptoBody);
    for (const c of data.cryptoModules || []) {
      const tr = document.createElement('tr');
      tr.append(td(c.moduleName), td(c.cmvpNumber), td(`${c.standard} L${c.securityLevel}`), td(c.compliant ? 'YES' : 'NO'), td(c.status));
      cryptoBody.appendChild(tr);
    }

    clearEl(rfisBody);
    for (const r of data.rfis || []) {
      const tr = document.createElement('tr');
      tr.append(td(r.id), td(r.controlId || '-'), td(r.subject), td(r.status));
      rfisBody.appendChild(tr);
    }
  }

  document.getElementById('portalAuthForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const res = await fetch('/api/portal/auth', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          inviteId: document.getElementById('portalInviteId').value,
          pin: document.getElementById('portalPin').value,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      portalToken = data.token;
      loginCard.classList.add('hidden');
      workspace.classList.remove('hidden');
      showBanner(`Authenticated as ${data.portalRole} (${data.recipientOrg})`, 'ok');
      await loadSummary();
    } catch (err) {
      showBanner(err.message, 'error');
    }
  });

  document.getElementById('portalRfiForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const res = await fetch('/api/portal/rfis', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Portal-Token': portalToken,
        },
        body: JSON.stringify({
          controlId: document.getElementById('rfiControlId').value || null,
          subject: document.getElementById('rfiSubject').value,
          question: document.getElementById('rfiQuestion').value,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      showBanner(`Submitted scoped RFI ${data.id}`, 'ok');
      await loadSummary();
    } catch (err) {
      showBanner(err.message, 'error');
    }
  });
})();
