'use strict';

(() => {
  let portalToken = '';
  let currentSystemId = '';

  const loginForm = document.getElementById('portalAuthForm');
  const authStatus = document.getElementById('portalAuthStatus');
  const portalRoom = document.getElementById('portalRoom');
  const summaryEl = document.getElementById('portalSystemSummary');
  const protocolsBody = document.getElementById('portalProtocolsBody');
  const obsForm = document.getElementById('portalObsForm');
  const obsList = document.getElementById('portalObsList');

  function el(tag, text, className) {
    const node = document.createElement(tag);
    if (text !== undefined && text !== null) node.textContent = String(text);
    if (className) node.className = className;
    return node;
  }

  async function loadPortalView() {
    const res = await fetch(`/api/portal/view?systemId=${encodeURIComponent(currentSystemId)}`, {
      headers: { 'X-Portal-Token': portalToken },
    });
    const data = await res.json();
    if (!res.ok) {
      authStatus.textContent = data.error || 'Failed to load portal view';
      return;
    }

    portalRoom.style.display = 'block';
    const box = document.createDocumentFragment();
    box.appendChild(el('h2', `${data.system.name} (v${data.system.version})`));
    box.appendChild(
      el(
        'p',
        `Inspector: ${data.inspectorOrg} (${data.inspectorRole}) | Domain: ${data.system.classification.gxpDomain} | GAMP 5: ${data.system.classification.gampCategory} | CSA Rigor: ${data.system.classification.csaAssuranceRigor}`
      )
    );
    const badge = el(
      'span',
      `VSR Release Gate: ${data.gate.decision} | ALCOA+: ${data.gate.alcoaScorePct}%`,
      `badge ${data.gate.decision === 'PASS' ? 'pass' : 'blocked'}`
    );
    box.appendChild(badge);
    box.appendChild(el('p', `Dossier SHA-256: ${data.dossierSummary.dossierSha256}`));
    summaryEl.replaceChildren(box);

    const rows = document.createDocumentFragment();
    for (const p of data.dossierSummary.protocols || []) {
      const tr = document.createElement('tr');
      tr.appendChild(el('td', p.protocolNumber));
      tr.appendChild(el('td', p.phase));
      tr.appendChild(el('td', `${p.passRatePct}%`));
      tr.appendChild(el('td', p.qaApproved ? 'QA APPROVED' : 'PENDING'));
      tr.appendChild(el('td', p.certificatePresent ? 'GXPR1 Signed' : 'None'));
      rows.appendChild(tr);
    }
    protocolsBody.replaceChildren(rows);

    const obsFrag = document.createDocumentFragment();
    for (const o of data.observations || []) {
      const card = el('div', `[${o.citationRef}] ${o.subject} — ${o.detail} (${o.status})`, 'card');
      obsFrag.appendChild(card);
    }
    obsList.replaceChildren(obsFrag);
  }

  loginForm.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    authStatus.textContent = 'Authenticating...';
    const inviteId = document.getElementById('inviteIdInput').value.trim();
    const pin = document.getElementById('invitePinInput').value.trim();
    const res = await fetch('/api/portal/auth', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ inviteId, pin }),
    });
    const data = await res.json();
    if (!res.ok) {
      authStatus.textContent = data.error || 'Authentication failed';
      return;
    }
    portalToken = data.token;
    currentSystemId = data.systemId;
    authStatus.textContent = `Authenticated for ${data.systemId} (${data.inspectorRole})`;
    await loadPortalView();
  });

  obsForm.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const citationRef = document.getElementById('obsCitation').value.trim();
    const subject = document.getElementById('obsSubject').value.trim();
    const detail = document.getElementById('obsDetail').value.trim();
    const res = await fetch('/api/portal/observations', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Portal-Token': portalToken,
      },
      body: JSON.stringify({ systemId: currentSystemId, citationRef, subject, detail }),
    });
    const data = await res.json();
    if (!res.ok) {
      authStatus.textContent = data.error || 'Observation rejected';
      return;
    }
    document.getElementById('obsSubject').value = '';
    document.getElementById('obsDetail').value = '';
    await loadPortalView();
  });
})();
