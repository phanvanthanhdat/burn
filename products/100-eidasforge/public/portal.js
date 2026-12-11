'use strict';

(function initPortal() {
  let portalToken = '';

  const loginCard = document.getElementById('portalLoginCard');
  const workspaceEl = document.getElementById('portalWorkspace');
  const authForm = document.getElementById('portalAuthForm');
  const authErr = document.getElementById('portalAuthError');
  const headerTitle = document.getElementById('portalHeaderTitle');
  const summaryEl = document.getElementById('portalSummary');
  const qtspsBody = document.getElementById('portalQtspsBody');
  const verifsBody = document.getElementById('portalVerifsBody');
  const notesList = document.getElementById('portalNotesList');
  const noteForm = document.getElementById('portalNoteForm');

  function clearEl(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function makeCell(text) {
    const td = document.createElement('td');
    td.textContent = text === null || text === undefined ? '' : String(text);
    return td;
  }

  async function loadWorkspace() {
    const res = await fetch('/api/portal/workspace', {
      headers: { 'X-Portal-Token': portalToken },
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to load workspace');

    loginCard.classList.add('hidden');
    workspaceEl.classList.remove('hidden');

    headerTitle.textContent = `${data.relyingParty.name} (${data.relyingParty.eudiRpId}) — ${data.portalRole}`;
    summaryEl.textContent = JSON.stringify(
      {
        recipient: data.recipientName,
        memberState: data.relyingParty.memberState,
        sector: data.relyingParty.sector,
        purpose: data.relyingParty.purpose,
        requestedAttributes: data.relyingParty.requestedAttributes,
        unlinkabilityMode: data.relyingParty.unlinkabilityMode,
        gateDecision: data.gate.decision,
        blockers: data.gate.blockers,
      },
      null,
      2
    );

    clearEl(qtspsBody);
    for (const q of data.linkedQtsps || []) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(q.name));
      tr.appendChild(makeCell(q.memberState));
      tr.appendChild(makeCell(q.serviceType));
      tr.appendChild(makeCell(q.qualifiedStatus));
      tr.appendChild(makeCell(q.compliant ? 'YES' : 'NO'));
      qtspsBody.appendChild(tr);
    }

    clearEl(verifsBody);
    for (const v of data.verifications || []) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(v.id));
      tr.appendChild(makeCell(v.format));
      tr.appendChild(makeCell(v.valid ? 'PASS' : 'FAIL'));
      tr.appendChild(makeCell(v.loa));
      tr.appendChild(makeCell((v.disclosedClaimNames || []).join(', ')));
      verifsBody.appendChild(tr);
    }

    clearEl(notesList);
    for (const n of data.notes || []) {
      const li = document.createElement('li');
      li.textContent = `[${n.createdAt}] ${n.author} (${n.portalRole}): ${n.message}`;
      notesList.appendChild(li);
    }
  }

  authForm.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    authErr.classList.add('hidden');
    try {
      const inviteId = document.getElementById('inviteIdInput').value.trim();
      const pin = document.getElementById('pinInput').value.trim();
      const res = await fetch('/api/portal/auth', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ inviteId, pin }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Authentication failed');
      portalToken = data.token;
      await loadWorkspace();
    } catch (err) {
      authErr.textContent = err.message;
      authErr.classList.remove('hidden');
    }
  });

  noteForm.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const input = document.getElementById('portalNoteInput');
    const message = input.value.trim();
    if (!message) return;
    const res = await fetch('/api/portal/notes', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Portal-Token': portalToken,
      },
      body: JSON.stringify({ message }),
    });
    if (res.ok) {
      input.value = '';
      await loadWorkspace();
    }
  });
})();
