'use strict';

(function initAuditorPortal() {
  const params = new URLSearchParams(window.location.search);
  const slugInput = document.getElementById('portalSlug');
  const pinInput = document.getElementById('portalPin');
  const errorBox = document.getElementById('portalError');
  const authCard = document.getElementById('portalAuthCard');
  const contentBox = document.getElementById('portalContent');

  if (params.get('slug') && slugInput) {
    slugInput.value = params.get('slug');
  }

  let portalToken = null;

  function clearNode(el) {
    while (el && el.firstChild) el.removeChild(el.firstChild);
  }

  function makeCell(text) {
    const td = document.createElement('td');
    td.textContent = text === null || text === undefined ? '' : String(text);
    return td;
  }

  async function renderPortal() {
    const res = await fetch('/api/portal/view', {
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to load portal view');

    authCard.classList.add('hidden');
    contentBox.classList.remove('hidden');

    const summary = document.getElementById('portalSummary');
    clearNode(summary);
    const h2 = document.createElement('h2');
    h2.textContent = `${data.workspace.organizationName} — ${data.portal.title}`;
    const p = document.createElement('p');
    p.textContent = `Framework: ${data.workspace.complianceFramework} | Gate Decision: ${data.gateSummary.decision} | Blockers: ${data.gateSummary.blockerCount}`;
    summary.appendChild(h2);
    summary.appendChild(p);

    const accBody = document.getElementById('portalAccountsBody');
    clearNode(accBody);
    for (const a of data.accounts || []) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(a.id));
      tr.appendChild(makeCell(a.legalName));
      tr.appendChild(makeCell(a.country));
      tr.appendChild(makeCell(a.screeningStatus));
      tr.appendChild(makeCell(a.lastCertificateId || 'N/A'));
      accBody.appendChild(tr);
    }

    const prdBody = document.getElementById('portalProductsBody');
    clearNode(prdBody);
    for (const prd of data.exportProducts || []) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(prd.name));
      tr.appendChild(makeCell(prd.version));
      tr.appendChild(makeCell(prd.eccn));
      tr.appendChild(makeCell(prd.licenseException));
      tr.appendChild(makeCell(prd.certificateId || 'N/A'));
      prdBody.appendChild(tr);
    }

    const notesList = document.getElementById('portalNotesList');
    clearNode(notesList);
    for (const n of data.notes || []) {
      const item = document.createElement('div');
      item.className = 'status-banner';
      item.textContent = `[${n.createdAt}] ${n.author}: ${n.message}`;
      notesList.appendChild(item);
    }
  }

  document.getElementById('portalLoginBtn').addEventListener('click', async () => {
    try {
      errorBox.classList.add('hidden');
      const res = await fetch('/api/portal/auth', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ slug: slugInput.value.trim(), pin: pinInput.value.trim() }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Authentication failed');
      portalToken = data.token;
      await renderPortal();
    } catch (err) {
      errorBox.textContent = err.message;
      errorBox.classList.remove('hidden');
    }
  });

  document.getElementById('postNoteBtn').addEventListener('click', async () => {
    if (!portalToken) return;
    await fetch('/api/portal/notes', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${portalToken}`,
      },
      body: JSON.stringify({
        author: document.getElementById('noteAuthor').value.trim(),
        message: document.getElementById('noteMessage').value.trim(),
      }),
    });
    document.getElementById('noteMessage').value = '';
    await renderPortal();
  });
})();
