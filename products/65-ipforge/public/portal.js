'use strict';

(function initPortal() {
  let portalToken = '';
  let currentSlug = '';

  const $ = (id) => document.getElementById(id);
  const params = new URLSearchParams(window.location.search);
  const initialSlug = params.get('slug') || 'ma-series-b-2026';
  $('portalSlugInput').value = initialSlug;

  function setStatus(msg) {
    $('portalStatus').textContent = msg;
  }

  function clearNode(node) {
    while (node && node.firstChild) node.removeChild(node.firstChild);
  }

  function appendCell(tr, text) {
    const td = document.createElement('td');
    td.textContent = text === null || text === undefined ? '' : String(text);
    tr.appendChild(td);
  }

  async function loadSummary() {
    const res = await fetch(`/api/portal/${encodeURIComponent(currentSlug)}/summary`, {
      headers: { 'X-Portal-Token': portalToken }
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);

    $('portalContent').classList.remove('hidden');
    $('portalMeta').textContent = `${data.legalEntityName} — Buyer Room for ${data.buyerFirmName}`;
    $('pEntity').textContent = data.legalEntityName;
    $('pGate').textContent = data.gateSummary.decision;
    $('pCov').textContent = `${(data.chainOfTitle.commitCoverageBps / 100).toFixed(2)}%`;
    $('pPackStatus').textContent = data.pack.status.toUpperCase();

    const rosterBody = $('pRosterBody');
    clearNode(rosterBody);
    for (const c of data.chainOfTitle.anonymizedRoster || []) {
      const tr = document.createElement('tr');
      appendCell(tr, c.contributorCode);
      appendCell(tr, c.contributorType);
      appendCell(tr, c.jurisdictionState);
      appendCell(tr, c.commitCount);
      appendCell(tr, c.chainOfTitleClear ? 'YES' : 'NO');
      appendCell(tr, c.status);
      rosterBody.appendChild(tr);
    }

    const assetsBody = $('pAssetsBody');
    clearNode(assetsBody);
    for (const a of data.ipAssets || []) {
      const tr = document.createElement('tr');
      appendCell(tr, a.assetType);
      appendCell(tr, a.title);
      appendCell(tr, a.jurisdiction);
      appendCell(tr, a.titleMatchesEntity ? 'ALIGNED' : 'MISMATCH');
      appendCell(tr, a.deadlineStatus);
      assetsBody.appendChild(tr);
    }

    const notesList = $('pNotesList');
    clearNode(notesList);
    for (const n of data.buyerNotes || []) {
      const li = document.createElement('li');
      li.textContent = `[${n.category}] ${n.author}: ${n.message}`;
      notesList.appendChild(li);
    }
  }

  $('portalLoginBtn').addEventListener('click', async () => {
    try {
      currentSlug = $('portalSlugInput').value.trim();
      const pin = $('portalPinInput').value.trim();
      const res = await fetch(`/api/portal/${encodeURIComponent(currentSlug)}/auth`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ pin })
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      portalToken = data.token;
      setStatus(`Authenticated as ${data.buyerFirmName}. Zero-leakage view unlocked.`);
      await loadSummary();
    } catch (err) {
      setStatus(`Authentication failed: ${err.message}`);
    }
  });

  $('submitNoteBtn').addEventListener('click', async () => {
    try {
      const res = await fetch(`/api/portal/${encodeURIComponent(currentSlug)}/notes`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Portal-Token': portalToken
        },
        body: JSON.stringify({
          author: $('noteAuthor').value.trim(),
          category: $('noteCategory').value.trim(),
          message: $('noteMessage').value.trim()
        })
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      $('noteMessage').value = '';
      setStatus('Diligence note submitted.');
      await loadSummary();
    } catch (err) {
      setStatus(`Note error: ${err.message}`);
    }
  });
})();
