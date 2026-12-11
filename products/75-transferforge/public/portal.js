(function () {
  'use strict';

  let portalToken = '';

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function addRow(tbody, cells) {
    const tr = document.createElement('tr');
    for (const c of cells) {
      const td = document.createElement('td');
      td.textContent = String(c === undefined || c === null ? '' : c);
      tr.appendChild(td);
    }
    tbody.appendChild(tr);
  }

  function showBanner(msg, isError) {
    const b = document.getElementById('portal-banner');
    b.textContent = msg;
    b.className = isError ? 'status-banner error' : 'status-banner';
  }

  function fmtUsd(cents) {
    return `$${(Number(cents || 0) / 100).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
  }

  function fmtBps(bps) {
    return `${(Number(bps || 0) / 100).toFixed(2)}%`;
  }

  async function loadDossier() {
    const res = await fetch('/api/portal/dossier', {
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }

    document.getElementById('portal-login-panel').classList.add('hidden');
    document.getElementById('portal-workspace').classList.remove('hidden');

    document.getElementById('portal-scope-meta').textContent =
      `Auditor: ${data.portalScope.auditorName} (${data.portalScope.auditorFirm}) | Period: ${data.portalScope.period} | Entities: ${data.portalScope.entityIds.join(', ')} | Local File: ${data.localFileStatus.status}`;

    const bmBody = document.getElementById('portal-benchmarks-body');
    clear(bmBody);
    for (const b of data.benchmarks || []) {
      addRow(bmBody, [b.title, b.method, `${fmtBps(b.q1Bps)} / ${fmtBps(b.medianBps)} / ${fmtBps(b.q3Bps)}`, b.status]);
    }

    const jeBody = document.getElementById('portal-jes-body');
    clear(jeBody);
    for (const je of (data.elimination && data.elimination.journalEntries) || []) {
      addRow(jeBody, [je.jeId, je.category, je.debitAccount, je.creditAccount, fmtUsd(je.debitUsdCents), fmtUsd(je.creditUsdCents)]);
    }

    const idrBody = document.getElementById('portal-idr-body');
    clear(idrBody);
    for (const q of data.idrRequests || []) {
      addRow(idrBody, [q.id, q.subject, q.question, q.status, q.response || 'Pending']);
    }
  }

  document.addEventListener('DOMContentLoaded', () => {
    document.getElementById('form-portal-auth').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const res = await fetch('/api/portal/auth', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            inviteId: document.getElementById('portal-invite-id').value.trim(),
            pin: document.getElementById('portal-pin').value.trim(),
          }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
        portalToken = data.token;
        showBanner('Scoped OECD Local File unlocked', false);
        await loadDossier();
      } catch (err) {
        showBanner(err.message, true);
      }
    });

    document.getElementById('form-portal-idr').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const res = await fetch('/api/portal/idr', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${portalToken}`,
          },
          body: JSON.stringify({
            subject: document.getElementById('idr-subject').value.trim(),
            question: document.getElementById('idr-question').value.trim(),
          }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
        document.getElementById('idr-subject').value = '';
        document.getElementById('idr-question').value = '';
        showBanner(`IDR ${data.id} submitted to Tax Operations`, false);
        await loadDossier();
      } catch (err) {
        showBanner(err.message, true);
      }
    });
  });
})();
