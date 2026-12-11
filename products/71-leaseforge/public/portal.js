'use strict';

(function () {
  let portalToken = '';
  const $ = (id) => document.getElementById(id);

  function fmtMoney(cents) {
    return `$${(Number(cents || 0) / 100).toLocaleString('en-US', {
      minimumFractionDigits: 2,
      maximumFractionDigits: 2,
    })}`;
  }

  function clearEl(el) {
    while (el && el.firstChild) el.removeChild(el.firstChild);
  }

  function addCell(tr, txt) {
    const td = document.createElement('td');
    td.textContent = txt === null || txt === undefined ? '' : String(txt);
    tr.appendChild(td);
  }

  async function loadWorkpaper() {
    const res = await fetch('/api/portal/workpaper', {
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to load workpaper');

    $('portalLoginCard').classList.add('hidden');
    $('portalContent').classList.remove('hidden');
    $('portalEntityTitle').textContent = `${data.entity.name} — ${data.entity.defaultStandard} Audit Room`;
    $('portalMetaLine').textContent = `Auditor: ${data.auditorFirm} (${data.auditorEmail}) | As-Of: ${data.asOfPeriodYm} | Locked Closes: ${data.lockedCloses.length}`;
    $('portalFootnotePre').textContent = JSON.stringify(data.footnotes, null, 2);

    const tbody = $('portalLeasesBody');
    clearEl(tbody);
    for (const l of data.leases || []) {
      const tr = document.createElement('tr');
      addCell(tr, l.contractCode);
      addCell(tr, l.name);
      addCell(tr, l.standard);
      addCell(tr, l.classification);
      addCell(tr, `${(l.ibrBps / 100).toFixed(2)}%`);
      addCell(tr, fmtMoney(l.initialRouAssetCents));
      addCell(tr, fmtMoney(l.initialLiabilityCents));
      addCell(tr, (l.scheduleSha256 || '').slice(0, 16));
      tbody.appendChild(tr);
    }

    $('portalCommentsPre').textContent = JSON.stringify(data.pbcComments || [], null, 2);
  }

  document.addEventListener('DOMContentLoaded', () => {
    const params = new URLSearchParams(window.location.search);
    if (params.get('code')) {
      $('portalCodeInput').value = params.get('code');
    }

    $('portalAuthForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const res = await fetch('/api/portal/auth', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            inviteCode: $('portalCodeInput').value.trim(),
            pin: $('portalPinInput').value.trim(),
          }),
        });
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || 'Auth failed');
        portalToken = data.token;
        await loadWorkpaper();
      } catch (err) {
        const e = $('portalError');
        e.textContent = err.message;
        e.classList.remove('hidden');
      }
    });

    $('portalCommentForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const res = await fetch('/api/portal/comments', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            Authorization: `Bearer ${portalToken}`,
          },
          body: JSON.stringify({ message: $('portalCommentInput').value.trim() }),
        });
        if (!res.ok) {
          const d = await res.json();
          throw new Error(d.error || 'Comment failed');
        }
        $('portalCommentInput').value = '';
        await loadWorkpaper();
      } catch (err) {
        const e = $('portalError');
        e.textContent = err.message;
        e.classList.remove('hidden');
      }
    });
  });
})();
