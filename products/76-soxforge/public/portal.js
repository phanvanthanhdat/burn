'use strict';

(function () {
  let portalToken = null;

  function $(id) {
    return document.getElementById(id);
  }

  function showToast(msg, isError = false) {
    const el = $('toast');
    el.textContent = msg;
    el.className = isError ? 'toast visible error' : 'toast visible';
    setTimeout(() => {
      el.className = 'toast';
    }, 3600);
  }

  function clearEl(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function cell(text, cls = '') {
    const td = document.createElement('td');
    td.textContent = text === null || text === undefined ? '' : String(text);
    if (cls) td.className = cls;
    return td;
  }

  async function loadSnapshot() {
    const res = await fetch('/api/portal/snapshot', {
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);

    $('portalFirmBadge').textContent = `${data.auditorContext.firmName} (${data.auditorContext.period})`;
    $('portalLoginCard').classList.add('hidden');
    $('portalContent').classList.remove('hidden');

    const kpis = [
      { label: 'ICFR Readiness', value: `${data.summary.icfrReadinessScore}/100` },
      { label: 'ICFR Opinion', value: data.summary.deficiencies.icfrOpinion },
      { label: 'Scoped Controls', value: String(data.controls.length) },
      { label: 'Open MWs', value: String(data.summary.deficiencies.totalEffectiveMaterialWeaknesses) },
    ];
    const grid = $('portalKpis');
    clearEl(grid);
    for (const k of kpis) {
      const card = document.createElement('div');
      card.className = 'kpi-card';
      const l = document.createElement('div');
      l.className = 'kpi-label';
      l.textContent = k.label;
      const v = document.createElement('div');
      v.className = 'kpi-value';
      v.textContent = k.value;
      card.append(l, v);
      grid.appendChild(card);
    }

    const ctlBody = $('portalControlsBody');
    clearEl(ctlBody);
    for (const c of data.controls) {
      const tr = document.createElement('tr');
      tr.append(cell(c.id, 'mono'), cell(c.title), cell(c.controlType), cell(c.frequency), cell(c.riskRating));
      ctlBody.appendChild(tr);
    }

    $('portalCertsBox').textContent = JSON.stringify(
      {
        walkthroughCerts: data.walkthroughCerts.slice(0, 5),
        testCerts: data.testCerts.slice(0, 5),
        subCerts: data.subCerts,
      },
      null,
      2
    );

    const pbcBody = $('portalPbcBody');
    clearEl(pbcBody);
    for (const p of data.pbcRequests) {
      const tr = document.createElement('tr');
      tr.append(cell(p.id, 'mono'), cell(p.subject), cell(p.status), cell(p.response || 'Awaiting management response'));
      pbcBody.appendChild(tr);
    }
  }

  $('portalLoginForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const res = await fetch('/api/portal/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          inviteId: $('portalInviteId').value,
          pin: $('portalPin').value,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      portalToken = data.token;
      await loadSnapshot();
      showToast('Authenticated to Big-4 Auditor Room');
    } catch (err) {
      showToast(err.message, true);
    }
  });

  $('portalPbcForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const res = await fetch('/api/portal/pbc', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${portalToken}`,
        },
        body: JSON.stringify({
          controlId: $('pbcControlId').value,
          subject: $('pbcSubject').value,
          question: $('pbcQuestion').value,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      showToast(`PBC Request ${data.id} submitted`);
      await loadSnapshot();
    } catch (err) {
      showToast(err.message, true);
    }
  });
})();
