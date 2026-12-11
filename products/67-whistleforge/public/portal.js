'use strict';

(function () {
  let verifiedToken = '';
  let verifiedPin = '';

  function el(id) {
    return document.getElementById(id);
  }

  function clearEl(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function tdText(text, cls) {
    const td = document.createElement('td');
    td.textContent = text === null || text === undefined ? '' : String(text);
    if (cls) td.className = cls;
    return td;
  }

  const params = new URLSearchParams(window.location.search);
  const urlToken = params.get('token');
  if (urlToken) {
    el('portalTokenInput').value = urlToken;
  }

  el('portalAuthForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    el('portalError').classList.add('hidden');
    const token = el('portalTokenInput').value.trim();
    const pin = el('portalPinInput').value.trim();
    try {
      const resp = await fetch('/api/portal/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token, pin }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || 'Portal verification failed');
      verifiedToken = token;
      verifiedPin = pin;
      renderSnapshot(data.snapshot);
    } catch (err) {
      el('portalError').textContent = err.message;
      el('portalError').classList.remove('hidden');
    }
  });

  function renderSnapshot(snap) {
    el('portalAuthCard').classList.add('hidden');
    el('portalContent').classList.remove('hidden');
    el('portalGuaranteeBanner').textContent = `${snap.workspaceName} — ${snap.portalLabel} | ${snap.zeroKnowledgeGuarantee}`;

    const grid = el('portalKpis');
    clearEl(grid);
    const items = [
      { label: 'Compliance Gate', value: snap.complianceGate.decision },
      { label: 'Total Cases', value: String(snap.summary.totalCases) },
      { label: 'Board/SOX Escalated', value: String(snap.summary.boardEscalatedCases) },
      { label: 'COI Recusals', value: String(snap.summary.totalRecusalsEnforced) },
      { label: 'Open Retaliation', value: String(snap.summary.openRetaliationAlerts) },
      { label: 'Audit Chain', value: snap.auditChain.valid ? 'VALID' : 'BROKEN' },
    ];
    for (const item of items) {
      const card = document.createElement('div');
      card.className = 'card';
      const l = document.createElement('div');
      l.className = 'kpi-label';
      l.textContent = item.label;
      const v = document.createElement('div');
      v.className = 'kpi-value';
      v.textContent = item.value;
      card.appendChild(l);
      card.appendChild(v);
      grid.appendChild(card);
    }

    const cBody = el('portalCasesBody');
    clearEl(cBody);
    for (const c of snap.cases || []) {
      const tr = document.createElement('tr');
      tr.appendChild(tdText(c.caseCode, 'mono'));
      tr.appendChild(tdText(c.jurisdiction));
      tr.appendChild(tdText(c.category));
      tr.appendChild(tdText(c.severity));
      tr.appendChild(tdText(c.status));
      tr.appendChild(tdText(c.sla.ackStatus));
      tr.appendChild(tdText(c.sla.feedbackStatus));
      tr.appendChild(tdText(String(c.recusalCount)));
      tr.appendChild(tdText(c.outcome || 'Open'));
      cBody.appendChild(tr);
    }

    const certBody = el('portalCertsBody');
    clearEl(certBody);
    for (const cert of snap.certificates || []) {
      const tr = document.createElement('tr');
      tr.appendChild(tdText(cert.certId, 'mono'));
      tr.appendChild(tdText(cert.version));
      tr.appendChild(tdText(cert.kid, 'mono'));
      tr.appendChild(tdText(cert.issuedAt));
      tr.appendChild(tdText(cert.payloadSha256.slice(0, 22) + '...', 'mono'));
      certBody.appendChild(tr);
    }
  }

  el('openPortalReportBtn').addEventListener('click', () => {
    if (!verifiedToken || !verifiedPin) return;
    const url = `/api/portal/report.html?token=${encodeURIComponent(verifiedToken)}&pin=${encodeURIComponent(verifiedPin)}`;
    window.open(url, '_blank', 'noopener');
  });
})();
