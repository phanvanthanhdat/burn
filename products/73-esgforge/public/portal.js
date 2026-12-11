(function () {
  'use strict';

  let portalToken = '';

  function el(tag, text, className) {
    const node = document.createElement(tag);
    if (text !== undefined && text !== null) node.textContent = String(text);
    if (className) node.className = className;
    return node;
  }

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function showMsg(msg, isErr = false) {
    const b = document.getElementById('portal-banner');
    b.textContent = msg;
    b.className = isErr ? 'status-banner error' : 'status-banner';
  }

  async function loadDossier() {
    const res = await fetch('/api/portal/dossier', {
      headers: { Authorization: `Bearer ${portalToken}` },
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Failed to load dossier');

    document.getElementById('portal-login-panel').classList.add('hidden');
    document.getElementById('portal-dossier-panel').classList.remove('hidden');
    document.getElementById('portal-status').textContent = `${data.buyerCompany} — Verified Session`;

    const kpis = document.getElementById('portal-kpis');
    clearNode(kpis);
    const makeKpi = (l, v, s) => {
      const c = el('div', null, 'kpi-card');
      c.appendChild(el('div', l, 'kpi-label'));
      c.appendChild(el('div', v, 'kpi-value'));
      c.appendChild(el('div', s, 'kpi-sub'));
      return c;
    };

    const g = data.ghgSummary;
    kpis.appendChild(makeKpi('Total Market-Based', `${g.totalMarketTonnes} tCO2e`, `Location-Based: ${g.totalLocationTonnes} tCO2e`));
    kpis.appendChild(makeKpi('Scope 1 / 2(Mkt) / 3', `${g.scope1Tonnes} / ${g.scope2MarketTonnes} / ${g.scope3Tonnes} t`, `Intensity: ${g.tonnesPerMillionUsdArr} t/$1M ARR`));
    kpis.appendChild(makeKpi('Renewable Energy (RECs)', `${(g.recCoverageBps / 100).toFixed(1)}%`, `Weighted PCAF DQS: ${g.weightedDqs}`));
    kpis.appendChild(makeKpi('CSRD/ISSB Readiness', `${(data.readinessScoreBps / 100).toFixed(1)}%`, `SBTi: ${data.sbtiTrajectory.status}`));

    const rfpBody = document.getElementById('portal-rfp-body');
    clearNode(rfpBody);
    for (const q of data.rfpAnswers || []) {
      const tr = el('tr');
      tr.appendChild(el('td', q.framework));
      tr.appendChild(el('td', q.question));
      tr.appendChild(el('td', q.answer));
      rfpBody.appendChild(tr);
    }

    document.getElementById('cert-esgg1').textContent = data.certificates.inventoryAssuranceCert || 'Pending period assurance lock';
    document.getElementById('cert-esgc1').textContent = data.certificates.csrdDisclosureCert || 'Pending CSRD disclosure certification';

    const qBody = document.getElementById('portal-questions-body');
    clearNode(qBody);
    for (const bq of data.buyerQuestions || []) {
      const tr = el('tr');
      tr.appendChild(el('td', bq.createdAt));
      tr.appendChild(el('td', bq.question));
      tr.appendChild(el('td', bq.status));
      qBody.appendChild(tr);
    }
  }

  document.getElementById('portal-auth-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const res = await fetch('/api/portal/auth', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          inviteId: document.getElementById('p-invite-id').value.trim(),
          pin: document.getElementById('p-pin').value.trim(),
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Authentication failed');
      portalToken = data.token;
      showMsg('Authenticated via salted-scrypt PIN. Zero-leakage dossier unlocked.');
      await loadDossier();
    } catch (err) {
      showMsg(err.message, true);
    }
  });

  document.getElementById('portal-question-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const res = await fetch('/api/portal/questions', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${portalToken}`,
        },
        body: JSON.stringify({
          question: document.getElementById('p-question').value.trim(),
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Failed to submit question');
      document.getElementById('p-question').value = '';
      showMsg(`Submitted follow-up question ${data.id}`);
      await loadDossier();
    } catch (err) {
      showMsg(err.message, true);
    }
  });
})();
