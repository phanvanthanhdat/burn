'use strict';

(function initHipaaPortal() {
  let portalToken = '';
  const banner = document.getElementById('portalBanner');
  const loginCard = document.getElementById('portalLoginCard');
  const workspace = document.getElementById('portalWorkspace');

  function showMsg(msg, type = 'ok') {
    banner.textContent = msg;
    banner.className = `banner ${type}`;
  }

  function el(tag, text) {
    const n = document.createElement(tag);
    n.textContent = text === undefined || text === null ? '' : String(text);
    return n;
  }

  async function portalApi(method, url, body = undefined) {
    const headers = {};
    if (portalToken) headers.Authorization = `Bearer ${portalToken}`;
    let payload;
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      payload = JSON.stringify(body);
    }
    const res = await fetch(url, { method, headers, body: payload });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  async function loadSummary() {
    const data = await portalApi('GET', '/api/portal/summary');
    const summaryCard = document.getElementById('portalSummaryCard');
    summaryCard.replaceChildren();
    summaryCard.append(
      el('h2', `${data.entity.name} (${data.entity.entityType})`),
      el(
        'p',
        `Assessor: ${data.assessor.assessorName} (${data.assessor.assessorRole}) · EIN: ${data.entity.ein} · NPI: ${data.entity.npi || 'N/A'}`
      ),
      el(
        'p',
        `HIPAA Gate: ${data.gate.decision} · 45 CFR §164 Readiness: ${data.gate.readinessPct}% · 2025 NPRM: ${data.gate.nprmReadinessPct}%`
      )
    );

    const risksBody = document.getElementById('portalRisksBody');
    risksBody.replaceChildren();
    for (const r of data.risks || []) {
      const tr = document.createElement('tr');
      tr.append(el('td', r.id), el('td', r.controlId), el('td', r.assetName), el('td', r.title), el('td', r.severity), el('td', r.status));
      risksBody.appendChild(tr);
    }

    const baasBody = document.getElementById('portalBaasBody');
    baasBody.replaceChildren();
    for (const b of data.baas || []) {
      const tr = document.createElement('tr');
      tr.append(el('td', b.counterpartyName), el('td', b.relationshipRole), el('td', `${b.breachNoticeHours}h`), el('td', b.clausesCompliant ? 'COMPLIANT' : 'GAP'), el('td', b.status));
      baasBody.appendChild(tr);
    }

    const brBody = document.getElementById('portalBreachesBody');
    brBody.replaceChildren();
    for (const b of data.breaches || []) {
      const tr = document.createElement('tr');
      tr.append(el('td', b.id), el('td', b.incidentTitle), el('td', b.individualsAffected), el('td', b.determination), el('td', b.status));
      brBody.appendChild(tr);
    }

    const rfiBody = document.getElementById('portalRfisBody');
    rfiBody.replaceChildren();
    for (const r of data.rfis || []) {
      const tr = document.createElement('tr');
      tr.append(el('td', r.id), el('td', r.cfrCitation), el('td', r.subject), el('td', r.status));
      rfiBody.appendChild(tr);
    }
  }

  document.getElementById('portalAuthForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const res = await portalApi('POST', '/api/portal/auth', {
        inviteId: document.getElementById('portalInviteId').value,
        pin: document.getElementById('portalPin').value,
      });
      portalToken = res.token;
      loginCard.classList.add('hidden');
      workspace.classList.remove('hidden');
      showMsg(`Authenticated scoped HIPAA portal session for ${res.invite.assessorName}`);
      await loadSummary();
    } catch (err) {
      showMsg(err.message, 'error');
    }
  });

  document.getElementById('portalRfiForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await portalApi('POST', '/api/portal/rfis', {
        cfrCitation: document.getElementById('rfiCitation').value || '164.308(a)(1)(ii)(A)',
        subject: document.getElementById('rfiSubject').value,
        question: document.getElementById('rfiQuestion').value,
      });
      showMsg('Scoped RFI submitted');
      await loadSummary();
    } catch (err) {
      showMsg(err.message, 'error');
    }
  });
})();
