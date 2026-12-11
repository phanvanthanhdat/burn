'use strict';

(function initPSRForgePortal() {
  let portalToken = '';
  const $ = (id) => document.getElementById(id);

  function showToast(msg) {
    const el = $('toast');
    if (!el) return;
    el.textContent = String(msg);
    el.classList.add('visible');
    window.clearTimeout(el._timer);
    el._timer = window.setTimeout(() => el.classList.remove('visible'), 3600);
  }

  function makeEl(tag, opts = {}, children = []) {
    const el = document.createElement(tag);
    if (opts.className) el.className = opts.className;
    if (opts.text !== undefined) el.textContent = String(opts.text);
    for (const c of children) {
      if (c !== null && c !== undefined) el.appendChild(typeof c === 'string' ? document.createTextNode(c) : c);
    }
    return el;
  }

  async function loadWorkspace() {
    if (!portalToken) return;
    try {
      const res = await fetch('/api/portal/workspace', {
        headers: { Authorization: `Bearer ${portalToken}` },
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);

      $('portal-session-badge').textContent = `${data.session.externalRole} · ${data.psp.legalName}`;
      $('portal-role-heading').textContent = `${data.psp.legalName} (${data.psp.memberState} · ${data.psp.bic})`;
      $('portal-workspace-section').classList.remove('hidden');
      $('btn-portal-refresh').classList.remove('hidden');
      $('btn-portal-logout').classList.remove('hidden');

      const kpiGrid = $('portal-psp-kpis');
      kpiGrid.replaceChildren();
      const kpis = [
        { label: 'Gate Decision', value: data.gate.decision },
        { label: 'Art. 5b Fee Parity', value: data.psp.feeEvaluation.feeParityCompliant ? 'COMPLIANT' : 'BREACH' },
        { label: 'VoP Checks', value: data.vopChecks.length },
        { label: 'SCT Inst Transfers', value: data.transfers.length },
        { label: 'Art. 5d Sweeps', value: data.sanctionsSweeps.length },
      ];
      for (const item of kpis) {
        kpiGrid.appendChild(
          makeEl('div', { className: 'kpi-card' }, [
            makeEl('div', { className: 'kpi-label', text: item.label }),
            makeEl('div', { className: 'kpi-value', text: item.value }),
          ])
        );
      }

      $('portal-gate-blockers').textContent =
        data.gate.blockers.length > 0 ? `Active Blockers: ${data.gate.blockers.join('; ')}` : 'No active compliance blockers.';

      const vopBody = $('portal-vop-tbody');
      vopBody.replaceChildren();
      for (const v of data.vopChecks) {
        vopBody.appendChild(
          makeEl('tr', {}, [
            makeEl('td', { text: v.id }),
            makeEl('td', { text: v.iban }),
            makeEl('td', { text: v.outcome }),
            makeEl('td', { text: `${v.similarityBps ?? '-'} bps` }),
            makeEl('td', { text: `${v.responseTimeMs} ms` }),
          ])
        );
      }

      const txBody = $('portal-transfers-tbody');
      txBody.replaceChildren();
      for (const t of data.transfers) {
        txBody.appendChild(
          makeEl('tr', {}, [
            makeEl('td', { text: t.id }),
            makeEl('td', { text: t.amountEurCents }),
            makeEl('td', { text: `${t.elapsedMs} ms` }),
            makeEl('td', { text: t.status }),
          ])
        );
      }

      $('portal-workspace-json').textContent = JSON.stringify(data, null, 2);
    } catch (err) {
      showToast(err.message);
    }
  }

  $('portal-auth-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const res = await fetch('/api/portal/auth', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          inviteId: $('portal-invite-id').value.trim(),
          pin: $('portal-pin').value,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      portalToken = data.token;
      showToast('Portal session authenticated (PSXP1)');
      await loadWorkspace();
    } catch (err) {
      showToast(err.message);
    }
  });

  $('btn-portal-refresh').addEventListener('click', loadWorkspace);

  $('btn-portal-logout').addEventListener('click', () => {
    portalToken = '';
    $('portal-session-badge').textContent = 'Unauthenticated';
    $('portal-workspace-section').classList.add('hidden');
    $('btn-portal-refresh').classList.add('hidden');
    $('btn-portal-logout').classList.add('hidden');
    showToast('Local portal session cleared');
  });
})();
