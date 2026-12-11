'use strict';

(function () {
  const params = new URLSearchParams(window.location.search);
  let portalToken = params.get('token') || '';
  let unlockedPin = '';

  const tokenInput = document.getElementById('portal-token-input');
  const pinInput = document.getElementById('portal-pin-input');
  const bannerEl = document.getElementById('portal-banner');
  const statusPill = document.getElementById('portal-status-pill');
  const pinSection = document.getElementById('pin-gate-section');
  const contentSection = document.getElementById('portal-content-section');

  if (portalToken) {
    tokenInput.value = portalToken;
  }

  function showBanner(msg, isError) {
    bannerEl.textContent = msg;
    bannerEl.className = `banner show ${isError ? 'err' : 'ok'}`;
  }

  function appendCell(tr, text, isCode) {
    const td = document.createElement('td');
    if (isCode) {
      const code = document.createElement('code');
      code.textContent = String(text || '');
      td.appendChild(code);
    } else {
      td.textContent = String(text || '');
    }
    tr.appendChild(td);
  }

  function renderPortal(payload) {
    const portal = payload.portal || {};
    const data = payload.data || {};
    const svc = data.service || {};

    pinSection.classList.add('hidden');
    contentSection.classList.remove('hidden');

    statusPill.textContent = 'UNLOCKED';
    statusPill.className = 'status-pill ok';
    document.getElementById('portal-header-title').textContent = `${data.organizationName || data.workspaceName || 'ChaosForge'} — Auditor Portal`;
    document.getElementById('portal-service-title').textContent = `${svc.name || data.serviceSlug} (${svc.tier || 'N/A'} / ${svc.environment || 'N/A'})`;

    const audit = data.auditIntegrity || {};
    document.getElementById('portal-meta-block').textContent = [
      `Portal Label: ${portal.label || 'Scoped Auditor Evidence Portal'}`,
      `Auditor Email: ${portal.auditorEmail || 'N/A'}`,
      `Scoped Service: ${data.serviceSlug || 'N/A'} (Owner: ${svc.ownerTeam || 'N/A'})`,
      `DORA Entity Tier: ${data.doraTier || 'N/A'}`,
      `RTO / RPO Targets: ${svc.rtoTargetMinutes ?? 'N/A'}m / ${svc.rpoTargetMinutes ?? 'N/A'}m`,
      `SHA-256 Audit Chain: ${audit.valid ? 'INTACT' : 'TAMPERED'} (${audit.totalEntries || 0} entries)`,
      `Ed25519 Certificates in Scope: ${(data.certificates || []).length}`
    ].join('\n');

    const gdBody = document.getElementById('portal-gamedays-tbody');
    gdBody.textContent = '';
    const gdSelect = document.getElementById('obs-gameday-select');
    gdSelect.textContent = '';

    const gameDays = data.gameDays || [];
    if (gameDays.length === 0) {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 7;
      td.textContent = 'No GameDays recorded for this service scope yet.';
      tr.appendChild(td);
      gdBody.appendChild(tr);
    } else {
      for (const gd of gameDays) {
        const tr = document.createElement('tr');
        appendCell(tr, gd.referenceCode || gd.id, true);
        appendCell(tr, gd.title, false);
        appendCell(tr, `${gd.faultType} (${gd.injectedPct}%)`, false);
        appendCell(tr, String(gd.status || '').toUpperCase(), false);
        appendCell(tr, `${gd.mttdSeconds ?? '-'}s / ${gd.mttrSeconds ?? '-'}s`, false);
        appendCell(tr, gd.completionCertId || gd.abortCertId || 'UNSEALED', true);

        const tdBtn = document.createElement('td');
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn secondary sm';
        btn.textContent = 'A4 Report';
        btn.addEventListener('click', () => {
          const url = `/api/v1/portal/report.html?token=${encodeURIComponent(portalToken)}&pin=${encodeURIComponent(unlockedPin)}&gameDayId=${encodeURIComponent(gd.id)}`;
          window.open(url, '_blank', 'noopener');
        });
        tdBtn.appendChild(btn);
        tr.appendChild(tdBtn);
        gdBody.appendChild(tr);

        const opt = document.createElement('option');
        opt.value = gd.id;
        opt.textContent = `${gd.referenceCode} — ${gd.title}`;
        gdSelect.appendChild(opt);
      }
    }

    const govBody = document.getElementById('portal-governance-tbody');
    govBody.textContent = '';
    const rows = [
      ...(data.waivers || []).map((w) => ({
        kind: 'WAIVER',
        id: w.id,
        status: w.status.toUpperCase(),
        details: `${w.justification} (Requested: ${w.requestedByEmail}, Decided: ${w.decidedByEmail || 'pending'})`
      })),
      ...(data.actionItems || []).map((a) => ({
        kind: 'FINDING',
        id: a.id,
        status: `${a.severity.toUpperCase()} / ${a.status.toUpperCase()}`,
        details: `${a.title}${a.remediationNotes ? ` — Fix: ${a.remediationNotes}` : ''}`
      }))
    ];
    if (rows.length === 0) {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 4;
      td.textContent = 'No waivers or findings recorded in this service scope.';
      tr.appendChild(td);
      govBody.appendChild(tr);
    } else {
      for (const r of rows) {
        const tr = document.createElement('tr');
        appendCell(tr, r.kind, false);
        appendCell(tr, r.id, true);
        appendCell(tr, r.status, false);
        appendCell(tr, r.details, false);
        govBody.appendChild(tr);
      }
    }

    const obsList = data.observations || [];
    document.getElementById('portal-observations-list').textContent =
      obsList.length === 0
        ? 'No auditor observations recorded yet.'
        : obsList
            .map((o) => `[${o.createdAt}] (${String(o.severity || 'info').toUpperCase()}) ${o.referenceCode || o.gameDayId}: ${o.note} — ${o.auditorEmail}`)
            .join('\n');
  }

  async function refreshPortalView() {
    const res = await fetch('/api/v1/portal/view', {
      headers: {
        'x-portal-token': portalToken,
        'x-portal-pin': unlockedPin
      }
    });
    const data = await res.json();
    if (!res.ok) {
      showBanner(data.error || 'Unable to refresh portal', true);
      return;
    }
    renderPortal(data);
  }

  document.getElementById('pin-unlock-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    portalToken = tokenInput.value.trim();
    const pin = pinInput.value.trim();
    const res = await fetch('/api/v1/portal/unlock', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token: portalToken, pin })
    });
    const data = await res.json();
    if (!res.ok) {
      statusPill.textContent = 'DENIED';
      statusPill.className = 'status-pill danger';
      showBanner(data.error || 'Portal verification failed', true);
      return;
    }
    unlockedPin = pin;
    showBanner('Auditor portal unlocked. Scoped evidence verified.', false);
    renderPortal(data);
  });

  document.getElementById('portal-observation-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const res = await fetch('/api/v1/portal/observations', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'x-portal-token': portalToken,
        'x-portal-pin': unlockedPin
      },
      body: JSON.stringify({
        gameDayId: document.getElementById('obs-gameday-select').value,
        severity: document.getElementById('obs-severity-select').value,
        note: document.getElementById('obs-note-input').value.trim()
      })
    });
    const data = await res.json();
    if (!res.ok) {
      showBanner(data.error || 'Failed to submit auditor observation', true);
      return;
    }
    document.getElementById('obs-note-input').value = '';
    showBanner(`Auditor observation recorded (${data.observation.id}).`, false);
    await refreshPortalView();
  });

  document.getElementById('open-report-btn').addEventListener('click', () => {
    const url = `/api/v1/portal/report.html?token=${encodeURIComponent(portalToken)}&pin=${encodeURIComponent(unlockedPin)}`;
    window.open(url, '_blank', 'noopener');
  });
})();
