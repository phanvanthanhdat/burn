'use strict';

(function () {
  const apiKeyInput = document.getElementById('apiKeyInput');
  const toastEl = document.getElementById('toast');
  const sseStatusEl = document.getElementById('sseStatus');
  let sseSource = null;

  function showToast(msg) {
    toastEl.textContent = msg;
    toastEl.style.display = 'block';
    setTimeout(() => {
      toastEl.style.display = 'none';
    }, 5000);
  }

  function esc(str) {
    return String(str == null ? '' : str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  async function api(method, path, body) {
    const res = await fetch(path, {
      method,
      headers: {
        'X-API-Key': apiKeyInput.value.trim(),
        ...(body ? { 'Content-Type': 'application/json' } : {}),
      },
      body: body ? JSON.stringify(body) : undefined,
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  function pill(status) {
    const s = String(status || '').toUpperCase();
    if (s === 'PASS' || s === 'VERIFIED' || s === 'APPROVED' || s === 'TYPE_APPROVED' || s === 'CLOSED' || s === 'MITIGATED') {
      return `<span class="pill pill-pass">${esc(s)}</span>`;
    }
    if (s === 'FROZEN' || s === 'IN_PROGRESS' || s === 'PENDING_SURVEY' || s === 'PENDING_APPROVAL') {
      return `<span class="pill pill-frozen">${esc(s)}</span>`;
    }
    return `<span class="pill pill-blocked">${esc(s)}</span>`;
  }

  function connectSse() {
    if (sseSource) sseSource.close();
    const key = encodeURIComponent(apiKeyInput.value.trim());
    sseSource = new EventSource(`/api/events?apiKey=${key}`);
    sseSource.addEventListener('connected', () => {
      sseStatusEl.textContent = 'SSE: Live';
      sseStatusEl.className = 'pill pill-pass';
    });
    sseSource.onerror = () => {
      sseStatusEl.textContent = 'SSE: Reconnecting';
      sseStatusEl.className = 'pill pill-frozen';
    };
  }

  async function refreshAll() {
    try {
      const [overview, controls, cbs, trials, remotes, incidents, vault, audit] = await Promise.all([
        api('GET', '/api/overview'),
        api('GET', '/api/controls'),
        api('GET', '/api/cbs'),
        api('GET', '/api/trials'),
        api('GET', '/api/remotes'),
        api('GET', '/api/incidents'),
        api('GET', '/api/vault'),
        api('GET', '/api/audit'),
      ]);

      document.getElementById('kpiGrid').innerHTML = [
        ['Vessels in Scope', overview.totalVessels],
        ['Sailing Gate PASS', overview.vesselsPassed],
        ['Blocked / Frozen', `${overview.vesselsBlocked} / ${overview.vesselsFrozen}`],
        ['UR E27 CBS Registered', overview.totalCbsSystems],
        ['Open 24h Incidents', overview.openIncidents],
        ['Off-Hire + USCG Exposure', overview.totalExposureFormatted],
      ]
        .map(
          ([label, val]) =>
            `<div class="card"><div class="kpi-label">${esc(label)}</div><div class="kpi-value">${esc(val)}</div></div>`
        )
        .join('');

      document.getElementById('fleetGatesBody').innerHTML = (overview.fleetGates || [])
        .map(
          (g) => `<tr>
            <td><strong>${esc(g.vesselName)}</strong><div class="mono" style="color:#8ea9c9">${esc(g.vesselId)}</div></td>
            <td class="mono">${esc(g.imoNumber)}<br/>${esc(g.mmsi)}</td>
            <td>${esc(g.classSociety)} / ${esc(g.flagState)}</td>
            <td><span class="pill pill-info">${esc(g.complianceTier)}</span></td>
            <td>${pill(g.decision)}</td>
            <td>${g.controlsVerified}/${g.controlsTotal} (${g.controlScorePct}%)</td>
            <td class="mono">${esc(g.exposure.totalExposureFormatted)}</td>
            <td><button class="secondary" onclick="window.downloadSurveyPack('${esc(g.vesselId)}')">JSON Pack</button></td>
          </tr>`
        )
        .join('');

      document.getElementById('controlsBody').innerHTML = (controls.controls || [])
        .map(
          (c) => `<tr>
            <td class="mono">${esc(c.vesselId)}</td>
            <td class="mono">${esc(c.code)}</td>
            <td>${esc(c.func)}</td>
            <td>${esc(c.title)}</td>
            <td>${pill(c.status)}</td>
          </tr>`
        )
        .join('');

      document.getElementById('cbsBody').innerHTML = (cbs.cbsSystems || [])
        .map(
          (s) => `<tr>
            <td><strong>${esc(s.name)}</strong><div class="mono" style="color:#8ea9c9">${esc(s.systemCategory)}</div></td>
            <td class="mono">${esc(s.vesselId)}</td>
            <td>${esc(s.oemVendor)}</td>
            <td>${s.untrustedNetworkConnected ? 'YES (41 caps)' : 'NO (31 caps)'}</td>
            <td class="mono">${s.evaluation.implementedCapabilities}/${s.evaluation.requiredCapabilities} (${s.evaluation.coveragePct}%)</td>
            <td>${s.usbHardened ? 'Hardened' : 'Open USB'}</td>
            <td>${pill(s.e27ApprovalStatus)}</td>
          </tr>`
        )
        .join('');

      document.getElementById('trialsBody').innerHTML = (trials.seaTrials || [])
        .map(
          (t) => `<tr>
            <td><span class="pill pill-info">${esc(t.stage)}</span></td>
            <td>${esc(t.title)}</td>
            <td class="mono">${t.criticalFindingsCount}</td>
            <td>${t.manualFallbackVerified ? 'Verified' : 'Pending'}</td>
            <td>${t.goldenBackupRestored ? 'Verified' : 'Pending'}</td>
            <td>${pill(t.status)}</td>
          </tr>`
        )
        .join('');

      document.getElementById('remotesBody').innerHTML = (remotes.remoteSessions || [])
        .map(
          (r) => `<tr>
            <td class="mono">${esc(r.id)}</td>
            <td><span class="pill pill-info">${esc(r.kind)}</span></td>
            <td class="mono">${esc(r.vesselId)}</td>
            <td>${esc(r.cveId || r.oemVendor)}</td>
            <td>${r.kind === 'OT_PATCH' ? `${esc(r.severity)} SLA` : r.masterAuthorized ? 'Master Auth + Kill-Switch' : 'Unverified'}</td>
            <td>${pill(r.status)}</td>
          </tr>`
        )
        .join('');

      document.getElementById('incidentsBody').innerHTML = (incidents.incidents || [])
        .map(
          (i) => `<tr>
            <td class="mono">${esc(i.id)}</td>
            <td class="mono">${esc(i.vesselId)}</td>
            <td>${esc(i.category)}</td>
            <td>${pill(i.severity)}</td>
            <td class="mono">${i.flagStateNotifiedAt ? 'Notified' : `${i.evaluation.flagHoursRemaining}h left`}</td>
            <td>${i.manualFallbackActivated ? 'Active' : 'N/A'}</td>
            <td>${pill(i.status)}</td>
          </tr>`
        )
        .join('');

      document.getElementById('vaultBody').innerHTML = (vault.records || [])
        .map(
          (v) => `<tr>
            <td class="mono">${esc(v.id)}</td>
            <td class="mono">${esc(v.vesselId)}</td>
            <td>${esc(v.classSociety)}</td>
            <td>${esc(v.title)}</td>
            <td class="mono">${esc(String(v.retentionUntil).slice(0, 10))}</td>
            <td>${v.legalHold ? pill('FROZEN') : 'Standard 15-Yr'}</td>
          </tr>`
        )
        .join('');

      document.getElementById('auditSummary').textContent = `Audit Chain: ${
        audit.verification.valid ? 'VALID' : 'BROKEN'
      } | Entries: ${audit.verification.count} | Head SHA-256: ${String(audit.verification.headHash || '').slice(0, 24)}...`;

      document.getElementById('auditBody').innerHTML = (audit.entries || [])
        .slice(0, 30)
        .map(
          (a) => `<tr>
            <td class="mono">#${a.seq}</td>
            <td class="mono">${esc(a.action)}</td>
            <td>${esc(a.actorId)} (${esc(a.actorRole)})</td>
            <td>${esc(a.classScope)}</td>
            <td>${esc(a.summary)}</td>
          </tr>`
        )
        .join('');
    } catch (err) {
      showToast(`Error: ${err.message}`);
    }
  }

  window.downloadSurveyPack = async function (vesselId) {
    try {
      const pack = await api('GET', `/api/vessels/${encodeURIComponent(vesselId)}/survey-pack`);
      const blob = new Blob([JSON.stringify(pack, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${vesselId}-iacs-class-survey-pack.json`;
      a.click();
      URL.revokeObjectURL(url);
      showToast(`Exported IACS Class-Survey Pack for ${vesselId}`);
    } catch (err) {
      showToast(`Export failed: ${err.message}`);
    }
  };

  document.querySelectorAll('.nav-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
      document.querySelectorAll('.view').forEach((v) => v.classList.remove('active'));
      btn.classList.add('active');
      document.getElementById(`view-${btn.dataset.view}`).classList.add('active');
    });
  });

  document.getElementById('btnRefresh').addEventListener('click', () => {
    connectSse();
    refreshAll();
  });

  document.getElementById('btnRunRadar').addEventListener('click', async () => {
    try {
      const r = await api('POST', '/api/radar/run', {});
      showToast(`Fleet Posture Radar MSPR1 signed: ${r.vesselsPassed}/${r.totalVessels} PASS, Exposure ${r.totalExposureFormatted}`);
      refreshAll();
    } catch (err) {
      showToast(`Radar failed: ${err.message}`);
    }
  });

  document.getElementById('vesselForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      const payload = Object.fromEntries(fd.entries());
      payload.grossTonnage = Number(payload.grossTonnage);
      const res = await api('POST', '/api/vessels', payload);
      showToast(`Registered ${res.vessel.name} (${res.vessel.imoNumber}) as ${res.vessel.complianceTier}`);
      e.target.reset();
      refreshAll();
    } catch (err) {
      showToast(`Registration rejected: ${err.message}`);
    }
  });

  connectSse();
  refreshAll();
})();
