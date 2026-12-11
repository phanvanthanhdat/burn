'use strict';

(function initDCSecForgeStudio() {
  const state = {
    overview: null,
    freezeActive: false,
  };

  function getApiKey() {
    const el = document.getElementById('apiKeyInput');
    return el ? el.value.trim() : '';
  }

  function showBanner(msg, isDanger = false) {
    const el = document.getElementById('bannerArea');
    if (!el) return;
    el.textContent = msg;
    el.className = isDanger ? 'banner danger' : 'banner';
  }

  async function api(path, options = {}) {
    const res = await fetch(path, {
      method: options.method || 'GET',
      headers: {
        'X-API-Key': getApiKey(),
        'Content-Type': 'application/json',
        ...(options.headers || {}),
      },
      body: options.body ? JSON.stringify(options.body) : undefined,
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error((data.error && data.error.message) || `HTTP ${res.status}`);
    }
    return data;
  }

  function pill(text, kind) {
    const span = document.createElement('span');
    span.className = `pill pill-${kind}`;
    span.textContent = text;
    return span;
  }

  function renderTable(containerId, headers, rows) {
    const wrap = document.getElementById(containerId);
    if (!wrap) return;
    wrap.textContent = '';
    const table = document.createElement('table');
    const thead = document.createElement('thead');
    const trHead = document.createElement('tr');
    headers.forEach((h) => {
      const th = document.createElement('th');
      th.textContent = h;
      trHead.appendChild(th);
    });
    thead.appendChild(trHead);
    table.appendChild(thead);

    const tbody = document.createElement('tbody');
    if (!rows.length) {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = headers.length;
      td.textContent = 'No records found.';
      tr.appendChild(td);
      tbody.appendChild(tr);
    } else {
      rows.forEach((row) => {
        const tr = document.createElement('tr');
        row.forEach((cell) => {
          const td = document.createElement('td');
          if (cell instanceof Node) {
            td.appendChild(cell);
          } else {
            td.textContent = cell == null ? '—' : String(cell);
          }
          tr.appendChild(td);
        });
        tbody.appendChild(tr);
      });
    }
    table.appendChild(tbody);
    wrap.appendChild(table);
  }

  function codeEl(text) {
    const c = document.createElement('code');
    c.textContent = text;
    return c;
  }

  async function refreshAll() {
    try {
      const [ov, facs, eed, subs, fw, incs, ctrls, vault, certs] = await Promise.all([
        api('/api/overview'),
        api('/api/facilities'),
        api('/api/eed'),
        api('/api/subsystems'),
        api('/api/firmware'),
        api('/api/incidents'),
        api('/api/controls'),
        api('/api/vault'),
        api('/api/certificates'),
      ]);

      state.overview = ov;
      state.freezeActive = Boolean(ov.governance && ov.governance.emergencyChangeFreeze && ov.governance.emergencyChangeFreeze.active);

      document.getElementById('kpiFacilities').textContent = String(ov.summary.facilitiesCount);
      document.getElementById('kpiPower').textContent = `${(ov.summary.totalInstalledItPowerKw / 1000).toFixed(1)} MW Installed IT Load`;
      document.getElementById('kpiScore').textContent = `${ov.summary.averageReadinessScore}/100`;
      document.getElementById('kpiChain').textContent = `Audit Chain: ${ov.auditChain.valid ? 'VERIFIED' : 'BROKEN'} (${ov.auditChain.count})`;
      document.getElementById('kpiSubsystems').textContent = String(ov.summary.subsystemsCount);
      document.getElementById('kpiBlocked').textContent = `${ov.summary.blockedSubsystems} Blocked by Air-Gap Gate`;
      document.getElementById('kpiExposure').textContent = ov.summary.aggregateExposureFormatted;
      document.getElementById('kpiVault').textContent = `Vault: ${ov.summary.vaultRecordsCount} AES-256 Artifacts`;

      if (state.freezeActive) {
        showBanner(`EMERGENCY OT CHANGE FREEZE ACTIVE: ${ov.governance.emergencyChangeFreeze.reason}`, true);
      } else {
        showBanner(`Authenticated as ${ov.actor.name} (${ov.actor.role}) · Active Ed25519 Signing & Tamper-Evident Ledger Online`, false);
      }

      renderTable(
        'facilitiesTableWrap',
        ['Facility', 'EU EED ID', 'PeeringDB', 'Tier / EN 50600', 'IT Load (kW)', 'NIS2 Class', 'Readiness', 'Dossier'],
        (facs.facilities || []).map((f) => {
          const link = document.createElement('a');
          link.href = `/api/exports/dossier/${encodeURIComponent(f.id)}`;
          link.target = '_blank';
          link.rel = 'noopener';
          link.className = 'btn btn-ghost';
          link.textContent = 'A4 HTML';
          const score = f.readiness ? f.readiness.score : 0;
          return [
            f.name,
            codeEl(f.eedFacilityId),
            codeEl(f.peeringDbId),
            `${f.tier} / ${f.en50600Class}`,
            String(f.installedItPowerKw),
            f.readiness ? f.readiness.scope.nis2EntityType : '—',
            pill(`${score}/100 (${f.readiness ? f.readiness.grade : '—'})`, score >= 85 ? 'ok' : 'warn'),
            link,
          ];
        })
      );

      renderTable(
        'eedTableWrap',
        ['Facility ID', 'Period', 'PUE (Target)', 'WUE (L/kWh)', 'REF (%)', 'ERF (%)', 'Status'],
        (eed.eedReports || []).map((r) => {
          const m = r.metrics || {};
          return [
            codeEl(r.facilityId),
            r.reportingPeriod,
            `${m.pueFormatted || '—'} (<= ${m.pueTargetFormatted || '—'})`,
            m.wueLitersPerKwhFormatted || '—',
            `${m.refPercentFormatted || '0'}%`,
            `${m.erfPercentFormatted || '0'}%`,
            pill(m.eedStatus || '—', m.eedStatus === 'COMPLIANT' ? 'ok' : 'fail'),
          ];
        })
      );

      renderTable(
        'subsystemsTableWrap',
        ['Controller ID', 'Type', 'Protocol', 'IEC 62443 Zone', 'SL', 'Gate Decision'],
        (subs.subsystems || []).map((s) => {
          const ev = s.lastEvaluation || {};
          return [
            codeEl(s.controllerId),
            s.subsystemType,
            codeEl(s.protocol),
            s.iec62443Zone,
            ev.securityLevelAchieved || 'SL-0',
            pill(ev.gateDecision || 'PENDING', ev.gateDecision === 'PASS' ? 'ok' : 'fail'),
          ];
        })
      );

      renderTable(
        'firmwareTableWrap',
        ['Model', 'Version', 'Alg', 'Power Feed', 'Canary %', 'Status'],
        (fw.firmwareReleases || []).map((r) => [
          r.controllerModel,
          codeEl(r.firmwareVersion),
          r.signatureAlg,
          r.targetPowerFeed,
          `${r.canaryBlastRadiusPercent}%`,
          pill(r.status, r.status === 'APPROVED' ? 'ok' : r.status === 'BLOCKED' ? 'fail' : 'warn'),
        ])
      );

      renderTable(
        'incidentsTableWrap',
        ['Title', 'Category', 'Status', '24h NIS2 Deadline', 'Exposure (EUR)'],
        (incs.incidents || []).map((i) => [
          i.title,
          i.category,
          pill(i.status, i.status === 'CLOSED' ? 'ok' : 'fail'),
          i.analysis ? i.analysis.clocks.nis2EarlyWarningDeadline : '—',
          i.analysis ? i.analysis.exposure.totalExposureFormatted : '—',
        ])
      );

      renderTable(
        'controlsTableWrap',
        ['Facility', 'Control', 'Framework', 'Requirement', 'Non-Waivable', 'Status'],
        (ctrls.controls || []).slice(0, 36).map((c) => [
          codeEl(c.facilityId),
          codeEl(c.id),
          c.framework,
          c.title,
          c.nonWaivable ? pill('INVARIANT', 'warn') : 'No',
          pill(c.status, c.status === 'PASS' ? 'ok' : 'fail'),
        ])
      );

      renderTable(
        'vaultTableWrap',
        ['Record ID', 'Facility', 'Artifact Type', 'KEK', 'Retention Until', 'Legal Hold'],
        (vault.records || []).map((v) => [
          codeEl(v.id),
          codeEl(v.facilityId),
          v.artifactType,
          codeEl(v.kekId),
          v.retentionUntil,
          v.legalHold ? pill('HOLD', 'warn') : 'No',
        ])
      );

      renderTable(
        'certsTableWrap',
        ['Type', 'Key ID (kid)', 'Issued At', 'SHA-256 Digest'],
        (certs.certificates || []).slice(0, 20).map((c) => [
          pill(c.certType, 'ok'),
          codeEl(c.kid),
          c.issuedAt,
          codeEl(`${c.digestSha256.slice(0, 28)}...`),
        ])
      );
    } catch (err) {
      showBanner(`Error loading DCSecForge data: ${err.message}`, true);
    }
  }

  document.getElementById('tabNav').addEventListener('click', (e) => {
    const btn = e.target.closest('.tab');
    if (!btn) return;
    document.querySelectorAll('.tab').forEach((t) => t.classList.remove('active'));
    document.querySelectorAll('.panel').forEach((p) => p.classList.remove('active'));
    btn.classList.add('active');
    const target = document.getElementById(`panel-${btn.dataset.tab}`);
    if (target) target.classList.add('active');
  });

  document.getElementById('refreshBtn').addEventListener('click', refreshAll);

  document.getElementById('radarBtn').addEventListener('click', async () => {
    try {
      const res = await api('/api/radar/sweep', { method: 'POST', body: {} });
      showBanner(`Radar Sweep Completed: ${res.findingCount} finding(s) (${res.criticalCount} critical)`, res.criticalCount > 0);
      await refreshAll();
    } catch (err) {
      showBanner(`Radar sweep failed: ${err.message}`, true);
    }
  });

  document.getElementById('freezeBtn').addEventListener('click', async () => {
    try {
      const next = !state.freezeActive;
      await api('/api/governance/change-freeze', {
        method: 'POST',
        body: { active: next, reason: next ? 'Operator Activated Emergency Peak-Thermal OT Change Freeze' : null },
      });
      await refreshAll();
    } catch (err) {
      showBanner(`Change freeze toggle failed: ${err.message}`, true);
    }
  });

  document.getElementById('rotateKekBtn').addEventListener('click', async () => {
    try {
      const res = await api('/api/vault/rotate-kek', { method: 'POST', body: {} });
      showBanner(`Vault KEK rotated to ${res.newKekId} (${res.rewrapped} DEKs re-wrapped)`, false);
      await refreshAll();
    } catch (err) {
      showBanner(`KEK rotation failed: ${err.message}`, true);
    }
  });

  document.getElementById('rotateSignKeyBtn').addEventListener('click', async () => {
    try {
      const res = await api('/api/keys/rotate', { method: 'POST', body: {} });
      showBanner(`Ed25519 signing key rotated to ${res.newKid}`, false);
      await refreshAll();
    } catch (err) {
      showBanner(`Signing key rotation failed: ${err.message}`, true);
    }
  });

  refreshAll();
})();
