(() => {
  'use strict';

  const els = {
    apiKey: document.getElementById('apiKeyInput'),
    role: document.getElementById('roleSelect'),
    refreshBtn: document.getElementById('refreshAllBtn'),
    freezeBanner: document.getElementById('freezeBanner'),
    freezeBannerReason: document.getElementById('freezeBannerReason'),
    kpiScore: document.getElementById('kpiScore'),
    kpiFleets: document.getElementById('kpiFleets'),
    kpiCerts: document.getElementById('kpiCerts'),
    kpiVault: document.getElementById('kpiVault'),
    kpiIncidents: document.getElementById('kpiIncidents'),
    kpiAudit: document.getElementById('kpiAudit'),
    fleetsBody: document.getElementById('fleetsTableBody'),
    gatesBody: document.getElementById('gatesTableBody'),
    firmwareBody: document.getElementById('firmwareTableBody'),
    incidentsBody: document.getElementById('incidentsTableBody'),
    controlsBody: document.getElementById('controlsTableBody'),
    vaultBody: document.getElementById('vaultTableBody'),
    certsBody: document.getElementById('certsTableBody'),
    validatorForm: document.getElementById('validatorForm'),
    validatorOut: document.getElementById('validatorOutput'),
    valEasaInput: document.getElementById('valEasaInput'),
    gateOut: document.getElementById('gateOutput'),
    telemetryOut: document.getElementById('telemetryOutput'),
    exportsOut: document.getElementById('exportsOutput'),
    sseStatus: document.getElementById('sseStatus'),
  };

  function authHeaders() {
    return {
      'Content-Type': 'application/json',
      'x-api-key': els.apiKey.value.trim(),
      'x-role': els.role.value,
    };
  }

  async function api(path, options = {}) {
    const res = await fetch(path, {
      ...options,
      headers: { ...authHeaders(), ...(options.headers || {}) },
    });
    const text = await res.text();
    let json;
    try {
      json = JSON.parse(text);
    } catch {
      json = { raw: text };
    }
    return { status: res.status, ok: res.ok, data: json };
  }

  function makeCell(text) {
    const td = document.createElement('td');
    td.textContent = text === null || text === undefined ? '' : String(text);
    return td;
  }

  function makePillCell(text, cls) {
    const td = document.createElement('td');
    const span = document.createElement('span');
    span.className = `pill ${cls}`;
    span.textContent = text;
    td.appendChild(span);
    return td;
  }

  async function syncAll() {
    const [ov, fl, gt, fw, inc, ctrl, vt, cr] = await Promise.all([
      api('/api/v1/overview'),
      api('/api/v1/fleets'),
      api('/api/v1/gates'),
      api('/api/v1/firmware'),
      api('/api/v1/incidents'),
      api('/api/v1/controls'),
      api('/api/v1/vault'),
      api('/api/v1/certificates'),
    ]);

    if (ov.ok) {
      const k = ov.data.kpis;
      els.kpiScore.textContent = `${k.complianceScorePct}%`;
      els.kpiFleets.textContent = `${k.fleets} / ${k.totalAircraft}`;
      els.kpiCerts.textContent = String(k.certificatesIssued);
      els.kpiVault.textContent = String(k.vaultRecords);
      els.kpiIncidents.textContent = String(k.openIncidents);
      els.kpiAudit.textContent = k.auditChainValid ? 'VERIFIED' : 'BROKEN';
      if (ov.data.governance?.globalFreezeActive) {
        els.freezeBanner.classList.remove('hidden');
        els.freezeBannerReason.textContent = ov.data.governance.freezeReason || '';
      } else {
        els.freezeBanner.classList.add('hidden');
      }
    }

    if (fl.ok) {
      els.fleetsBody.textContent = '';
      for (const f of fl.data.fleets) {
        if (!els.valEasaInput.value && f.easa_operator_id) {
          els.valEasaInput.value = f.easa_operator_id;
        }
        const tr = document.createElement('tr');
        tr.appendChild(makeCell(f.id));
        tr.appendChild(makeCell(f.name));
        tr.appendChild(makeCell(f.faa_registration || f.easa_operator_id || 'N/A'));
        tr.appendChild(makeCell(f.cta2063_serial || 'N/A'));
        tr.appendChild(makeCell(`${f.ops_mode} / ${f.mtow_kg}kg`));
        tr.appendChild(makePillCell(f.scope?.sailLevel || 'N/A', 'pill-info'));
        tr.appendChild(makePillCell(f.scope?.ndaaAsdaMandatory ? 'MANDATORY' : 'OPTIONAL', f.scope?.ndaaAsdaMandatory ? 'pill-warn' : 'pill-ok'));
        const actionTd = document.createElement('td');
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn btn-ghost';
        btn.textContent = 'Certify UASC1';
        btn.addEventListener('click', async () => {
          const r = await api(`/api/v1/fleets/${encodeURIComponent(f.id)}/certify`, { method: 'POST', body: '{}' });
          els.exportsOut.textContent = JSON.stringify(r.data, null, 2);
          syncAll();
        });
        actionTd.appendChild(btn);
        tr.appendChild(actionTd);
        els.fleetsBody.appendChild(tr);
      }
    }

    if (gt.ok) {
      els.gatesBody.textContent = '';
      for (const g of gt.data.evaluations) {
        const tr = document.createElement('tr');
        tr.appendChild(makeCell(g.id));
        tr.appendChild(makeCell(g.fleetId));
        tr.appendChild(makePillCell(g.verdict, g.passed ? 'pill-ok' : 'pill-bad'));
        tr.appendChild(makeCell(g.hardBlockCount));
        tr.appendChild(makeCell(g.evaluatedAt));
        els.gatesBody.appendChild(tr);
      }
    }

    if (fw.ok) {
      els.firmwareBody.textContent = '';
      for (const r of fw.data.releases) {
        const tr = document.createElement('tr');
        tr.appendChild(makeCell(r.id));
        tr.appendChild(makeCell(r.fleetId));
        tr.appendChild(makeCell(r.version));
        tr.appendChild(makeCell(r.signature_alg));
        tr.appendChild(makeCell(r.hitl_fts_latency_ms));
        tr.appendChild(makeCell(`${r.canary_pct}%`));
        tr.appendChild(makePillCell(r.evaluation?.verdict || r.status, r.status === 'APPROVED' ? 'pill-ok' : 'pill-bad'));
        els.firmwareBody.appendChild(tr);
      }
    }

    if (inc.ok) {
      els.incidentsBody.textContent = '';
      for (const i of inc.data.incidents) {
        const tr = document.createElement('tr');
        tr.appendChild(makeCell(i.id));
        tr.appendChild(makeCell(i.title));
        tr.appendChild(makePillCell(i.severity, i.severity === 'CRITICAL' ? 'pill-bad' : 'pill-warn'));
        tr.appendChild(makeCell(i.status));
        tr.appendChild(makeCell(i.clocks?.atc_ussp_emergency_15m?.slice(11, 19) || ''));
        tr.appendChild(makeCell(i.clocks?.cisa_nis2_early_warning_24h?.slice(0, 16) || ''));
        tr.appendChild(makeCell(i.clocks?.faa_part_107_9_accident_10d?.slice(0, 10) || ''));
        tr.appendChild(makeCell(i.exposureUsdFormatted || ''));
        els.incidentsBody.appendChild(tr);
      }
    }

    if (ctrl.ok) {
      els.controlsBody.textContent = '';
      for (const c of ctrl.data.controls) {
        const tr = document.createElement('tr');
        tr.appendChild(makeCell(c.id));
        tr.appendChild(makeCell(c.domain));
        tr.appendChild(makeCell(c.title));
        tr.appendChild(makeCell(c.framework));
        tr.appendChild(makePillCell(c.nonWaivable ? 'NON-WAIVABLE' : 'WAIVABLE', c.nonWaivable ? 'pill-bad' : 'pill-info'));
        tr.appendChild(makePillCell(c.status, c.status === 'PASS' ? 'pill-ok' : 'pill-bad'));
        els.controlsBody.appendChild(tr);
      }
    }

    if (vt.ok) {
      els.vaultBody.textContent = '';
      for (const rec of vt.data.records) {
        const tr = document.createElement('tr');
        tr.appendChild(makeCell(rec.id));
        tr.appendChild(makeCell(rec.title));
        tr.appendChild(makeCell(rec.category));
        tr.appendChild(makeCell(`v${rec.kekVersion}`));
        tr.appendChild(makePillCell(rec.legalHold ? 'HOLD LOCKED' : 'STANDARD', rec.legalHold ? 'pill-warn' : 'pill-ok'));
        tr.appendChild(makeCell(rec.retentionUntil?.slice(0, 10) || ''));
        els.vaultBody.appendChild(tr);
      }
    }

    if (cr.ok) {
      els.certsBody.textContent = '';
      for (const c of cr.data.certificates) {
        const tr = document.createElement('tr');
        tr.appendChild(makePillCell(c.prefix, 'pill-info'));
        tr.appendChild(makeCell(c.kid));
        tr.appendChild(makeCell(c.jti));
        tr.appendChild(makeCell(c.issuedAt));
        els.certsBody.appendChild(tr);
      }
    }
  }

  // Tabs
  document.getElementById('tabNav').addEventListener('click', (ev) => {
    const btn = ev.target.closest('.tab-btn');
    if (!btn) return;
    document.querySelectorAll('.tab-btn').forEach((b) => b.classList.remove('active'));
    document.querySelectorAll('.panel').forEach((p) => p.classList.remove('active'));
    btn.classList.add('active');
    const target = document.getElementById(`tab-${btn.dataset.tab}`);
    if (target) target.classList.add('active');
  });

  els.refreshBtn.addEventListener('click', syncAll);

  els.validatorForm.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(els.validatorForm);
    const payload = Object.fromEntries(fd.entries());
    const r = await api('/api/v1/validators/check', { method: 'POST', body: JSON.stringify(payload) });
    els.validatorOut.textContent = JSON.stringify(r.data, null, 2);
  });

  document.getElementById('simCleanMissionBtn').addEventListener('click', async () => {
    const r = await api('/api/v1/missions/authorize', {
      method: 'POST',
      body: JSON.stringify({
        fleetId: 'fleet-us-grid-01',
        name: 'ERCOT Substation BVLOS Inspection Loop',
        laanc_auth_code: 'LAANC-TX-2026-9012',
        laanc_altitude_ceiling_m: 121.92,
        aircraft_endurance_min: 50,
        planned_duration_min: 30,
        waypoints: [
          { lat_deg: 30.39, lon_deg: -97.72, alt_agl_m: 90 },
          { lat_deg: 30.43, lon_deg: -97.70, alt_agl_m: 98 },
        ],
      }),
    });
    els.gateOut.textContent = JSON.stringify({ httpStatus: r.status, ...r.data }, null, 2);
    syncAll();
  });

  document.getElementById('simNfzMissionBtn').addEventListener('click', async () => {
    const r = await api('/api/v1/missions/authorize', {
      method: 'POST',
      body: JSON.stringify({
        fleetId: 'fleet-us-grid-01',
        name: 'Unauthorized Airport Core Incursion Attempt',
        aircraft_endurance_min: 45,
        planned_duration_min: 42,
        waypoints: [
          { lat_deg: 30.1950, lon_deg: -97.6700, alt_agl_m: 165 },
          { lat_deg: 30.2100, lon_deg: -97.6800, alt_agl_m: 140 },
        ],
      }),
    });
    els.gateOut.textContent = JSON.stringify({ httpStatus: r.status, ...r.data }, null, 2);
    syncAll();
  });

  document.getElementById('runCleanGateBtn').addEventListener('click', async () => {
    const r = await api('/api/v1/gates/evaluate', {
      method: 'POST',
      body: JSON.stringify({
        fleetId: 'fleet-us-grid-01',
        bom_components: [
          { category: 'FLIGHT_CONTROLLER', vendor: 'ModalAI', origin_country: 'US', fcc_covered_list: false, foreign_telemetry_phone_home: false },
          { category: 'C2_RADIO', vendor: 'Doodle Labs', origin_country: 'US', fcc_covered_list: false, foreign_telemetry_phone_home: false },
          { category: 'GNSS_RECEIVER', vendor: 'Septentrio', origin_country: 'BE', fcc_covered_list: false, foreign_telemetry_phone_home: false },
        ],
        c2_cipher: 'AES-256-GCM',
        c2_anti_replay: true,
        cleartext_mavlink_disabled: true,
        gcs_wan_isolated: true,
        rogue_debug_rf_disabled: true,
        remote_id_mode: 'STANDARD',
        remote_id_selftest_passed: true,
        geofence_signed: true,
        geofence_readonly_enforced: true,
        independent_fts_armed: true,
        fts_response_ms: 120,
        gnss_constellations_count: 3,
        ins_baro_crosscheck_enabled: true,
        gnss_spoof_detector_active: true,
        gnss_degraded_action: 'INS_RTH',
        ussp_mtls_signed_auth: true,
        zero_foreign_cloud_exfil: true,
      }),
    });
    els.gateOut.textContent = JSON.stringify(r.data, null, 2);
    syncAll();
  });

  document.getElementById('runBannedGateBtn').addEventListener('click', async () => {
    const r = await api('/api/v1/gates/evaluate', {
      method: 'POST',
      body: JSON.stringify({
        fleetId: 'fleet-us-grid-01',
        bom_components: [
          { category: 'FLIGHT_CONTROLLER', vendor: 'DJI Matrice Core', origin_country: 'CN', fcc_covered_list: true, foreign_telemetry_phone_home: true },
        ],
        c2_cipher: 'NONE',
        c2_anti_replay: false,
        cleartext_mavlink_disabled: false,
        gcs_wan_isolated: false,
        rogue_debug_rf_disabled: false,
        remote_id_mode: 'NONE',
        remote_id_selftest_passed: false,
        geofence_signed: false,
        geofence_readonly_enforced: false,
        independent_fts_armed: false,
        gnss_constellations_count: 1,
        ins_baro_crosscheck_enabled: false,
        gnss_spoof_detector_active: false,
        ussp_mtls_signed_auth: false,
        zero_foreign_cloud_exfil: false,
      }),
    });
    els.gateOut.textContent = JSON.stringify({ httpStatus: r.status, ...r.data }, null, 2);
    syncAll();
  });

  document.getElementById('simCleanTelBtn').addEventListener('click', async () => {
    const r = await api('/api/v1/telemetry/analyze', {
      method: 'POST',
      body: JSON.stringify({
        fleetId: 'fleet-us-grid-01',
        frames: [
          { seq: 1, ts_ms: 1000, lat_deg: 30.26720, lon_deg: -97.74310, gnss_alt_m: 100, baro_alt_m: 100.2, c2_snr_db: 22, c2_packet_loss_pct: 0.2, battery_pct: 80, airborne: true },
          { seq: 2, ts_ms: 2000, lat_deg: 30.26730, lon_deg: -97.74310, gnss_alt_m: 100.5, baro_alt_m: 100.4, c2_snr_db: 21, c2_packet_loss_pct: 0.3, battery_pct: 79, airborne: true },
          { seq: 3, ts_ms: 3000, lat_deg: 30.26740, lon_deg: -97.74310, gnss_alt_m: 101.0, baro_alt_m: 100.9, c2_snr_db: 21, c2_packet_loss_pct: 0.2, battery_pct: 78, airborne: true },
        ],
      }),
    });
    els.telemetryOut.textContent = JSON.stringify(r.data, null, 2);
    syncAll();
  });

  document.getElementById('simSpoofTelBtn').addEventListener('click', async () => {
    const r = await api('/api/v1/telemetry/analyze', {
      method: 'POST',
      body: JSON.stringify({
        fleetId: 'fleet-us-grid-01',
        frames: [
          { seq: 10, ts_ms: 1000, lat_deg: 30.26720, lon_deg: -97.74310, gnss_alt_m: 100, baro_alt_m: 100, c2_snr_db: 20, c2_packet_loss_pct: 0.5, battery_pct: 70, airborne: true },
          { seq: 11, ts_ms: 2000, lat_deg: 30.29500, lon_deg: -97.74310, gnss_alt_m: 260, baro_alt_m: 101, c2_snr_db: 4, c2_packet_loss_pct: 38, battery_pct: 15, airborne: true },
          { seq: 11, ts_ms: 3000, lat_deg: 30.29500, lon_deg: -97.74310, gnss_alt_m: 260, baro_alt_m: 101, c2_snr_db: 4, c2_packet_loss_pct: 38, battery_pct: 15, airborne: true },
          { seq: 12, ts_ms: 4000, lat_deg: 30.29500, lon_deg: -97.74310, gnss_alt_m: 260, baro_alt_m: 101, c2_snr_db: 4, c2_packet_loss_pct: 38, battery_pct: 15, airborne: true },
        ],
      }),
    });
    els.telemetryOut.textContent = JSON.stringify(r.data, null, 2);
    syncAll();
  });

  document.getElementById('rotateKekBtn').addEventListener('click', async () => {
    const r = await api('/api/v1/vault/rotate-kek', { method: 'POST', body: '{}' });
    els.exportsOut.textContent = JSON.stringify(r.data, null, 2);
    syncAll();
  });

  document.getElementById('issueAuditPackBtn').addEventListener('click', async () => {
    const r = await api('/api/v1/governance/audit-pack', { method: 'POST', body: '{}' });
    els.exportsOut.textContent = JSON.stringify(r.data, null, 2);
    syncAll();
  });

  document.getElementById('openDossierBtn').addEventListener('click', async () => {
    const res = await fetch('/api/v1/exports/dossier', { headers: authHeaders() });
    const html = await res.text();
    const blob = new Blob([html], { type: 'text/html' });
    window.open(URL.createObjectURL(blob), '_blank', 'noopener');
  });

  async function downloadCsv(dataset) {
    const res = await fetch(`/api/v1/exports/csv/${dataset}`, { headers: authHeaders() });
    const text = await res.text();
    const blob = new Blob([text], { type: 'text/csv;charset=utf-8' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `dronesecforge-${dataset}.csv`;
    a.click();
  }

  document.getElementById('exportFleetsCsvBtn').addEventListener('click', () => downloadCsv('fleets'));
  document.getElementById('exportMissionsCsvBtn').addEventListener('click', () => downloadCsv('missions'));
  document.getElementById('exportControlsCsvBtn').addEventListener('click', () => downloadCsv('controls'));
  document.getElementById('exportCertsCsvBtn').addEventListener('click', () => downloadCsv('certificates'));

  syncAll();
  els.sseStatus.textContent = 'Operator Studio: Ready (Zero-Inline CSP Active)';
})();
