(() => {
  const DEFAULT_KEY = 'subsea-dev-key-change-me';
  let apiKey = sessionStorage.getItem('subseasec_api_key') || DEFAULT_KEY;
  let sseSource = null;

  const $ = (id) => document.getElementById(id);

  function showBanner(msg) {
    const el = $('statusBanner');
    el.textContent = msg;
    el.classList.remove('hidden');
  }

  async function api(path, options = {}) {
    const headers = { 'X-API-Key': apiKey, ...(options.headers || {}) };
    if (options.body && !headers['Content-Type']) {
      headers['Content-Type'] = 'application/json';
    }
    const res = await fetch(path, { ...options, headers });
    const text = await res.text();
    let json = null;
    try {
      json = JSON.parse(text);
    } catch {
      json = { raw: text };
    }
    return { status: res.status, ok: res.ok, data: json, raw: text };
  }

  function renderTable(tableId, rows) {
    const tbody = $(tableId).querySelector('tbody');
    tbody.textContent = '';
    for (const cells of rows) {
      const tr = document.createElement('tr');
      for (const cell of cells) {
        const td = document.createElement('td');
        td.textContent = String(cell ?? '');
        tr.appendChild(td);
      }
      tbody.appendChild(tr);
    }
  }

  function appendEvent(label, payload) {
    const ul = $('eventFeed');
    const li = document.createElement('li');
    li.textContent = `[${new Date().toISOString().slice(11, 19)}] ${label}: ${JSON.stringify(payload)}`;
    ul.prepend(li);
    while (ul.children.length > 30) ul.removeChild(ul.lastChild);
  }

  function connectSse() {
    if (sseSource) sseSource.close();
    const badge = $('sseBadge');
    sseSource = new EventSource(`/api/events?api_key=${encodeURIComponent(apiKey)}`);
    sseSource.addEventListener('connected', () => {
      badge.textContent = 'SSE: LIVE';
      badge.className = 'pill pill-ok';
    });
    const events = ['cable.registered', 'gate.evaluated', 'firmware.evaluated', 'telemetry.ingested', 'maritime.intrusion', 'incident.declared', 'control.updated', 'emergency.freeze'];
    for (const evt of events) {
      sseSource.addEventListener(evt, (e) => {
        try {
          appendEvent(evt, JSON.parse(e.data));
        } catch {
          appendEvent(evt, e.data);
        }
        refreshAll();
      });
    }
    sseSource.onerror = () => {
      badge.textContent = 'SSE: RECONNECTING';
      badge.className = 'pill pill-muted';
    };
  }

  async function refreshAll() {
    const dash = await api('/api/dashboard');
    if (!dash.ok) {
      showBanner(`Auth error (${dash.status}): verify API Key.`);
      return;
    }
    const d = dash.data;
    $('kpiScore').textContent = `${d.compliance.compliance_score_pct}%`;
    $('kpiGate').textContent = d.compliance.audit_regression_gate;
    $('kpiCables').textContent = String(d.fleet.total_cables);
    $('kpiVault').textContent = `${d.vault.valid ? 'OK' : 'TAMPER'} (${d.vault.verified_records})`;
    $('kpiAudit').textContent = `${d.audit_chain.valid ? 'INTACT' : 'BROKEN'} (${d.audit_chain.total_entries})`;
    $('kpiKid').textContent = d.active_kid || '--';

    const fb = $('freezeBadge');
    if (d.emergency_freeze?.active) {
      fb.textContent = 'OT FREEZE: ACTIVE';
      fb.className = 'pill pill-danger';
    } else {
      fb.textContent = 'OT FREEZE: OFF';
      fb.className = 'pill pill-ok';
    }

    const [cablesRes, controlsRes, maritimeRes, vaultRes] = await Promise.all([
      api('/api/cables'),
      api('/api/controls'),
      api('/api/maritime/intrusions'),
      api('/api/vault')
    ]);

    if (cablesRes.ok) {
      renderTable(
        'cablesTable',
        cablesRes.data.cables.map((c) => [
          c.cable_system_id,
          c.name,
          c.cable_type,
          `${c.landing_station_a} <-> ${c.landing_station_b}`,
          c.scope?.criticality_tier || '',
          `$${c.scope?.metrics_bigint?.estimated_daily_outage_impact_usd || '0'}`
        ])
      );
    }

    if (controlsRes.ok) {
      renderTable(
        'controlsTable',
        controlsRes.data.controls.map((c) => [c.control_id, c.title, c.framework, c.status])
      );
    }

    if (maritimeRes.ok) {
      renderTable(
        'maritimeTable',
        (maritimeRes.data.intrusions || []).slice(-15).reverse().map((a) => [
          a.alert_id,
          `${a.vessel?.name} (${a.vessel?.imo})`,
          a.threat_level,
          `$${a.blast_radius_bigint?.total_estimated_usd_exposure || '0'}`
        ])
      );
    }

    if (vaultRes.ok) {
      renderTable(
        'vaultTable',
        vaultRes.data.records.slice(-15).reverse().map((r) => [
          r.record_id,
          r.cable_system_id,
          r.kek_id,
          (r.retention_until || '').slice(0, 10),
          r.legal_hold ? 'LOCKED' : 'NO'
        ])
      );
    }
  }

  // Tab switching
  document.querySelectorAll('.tab').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.tab').forEach((b) => b.classList.remove('active'));
      document.querySelectorAll('.tab-panel').forEach((p) => p.classList.remove('active'));
      btn.classList.add('active');
      $(`tab-${btn.dataset.tab}`).classList.add('active');
    });
  });

  $('connectBtn').addEventListener('click', () => {
    const val = $('apiKeyInput').value.trim();
    apiKey = val || DEFAULT_KEY;
    sessionStorage.setItem('subseasec_api_key', apiKey);
    showBanner('Connected to SubseaSecForge API.');
    connectSse();
    refreshAll();
  });

  $('validatorForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const payload = Object.fromEntries(fd.entries());
    const res = await api('/api/validators/check', { method: 'POST', body: JSON.stringify(payload) });
    $('validatorOutput').textContent = JSON.stringify(res.data, null, 2);
  });

  $('gateForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const form = e.target;
    const payload = {
      cable_system_id: form.cable_system_id.value,
      cable_type: form.cable_type.value,
      pfe_voltage_v: Number(form.pfe_voltage_v.value),
      pfe_earth_fault_trip_ms: Number(form.pfe_earth_fault_trip_ms.value),
      otdr_unexplained_loss_mdb: Number(form.otdr_unexplained_loss_mdb.value),
      wet_plant_vendor: form.wet_plant_vendor.value,
      iec_62443_sl: 3,
      pfe_kirk_key_interlock: form.pfe_kirk_key_interlock.checked,
      pfe_wan_remote_energize_enabled: false,
      pfe_dual_end_handshake: form.pfe_dual_end_handshake.checked,
      slte_hardware_diode_or_jumphost: form.slte_hardware_diode_or_jumphost.checked,
      rogue_cellular_or_vpn_modem_detected: false,
      bu_wavelength_hardware_mfa: form.bu_wavelength_hardware_mfa.checked,
      otdr_continuous_monitoring: form.otdr_continuous_monitoring.checked,
      das_acoustic_monitoring: form.das_acoustic_monitoring.checked,
      diverse_terrestrial_backhaul: form.diverse_terrestrial_backhaul.checked,
      hvdc_safety_plc_run_keyswitch: true,
      hvdc_unidirectional_data_diode: true,
      unauthenticated_goose_sv_ingress: false,
      bmh_tamper_and_flood_sensors: form.bmh_tamper_and_flood_sensors.checked,
      cls_dual_badge_wet_cage: form.cls_dual_badge_wet_cage.checked,
      vetted_personnel_clearance: form.vetted_personnel_clearance.checked
    };
    const res = await api('/api/gates/evaluate', { method: 'POST', body: JSON.stringify(payload) });
    $('gateOutput').textContent = `HTTP ${res.status}\n` + JSON.stringify(res.data, null, 2);
  });

  $('maritimeForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const form = e.target;
    const payload = {
      cable_system_id: form.cable_system_id.value,
      vessel_name: form.vessel_name.value,
      vessel_imo: form.vessel_imo.value,
      vessel_mmsi: form.vessel_mmsi.value,
      distance_to_cable_m: Number(form.distance_to_cable_m.value),
      sog_tenths_kn: Number(form.sog_tenths_kn.value),
      ais_dark_minutes: Number(form.ais_dark_minutes.value),
      anchor_deployed_confirmed: form.anchor_deployed_confirmed.checked
    };
    const res = await api('/api/maritime/intrusions', { method: 'POST', body: JSON.stringify(payload) });
    $('maritimeOutput').textContent = JSON.stringify(res.data, null, 2);
    refreshAll();
  });

  $('incidentForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const form = e.target;
    const payload = {
      cable_system_id: form.cable_system_id.value,
      title: form.title.value,
      severity: form.severity.value,
      estimated_outage_days: Number(form.estimated_outage_days.value),
      impacted_tbps: Number(form.impacted_tbps.value)
    };
    const res = await api('/api/incidents', { method: 'POST', body: JSON.stringify(payload) });
    $('incidentOutput').textContent = JSON.stringify(res.data, null, 2);
  });

  $('vaultForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const form = e.target;
    const payload = {
      cable_system_id: form.cable_system_id.value,
      evidence_type: form.evidence_type.value,
      retention_days: Number(form.retention_days.value),
      payload: form.payload.value
    };
    const res = await api('/api/vault', { method: 'POST', body: JSON.stringify(payload) });
    showBanner(`Vault record sealed: ${res.data.record?.record_id}`);
    refreshAll();
  });

  $('portalTokenForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const form = e.target;
    const payload = {
      recipient_org: form.recipient_org.value,
      cable_system_id: form.cable_system_id.value.trim() || undefined,
      ttl_hours: Number(form.ttl_hours.value),
      pin: form.pin.value.trim() || undefined
    };
    const res = await api('/api/portal/tokens', { method: 'POST', body: JSON.stringify(payload) });
    $('portalTokenOutput').textContent = JSON.stringify(res.data, null, 2);
  });

  $('exportDossierBtn').addEventListener('click', async () => {
    const res = await api('/api/exports/dossier.html');
    const blob = new Blob([res.raw], { type: 'text/html;charset=utf-8' });
    window.open(URL.createObjectURL(blob), '_blank', 'noopener');
  });

  $('exportCablesCsvBtn').addEventListener('click', async () => {
    const res = await api('/api/exports/csv?type=cables');
    $('exportPreview').textContent = res.raw;
  });

  $('exportControlsCsvBtn').addEventListener('click', async () => {
    const res = await api('/api/exports/csv?type=controls');
    $('exportPreview').textContent = res.raw;
  });

  $('exportBundleBtn').addEventListener('click', async () => {
    const res = await api('/api/exports/bundle.json');
    $('exportPreview').textContent = JSON.stringify(res.data, null, 2);
  });

  // Auto-connect on load
  $('apiKeyInput').value = apiKey;
  connectSse();
  refreshAll();
})();
