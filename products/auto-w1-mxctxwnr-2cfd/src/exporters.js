import crypto from 'node:crypto';
import { escapeHtml, neutralizeCsvCell } from './security.js';
import { evaluateCompliancePosture } from './compliance-engine.js';
import { auditVaultIntegrity } from './vault-engine.js';

const DOSSIER_CSS = `
@page { size: A4; margin: 16mm; }
* { box-sizing: border-box; }
body { font-family: "Segoe UI", Arial, sans-serif; color: #0f172a; background: #ffffff; margin: 0; padding: 24px; line-height: 1.45; }
.header { border-bottom: 3px solid #0e7490; padding-bottom: 12px; margin-bottom: 18px; display: flex; justify-content: space-between; align-items: flex-end; }
.header h1 { margin: 0; font-size: 22px; color: #0c4a6e; }
.meta { font-size: 12px; color: #475569; text-align: right; }
.kpi-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-bottom: 18px; }
.kpi { border: 1px solid #cbd5e1; border-radius: 6px; padding: 10px; background: #f8fafc; }
.kpi .label { font-size: 11px; text-transform: uppercase; color: #475569; }
.kpi .value { font-size: 18px; font-weight: 700; color: #0f172a; margin-top: 4px; }
h2 { font-size: 15px; color: #0c4a6e; border-left: 4px solid #0284c7; padding-left: 8px; margin: 18px 0 8px 0; }
table { width: 100%; border-collapse: collapse; font-size: 11.5px; margin-bottom: 14px; }
th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; vertical-align: top; }
th { background: #e0f2fe; color: #0c4a6e; font-weight: 600; }
.badge-pass { color: #166534; font-weight: 700; }
.badge-fail { color: #991b1b; font-weight: 700; }
.badge-warn { color: #92400e; font-weight: 700; }
.footer { margin-top: 20px; border-top: 1px solid #cbd5e1; padding-top: 8px; font-size: 11px; color: #64748b; display: flex; justify-content: space-between; }
`;

export function computeDossierStyleCspHash() {
  const hash = crypto.createHash('sha256').update(DOSSIER_CSS, 'utf8').digest('base64');
  return `'sha256-${hash}'`;
}

export function renderSubseaDossierHtml(store, cableSystemId = null) {
  const posture = evaluateCompliancePosture(store);
  const vaultAudit = auditVaultIntegrity(store);
  const chainAudit = store.verifyAuditChain();

  const cables = cableSystemId
    ? store.state.cables.filter((c) => c.cable_system_id === cableSystemId)
    : store.state.cables;
  const incidents = cableSystemId
    ? store.state.incidents.filter((i) => i.cable_system_id === cableSystemId)
    : store.state.incidents;
  const maritime = cableSystemId
    ? store.state.maritime_intrusions.filter((m) => m.cable_system_id === cableSystemId)
    : store.state.maritime_intrusions;

  const cableRows = cables
    .map(
      (c) => `<tr>
      <td>${escapeHtml(c.cable_system_id)}</td>
      <td>${escapeHtml(c.name)}</td>
      <td>${escapeHtml(c.cable_type)}</td>
      <td>${escapeHtml(c.landing_station_a)} &harr; ${escapeHtml(c.landing_station_b)}</td>
      <td>${escapeHtml(c.scope?.criticality_tier || 'N/A')}</td>
      <td>${escapeHtml((c.scope?.applicable_regimes || []).join(', '))}</td>
      <td>$${escapeHtml(c.scope?.metrics_bigint?.estimated_daily_outage_impact_usd || '0')}/day</td>
    </tr>`
    )
    .join('');

  const controlRows = store.state.controls
    .map((ctrl) => {
      const cls = ctrl.status === 'PASS' ? 'badge-pass' : ctrl.status === 'WAIVED' ? 'badge-warn' : 'badge-fail';
      return `<tr>
        <td>${escapeHtml(ctrl.control_id)}</td>
        <td>${escapeHtml(ctrl.title)}</td>
        <td>${escapeHtml(ctrl.framework)}</td>
        <td>${ctrl.non_waivable ? 'NON-WAIVABLE' : 'Standard'}</td>
        <td class="${cls}">${escapeHtml(ctrl.status)}</td>
      </tr>`;
    })
    .join('');

  const incidentRows =
    incidents.length === 0
      ? '<tr><td colspan="6">No active cyber-physical or sabotage incidents recorded.</td></tr>'
      : incidents
          .map(
            (inc) => `<tr>
        <td>${escapeHtml(inc.incident_id)}</td>
        <td>${escapeHtml(inc.cable_system_id)}</td>
        <td>${escapeHtml(inc.title)}</td>
        <td>${escapeHtml(inc.severity)}</td>
        <td>${escapeHtml(inc.statutory_deadlines?.fcc_nors_dirt_2h || '')}</td>
        <td>$${escapeHtml(inc.exposure_bigint?.combined_usd_exposure || '0')} / &euro;${escapeHtml(inc.exposure_bigint?.eu_nis2_max_fine_eur || '0')}</td>
      </tr>`
          )
          .join('');

  const maritimeRows =
    maritime.length === 0
      ? '<tr><td colspan="6">No maritime corridor intrusions recorded.</td></tr>'
      : maritime
          .map(
            (m) => `<tr>
        <td>${escapeHtml(m.alert_id)}</td>
        <td>${escapeHtml(m.cable_system_id)}</td>
        <td>${escapeHtml(m.vessel?.name)} (${escapeHtml(m.vessel?.imo)})</td>
        <td>${escapeHtml(m.threat_level)}</td>
        <td>${escapeHtml(m.blast_radius_bigint?.distance_to_cable_m || '0')} m</td>
        <td>$${escapeHtml(m.blast_radius_bigint?.total_estimated_usd_exposure || '0')}</td>
      </tr>`
          )
          .join('');

  const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>SubseaSecForge Regulatory Compliance Dossier</title>
  <style>${DOSSIER_CSS}</style>
</head>
<body>
  <div class="header">
    <div>
      <h1>SubseaSecForge Regulatory Compliance Dossier</h1>
      <div>EU Rec. 2024/779 &bull; EU NIS2/CER &bull; FCC 47 CFR &sect;1.767 &bull; UK TSA &bull; ICPC &bull; IEC 62443 / 61850</div>
    </div>
    <div class="meta">
      <div>Generated: ${escapeHtml(new Date().toISOString())}</div>
      <div>Scope: ${escapeHtml(cableSystemId || 'ALL SUBSEA CABLE SYSTEMS')}</div>
      <div>Active Signing KID: ${escapeHtml(store.state.keys.active_kid)}</div>
    </div>
  </div>

  <div class="kpi-grid">
    <div class="kpi"><div class="label">Compliance Score</div><div class="value">${escapeHtml(String(posture.compliance_score_pct))}%</div></div>
    <div class="kpi"><div class="label">Audit Regression Gate</div><div class="value">${escapeHtml(posture.audit_regression_gate)}</div></div>
    <div class="kpi"><div class="label">15-Yr Vault Integrity</div><div class="value">${vaultAudit.valid ? 'VERIFIED' : 'TAMPERED'} (${escapeHtml(String(vaultAudit.verified_records))})</div></div>
    <div class="kpi"><div class="label">Hash-Chain Ledger</div><div class="value">${chainAudit.valid ? 'INTACT' : 'BROKEN'} (${escapeHtml(String(chainAudit.total_entries || 0))})</div></div>
  </div>

  <h2>1. Registered Subsea Cable &amp; HVDC Interconnector Inventory</h2>
  <table>
    <thead><tr><th>ICPC System ID</th><th>Name</th><th>Type</th><th>Landings</th><th>Criticality Tier</th><th>Applicable Regimes</th><th>Est. Daily Impact</th></tr></thead>
    <tbody>${cableRows}</tbody>
  </table>

  <h2>2. 18-Control Subsea OT &amp; Physical Security Matrix</h2>
  <table>
    <thead><tr><th>ID</th><th>Control</th><th>Regulatory Framework</th><th>Invariant</th><th>Status</th></tr></thead>
    <tbody>${controlRows}</tbody>
  </table>

  <h2>3. Cyber-Physical &amp; Sabotage Incidents (Statutory Clocks &amp; BigInt Exposure)</h2>
  <table>
    <thead><tr><th>Incident ID</th><th>Cable System</th><th>Title</th><th>Severity</th><th>FCC 2h NORS Deadline</th><th>Statutory + Repair Exposure</th></tr></thead>
    <tbody>${incidentRows}</tbody>
  </table>

  <h2>4. Maritime AIS Anchor-Drag &amp; ICPC Corridor Intrusion Log</h2>
  <table>
    <thead><tr><th>Alert ID</th><th>Cable System</th><th>Vessel (IMO)</th><th>Threat Level</th><th>Distance</th><th>Est. Severance Exposure</th></tr></thead>
    <tbody>${maritimeRows}</tbody>
  </table>

  <div class="footer">
    <div>SubseaSecForge v1.0.0 &mdash; Cryptographically Verifiable Subsea Infrastructure Assurance</div>
    <div>Audit Tip SHA-256: ${escapeHtml(String(chainAudit.tip_hash || '').slice(0, 24))}...</div>
  </div>
</body>
</html>`;

  const styleHash = computeDossierStyleCspHash();
  const csp = `default-src 'none'; style-src ${styleHash}; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`;
  return { html, csp, styleHash };
}

function toCsv(headers, rows) {
  const lines = [headers.map(neutralizeCsvCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(neutralizeCsvCell).join(','));
  }
  return `${lines.join('\r\n')}\r\n`;
}

export function exportCablesCsv(store) {
  const headers = [
    'cable_system_id',
    'name',
    'cable_type',
    'landing_station_a',
    'landing_station_b',
    'fcc_scl_file_number',
    'entsoe_eic',
    'criticality_tier',
    'length_km',
    'capacity_tbps',
    'hvdc_capacity_mw',
    'estimated_daily_outage_impact_usd'
  ];
  const rows = store.state.cables.map((c) => [
    c.cable_system_id,
    c.name,
    c.cable_type,
    c.landing_station_a,
    c.landing_station_b,
    c.fcc_scl_file_number || '',
    c.entsoe_eic || '',
    c.scope?.criticality_tier || '',
    c.scope?.metrics_bigint?.length_km || '0',
    c.scope?.metrics_bigint?.capacity_tbps || '0',
    c.scope?.metrics_bigint?.hvdc_capacity_mw || '0',
    c.scope?.metrics_bigint?.estimated_daily_outage_impact_usd || '0'
  ]);
  return toCsv(headers, rows);
}

export function exportIncidentsCsv(store) {
  const headers = [
    'incident_id',
    'cable_system_id',
    'title',
    'category',
    'severity',
    'status',
    'detected_at',
    'fcc_nors_dirt_2h',
    'eu_nis2_early_warning_24h',
    'fcc_47usc503b_forfeiture_usd',
    'eu_nis2_max_fine_eur',
    'combined_usd_exposure'
  ];
  const rows = store.state.incidents.map((i) => [
    i.incident_id,
    i.cable_system_id,
    i.title,
    i.category,
    i.severity,
    i.status,
    i.detected_at,
    i.statutory_deadlines?.fcc_nors_dirt_2h || '',
    i.statutory_deadlines?.eu_nis2_cer_cisa_early_warning_24h || '',
    i.exposure_bigint?.fcc_47usc503b_forfeiture_usd || '0',
    i.exposure_bigint?.eu_nis2_max_fine_eur || '0',
    i.exposure_bigint?.combined_usd_exposure || '0'
  ]);
  return toCsv(headers, rows);
}

export function exportControlsCsv(store) {
  const headers = ['control_id', 'title', 'framework', 'non_waivable', 'status', 'previous_status', 'last_verified_at', 'evidence_note'];
  const rows = store.state.controls.map((c) => [
    c.control_id,
    c.title,
    c.framework,
    String(Boolean(c.non_waivable)),
    c.status,
    c.previous_status,
    c.last_verified_at,
    c.evidence_note || ''
  ]);
  return toCsv(headers, rows);
}

export function exportMaritimeCsv(store) {
  const headers = [
    'alert_id',
    'cable_system_id',
    'vessel_name',
    'vessel_imo',
    'vessel_mmsi',
    'flag_state',
    'threat_level',
    'distance_to_cable_m',
    'total_estimated_usd_exposure',
    'recommended_action'
  ];
  const rows = store.state.maritime_intrusions.map((m) => [
    m.alert_id,
    m.cable_system_id,
    m.vessel?.name || '',
    m.vessel?.imo || '',
    m.vessel?.mmsi || '',
    m.vessel?.flag_state || '',
    m.threat_level,
    m.blast_radius_bigint?.distance_to_cable_m || '0',
    m.blast_radius_bigint?.total_estimated_usd_exposure || '0',
    m.recommended_action
  ]);
  return toCsv(headers, rows);
}
