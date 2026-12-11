'use strict';

const crypto = require('node:crypto');
const { evaluateSiteGate, computePortfolioSummary } = require('./compliance-engine');
const { canAccessBessRegion, verifyAuditChain, getJwksDocument } = require('./security');
const { sanitizeVaultMeta } = require('./vault-engine');

const UTF8_BOM = Buffer.from([0xef, 0xbb, 0xbf]);
const DOSSIER_STYLE_CSS = [
  '  body { font-family: system-ui, -apple-system, Segoe UI, sans-serif; color: #0f172a; margin: 24px; line-height: 1.45; }',
  '  h1, h2 { color: #78350f; border-bottom: 2px solid #f59e0b; padding-bottom: 4px; }',
  '  .meta { background: #fffbeb; border: 1px solid #fde68a; padding: 12px 16px; border-radius: 8px; margin-bottom: 18px; }',
  '  table { width: 100%; border-collapse: collapse; margin: 12px 0 22px; font-size: 13px; }',
  '  th, td { border: 1px solid #cbd5e1; padding: 8px; text-align: left; }',
  '  th { background: #f8fafc; }',
].join('\n');
const DOSSIER_STYLE_CSP_HASH = `'sha256-${crypto.createHash('sha256').update(DOSSIER_STYLE_CSS, 'utf8').digest('base64')}'`;

function neutralizeFormulaCell(val) {
  const s = val === null || val === undefined ? '' : String(val);
  const flat = s.replace(/\r?\n/g, ' ');
  if (/^[\s\t\r]*[=+\-@]/.test(flat) || /^[\t\r]/.test(flat)) {
    return `'${flat}`;
  }
  return flat;
}

function escapeCsvCell(val) {
  const safe = neutralizeFormulaCell(val);
  if (/[",\r\n]/.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

function buildBomCsvBuffer(headers, rows) {
  const lines = [headers.map(escapeCsvCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(escapeCsvCell).join(','));
  }
  const body = Buffer.from(`${lines.join('\r\n')}\r\n`, 'utf8');
  return Buffer.concat([UTF8_BOM, body]);
}

function escapeHtml(val) {
  return String(val === null || val === undefined ? '' : val)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function exportSitesCsv(state, actor, siteId = null) {
  const sites = (state.sites || []).filter(
    (s) => (!siteId || s.id === siteId) && canAccessBessRegion(actor, s.bessRegion)
  );
  const headers = [
    'SITE_ID',
    'SITE_NAME',
    'INTERCONNECTION_ID',
    'AHJ_PERMIT_ID',
    'UL9540A_REPORT_ID',
    'BESS_REGION',
    'BESS_DOMAIN',
    'CHEMISTRY_TIER',
    'POWER_MW',
    'CAPACITY_MWH',
    'STATUS',
    'GATE_STATUS',
    'CONTROLS_PASSED',
    'OPEN_BLOCKERS',
    'EXPOSURE_USD',
  ];
  const rows = sites.map((s) => {
    const g = evaluateSiteGate(state, s.id);
    return [
      s.id,
      s.name,
      s.interconnectionId,
      s.ahjPermitId,
      s.ul9540aReportId,
      s.bessRegion,
      s.bessDomain,
      s.chemistryTier,
      s.powerMw,
      s.capacityMwh,
      s.status,
      g.status,
      `${g.controlsPassed}/${g.controlsTotal}`,
      g.blockerCount,
      g.exposure.totalExposureUsd,
    ];
  });
  return buildBomCsvBuffer(headers, rows);
}

function exportBessUnitsCsv(state, actor, siteId = null) {
  const units = (state.bessUnits || []).filter(
    (u) => (!siteId || u.siteId === siteId) && canAccessBessRegion(actor, u.bessRegion)
  );
  const headers = [
    'UNIT_ID',
    'SITE_ID',
    'UNIT_TAG',
    'UNIT_NAME',
    'UL9540A_REPORT_ID',
    'OFF_GAS_LFL_PCT',
    'SEPARATION_FT',
    'IEEE1547_PROTOCOL',
    'TLS_VERSION',
    'FIRE_DISCONNECT_TESTED',
    'STATUS',
  ];
  const rows = units.map((u) => [
    u.id,
    u.siteId,
    u.unitTag,
    u.name,
    u.ul9540aReportId,
    `${Number(u.offGasDetectorLflPct || 0)}%`,
    u.separationDistanceFt,
    u.ieee1547CyberProtocol,
    u.tlsVersion,
    u.hardwiredFireDisconnectTested ? 'YES' : 'NO',
    u.status,
  ]);
  return buildBomCsvBuffer(headers, rows);
}

function exportFirmwareInterlocksCsv(state, actor, siteId = null) {
  const items = (state.firmwareInterlocks || []).filter(
    (f) => (!siteId || f.siteId === siteId) && canAccessBessRegion(actor, f.bessRegion)
  );
  const headers = [
    'RECORD_ID',
    'SITE_ID',
    'RECORD_TYPE',
    'TITLE',
    'FIRMWARE_VERSION',
    'BMS_TRIP_MS',
    'CANARY_BLOCK_PCT',
    'CVE_SEVERITY',
    'STATUS',
  ];
  const rows = items.map((f) => [
    f.id,
    f.siteId,
    f.recordType,
    f.title,
    f.firmwareVersion || '',
    f.bmsContactorTripMs || '',
    f.canaryBlockPct || '',
    f.cveSeverity || '',
    f.status,
  ]);
  return buildBomCsvBuffer(headers, rows);
}

function exportIncidentsCsv(state, actor, siteId = null) {
  const items = (state.incidents || []).filter(
    (i) => (!siteId || i.siteId === siteId) && canAccessBessRegion(actor, i.bessRegion)
  );
  const headers = [
    'INCIDENT_ID',
    'SITE_ID',
    'INCIDENT_TYPE',
    'TITLE',
    'BESS_REGION',
    'STATUS',
    'DETECTED_AT',
    'AHJ_FIRE_DEADLINE_AT',
    'UTILITY_ISO_DEADLINE_AT',
    'DOE_NIS2_DEADLINE_AT',
  ];
  const rows = items.map((i) => [
    i.id,
    i.siteId,
    i.incidentType,
    i.title,
    i.bessRegion,
    i.status,
    i.detectedAt,
    i.ahjFireDeadlineAt || '',
    i.utilityIsoDeadlineAt || '',
    i.doeNis2DeadlineAt || '',
  ]);
  return buildBomCsvBuffer(headers, rows);
}

function buildRegulatoryDossierJson(state, actor, siteId) {
  const scope = actor && actor.regionScope ? actor.regionScope : 'ALL';
  const sites = (state.sites || []).filter(
    (s) => (!siteId || s.id === siteId) && canAccessBessRegion(actor, s.bessRegion)
  );
  const gates = sites.map((s) => evaluateSiteGate(state, s.id));
  const summary = computePortfolioSummary(state, scope);
  const auditIntegrity = verifyAuditChain(state.auditLog || []);
  const jwks = getJwksDocument(state);
  const vaultRecords = ((state.vault && state.vault.records) || [])
    .filter((v) => (!siteId || v.siteId === siteId) && canAccessBessRegion(actor, v.bessRegion))
    .map(sanitizeVaultMeta);

  return {
    schema: 'bessforge.nfpa855-ul9540a-ieee1547-dossier/v1',
    generatedAt: new Date().toISOString(),
    generatedBy: actor ? { id: actor.id, name: actor.name, role: actor.role, regionScope: scope } : null,
    summary,
    sites: sites.map((s) => ({
      ...s,
      gate: gates.find((g) => g.siteId === s.id),
    })),
    controls: (state.controls || []).filter(
      (c) => (!siteId || c.siteId === siteId) && canAccessBessRegion(actor, c.bessRegion)
    ),
    bessUnits: (state.bessUnits || []).filter(
      (u) => (!siteId || u.siteId === siteId) && canAccessBessRegion(actor, u.bessRegion)
    ),
    audits: (state.audits || []).filter(
      (a) => (!siteId || a.siteId === siteId) && canAccessBessRegion(actor, a.bessRegion)
    ),
    firmwareInterlocks: (state.firmwareInterlocks || []).filter(
      (f) => (!siteId || f.siteId === siteId) && canAccessBessRegion(actor, f.bessRegion)
    ),
    incidents: (state.incidents || []).filter(
      (i) => (!siteId || i.siteId === siteId) && canAccessBessRegion(actor, i.bessRegion)
    ),
    vendors: (state.vendors || []).filter(
      (v) => (!siteId || v.siteId === siteId) && canAccessBessRegion(actor, v.bessRegion)
    ),
    waivers: (state.waivers || []).filter(
      (w) => (!siteId || w.siteId === siteId) && canAccessBessRegion(actor, w.bessRegion)
    ),
    vaultRecords,
    auditChain: auditIntegrity,
    jwks,
  };
}

function exportDossierHtml(state, actor, siteId) {
  const dossier = buildRegulatoryDossierJson(state, actor, siteId);
  const siteRows = dossier.sites
    .map(
      (s) => `<tr>
        <td>${escapeHtml(s.name)}</td>
        <td>${escapeHtml(s.interconnectionId)}</td>
        <td>${escapeHtml(s.ahjPermitId)}</td>
        <td>${escapeHtml(`${s.powerMw} MW / ${s.capacityMwh} MWh`)}</td>
        <td>${escapeHtml(s.bessRegion)}</td>
        <td><strong>${escapeHtml(s.gate.status)}</strong></td>
        <td>${escapeHtml(`${s.gate.controlsPassed}/${s.gate.controlsTotal}`)}</td>
        <td>${escapeHtml(s.gate.exposure.totalExposureUsd)}</td>
      </tr>`
    )
    .join('');

  const unitRows = dossier.bessUnits
    .map(
      (u) => `<tr>
        <td>${escapeHtml(u.unitTag)}</td>
        <td>${escapeHtml(u.name)}</td>
        <td>${escapeHtml(u.ul9540aReportId)}</td>
        <td>${escapeHtml(`${u.offGasDetectorLflPct}% LFL`)}</td>
        <td>${escapeHtml(`${u.ieee1547CyberProtocol} (${u.tlsVersion})`)}</td>
        <td>${u.hardwiredFireDisconnectTested ? 'TESTED' : 'PENDING'}</td>
        <td>${escapeHtml(u.status)}</td>
      </tr>`
    )
    .join('');

  const incRows = dossier.incidents
    .map(
      (i) => `<tr>
        <td>${escapeHtml(i.title)}</td>
        <td>${escapeHtml(i.incidentType)}</td>
        <td>${escapeHtml(i.status)}</td>
        <td>${escapeHtml(i.detectedAt)}</td>
        <td>${escapeHtml(i.ahjFireDeadlineAt || 'N/A')}</td>
        <td>${escapeHtml(i.doeNis2DeadlineAt || 'N/A')}</td>
      </tr>`
    )
    .join('');

  const ctrlRows = (dossier.controls || [])
    .map(
      (c) => `<tr>
        <td>${escapeHtml(c.siteId)}</td>
        <td>${escapeHtml(c.code)}</td>
        <td>${escapeHtml(c.pillar)}</td>
        <td>${escapeHtml(c.title)}</td>
        <td>${c.nonWaivable ? 'NON-WAIVABLE' : 'Standard'}</td>
        <td><strong>${escapeHtml(c.status)}</strong></td>
      </tr>`
    )
    .join('');

  const auditRows = (dossier.audits || [])
    .map(
      (a) => `<tr>
        <td>${escapeHtml(a.title)}</td>
        <td>${escapeHtml(a.assessor)}</td>
        <td>${a.hmaApprovedByAhj ? 'APPROVED' : 'PENDING'}</td>
        <td>${a.emergencyDisconnectLiveTripPassed ? 'PASS' : 'FAIL'}</td>
        <td>${escapeHtml(a.status)}</td>
      </tr>`
    )
    .join('');

  const fwRows = (dossier.firmwareInterlocks || [])
    .map(
      (f) => `<tr>
        <td>${escapeHtml(f.recordType)}</td>
        <td>${escapeHtml(f.title)}</td>
        <td>${escapeHtml(f.firmwareVersion || (f.bmsContactorTripMs ? `${f.bmsContactorTripMs} ms` : 'N/A'))}</td>
        <td>${escapeHtml(f.status)}</td>
      </tr>`
    )
    .join('');

  const vendorRows = (dossier.vendors || [])
    .map(
      (v) => `<tr>
        <td>${escapeHtml(v.name)}</td>
        <td>${escapeHtml(v.category)}</td>
        <td>${v.ul9540aCertified ? 'YES' : 'NO'}</td>
        <td>${v.iec62443Certified ? 'YES' : 'NO'}</td>
        <td>${escapeHtml(v.status)}</td>
      </tr>`
    )
    .join('');

  const waiverRows = (dossier.waivers || [])
    .map(
      (w) => `<tr>
        <td>${escapeHtml(w.controlCode)}</td>
        <td>${escapeHtml(w.compensatingControl)}</td>
        <td>${escapeHtml(w.expiresAt)}</td>
        <td>${escapeHtml(w.status)}</td>
      </tr>`
    )
    .join('');

  const vaultRows = (dossier.vaultRecords || [])
    .map(
      (v) => `<tr>
        <td>${escapeHtml(v.title)}</td>
        <td>${escapeHtml(v.artifactType)}</td>
        <td>${escapeHtml(`${v.retentionMonths} mo`)}</td>
        <td>${v.legalHold ? 'LEGAL HOLD' : 'Standard'}</td>
        <td>${escapeHtml(v.shredded ? 'SHREDDED' : 'ACTIVE')}</td>
      </tr>`
    )
    .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>BESSForge — NFPA 855, UL 9540A &amp; IEEE 1547-2018 BESS Compliance Dossier</title>
<style>${DOSSIER_STYLE_CSS}</style>
</head>
<body>
  <h1>BESSForge — NFPA 855, UL 9540A &amp; IEEE 1547 Utility Energy Storage Compliance Dossier</h1>
  <div class="meta">
    <div><strong>Schema:</strong> ${escapeHtml(dossier.schema)}</div>
    <div><strong>Generated At:</strong> ${escapeHtml(dossier.generatedAt)}</div>
    <div><strong>Region Scope:</strong> ${escapeHtml(dossier.summary.regionScope)}</div>
    <div><strong>Total Fleet Capacity:</strong> ${escapeHtml(dossier.summary.totalCapacityMwh)} MWh</div>
    <div><strong>Audit Chain Verified:</strong> ${dossier.auditChain.valid ? 'VALID' : 'BROKEN'} (${escapeHtml(dossier.auditChain.count)} entries)</div>
    <div><strong>Total Exposure:</strong> ${escapeHtml(dossier.summary.totalExposureUsd)}</div>
  </div>
  <h2>1. Registered Utility-Scale BESS Sites</h2>
  <table>
    <thead><tr><th>Site</th><th>Interconnection ID</th><th>AHJ Permit</th><th>Capacity</th><th>Region</th><th>Gate</th><th>Controls</th><th>Exposure</th></tr></thead>
    <tbody>${siteRows || '<tr><td colspan="8">No BESS sites in scope</td></tr>'}</tbody>
  </table>
  <h2>2. Mandatory NFPA 855 / UL 9540A / IEEE 1547 Controls Matrix</h2>
  <table>
    <thead><tr><th>Site</th><th>Code</th><th>Pillar</th><th>Requirement</th><th>Statutory</th><th>Status</th></tr></thead>
    <tbody>${ctrlRows || '<tr><td colspan="6">No controls in scope</td></tr>'}</tbody>
  </table>
  <h2>3. Battery Blocks, Off-Gas Interlocks &amp; IEEE 1547 Inverters</h2>
  <table>
    <thead><tr><th>Block Tag</th><th>Name</th><th>UL 9540A Report</th><th>Off-Gas LFL</th><th>OT Protocol</th><th>Fire E-Stop</th><th>Status</th></tr></thead>
    <tbody>${unitRows || '<tr><td colspan="7">No BESS units in scope</td></tr>'}</tbody>
  </table>
  <h2>4. AHJ Commissioning Audits &amp; Signed BMS/Inverter OTA / Interlocks</h2>
  <table>
    <thead><tr><th>Audit Title</th><th>Assessor</th><th>HMA</th><th>E-Stop Trip</th><th>Status</th></tr></thead>
    <tbody>${auditRows || '<tr><td colspan="5">No AHJ commissioning audits recorded</td></tr>'}</tbody>
  </table>
  <table>
    <thead><tr><th>Record Type</th><th>Title</th><th>Version / Trip Latency</th><th>Status</th></tr></thead>
    <tbody>${fwRows || '<tr><td colspan="4">No OTA or thermal interlock records</td></tr>'}</tbody>
  </table>
  <h2>5. Thermal Runaway, Off-Gas &amp; Grid Cyber Incidents</h2>
  <table>
    <thead><tr><th>Incident</th><th>Type</th><th>Status</th><th>Detected At</th><th>AHJ Fire Deadline</th><th>DOE/NIS2 Deadline</th></tr></thead>
    <tbody>${incRows || '<tr><td colspan="6">No incidents recorded</td></tr>'}</tbody>
  </table>
  <h2>6. OEM / EPC Vendors, Alternative Engineering Waivers &amp; AHJ Evidence Vault</h2>
  <table>
    <thead><tr><th>Vendor / OEM</th><th>Category</th><th>UL 9540A</th><th>IEC 62443</th><th>Status</th></tr></thead>
    <tbody>${vendorRows || '<tr><td colspan="5">No vendors recorded</td></tr>'}</tbody>
  </table>
  <table>
    <thead><tr><th>Control</th><th>Compensating Control</th><th>Expires At</th><th>Status</th></tr></thead>
    <tbody>${waiverRows || '<tr><td colspan="4">No alternative waivers recorded</td></tr>'}</tbody>
  </table>
  <table>
    <thead><tr><th>Vault Artifact</th><th>Type</th><th>Retention</th><th>Hold</th><th>Status</th></tr></thead>
    <tbody>${vaultRows || '<tr><td colspan="5">No vault artifacts in scope</td></tr>'}</tbody>
  </table>
</body>
</html>`;
}

module.exports = {
  UTF8_BOM,
  DOSSIER_STYLE_CSP_HASH,
  neutralizeFormulaCell,
  buildBomCsvBuffer,
  escapeHtml,
  exportSitesCsv,
  exportBessUnitsCsv,
  exportFirmwareInterlocksCsv,
  exportIncidentsCsv,
  buildRegulatoryDossierJson,
  exportDossierHtml,
};
