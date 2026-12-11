'use strict';

const { canAccessRegion } = require('./security');
const { evaluateDeviceReleaseGate } = require('./compliance-engine');

const BOM = '\uFEFF';

function sanitizeCsvCell(raw) {
  let text = raw === null || raw === undefined ? '' : String(raw);
  if (/^[=+\-@\t\r]/.test(text)) {
    text = `'${text}`;
  }
  if (/[",\r\n]/.test(text)) {
    return `"${text.replace(/"/g, '""')}"`;
  }
  return text;
}

function buildCsv(headers, rows) {
  const lines = [headers.map(sanitizeCsvCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(sanitizeCsvCell).join(','));
  }
  return `${BOM}${lines.join('\r\n')}\r\n`;
}

function exportDevicesCsv(state, actor) {
  const devices = (state.devices || []).filter((d) => canAccessRegion(actor, d.region));
  const headers = [
    'DeviceId',
    'Name',
    'Version',
    'Region',
    'UDI_DI',
    'Basic_UDI_DI',
    'EUDAMED_SRN',
    'FDA_Submission',
    'EU_MDR_Class',
    'FDA_Class',
    'IEC_62304_Class',
    'Gate_Decision',
    'Readiness_Pct',
    'Exposure_USD',
  ];
  const rows = devices.map((d) => {
    const g = evaluateDeviceReleaseGate(state, d.id, actor);
    return [
      d.id,
      d.name,
      d.version,
      d.region,
      d.udiDi,
      d.basicUdiDi,
      d.eudamedSrn,
      d.fdaSubmissionId,
      d.classification.euMdrClass,
      d.classification.fdaClass,
      d.classification.iec62304Class,
      g.decision,
      g.readinessPct,
      g.exposure.totalExposureUsd,
    ];
  });
  return buildCsv(headers, rows);
}

function exportRisksCsv(state, actor) {
  const risks = (state.risks || []).filter((r) => canAccessRegion(actor, r.region));
  const headers = [
    'RiskId',
    'DeviceId',
    'Region',
    'HazardCode',
    'HazardTitle',
    'PreScore',
    'PreZone',
    'PostScore',
    'PostZone',
    'MitigationVerified',
    'Status',
  ];
  const rows = risks.map((r) => [
    r.id,
    r.deviceId,
    r.region,
    r.hazardCode,
    r.hazardTitle,
    r.assessment.preScore,
    r.assessment.preZone,
    r.assessment.postScore,
    r.assessment.postZone,
    r.assessment.mitigationVerified ? 'YES' : 'NO',
    r.status,
  ]);
  return buildCsv(headers, rows);
}

function exportVigilanceCsv(state, actor) {
  const reports = (state.vigilanceReports || []).filter((v) => canAccessRegion(actor, v.region));
  const headers = [
    'VigilanceId',
    'DeviceId',
    'Region',
    'Category',
    'Summary',
    'EU_Deadline',
    'FDA_Deadline',
    'FSCA_Required',
    'Status',
  ];
  const rows = reports.map((v) => [
    v.id,
    v.deviceId,
    v.region,
    v.category,
    v.summary,
    v.clock.euDeadlineAt,
    v.clock.fdaDeadlineAt,
    v.fscaRequired ? 'YES' : 'NO',
    v.status,
  ]);
  return buildCsv(headers, rows);
}

function escapeHtml(raw) {
  return String(raw === null || raw === undefined ? '' : raw)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function exportTechFileDossierHtml(state, deviceId, actor) {
  const gate = evaluateDeviceReleaseGate(state, deviceId, actor);
  const device = (state.devices || []).find((d) => d.id === deviceId);
  const controls = (state.controls || []).filter((c) => c.deviceId === deviceId);
  const risks = (state.risks || []).filter((r) => r.deviceId === deviceId);
  const software = (state.softwareReleases || []).filter((s) => s.deviceId === deviceId);
  const vigilance = (state.vigilanceReports || []).filter((v) => v.deviceId === deviceId);
  const esig = device.techFileCert && device.techFileCert.payload ? device.techFileCert.payload.esig : null;

  const ctrlRows = controls
    .map(
      (c) =>
        `<tr><td>${escapeHtml(c.code)}</td><td>${escapeHtml(c.framework)}</td><td>${escapeHtml(c.section)}</td><td>${escapeHtml(c.title)}</td><td>${escapeHtml(c.status)}</td><td>${escapeHtml(c.evidenceRef)}</td></tr>`
    )
    .join('');

  const riskRows = risks
    .map(
      (r) =>
        `<tr><td>${escapeHtml(r.hazardCode)}</td><td>${escapeHtml(r.hazardTitle)}</td><td>${escapeHtml(r.assessment.preScore)} (${escapeHtml(r.assessment.preZone)})</td><td>${escapeHtml(r.assessment.postScore)} (${escapeHtml(r.assessment.postZone)})</td><td>${escapeHtml(r.status)}</td></tr>`
    )
    .join('');

  const esigBlock = esig
    ? `<div class="esig-box"><strong>EU MDR Art. 15 PRRC / 21 CFR §11.50 Electronic Signature Manifestation</strong><br/>Printed Name: ${escapeHtml(esig.printedName)} (${escapeHtml(esig.role)})<br/>Meaning: ${escapeHtml(esig.signatureMeaning)}<br/>Signed UTC: ${escapeHtml(esig.signedAt)}<br/>Ed25519 KID: ${escapeHtml(device.techFileCert.kid)}</div>`
    : `<div class="esig-box"><strong>Electronic Signature Manifestation:</strong> Pending Dual-Control PRRC Certification</div>`;

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>EU MDR Annex II / FDA 510(k) Technical File Dossier — ${escapeHtml(device.name)}</title>
<style>
  body { font-family: Arial, sans-serif; color: #0f172a; margin: 28px; font-size: 12px; }
  h1 { font-size: 18px; border-bottom: 2px solid #0f172a; padding-bottom: 6px; }
  h2 { font-size: 14px; margin-top: 18px; color: #1e3a8a; }
  table { width: 100%; border-collapse: collapse; margin-top: 8px; }
  th, td { border: 1px solid #cbd5e1; padding: 6px; text-align: left; }
  th { background: #f1f5f9; }
  .meta-grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 8px; margin: 12px 0; }
  .card { border: 1px solid #cbd5e1; padding: 8px; background: #f8fafc; }
  .esig-box { border: 2px solid #0f766e; background: #f0fdfa; padding: 10px; margin-top: 12px; }
</style>
</head>
<body>
  <h1>MDRForge — EU MDR (EU 2017/745) Annex II &amp; FDA 510(k)/QMSR Technical File Dossier</h1>
  <div class="meta-grid">
    <div class="card"><strong>Device:</strong> ${escapeHtml(device.name)} (${escapeHtml(device.version)})<br/><strong>Manufacturer:</strong> ${escapeHtml(device.manufacturerName)}<br/><strong>PRRC (Art. 15):</strong> ${escapeHtml(device.prrcName)}</div>
    <div class="card"><strong>GS1 UDI-DI:</strong> ${escapeHtml(device.udiDi)}<br/><strong>Basic UDI-DI (GMN):</strong> ${escapeHtml(device.basicUdiDi)}<br/><strong>EUDAMED SRN:</strong> ${escapeHtml(device.eudamedSrn)} | <strong>FDA:</strong> ${escapeHtml(device.fdaSubmissionId)}</div>
    <div class="card"><strong>EU MDR Class:</strong> ${escapeHtml(device.classification.euMdrClass)} (${escapeHtml(device.classification.euMdrRule)})<br/><strong>FDA Class:</strong> ${escapeHtml(device.classification.fdaClass)} | <strong>IEC 62304:</strong> ${escapeHtml(device.classification.iec62304Class)}</div>
    <div class="card"><strong>Release Gate:</strong> ${escapeHtml(gate.decision)} (${escapeHtml(gate.readinessPct)}%)<br/><strong>Exposure Estimate:</strong> ${escapeHtml(gate.exposure.totalExposureUsd)}<br/><strong>Retention Mandate:</strong> ${escapeHtml(device.classification.retentionYears)} Years (EU MDR Art. 10(8))</div>
  </div>
  ${esigBlock}
  <h2>1. EU MDR Annex I GSPR &amp; FDA QMSR (21 CFR 820) Compliance Matrix (${controls.length} Controls)</h2>
  <table>
    <thead><tr><th>Code</th><th>Framework</th><th>Section</th><th>Requirement</th><th>Status</th><th>Evidence</th></tr></thead>
    <tbody>${ctrlRows}</tbody>
  </table>
  <h2>2. ISO 14971:2019 Risk Management &amp; FMEA Summary (${risks.length} Hazards)</h2>
  <table>
    <thead><tr><th>Hazard</th><th>Title</th><th>Pre-Mitigation</th><th>Residual Risk</th><th>Status</th></tr></thead>
    <tbody>${riskRows || '<tr><td colspan="5">No hazards recorded</td></tr>'}</tbody>
  </table>
  <h2>3. IEC 62304 Software Releases (${software.length}) &amp; Art. 87 Vigilance Reports (${vigilance.length})</h2>
  <p>Certified Software Releases: ${software.filter((s) => s.status === 'CERTIFIED').length} | Open Vigilance Incidents: ${vigilance.filter((v) => v.status !== 'CLOSED').length}</p>
</body>
</html>`;
}

module.exports = {
  sanitizeCsvCell,
  buildCsv,
  exportDevicesCsv,
  exportRisksCsv,
  exportVigilanceCsv,
  escapeHtml,
  exportTechFileDossierHtml,
};
