'use strict';

const { escapeHtml, csvSafeCell, canAccessJurisdiction, getJwksDocument, verifyAuditChain } = require('./security');
const { getFabDetails, getFabOrThrow } = require('./compliance-engine');
const { computeIncidentDeadline } = require('./semisec-engine');

const UTF8_BOM = Buffer.from([0xef, 0xbb, 0xbf]);

function buildRegulatoryDossierJson(state, fabId) {
  const details = getFabDetails(state, fabId);
  return {
    schema: 'semisecforge.semi-e187-e188-fab-dossier/v1',
    generatedAt: new Date().toISOString(),
    fab: details.fab,
    moveInGate: details.gate,
    controls: details.controls,
    tools: details.tools,
    mfeiAudits: details.mfeiAudits,
    patches: details.patches,
    incidents: details.incidents,
    vendors: details.vendors,
    waivers: details.waivers,
    certificates: details.certificates,
    auditIntegrity: verifyAuditChain(state),
    jwks: getJwksDocument(state),
  };
}

function buildPrintableHtmlDossier(state, fabId) {
  const d = getFabDetails(state, fabId);
  const toolRows = d.tools
    .map(
      (t) =>
        `<tr><td>${escapeHtml(t.equipmentId)}</td><td>${escapeHtml(t.toolName)}</td><td>${escapeHtml(t.toolType)}</td><td>${escapeHtml(t.controllerOs)}</td><td>${escapeHtml(t.hsmsCryptoSuite)}</td><td>${escapeHtml(t.status)}</td></tr>`
    )
    .join('');
  const incidentRows = d.incidents
    .map(
      (i) =>
        `<tr><td>${escapeHtml(i.id)}</td><td>${escapeHtml(i.severity)}</td><td>${escapeHtml(i.title)}</td><td>${escapeHtml(i.status)}</td><td>${escapeHtml(i.regulatorReference || 'PENDING')}</td></tr>`
    )
    .join('');
  const controlRows = d.controls
    .map(
      (c) =>
        `<tr><td>${escapeHtml(c.code)}</td><td>${escapeHtml(c.pillar)}</td><td>${escapeHtml(c.title)}</td><td>${escapeHtml(c.status)}</td></tr>`
    )
    .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>SemiSecForge SEMI E187/E188 Regulatory Dossier — ${escapeHtml(d.fab.name)}</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; color: #0f172a; margin: 24px; line-height: 1.45; }
  h1, h2 { color: #0b2545; border-bottom: 1px solid #cbd5e1; padding-bottom: 4px; }
  .badge { display: inline-block; padding: 4px 10px; border-radius: 4px; font-weight: 700; color: #fff; background: ${d.gate.cleared ? '#047857' : '#b91c1c'}; }
  table { width: 100%; border-collapse: collapse; margin: 12px 0 20px; font-size: 13px; }
  th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; }
  th { background: #f1f5f9; }
</style>
</head>
<body>
  <h1>SEMI E187 / E188 &amp; IEC 62443 Cleanroom Security Dossier</h1>
  <p><strong>Fab Facility:</strong> ${escapeHtml(d.fab.name)} (${escapeHtml(d.fab.siteRegistrationId)})</p>
  <p><strong>Jurisdiction:</strong> ${escapeHtml(d.fab.jurisdiction)} | <strong>Tier:</strong> ${escapeHtml(d.gate.riskTier)} | <strong>Gate:</strong> <span class="badge">${escapeHtml(d.gate.gateStatus)}</span></p>
  <p><strong>Financial Exposure (USD):</strong> $${escapeHtml(d.gate.financialExposure.totalExposureUsd)} (Wafer Downtime: $${escapeHtml(d.gate.financialExposure.waferDowntimeExposureUsd)} | Foundry MSA: $${escapeHtml(d.gate.financialExposure.foundryMsaPenaltyUsd)})</p>
  <h2>1. Mandatory SEMI E187 / E188 Controls (${escapeHtml(d.gate.controlsImplemented)}/${escapeHtml(d.gate.controlsTotal)})</h2>
  <table><thead><tr><th>Code</th><th>Pillar</th><th>Title</th><th>Status</th></tr></thead><tbody>${controlRows}</tbody></table>
  <h2>2. Cleanroom Wafer-Tool Inventory (${d.tools.length})</h2>
  <table><thead><tr><th>EQPID</th><th>Tool Name</th><th>Type</th><th>Controller OS</th><th>HSMS Crypto</th><th>Status</th></tr></thead><tbody>${toolRows}</tbody></table>
  <h2>3. Cleanroom Cyber Incidents (${d.incidents.length})</h2>
  <table><thead><tr><th>ID</th><th>Severity</th><th>Title</th><th>Status</th><th>Regulator Ref</th></tr></thead><tbody>${incidentRows}</tbody></table>
</body>
</html>`;
}

function exportFabToolsCsv(state, actor, fabId = null) {
  if (fabId) getFabOrThrow(state, fabId);
  const header = [
    'TOOL_ID',
    'FAB_ID',
    'JURISDICTION',
    'EQUIPMENT_ID',
    'TOOL_NAME',
    'TOOL_TYPE',
    'OEM_VENDOR',
    'CONTROLLER_OS',
    'HSMS_CRYPTO_SUITE',
    'STATUS',
  ].join(',');

  const lines = [header];
  for (const t of state.tools || []) {
    if (fabId && t.fabId !== fabId) continue;
    const fab = (state.fabs || []).find((f) => f.id === t.fabId);
    if (!fab) continue;
    if (actor && !canAccessJurisdiction(actor, fab.jurisdiction)) continue;
    lines.push(
      [
        csvSafeCell(t.id),
        csvSafeCell(t.fabId),
        csvSafeCell(fab.jurisdiction),
        csvSafeCell(t.equipmentId),
        csvSafeCell(t.toolName),
        csvSafeCell(t.toolType),
        csvSafeCell(t.oemVendor),
        csvSafeCell(t.controllerOs),
        csvSafeCell(t.hsmsCryptoSuite),
        csvSafeCell(t.status),
      ].join(',')
    );
  }
  return Buffer.concat([UTF8_BOM, Buffer.from(`${lines.join('\r\n')}\r\n`, 'utf8')]);
}

function exportIncidentsCsv(state, actor, fabId = null) {
  if (fabId) getFabOrThrow(state, fabId);
  const header = [
    'INCIDENT_ID',
    'FAB_ID',
    'JURISDICTION',
    'EQUIPMENT_ID',
    'SEVERITY',
    'TITLE',
    'STATUS',
    'STATUTORY_WINDOW_H',
    'OVERDUE',
    'REGULATOR_REF',
  ].join(',');

  const lines = [header];
  for (const i of state.incidents || []) {
    if (fabId && i.fabId !== fabId) continue;
    const fab = (state.fabs || []).find((f) => f.id === i.fabId);
    if (!fab) continue;
    if (actor && !canAccessJurisdiction(actor, fab.jurisdiction)) continue;
    const dl = computeIncidentDeadline(i);
    lines.push(
      [
        csvSafeCell(i.id),
        csvSafeCell(i.fabId),
        csvSafeCell(fab.jurisdiction),
        csvSafeCell(i.equipmentId || ''),
        csvSafeCell(i.severity),
        csvSafeCell(i.title),
        csvSafeCell(i.status),
        csvSafeCell(dl.statutoryWindowHours),
        csvSafeCell(dl.overdue ? 'YES' : 'NO'),
        csvSafeCell(i.regulatorReference || ''),
      ].join(',')
    );
  }
  return Buffer.concat([UTF8_BOM, Buffer.from(`${lines.join('\r\n')}\r\n`, 'utf8')]);
}

module.exports = {
  buildRegulatoryDossierJson,
  buildPrintableHtmlDossier,
  exportFabToolsCsv,
  exportIncidentsCsv,
};
