'use strict';

const { evaluateTerminalGate } = require('./compliance-engine');
const { evaluateOtAsset, evaluateComplianceAudit, computeIncidentClocks } = require('./portsec-engine');
const { getJwksDocument, verifyAuditChain } = require('./security');

// OWASP CSV Formula Injection Neutralizer
function csvCell(value) {
  let str = value === null || value === undefined ? '' : String(value);
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

function escapeHtml(value) {
  return String(value === null || value === undefined ? '' : value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function buildPortDossierBundle(state, terminalId) {
  const terminal = (state.terminals || []).find((t) => t.id === terminalId);
  if (!terminal) {
    const err = new Error(`Port terminal "${terminalId}" not found`);
    err.status = 404;
    err.code = 'TERMINAL_NOT_FOUND';
    throw err;
  }

  const gate = evaluateTerminalGate(state, terminalId);
  const controls = (state.controls || []).filter((c) => c.terminalId === terminalId);
  const otAssets = (state.otAssets || [])
    .filter((a) => a.terminalId === terminalId)
    .map((a) => ({
      ...a,
      evaluation: evaluateOtAsset(a),
    }));
  const complianceAudits = (state.complianceAudits || [])
    .filter((r) => r.terminalId === terminalId)
    .map((r) => ({
      ...r,
      evaluation: evaluateComplianceAudit(r),
    }));
  const changePatchItems = (state.changePatchItems || []).filter((m) => m.terminalId === terminalId);
  const incidents = (state.incidents || [])
    .filter((i) => i.terminalId === terminalId)
    .map((i) => ({
      ...i,
      clocks: computeIncidentClocks(i),
    }));
  const craneVendors = (state.craneVendors || []).filter(
    (v) => v.terminalId === terminalId || v.terminalId === 'TERMINAL_ALL'
  );
  const waivers = (state.waivers || []).filter((w) => w.terminalId === terminalId);
  const vaultEvidence = ((state.vault && state.vault.records) || [])
    .filter((r) => r.terminalId === terminalId && !r.shredded)
    .map((r) => ({
      id: r.id,
      artifactType: r.artifactType,
      title: r.title,
      ssiProtected: Boolean(r.ssiProtected),
      sha256: r.sha256,
      retentionUntil: r.retentionUntil,
      legalHold: r.legalHold,
      createdAt: r.createdAt,
    }));

  return {
    schema: 'portsecforge.mtsa-marsec-nis2-dossier/v1',
    standards: terminal.requiredRegimes,
    generatedAt: new Date().toISOString(),
    terminal,
    gate,
    controls,
    otAssets,
    complianceAudits,
    changePatchItems,
    incidents,
    craneVendors,
    waivers,
    vaultEvidence,
    auditChainVerification: verifyAuditChain(state.auditLog || []),
    jwks: getJwksDocument(state),
  };
}

function exportPortDossierHtml(state, terminalId) {
  const bundle = buildPortDossierBundle(state, terminalId);
  const t = bundle.terminal;
  const g = bundle.gate;
  const assetRows = bundle.otAssets
    .map(
      (a) =>
        `<tr><td>${escapeHtml(a.name)}</td><td>${escapeHtml(a.assetClass)}</td><td>${escapeHtml(
          a.vendorName || ''
        )}</td><td>${escapeHtml(a.restrictedOemCrane ? 'RESTRICTED OEM' : 'TRUSTED')}</td><td>${escapeHtml(
          a.externalModemDisabled ? 'MODEM DISABLED' : 'MODEM ACTIVE'
        )}</td><td>${escapeHtml(
          a.itOtDmzSegmented && a.mfaEnforced ? 'DMZ + MFA' : 'UNSEGMENTED'
        )}</td><td>${escapeHtml(a.approvalStatus)}</td></tr>`
    )
    .join('');

  const blockerItems =
    g.blockers.length === 0
      ? '<li>None — Port terminal cleared under USCG MTSA 33 CFR Part 101 Subpart F, MARSEC Directive 105-4 &amp; EU NIS2 gate.</li>'
      : g.blockers.map((b) => `<li><strong>${escapeHtml(b.code)}</strong>: ${escapeHtml(b.message)}</li>`).join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<title>USCG MTSA / MARSEC 105-4 / EU NIS2 Port Cyber Dossier — ${escapeHtml(t.name)}</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; color: #0f172a; margin: 28px; line-height: 1.45; }
  h1 { margin: 0 0 4px 0; font-size: 22px; }
  .meta { color: #475569; font-size: 13px; margin-bottom: 16px; }
  table { width: 100%; border-collapse: collapse; margin: 12px 0 20px; font-size: 13px; }
  th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; }
  th { background: #f1f5f9; }
  .badge { display: inline-block; padding: 3px 9px; border-radius: 999px; font-weight: 700; font-size: 12px; }
  .pass { background: #dcfce7; color: #166534; }
  .blocked { background: #fee2e2; color: #991b1b; }
  @media print { body { margin: 12mm; } }
</style>
</head>
<body>
  <h1>PortSecForge — USCG MTSA / MARSEC 105-4 / EU NIS2 Dossier</h1>
  <div class="meta">
    Terminal: <strong>${escapeHtml(t.name)}</strong> (${escapeHtml(t.unLocode)} / ${escapeHtml(t.mtsaFacilityId)}) |
    Operator: ${escapeHtml(t.operatorName)} | Region: ${escapeHtml(t.portRegion)} |
    Gate: <span class="badge ${g.decision === 'PASS' ? 'pass' : 'blocked'}">${escapeHtml(g.decision)}</span> |
    Exposure: ${escapeHtml(t.financialExposure ? t.financialExposure.totalExposureFormatted : '$0.00')}
  </div>
  <h2>Gate Blockers &amp; Findings</h2>
  <ul>${blockerItems}</ul>
  <h2>STS Crane, RTG &amp; TOS OT Asset Inventory (${bundle.otAssets.length})</h2>
  <table>
    <thead>
      <tr><th>Asset Name</th><th>Class</th><th>Vendor</th><th>OEM Status</th><th>MARSEC 105-4 Modem</th><th>IT/OT DMZ &amp; MFA</th><th>Approval</th></tr>
    </thead>
    <tbody>${assetRows}</tbody>
  </table>
  <h2>Audit Chain Integrity</h2>
  <p>Valid: <strong>${bundle.auditChainVerification.valid ? 'YES' : 'NO'}</strong> | Entries: ${bundle.auditChainVerification.count} | Head SHA-256: <code>${escapeHtml(bundle.auditChainVerification.headHash || '')}</code></p>
</body>
</html>`;
}

function exportOtAssetsCsv(state, terminalIdFilter) {
  const header = [
    'ASSET_ID',
    'TERMINAL_ID',
    'ASSET_NAME',
    'ASSET_CLASS',
    'VENDOR_NAME',
    'RESTRICTED_OEM_CRANE',
    'EXTERNAL_MODEM_DISABLED',
    'IT_OT_DMZ_SEGMENTED',
    'MFA_ENFORCED',
    'FIRMWARE_SHA256',
    'APPROVAL_STATUS',
    'CERTIFICATE_TOKEN',
  ];
  const rows = (state.otAssets || [])
    .filter((a) => !terminalIdFilter || a.terminalId === terminalIdFilter)
    .map((a) => [
      a.id,
      a.terminalId,
      a.name,
      a.assetClass,
      a.vendorName,
      a.restrictedOemCrane ? 'YES' : 'NO',
      a.externalModemDisabled ? 'YES' : 'NO',
      a.itOtDmzSegmented ? 'YES' : 'NO',
      a.mfaEnforced ? 'YES' : 'NO',
      a.signedFirmwareSha256,
      a.approvalStatus,
      a.certificateToken || '',
    ]);
  const csvBody = [header, ...rows].map((r) => r.map(csvCell).join(',')).join('\r\n');
  return Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(csvBody, 'utf8')]);
}

function exportIncidentsCsv(state, terminalIdFilter) {
  const header = [
    'INCIDENT_ID',
    'TERMINAL_ID',
    'CATEGORY',
    'SEVERITY',
    'TITLE',
    'MARSEC_LEVEL',
    'BERTH_SAFE',
    'NRC_STATUS',
    'CISA_NIS2_24H_STATUS',
    'STATUS',
    'DETECTED_AT',
    'CERTIFICATE_TOKEN',
  ];
  const rows = (state.incidents || [])
    .filter((i) => !terminalIdFilter || i.terminalId === terminalIdFilter)
    .map((i) => {
      const clocks = computeIncidentClocks(i);
      return [
        i.id,
        i.terminalId,
        i.category,
        i.severity,
        i.title,
        i.marsecLevel,
        i.berthOperationsSafe ? 'YES' : 'NO',
        clocks.nrcStatus,
        clocks.cisaNis24hStatus,
        i.status,
        i.detectedAt,
        i.certificateToken || '',
      ];
    });
  const csvBody = [header, ...rows].map((r) => r.map(csvCell).join(',')).join('\r\n');
  return Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(csvBody, 'utf8')]);
}

module.exports = {
  csvCell,
  escapeHtml,
  buildPortDossierBundle,
  exportPortDossierHtml,
  exportOtAssetsCsv,
  exportIncidentsCsv,
};
