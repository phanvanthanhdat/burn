'use strict';

const { evaluateTerminalGate } = require('./compliance-engine');
const { evaluateOtAsset, evaluateCspAudit } = require('./portsec-engine');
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
    const err = new Error(`Maritime port terminal "${terminalId}" not found`);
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
  const cspAudits = (state.cspAudits || [])
    .filter((r) => r.terminalId === terminalId)
    .map((r) => ({
      ...r,
      evaluation: evaluateCspAudit(r),
    }));
  const remotePatchItems = (state.remotePatchItems || []).filter((m) => m.terminalId === terminalId);
  const incidents = (state.incidents || []).filter((i) => i.terminalId === terminalId);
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
    schema: 'portsecforge.mtsa-isps-csp-dossier/v1',
    standards: terminal.requiredRegimes,
    generatedAt: new Date().toISOString(),
    terminal,
    gate,
    controls,
    otAssets,
    cspAudits,
    remotePatchItems,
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
        )}</td><td>${escapeHtml(
          a.cellularModemIsolated ? 'MODEM ISOLATED' : 'UNMANAGED MODEM'
        )}</td><td>${escapeHtml(
          a.otVlanSegmented ? 'OT VLAN AIR-GAP' : 'UNSEGMENTED'
        )}</td><td>${escapeHtml(a.approvalStatus)}</td></tr>`
    )
    .join('');

  const blockerItems =
    g.blockers.length === 0
      ? '<li>None — Maritime port terminal cleared under USCG 33 CFR 101 Subpart F / MARSEC Directive 105-4 &amp; ISPS CSP gate.</li>'
      : g.blockers.map((b) => `<li><strong>${escapeHtml(b.code)}</strong>: ${escapeHtml(b.message)}</li>`).join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<title>USCG MTSA 33 CFR 101 Subpart F &amp; ISPS Port Cyber Dossier — ${escapeHtml(t.name)}</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; color: #0f172a; margin: 28px; line-height: 1.45; }
  h1 { margin: 0 0 4px 0; font-size: 22px; }
  .meta { color: #475569; font-size: 13px; margin-bottom: 16px; }
  table { width: 100%; border-collapse: collapse; margin: 12px 0 20px; font-size: 13px; }
  th, td { border: 1px solid #cbd5e1; padding: 7px 10px; text-align: left; }
  th { background: #f1f5f9; }
  .badge { display: inline-block; padding: 3px 8px; border-radius: 999px; font-weight: 700; font-size: 12px; background: #e2e8f0; }
</style>
</head>
<body>
  <h1>USCG MTSA 33 CFR 101 Subpart F / MARSEC Directive 105-4 &amp; ISPS Port Cyber Dossier</h1>
  <div class="meta">
    Terminal: <strong>${escapeHtml(t.name)}</strong> (${escapeHtml(t.id)}) |
    UN/LOCODE: <strong>${escapeHtml(t.unLocode)}</strong> |
    IMO GISIS: <strong>${escapeHtml(t.imoGisisId)}</strong> |
    USCG FSP: <strong>${escapeHtml(t.uscgFspId)}</strong> |
    Region: <strong>${escapeHtml(t.portRegion)}</strong> |
    Decision: <span class="badge">${escapeHtml(g.decision)}</span>
  </div>
  <p><strong>CSP Tier:</strong> ${escapeHtml(t.cspTier)} |
     <strong>Active Berths / STS Cranes:</strong> ${escapeHtml(t.activeBerths)} berth(s) / ${escapeHtml(t.stsCraneCount)} STS crane(s) (${escapeHtml(t.foreignManufacturedCranes)} MARSEC 105-4) |
     <strong>Controls Verified:</strong> ${escapeHtml(g.controlsVerified)}/${escapeHtml(g.controlsTotal)} (${escapeHtml(g.controlScorePct)}%) |
     <strong>Estimated Berth Demurrage &amp; MTSA Civil Penalty Exposure:</strong> ${escapeHtml(g.exposure.totalExposureFormatted)}</p>
  <h2>STS/RTG Cranes &amp; TOS OT Asset Isolation Matrix</h2>
  <table>
    <thead><tr><th>OT Asset Name</th><th>Asset Class</th><th>OEM Vendor</th><th>Cellular Modem</th><th>OT VLAN</th><th>Status</th></tr></thead>
    <tbody>${assetRows}</tbody>
  </table>
  <h2>Open Gate Blockers</h2>
  <ul>${blockerItems}</ul>
  <p style="font-size:12px;color:#64748b;">Audit Chain: ${escapeHtml(
    bundle.auditChainVerification.valid ? 'VALID' : 'BROKEN'
  )} (${escapeHtml(bundle.auditChainVerification.count)} entries) | Generated ${escapeHtml(bundle.generatedAt)}</p>
</body>
</html>`;
}

function exportOtAssetsCsv(state, regionScope = 'ALL') {
  const scope = String(regionScope || 'ALL').toUpperCase();
  const terminalsById = new Map((state.terminals || []).map((t) => [t.id, t]));
  const rows = [
    [
      'ASSET_ID',
      'TERMINAL_ID',
      'TERMINAL_NAME',
      'UN_LOCODE',
      'IMO_GISIS_ID',
      'PORT_REGION',
      'ASSET_NAME',
      'ASSET_CLASS',
      'VENDOR_NAME',
      'FOREIGN_MANUFACTURED_CRANE',
      'CELLULAR_MODEM_ISOLATED',
      'OEM_REMOTE_ACCESS_DISABLED',
      'OT_VLAN_SEGMENTED',
      'MFA_ENFORCED',
      'PLC_RUN_SWITCH_LOCKED',
      'USB_PORTS_LOCKED',
      'APPROVAL_STATUS',
      'FIRMWARE_SHA256',
    ],
  ];

  for (const a of state.otAssets || []) {
    const term = terminalsById.get(a.terminalId);
    const region = (term && term.portRegion) || a.portRegion || 'USCG_PACIFIC_AREA';
    if (scope !== 'ALL' && String(region).toUpperCase() !== scope) continue;
    rows.push([
      a.id,
      a.terminalId,
      term ? term.name : '',
      term ? term.unLocode : '',
      term ? term.imoGisisId : '',
      region,
      a.name,
      a.assetClass,
      a.vendorName || '',
      a.foreignManufacturedCrane ? 'YES' : 'NO',
      a.cellularModemIsolated ? 'YES' : 'NO',
      a.oemRemoteAccessDisabled ? 'YES' : 'NO',
      a.otVlanSegmented ? 'YES' : 'NO',
      a.mfaEnforced ? 'YES' : 'NO',
      a.plcRunSwitchLocked ? 'YES' : 'NO',
      a.usbPortsLocked ? 'YES' : 'NO',
      a.approvalStatus,
      a.firmwareSha256 || '',
    ]);
  }

  return `\uFEFF${rows.map((r) => r.map(csvCell).join(',')).join('\n')}`;
}

function exportIncidentsCsv(state, regionScope = 'ALL') {
  const scope = String(regionScope || 'ALL').toUpperCase();
  const rows = [
    [
      'INCIDENT_ID',
      'TERMINAL_ID',
      'PORT_REGION',
      'CATEGORY',
      'NOTIFICATION_TIER',
      'SEVERITY',
      'STATUS',
      'DETECTED_AT',
      'NRC_NOTIFIED_AT',
      'SAFE_BERTH_STOP_VERIFIED',
      'SUMMARY',
    ],
  ];

  for (const inc of state.incidents || []) {
    if (scope !== 'ALL' && String(inc.portRegion || '').toUpperCase() !== scope) continue;
    rows.push([
      inc.id,
      inc.terminalId,
      inc.portRegion,
      inc.category,
      inc.notificationTier,
      inc.severity,
      inc.status,
      inc.detectedAt,
      inc.nrcNotifiedAt || '',
      inc.safeBerthStopVerified ? 'YES' : 'NO',
      inc.summary || '',
    ]);
  }

  return `\uFEFF${rows.map((r) => r.map(csvCell).join(',')).join('\n')}`;
}

module.exports = {
  csvCell,
  escapeHtml,
  buildPortDossierBundle,
  exportPortDossierHtml,
  exportOtAssetsCsv,
  exportIncidentsCsv,
};
