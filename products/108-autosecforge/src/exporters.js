'use strict';

const { canAccessRegion, verifyAuditChain } = require('./security');
const { evaluateProgramGate } = require('./compliance-engine');

const UTF8_BOM = '\uFEFF';

function sanitizeCsvCell(val) {
  let str = val === null || val === undefined ? '' : String(val);
  // Prevent CSV formula injection (=, +, -, @, tab, CR)
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

function toCsv(headers, rows) {
  const lines = [headers.map(sanitizeCsvCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(sanitizeCsvCell).join(','));
  }
  return `${UTF8_BOM}${lines.join('\r\n')}\r\n`;
}

function escapeHtml(value) {
  return String(value === null || value === undefined ? '' : value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function exportProgramsCsv(state, actor) {
  const progs = (state.programs || []).filter((p) => canAccessRegion(actor, p.region));
  const headers = [
    'ProgramID',
    'ProgramName',
    'OEM',
    'Region',
    'Category',
    'ReferenceVIN',
    'EMark',
    'RXSWIN',
    'FleetSize',
    'CSMSCertified',
    'GateDecision',
    'BlockersCount',
    'ExposureEUR',
  ];
  const rows = progs.map((p) => {
    const gate = evaluateProgramGate(state, p.id);
    return [
      p.id,
      p.name,
      p.oemName,
      p.region,
      p.uneceCategory,
      p.referenceVin,
      p.eMark,
      p.rxswin,
      p.fleetSize,
      p.csmsCertified ? 'YES' : 'NO',
      gate.decision,
      gate.blockers.length,
      gate.financialExposure.totalExposureEur,
    ];
  });
  return toCsv(headers, rows);
}

function exportTaraRegisterCsv(state, actor, scopedProgramIds = null) {
  const allowedSet = scopedProgramIds ? new Set(scopedProgramIds) : null;
  const threats = (state.taraThreats || []).filter((t) => {
    if (allowedSet && !allowedSet.has(t.programId)) return false;
    return !actor || canAccessRegion(actor, t.region);
  });
  const headers = [
    'TaraID',
    'ProgramID',
    'Asset',
    'R155Category',
    'AttackVector',
    'OverallImpact',
    'PreFeasibility',
    'PreRisk',
    'ResidualRisk',
    'CAL',
    'Treatment',
    'R155Mitigations',
    'Status',
  ];
  const rows = threats.map((t) => [
    t.id,
    t.programId,
    t.assetName,
    t.r155Category,
    t.evaluation.attackVector,
    t.evaluation.impact.overall,
    t.evaluation.preMitigation.feasibility,
    t.evaluation.preMitigation.riskValue,
    t.evaluation.effectiveRiskValue,
    t.evaluation.cal,
    t.evaluation.riskTreatment,
    (t.r155Mitigations || []).join(';'),
    t.status,
  ]);
  return toCsv(headers, rows);
}

function exportRxswinOtaCsv(state, actor, scopedProgramIds = null) {
  const allowedSet = scopedProgramIds ? new Set(scopedProgramIds) : null;
  const otas = (state.otaPackages || []).filter((o) => {
    if (allowedSet && !allowedSet.has(o.programId)) return false;
    return !actor || canAccessRegion(actor, o.region);
  });
  const headers = [
    'OtaID',
    'ProgramID',
    'EcuTarget',
    'RXSWIN',
    'PreviousRXSWIN',
    'PrevSecVer',
    'SecVer',
    'MinBatterySoC',
    'StandstillRequired',
    'RollbackTested',
    'IntegrityPassed',
    'Status',
    'ImageSHA256',
  ];
  const rows = otas.map((o) => [
    o.id,
    o.programId,
    o.ecuTarget,
    o.rxswin,
    o.previousRxswin,
    o.previousSecurityVersion,
    o.securityVersion,
    o.minBatterySocPercent,
    o.requiresStandstillSafeState ? 'YES' : 'NO',
    o.rollbackTested ? 'YES' : 'NO',
    o.integrityCheck && o.integrityCheck.passed ? 'PASS' : 'FAIL',
    o.status,
    o.imageSha256,
  ]);
  return toCsv(headers, rows);
}

function exportPsirtIncidentsCsv(state, actor, scopedProgramIds = null) {
  const allowedSet = scopedProgramIds ? new Set(scopedProgramIds) : null;
  const incs = (state.psirtIncidents || []).filter((i) => {
    if (allowedSet && !allowedSet.has(i.programId)) return false;
    return !actor || canAccessRegion(actor, i.region);
  });
  const headers = [
    'IncidentID',
    'ProgramID',
    'CVE',
    'EcuAffected',
    'Severity',
    'CVSS',
    'ActivelyExploited',
    'FleetPatchedPercent',
    'TaaNotifyDeadline',
    'Status',
    'Summary',
  ];
  const rows = incs.map((i) => [
    i.id,
    i.programId,
    i.cveId,
    i.ecuAffected,
    i.severity,
    i.cvssScore,
    i.activelyExploited ? 'YES' : 'NO',
    i.fleetPatchedPercent,
    i.taaNotifyDeadlineAt,
    i.status,
    i.summary,
  ]);
  return toCsv(headers, rows);
}

function buildTypeApprovalBundle(state, programId) {
  const prog = (state.programs || []).find((p) => p.id === programId);
  if (!prog) {
    const err = new Error(`Vehicle program "${programId}" not found`);
    err.status = 404;
    err.code = 'PROGRAM_NOT_FOUND';
    throw err;
  }
  const gate = evaluateProgramGate(state, prog.id);
  const controls = (state.controls || []).filter((c) => c.programId === prog.id);
  const tara = (state.taraThreats || []).filter((t) => t.programId === prog.id);
  const ota = (state.otaPackages || []).filter((o) => o.programId === prog.id);
  const suppliers = (state.supplierCias || []).filter((s) => s.programId === prog.id);
  const pentests = (state.pentests || []).filter((p) => p.programId === prog.id);
  const incidents = (state.psirtIncidents || []).filter((i) => i.programId === prog.id);
  const auditCheck = verifyAuditChain(state.auditLog || []);

  return {
    schema: 'UNECE-R155-R156-ISO21434-TYPE-APPROVAL-BUNDLE-V1',
    generatedAt: new Date().toISOString(),
    program: {
      id: prog.id,
      name: prog.name,
      oemName: prog.oemName,
      region: prog.region,
      uneceCategory: prog.uneceCategory,
      referenceVin: prog.referenceVin,
      eMark: prog.eMark,
      rxswin: prog.rxswin,
      fleetSize: prog.fleetSize,
      csmsCertified: prog.csmsCertified,
      csmsCertExpiresAt: prog.csmsCertExpiresAt,
      csmsCertToken: prog.csmsCertToken,
      csmsEsig: prog.csmsEsig || null,
    },
    gate,
    controls,
    tara,
    ota,
    suppliers,
    pentests,
    incidents,
    auditIntegrity: auditCheck,
  };
}

function renderAuditDossierHtml(state, programId) {
  const bundle = buildTypeApprovalBundle(state, programId);
  const p = bundle.program;
  const g = bundle.gate;

  const controlsHtml = bundle.controls
    .map(
      (c) => `<tr>
        <td>${escapeHtml(c.code)}</td>
        <td>${escapeHtml(c.standard)}</td>
        <td>${escapeHtml(c.title)}</td>
        <td><strong>${escapeHtml(c.status)}</strong></td>
        <td>${escapeHtml(c.evidenceRef || '—')}</td>
      </tr>`
    )
    .join('');

  const taraHtml = bundle.tara
    .map(
      (t) => `<tr>
        <td>${escapeHtml(t.assetName)}</td>
        <td>${escapeHtml(t.r155Category)}</td>
        <td>${escapeHtml(t.evaluation.cal)}</td>
        <td>${escapeHtml(t.evaluation.preMitigation.riskValue)} &rarr; ${escapeHtml(t.evaluation.effectiveRiskValue)}</td>
        <td>${escapeHtml((t.r155Mitigations || []).join(', ') || 'None')}</td>
        <td>${escapeHtml(t.status)}</td>
      </tr>`
    )
    .join('');

  const esigBlock = p.csmsEsig
    ? `<div class="esig-box">
        <strong>ISO/SAE 21434 CSMS Electronic Signature Manifestation:</strong><br/>
        Printed Name: ${escapeHtml(p.csmsEsig.printedName)} (${escapeHtml(p.csmsEsig.role)})<br/>
        Meaning: ${escapeHtml(p.csmsEsig.signatureMeaning)} | Signed At: ${escapeHtml(p.csmsEsig.signedAt)}
      </div>`
    : '<div class="esig-box"><strong>CSMS Certificate Status:</strong> Pending Dual-Control CSMS Officer Sign-Off</div>';

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>AutoSecForge Type-Approval Dossier — ${escapeHtml(p.name)}</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; color: #0f172a; margin: 24px; line-height: 1.45; }
  h1, h2 { color: #0f172a; border-bottom: 2px solid #0284c7; padding-bottom: 4px; }
  .meta-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; background: #f8fafc; padding: 12px; border: 1px solid #cbd5e1; border-radius: 6px; margin-bottom: 16px; }
  .badge-pass { background: #16a34a; color: #fff; padding: 3px 10px; border-radius: 4px; font-weight: 700; }
  .badge-blocked { background: #dc2626; color: #fff; padding: 3px 10px; border-radius: 4px; font-weight: 700; }
  table { width: 100%; border-collapse: collapse; margin: 12px 0 20px; font-size: 13px; }
  th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; }
  th { background: #e2e8f0; }
  .esig-box { background: #eff6ff; border: 1px solid #93c5fd; padding: 10px; border-radius: 6px; margin: 12px 0; font-size: 13px; }
  .footer { margin-top: 24px; font-size: 12px; color: #475569; border-top: 1px solid #cbd5e1; padding-top: 8px; }
</style>
</head>
<body>
  <h1>UNECE R155 / R156 &amp; ISO/SAE 21434 Type-Approval Dossier</h1>
  <div class="meta-grid">
    <div><strong>Program:</strong> ${escapeHtml(p.name)}</div>
    <div><strong>OEM:</strong> ${escapeHtml(p.oemName)}</div>
    <div><strong>Gate Decision:</strong> <span class="${g.decision === 'PASS' ? 'badge-pass' : 'badge-blocked'}">${escapeHtml(g.decision)}</span></div>
    <div><strong>Reference VIN:</strong> ${escapeHtml(p.referenceVin)}</div>
    <div><strong>UNECE E-Mark:</strong> ${escapeHtml(p.eMark)}</div>
    <div><strong>Current RXSWIN:</strong> ${escapeHtml(p.rxswin)}</div>
    <div><strong>Region / Category:</strong> ${escapeHtml(p.region)} / ${escapeHtml(p.uneceCategory)}</div>
    <div><strong>Fleet Size:</strong> ${escapeHtml(p.fleetSize)}</div>
    <div><strong>Recall Exposure:</strong> EUR ${escapeHtml(g.financialExposure.totalExposureEur)}</div>
  </div>
  ${esigBlock}
  <h2>1. ISO/SAE 21434 &amp; UNECE R155/R156 Baseline Controls (${escapeHtml(g.controlsSummary.passed)}/${escapeHtml(g.controlsSummary.total)} PASS)</h2>
  <table>
    <thead><tr><th>Code</th><th>Standard</th><th>Control Title</th><th>Status</th><th>Evidence Ref</th></tr></thead>
    <tbody>${controlsHtml}</tbody>
  </table>
  <h2>2. Clause 15 TARA &amp; R155 Annex 5 Threat Matrix</h2>
  <table>
    <thead><tr><th>Asset</th><th>R155 Cat</th><th>CAL</th><th>Pre &rarr; Residual Risk</th><th>Mitigations</th><th>Status</th></tr></thead>
    <tbody>${taraHtml || '<tr><td colspan="6">No TARA entries recorded</td></tr>'}</tbody>
  </table>
  <div class="footer">
    SHA-256 Audit Chain Verified: <strong>${bundle.auditIntegrity.valid ? 'VALID' : 'TAMPERED'}</strong> (${escapeHtml(bundle.auditIntegrity.count)} entries, head ${escapeHtml(bundle.auditIntegrity.headHash || 'N/A')}) | Generated ${escapeHtml(bundle.generatedAt)}
  </div>
</body>
</html>`;
}

module.exports = {
  UTF8_BOM,
  sanitizeCsvCell,
  escapeHtml,
  exportProgramsCsv,
  exportTaraRegisterCsv,
  exportRxswinOtaCsv,
  exportPsirtIncidentsCsv,
  buildTypeApprovalBundle,
  renderAuditDossierHtml,
};
