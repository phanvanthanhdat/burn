'use strict';

const { csvCell, escapeHtml, canAccessSiteScope } = require('./security');
const { evaluateGxPGate, compileVsrDossier } = require('./compliance-engine');

const UTF8_BOM = '\uFEFF';

function exportRtmCsv(state, actor, systemId = null) {
  const systems = (state.systems || []).filter(
    (s) => canAccessSiteScope(actor, s.siteScope) && (!systemId || s.id === systemId)
  );
  const allowedIds = new Set(systems.map((s) => s.id));
  const protocols = (state.protocols || []).filter((p) => allowedIds.has(p.systemId));

  const headers = [
    'System ID',
    'Site Scope',
    'Protocol ID',
    'Protocol Number',
    'Phase',
    'URS ID',
    'Test Case ID',
    'Scripted',
    'Step Status',
    'QA Approved',
    'QA Signer',
    'Signed At UTC',
  ];
  const rows = [headers.map(csvCell).join(',')];

  for (const prt of protocols) {
    for (const tc of prt.testCases || []) {
      rows.push(
        [
          prt.systemId,
          prt.siteScope,
          prt.id,
          prt.protocolNumber,
          prt.phase,
          tc.ursId,
          tc.tcId,
          tc.scripted ? 'YES' : 'NO',
          tc.stepStatus,
          prt.qaApproved ? 'APPROVED' : 'PENDING',
          prt.esigManifestation ? prt.esigManifestation.signerPrintedName : '',
          prt.qaApprovedAt || '',
        ]
          .map(csvCell)
          .join(',')
      );
    }
  }
  return UTF8_BOM + rows.join('\r\n') + '\r\n';
}

function exportCapaRegisterCsv(state, actor, systemId = null) {
  const capas = (state.capas || []).filter(
    (c) => canAccessSiteScope(actor, c.siteScope) && (!systemId || c.systemId === systemId)
  );

  const headers = [
    'CAPA ID',
    'System ID',
    'Site Scope',
    'Severity',
    'SLA Days',
    'Status',
    'Title',
    'Root Cause Method',
    'Effectiveness Verified',
    'Due Date',
    'Closed At',
    'QA Signer',
  ];
  const rows = [headers.map(csvCell).join(',')];

  for (const c of capas) {
    rows.push(
      [
        c.id,
        c.systemId,
        c.siteScope,
        c.severity,
        c.slaDays,
        c.status,
        c.title,
        c.rootCauseMethod,
        c.effectivenessVerified ? 'YES' : 'NO',
        c.dueDate,
        c.closedAt || '',
        c.esigManifestation ? c.esigManifestation.signerPrintedName : '',
      ]
        .map(csvCell)
        .join(',')
    );
  }
  return UTF8_BOM + rows.join('\r\n') + '\r\n';
}

function exportAuditTrailCsv(state, actor) {
  const logs = (state.auditLog || []).filter((e) => canAccessSiteScope(actor, e.siteScope));
  const headers = ['Seq', 'Timestamp UTC', 'Action', 'Actor ID', 'Actor Name', 'Role', 'Site Scope', 'Hash'];
  const rows = [headers.map(csvCell).join(',')];
  for (const e of logs) {
    rows.push(
      [e.seq, e.timestamp, e.action, e.actorId, e.actorName || '', e.actorRole, e.siteScope, e.hash]
        .map(csvCell)
        .join(',')
    );
  }
  return UTF8_BOM + rows.join('\r\n') + '\r\n';
}

function exportVsrDossierHtml(state, actor, systemId) {
  const sys = (state.systems || []).find((s) => s.id === systemId);
  if (!sys) {
    const err = new Error(`System ${systemId} not found`);
    err.status = 404;
    err.code = 'SYSTEM_NOT_FOUND';
    throw err;
  }
  if (!canAccessSiteScope(actor, sys.siteScope)) {
    const err = new Error(`Site scope "${actor.siteScope}" forbidden from exporting ${sys.siteScope}`);
    err.status = 403;
    err.code = 'SITE_SCOPE_FORBIDDEN';
    throw err;
  }

  const gate = evaluateGxPGate(state, systemId);
  const dossier = compileVsrDossier(state, systemId);
  const controls = (state.controls || []).filter((c) => c.systemId === sys.id);
  const protocols = (state.protocols || []).filter((p) => p.systemId === sys.id);
  const capas = (state.capas || []).filter((c) => c.systemId === sys.id);

  const protocolRows = protocols
    .map(
      (p) => `<tr>
      <td>${escapeHtml(p.protocolNumber)}</td>
      <td>${escapeHtml(p.phase)}</td>
      <td>${escapeHtml(p.title)}</td>
      <td>${escapeHtml(p.summary ? p.summary.passRatePct : '0.00')}%</td>
      <td>${escapeHtml(p.qaApproved ? 'QA APPROVED (GXPR1)' : 'PENDING')}</td>
      <td>${escapeHtml(p.esigManifestation ? `${p.esigManifestation.signerPrintedName} (${p.esigManifestation.signatureMeaning})` : '-')}</td>
    </tr>`
    )
    .join('\n');

  const controlRows = controls
    .map(
      (c) => `<tr>
      <td><code>${escapeHtml(c.code)}</code></td>
      <td>${escapeHtml(c.regulation)}</td>
      <td>${escapeHtml(c.alcoaPillar)}</td>
      <td>${escapeHtml(c.title)}</td>
      <td>${escapeHtml(c.status)}</td>
    </tr>`
    )
    .join('\n');

  const capaRows = capas.length
    ? capas
        .map(
          (c) => `<tr>
        <td><code>${escapeHtml(c.id)}</code></td>
        <td>${escapeHtml(c.severity)}</td>
        <td>${escapeHtml(c.title)}</td>
        <td>${escapeHtml(c.status)}</td>
        <td>${escapeHtml(c.effectivenessVerified ? 'VERIFIED' : 'PENDING')}</td>
      </tr>`
        )
        .join('\n')
    : '<tr><td colspan="5">No deviations or CAPA records logged.</td></tr>';

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>GxPForge Validation Summary Report (VSR) — ${escapeHtml(sys.name)}</title>
<style>
  @page { size: A4; margin: 16mm; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; line-height: 1.45; margin: 24px; }
  h1, h2 { color: #0f172a; border-bottom: 2px solid #0ea5e9; padding-bottom: 4px; }
  .meta-grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 8px; background: #f8fafc; border: 1px solid #cbd5e1; padding: 12px; border-radius: 6px; margin-bottom: 16px; }
  .badge { display: inline-block; padding: 3px 10px; border-radius: 999px; font-weight: 700; font-size: 12px; }
  .pass { background: #dcfce7; color: #166534; }
  .blocked { background: #fee2e2; color: #991b1b; }
  table { width: 100%; border-collapse: collapse; margin: 12px 0 20px; font-size: 12px; }
  th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; }
  th { background: #e2e8f0; }
  .sig-box { border: 1px solid #0ea5e9; background: #f0f9ff; padding: 12px; border-radius: 6px; margin-top: 16px; font-size: 12px; }
  code { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 11px; }
</style>
</head>
<body>
  <h1>FDA 21 CFR Part 11 / EU GMP Annex 11 Validation Summary Report (VSR)</h1>
  <div class="meta-grid">
    <div><strong>System:</strong> ${escapeHtml(sys.name)} (v${escapeHtml(sys.version)})</div>
    <div><strong>Release Gate:</strong> <span class="badge ${gate.decision === 'PASS' ? 'pass' : 'blocked'}">${escapeHtml(gate.decision)}</span></div>
    <div><strong>GxP Domain &amp; GAMP 5:</strong> ${escapeHtml(sys.classification.gxpDomain)} / ${escapeHtml(sys.classification.gampCategory)}</div>
    <div><strong>FDA CSA Rigor:</strong> ${escapeHtml(sys.classification.csaAssuranceRigor)}</div>
    <div><strong>Site Scope:</strong> ${escapeHtml(sys.siteScope)}</div>
    <div><strong>ALCOA+ Score:</strong> ${escapeHtml(gate.alcoa.scorePct)}%</div>
    <div><strong>FDA FEI / DUNS / EMA Site:</strong> ${escapeHtml(sys.fdaFei || '-')} / ${escapeHtml(sys.dunsNumber || '-')} / ${escapeHtml(sys.eudraSiteId || '-')}</div>
    <div><strong>Dossier SHA-256:</strong> <code>${escapeHtml(dossier.dossierSha256)}</code></div>
  </div>

  <h2>1. IQ / OQ / PQ Validation Protocols &amp; 21 CFR §11.50 Sign-Offs</h2>
  <table>
    <thead><tr><th>Protocol #</th><th>Phase</th><th>Title</th><th>Pass Rate</th><th>QA Status</th><th>21 CFR §11.50 Manifestation</th></tr></thead>
    <tbody>${protocolRows}</tbody>
  </table>

  <h2>2. Deviation &amp; CAPA Register</h2>
  <table>
    <thead><tr><th>CAPA ID</th><th>Severity</th><th>Title</th><th>Status</th><th>Effectiveness</th></tr></thead>
    <tbody>${capaRows}</tbody>
  </table>

  <h2>3. 21 CFR Part 11, EU GMP Annex 11 &amp; ALCOA+ Control Matrix</h2>
  <table>
    <thead><tr><th>Code</th><th>Regulation</th><th>ALCOA+</th><th>Control</th><th>Status</th></tr></thead>
    <tbody>${controlRows}</tbody>
  </table>

  <div class="sig-box">
    <strong>21 CFR §11.50 Electronic Signature Manifestation (VSR Certificate GXVS1):</strong><br>
    ${
      sys.vsrManifestation
        ? `Printed Name: <strong>${escapeHtml(sys.vsrManifestation.signerPrintedName)}</strong> | Role: ${escapeHtml(sys.vsrManifestation.signerRole)} | Meaning: <strong>${escapeHtml(sys.vsrManifestation.signatureMeaning)}</strong> | Signed UTC: ${escapeHtml(sys.vsrManifestation.signedAtUtc)} | Auth: ${escapeHtml(sys.vsrManifestation.authComponents)}`
        : 'Pending QA Validation Lead VSR Certification'
    }
  </div>
</body>
</html>`;
}

module.exports = {
  exportRtmCsv,
  exportCapaRegisterCsv,
  exportAuditTrailCsv,
  exportVsrDossierHtml,
};
