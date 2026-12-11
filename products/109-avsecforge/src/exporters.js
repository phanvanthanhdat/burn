'use strict';

const { evaluateProgramGate } = require('./compliance-engine');
const { evaluateEccairsSla, computeFleetAogExposure } = require('./avsec-engine');
const { getJwksDocument, verifyAuditChain } = require('./security');

const UTF8_BOM = '\uFEFF';

function sanitizeCsvCell(value) {
  const raw = value === null || value === undefined ? '' : String(value);
  const safe = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
  if (/[",\n\r]/.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

function buildCsv(headers, rows) {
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

function exportProgramsCsv(state, programs) {
  const headers = [
    'Program ID',
    'Program Name',
    'Organization',
    'Authority',
    'Org Approval',
    'ICAO24',
    'Active FLS Part Number',
    'Fleet Aircraft',
    'ISMS Certified',
    'Gate Decision',
  ];
  const rows = programs.map((p) => {
    const gate = evaluateProgramGate(state, p.id);
    return [
      p.id,
      p.name,
      p.organizationName,
      p.authority,
      p.orgApprovalNumber,
      p.referenceIcao24,
      p.activeFlsPartNumber,
      p.fleetAircraftCount,
      p.ismsCertified ? 'YES' : 'NO',
      gate.decision,
    ];
  });
  return buildCsv(headers, rows);
}

function exportSraRegisterCsv(threats) {
  const headers = [
    'SRA ID',
    'Program ID',
    'Category',
    'Asset',
    'Attack Path',
    'Safety Effect',
    'Required DAL',
    'SAL Level',
    'Feasibility',
    'Risk Level',
    'Residual Risk',
    'Status',
  ];
  const rows = threats.map((t) => [
    t.id,
    t.programId,
    t.threatCategoryId,
    t.assetName,
    t.attackPath,
    t.safetyEffect,
    t.requiredDal,
    t.salLevel,
    t.feasibility,
    t.riskLevel,
    t.residualRisk,
    t.status,
  ]);
  return buildCsv(headers, rows);
}

function exportFlsLoadsCsv(loads) {
  const headers = [
    'FLS ID',
    'Program ID',
    'LRU Target',
    'FLS Part Number',
    'DAL Level',
    'Security Version',
    'ARINC 665 CRC32',
    'SHA-256',
    'WoW Interlock',
    'Rollback Verified',
    'Integrity Score',
    'Status',
  ];
  const rows = loads.map((f) => [
    f.id,
    f.programId,
    f.lruTarget,
    f.flsPartNumber,
    f.dalLevel,
    f.securityVersion,
    f.luhCrc32,
    f.packageSha256,
    f.weightOnWheelsInterlockVerified ? 'YES' : 'NO',
    f.rollbackVerified ? 'YES' : 'NO',
    f.evaluation ? f.evaluation.integrityScore : 0,
    f.status,
  ]);
  return buildCsv(headers, rows);
}

function exportOccurrencesCsv(occurrences) {
  const headers = [
    'Occurrence ID',
    'Program ID',
    'Title',
    'Safety Effect',
    'Affected LRU',
    'ECCAIRS2 Ref',
    'Detected At',
    '72h Deadline',
    'SLA Breached',
    'Status',
  ];
  const rows = occurrences.map((o) => {
    const sla = evaluateEccairsSla(o);
    return [
      o.id,
      o.programId,
      o.title,
      o.safetyEffect,
      o.affectedLru,
      o.eccairsRefNumber || 'PENDING',
      o.detectedAt,
      sla.deadlineAt,
      sla.slaBreached ? 'BREACHED' : 'WITHIN_SLA',
      o.status,
    ];
  });
  return buildCsv(headers, rows);
}

function buildCertificationBundle(state, programId) {
  const prog = (state.programs || []).find((p) => p.id === programId);
  if (!prog) {
    const err = new Error(`Program "${programId}" not found`);
    err.status = 404;
    err.code = 'PROGRAM_NOT_FOUND';
    throw err;
  }
  const gate = evaluateProgramGate(state, prog.id);
  const controls = (state.controls || []).filter((c) => c.programId === prog.id);
  const sraThreats = (state.sraThreats || []).filter((s) => s.programId === prog.id);
  const flsPackages = (state.flsPackages || []).filter((f) => f.programId === prog.id);
  const suppliers = (state.suppliers || []).filter((s) => s.programId === prog.id);
  const occurrences = (state.occurrences || []).filter((o) => o.programId === prog.id);
  const pentests = (state.pentests || []).filter((p) => p.programId === prog.id);
  const waivers = (state.waivers || []).filter((w) => w.programId === prog.id);
  const auditIntegrity = verifyAuditChain(state.auditLog || []);
  const fleetExposure = computeFleetAogExposure([prog], occurrences.filter((o) => o.status !== 'CLOSED'));

  return {
    bundleVersion: 'AVSECFORGE-PART-IS-DO326A-1.0',
    generatedAt: new Date().toISOString(),
    standards: ['EASA Part-IS (EU 2022/1645 & 2023/203)', 'RTCA DO-326A / EUROCAE ED-202A', 'DO-356A / ED-203A', 'DO-178C', 'DO-355 / ARINC 665'],
    program: prog,
    gate,
    fleetExposure,
    controls,
    sraThreats,
    flsPackages,
    suppliers,
    occurrences,
    pentests,
    waivers,
    jwks: getJwksDocument(state),
    auditIntegrity,
  };
}

function renderAirworthinessDossierHtml(state, programId) {
  const bundle = buildCertificationBundle(state, programId);
  const p = bundle.program;
  const g = bundle.gate;

  const sraRows = bundle.sraThreats
    .map(
      (s) =>
        `<tr><td>${escapeHtml(s.id)}</td><td>${escapeHtml(s.assetName)}</td><td>${escapeHtml(s.safetyEffect)}</td><td>${escapeHtml(s.requiredDal)}</td><td>${escapeHtml(s.salLevel)}</td><td>${escapeHtml(s.residualRisk)}</td><td>${escapeHtml(s.status)}</td></tr>`
    )
    .join('');

  const flsRows = bundle.flsPackages
    .map(
      (f) =>
        `<tr><td>${escapeHtml(f.flsPartNumber)}</td><td>${escapeHtml(f.lruTarget)}</td><td>${escapeHtml(f.dalLevel)}</td><td>v${escapeHtml(f.securityVersion)}</td><td>${escapeHtml(f.luhCrc32)}</td><td>${escapeHtml(f.status)}</td></tr>`
    )
    .join('');

  const blockerItems =
    g.blockers.length > 0
      ? `<ul>${g.blockers.map((b) => `<li>${escapeHtml(b)}</li>`).join('')}</ul>`
      : '<p>No open airworthiness blockers. Cleared for EASA/FAA DER certification release.</p>';

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>AvSecForge Airworthiness Dossier — ${escapeHtml(p.name)}</title>
  <link rel="stylesheet" href="/styles.css">
</head>
<body class="dossier-page">
  <main class="dossier-sheet">
    <header class="dossier-header">
      <h1>EASA Part-IS &amp; DO-326A Airworthiness Security Dossier</h1>
      <p>Program: <strong>${escapeHtml(p.name)}</strong> | Approval: <strong>${escapeHtml(p.orgApprovalNumber)}</strong> | ICAO24: <strong>${escapeHtml(p.referenceIcao24)}</strong></p>
      <p>Active FLS: <strong>${escapeHtml(p.activeFlsPartNumber)}</strong> | Gate Decision: <strong>${escapeHtml(g.decision)}</strong> (Readiness ${escapeHtml(g.readinessScore)}%)</p>
    </header>
    <section>
      <h2>1. Release Gate &amp; Fleet AOG Exposure</h2>
      <p>Fleet Aircraft: ${escapeHtml(p.fleetAircraftCount)} | Combined AOG &amp; Regulatory Exposure: <strong>${escapeHtml(bundle.fleetExposure.combinedExposureUsd)}</strong></p>
      ${blockerItems}
    </section>
    <section>
      <h2>2. DO-326A / DO-356A Security Risk Assessment Register (SAL / DAL)</h2>
      <table>
        <thead><tr><th>ID</th><th>Asset</th><th>Safety</th><th>DAL</th><th>SAL</th><th>Residual</th><th>Status</th></tr></thead>
        <tbody>${sraRows || '<tr><td colspan="7">No SRA records</td></tr>'}</tbody>
      </table>
    </section>
    <section>
      <h2>3. DO-355 / ARINC 665 Airborne FLS Releases</h2>
      <table>
        <thead><tr><th>Part Number</th><th>LRU</th><th>DAL</th><th>SecVer</th><th>LUH CRC32</th><th>Status</th></tr></thead>
        <tbody>${flsRows || '<tr><td colspan="6">No FLS packages</td></tr>'}</tbody>
      </table>
    </section>
    <footer>
      <p>Audit Chain Valid: ${escapeHtml(String(bundle.auditIntegrity.valid))} (${escapeHtml(String(bundle.auditIntegrity.count))} chained records) | Generated ${escapeHtml(bundle.generatedAt)}</p>
    </footer>
  </main>
</body>
</html>`;
}

module.exports = {
  UTF8_BOM,
  sanitizeCsvCell,
  escapeHtml,
  exportProgramsCsv,
  exportSraRegisterCsv,
  exportFlsLoadsCsv,
  exportOccurrencesCsv,
  buildCertificationBundle,
  renderAirworthinessDossierHtml,
};
