'use strict';

const { evaluateFacilityGate } = require('./compliance-engine');
const { evaluatePatchSla, evaluateAccessRevocation, evaluateCip008IncidentSla, computeFercPenaltyExposure } = require('./nerc-engine');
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

function exportFacilitiesCsv(state, facilities) {
  const headers = [
    'Facility ID',
    'Facility Name',
    'Organization',
    'Regional Entity',
    'Functional Role',
    'Facility Type',
    'NCR ID',
    'ESP ID',
    'Impact Rating',
    'Generation MW',
    'Max Voltage kV',
    'BES Assets',
    'CIP Senior Mgr Certified',
    'Gate Decision',
  ];
  const rows = facilities.map((f) => {
    const gate = evaluateFacilityGate(state, f.id);
    return [
      f.id,
      f.name,
      f.organizationName,
      f.regionalEntity,
      f.functionalRole,
      f.facilityType,
      f.ncrId,
      f.espId,
      f.classification ? f.classification.impactRating : 'UNKNOWN',
      f.generationMw,
      f.maxVoltageKv,
      f.besAssetCount,
      f.cipSeniorManagerCertified ? 'YES' : 'NO',
      gate.decision,
    ];
  });
  return buildCsv(headers, rows);
}

function exportPatchesCsv(patches) {
  const headers = [
    'Patch ID',
    'Facility ID',
    'BES Cyber Asset ID',
    'Patch Source',
    'Advisory ID',
    'CVE ID',
    'Released At',
    'Evaluated At',
    '35-Day Eval Deadline',
    'SLA Breached',
    'Compliance Status',
    'Status',
  ];
  const rows = patches.map((p) => {
    const sla = evaluatePatchSla(p);
    return [
      p.id,
      p.facilityId,
      p.besAssetId,
      p.patchSource,
      p.advisoryId,
      p.cveId,
      p.releasedAt,
      p.evaluatedAt || 'PENDING',
      sla.evalDeadlineAt,
      sla.slaBreached ? 'BREACHED' : 'WITHIN_SLA',
      sla.complianceStatus,
      p.status,
    ];
  });
  return buildCsv(headers, rows);
}

function exportRevocationsCsv(revocations) {
  const headers = [
    'Revocation ID',
    'Facility ID',
    'Personnel Name',
    'Employee ID',
    'Trigger Type',
    'Triggered At',
    'Revoked At',
    'SLA Limit Hours',
    'Elapsed Hours',
    'SLA Breached',
    'Status',
  ];
  const rows = revocations.map((r) => {
    const ev = evaluateAccessRevocation(r);
    return [
      r.id,
      r.facilityId,
      r.personnelName,
      r.employeeId,
      r.triggerType,
      r.triggeredAt,
      r.revokedAt || 'PENDING',
      ev.slaHoursLimit,
      ev.elapsedHours,
      ev.slaBreached ? 'BREACHED' : 'WITHIN_SLA',
      r.status,
    ];
  });
  return buildCsv(headers, rows);
}

function exportBaselinesCsv(baselines) {
  const headers = [
    'Baseline ID',
    'Facility ID',
    'BES Cyber Asset ID',
    'OS / Firmware',
    'Logical Ports',
    'Expected SHA-256',
    'Observed SHA-256',
    'Drift Detected',
    'Is TCA',
    'Integrity Score',
    'Status',
  ];
  const rows = baselines.map((b) => [
    b.id,
    b.facilityId,
    b.besAssetId,
    b.osFirmwareVersion,
    Array.isArray(b.logicalPorts) ? b.logicalPorts.join('; ') : '',
    b.expectedBaselineSha256,
    b.observedBaselineSha256,
    b.evaluation && b.evaluation.driftDetected ? 'YES' : 'NO',
    b.isTransientCyberAsset ? 'YES' : 'NO',
    b.evaluation ? b.evaluation.integrityScore : 0,
    b.status,
  ]);
  return buildCsv(headers, rows);
}

function exportIncidentsCsv(incidents) {
  const headers = [
    'Incident ID',
    'Facility ID',
    'Title',
    'Classification',
    'Affected Asset',
    'Determined At',
    'Deadline At',
    'E-ISAC Ref',
    'CISA Ref',
    'SLA Breached',
    'Status',
  ];
  const rows = incidents.map((i) => {
    const sla = evaluateCip008IncidentSla(i);
    return [
      i.id,
      i.facilityId,
      i.title,
      i.classification,
      i.affectedAssetId,
      i.determinedAt,
      sla.deadlineAt,
      i.eisacRefNumber || 'PENDING',
      i.cisaRefNumber || 'PENDING',
      sla.slaBreached ? 'BREACHED' : 'WITHIN_SLA',
      i.status,
    ];
  });
  return buildCsv(headers, rows);
}

function buildRsawBundle(state, facilityId) {
  const fac = (state.facilities || []).find((f) => f.id === facilityId);
  if (!fac) {
    const err = new Error(`BES Facility "${facilityId}" not found`);
    err.status = 404;
    err.code = 'FACILITY_NOT_FOUND';
    throw err;
  }
  const gate = evaluateFacilityGate(state, fac.id);
  const controls = (state.controls || []).filter((c) => c.facilityId === fac.id);
  const patches = (state.patches || []).filter((p) => p.facilityId === fac.id);
  const revocations = (state.revocations || []).filter((r) => r.facilityId === fac.id);
  const baselines = (state.baselines || []).filter((b) => b.facilityId === fac.id);
  const incidents = (state.incidents || []).filter((i) => i.facilityId === fac.id);
  const vendors = (state.vendors || []).filter((v) => v.facilityId === fac.id);
  const waivers = (state.waivers || []).filter((w) => w.facilityId === fac.id);
  const auditIntegrity = verifyAuditChain(state.auditLog || []);
  const fercExposure = computeFercPenaltyExposure(
    [fac],
    gate.blockers.length,
    incidents.filter((i) => i.status !== 'CLOSED')
  );

  return {
    bundleVersion: 'NERCFORGE-RSAW-CIP-V8-1.0',
    generatedAt: new Date().toISOString(),
    standards: [
      'NERC CIP-002-5.1a (BES Cyber System Categorization)',
      'NERC CIP-003-8 (Security Management Controls)',
      'NERC CIP-004-7 (Personnel & 24h Access Revocation)',
      'NERC CIP-005-7 / CIP-006-6 (ESP & PSP Perimeters)',
      'NERC CIP-007-6 (35-Day Patch Management)',
      'NERC CIP-008-6 (1-Hour E-ISAC/CISA Incident Reporting)',
      'NERC CIP-010-4 (Configuration Baseline & TCA)',
      'NERC CIP-011-3 (BCSI Protection)',
      'NERC CIP-013-2 (Supply Chain Cyber Risk Management)',
    ],
    facility: fac,
    gate,
    fercExposure,
    controls,
    patches,
    revocations,
    baselines,
    incidents,
    vendors,
    waivers,
    jwks: getJwksDocument(state),
    auditIntegrity,
  };
}

function renderRsawDossierHtml(state, facilityId) {
  const bundle = buildRsawBundle(state, facilityId);
  const f = bundle.facility;
  const g = bundle.gate;

  const patchRows = bundle.patches
    .map(
      (p) =>
        `<tr><td>${escapeHtml(p.advisoryId)}</td><td>${escapeHtml(p.besAssetId)}</td><td>${escapeHtml(p.cveId)}</td><td>${escapeHtml(p.sla ? p.sla.complianceStatus : 'UNKNOWN')}</td><td>${escapeHtml(p.status)}</td></tr>`
    )
    .join('');

  const baselineRows = bundle.baselines
    .map(
      (b) =>
        `<tr><td>${escapeHtml(b.besAssetId)}</td><td>${escapeHtml(b.osFirmwareVersion)}</td><td>${escapeHtml(b.isTransientCyberAsset ? 'TCA' : 'BES_ASSET')}</td><td>${escapeHtml(b.evaluation && b.evaluation.driftDetected ? 'DRIFT' : 'CLEAN')}</td><td>${escapeHtml(b.status)}</td></tr>`
    )
    .join('');

  const incidentRows = bundle.incidents
    .map(
      (i) =>
        `<tr><td>${escapeHtml(i.id)}</td><td>${escapeHtml(i.title)}</td><td>${escapeHtml(i.classification)}</td><td>${escapeHtml(i.eisacRefNumber || 'PENDING')}</td><td>${escapeHtml(i.cisaRefNumber || 'PENDING')}</td><td>${escapeHtml(i.status)}</td></tr>`
    )
    .join('');

  const blockerItems =
    g.blockers.length > 0
      ? `<ul>${g.blockers.map((b) => `<li>${escapeHtml(b)}</li>`).join('')}</ul>`
      : '<p>No open NERC CIP RSAW audit blockers. Cleared for FERC / Regional Entity compliance attestation.</p>';

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>NERCForge RSAW Dossier — ${escapeHtml(f.name)}</title>
  <link rel="stylesheet" href="/styles.css">
</head>
<body class="dossier-page">
  <main class="dossier-sheet">
    <header class="dossier-header">
      <h1>NERC CIP v5/v7/v8 Reliability Standard Audit Worksheet (RSAW) Dossier</h1>
      <p>Facility: <strong>${escapeHtml(f.name)}</strong> | NCR ID: <strong>${escapeHtml(f.ncrId)}</strong> | ESP: <strong>${escapeHtml(f.espId)}</strong> | Regional Entity: <strong>${escapeHtml(f.regionalEntity)}</strong></p>
      <p>CIP-002 Impact: <strong>${escapeHtml(f.classification.impactRating)}</strong> (${escapeHtml(f.functionalRole)} / ${escapeHtml(f.facilityType)}) | Gate Decision: <strong>${escapeHtml(g.decision)}</strong> (Readiness ${escapeHtml(g.readinessScore)}%)</p>
    </header>
    <section>
      <h2>1. Energization Gate &amp; FERC FPA &sect;316A Civil Penalty Exposure</h2>
      <p>BES Cyber Assets: ${escapeHtml(f.besAssetCount)} | Generation: ${escapeHtml(f.generationMw)} MW | Max Voltage: ${escapeHtml(f.maxVoltageKv)} kV | Combined FERC &amp; Forced-Outage Exposure: <strong>${escapeHtml(bundle.fercExposure.combinedExposureUsd)}</strong></p>
      ${blockerItems}
    </section>
    <section>
      <h2>2. CIP-007-6 R2 35-Day Security Patch Ledger</h2>
      <table>
        <thead><tr><th>Advisory</th><th>BES Asset</th><th>CVE</th><th>35-Day SLA</th><th>Status</th></tr></thead>
        <tbody>${patchRows || '<tr><td colspan="5">No patch assessments logged</td></tr>'}</tbody>
      </table>
    </section>
    <section>
      <h2>3. CIP-010-4 Configuration Baseline &amp; TCA Ledger</h2>
      <table>
        <thead><tr><th>BES Asset</th><th>OS / Firmware</th><th>Type</th><th>Drift</th><th>Status</th></tr></thead>
        <tbody>${baselineRows || '<tr><td colspan="5">No baseline checks logged</td></tr>'}</tbody>
      </table>
    </section>
    <section>
      <h2>4. CIP-008-6 E-ISAC / CISA Incident Register</h2>
      <table>
        <thead><tr><th>ID</th><th>Title</th><th>Tier</th><th>E-ISAC Ref</th><th>CISA Ref</th><th>Status</th></tr></thead>
        <tbody>${incidentRows || '<tr><td colspan="6">No CIP-008 incidents logged</td></tr>'}</tbody>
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
  exportFacilitiesCsv,
  exportPatchesCsv,
  exportRevocationsCsv,
  exportBaselinesCsv,
  exportIncidentsCsv,
  buildRsawBundle,
  renderRsawDossierHtml,
};
