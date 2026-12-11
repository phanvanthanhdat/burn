'use strict';

const { evaluateProgramGate } = require('./compliance-engine');
const { evaluateTechDataEnclave, evaluateTcpAudit, computeVsdClocks } = require('./itar-engine');
const { getJwksDocument, verifyAuditChain } = require('./security');

function csvCell(value) {
  let str = value === null || value === undefined ? '' : String(value);
  if (/^[=+\-@\t\r]/.test(str)) str = `'${str}`;
  if (/[",\r\n]/.test(str)) return `"${str.replace(/"/g, '""')}"`;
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

function buildExportDossierBundle(state, programId) {
  const program = (state.programs || []).find((p) => p.id === programId);
  if (!program) {
    const err = new Error(`Export program "${programId}" not found`);
    err.status = 404;
    err.code = 'PROGRAM_NOT_FOUND';
    throw err;
  }

  const gate = evaluateProgramGate(state, programId);
  const controls = (state.controls || []).filter((c) => c.programId === programId);
  const enclaves = (state.enclaves || [])
    .filter((e) => e.programId === programId)
    .map((e) => ({ ...e, evaluation: evaluateTechDataEnclave(e) }));
  const tcpAudits = (state.tcpAudits || [])
    .filter((a) => a.programId === programId)
    .map((a) => ({ ...a, evaluation: evaluateTcpAudit(a) }));
  const deemedExports = (state.deemedExports || []).filter((d) => d.programId === programId);
  const incidents = (state.incidents || [])
    .filter((i) => i.programId === programId)
    .map((i) => ({ ...i, clocks: computeVsdClocks(i) }));
  const defenseVendors = (state.defenseVendors || []).filter(
    (v) => v.programId === programId || v.programId === 'PROGRAM_ALL'
  );
  const waivers = (state.waivers || []).filter((w) => w.programId === programId);
  const vaultEvidence = ((state.vault && state.vault.records) || [])
    .filter((r) => r.programId === programId && !r.shredded)
    .map((r) => ({
      id: r.id,
      artifactType: r.artifactType,
      title: r.title,
      itarControlled: Boolean(r.itarControlled),
      sha256: r.sha256,
      retentionUntil: r.retentionUntil,
      legalHold: r.legalHold,
      createdAt: r.createdAt,
    }));

  return {
    schema: 'itarforge.ddtc-bis-tcp-dossier/v1',
    standards: program.requiredRegimes,
    generatedAt: new Date().toISOString(),
    program,
    gate,
    controls,
    enclaves,
    tcpAudits,
    deemedExports,
    incidents,
    defenseVendors,
    waivers,
    vaultEvidence,
    auditChainVerification: verifyAuditChain(state.auditLog || []),
    jwks: getJwksDocument(state),
  };
}

function exportProgramDossierHtml(state, programId) {
  const bundle = buildExportDossierBundle(state, programId);
  const p = bundle.program;
  const g = bundle.gate;
  const encRows = bundle.enclaves
    .map(
      (e) =>
        `<tr><td>${escapeHtml(e.name)}</td><td>${escapeHtml(e.hostingPlatform)}</td><td>${escapeHtml(
          e.usPersonSysAdminsOnly ? 'US PERSONS ONLY' : 'NON-US ADMIN'
        )}</td><td>${escapeHtml(e.fips1403Encrypted ? 'FIPS 140-3 E2EE' : 'UNENCRYPTED')}</td><td>${escapeHtml(
          e.zero1261Access ? '126.1 BLOCKED' : '126.1 EXPOSURE'
        )}</td><td>${escapeHtml(e.approvalStatus)}</td></tr>`
    )
    .join('');

  const blockers =
    g.blockers.length === 0
      ? '<li>None — Export program cleared under US ITAR (22 CFR 120-130) &amp; EAR (15 CFR 730-774) gate.</li>'
      : g.blockers.map((b) => `<li><strong>${escapeHtml(b.code)}</strong>: ${escapeHtml(b.message)}</li>`).join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<title>US ITAR / EAR TCP Dossier — ${escapeHtml(p.name)}</title>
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
</style>
</head>
<body>
  <h1>ITARForge — US ITAR / EAR Technology Control Plan Dossier</h1>
  <div class="meta">
    Program: <strong>${escapeHtml(p.name)}</strong> (${escapeHtml(p.classificationCode)} / DDTC ${escapeHtml(p.ddtcRegistrantCode)} / CAGE ${escapeHtml(p.cageCode)}) |
    Gate: <span class="badge ${g.decision === 'PASS' ? 'pass' : 'blocked'}">${escapeHtml(g.decision)}</span> |
    Statutory Exposure: ${escapeHtml(p.financialExposure ? p.financialExposure.totalExposureFormatted : '$0.00')}
  </div>
  <h2>Gate Blockers</h2>
  <ul>${blockers}</ul>
  <h2>US-Sovereign Technical Data Enclaves (${bundle.enclaves.length})</h2>
  <table>
    <thead>
      <tr><th>Enclave</th><th>Platform</th><th>Sysadmins</th><th>FIPS 140-3</th><th>§126.1 Guard</th><th>Status</th></tr>
    </thead>
    <tbody>${encRows}</tbody>
  </table>
  <h2>Audit Chain Integrity</h2>
  <p>Valid: <strong>${bundle.auditChainVerification.valid ? 'YES' : 'NO'}</strong> | Entries: ${bundle.auditChainVerification.count}</p>
</body>
</html>`;
}

function exportEnclavesCsv(state, programIdFilter) {
  const header = [
    'ENCLAVE_ID', 'PROGRAM_ID', 'ENCLAVE_NAME', 'HOSTING_PLATFORM', 'US_PERSON_ADMINS',
    'FIPS_140_3', 'US_SOIL_ONLY', 'ZERO_126_1_ACCESS', 'DLP_POLICY_SHA256', 'APPROVAL_STATUS', 'CERTIFICATE_TOKEN',
  ];
  const rows = (state.enclaves || [])
    .filter((e) => !programIdFilter || e.programId === programIdFilter)
    .map((e) => [
      e.id, e.programId, e.name, e.hostingPlatform,
      e.usPersonSysAdminsOnly ? 'YES' : 'NO',
      e.fips1403Encrypted ? 'YES' : 'NO',
      e.usSoilOnlyHosting ? 'YES' : 'NO',
      e.zero1261Access ? 'YES' : 'NO',
      e.dlpPolicySha256, e.approvalStatus, e.certificateToken || '',
    ]);
  const csvBody = [header, ...rows].map((r) => r.map(csvCell).join(',')).join('\r\n');
  return Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(csvBody, 'utf8')]);
}

function exportIncidentsCsv(state, programIdFilter) {
  const header = [
    'INCIDENT_ID', 'PROGRAM_ID', 'CATEGORY', 'SEVERITY', 'TITLE', 'ENCLAVE_CONTAINED',
    'DDTC_5D_INITIAL_STATUS', 'FULL_60D_VSD_STATUS', 'STATUS', 'DETECTED_AT', 'CERTIFICATE_TOKEN',
  ];
  const rows = (state.incidents || [])
    .filter((i) => !programIdFilter || i.programId === programIdFilter)
    .map((i) => {
      const clocks = computeVsdClocks(i);
      return [
        i.id, i.programId, i.category, i.severity, i.title,
        i.enclaveContained ? 'YES' : 'NO',
        clocks.ddtcInitialStatus, clocks.full60dVsdStatus, i.status, i.detectedAt, i.certificateToken || '',
      ];
    });
  const csvBody = [header, ...rows].map((r) => r.map(csvCell).join(',')).join('\r\n');
  return Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(csvBody, 'utf8')]);
}

module.exports = {
  csvCell,
  escapeHtml,
  buildExportDossierBundle,
  exportProgramDossierHtml,
  exportEnclavesCsv,
  exportIncidentsCsv,
};
