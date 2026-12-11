'use strict';

const { evaluateDeviceLineGate } = require('./compliance-engine');
const { evaluateIomtNode, evaluateSbomEstarPackage, computeMedWatchClocks } = require('./medsec-engine');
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

function buildMedSecDossierBundle(state, deviceLineId) {
  const deviceLine = (state.deviceLines || []).find((d) => d.id === deviceLineId);
  if (!deviceLine) {
    const err = new Error(`Medical device line "${deviceLineId}" not found`);
    err.status = 404;
    err.code = 'DEVICE_LINE_NOT_FOUND';
    throw err;
  }

  const gate = evaluateDeviceLineGate(state, deviceLineId);
  const controls = (state.controls || []).filter((c) => c.deviceLineId === deviceLineId);
  const iomtNodes = (state.iomtNodes || [])
    .filter((n) => n.deviceLineId === deviceLineId)
    .map((n) => ({ ...n, evaluation: evaluateIomtNode(n) }));
  const sbomPackages = (state.sbomPackages || [])
    .filter((s) => s.deviceLineId === deviceLineId)
    .map((s) => ({ ...s, evaluation: evaluateSbomEstarPackage(s) }));
  const kevPatches = (state.kevPatches || []).filter((p) => p.deviceLineId === deviceLineId);
  const incidents = (state.incidents || [])
    .filter((i) => i.deviceLineId === deviceLineId)
    .map((i) => ({ ...i, clocks: computeMedWatchClocks(i) }));
  const soupVendors = (state.soupVendors || []).filter(
    (v) => v.deviceLineId === deviceLineId || v.deviceLineId === 'DEVICE_ALL'
  );
  const waivers = (state.waivers || []).filter((w) => w.deviceLineId === deviceLineId);
  const vaultEvidence = ((state.vault && state.vault.records) || [])
    .filter((r) => r.deviceLineId === deviceLineId && !r.shredded)
    .map((r) => ({
      id: r.id,
      artifactType: r.artifactType,
      title: r.title,
      fda524bProtected: Boolean(r.fda524bProtected),
      sha256: r.sha256,
      retentionUntil: r.retentionUntil,
      legalHold: r.legalHold,
      createdAt: r.createdAt,
    }));

  return {
    schema: 'medsecforge.fda-524b-mdr-dossier/v1',
    standards: deviceLine.requiredRegimes,
    generatedAt: new Date().toISOString(),
    deviceLine,
    gate,
    controls,
    iomtNodes,
    sbomPackages,
    kevPatches,
    incidents,
    soupVendors,
    waivers,
    vaultEvidence,
    auditChainVerification: verifyAuditChain(state.auditLog || []),
    jwks: getJwksDocument(state),
  };
}

function exportDeviceLineDossierHtml(state, deviceLineId) {
  const bundle = buildMedSecDossierBundle(state, deviceLineId);
  const d = bundle.deviceLine;
  const g = bundle.gate;
  const nodeRows = bundle.iomtNodes
    .map(
      (n) =>
        `<tr><td>${escapeHtml(n.name)}</td><td>${escapeHtml(n.vlanSegment)}</td><td>${escapeHtml(
          n.dedicatedIomtVlanIsolated ? 'ISOLATED VLAN' : 'SHARED LAN'
        )}</td><td>${escapeHtml(n.tls13ClinicalTelemetry ? 'TLS 1.3 mTLS' : 'PLAINTEXT')}</td><td>${escapeHtml(
          n.signedSecureBootEnabled ? 'SIGNED BOOT' : 'UNSIGNED'
        )}</td><td>${escapeHtml(n.approvalStatus)}</td></tr>`
    )
    .join('');

  const blockers =
    g.blockers.length === 0
      ? '<li>None — Connected medical device cleared under FDA §524B (FD&amp;C Act) &amp; EU MDR MDCG 2019-16 gate.</li>'
      : g.blockers.map((b) => `<li><strong>${escapeHtml(b.code)}</strong>: ${escapeHtml(b.message)}</li>`).join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<title>FDA §524B / EU MDR Cybersecurity Dossier — ${escapeHtml(d.name)}</title>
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
  <h1>MedSecForge — FDA §524B &amp; EU MDR MDCG 2019-16 Cybersecurity Dossier</h1>
  <div class="meta">
    Device Line: <strong>${escapeHtml(d.name)}</strong> (FDA ${escapeHtml(d.fdaSubmissionId)} / ${escapeHtml(d.fdaDeviceClass)} / UDI-DI ${escapeHtml(d.udiDi)} / MDS2 ${escapeHtml(d.mds2DocId)}) |
    Gate: <span class="badge ${g.decision === 'PASS' ? 'pass' : 'blocked'}">${escapeHtml(g.decision)}</span> |
    Clinical &amp; Statutory Exposure: ${escapeHtml(d.financialExposure ? d.financialExposure.totalExposureFormatted : '$0.00')}
  </div>
  <h2>Gate Blockers</h2>
  <ul>${blockers}</ul>
  <h2>Hospital IoMT Segmented Nodes (${bundle.iomtNodes.length})</h2>
  <table>
    <thead>
      <tr><th>IoMT Node</th><th>VLAN Segment</th><th>Isolation</th><th>Clinical Telemetry</th><th>Secure Boot</th><th>Status</th></tr>
    </thead>
    <tbody>${nodeRows}</tbody>
  </table>
  <h2>Audit Chain Integrity</h2>
  <p>Valid: <strong>${bundle.auditChainVerification.valid ? 'YES' : 'NO'}</strong> | Entries: ${bundle.auditChainVerification.count}</p>
</body>
</html>`;
}

function exportIomtNodesCsv(state, deviceLineIdFilter) {
  const header = [
    'NODE_ID', 'DEVICE_LINE_ID', 'NODE_NAME', 'VLAN_SEGMENT', 'VLAN_ISOLATED',
    'ZERO_INTERNET_ROUTE', 'TLS_1_3_TELEMETRY', 'SIGNED_SECURE_BOOT', 'ZERO_HARDCODED_CREDS',
    'SBOM_SHA256', 'APPROVAL_STATUS', 'CERTIFICATE_TOKEN',
  ];
  const rows = (state.iomtNodes || [])
    .filter((n) => !deviceLineIdFilter || n.deviceLineId === deviceLineIdFilter)
    .map((n) => [
      n.id, n.deviceLineId, n.name, n.vlanSegment,
      n.dedicatedIomtVlanIsolated ? 'YES' : 'NO',
      n.zeroDirectInternetRoute ? 'YES' : 'NO',
      n.tls13ClinicalTelemetry ? 'YES' : 'NO',
      n.signedSecureBootEnabled ? 'YES' : 'NO',
      n.zeroHardcodedCredentials ? 'YES' : 'NO',
      n.sbomSha256, n.approvalStatus, n.certificateToken || '',
    ]);
  const csvBody = [header, ...rows].map((r) => r.map(csvCell).join(',')).join('\r\n');
  return Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(csvBody, 'utf8')]);
}

function exportIncidentsCsv(state, deviceLineIdFilter) {
  const header = [
    'INCIDENT_ID', 'DEVICE_LINE_ID', 'CATEGORY', 'SEVERITY', 'TITLE', 'CLINICAL_CONTAINED',
    'HISAC_24H_STATUS', 'FDA_5D_MDR_STATUS', 'FDA_30D_MEDWATCH_STATUS', 'STATUS', 'DETECTED_AT', 'CERTIFICATE_TOKEN',
  ];
  const rows = (state.incidents || [])
    .filter((i) => !deviceLineIdFilter || i.deviceLineId === deviceLineIdFilter)
    .map((i) => {
      const clocks = computeMedWatchClocks(i);
      return [
        i.id, i.deviceLineId, i.category, i.severity, i.title,
        i.clinicalContainmentVerified ? 'YES' : 'NO',
        clocks.hisac24hStatus, clocks.fda5DayMdrStatus, clocks.fda30DayMedWatchStatus,
        i.status, i.detectedAt, i.certificateToken || '',
      ];
    });
  const csvBody = [header, ...rows].map((r) => r.map(csvCell).join(',')).join('\r\n');
  return Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(csvBody, 'utf8')]);
}

module.exports = {
  csvCell,
  escapeHtml,
  buildMedSecDossierBundle,
  exportDeviceLineDossierHtml,
  exportIomtNodesCsv,
  exportIncidentsCsv,
};
