'use strict';

const { evaluateNetworkGate } = require('./compliance-engine');
const { evaluateNetworkNode, evaluateComplianceAudit } = require('./telcosec-engine');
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

function buildTelcoDossierBundle(state, networkId) {
  const network = (state.networks || []).find((n) => n.id === networkId);
  if (!network) {
    const err = new Error(`Telecom network "${networkId}" not found`);
    err.status = 404;
    err.code = 'NETWORK_NOT_FOUND';
    throw err;
  }

  const gate = evaluateNetworkGate(state, networkId);
  const controls = (state.controls || []).filter((c) => c.networkId === networkId);
  const networkNodes = (state.networkNodes || [])
    .filter((a) => a.networkId === networkId)
    .map((a) => ({
      ...a,
      evaluation: evaluateNetworkNode(a),
    }));
  const complianceAudits = (state.complianceAudits || [])
    .filter((r) => r.networkId === networkId)
    .map((r) => ({
      ...r,
      evaluation: evaluateComplianceAudit(r),
    }));
  const changePatchItems = (state.changePatchItems || []).filter((m) => m.networkId === networkId);
  const incidents = (state.incidents || []).filter((i) => i.networkId === networkId);
  const ranCoreVendors = (state.ranCoreVendors || []).filter(
    (v) => v.networkId === networkId || v.networkId === 'NETWORK_ALL'
  );
  const waivers = (state.waivers || []).filter((w) => w.networkId === networkId);
  const vaultEvidence = ((state.vault && state.vault.records) || [])
    .filter((r) => r.networkId === networkId && !r.shredded)
    .map((r) => ({
      id: r.id,
      artifactType: r.artifactType,
      title: r.title,
      regulatoryProtected: Boolean(r.regulatoryProtected),
      sha256: r.sha256,
      retentionUntil: r.retentionUntil,
      legalHold: r.legalHold,
      createdAt: r.createdAt,
    }));

  return {
    schema: 'telcosecforge.tsa-5g-fcc-dossier/v1',
    standards: network.requiredRegimes,
    generatedAt: new Date().toISOString(),
    network,
    gate,
    controls,
    networkNodes,
    complianceAudits,
    changePatchItems,
    incidents,
    ranCoreVendors,
    waivers,
    vaultEvidence,
    auditChainVerification: verifyAuditChain(state.auditLog || []),
    jwks: getJwksDocument(state),
  };
}

function exportTelcoDossierHtml(state, networkId) {
  const bundle = buildTelcoDossierBundle(state, networkId);
  const n = bundle.network;
  const g = bundle.gate;
  const nodeRows = bundle.networkNodes
    .map(
      (a) =>
        `<tr><td>${escapeHtml(a.name)}</td><td>${escapeHtml(a.networkPlane)}</td><td>${escapeHtml(
          a.vendorName || ''
        )}</td><td>${escapeHtml(a.hrvVendorFlag ? 'HRV FLAGGED' : 'TRUSTED')}</td><td>${escapeHtml(
          a.rpkiRovDropInvalid ? 'RPKI ROV DROP-INVALID' : 'NO RPKI ROV'
        )}</td><td>${escapeHtml(
          a.signalingFirewallActive ? 'SS7/DIAMETER/5G SEPP ACTIVE' : 'INACTIVE'
        )}</td><td>${escapeHtml(a.approvalStatus)}</td></tr>`
    )
    .join('');

  const blockerItems =
    g.blockers.length === 0
      ? '<li>None — Telecom network cleared under UK TSA 2021, EU 5G Toolbox / NIS2 &amp; US FCC CPNI / BGP RPKI gate.</li>'
      : g.blockers.map((b) => `<li><strong>${escapeHtml(b.code)}</strong>: ${escapeHtml(b.message)}</li>`).join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<title>UK TSA / EU 5G / FCC CPNI Telecom Cyber Dossier — ${escapeHtml(n.name)}</title>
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
  <h1>UK TSA 2021, EU 5G Cybersecurity Toolbox / NIS2 &amp; US FCC CPNI / BGP RPKI Dossier</h1>
  <div class="meta">
    Network: <strong>${escapeHtml(n.name)}</strong> (${escapeHtml(n.id)}) |
    ASN: <strong>${escapeHtml(n.asn)}</strong> |
    3GPP PLMN: <strong>${escapeHtml(n.plmnId)}</strong> |
    Regulator ID: <strong>${escapeHtml(n.regulatorIdFormatted || n.regulatorId)}</strong> |
    Region: <strong>${escapeHtml(n.telcoRegion)}</strong> |
    Decision: <span class="badge">${escapeHtml(g.decision)}</span>
  </div>
  <p><strong>Regulatory Tier:</strong> ${escapeHtml(n.tsaTier)} |
     <strong>HRV Core / RAN Share:</strong> ${escapeHtml(n.hrvCoreSharePct)}% Core / ${escapeHtml(n.hrvRanSharePct)}% RAN |
     <strong>BGP RPKI ROA Coverage:</strong> ${escapeHtml(n.rpkiRoaCoveragePct)}% |
     <strong>Controls Verified:</strong> ${escapeHtml(g.controlsVerified)}/${escapeHtml(g.controlsTotal)} (${escapeHtml(g.controlScorePct)}%) |
     <strong>Estimated Outage &amp; Ofcom/FCC Exposure:</strong> ${escapeHtml(g.exposure.totalExposureFormatted)}</p>
  <h2>5GC, BGP Border, Signaling Firewall &amp; RAN Network Elements</h2>
  <table>
    <thead><tr><th>Network Node</th><th>Plane</th><th>Vendor</th><th>HRV Status</th><th>BGP RPKI ROV</th><th>Signaling FW</th><th>Status</th></tr></thead>
    <tbody>${nodeRows}</tbody>
  </table>
  <h2>Open Gate Blockers</h2>
  <ul>${blockerItems}</ul>
  <p style="font-size:12px;color:#64748b;">Audit Chain: ${escapeHtml(
    bundle.auditChainVerification.valid ? 'VALID' : 'BROKEN'
  )} (${escapeHtml(bundle.auditChainVerification.count)} entries) | Generated ${escapeHtml(bundle.generatedAt)}</p>
</body>
</html>`;
}

function exportNetworkNodesCsv(state, regionScope = 'ALL') {
  const scope = String(regionScope || 'ALL').toUpperCase();
  const networksById = new Map((state.networks || []).map((n) => [n.id, n]));
  const rows = [
    [
      'NODE_ID',
      'NETWORK_ID',
      'NETWORK_NAME',
      'ASN',
      'PLMN_ID',
      'TELCO_REGION',
      'NODE_NAME',
      'NETWORK_PLANE',
      'VENDOR_NAME',
      'HRV_VENDOR_FLAG',
      'MANAGEMENT_PLANE_ISOLATED',
      'PHISHING_RESISTANT_MFA',
      'RPKI_ROV_DROP_INVALID',
      'SIGNALING_FIREWALL_ACTIVE',
      'TLS13_MTLS_ENABLED',
      'APPROVAL_STATUS',
      'FIRMWARE_SHA256',
    ],
  ];

  for (const a of state.networkNodes || []) {
    const net = networksById.get(a.networkId);
    const region = (net && net.telcoRegion) || a.telcoRegion || 'UK_OFCOM_TSA';
    if (scope !== 'ALL' && String(region).toUpperCase() !== scope) continue;
    rows.push([
      a.id,
      a.networkId,
      net ? net.name : '',
      net ? net.asn : '',
      net ? net.plmnId : '',
      region,
      a.name,
      a.networkPlane,
      a.vendorName || '',
      a.hrvVendorFlag ? 'YES' : 'NO',
      a.managementPlaneIsolated ? 'YES' : 'NO',
      a.phishingResistantMfa ? 'YES' : 'NO',
      a.rpkiRovDropInvalid ? 'YES' : 'NO',
      a.signalingFirewallActive ? 'YES' : 'NO',
      a.tls13MtlsEnabled ? 'YES' : 'NO',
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
      'NETWORK_ID',
      'TELCO_REGION',
      'CATEGORY',
      'SEVERITY',
      'STATUS',
      'INVOLVES_CPNI_OR_LI',
      'DETECTED_AT',
      'OFCOM_NIS2_24H_NOTIFIED_AT',
      'FCC_CPNI_7D_NOTIFIED_AT',
      'EMERGENCY_CALLING_VERIFIED',
      'SUMMARY',
    ],
  ];

  for (const inc of state.incidents || []) {
    if (scope !== 'ALL' && String(inc.telcoRegion || '').toUpperCase() !== scope) continue;
    rows.push([
      inc.id,
      inc.networkId,
      inc.telcoRegion,
      inc.category,
      inc.severity,
      inc.status,
      inc.involvesCpniOrLawfulIntercept ? 'YES' : 'NO',
      inc.detectedAt,
      inc.ofcomNis2NotifiedAt || '',
      inc.fccCpniNotifiedAt || '',
      inc.emergencyCallingVerified ? 'YES' : 'NO',
      inc.summary || '',
    ]);
  }

  return `\uFEFF${rows.map((r) => r.map(csvCell).join(',')).join('\n')}`;
}

module.exports = {
  csvCell,
  escapeHtml,
  buildTelcoDossierBundle,
  exportTelcoDossierHtml,
  exportNetworkNodesCsv,
  exportIncidentsCsv,
};
