'use strict';

const { evaluateCorridorGate } = require('./compliance-engine');
const { evaluateCcsSystem, evaluateCapAssessment } = require('./pipesec-engine');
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

function buildTsaInspectionDossierBundle(state, corridorId) {
  const corridor = (state.corridors || []).find((c) => c.id === corridorId);
  if (!corridor) {
    const err = new Error(`Pipeline corridor "${corridorId}" not found`);
    err.status = 404;
    err.code = 'CORRIDOR_NOT_FOUND';
    throw err;
  }

  const gate = evaluateCorridorGate(state, corridorId);
  const controls = (state.controls || []).filter((c) => c.corridorId === corridorId);
  const ccsSystems = (state.ccsSystems || [])
    .filter((s) => s.corridorId === corridorId)
    .map((s) => ({
      ...s,
      evaluation: evaluateCcsSystem(s),
    }));
  const assessments = (state.assessments || [])
    .filter((a) => a.corridorId === corridorId)
    .map((a) => ({
      ...a,
      evaluation: evaluateCapAssessment(a),
    }));
  const otAccessItems = (state.otAccessItems || []).filter((m) => m.corridorId === corridorId);
  const incidents = (state.incidents || []).filter((i) => i.corridorId === corridorId);
  const scadaVendors = (state.scadaVendors || []).filter(
    (v) => v.corridorId === corridorId || v.corridorId === 'CORRIDOR_ALL'
  );
  const waivers = (state.waivers || []).filter((w) => w.corridorId === corridorId);
  const vaultEvidence = ((state.vault && state.vault.records) || [])
    .filter((r) => r.corridorId === corridorId && !r.shredded)
    .map((r) => ({
      id: r.id,
      artifactType: r.artifactType,
      title: r.title,
      sha256: r.sha256,
      retentionUntil: r.retentionUntil,
      legalHold: r.legalHold,
      createdAt: r.createdAt,
    }));

  return {
    schema: 'pipesecforge.tsa-sd02e-inspection-dossier/v1',
    standards: corridor.requiredRegimes,
    generatedAt: new Date().toISOString(),
    corridor,
    gate,
    controls,
    ccsSystems,
    assessments,
    otAccessItems,
    incidents,
    scadaVendors,
    waivers,
    vaultEvidence,
    auditChainVerification: verifyAuditChain(state.auditLog || []),
    jwks: getJwksDocument(state),
  };
}

function exportTsaDossierHtml(state, corridorId) {
  const bundle = buildTsaInspectionDossierBundle(state, corridorId);
  const c = bundle.corridor;
  const g = bundle.gate;
  const ccsRows = bundle.ccsSystems
    .map(
      (s) =>
        `<tr><td>${escapeHtml(s.name)}</td><td>${escapeHtml(s.assetType)}</td><td>L${escapeHtml(
          s.purdueLevel
        )} / ${escapeHtml(s.api1164ZoneId)}</td><td>${escapeHtml(
          s.phishingResistantMfa ? 'MFA OK' : 'NO MFA'
        )}</td><td>${escapeHtml(s.approvalStatus)}</td></tr>`
    )
    .join('');

  const blockerItems =
    g.blockers.length === 0
      ? '<li>None — Pipeline corridor cleared under TSA SD Pipeline-2021-02E &amp; API 1164.</li>'
      : g.blockers.map((b) => `<li><strong>${escapeHtml(b.code)}</strong>: ${escapeHtml(b.message)}</li>`).join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<title>TSA SD-02E Inspection Dossier — ${escapeHtml(c.name)}</title>
<style>
  body { font-family: system-ui, -apple-system, sans-serif; color: #111827; margin: 28px; line-height: 1.45; }
  h1 { margin: 0 0 4px 0; font-size: 22px; }
  .meta { color: #4b5563; font-size: 13px; margin-bottom: 16px; }
  table { width: 100%; border-collapse: collapse; margin: 12px 0 20px; font-size: 13px; }
  th, td { border: 1px solid #d1d5db; padding: 7px 10px; text-align: left; }
  th { background: #f3f4f6; }
  .badge { display: inline-block; padding: 3px 8px; border-radius: 999px; font-weight: 700; font-size: 12px; background: #e5e7eb; }
</style>
</head>
<body>
  <h1>TSA SD Pipeline-2021-02E / API 1164 Inspection Dossier</h1>
  <div class="meta">
    Corridor: <strong>${escapeHtml(c.name)}</strong> (${escapeHtml(c.id)}) |
    PHMSA OPID: <strong>${escapeHtml(c.phmsaOpid)}</strong> |
    API 1164 Zone: <strong>${escapeHtml(c.api1164ZoneId)}</strong> |
    TSA Region: <strong>${escapeHtml(c.tsaRegion)}</strong> |
    Decision: <span class="badge">${escapeHtml(g.decision)}</span>
  </div>
  <p><strong>CFR Regime:</strong> ${escapeHtml(c.cfrPart)} |
     <strong>Throughput:</strong> ${escapeHtml(c.dailyThroughput)} ${escapeHtml(c.throughputUnit)} |
     <strong>Controls Verified:</strong> ${escapeHtml(g.controlsVerified)}/${escapeHtml(g.controlsTotal)} (${escapeHtml(g.controlScorePct)}%) |
     <strong>Estimated Curtailment &amp; Civil Penalty Exposure:</strong> ${escapeHtml(g.exposure.totalExposureFormatted)}</p>
  <h2>Critical Cyber Systems (CCS) &amp; API 1164 Segmentation Matrix</h2>
  <table>
    <thead><tr><th>CCS Asset</th><th>Type</th><th>Purdue / Zone</th><th>ACP MFA</th><th>Status</th></tr></thead>
    <tbody>${ccsRows}</tbody>
  </table>
  <h2>Open Gate Blockers</h2>
  <ul>${blockerItems}</ul>
  <p style="font-size:12px;color:#6b7280;">Audit Chain: ${escapeHtml(
    bundle.auditChainVerification.valid ? 'VALID' : 'BROKEN'
  )} (${escapeHtml(bundle.auditChainVerification.count)} entries) | Generated ${escapeHtml(bundle.generatedAt)}</p>
</body>
</html>`;
}

function exportCcsCsv(state, regionScope = 'ALL') {
  const scope = String(regionScope || 'ALL').toUpperCase();
  const corridorsById = new Map((state.corridors || []).map((c) => [c.id, c]));
  const rows = [
    [
      'CCS_ID',
      'CORRIDOR_ID',
      'CORRIDOR_NAME',
      'PHMSA_OPID',
      'API1164_ZONE_ID',
      'TSA_REGION',
      'CCS_NAME',
      'ASSET_TYPE',
      'VENDOR_NAME',
      'PURDUE_LEVEL',
      'IT_OT_DMZ',
      'PHISHING_RESISTANT_MFA',
      'DATA_DIODE',
      'PASSIVE_OT_IDS',
      'APPROVAL_STATUS',
      'FIRMWARE_SHA256',
    ],
  ];

  for (const s of state.ccsSystems || []) {
    const cor = corridorsById.get(s.corridorId);
    const region = (cor && cor.tsaRegion) || s.tsaRegion || 'TSA_REGION_SOUTH';
    if (scope !== 'ALL' && String(region).toUpperCase() !== scope) continue;
    rows.push([
      s.id,
      s.corridorId,
      cor ? cor.name : '',
      cor ? cor.phmsaOpid : '',
      s.api1164ZoneId || (cor ? cor.api1164ZoneId : ''),
      region,
      s.name,
      s.assetType,
      s.vendorName || '',
      `L${s.purdueLevel}`,
      s.itOtSegmentedDmz ? 'YES' : 'NO',
      s.phishingResistantMfa ? 'YES' : 'NO',
      s.unidirectionalDiodeOrBreak ? 'YES' : 'NO',
      s.passiveOtIdsActive ? 'YES' : 'NO',
      s.approvalStatus,
      s.firmwareSha256 || '',
    ]);
  }

  return `\uFEFF${rows.map((r) => r.map(csvCell).join(',')).join('\n')}`;
}

function exportIncidentsCsv(state, regionScope = 'ALL') {
  const scope = String(regionScope || 'ALL').toUpperCase();
  const rows = [
    [
      'INCIDENT_ID',
      'CORRIDOR_ID',
      'TSA_REGION',
      'CATEGORY',
      'SEVERITY',
      'STATUS',
      'DETECTED_AT',
      'CISA_24H_NOTIFIED_AT',
      'TSA_COORD_NOTIFIED_AT',
      'ISLAND_MODE_FALLBACK_READY',
      'SUMMARY',
    ],
  ];

  for (const inc of state.incidents || []) {
    if (scope !== 'ALL' && String(inc.tsaRegion || '').toUpperCase() !== scope) continue;
    rows.push([
      inc.id,
      inc.corridorId,
      inc.tsaRegion,
      inc.category,
      inc.severity,
      inc.status,
      inc.detectedAt,
      inc.cisaNotifiedAt || '',
      inc.tsaCoordNotifiedAt || '',
      inc.islandModeFallbackReady ? 'YES' : 'NO',
      inc.summary || '',
    ]);
  }

  return `\uFEFF${rows.map((r) => r.map(csvCell).join(',')).join('\n')}`;
}

module.exports = {
  csvCell,
  escapeHtml,
  buildTsaInspectionDossierBundle,
  exportTsaDossierHtml,
  exportCcsCsv,
  exportIncidentsCsv,
};
