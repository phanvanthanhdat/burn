'use strict';

const { evaluateSucGate } = require('./compliance-engine');
const { evaluateZoneConduit, evaluateIsaRelease } = require('./railsec-engine');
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

function buildIsaSecurityCaseBundle(state, sucId) {
  const suc = (state.sucs || []).find((s) => s.id === sucId);
  if (!suc) {
    const err = new Error(`Railway SuC "${sucId}" not found`);
    err.status = 404;
    err.code = 'SUC_NOT_FOUND';
    throw err;
  }

  const gate = evaluateSucGate(state, sucId);
  const controls = (state.controls || []).filter((c) => c.sucId === sucId);
  const zones = (state.zones || [])
    .filter((z) => z.sucId === sucId)
    .map((z) => ({
      ...z,
      evaluation: evaluateZoneConduit(z),
    }));
  const isaReleases = (state.isaReleases || [])
    .filter((r) => r.sucId === sucId)
    .map((r) => ({
      ...r,
      evaluation: evaluateIsaRelease(r),
    }));
  const maintenanceItems = (state.maintenanceItems || []).filter((m) => m.sucId === sucId);
  const incidents = (state.incidents || []).filter((i) => i.sucId === sucId);
  const oemSuppliers = (state.oemSuppliers || []).filter(
    (o) => o.sucId === sucId || o.sucId === 'CORRIDOR_ALL'
  );
  const waivers = (state.waivers || []).filter((w) => w.sucId === sucId);
  const vaultEvidence = ((state.vault && state.vault.records) || [])
    .filter((r) => r.sucId === sucId && !r.shredded)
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
    schema: 'railsecforge.ts50701-isa-security-case/v1',
    standards: suc.requiredRegimes,
    generatedAt: new Date().toISOString(),
    suc,
    gate,
    controls,
    zones,
    isaReleases,
    maintenanceItems,
    incidents,
    oemSuppliers,
    waivers,
    vaultEvidence,
    auditChainVerification: verifyAuditChain(state.auditLog || []),
    jwks: getJwksDocument(state),
  };
}

function exportIsaDossierHtml(state, sucId) {
  const bundle = buildIsaSecurityCaseBundle(state, sucId);
  const s = bundle.suc;
  const g = bundle.gate;
  const zoneRows = bundle.zones
    .map(
      (z) =>
        `<tr><td>${escapeHtml(z.name)}</td><td>${escapeHtml(z.zoneType)}</td><td>SL-A ${escapeHtml(
          z.evaluation.achievedSlA
        )} / SL-T ${escapeHtml(z.evaluation.targetSlT)}</td><td>${escapeHtml(
          z.evaluation.frImplemented
        )}/${escapeHtml(z.evaluation.requiredFr)}</td><td>${escapeHtml(z.approvalStatus)}</td></tr>`
    )
    .join('');

  const blockerItems =
    g.blockers.length === 0
      ? '<li>None — SuC cleared for revenue service / ISA sign-off.</li>'
      : g.blockers.map((b) => `<li><strong>${escapeHtml(b.code)}</strong>: ${escapeHtml(b.message)}</li>`).join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<title>ISA Security Case Dossier — ${escapeHtml(s.name)}</title>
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
  <h1>CENELEC TS 50701 / IEC 62443 ISA Security Case Dossier</h1>
  <div class="meta">
    SuC: <strong>${escapeHtml(s.name)}</strong> (${escapeHtml(s.id)}) |
    UIC EVN: <strong>${escapeHtml(s.uicEvn)}</strong> |
    ERA RINF Corridor: <strong>${escapeHtml(s.rinfCorridorId)}</strong> |
    Assessor Body: <strong>${escapeHtml(s.assessorBody)}</strong> |
    Decision: <span class="badge">${escapeHtml(g.decision)}</span>
  </div>
  <p><strong>Safety Integrity Level:</strong> ${escapeHtml(s.safetyIntegrityLevel)} |
     <strong>Target SL-T:</strong> SL-T ${escapeHtml(s.targetSlT)} |
     <strong>Controls Verified:</strong> ${escapeHtml(g.controlsVerified)}/${escapeHtml(g.controlsTotal)} (${escapeHtml(g.controlScorePct)}%) |
     <strong>Estimated Outage &amp; NIS2 Exposure:</strong> ${escapeHtml(g.exposure.totalExposureFormatted)}</p>
  <h2>IEC 62443 Zone &amp; Conduit Matrix</h2>
  <table>
    <thead><tr><th>Zone / Conduit</th><th>Type</th><th>SL-A / SL-T</th><th>FR Coverage</th><th>Status</th></tr></thead>
    <tbody>${zoneRows}</tbody>
  </table>
  <h2>Open Gate Blockers</h2>
  <ul>${blockerItems}</ul>
  <p style="font-size:12px;color:#6b7280;">Audit Chain: ${escapeHtml(
    bundle.auditChainVerification.valid ? 'VALID' : 'BROKEN'
  )} (${escapeHtml(bundle.auditChainVerification.count)} entries) | Generated ${escapeHtml(bundle.generatedAt)}</p>
</body>
</html>`;
}

function exportZonesCsv(state, assessorScope = 'ALL') {
  const scope = String(assessorScope || 'ALL').toUpperCase();
  const sucsById = new Map((state.sucs || []).map((s) => [s.id, s]));
  const rows = [
    [
      'ZONE_ID',
      'SUC_ID',
      'SUC_NAME',
      'UIC_EVN',
      'RINF_CORRIDOR',
      'ASSESSOR_BODY',
      'ZONE_NAME',
      'ZONE_TYPE',
      'SUPPLIER_NAME',
      'SIL',
      'SL_T',
      'SL_A',
      'FR_IMPLEMENTED',
      'EN50159_CAT3',
      'DIODE',
      'APPROVAL_STATUS',
      'FIRMWARE_SHA256',
    ],
  ];

  for (const z of state.zones || []) {
    const suc = sucsById.get(z.sucId);
    const body = (suc && suc.assessorBody) || z.assessorBody || 'TUV_SUD';
    if (scope !== 'ALL' && String(body).toUpperCase() !== scope) continue;
    const ev = evaluateZoneConduit(z);
    rows.push([
      z.id,
      z.sucId,
      suc ? suc.name : '',
      suc ? suc.uicEvn : '',
      suc ? suc.rinfCorridorId : '',
      body,
      z.name,
      z.zoneType,
      z.supplierName || '',
      z.safetyIntegrityLevel,
      ev.targetSlT,
      ev.achievedSlA,
      `${ev.frImplemented}/${ev.requiredFr}`,
      z.en50159Cat3Crypto ? 'YES' : 'NO',
      z.unidirectionalDiode ? 'YES' : 'NO',
      z.approvalStatus,
      z.firmwareSha256 || '',
    ]);
  }

  return `\uFEFF${rows.map((r) => r.map(csvCell).join(',')).join('\n')}`;
}

function exportIncidentsCsv(state, assessorScope = 'ALL') {
  const scope = String(assessorScope || 'ALL').toUpperCase();
  const rows = [
    [
      'INCIDENT_ID',
      'SUC_ID',
      'ASSESSOR_BODY',
      'CATEGORY',
      'SEVERITY',
      'STATUS',
      'DETECTED_AT',
      'NIS2_CSIRT_NOTIFIED_AT',
      'ERA_NSA_NOTIFIED_AT',
      'DEGRADED_FALLBACK_ACTIVE',
      'SUMMARY',
    ],
  ];

  for (const inc of state.incidents || []) {
    if (scope !== 'ALL' && String(inc.assessorBody || '').toUpperCase() !== scope) continue;
    rows.push([
      inc.id,
      inc.sucId,
      inc.assessorBody,
      inc.category,
      inc.severity,
      inc.status,
      inc.detectedAt,
      inc.nis2CsirtNotifiedAt || '',
      inc.eraNsaNotifiedAt || '',
      inc.degradedModeFallbackActive ? 'YES' : 'NO',
      inc.summary || '',
    ]);
  }

  return `\uFEFF${rows.map((r) => r.map(csvCell).join(',')).join('\n')}`;
}

module.exports = {
  csvCell,
  escapeHtml,
  buildIsaSecurityCaseBundle,
  exportIsaDossierHtml,
  exportZonesCsv,
  exportIncidentsCsv,
};
