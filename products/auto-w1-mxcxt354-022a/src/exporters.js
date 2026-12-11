import crypto from 'node:crypto';
import { csvEscape, escapeHtml } from './security.js';
import { evaluateCompliancePosture } from './compliance-engine.js';

/**
 * RigSecForge Printable A4 Regulatory HTML Dossier (Dynamic SHA-256 CSP Style Hash, ZERO unsafe-inline)
 * and OWASP Formula-Neutralized UTF-8 BOM CSV Exporters.
 */

const DOSSIER_CSS = `
@page { size: A4; margin: 16mm; }
body { font-family: "Segoe UI", system-ui, -apple-system, sans-serif; color: #0f172a; background: #ffffff; margin: 0; padding: 24px; line-height: 1.45; }
.header { border-bottom: 3px solid #f59e0b; padding-bottom: 14px; margin-bottom: 20px; display: flex; justify-content: space-between; align-items: flex-end; }
.title { font-size: 22px; font-weight: 700; color: #1e293b; margin: 0; }
.subtitle { font-size: 12px; color: #475569; margin: 4px 0 0 0; }
.badge { display: inline-block; padding: 3px 9px; border-radius: 999px; font-size: 11px; font-weight: 700; letter-spacing: 0.04em; }
.badge-pass { background: #dcfce7; color: #166534; }
.badge-fail { background: #fee2e2; color: #991b1b; }
.badge-warn { background: #fef3c7; color: #92400e; }
.grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-bottom: 18px; }
.kpi { border: 1px solid #cbd5e1; border-radius: 8px; padding: 10px 12px; background: #f8fafc; }
.kpi-label { font-size: 11px; color: #64748b; text-transform: uppercase; }
.kpi-value { font-size: 18px; font-weight: 700; color: #0f172a; margin-top: 2px; }
h2 { font-size: 15px; color: #0f172a; border-left: 4px solid #f59e0b; padding-left: 8px; margin: 20px 0 10px 0; }
table { width: 100%; border-collapse: collapse; font-size: 12px; margin-bottom: 16px; }
th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; vertical-align: top; }
th { background: #f1f5f9; color: #1e293b; font-weight: 600; }
.mono { font-family: Consolas, ui-monospace, monospace; font-size: 11px; word-break: break-all; }
.footer { margin-top: 24px; padding-top: 10px; border-top: 1px solid #cbd5e1; font-size: 11px; color: #64748b; }
`.trim();

export const DOSSIER_STYLE_SHA256 = crypto
  .createHash('sha256')
  .update(DOSSIER_CSS, 'utf8')
  .digest('base64');

export function renderRegulatoryDossierHtml(store, facility, auditChainVerification) {
  const posture = evaluateCompliancePosture(facility, store.waivers);
  const safetyRuns = store.safetyGateRuns.filter((r) => r.facilityId === facility.id).slice(-5).reverse();
  const telemetryRuns = store.telemetryRuns.filter((r) => r.facilityId === facility.id).slice(-5).reverse();
  const incidents = store.incidents.filter((i) => i.facilityId === facility.id);

  const controlsRows = posture.controls
    .map(
      (c) => `<tr>
        <td class="mono">${escapeHtml(c.id)}</td>
        <td>${escapeHtml(c.domain)}</td>
        <td>${escapeHtml(c.title)}</td>
        <td>${escapeHtml(c.standard)}</td>
        <td>${c.waivable ? 'Waivable' : '<strong>NON-WAIVABLE</strong>'}</td>
        <td><span class="badge ${c.effectiveStatus === 'PASS' ? 'badge-pass' : c.effectiveStatus === 'WAIVED' ? 'badge-warn' : 'badge-fail'}">${escapeHtml(c.effectiveStatus)}</span></td>
      </tr>`
    )
    .join('\n');

  const incidentRows =
    incidents.length === 0
      ? '<tr><td colspan="5">No recorded offshore cyber-physical or well-control incidents for this unit.</td></tr>'
      : incidents
          .map(
            (inc) => `<tr>
              <td class="mono">${escapeHtml(inc.id)}</td>
              <td>${escapeHtml(inc.title)}</td>
              <td>${escapeHtml(inc.severity)}</td>
              <td>${escapeHtml(inc.evaluation.financialExposure.totalUsdFormatted)} / ${escapeHtml(inc.evaluation.financialExposure.totalEurFormatted)}</td>
              <td class="mono">${escapeHtml(inc.detectedAt)}</td>
            </tr>`
          )
          .join('\n');

  const gateRows =
    safetyRuns.length === 0 && telemetryRuns.length === 0
      ? '<tr><td colspan="5">No safety-PLC gate or telemetry runs recorded yet.</td></tr>'
      : [
          ...safetyRuns.map(
            (r) => `<tr>
              <td class="mono">${escapeHtml(r.id)}</td>
              <td>BOP/ESD Safety-PLC Gate</td>
              <td><span class="badge ${r.result.passed ? 'badge-pass' : 'badge-fail'}">${escapeHtml(r.result.verdict)}</span></td>
              <td>${r.result.blocks.length === 0 ? 'All 5 Hard-Blocks passed' : escapeHtml(r.result.blocks.map((b) => b.code).join(', '))}</td>
              <td class="mono">${escapeHtml(r.result.evaluatedAt)}</td>
            </tr>`
          ),
          ...telemetryRuns.map(
            (t) => `<tr>
              <td class="mono">${escapeHtml(t.id)}</td>
              <td>Well-Control / Gas Telemetry</td>
              <td><span class="badge ${t.result.status === 'NOMINAL' ? 'badge-pass' : 'badge-fail'}">${escapeHtml(t.result.status)}</span></td>
              <td>BOP ${escapeHtml(t.result.telemetry.bopAccumulatorPsi)} psi, Pit ${escapeHtml(t.result.telemetry.mudPitGainBbl)} bbl</td>
              <td class="mono">${escapeHtml(t.result.evaluatedAt)}</td>
            </tr>`
          ),
        ].join('\n');

  const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>RigSecForge Regulatory Dossier — ${escapeHtml(facility.name)}</title>
  <style>${DOSSIER_CSS}</style>
</head>
<body>
  <div class="header">
    <div>
      <h1 class="title">RigSecForge Offshore Regulatory Compliance Dossier</h1>
      <p class="subtitle">BSEE 30 CFR 250 SEMS • USCG MODU • Havtil / NORSOK Z-015 / NOROG 104 • UK HSE OSCR • API STD 53 • IEC 62443</p>
    </div>
    <div>
      <span class="badge ${posture.auditRegressionGatePassed ? 'badge-pass' : 'badge-fail'}">${posture.auditRegressionGatePassed ? 'AUDIT READY' : 'BLOCKERS ACTIVE'}</span>
    </div>
  </div>

  <div class="grid">
    <div class="kpi"><div class="kpi-label">Offshore Unit</div><div class="kpi-value">${escapeHtml(facility.name)}</div></div>
    <div class="kpi"><div class="kpi-label">Compliance Score</div><div class="kpi-value">${posture.scorePct}%</div></div>
    <div class="kpi"><div class="kpi-label">Hazard / HPHT Tier</div><div class="kpi-value">${escapeHtml(facility.classification.riskTier)}</div></div>
    <div class="kpi"><div class="kpi-label">Audit Chain Integrity</div><div class="kpi-value">${auditChainVerification.intact ? 'INTACT' : 'BROKEN'} (${auditChainVerification.count})</div></div>
  </div>

  <h2>1. Offshore Unit Identifiers &amp; Regulatory Scope</h2>
  <table>
    <tbody>
      <tr><th>Facility ID</th><td class="mono">${escapeHtml(facility.id)}</td><th>Type / Jurisdiction</th><td>${escapeHtml(facility.facilityType)} / ${escapeHtml(facility.jurisdiction)}</td></tr>
      <tr><th>API-14 Well Number</th><td class="mono">${escapeHtml(facility.identifiers.apiWellNumber || 'N/A')}</td><th>BSEE OPID / Complex</th><td class="mono">${escapeHtml(facility.identifiers.bseeComplexId || 'N/A')}</td></tr>
      <tr><th>IMO Vessel / MODU</th><td class="mono">${escapeHtml(facility.identifiers.imoNumber || 'N/A')}</td><th>Norway NPDID / UK NSTA</th><td class="mono">${escapeHtml(facility.identifiers.nordicUkFieldId || 'N/A')}</td></tr>
      <tr><th>Primary Safety Asset</th><td class="mono">${escapeHtml(facility.identifiers.primaryAssetId || 'N/A')}</td><th>Water Depth / BHP</th><td>${escapeHtml(facility.waterDepthMeters)} m / ${escapeHtml(facility.wellPressurePsi)} psi</td></tr>
      <tr><th>Frameworks</th><td colspan="3">${escapeHtml(facility.classification.applicableFrameworks.join(', '))}</td></tr>
    </tbody>
  </table>

  <h2>2. 18-Control Offshore Matrix (RIG-01 .. RIG-18)</h2>
  <table>
    <thead>
      <tr><th>Control</th><th>Domain</th><th>Requirement</th><th>Standard</th><th>Policy</th><th>Status</th></tr>
    </thead>
    <tbody>
      ${controlsRows}
    </tbody>
  </table>

  <h2>3. Recent BOP Safety-PLC Gate &amp; Well-Control Telemetry Verifications</h2>
  <table>
    <thead>
      <tr><th>Record ID</th><th>Type</th><th>Verdict / Status</th><th>Highlights</th><th>Timestamp</th></tr>
    </thead>
    <tbody>
      ${gateRows}
    </tbody>
  </table>

  <h2>4. Cyber-Physical &amp; Well-Control Incident Ledger</h2>
  <table>
    <thead>
      <tr><th>Incident ID</th><th>Title</th><th>Severity</th><th>Statutory &amp; Spread Exposure</th><th>Detected At</th></tr>
    </thead>
    <tbody>
      ${incidentRows}
    </tbody>
  </table>

  <div class="footer">
    Generated by RigSecForge v1.0.0 at ${escapeHtml(new Date().toISOString())} • Head Audit Hash: <span class="mono">${escapeHtml(auditChainVerification.headHash || 'N/A')}</span>
  </div>
</body>
</html>`;

  return {
    html,
    cspHeader: `default-src 'none'; style-src 'sha256-${DOSSIER_STYLE_SHA256}'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
  };
}

function buildBomCsv(headers, rows) {
  const lines = [headers.map(csvEscape).join(',')];
  for (const row of rows) {
    lines.push(row.map(csvEscape).join(','));
  }
  return '\uFEFF' + lines.join('\r\n') + '\r\n';
}

export function exportFacilitiesCsv(facilities) {
  return buildBomCsv(
    ['ID', 'Name', 'Type', 'Jurisdiction', 'API_Well', 'BSEE_Complex', 'IMO', 'NPDID_UKNSTA', 'Water_Depth_M', 'Well_PSI', 'Risk_Tier'],
    facilities.map((f) => [
      f.id,
      f.name,
      f.facilityType,
      f.jurisdiction,
      f.identifiers.apiWellNumber || '',
      f.identifiers.bseeComplexId || '',
      f.identifiers.imoNumber || '',
      f.identifiers.nordicUkFieldId || '',
      f.waterDepthMeters,
      f.wellPressurePsi,
      f.classification.riskTier,
    ])
  );
}

export function exportControlsCsv(facility, waivers = []) {
  const posture = evaluateCompliancePosture(facility, waivers);
  return buildBomCsv(
    ['Facility_ID', 'Control_ID', 'Domain', 'Title', 'Standard', 'Waivable', 'Raw_Status', 'Effective_Status', 'Notes'],
    posture.controls.map((c) => [
      facility.id,
      c.id,
      c.domain,
      c.title,
      c.standard,
      c.waivable ? 'YES' : 'NO',
      c.rawStatus,
      c.effectiveStatus,
      c.notes,
    ])
  );
}

export function exportIncidentsCsv(incidents) {
  return buildBomCsv(
    ['Incident_ID', 'Facility_ID', 'Title', 'Severity', 'Detected_At', 'Exposure_USD', 'Exposure_EUR'],
    incidents.map((i) => [
      i.id,
      i.facilityId,
      i.title,
      i.severity,
      i.detectedAt,
      i.evaluation.financialExposure.totalUsdFormatted,
      i.evaluation.financialExposure.totalEurFormatted,
    ])
  );
}

export function exportAuditChainCsv(auditChain) {
  return buildBomCsv(
    ['Seq', 'Timestamp', 'Actor', 'Action', 'Facility_ID', 'Prev_Hash', 'Hash'],
    auditChain.map((a) => [a.seq, a.timestamp, a.actor, a.action, a.facilityId, a.prevHash, a.hash])
  );
}
