import crypto from 'node:crypto';
import { csvEscape, escapeHtml } from './security.js';
import { evaluateCompliancePosture } from './compliance-engine.js';

/**
 * LNGSecForge Printable A4 Regulatory HTML Dossier (Dynamic SHA-256 CSP Style Hash, ZERO unsafe-inline)
 * and OWASP Formula-Neutralized UTF-8 BOM CSV Exporters.
 */

const DOSSIER_CSS = `
@page { size: A4; margin: 16mm; }
body { font-family: "Segoe UI", system-ui, -apple-system, sans-serif; color: #0f172a; background: #ffffff; margin: 0; padding: 24px; line-height: 1.45; }
.header { border-bottom: 3px solid #0ea5e9; padding-bottom: 14px; margin-bottom: 20px; display: flex; justify-content: space-between; align-items: flex-end; }
.title { font-size: 22px; font-weight: 700; color: #0c4a6e; margin: 0; }
.subtitle { font-size: 12px; color: #475569; margin: 4px 0 0 0; }
.badge { display: inline-block; padding: 3px 9px; border-radius: 999px; font-size: 11px; font-weight: 700; letter-spacing: 0.04em; }
.badge-pass { background: #dcfce7; color: #166534; }
.badge-fail { background: #fee2e2; color: #991b1b; }
.badge-warn { background: #fef3c7; color: #92400e; }
.grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-bottom: 18px; }
.kpi { border: 1px solid #cbd5e1; border-radius: 8px; padding: 10px 12px; background: #f8fafc; }
.kpi-label { font-size: 11px; color: #64748b; text-transform: uppercase; }
.kpi-value { font-size: 18px; font-weight: 700; color: #0f172a; margin-top: 2px; }
h2 { font-size: 15px; color: #0c4a6e; border-left: 4px solid #0ea5e9; padding-left: 8px; margin: 20px 0 10px 0; }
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
      ? '<tr><td colspan="5">No recorded cyber-physical or LNG release incidents for this facility.</td></tr>'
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

  const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>LNGSecForge Regulatory Dossier — ${escapeHtml(facility.name)}</title>
  <style>${DOSSIER_CSS}</style>
</head>
<body>
  <div class="header">
    <div>
      <h1 class="title">LNGSecForge Regulatory Compliance Dossier</h1>
      <p class="subtitle">PHMSA 49 CFR Part 193 • USCG 33 CFR Part 127 • NFPA 59A • EN 1473 • SIGTTO SSL • EU NIS2 / CER / Methane Reg</p>
    </div>
    <div>
      <span class="badge ${posture.auditRegressionGatePassed ? 'badge-pass' : 'badge-fail'}">${posture.auditRegressionGatePassed ? 'AUDIT READY' : 'BLOCKERS ACTIVE'}</span>
    </div>
  </div>

  <div class="grid">
    <div class="kpi"><div class="kpi-label">Facility</div><div class="kpi-value">${escapeHtml(facility.name)}</div></div>
    <div class="kpi"><div class="kpi-label">Compliance Score</div><div class="kpi-value">${posture.scorePct}%</div></div>
    <div class="kpi"><div class="kpi-label">Risk / Seveso Tier</div><div class="kpi-value">${escapeHtml(facility.classification.riskTier)}</div></div>
    <div class="kpi"><div class="kpi-label">Audit Chain Integrity</div><div class="kpi-value">${auditChainVerification.intact ? 'INTACT' : 'BROKEN'} (${auditChainVerification.count})</div></div>
  </div>

  <h2>1. Facility Identifiers &amp; Regulatory Scope</h2>
  <table>
    <tbody>
      <tr><th>Facility ID</th><td class="mono">${escapeHtml(facility.id)}</td><th>Type / Jurisdiction</th><td>${escapeHtml(facility.facilityType)} / ${escapeHtml(facility.jurisdiction)}</td></tr>
      <tr><th>PHMSA LNG ID</th><td class="mono">${escapeHtml(facility.identifiers.phmsaLngId || 'N/A')}</td><th>FERC Docket</th><td class="mono">${escapeHtml(facility.identifiers.fercDocket || 'N/A')}</td></tr>
      <tr><th>USCG 33 CFR 127 ID</th><td class="mono">${escapeHtml(facility.identifiers.uscgFacilityId || 'N/A')}</td><th>ENTSO-G EIC</th><td class="mono">${escapeHtml(facility.identifiers.eicCode || 'N/A')}</td></tr>
      <tr><th>FSRU / Carrier IMO</th><td class="mono">${escapeHtml(facility.identifiers.imoNumber || 'N/A')}</td><th>Storage Capacity</th><td>${escapeHtml(facility.storageCapacityM3)} m³ (${escapeHtml(facility.classification.lngMassTonnes)} t LNG)</td></tr>
      <tr><th>Frameworks</th><td colspan="3">${escapeHtml(facility.classification.applicableFrameworks.join(', '))}</td></tr>
    </tbody>
  </table>

  <h2>2. 18-Control Regulatory Matrix (LNG-01 .. LNG-18)</h2>
  <table>
    <thead>
      <tr><th>Control</th><th>Domain</th><th>Requirement</th><th>Standard</th><th>Policy</th><th>Status</th></tr>
    </thead>
    <tbody>
      ${controlsRows}
    </tbody>
  </table>

  <h2>3. Recent Safety-PLC / SIGTTO SSL Gate &amp; Cryogenic Telemetry Verifications</h2>
  <table>
    <thead>
      <tr><th>Gate / Telemetry ID</th><th>Type</th><th>Verdict / Status</th><th>Highlights</th><th>Timestamp</th></tr>
    </thead>
    <tbody>
      ${safetyRuns
        .map(
          (r) => `<tr><td class="mono">${escapeHtml(r.id)}</td><td>5-Hard-Block Safety-PLC/SSL</td><td>${escapeHtml(r.evaluation.verdict)} (${r.evaluation.safetyScorePct}%)</td><td>Failed: ${escapeHtml(r.evaluation.failedBlockCodes.join(', ') || 'None')}</td><td class="mono">${escapeHtml(r.evaluation.evaluatedAt)}</td></tr>`
        )
        .join('\n')}
      ${telemetryRuns
        .map(
          (t) => `<tr><td class="mono">${escapeHtml(t.id)}</td><td>Cryogenic/Rollover Physics</td><td>${escapeHtml(t.evaluation.status)} (Rollover: ${escapeHtml(t.evaluation.rolloverRisk)})</td><td>Δρ=${escapeHtml(t.evaluation.thermodynamics.deltaDensityKgM3)} kg/m³, Cargo=${escapeHtml(t.evaluation.valuation.cargoValueUsdFormatted)}</td><td class="mono">${escapeHtml(t.evaluation.evaluatedAt)}</td></tr>`
        )
        .join('\n')}
    </tbody>
  </table>

  <h2>4. Cyber-Physical &amp; LNG Release Incidents</h2>
  <table>
    <thead>
      <tr><th>Incident ID</th><th>Title</th><th>Severity</th><th>Statutory Exposure</th><th>Detected At</th></tr>
    </thead>
    <tbody>
      ${incidentRows}
    </tbody>
  </table>

  <div class="footer">
    Generated by LNGSecForge v1.0.0 at ${escapeHtml(new Date().toISOString())} • Head Audit Hash: <span class="mono">${escapeHtml(auditChainVerification.headHash || 'N/A')}</span>
  </div>
</body>
</html>`;

  return {
    html,
    cspHeader: `default-src 'none'; style-src 'sha256-${DOSSIER_STYLE_SHA256}'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
  };
}

export function exportCsv(headers, rows) {
  const lines = [headers.map(csvEscape).join(',')];
  for (const row of rows) {
    lines.push(row.map(csvEscape).join(','));
  }
  // Prepend UTF-8 BOM for clean Excel opening + OWASP formula neutralization already applied by csvEscape
  return `\uFEFF${lines.join('\r\n')}\r\n`;
}

export function exportFacilitiesCsv(store) {
  const headers = [
    'id',
    'name',
    'facilityType',
    'jurisdiction',
    'storageCapacityM3',
    'throughputMtpa',
    'riskTier',
    'sevesoTier',
    'phmsaLngId',
    'fercDocket',
    'uscgFacilityId',
    'eicCode',
    'imoNumber',
    'complianceScorePct',
  ];
  const rows = store.facilities.map((f) => {
    const p = evaluateCompliancePosture(f, store.waivers);
    return [
      f.id,
      f.name,
      f.facilityType,
      f.jurisdiction,
      f.storageCapacityM3,
      f.throughputMtpa,
      f.classification.riskTier,
      f.classification.sevesoTier,
      f.identifiers.phmsaLngId || '',
      f.identifiers.fercDocket || '',
      f.identifiers.uscgFacilityId || '',
      f.identifiers.eicCode || '',
      f.identifiers.imoNumber || '',
      p.scorePct,
    ];
  });
  return exportCsv(headers, rows);
}

export function exportControlsCsv(store, facilityId) {
  const facility = store.facilities.find((f) => f.id === facilityId);
  if (!facility) return null;
  const posture = evaluateCompliancePosture(facility, store.waivers);
  const headers = ['facilityId', 'controlId', 'domain', 'title', 'standard', 'severity', 'waivable', 'effectiveStatus', 'activeWaiverId'];
  const rows = posture.controls.map((c) => [
    facility.id,
    c.id,
    c.domain,
    c.title,
    c.standard,
    c.severity,
    c.waivable ? 'YES' : 'NO',
    c.effectiveStatus,
    c.activeWaiverId || '',
  ]);
  return exportCsv(headers, rows);
}

export function exportIncidentsCsv(store) {
  const headers = ['id', 'facilityId', 'title', 'severity', 'jurisdiction', 'detectedAt', 'totalUsdExposure', 'totalEurExposure'];
  const rows = store.incidents.map((inc) => [
    inc.id,
    inc.facilityId,
    inc.title,
    inc.severity,
    inc.jurisdiction,
    inc.detectedAt,
    inc.evaluation.financialExposure.totalUsdFormatted,
    inc.evaluation.financialExposure.totalEurFormatted,
  ]);
  return exportCsv(headers, rows);
}

export function exportAuditChainCsv(store) {
  const headers = ['seq', 'id', 'timestamp', 'action', 'actor', 'facilityId', 'summary', 'prevHash', 'hash'];
  const rows = store.auditChain.map((e) => [
    e.seq,
    e.id,
    e.timestamp,
    e.action,
    e.actor,
    e.facilityId || '',
    e.summary,
    e.prevHash,
    e.hash,
  ]);
  return exportCsv(headers, rows);
}
