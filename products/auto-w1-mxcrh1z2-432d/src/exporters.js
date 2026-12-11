import crypto from 'node:crypto';
import { escapeHtml } from './security.js';

/**
 * HydroSecForge OWASP-Safe CSV Exporters (UTF-8 BOM + Formula Neutralization)
 * & Printable A4 Regulatory Dossier HTML Builder (SHA-256 CSP Style Hash — zero unsafe-inline).
 */

const FORMULA_LEAD_RE = /^[=+\-@\t\r]/;

export function neutralizeCsvCell(value) {
  let str = value === null || value === undefined ? '' : String(value);
  if (FORMULA_LEAD_RE.test(str)) {
    str = `'${str}`;
  }
  const escaped = str.replace(/"/g, '""');
  return `"${escaped}"`;
}

export function buildCsv(headers, rows) {
  const bom = '\uFEFF';
  const headerLine = headers.map((h) => neutralizeCsvCell(h)).join(',');
  const dataLines = rows.map((row) => row.map((cell) => neutralizeCsvCell(cell)).join(','));
  return `${bom}${headerLine}\r\n${dataLines.join('\r\n')}\r\n`;
}

export function exportDamsCsv(dams) {
  const headers = [
    'Dam ID',
    'Name',
    'Jurisdiction',
    'NIDID',
    'FERC Project',
    'ICOLD ID',
    'ENTSO-E EIC',
    'Capacity MW',
    'Height (m)',
    'Gross Head (m)',
    'Hazard Potential',
    'Pumped Storage',
    'NERC BES Impact',
    'Risk Tier',
  ];
  const rows = dams.map((d) => [
    d.id,
    d.name,
    d.jurisdiction,
    d.nidId || '',
    d.fercProjectNumber || '',
    d.icoldId || '',
    d.eicCode || '',
    d.installedCapacityMw,
    d.damHeightMeters,
    d.grossHeadMeters,
    d.hazardPotential,
    d.isPumpedStorage ? 'YES' : 'NO',
    d.regulatoryScope?.nercBesImpact || '',
    d.regulatoryScope?.riskTier || '',
  ]);
  return buildCsv(headers, rows);
}

export function exportIncidentsCsv(incidents) {
  const headers = [
    'Incident ID',
    'Dam ID',
    'Category',
    'EAP Condition',
    'Status',
    'Detected At',
    '15m EAP Deadline',
    '1h FERC/E-ISAC Deadline',
    '24h NIS2/CISA Deadline',
    'USD Exposure',
    'NIS2 EUR Cap',
    'Summary',
  ];
  const rows = incidents.map((inc) => [
    inc.id,
    inc.damId,
    inc.category,
    inc.eapCondition,
    inc.status,
    inc.detectedAt,
    inc.clocks?.eapConditionA15MinDeadline || 'N/A',
    inc.clocks?.fercAndEisac1HourDeadline || '',
    inc.clocks?.nis2AndCisa24HourDeadline || '',
    inc.financialExposure?.totalExposureUsdFormatted || '$0.00',
    inc.financialExposure?.nis2StatutoryCapEurFormatted || '€0.00',
    inc.summary || '',
  ]);
  return buildCsv(headers, rows);
}

export function exportControlsCsv(posture) {
  const headers = [
    'Control ID',
    'Domain',
    'Title',
    'Framework',
    'Non-Waivable',
    'Status',
    'Effective Status',
    'Waiver ID',
    'Evidence ID',
    'Notes',
  ];
  const rows = (posture.controls || []).map((c) => [
    c.id,
    c.domain,
    c.title,
    c.framework,
    c.nonWaivable ? 'YES' : 'NO',
    c.status,
    c.effectiveStatus,
    c.waiverId || '',
    c.evidenceId || '',
    c.notes || '',
  ]);
  return buildCsv(headers, rows);
}

const DOSSIER_CSS = `
  @page { size: A4; margin: 18mm; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; background: #ffffff; margin: 0; padding: 24px; line-height: 1.45; }
  .header { border-bottom: 3px solid #0369a1; padding-bottom: 12px; margin-bottom: 20px; display: flex; justify-content: space-between; align-items: flex-end; }
  .brand { font-size: 22px; font-weight: 800; color: #0c4a6e; letter-spacing: -0.02em; }
  .sub { font-size: 12px; color: #475569; margin-top: 2px; }
  .badge { display: inline-block; padding: 3px 9px; border-radius: 999px; font-size: 11px; font-weight: 700; background: #e0f2fe; color: #0369a1; }
  .badge-pass { background: #dcfce7; color: #166534; }
  .badge-fail { background: #fee2e2; color: #991b1b; }
  .grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; margin-bottom: 18px; }
  .card { border: 1px solid #cbd5e1; border-radius: 8px; padding: 10px 12px; background: #f8fafc; }
  .card-label { font-size: 10px; text-transform: uppercase; color: #64748b; letter-spacing: 0.06em; }
  .card-val { font-size: 15px; font-weight: 700; color: #0f172a; margin-top: 3px; }
  h2 { font-size: 14px; color: #0c4a6e; border-bottom: 1px solid #e2e8f0; padding-bottom: 4px; margin: 18px 0 10px; text-transform: uppercase; letter-spacing: 0.04em; }
  table { width: 100%; border-collapse: collapse; font-size: 11.5px; margin-bottom: 14px; }
  th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; vertical-align: top; }
  th { background: #f1f5f9; font-weight: 700; color: #1e293b; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 10.5px; word-break: break-all; }
  .footer { margin-top: 24px; padding-top: 10px; border-top: 1px solid #cbd5e1; font-size: 10.5px; color: #64748b; }
`;

export const DOSSIER_STYLE_SHA256 = crypto
  .createHash('sha256')
  .update(DOSSIER_CSS, 'utf8')
  .digest('base64');

export function buildPrintableDossierHtml({ dam, posture, latestSafety, latestTelemetry, incidents, auditCheck, attestationToken }) {
  const controlRows = (posture.controls || [])
    .map(
      (c) => `<tr>
        <td class="mono">${escapeHtml(c.id)}</td>
        <td>${escapeHtml(c.title)}${c.nonWaivable ? ' <strong>[NON-WAIVABLE]</strong>' : ''}</td>
        <td>${escapeHtml(c.framework)}</td>
        <td><span class="badge ${c.effectiveStatus === 'PASS' ? 'badge-pass' : c.effectiveStatus === 'FAIL' ? 'badge-fail' : ''}">${escapeHtml(c.effectiveStatus)}</span></td>
      </tr>`,
    )
    .join('\n');

  const incidentRows = (incidents || []).length
    ? incidents
        .map(
          (i) => `<tr>
            <td class="mono">${escapeHtml(i.id)}</td>
            <td>${escapeHtml(i.category)}</td>
            <td>${escapeHtml(i.eapCondition)}</td>
            <td>${escapeHtml(i.clocks?.fercAndEisac1HourDeadline || '')}</td>
            <td>${escapeHtml(i.financialExposure?.totalExposureUsdFormatted || '$0.00')}</td>
          </tr>`,
        )
        .join('\n')
    : '<tr><td colspan="5">No open or historical cyber-physical incidents recorded for this hydro facility.</td></tr>';

  const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>HydroSecForge Regulatory Dossier — ${escapeHtml(dam.name)}</title>
  <style>${DOSSIER_CSS}</style>
</head>
<body>
  <div class="header">
    <div>
      <div class="brand">HydroSecForge — FERC Part 12D / ICOLD / NIS2 Regulatory Dossier</div>
      <div class="sub">Facility: ${escapeHtml(dam.name)} (${escapeHtml(dam.id)}) · Jurisdiction: ${escapeHtml(dam.jurisdiction)}</div>
    </div>
    <div class="badge ${posture.auditRegressionGateBlocked ? 'badge-fail' : 'badge-pass'}">${escapeHtml(posture.postureVerdict)} (${posture.scorePercent}%)</div>
  </div>

  <div class="grid">
    <div class="card"><div class="card-label">USACE NIDID / FERC Docket</div><div class="card-val mono">${escapeHtml(dam.nidId || 'N/A')} · ${escapeHtml(dam.fercProjectNumber || 'N/A')}</div></div>
    <div class="card"><div class="card-label">ICOLD / ENTSO-E EIC</div><div class="card-val mono">${escapeHtml(dam.icoldId || 'N/A')} · ${escapeHtml(dam.eicCode || 'N/A')}</div></div>
    <div class="card"><div class="card-label">Capacity & Gross Head</div><div class="card-val">${escapeHtml(dam.installedCapacityMw)} MW · ${escapeHtml(dam.grossHeadMeters)} m (${dam.isPumpedStorage ? 'PSH' : 'Conventional'})</div></div>
    <div class="card"><div class="card-label">Hazard & NERC BES Impact</div><div class="card-val">${escapeHtml(dam.hazardPotential)} · ${escapeHtml(dam.regulatoryScope?.nercBesImpact || 'N/A')}</div></div>
    <div class="card"><div class="card-label">Spillway / Governor Safety Gate</div><div class="card-val">${escapeHtml(latestSafety?.verdict || 'NOT_EVALUATED')}</div></div>
    <div class="card"><div class="card-label">Instrumentation Telemetry Integrity</div><div class="card-val">${escapeHtml(latestTelemetry?.verdict || 'NOT_EVALUATED')}</div></div>
  </div>

  <h2>18-Control Dam Safety & Hydro OT Cybersecurity Matrix</h2>
  <table>
    <thead><tr><th>ID</th><th>Control Requirement</th><th>Framework</th><th>Effective Status</th></tr></thead>
    <tbody>${controlRows}</tbody>
  </table>

  <h2>Cyber-Physical & EAP Incident Register</h2>
  <table>
    <thead><tr><th>Incident ID</th><th>Category</th><th>EAP</th><th>1h FERC/E-ISAC Deadline</th><th>USD Exposure</th></tr></thead>
    <tbody>${incidentRows}</tbody>
  </table>

  <h2>Cryptographic Audit Ledger & Offline Ed25519 Posture Attestation (HYPA1)</h2>
  <p>Audit Chain Integrity: <strong>${auditCheck.valid ? 'VERIFIED INTACT' : 'BROKEN'}</strong> (${auditCheck.length} entries · Head SHA-256: <span class="mono">${escapeHtml(auditCheck.headHash || '')}</span>)</p>
  <p class="mono">${escapeHtml(attestationToken || '')}</p>

  <div class="footer">
    Generated by HydroSecForge v1.0.0 at ${escapeHtml(new Date().toISOString())} · Verify Ed25519 certificates offline using /.well-known/jwks.json.
  </div>
</body>
</html>`;

  return {
    html,
    cspHeader: `default-src 'none'; style-src 'sha256-${DOSSIER_STYLE_SHA256}'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'`,
  };
}
