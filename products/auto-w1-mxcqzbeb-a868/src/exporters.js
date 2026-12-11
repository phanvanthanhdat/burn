import crypto from 'node:crypto';
import { escapeHtml } from './security.js';
import { computeFacilityComplianceSummary } from './compliance-engine.js';

/**
 * OWASP Formula-Neutralized UTF-8 BOM CSV Exporters
 * & Printable A4 HTML Compliance Dossier (SHA-256 CSP Style Hash, zero unsafe-inline).
 */

export function sanitizeCsvCell(value) {
  let str = String(value ?? '');
  // OWASP CSV Injection neutralization: prefix leading = + - @ \t \r with single quote
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function buildCsv(headers, rows) {
  const bom = '\uFEFF';
  const lines = [headers.map(sanitizeCsvCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(sanitizeCsvCell).join(','));
  }
  return bom + lines.join('\r\n') + '\r\n';
}

export function exportControlsCsv(state, facilityId) {
  const controls = state.controls.filter((c) => !facilityId || c.facilityId === facilityId);
  return buildCsv(
    ['Control ID', 'Facility ID', 'Domain', 'Title', 'Framework', 'Non-Waivable', 'Status', 'Tested By', 'Last Tested', 'Notes'],
    controls.map((c) => [
      c.id,
      c.facilityId,
      c.domain,
      c.title,
      c.framework,
      c.nonWaivable ? 'YES' : 'NO',
      c.status,
      c.testedBy || '',
      c.lastTestedAt || '',
      c.notes || '',
    ])
  );
}

export function exportRfnboBatchesCsv(state, facilityId) {
  const batches = state.rfnboBatches.filter((b) => !facilityId || b.facilityId === facilityId);
  return buildCsv(
    ['Batch ID', 'Facility ID', 'Period Start', 'Period End', 'Bidding Zone', 'H2 (g)', 'Electricity (Wh)', 'Specific Energy (Wh/kg)', 'CI (g CO2e/kg)', 'RFNBO Qualified', 'IRA 45V Tier', '45V Credit (USD cents)', 'Commitment SHA-256'],
    batches.map((b) => [
      b.batchId,
      b.facilityId,
      b.periodStart,
      b.periodEnd,
      b.biddingZone,
      b.hydrogenGrams,
      b.electricityWh,
      b.specificEnergyWhPerKg,
      b.totalCarbonIntensityGPerKg,
      b.rfnboQualified ? 'YES' : 'NO',
      b.ira45vTier,
      b.total45vCreditUsdCents,
      b.commitmentHash,
    ])
  );
}

const DOSSIER_CSS = `
  @page { size: A4; margin: 16mm; }
  body { font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; color: #0f172a; background: #ffffff; margin: 0; padding: 24px; line-height: 1.45; }
  .sheet { max-width: 820px; margin: 0 auto; }
  .hdr { border-bottom: 3px solid #0284c7; padding-bottom: 12px; margin-bottom: 18px; display: flex; justify-content: space-between; align-items: flex-end; }
  .brand { font-size: 22px; font-weight: 800; color: #0369a1; letter-spacing: -0.02em; }
  .sub { font-size: 12px; color: #475569; }
  .badge { display: inline-block; padding: 4px 10px; border-radius: 999px; font-size: 11px; font-weight: 700; }
  .pass { background: #dcfce7; color: #166534; }
  .fail { background: #fee2e2; color: #991b1b; }
  .warn { background: #fef9c3; color: #854d0e; }
  .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin: 14px 0 20px; }
  .kpi { border: 1px solid #cbd5e1; border-radius: 8px; padding: 10px; background: #f8fafc; }
  .kpi-lbl { font-size: 10px; text-transform: uppercase; color: #64748b; font-weight: 700; }
  .kpi-val { font-size: 18px; font-weight: 800; color: #0f172a; margin-top: 4px; }
  h2 { font-size: 14px; text-transform: uppercase; letter-spacing: 0.04em; color: #0369a1; border-bottom: 1px solid #e2e8f0; padding-bottom: 4px; margin-top: 20px; }
  table { width: 100%; border-collapse: collapse; font-size: 11.5px; margin-top: 8px; }
  th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; }
  th { background: #f1f5f9; font-weight: 700; }
  .mono { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 10.5px; word-break: break-all; }
  .foot { margin-top: 24px; border-top: 1px solid #cbd5e1; padding-top: 10px; font-size: 10.5px; color: #64748b; }
`;

export const DOSSIER_CSS_SHA256 = crypto.createHash('sha256').update(DOSSIER_CSS, 'utf8').digest('base64');

export function renderPrintableDossierHtml(state, facility, packCert = null) {
  const summary = computeFacilityComplianceSummary(state, facility.id);
  const controls = state.controls.filter((c) => c.facilityId === facility.id);
  const safetyGates = state.safetyGates.filter((g) => g.facilityId === facility.id).slice(-3).reverse();
  const batches = state.rfnboBatches.filter((b) => b.facilityId === facility.id).slice(-5).reverse();

  const controlRows = controls
    .map(
      (c) => `<tr>
        <td class="mono">${escapeHtml(c.id)}</td>
        <td>${escapeHtml(c.title)}${c.nonWaivable ? ' <strong>[NON-WAIVABLE]</strong>' : ''}</td>
        <td>${escapeHtml(c.framework)}</td>
        <td><span class="badge ${c.status === 'PASS' ? 'pass' : c.status === 'FAIL' ? 'fail' : 'warn'}">${escapeHtml(c.status)}</span></td>
      </tr>`
    )
    .join('');

  const batchRows = batches.length
    ? batches
        .map(
          (b) => `<tr>
            <td class="mono">${escapeHtml(b.batchId)}</td>
            <td>${escapeHtml(b.biddingZone)}</td>
            <td>${escapeHtml(b.totalCarbonIntensityGPerKg)} g/kg</td>
            <td><span class="badge ${b.rfnboQualified ? 'pass' : 'fail'}">${b.rfnboQualified ? 'QUALIFIED' : 'REJECTED'}</span></td>
            <td class="mono">${escapeHtml(b.ira45vTier)}</td>
          </tr>`
        )
        .join('')
    : '<tr><td colspan="5">No RFNBO / IRA 45V telemetry batches recorded.</td></tr>';

  const latestGate = safetyGates[0];
  const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>H2SecForge Regulatory Audit Dossier — ${escapeHtml(facility.name)}</title>
  <style>${DOSSIER_CSS}</style>
</head>
<body>
  <div class="sheet">
    <div class="hdr">
      <div>
        <div class="brand">H2SecForge — Hydrogen OT Compliance Dossier</div>
        <div class="sub">${escapeHtml(facility.name)} | EIC: ${escapeHtml(facility.eicCode || 'N/A')} | ${escapeHtml(facility.facilityType)} | ${escapeHtml(facility.jurisdiction)}</div>
      </div>
      <div>
        <span class="badge ${summary.auditReady ? 'pass' : 'fail'}">${summary.auditReady ? 'AUDIT READY' : 'ACTION REQUIRED'}</span>
      </div>
    </div>

    <div class="grid">
      <div class="kpi"><div class="kpi-lbl">Compliance Score</div><div class="kpi-val">${summary.scorePct}%</div></div>
      <div class="kpi"><div class="kpi-lbl">Controls Passed</div><div class="kpi-val">${summary.passed}/${summary.totalControls}</div></div>
      <div class="kpi"><div class="kpi-lbl">Hazard Tier</div><div class="kpi-val">${escapeHtml(facility.scope?.hazardTier || 'N/A')}</div></div>
      <div class="kpi"><div class="kpi-lbl">Safety-PLC Gate</div><div class="kpi-val">${escapeHtml(latestGate?.decision || 'PENDING')}</div></div>
    </div>

    <h2>1. Regulatory Scope &amp; Statutory Classification</h2>
    <table>
      <tr><th>EU NIS2 Sector 1(e)</th><td>${escapeHtml(facility.scope?.nis2Class || 'N/A')}</td><th>EU Seveso III (Entry 15)</th><td>${escapeHtml(facility.scope?.sevesoTier || 'N/A')}</td></tr>
      <tr><th>US OSHA PSM / EPA RMP</th><td>${facility.scope?.oshaPsmTriggered ? 'TRIGGERED (>=4,536 kg)' : 'Below Threshold'}</td><th>On-Site H2 / Capacity</th><td>${escapeHtml(facility.onSiteStorageKg)} kg / ${escapeHtml(facility.electrolyzerCapacityMw)} MW</td></tr>
      <tr><th>Applicable Frameworks</th><td colspan="3">${escapeHtml((facility.scope?.frameworks || []).join(', '))}</td></tr>
    </table>

    <h2>2. 18-Control Hydrogen OT Compliance Matrix (H2-01..H2-18)</h2>
    <table>
      <thead><tr><th>ID</th><th>Control Requirement</th><th>Standard</th><th>Status</th></tr></thead>
      <tbody>${controlRows}</tbody>
    </table>

    <h2>3. RFNBO &amp; US IRA §45V Renewable Telemetry Integrity Batches</h2>
    <table>
      <thead><tr><th>Batch ID</th><th>Bidding Zone</th><th>Carbon Intensity</th><th>EU RFNBO</th><th>US §45V Tier</th></tr></thead>
      <tbody>${batchRows}</tbody>
    </table>

    <h2>4. Offline Ed25519 Cryptographic Attestation</h2>
    <div class="mono">${packCert ? escapeHtml(packCert.token) : 'Generate /audit-pack to embed signed H2PA1 Ed25519 certificate.'}</div>

    <div class="foot">
      Generated by H2SecForge v1.0.0 at ${escapeHtml(new Date().toISOString())} | Verify offline via /.well-known/jwks.json | Zero-Leakage Printable A4 Dossier
    </div>
  </div>
</body>
</html>`;

  return {
    html,
    cspHeader: `default-src 'none'; style-src 'sha256-${DOSSIER_CSS_SHA256}'; img-src 'self' data:; frame-ancestors 'none'`,
  };
}
