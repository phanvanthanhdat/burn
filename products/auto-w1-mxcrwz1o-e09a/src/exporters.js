import crypto from 'node:crypto';
import { escapeHtml } from './security.js';
import { computeReadinessPosture } from './compliance-engine.js';

/**
 * CCUSSecForge Exporters
 * 1. OWASP CSV Formula-Injection Neutralized Raw UTF-8 BOM CSV Exporters
 * 2. Printable A4 HTML Regulatory Dossier with SHA-256 CSP Style Hash (zero unsafe-inline)
 */

const FORMULA_TRIGGERS = /^[=+\-@\t\r]/;

export function neutralizeCsvCell(value) {
  let str = value === null || value === undefined ? '' : String(value);
  if (FORMULA_TRIGGERS.test(str)) {
    str = `'${str}`;
  }
  const escaped = str.replace(/"/g, '""');
  return `"${escaped}"`;
}

export function rowsToUtf8BomCsv(headers, rows) {
  const headerLine = headers.map(neutralizeCsvCell).join(',');
  const dataLines = rows.map((row) =>
    headers.map((h) => neutralizeCsvCell(row[h])).join(','),
  );
  return `\uFEFF${[headerLine, ...dataLines].join('\r\n')}\r\n`;
}

export function exportFacilitiesCsv(state) {
  const headers = [
    'id',
    'name',
    'operator',
    'country',
    'storageFormation',
    'apiWellNumber',
    'epaClassViPermit',
    'epaGhgrpId',
    'euEtsInstallationId',
    'ccusAssetId',
    'annualCapacityMt',
    'fracturePressureBar',
    'maxInjectionPressureBar',
    'hazardTier',
    'creditPathway',
  ];
  const rows = (state.facilities || []).map((f) => ({
    id: f.id,
    name: f.name,
    operator: f.operator,
    country: f.country,
    storageFormation: f.storageFormation,
    apiWellNumber: f.apiWellNumber || '',
    epaClassViPermit: f.epaClassViPermit || '',
    epaGhgrpId: f.epaGhgrpId || '',
    euEtsInstallationId: f.euEtsInstallationId || '',
    ccusAssetId: f.ccusAssetId || '',
    annualCapacityMt: f.annualCapacityMt,
    fracturePressureBar: f.fracturePressureBar,
    maxInjectionPressureBar: f.maxInjectionPressureBar,
    hazardTier: f.scope?.hazardTier || '',
    creditPathway: f.creditPathway || '',
  }));
  return rowsToUtf8BomCsv(headers, rows);
}

export function exportMrvLedgerCsv(state) {
  const headers = [
    'id',
    'facilityId',
    'reportingPeriod',
    'creditPathway',
    'totalInjectedKg',
    'netSequesteredKg',
    'netSequesteredTonnes',
    'irs45qCreditUsd',
    'irs45qRecaptureUsd',
    'euEtsAllowanceEur',
    'integrityStatus',
    'anomalyCount',
    'evaluatedAt',
  ];
  const rows = (state.mrvBatches || []).map((m) => ({
    id: m.id,
    facilityId: m.facilityId,
    reportingPeriod: m.reportingPeriod,
    creditPathway: m.creditPathway,
    totalInjectedKg: m.massBalance?.totalInjectedKg || '0',
    netSequesteredKg: m.massBalance?.netSequesteredKg || '0',
    netSequesteredTonnes: m.massBalance?.netSequesteredTonnes ?? 0,
    irs45qCreditUsd: m.valuation?.irs45qCreditUsd || '0.00',
    irs45qRecaptureUsd: m.valuation?.irs45qRecaptureUsd || '0.00',
    euEtsAllowanceEur: m.valuation?.euEtsAllowanceEur || '0.00',
    integrityStatus: m.integrityStatus,
    anomalyCount: (m.anomalies || []).length,
    evaluatedAt: m.evaluatedAt,
  }));
  return rowsToUtf8BomCsv(headers, rows);
}

export function exportIncidentsCsv(state) {
  const headers = [
    'id',
    'facilityId',
    'title',
    'category',
    'severity',
    'status',
    'totalUsdExposure',
    'euNis2ReserveEur',
    'detectedAt',
  ];
  const rows = (state.incidents || []).map((inc) => ({
    id: inc.id,
    facilityId: inc.facilityId,
    title: inc.title,
    category: inc.category,
    severity: inc.severity,
    status: inc.status,
    totalUsdExposure: inc.exposure?.totalUsdExposure || '0.00',
    euNis2ReserveEur: inc.exposure?.euNis2ReserveEur || '0.00',
    detectedAt: inc.detectedAt,
  }));
  return rowsToUtf8BomCsv(headers, rows);
}

export function exportAuditCsv(state) {
  const headers = ['id', 'timestamp', 'eventType', 'actor', 'resourceId', 'prevHash', 'hash'];
  const rows = (state.auditLedger || []).map((a) => ({
    id: a.id,
    timestamp: a.timestamp,
    eventType: a.eventType,
    actor: a.actor,
    resourceId: a.resourceId || '',
    prevHash: a.prevHash,
    hash: a.hash,
  }));
  return rowsToUtf8BomCsv(headers, rows);
}

const DOSSIER_CSS = `
@page { size: A4; margin: 16mm; }
body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; line-height: 1.45; margin: 0; padding: 24px; background: #ffffff; }
header { border-bottom: 3px solid #0284c7; padding-bottom: 12px; margin-bottom: 18px; display: flex; justify-content: space-between; align-items: baseline; }
h1 { margin: 0; font-size: 20px; color: #0c4a6e; }
h2 { font-size: 14px; text-transform: uppercase; letter-spacing: 0.05em; color: #0369a1; border-bottom: 1px solid #cbd5e1; padding-bottom: 4px; margin-top: 20px; }
.meta { font-size: 12px; color: #475569; }
.grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 10px; margin: 12px 0; }
.card { border: 1px solid #cbd5e1; border-radius: 6px; padding: 10px; background: #f8fafc; }
.card .label { font-size: 11px; color: #64748b; text-transform: uppercase; }
.card .val { font-size: 16px; font-weight: 700; color: #0f172a; margin-top: 2px; }
table { width: 100%; border-collapse: collapse; font-size: 11.5px; margin-top: 8px; }
th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; }
th { background: #e0f2fe; color: #0c4a6e; }
.pass { color: #15803d; font-weight: 700; }
.fail { color: #b91c1c; font-weight: 700; }
.warn { color: #b45309; font-weight: 700; }
footer { margin-top: 24px; border-top: 1px solid #cbd5e1; padding-top: 8px; font-size: 10.5px; color: #64748b; }
`.trim();

export const DOSSIER_STYLE_SHA256 = `sha256-${crypto.createHash('sha256').update(DOSSIER_CSS, 'utf8').digest('base64')}`;

export function renderPrintableDossierHtml(state, facilityId) {
  const fac = (state.facilities || []).find((f) => f.id === facilityId) || state.facilities[0];
  if (!fac) {
    return {
      html: `<!doctype html><html><head><meta charset="utf-8"><title>CCUSSecForge Dossier</title><style>${DOSSIER_CSS}</style></head><body><h1>No CCUS facility registered</h1></body></html>`,
      styleHash: DOSSIER_STYLE_SHA256,
    };
  }
  const posture = computeReadinessPosture(state, fac.id);
  const mrvRows = (state.mrvBatches || []).filter((m) => m.facilityId === fac.id);
  const safetyRows = (state.safetyEvaluations || []).filter((s) => s.facilityId === fac.id);
  const vaultCount = (state.evidenceVault || []).filter((e) => e.facilityId === fac.id && e.status === 'SEALED').length;

  const ctrlRowsHtml = posture.controls
    .map(
      (c) => `<tr>
        <td>${escapeHtml(c.id)}</td>
        <td>${escapeHtml(c.title)}</td>
        <td>${escapeHtml(c.regulation)}</td>
        <td>${c.nonWaivable ? 'NON-WAIVABLE' : 'Standard'}</td>
        <td class="${c.effectiveStatus === 'PASS' ? 'pass' : c.effectiveStatus === 'WAIVED' ? 'warn' : 'fail'}">${escapeHtml(c.effectiveStatus)}</td>
      </tr>`,
    )
    .join('');

  const mrvRowsHtml = mrvRows
    .map(
      (m) => `<tr>
        <td>${escapeHtml(m.reportingPeriod)}</td>
        <td>${escapeHtml(m.massBalance.netSequesteredTonnes)} tCO2</td>
        <td>$${escapeHtml(m.valuation.irs45qCreditUsd)}</td>
        <td>&euro;${escapeHtml(m.valuation.euEtsAllowanceEur)}</td>
        <td class="${m.integrityStatus === 'VERIFIED_CLEAN' ? 'pass' : 'fail'}">${escapeHtml(m.integrityStatus)}</td>
      </tr>`,
    )
    .join('');

  const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>CCUSSecForge Regulatory Dossier — ${escapeHtml(fac.name)}</title>
  <style>${DOSSIER_CSS}</style>
</head>
<body>
  <header>
    <div>
      <h1>CCUSSecForge Regulatory &amp; OT Safety Compliance Dossier</h1>
      <div class="meta">${escapeHtml(fac.name)} &bull; Operator: ${escapeHtml(fac.operator)}</div>
    </div>
    <div class="meta">Generated: ${escapeHtml(new Date().toISOString())}</div>
  </header>

  <div class="grid">
    <div class="card"><div class="label">Readiness Score</div><div class="val">${escapeHtml(posture.scorePct)}% (${escapeHtml(posture.postureGrade)})</div></div>
    <div class="card"><div class="label">Hazard Tier</div><div class="val">${escapeHtml(fac.scope?.hazardTier || 'N/A')}</div></div>
    <div class="card"><div class="label">20-Yr Vault Records</div><div class="val">${escapeHtml(vaultCount)} Sealed</div></div>
    <div class="card"><div class="label">API Well / Permit</div><div class="val">${escapeHtml(fac.apiWellNumber || fac.euEtsInstallationId || 'N/A')}</div></div>
    <div class="card"><div class="label">MIP / Fracture Ceiling</div><div class="val">${escapeHtml(fac.maxInjectionPressureBar)} / ${escapeHtml((fac.fracturePressureBar * 0.9).toFixed(1))} bar</div></div>
    <div class="card"><div class="label">Safety-PLC Evaluations</div><div class="val">${escapeHtml(safetyRows.length)} Logged</div></div>
  </div>

  <h2>Applicable Regulatory Scope</h2>
  <p class="meta">${escapeHtml((fac.scope?.frameworks || []).join(' • '))}</p>

  <h2>18-Control Regulatory Compliance Matrix (CC-01..CC-18)</h2>
  <table>
    <thead><tr><th>ID</th><th>Control</th><th>Regulatory Mapping</th><th>Class</th><th>Status</th></tr></thead>
    <tbody>${ctrlRowsHtml}</tbody>
  </table>

  <h2>Verified Carbon Sequestration MRV &amp; 45Q / EU ETS Ledger</h2>
  <table>
    <thead><tr><th>Period</th><th>Net Sequestered</th><th>IRS 45Q Credit</th><th>EU ETS Value</th><th>Integrity</th></tr></thead>
    <tbody>${mrvRowsHtml || '<tr><td colspan="5">No MRV batches logged yet.</td></tr>'}</tbody>
  </table>

  <footer>
    CCUSSecForge Self-Hosted Pro &bull; Tamper-Evident Audit Chain Length: ${escapeHtml((state.auditLedger || []).length)} &bull; Offline Ed25519 JWKS Keys: ${escapeHtml((state.signingKeys || []).length)}
  </footer>
</body>
</html>`;

  return { html, styleHash: DOSSIER_STYLE_SHA256 };
}
