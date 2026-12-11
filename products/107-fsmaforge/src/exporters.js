'use strict';

const { canAccessRegion } = require('./security');
const { evaluateProductReleaseGate, compileFdaSortableSpreadsheet } = require('./compliance-engine');

const BOM = '\uFEFF';

function sanitizeCsvCell(raw) {
  let text = raw === null || raw === undefined ? '' : String(raw);
  if (/^[=+\-@\t\r]/.test(text)) {
    text = `'${text}`;
  }
  if (/[",\r\n]/.test(text)) {
    return `"${text.replace(/"/g, '""')}"`;
  }
  return text;
}

function buildCsv(headers, rows) {
  const lines = [headers.map(sanitizeCsvCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(sanitizeCsvCell).join(','));
  }
  return `${BOM}${lines.join('\r\n')}\r\n`;
}

function exportFdaSortableCsv(state, options, actor) {
  const compiled = compileFdaSortableSpreadsheet(state, options, actor);
  const rows = compiled.rows.map((r) => [
    r.traceabilityLotCode,
    r.cteType,
    r.eventDate,
    r.productDescription,
    r.gtin14,
    r.ftlCategory,
    r.quantity,
    r.unit,
    r.locationGln,
    r.tlcSourceGln,
    r.counterpartyGln,
    r.referenceDocType,
    r.referenceDocNumber,
    r.sscc18,
    r.inputTlcs,
    r.killStepApplied,
    r.recordedTempC,
    r.complianceStatus,
  ]);
  return buildCsv(compiled.columns, rows);
}

function exportProductsCsv(state, actor) {
  const products = (state.products || []).filter((p) => canAccessRegion(actor, p.region));
  const headers = [
    'ProductId',
    'Name',
    'SKU',
    'Region',
    'GTIN_14',
    'Facility_GLN',
    'FDA_FFRN',
    'FTL_Category',
    'FSMA_204_Scope',
    'Gate_Decision',
    'Readiness_Pct',
    'Exposure_USD',
  ];
  const rows = products.map((p) => {
    const g = evaluateProductReleaseGate(state, p.id, actor);
    return [
      p.id,
      p.name,
      p.sku,
      p.region,
      p.gtin14,
      p.facilityGln,
      p.fdaFfrn,
      p.classification.ftlCategory,
      p.classification.fsma204Scope,
      g.decision,
      g.readinessPct,
      g.exposure.totalExposureUsd,
    ];
  });
  return buildCsv(headers, rows);
}

function exportCcpDeviationsCsv(state, actor) {
  const checks = (state.ccpChecks || []).filter((c) => canAccessRegion(actor, c.region));
  const headers = [
    'CCPId',
    'ProductId',
    'TLC',
    'Region',
    'CCP_Code',
    'CCP_Type',
    'Measured',
    'Critical_Limit',
    'Status',
    'Disposition',
  ];
  const rows = checks.map((c) => [
    c.id,
    c.productId,
    c.tlc || '',
    c.region,
    c.ccpCode,
    c.ccpType,
    c.measuredValue !== null ? c.measuredValue : '',
    c.criticalLimitText,
    c.status,
    c.dispositionAction || '',
  ]);
  return buildCsv(headers, rows);
}

function exportRecallsCsv(state, actor) {
  const recalls = (state.recalls || []).filter((r) => canAccessRegion(actor, r.region));
  const headers = [
    'RecallId',
    'ProductId',
    'Affected_TLC',
    'Region',
    'Recall_Class',
    'Hazard',
    'Affected_Units',
    'FDA_24h_Deadline',
    'RFR_Deadline',
    'Effectiveness_Pct',
    'Status',
  ];
  const rows = recalls.map((r) => [
    r.id,
    r.productId,
    r.affectedTlc || '',
    r.region,
    r.recallClass,
    r.hazardCategory,
    r.affectedUnits,
    r.clock.fdaSortableDeadlineAt,
    r.clock.rfrDeadlineAt,
    r.effectivenessPct,
    r.status,
  ]);
  return buildCsv(headers, rows);
}

function escapeHtml(raw) {
  return String(raw === null || raw === undefined ? '' : raw)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function exportTraceabilityDossierHtml(state, productId, actor) {
  const gate = evaluateProductReleaseGate(state, productId, actor);
  const product = (state.products || []).find((p) => p.id === productId);
  const controls = (state.controls || []).filter((c) => c.productId === productId);
  const cteEvents = (state.cteEvents || []).filter((e) => e.productId === productId);
  const ccps = (state.ccpChecks || []).filter((c) => c.productId === productId);
  const fsvp = (state.fsvpSuppliers || []).filter((s) => s.productId === productId);
  const esig = product.planCert && product.planCert.payload ? product.planCert.payload.esig : null;

  const ctrlRows = controls
    .map(
      (c) =>
        `<tr><td>${escapeHtml(c.code)}</td><td>${escapeHtml(c.framework)}</td><td>${escapeHtml(c.section)}</td><td>${escapeHtml(c.title)}</td><td>${escapeHtml(c.status)}</td><td>${escapeHtml(c.evidenceRef)}</td></tr>`
    )
    .join('');

  const cteRows = cteEvents
    .map(
      (e) =>
        `<tr><td>${escapeHtml(e.cteType)}</td><td>${escapeHtml(e.tlc || 'PRE-LOT')}</td><td>${escapeHtml(e.eventDate)}</td><td>${escapeHtml(e.quantity)} ${escapeHtml(e.unit)}</td><td>${escapeHtml(e.locationGln)}</td><td>${escapeHtml(e.referenceDocNumber || e.sourceHarvestRef || '—')}</td></tr>`
    )
    .join('');

  const ccpRows = ccps
    .map(
      (c) =>
        `<tr><td>${escapeHtml(c.ccpCode)}</td><td>${escapeHtml(c.ccpType)}</td><td>${escapeHtml(c.tlc || '—')}</td><td>${escapeHtml(c.measuredValue)} (${escapeHtml(c.criticalLimitText)})</td><td>${escapeHtml(c.status)}</td><td>${escapeHtml(c.dispositionAction || '—')}</td></tr>`
    )
    .join('');

  const esigBlock = esig
    ? `<div class="esig-box"><strong>FDA 21 CFR §11.50 / §117.305 PCQI Electronic Signature Manifestation</strong><br/>Printed Name: ${escapeHtml(esig.printedName)} (${escapeHtml(esig.role)})<br/>Meaning: ${escapeHtml(esig.signatureMeaning)}<br/>Signed UTC: ${escapeHtml(esig.signedAt)}<br/>Ed25519 KID: ${escapeHtml(product.planCert.kid)}</div>`
    : `<div class="esig-box"><strong>Electronic Signature Manifestation:</strong> Pending Dual-Control PCQI Certification</div>`;

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<title>FSMA Section 204 &amp; EU 178/2002 Food Traceability Dossier — ${escapeHtml(product.name)}</title>
<style>
  body { font-family: Arial, sans-serif; color: #0f172a; margin: 28px; font-size: 12px; }
  h1 { font-size: 18px; border-bottom: 2px solid #065f46; padding-bottom: 6px; color: #064e3b; }
  h2 { font-size: 14px; margin-top: 18px; color: #065f46; }
  table { width: 100%; border-collapse: collapse; margin-top: 8px; }
  th, td { border: 1px solid #cbd5e1; padding: 6px; text-align: left; }
  th { background: #ecfdf5; }
  .meta-grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 8px; margin: 12px 0; }
  .card { border: 1px solid #cbd5e1; padding: 8px; background: #f8fafc; }
  .esig-box { border: 2px solid #047857; background: #ecfdf5; padding: 10px; margin-top: 12px; }
</style>
</head>
<body>
  <h1>FSMAForge — FDA FSMA Section 204 (21 CFR Subpart S) &amp; EU Reg. 178/2002 Traceability Dossier</h1>
  <div class="meta-grid">
    <div class="card"><strong>Product:</strong> ${escapeHtml(product.name)} (${escapeHtml(product.sku)})<br/><strong>Facility:</strong> ${escapeHtml(product.facilityName)}<br/><strong>PCQI Lead:</strong> ${escapeHtml(product.pcqiName)}</div>
    <div class="card"><strong>GS1 GTIN-14:</strong> ${escapeHtml(product.gtin14)}<br/><strong>Facility GLN-13:</strong> ${escapeHtml(product.facilityGln)}<br/><strong>FDA FFRN:</strong> ${escapeHtml(product.fdaFfrn)} | <strong>DUNS:</strong> ${escapeHtml(product.importerDuns || 'Domestic')}</div>
    <div class="card"><strong>FTL Category:</strong> ${escapeHtml(product.classification.ftlCategory)}<br/><strong>FSMA 204 Scope:</strong> ${escapeHtml(product.classification.fsma204Scope)}<br/><strong>Cold-Chain Limit:</strong> &lt;= ${escapeHtml(product.classification.coldChainMaxC)}°C</div>
    <div class="card"><strong>Release Gate:</strong> ${escapeHtml(gate.decision)} (${escapeHtml(gate.readinessPct)}%)<br/><strong>Exposure Estimate:</strong> ${escapeHtml(gate.exposure.totalExposureUsd)}<br/><strong>Retention Mandate:</strong> ${escapeHtml(product.classification.retentionMonths)} Months (21 CFR §1.1455)</div>
  </div>
  ${esigBlock}
  <h2>1. FSMA §204 / 21 CFR 117 / FSVP / EU 178 Compliance Matrix (${controls.length} Controls)</h2>
  <table>
    <thead><tr><th>Code</th><th>Framework</th><th>Section</th><th>Requirement</th><th>Status</th><th>Evidence</th></tr></thead>
    <tbody>${ctrlRows}</tbody>
  </table>
  <h2>2. Critical Tracking Events (CTE) &amp; Key Data Elements (${cteEvents.length} Events)</h2>
  <table>
    <thead><tr><th>CTE Type</th><th>TLC</th><th>Date</th><th>Quantity</th><th>Location GLN</th><th>Ref Doc</th></tr></thead>
    <tbody>${cteRows || '<tr><td colspan="6">No CTE events recorded</td></tr>'}</tbody>
  </table>
  <h2>3. HACCP CCP Monitoring (${ccps.length}) &amp; FSVP Foreign Suppliers (${fsvp.length})</h2>
  <table>
    <thead><tr><th>CCP Code</th><th>Type</th><th>TLC</th><th>Measured (Limit)</th><th>Status</th><th>Disposition</th></tr></thead>
    <tbody>${ccpRows || '<tr><td colspan="6">No CCP checks recorded</td></tr>'}</tbody>
  </table>
</body>
</html>`;
}

module.exports = {
  sanitizeCsvCell,
  buildCsv,
  exportFdaSortableCsv,
  exportProductsCsv,
  exportCcpDeviationsCsv,
  exportRecallsCsv,
  escapeHtml,
  exportTraceabilityDossierHtml,
};
