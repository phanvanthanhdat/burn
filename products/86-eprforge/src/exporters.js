'use strict';

const { canAccessJurisdiction, sha256Hex } = require('./security');

const UTF8_BOM = '\uFEFF';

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

function buildCsv(headers, rows) {
  const lines = [headers.map(csvCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(csvCell).join(','));
  }
  return UTF8_BOM + lines.join('\r\n') + '\r\n';
}

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function formatMoney(cents, currency = 'USD') {
  const num = Number(cents || 0) / 100;
  return `${currency} ${num.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
}

function exportBomsCsv(state, actor) {
  const rows = (state.boms || [])
    .filter((b) => (b.targetJurisdictions || []).some((j) => canAccessJurisdiction(actor, j)))
    .map((b) => [
      b.id,
      b.skuCode,
      b.productName,
      b.primaryJurisdiction,
      (b.targetJurisdictions || []).join('|'),
      b.totalWeightGrams,
      b.recyclabilityGrade,
      b.recyclabilityBps,
      b.status,
      b.certifiedBy || '',
    ]);
  return buildCsv(
    ['bom_id', 'sku_code', 'product_name', 'primary_jurisdiction', 'target_jurisdictions', 'total_weight_grams', 'recyclability_grade', 'recyclability_bps', 'status', 'certified_by'],
    rows
  );
}

function exportSalesCsv(state, actor) {
  const rows = (state.salesVolumes || [])
    .filter((s) => canAccessJurisdiction(actor, s.jurisdictionCode))
    .map((s) => [
      s.id,
      s.jurisdictionCode,
      s.reportingPeriod,
      s.channel,
      s.skuCode,
      s.productName,
      s.unitsSold,
      s.totalPlacedGrams,
      s.currency,
      s.totalBaseFeeCents,
      s.totalBonusCents,
      s.totalMalusCents,
      s.totalNetFeeCents,
    ]);
  return buildCsv(
    ['batch_id', 'jurisdiction', 'period', 'channel', 'sku_code', 'product_name', 'units_sold', 'placed_grams', 'currency', 'base_fee_cents', 'bonus_cents', 'malus_cents', 'net_fee_cents'],
    rows
  );
}

function exportDeclarationsCsv(state, actor) {
  const rows = (state.declarations || [])
    .filter((d) => canAccessJurisdiction(actor, d.jurisdictionCode))
    .map((d) => [
      d.id,
      d.declarationNumber,
      d.jurisdictionCode,
      d.reportingPeriod,
      d.proAuthority,
      d.proUin || '',
      d.deMinimis?.status || '',
      d.totalUnits,
      d.totalPlacedGrams,
      d.currency,
      d.totalBonusCents,
      d.totalMalusCents,
      d.effectivePayableCents,
      d.status,
      d.certifiedBy || '',
    ]);
  return buildCsv(
    ['declaration_id', 'declaration_number', 'jurisdiction', 'period', 'pro_authority', 'pro_uin', 'de_minimis_status', 'total_units', 'total_placed_grams', 'currency', 'bonus_cents', 'malus_cents', 'effective_payable_cents', 'status', 'certified_by'],
    rows
  );
}

function exportJournalEntriesCsv(state, actor) {
  const rows = [];
  for (const je of state.journalEntries || []) {
    if (!canAccessJurisdiction(actor, je.jurisdictionCode)) continue;
    for (const l of je.lines || []) {
      rows.push([
        je.id,
        je.declarationId,
        je.jurisdictionCode,
        je.reportingPeriod,
        je.currency,
        l.accountCode,
        l.accountName,
        l.debitCents,
        l.creditCents,
        je.balanced ? 'YES' : 'NO',
      ]);
    }
  }
  return buildCsv(
    ['je_id', 'declaration_id', 'jurisdiction', 'period', 'currency', 'account_code', 'account_name', 'debit_cents', 'credit_cents', 'balanced'],
    rows
  );
}

function exportProDeclarationDossierText(state, declaration) {
  const lines = [
    '========================================================================',
    'EPRFORGE — STATUTORY PRO PACKAGING / WEEE / BATTERY DECLARATION DOSSIER',
    '========================================================================',
    `Declaration Number : ${declaration.declarationNumber}`,
    `Declaration ID     : ${declaration.id}`,
    `Jurisdiction       : ${declaration.jurisdictionCode} (${declaration.regimeName})`,
    `PRO Authority      : ${declaration.proAuthority}`,
    `Producer UIN       : ${declaration.proUin || 'UNREGISTERED'}`,
    `Reporting Period   : ${declaration.reportingPeriod}`,
    `De Minimis Status  : ${declaration.deMinimis?.status || 'N/A'}`,
    `Certification      : ${declaration.status}${declaration.certifiedBy ? ` by ${declaration.certifiedBy} at ${declaration.certifiedAt}` : ''}`,
    `Filing SHA-256     : ${declaration.filingDigestSha256}`,
    '------------------------------------------------------------------------',
    'PLACED-ON-MARKET MATERIAL WEIGHT & ECO-MODULATION SUMMARY',
    '------------------------------------------------------------------------',
  ];

  for (const m of declaration.materialSummary || []) {
    lines.push(
      ` - ${m.materialCode} (${m.category}): ${m.placedGrams} g (${m.placedKg} kg) | Base: ${formatMoney(m.baseFeeCents, declaration.currency)} | Bonus: -${formatMoney(m.bonusCents, declaration.currency)} | Malus: +${formatMoney(m.malusCents, declaration.currency)} | Net: ${formatMoney(m.netFeeCents, declaration.currency)}`
    );
  }

  lines.push('------------------------------------------------------------------------');
  lines.push(`Total Units Placed : ${declaration.totalUnits}`);
  lines.push(`Total Weight       : ${declaration.totalPlacedGrams} g (${declaration.totalPlacedKg} kg)`);
  lines.push(`Eco-Mod Bonus      : -${formatMoney(declaration.totalBonusCents, declaration.currency)}`);
  lines.push(`Eco-Mod Malus      : +${formatMoney(declaration.totalMalusCents, declaration.currency)}`);
  lines.push(`NET PRO FEE DUE    : ${formatMoney(declaration.effectivePayableCents, declaration.currency)}`);
  if (declaration.certificate?.token) {
    lines.push(`Ed25519 EPRD1 Cert : ${declaration.certificate.token}`);
  }
  lines.push('========================================================================');

  const body = lines.join('\n');
  const dossierDigest = sha256Hex(body);
  return `${body}\nDossier Digest SHA-256: ${dossierDigest}\n`;
}

function exportAuditPackHtml(state, actor) {
  const regs = (state.registrations || []).filter((r) => canAccessJurisdiction(actor, r.jurisdictionCode));
  const boms = (state.boms || []).filter((b) =>
    (b.targetJurisdictions || []).some((j) => canAccessJurisdiction(actor, j))
  );
  const decls = (state.declarations || []).filter((d) => canAccessJurisdiction(actor, d.jurisdictionCode));

  const regRows = regs
    .map(
      (r) =>
        `<tr><td>${escapeHtml(r.jurisdictionCode)}</td><td>${escapeHtml(r.proAuthority)}</td><td><code>${escapeHtml(r.uin)}</code></td><td>${escapeHtml(r.stream)}</td><td>${escapeHtml(r.status)}</td></tr>`
    )
    .join('');

  const bomRows = boms
    .map(
      (b) =>
        `<tr><td><code>${escapeHtml(b.skuCode)}</code></td><td>${escapeHtml(b.productName)}</td><td>${escapeHtml((b.targetJurisdictions || []).join(', '))}</td><td>${escapeHtml(b.totalWeightGrams)} g</td><td>${escapeHtml(b.recyclabilityGrade)}</td><td>${escapeHtml(b.status)}</td></tr>`
    )
    .join('');

  const declRows = decls
    .map(
      (d) =>
        `<tr><td><code>${escapeHtml(d.declarationNumber)}</code></td><td>${escapeHtml(d.jurisdictionCode)}</td><td>${escapeHtml(d.reportingPeriod)}</td><td>${escapeHtml(d.totalPlacedKg)} kg</td><td>${escapeHtml(formatMoney(d.effectivePayableCents, d.currency))}</td><td>${escapeHtml(d.status)}</td></tr>`
    )
    .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>EPRForge Statutory Compliance Audit Pack</title>
<style>
  body { font-family: Arial, sans-serif; color: #0f172a; margin: 24px; }
  h1 { border-bottom: 2px solid #0f766e; padding-bottom: 8px; }
  h2 { margin-top: 24px; color: #0f766e; }
  table { width: 100%; border-collapse: collapse; margin-top: 8px; font-size: 13px; }
  th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; }
  th { background: #f1f5f9; }
</style>
</head>
<body>
  <h1>EPRForge — Global EPR Statutory Compliance Audit Pack</h1>
  <p>Generated: ${escapeHtml(new Date().toISOString())} | Scope: ${escapeHtml(actor?.jurisdictionScope || 'ALL')}</p>
  <h2>1. Active PRO Producer Registrations (UIN)</h2>
  <table><thead><tr><th>Jurisdiction</th><th>PRO Authority</th><th>UIN</th><th>Stream</th><th>Status</th></tr></thead><tbody>${regRows}</tbody></table>
  <h2>2. Packaging, WEEE &amp; Battery SKU BOM Ledger</h2>
  <table><thead><tr><th>SKU</th><th>Product</th><th>Jurisdictions</th><th>Unit Weight</th><th>RAM Grade</th><th>Status</th></tr></thead><tbody>${bomRows}</tbody></table>
  <h2>3. Periodic PRO Declarations &amp; Eco-Modulated Fees</h2>
  <table><thead><tr><th>Declaration</th><th>Jurisdiction</th><th>Period</th><th>Placed Weight</th><th>Net PRO Payable</th><th>Status</th></tr></thead><tbody>${declRows}</tbody></table>
</body>
</html>`;
}

module.exports = {
  exportBomsCsv,
  exportSalesCsv,
  exportDeclarationsCsv,
  exportJournalEntriesCsv,
  exportProDeclarationDossierText,
  exportAuditPackHtml,
};
