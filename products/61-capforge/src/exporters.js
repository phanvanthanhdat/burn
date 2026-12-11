'use strict';

const { buildBomCsv, escapeHtml } = require('./security');
const { buildCapTableSummary, calculateVestingStatus } = require('./equity-engine');
const { computeAccruedAmountCents } = require('./modeling-engine');

function formatUsdFromCents(cents) {
  const num = Number(cents || 0) / 100;
  return `$${num.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
}

function formatPctFromBps(bps) {
  return `${(Number(bps || 0) / 100).toFixed(2)}%`;
}

function exportCapTableCsv(store, asOfIso = null) {
  const summary = buildCapTableSummary(store, asOfIso);
  const headers = [
    'Stakeholder ID',
    'Stakeholder Name',
    'Type',
    'Common Shares',
    'Preferred Shares',
    'Options Granted (Active)',
    'Options Vested',
    'Options Exercised',
    'Fully Diluted Shares',
    'Ownership %',
    'Ownership (bps)',
    'Capital Invested (USD)',
  ];
  const rows = summary.stakeholderRows.map((r) => [
    r.stakeholderId,
    r.name,
    r.stakeholderType,
    r.commonShares,
    r.preferredShares,
    r.optionsGrantedActive,
    r.optionsVested,
    r.optionsExercised,
    r.totalFullyDilutedShares,
    formatPctFromBps(r.ownershipBps),
    r.ownershipBps,
    (r.capitalInvestedCents / 100).toFixed(2),
  ]);
  return buildBomCsv(headers, rows);
}

function exportVestingLedgerCsv(store, asOfIso = null) {
  const shMap = new Map(store.state.stakeholders.map((s) => [s.id, s]));
  const headers = [
    'Grant Number',
    'Stakeholder',
    'Grant Type',
    'Total Shares',
    'Strike Price (USD)',
    'Vesting Start',
    'Cliff Months',
    'Total Months',
    'Vested Shares',
    'Unvested Shares',
    'Exercised Shares',
    'Exercisable Shares',
    'Cancelled Shares',
    'Status',
    '409A Valuation ID',
  ];
  const rows = store.state.optionGrants.map((g) => {
    const sh = shMap.get(g.stakeholderId);
    const v = calculateVestingStatus(g, asOfIso);
    return [
      g.grantNumber,
      sh ? sh.name : g.stakeholderId,
      g.grantType.toUpperCase(),
      g.totalShares,
      (g.strikePriceCents / 100).toFixed(2),
      g.vestingStartDate.slice(0, 10),
      g.cliffMonths,
      g.totalMonths,
      v.vestedShares,
      v.unvestedShares,
      g.exercisedShares,
      v.exercisableShares,
      g.cancelledShares,
      g.status,
      g.valuation409aId || '',
    ];
  });
  return buildBomCsv(headers, rows);
}

function exportConvertiblesCsv(store, asOfIso = null) {
  const shMap = new Map(store.state.stakeholders.map((s) => [s.id, s]));
  const headers = [
    'Instrument ID',
    'Name',
    'Stakeholder',
    'Type',
    'Principal (USD)',
    'Accrued Interest (USD)',
    'Total Balance (USD)',
    'Valuation Cap (USD)',
    'Discount %',
    'Issue Date',
    'Maturity Date',
    'Status',
  ];
  const rows = store.state.convertibles.map((c) => {
    const sh = shMap.get(c.stakeholderId);
    const bal = computeAccruedAmountCents(c, asOfIso);
    return [
      c.id,
      c.name,
      sh ? sh.name : c.stakeholderId,
      c.instrumentType,
      (bal.principalCents / 100).toFixed(2),
      (bal.accruedInterestCents / 100).toFixed(2),
      (bal.totalBalanceCents / 100).toFixed(2),
      c.valuationCapCents ? (c.valuationCapCents / 100).toFixed(2) : 'UNCAPPED',
      formatPctFromBps(c.discountBps),
      c.issueDate.slice(0, 10),
      c.maturityDate ? c.maturityDate.slice(0, 10) : 'N/A',
      c.status,
    ];
  });
  return buildBomCsv(headers, rows);
}

function exportAuditCsv(store) {
  const headers = ['Seq', 'Timestamp', 'Action', 'Actor', 'Resource Type', 'Resource ID', 'Hash'];
  const rows = store.state.auditLog.map((e) => [
    e.seq,
    e.timestamp,
    e.action,
    e.actor,
    e.resourceType,
    e.resourceId,
    e.hash,
  ]);
  return buildBomCsv(headers, rows);
}

function renderDueDiligencePackHtml(store, asOfIso = null) {
  const summary = buildCapTableSummary(store, asOfIso);
  const chain = store.verifyAuditChain();
  const latestPosture = store.state.postureCerts[store.state.postureCerts.length - 1] || null;
  const latestModel = store.state.waterfallSnapshots[store.state.waterfallSnapshots.length - 1] || null;

  const classRowsHtml = summary.shareClasses.map((c) => `
    <tr>
      <td>${escapeHtml(c.name)} (${escapeHtml(c.symbol)})</td>
      <td>${escapeHtml(c.type.toUpperCase())}</td>
      <td>${c.authorizedShares.toLocaleString('en-US')}</td>
      <td>${c.issuedShares.toLocaleString('en-US')}</td>
      <td>${formatUsdFromCents(c.originalIssuePriceCents)}</td>
      <td>${c.type === 'preferred' ? `${(c.liquidationMultipleBps / 10000).toFixed(2)}x ${c.participating ? 'Participating' : 'Non-Participating'} (Rank ${c.seniorityRank})` : 'Common'}</td>
    </tr>
  `).join('');

  const stakeholderRowsHtml = summary.stakeholderRows.map((r) => `
    <tr>
      <td>${escapeHtml(r.name)}</td>
      <td>${escapeHtml(r.stakeholderType)}</td>
      <td>${r.commonShares.toLocaleString('en-US')}</td>
      <td>${r.preferredShares.toLocaleString('en-US')}</td>
      <td>${r.optionsGrantedActive.toLocaleString('en-US')}</td>
      <td>${r.totalFullyDilutedShares.toLocaleString('en-US')}</td>
      <td><strong>${formatPctFromBps(r.ownershipBps)}</strong></td>
    </tr>
  `).join('');

  const consentsHtml = store.state.boardConsents.map((bc) => `
    <tr>
      <td>${escapeHtml(bc.consentNumber)}</td>
      <td>${escapeHtml(bc.title)}</td>
      <td>${escapeHtml(bc.category)}</td>
      <td>${escapeHtml(bc.status.toUpperCase())}</td>
      <td>${escapeHtml(bc.adoptedAt ? bc.adoptedAt.slice(0, 10) : 'Pending')}</td>
      <td>${escapeHtml(bc.certificate ? bc.certificate.certId : '—')}</td>
    </tr>
  `).join('');

  const fmvLabel = summary.active409a && summary.active409a.valuation
    ? `${formatUsdFromCents(summary.active409a.valuation.fmvPerShareCents)} (Expires ${summary.active409a.valuation.expiresAt.slice(0, 10)})`
    : 'No Active 409A';

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>CapForge Due Diligence & Board Equity Pack — ${escapeHtml(summary.companyName)}</title>
  <link rel="stylesheet" href="/styles.css" />
</head>
<body class="print-body">
  <main class="print-sheet">
    <h1>CapForge — Board &amp; Investor Due Diligence Equity Pack</h1>
    <p class="muted">Company: <strong>${escapeHtml(summary.companyName)}</strong> (${escapeHtml(summary.jurisdiction)}) | As-Of: ${escapeHtml(summary.asOfDate.slice(0, 10))} | Audit Chain: ${chain.valid ? 'VERIFIED' : 'BROKEN'} (${chain.totalEntries} entries)</p>

    <section class="kpi-grid">
      <div class="kpi"><div class="kpi-label">Fully Diluted Shares</div><div class="kpi-val">${summary.totalFullyDilutedShares.toLocaleString('en-US')}</div></div>
      <div class="kpi"><div class="kpi-label">Capital Invested</div><div class="kpi-val">${formatUsdFromCents(summary.totalCapitalInvestedCents)}</div></div>
      <div class="kpi"><div class="kpi-label">Convertibles Outstanding</div><div class="kpi-val">${formatUsdFromCents(summary.totalConvertiblePrincipalCents)}</div></div>
      <div class="kpi"><div class="kpi-label">Active 409A FMV</div><div class="kpi-val">${escapeHtml(fmvLabel)}</div></div>
    </section>

    <h2>1. Authorized &amp; Issued Share Classes</h2>
    <table>
      <thead><tr><th>Class</th><th>Type</th><th>Authorized</th><th>Issued</th><th>Issue Price</th><th>Liquidation Terms</th></tr></thead>
      <tbody>${classRowsHtml}</tbody>
    </table>

    <h2>2. Fully-Diluted Cap Table Summary</h2>
    <table>
      <thead><tr><th>Stakeholder</th><th>Type</th><th>Common</th><th>Preferred</th><th>Active Options</th><th>Fully Diluted</th><th>Ownership %</th></tr></thead>
      <tbody>${stakeholderRowsHtml}</tbody>
    </table>

    <h2>3. Board Consent Resolutions (Ed25519 Attested)</h2>
    <table>
      <thead><tr><th>Number</th><th>Resolution</th><th>Category</th><th>Status</th><th>Adopted</th><th>Cert ID</th></tr></thead>
      <tbody>${consentsHtml || '<tr><td colspan="6">No board consents recorded.</td></tr>'}</tbody>
    </table>

    <h2>4. Cryptographic Posture &amp; Latest Scenario Model</h2>
    <p>Latest Posture Certificate: <code>${escapeHtml(latestPosture ? `${latestPosture.certId} (Score ${latestPosture.payload.healthScore}/100)` : 'Run Radar Sweep to mint CFPS1')}</code></p>
    <p>Latest Model Snapshot: <code>${escapeHtml(latestModel ? `${latestModel.modelType} (${latestModel.id}) — Cert ${latestModel.certificate ? latestModel.certificate.certId : 'N/A'}` : 'None')}</code></p>
    <p>Audit Chain Head SHA-256: <code>${escapeHtml(chain.headHash || 'N/A')}</code></p>
  </main>
</body>
</html>`;
}

module.exports = {
  exportCapTableCsv,
  exportVestingLedgerCsv,
  exportConvertiblesCsv,
  exportAuditCsv,
  renderDueDiligencePackHtml,
};
