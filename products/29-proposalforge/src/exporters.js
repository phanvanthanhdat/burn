'use strict';

const { csvSafeCell, escapeHtml, formatCents, verifyAuditChain } = require('./security');
const { evaluateProposalPricing, toBuyerSafePricing } = require('./cpq-engine');
const { summarizeProposalTelemetry } = require('./telemetry-engine');
const { computeSalesAnalytics } = require('./analytics-engine');

const UTF8_BOM = Buffer.from([0xef, 0xbb, 0xbf]);

function buildCsvBuffer(headers, rows) {
  const lines = [headers.map(csvSafeCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(csvSafeCell).join(','));
  }
  return Buffer.concat([UTF8_BOM, Buffer.from(`${lines.join('\r\n')}\r\n`, 'utf8')]);
}

function exportProposalsCsv(state) {
  const headers = [
    'Number',
    'Title',
    'Client Company',
    'Client Name',
    'Client Email',
    'Owner',
    'Status',
    'Version',
    'Currency',
    'Term Months',
    'Selected Option',
    'Subtotal TCV',
    'Tax',
    'Grand Total TCV',
    'ACV',
    'MRR',
    'Effective Discount %',
    'Gross Margin %',
    'Intent Score',
    'Valid Until',
    'Accepted At'
  ];
  const rows = (state.proposals || []).map((p) => {
    const pricing = evaluateProposalPricing(p, state.workspace);
    const active = pricing.active || {};
    const tel = summarizeProposalTelemetry(state, p.id);
    return [
      p.number,
      p.title,
      p.clientCompany,
      p.clientName,
      p.clientEmail,
      p.ownerName,
      p.status,
      p.version,
      p.currency,
      p.contractTermMonths,
      active.name || '',
      ((active.subtotalTcvCents || 0) / 100).toFixed(2),
      ((active.taxCents || 0) / 100).toFixed(2),
      ((active.grandTotalTcvCents || 0) / 100).toFixed(2),
      ((active.acvCents || 0) / 100).toFixed(2),
      ((active.mrrCents || 0) / 100).toFixed(2),
      ((active.effectiveTotalDiscountBps || 0) / 100).toFixed(2),
      ((active.marginBps || 0) / 100).toFixed(2),
      tel.intentScore,
      p.validUntil || '',
      p.acceptedAt || ''
    ];
  });
  return buildCsvBuffer(headers, rows);
}

function exportCatalogCsv(state) {
  const headers = [
    'SKU',
    'Name',
    'Category',
    'Billing Cycle',
    'Unit Label',
    'Unit Price',
    'Unit Cost',
    'Unit Margin %',
    'Min Qty',
    'Max Qty',
    'Optional Allowed',
    'Active'
  ];
  const rows = (state.catalog || []).map((c) => {
    const marginPct = c.unitPriceCents > 0
      ? (((c.unitPriceCents - c.unitCostCents) / c.unitPriceCents) * 100).toFixed(2)
      : '0.00';
    return [
      c.sku,
      c.name,
      c.category,
      c.billingCycle,
      c.unitLabel,
      (c.unitPriceCents / 100).toFixed(2),
      (c.unitCostCents / 100).toFixed(2),
      marginPct,
      c.minQty,
      c.maxQty,
      c.allowOptional ? 'Yes' : 'No',
      c.active ? 'Yes' : 'No'
    ];
  });
  return buildCsvBuffer(headers, rows);
}

function exportTelemetryCsv(state) {
  const headers = ['Timestamp', 'Proposal ID', 'Proposal Number', 'Event Type', 'Section', 'Duration (ms)', 'Viewer Hash', 'Viewer Email'];
  const byId = new Map((state.proposals || []).map((p) => [p.id, p]));
  const rows = (state.telemetry || []).map((t) => {
    const p = byId.get(t.proposalId);
    return [
      t.ts,
      t.proposalId,
      p ? p.number : '',
      t.eventType,
      t.sectionTitle || t.sectionId || '',
      t.durationMs || 0,
      t.viewerHash || '',
      t.viewerEmail || ''
    ];
  });
  return buildCsvBuffer(headers, rows);
}

function exportAuditCsv(state) {
  const headers = ['Seq', 'Timestamp', 'Actor', 'Action', 'Resource Type', 'Resource ID', 'Hash', 'Prev Hash'];
  const rows = (state.auditLog || []).map((a) => [
    a.seq,
    a.ts,
    a.actor,
    a.action,
    a.resourceType,
    a.resourceId || '',
    a.hash,
    a.prevHash
  ]);
  return buildCsvBuffer(headers, rows);
}

function renderProposalHtml(state, proposal) {
  // Always use zero-leakage buyer-safe pricing (never leaks unitCostCents or internal margin)
  const evaluated = evaluateProposalPricing(proposal, state.workspace);
  const safePricing = toBuyerSafePricing(evaluated);
  const active = proposal.acceptance && proposal.acceptance.snapshot ? proposal.acceptance.snapshot : safePricing.active;
  const currency = proposal.currency || 'USD';

  const sectionsHtml = (proposal.sections || [])
    .map(
      (s) => `
      <section class="doc-section">
        <h2>${escapeHtml(s.title)}</h2>
        <div class="section-body">${escapeHtml(s.body).replace(/\n/g, '<br>')}</div>
      </section>`
    )
    .join('\n');

  const itemsHtml = (active && active.items ? active.items : [])
    .filter((li) => li.included)
    .map(
      (li) => `
      <tr>
        <td>
          <strong>${escapeHtml(li.name)}</strong>
          <div class="muted">${escapeHtml(li.sku)}${li.description ? ` — ${escapeHtml(li.description)}` : ''}${li.optional ? ' (Optional Add-On Selected)' : ''}</div>
        </td>
        <td>${escapeHtml(li.billingCycle)}</td>
        <td class="num">${li.qty} ${escapeHtml(li.unitLabel)}</td>
        <td class="num">${escapeHtml(formatCents(li.unitPriceCents, currency))}</td>
        <td class="num">${li.effectiveDiscountBps > 0 ? `${(li.effectiveDiscountBps / 100).toFixed(1)}%` : '—'}</td>
        <td class="num"><strong>${escapeHtml(formatCents(li.netContractCents, currency))}</strong></td>
      </tr>`
    )
    .join('\n');

  const acceptanceHtml = proposal.acceptance
    ? `
    <section class="cert-box">
      <div class="cert-badge">CRYPTOGRAPHICALLY EXECUTED &amp; SEALED (Ed25519)</div>
      <h3>Quote Acceptance Certificate</h3>
      <div class="grid-2">
        <div><strong>Accepted By:</strong> ${escapeHtml(proposal.acceptance.signerName)} (${escapeHtml(proposal.acceptance.signerEmail)})</div>
        <div><strong>Title:</strong> ${escapeHtml(proposal.acceptance.signerTitle || 'Authorized Signatory')}</div>
        <div><strong>Accepted At:</strong> ${escapeHtml(proposal.acceptance.acceptedAt)}</div>
        <div><strong>PO Number:</strong> ${escapeHtml(proposal.acceptance.poNumber || 'N/A')}</div>
        <div><strong>Certificate ID:</strong> ${escapeHtml(proposal.acceptance.certificate.claims.certId)}</div>
        <div><strong>Signing Key ID:</strong> ${escapeHtml(proposal.acceptance.certificate.kid)}</div>
      </div>
      <div class="hash-line"><strong>Proposal Digest (SHA-256):</strong> <code>${escapeHtml(proposal.acceptance.certificate.claims.proposalDigest)}</code></div>
      <div class="hash-line"><strong>Ed25519 Certificate Token (PFAC1):</strong> <code class="wrap">${escapeHtml(proposal.acceptance.certificate.certificate)}</code></div>
    </section>`
    : `
    <section class="pending-box">
      <strong>Status:</strong> ${escapeHtml(proposal.status.toUpperCase())} &nbsp;|&nbsp; <strong>Valid Until:</strong> ${escapeHtml(String(proposal.validUntil || '').slice(0, 10))}
    </section>`;

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>${escapeHtml(proposal.number)} — ${escapeHtml(proposal.title)}</title>
<style>
  @page { size: A4; margin: 18mm; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; line-height: 1.5; max-width: 820px; margin: 0 auto; padding: 24px; background: #fff; }
  header { display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #0f172a; padding-bottom: 16px; margin-bottom: 24px; }
  .brand { font-size: 20px; font-weight: 800; color: #0f172a; }
  .meta { text-align: right; font-size: 13px; color: #475569; }
  h1 { font-size: 24px; margin: 0 0 6px; }
  h2 { font-size: 16px; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; margin: 22px 0 10px; color: #1e293b; }
  .doc-section { margin-bottom: 16px; }
  .section-body { font-size: 14px; color: #334155; }
  table { width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 13px; }
  th, td { border-bottom: 1px solid #e2e8f0; padding: 9px 8px; text-align: left; vertical-align: top; }
  th { background: #f8fafc; font-weight: 700; color: #334155; }
  .num { text-align: right; white-space: nowrap; }
  .muted { color: #64748b; font-size: 12px; }
  .totals { margin-top: 16px; margin-left: auto; width: 320px; font-size: 14px; }
  .totals-row { display: flex; justify-content: space-between; padding: 5px 0; border-bottom: 1px solid #f1f5f9; }
  .totals-row.grand { font-size: 17px; font-weight: 800; border-top: 2px solid #0f172a; border-bottom: none; padding-top: 10px; }
  .cert-box { margin-top: 28px; border: 2px solid #059669; border-radius: 8px; padding: 16px; background: #ecfdf5; }
  .cert-badge { display: inline-block; background: #059669; color: #fff; font-size: 11px; font-weight: 700; padding: 3px 8px; border-radius: 4px; margin-bottom: 8px; }
  .pending-box { margin-top: 24px; border: 1px solid #cbd5e1; border-radius: 6px; padding: 12px; background: #f8fafc; font-size: 13px; }
  .grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; font-size: 13px; margin-bottom: 10px; }
  .hash-line { font-size: 11px; margin-top: 6px; color: #064e3b; }
  code.wrap { word-break: break-all; display: block; margin-top: 4px; background: #fff; padding: 6px; border-radius: 4px; border: 1px solid #a7f3d0; }
  footer { margin-top: 32px; font-size: 11px; color: #94a3b8; text-align: center; border-top: 1px solid #e2e8f0; padding-top: 12px; }
</style>
</head>
<body>
  <header>
    <div>
      <div class="brand">${escapeHtml(state.workspace.name)}</div>
      <div class="muted">${escapeHtml(state.workspace.tagline || 'Interactive Commercial Proposal')}</div>
    </div>
    <div class="meta">
      <div><strong>${escapeHtml(proposal.number)}</strong> (v${proposal.version})</div>
      <div>Prepared for: <strong>${escapeHtml(proposal.clientCompany)}</strong></div>
      <div>Attn: ${escapeHtml(proposal.clientName)}</div>
      <div>Valid Until: ${escapeHtml(String(proposal.validUntil || '').slice(0, 10))}</div>
    </div>
  </header>

  <h1>${escapeHtml(proposal.title)}</h1>
  <div class="muted">Account Owner: ${escapeHtml(proposal.ownerName)} (${escapeHtml(proposal.ownerEmail)}) &nbsp;•&nbsp; Term: ${proposal.contractTermMonths} months</div>

  ${sectionsHtml}

  <section class="doc-section">
    <h2>Commercial Investment — ${escapeHtml(active ? active.name : 'Quote')}</h2>
    <table>
      <thead>
        <tr>
          <th>Item &amp; Scope</th>
          <th>Billing</th>
          <th class="num">Qty</th>
          <th class="num">Unit Price</th>
          <th class="num">Discount</th>
          <th class="num">Contract Total</th>
        </tr>
      </thead>
      <tbody>
        ${itemsHtml}
      </tbody>
    </table>
    <div class="totals">
      <div class="totals-row"><span>List Total (${proposal.contractTermMonths} mo)</span><span>${escapeHtml(formatCents(active ? active.listTcvCents : 0, currency))}</span></div>
      <div class="totals-row"><span>Total Savings</span><span>-${escapeHtml(formatCents(active ? active.totalDiscountCents : 0, currency))}</span></div>
      <div class="totals-row"><span>Net Subtotal (TCV)</span><span>${escapeHtml(formatCents(active ? active.subtotalTcvCents : 0, currency))}</span></div>
      <div class="totals-row"><span>Tax (${((proposal.taxBps || 0) / 100).toFixed(2)}%)</span><span>${escapeHtml(formatCents(active ? active.taxCents : 0, currency))}</span></div>
      <div class="totals-row grand"><span>Grand Total (TCV)</span><span>${escapeHtml(formatCents(active ? active.grandTotalTcvCents : 0, currency))}</span></div>
      <div class="totals-row"><span class="muted">Effective MRR / ACV</span><span class="muted">${escapeHtml(formatCents(active ? active.mrrCents : 0, currency))}/mo • ${escapeHtml(formatCents(active ? active.acvCents : 0, currency))}/yr</span></div>
    </div>
  </section>

  <section class="doc-section">
    <h2>Terms &amp; Conditions</h2>
    <div class="section-body">${escapeHtml(proposal.termsText).replace(/\n/g, '<br>')}</div>
  </section>

  ${acceptanceHtml}

  <footer>Generated by ProposalForge • Tamper-Evident Commercial Deal Room</footer>
</body>
</html>`;
}

function renderPrometheusMetrics(state) {
  const analytics = computeSalesAnalytics(state);
  const lines = [
    '# HELP proposalforge_proposals_total Total proposals by status',
    '# TYPE proposalforge_proposals_total gauge'
  ];
  for (const [status, count] of Object.entries(analytics.countsByStatus)) {
    lines.push(`proposalforge_proposals_total{status="${status}"} ${count}`);
  }
  lines.push('# HELP proposalforge_pipeline_tcv_cents Open sent/viewed pipeline TCV in cents');
  lines.push('# TYPE proposalforge_pipeline_tcv_cents gauge');
  lines.push(`proposalforge_pipeline_tcv_cents ${analytics.openPipelineTcvCents}`);

  lines.push('# HELP proposalforge_won_tcv_cents Closed-won TCV in cents');
  lines.push('# TYPE proposalforge_won_tcv_cents gauge');
  lines.push(`proposalforge_won_tcv_cents ${analytics.wonTcvCents}`);

  lines.push('# HELP proposalforge_avg_margin_bps Weighted average gross margin on accepted deals in bps');
  lines.push('# TYPE proposalforge_avg_margin_bps gauge');
  lines.push(`proposalforge_avg_margin_bps ${analytics.avgGrossMarginBps}`);

  lines.push('# HELP proposalforge_telemetry_events_total Total buyer engagement telemetry events');
  lines.push('# TYPE proposalforge_telemetry_events_total counter');
  lines.push(`proposalforge_telemetry_events_total ${analytics.totalTelemetryEvents}`);

  lines.push('# HELP proposalforge_catalog_items_total Active CPQ catalog SKUs');
  lines.push('# TYPE proposalforge_catalog_items_total gauge');
  lines.push(`proposalforge_catalog_items_total ${(state.catalog || []).filter((c) => c.active).length}`);

  lines.push('# HELP proposalforge_audit_entries_total Total tamper-evident audit entries');
  lines.push('# TYPE proposalforge_audit_entries_total counter');
  lines.push(`proposalforge_audit_entries_total ${(state.auditLog || []).length}`);

  return `${lines.join('\n')}\n`;
}

function buildForensicBundle(state) {
  const chain = verifyAuditChain(state.auditLog || []);
  const analytics = computeSalesAnalytics(state);
  return {
    exportedAt: new Date().toISOString(),
    service: 'proposalforge',
    version: '1.0.0',
    workspace: {
      name: state.workspace.name,
      marginFloorBps: state.workspace.marginFloorBps,
      maxRepDiscountBps: state.workspace.maxRepDiscountBps
    },
    jwks: {
      keys: (state.signingKeys || []).map((k) => ({
        ...k.publicJwk,
        status: k.status,
        fingerprint: k.fingerprint,
        createdAt: k.createdAt
      }))
    },
    analytics,
    auditVerification: chain,
    auditEntries: state.auditLog || [],
    acceptedCertificates: (state.proposals || [])
      .filter((p) => p.acceptance && p.acceptance.certificate)
      .map((p) => ({
        proposalId: p.id,
        proposalNumber: p.number,
        clientCompany: p.clientCompany,
        acceptedAt: p.acceptedAt,
        certificate: p.acceptance.certificate
      }))
  };
}

module.exports = {
  exportProposalsCsv,
  exportCatalogCsv,
  exportTelemetryCsv,
  exportAuditCsv,
  renderProposalHtml,
  renderPrometheusMetrics,
  buildForensicBundle
};
