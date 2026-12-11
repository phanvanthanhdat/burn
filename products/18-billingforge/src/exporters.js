import { formatMinorUnits } from './pricing-engine.js';
import { computeSaasAnalytics, computeTrialBalance } from './revrec-engine.js';
import { verifyAuditChain } from './security.js';

export function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

// Formula-safe RFC 4180 CSV cell (neutralizes Excel/Sheets DDE/formula injection)
export function csvCell(value) {
  let str = String(value ?? '');
  const formulaRisk = /^[=+\-@\t\r]/.test(str);
  if (formulaRisk) {
    str = `'${str}`;
  }
  const escaped = str.replace(/"/g, '""');
  if (formulaRisk || /[",\n\r]/.test(str)) {
    return `"${escaped}"`;
  }
  return escaped;
}

export function toUtf8BomCsvBuffer(headers, rows) {
  const lines = [
    headers.map(csvCell).join(','),
    ...rows.map((r) => r.map(csvCell).join(','))
  ];
  const bom = Buffer.from([0xef, 0xbb, 0xbf]);
  return Buffer.concat([bom, Buffer.from(lines.join('\r\n') + '\r\n', 'utf8')]);
}

export function exportInvoicesCsvBuffer(state) {
  const custMap = new Map((state.customers || []).map((c) => [c.id, c]));
  const headers = [
    'Invoice Number',
    'Invoice ID',
    'Status',
    'Customer',
    'Email',
    'Currency',
    'Subtotal (Minor)',
    'Discount (Minor)',
    'Tax (Minor)',
    'Credit Applied (Minor)',
    'Total (Minor)',
    'Paid (Minor)',
    'Amount Due (Minor)',
    'Total Formatted',
    'Due Date',
    'Finalized At',
    'Ed25519 Key ID'
  ];
  const rows = (state.invoices || []).map((inv) => {
    const cus = custMap.get(inv.customerId);
    return [
      inv.number,
      inv.id,
      inv.status,
      cus ? cus.company : inv.customerId,
      cus ? cus.email : '',
      inv.currency,
      inv.subtotalCents,
      inv.discountCents,
      inv.taxCents,
      inv.creditAppliedCents,
      inv.totalCents,
      inv.amountPaidCents,
      inv.amountDueCents,
      formatMinorUnits(inv.totalCents, inv.currency),
      inv.dueDate || '',
      inv.finalizedAt || '',
      inv.receipt ? inv.receipt.keyId : ''
    ];
  });
  return toUtf8BomCsvBuffer(headers, rows);
}

export function exportGeneralLedgerCsvBuffer(state) {
  const headers = [
    'JE Seq',
    'Journal Entry ID',
    'Date',
    'Currency',
    'Reference Type',
    'Reference ID',
    'Account',
    'Debit (Minor)',
    'Credit (Minor)',
    'Memo'
  ];
  const rows = [];
  for (const je of (state.journalEntries || [])) {
    for (const line of je.lines) {
      rows.push([
        je.seq,
        je.id,
        je.date,
        je.currency,
        je.referenceType,
        je.referenceId,
        line.account,
        line.debitCents,
        line.creditCents,
        je.memo
      ]);
    }
  }
  return toUtf8BomCsvBuffer(headers, rows);
}

export function renderPrintableInvoiceHtml(state, invoice) {
  const customer = (state.customers || []).find((c) => c.id === invoice.customerId) || { company: invoice.customerId, email: '' };
  const lineRows = (invoice.lineItems || []).map((li) => `
    <tr>
      <td>${escapeHtml(li.description)}${li.proration ? ' <span class="badge-pro">PRORATION</span>' : ''}</td>
      <td class="num">${escapeHtml(li.quantity)}</td>
      <td class="num">${escapeHtml(formatMinorUnits(li.amountCents, invoice.currency))}</td>
    </tr>
  `).join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>Invoice ${escapeHtml(invoice.number)} — BillingForge</title>
<style>
  @page { size: A4; margin: 18mm; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 0; padding: 24px; background: #fff; }
  .sheet { max-width: 780px; margin: 0 auto; border: 1px solid #e2e8f0; border-radius: 10px; padding: 32px; }
  .top { display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #0f172a; padding-bottom: 16px; margin-bottom: 24px; }
  h1 { margin: 0; font-size: 26px; letter-spacing: -0.02em; }
  .status { display: inline-block; padding: 4px 12px; border-radius: 99px; font-weight: 700; font-size: 12px; text-transform: uppercase; background: #e0f2fe; color: #0369a1; }
  .status.paid { background: #dcfce7; color: #166534; }
  .status.open { background: #fef3c7; color: #92400e; }
  .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; margin-bottom: 24px; font-size: 14px; }
  table { width: 100%; border-collapse: collapse; margin-bottom: 24px; }
  th, td { text-align: left; padding: 10px 8px; border-bottom: 1px solid #e2e8f0; font-size: 14px; }
  th { background: #f8fafc; font-weight: 600; color: #475569; }
  .num { text-align: right; font-variant-numeric: tabular-nums; }
  .totals { width: 320px; margin-left: auto; font-size: 14px; }
  .totals div { display: flex; justify-content: space-between; padding: 5px 0; }
  .totals .grand { border-top: 2px solid #0f172a; font-weight: 800; font-size: 16px; padding-top: 10px; margin-top: 6px; }
  .badge-pro { font-size: 10px; background: #ede9fe; color: #5b21b6; padding: 2px 6px; border-radius: 4px; font-weight: 700; }
  .sig { margin-top: 28px; padding: 14px; background: #f8fafc; border: 1px dashed #cbd5e1; border-radius: 8px; font-size: 12px; color: #475569; word-break: break-all; }
</style>
</head>
<body>
  <div class="sheet">
    <div class="top">
      <div>
        <h1>INVOICE ${escapeHtml(invoice.number)}</h1>
        <div>Issued by BillingForge Self-Hosted Billing Engine</div>
      </div>
      <div style="text-align:right">
        <span class="status ${escapeHtml(invoice.status)}">${escapeHtml(invoice.status)}</span>
        <div style="margin-top:8px;font-size:13px">Finalized: ${escapeHtml((invoice.finalizedAt || '').slice(0, 10))}</div>
        <div style="font-size:13px">Due Date: ${escapeHtml((invoice.dueDate || '').slice(0, 10))}</div>
      </div>
    </div>
    <div class="grid">
      <div>
        <strong>Bill To</strong><br/>
        ${escapeHtml(customer.company || customer.name)}<br/>
        ${escapeHtml(customer.email || '')}<br/>
        ${customer.taxId ? `Tax ID: ${escapeHtml(customer.taxId)}` : ''}
        ${invoice.reverseChargeApplied ? '<br/><em>EU/B2B Reverse Charge Applied (0% VAT)</em>' : ''}
      </div>
      <div style="text-align:right">
        <strong>Service Period</strong><br/>
        ${escapeHtml((invoice.periodStart || '').slice(0, 10))} to ${escapeHtml((invoice.periodEnd || '').slice(0, 10))}<br/>
        Currency: ${escapeHtml(invoice.currency)}
      </div>
    </div>
    <table>
      <thead><tr><th>Description</th><th class="num">Qty</th><th class="num">Amount</th></tr></thead>
      <tbody>${lineRows}</tbody>
    </table>
    <div class="totals">
      <div><span>Subtotal</span><span>${escapeHtml(formatMinorUnits(invoice.subtotalCents, invoice.currency))}</span></div>
      ${invoice.discountCents ? `<div><span>Discount (${escapeHtml(invoice.couponCode || 'Coupon')})</span><span>-${escapeHtml(formatMinorUnits(invoice.discountCents, invoice.currency))}</span></div>` : ''}
      <div><span>Tax (${(invoice.taxRateBps / 100).toFixed(2)}%)</span><span>${escapeHtml(formatMinorUnits(invoice.taxCents, invoice.currency))}</span></div>
      ${invoice.creditAppliedCents ? `<div><span>Credit Balance Applied</span><span>-${escapeHtml(formatMinorUnits(invoice.creditAppliedCents, invoice.currency))}</span></div>` : ''}
      <div class="grand"><span>Total</span><span>${escapeHtml(formatMinorUnits(invoice.totalCents, invoice.currency))}</span></div>
      <div><span>Amount Paid</span><span>${escapeHtml(formatMinorUnits(invoice.amountPaidCents, invoice.currency))}</span></div>
      <div><strong>Amount Due</strong><strong>${escapeHtml(formatMinorUnits(invoice.amountDueCents, invoice.currency))}</strong></div>
    </div>
    <div class="sig">
      <strong>Ed25519 Cryptographic Invoice Receipt</strong><br/>
      Key ID: ${escapeHtml(invoice.receipt?.keyId || 'N/A')} | Fingerprint: ${escapeHtml(invoice.receipt?.fingerprint || 'N/A')}<br/>
      Payload SHA-256: ${escapeHtml(invoice.receipt?.payloadHash || 'N/A')}<br/>
      Signature: ${escapeHtml(invoice.receipt?.signature || 'N/A')}
    </div>
  </div>
</body>
</html>`;
}

export function renderExecutiveAsc606Html(state) {
  const analytics = computeSaasAnalytics(state);
  const tb = analytics.trialBalance;
  const audit = verifyAuditChain(state.auditLog || []);
  const accountRows = tb.accounts.map((a) => `
    <tr>
      <td>${escapeHtml(a.account)}</td>
      <td class="num">${escapeHtml(formatMinorUnits(a.debitCents, 'USD'))}</td>
      <td class="num">${escapeHtml(formatMinorUnits(a.creditCents, 'USD'))}</td>
      <td class="num">${escapeHtml(formatMinorUnits(a.netCents, 'USD'))}</td>
    </tr>
  `).join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>BillingForge ASC 606 & SaaS Revenue Compliance Report</title>
<style>
  @page { size: A4; margin: 16mm; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; padding: 24px; }
  .wrap { max-width: 820px; margin: 0 auto; }
  h1 { margin: 0 0 6px; font-size: 24px; }
  .meta { color: #475569; font-size: 13px; margin-bottom: 20px; }
  .kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 24px; }
  .kpi { border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px; background: #f8fafc; }
  .kpi label { display: block; font-size: 11px; text-transform: uppercase; color: #64748b; }
  .kpi strong { font-size: 18px; }
  table { width: 100%; border-collapse: collapse; margin-top: 12px; margin-bottom: 20px; }
  th, td { border-bottom: 1px solid #e2e8f0; padding: 8px; text-align: left; font-size: 13px; }
  th { background: #f1f5f9; }
  .num { text-align: right; font-variant-numeric: tabular-nums; }
  .ok { color: #166534; font-weight: 700; }
  .bad { color: #b91c1c; font-weight: 700; }
</style>
</head>
<body>
  <div class="wrap">
    <h1>ASC 606 Revenue Recognition & SaaS Financial Report</h1>
    <div class="meta">Generated: ${escapeHtml(new Date().toISOString())} | Trial Balance: <span class="${tb.balanced ? 'ok' : 'bad'}">${tb.balanced ? 'BALANCED (ZERO DRIFT)' : 'IMBALANCED'}</span> | Audit Chain: <span class="${audit.valid ? 'ok' : 'bad'}">${audit.valid ? 'VERIFIED' : 'BROKEN'} (${audit.checked} entries)</span></div>
    <div class="kpis">
      <div class="kpi"><label>Active MRR</label><strong>${escapeHtml(formatMinorUnits(analytics.mrrCents, 'USD'))}</strong></div>
      <div class="kpi"><label>Annual Run Rate (ARR)</label><strong>${escapeHtml(formatMinorUnits(analytics.arrCents, 'USD'))}</strong></div>
      <div class="kpi"><label>ASC 606 Deferred</label><strong>${escapeHtml(formatMinorUnits(analytics.revrec.totalDeferredCents, 'USD'))}</strong></div>
      <div class="kpi"><label>ASC 606 Recognized</label><strong>${escapeHtml(formatMinorUnits(analytics.revrec.totalRecognizedCents, 'USD'))}</strong></div>
    </div>
    <h3>General Ledger Trial Balance (ASC 606 / IFRS 15)</h3>
    <table>
      <thead><tr><th>GL Account</th><th class="num">Total Debits</th><th class="num">Total Credits</th><th class="num">Net Balance</th></tr></thead>
      <tbody>${accountRows}</tbody>
    </table>
    <p><strong>Grand Debits:</strong> ${escapeHtml(formatMinorUnits(tb.grandDebitCents, 'USD'))} | <strong>Grand Credits:</strong> ${escapeHtml(formatMinorUnits(tb.grandCreditCents, 'USD'))} | <strong>Variance:</strong> ${tb.varianceCents} cents</p>
  </div>
</body>
</html>`;
}

export function renderPrometheusMetrics(state) {
  const analytics = computeSaasAnalytics(state);
  const audit = verifyAuditChain(state.auditLog || []);
  const lines = [
    '# HELP billingforge_mrr_cents Active Monthly Recurring Revenue in integer cents',
    '# TYPE billingforge_mrr_cents gauge',
    `billingforge_mrr_cents ${analytics.mrrCents}`,
    '# HELP billingforge_arr_cents Annual Recurring Revenue in integer cents',
    '# TYPE billingforge_arr_cents gauge',
    `billingforge_arr_cents ${analytics.arrCents}`,
    '# HELP billingforge_subscriptions_total Subscriptions count by status',
    '# TYPE billingforge_subscriptions_total gauge',
    `billingforge_subscriptions_total{status="active"} ${analytics.subscriptions.active}`,
    `billingforge_subscriptions_total{status="trialing"} ${analytics.subscriptions.trialing}`,
    `billingforge_subscriptions_total{status="past_due"} ${analytics.subscriptions.pastDue}`,
    `billingforge_subscriptions_total{status="paused"} ${analytics.subscriptions.paused}`,
    `billingforge_subscriptions_total{status="canceled"} ${analytics.subscriptions.canceled}`,
    '# HELP billingforge_deferred_revenue_cents ASC 606 Deferred Revenue Liability in integer cents',
    '# TYPE billingforge_deferred_revenue_cents gauge',
    `billingforge_deferred_revenue_cents ${analytics.revrec.totalDeferredCents}`,
    '# HELP billingforge_recognized_revenue_cents ASC 606 Recognized Subscription Revenue in integer cents',
    '# TYPE billingforge_recognized_revenue_cents gauge',
    `billingforge_recognized_revenue_cents ${analytics.revrec.totalRecognizedCents}`,
    '# HELP billingforge_dunning_at_risk_cents Open past-due invoice balance under active dunning',
    '# TYPE billingforge_dunning_at_risk_cents gauge',
    `billingforge_dunning_at_risk_cents ${analytics.dunning.atRiskCents}`,
    '# HELP billingforge_dunning_recovered_cents Total revenue recovered via smart dunning',
    '# TYPE billingforge_dunning_recovered_cents counter',
    `billingforge_dunning_recovered_cents ${analytics.dunning.recoveredCents}`,
    '# HELP billingforge_trial_balance_valid Whether ASC 606 double-entry trial balance has zero drift (1=balanced)',
    '# TYPE billingforge_trial_balance_valid gauge',
    `billingforge_trial_balance_valid ${analytics.trialBalance.balanced ? 1 : 0}`,
    '# HELP billingforge_audit_chain_valid Whether SHA-256 financial audit chain is intact (1=valid)',
    '# TYPE billingforge_audit_chain_valid gauge',
    `billingforge_audit_chain_valid ${audit.valid ? 1 : 0}`
  ];
  return lines.join('\n') + '\n';
}

export function buildForensicBundle(state) {
  const analytics = computeSaasAnalytics(state);
  const trialBalance = computeTrialBalance(state);
  const auditVerification = verifyAuditChain(state.auditLog || []);
  return {
    bundleType: 'BillingForge-Financial-Forensic-Audit',
    version: '1.0.0',
    generatedAt: new Date().toISOString(),
    integrity: {
      trialBalanceBalanced: trialBalance.balanced,
      trialBalanceVarianceCents: trialBalance.varianceCents,
      auditChainValid: auditVerification.valid,
      auditHeadHash: auditVerification.headHash,
      auditEntriesChecked: auditVerification.checked
    },
    jwks: {
      keys: (state.signingKeys || []).map((k) => ({
        ...k.publicJwk,
        status: k.status,
        fingerprint: k.fingerprint
      }))
    },
    summary: {
      mrrCents: analytics.mrrCents,
      arrCents: analytics.arrCents,
      nrrPct: analytics.nrrPct,
      grrPct: analytics.grrPct,
      deferredRevenueCents: analytics.revrec.totalDeferredCents,
      recognizedRevenueCents: analytics.revrec.totalRecognizedCents,
      dunningRecoveryRatePct: analytics.dunning.recoveryRatePct,
      invoiceCount: (state.invoices || []).length,
      creditNoteCount: (state.creditNotes || []).length,
      journalEntryCount: (state.journalEntries || []).length
    },
    trialBalance,
    revRecSchedules: state.revRecSchedules || [],
    recentAuditEntries: (state.auditLog || []).slice(-50)
  };
}
