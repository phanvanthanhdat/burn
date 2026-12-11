'use strict';

const { computePartnerPeriodAccrual } = require('./accrual-engine');
const { computePortfolioSummary } = require('./settlement-engine');

function csvCell(value) {
  let str = value === null || value === undefined ? '' : String(value);
  if (/^[\t\r=+\-@]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

function toBomCsv(headers, rows) {
  const lines = [headers.map(csvCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(csvCell).join(','));
  }
  return `\uFEFF${lines.join('\r\n')}\r\n`;
}

function escapeHtml(val) {
  return String(val === null || val === undefined ? '' : val)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function formatMoney(cents, currency = 'USD') {
  const n = Number(cents || 0) / 100;
  const sign = n < 0 ? '-' : '';
  return `${sign}${currency} ${Math.abs(n).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
}

function exportAgreementsCsv(state, allowedPartnerIds = null) {
  const rows = (state.agreements || [])
    .filter((a) => !Array.isArray(allowedPartnerIds) || allowedPartnerIds.includes(a.partnerId))
    .map((a) => {
      const partner = (state.partners || []).find((p) => p.id === a.partnerId);
      return [
        a.id,
        a.partnerId,
        partner ? partner.name : '',
        a.name,
        a.period,
        a.rebateType,
        a.currency,
        a.effectiveFrom,
        a.effectiveTo,
        a.status,
        a.asc606ConstraintBps,
        a.maxPayoutCents ?? '',
        a.excludeSpaFromVolume ? 'YES' : 'NO',
        a.signedBy || '',
        a.certificate ? a.certificate.kid : '',
      ];
    });
  return toBomCsv(
    [
      'AgreementID',
      'PartnerID',
      'PartnerName',
      'ProgramName',
      'Period',
      'RebateType',
      'Currency',
      'EffectiveFrom',
      'EffectiveTo',
      'Status',
      'ASC606ConstraintBps',
      'MaxPayoutCents',
      'ExcludeSpaFromVolume',
      'SignedBy',
      'CertKid',
    ],
    rows
  );
}

function exportAccrualsCsv(state, period = '2026-Q4', allowedPartnerIds = null) {
  const rows = [];
  const entries = (state.journalEntries || []).filter(
    (je) =>
      (!period || je.period === period) &&
      (!Array.isArray(allowedPartnerIds) || allowedPartnerIds.includes(je.partnerId))
  );
  for (const je of entries) {
    const partner = (state.partners || []).find((p) => p.id === je.partnerId);
    for (const line of je.lines || []) {
      rows.push([
        je.id,
        je.postedAt,
        je.period,
        je.partnerId,
        partner ? partner.name : '',
        je.entryType,
        je.currency,
        line.accountCode,
        line.accountName,
        line.debitCents,
        line.creditCents,
        je.memo,
        je.postedBy,
      ]);
    }
  }
  return toBomCsv(
    [
      'JournalEntryID',
      'PostedAt',
      'Period',
      'PartnerID',
      'PartnerName',
      'EntryType',
      'Currency',
      'AccountCode',
      'AccountName',
      'DebitCents',
      'CreditCents',
      'Memo',
      'PostedBy',
    ],
    rows
  );
}

function exportSettlementsCsv(state, allowedPartnerIds = null) {
  const rows = (state.settlements || [])
    .filter((s) => !Array.isArray(allowedPartnerIds) || allowedPartnerIds.includes(s.partnerId))
    .map((s) => [
      s.id,
      s.partnerId,
      s.partnerName,
      s.period,
      s.currency,
      s.volumeRebateCents,
      s.mdfReimbursementCents,
      s.spaBillbackCents,
      s.priorAdvanceCents,
      s.netPayableCents,
      s.settlementMethod,
      s.status,
      s.preparedBy,
      s.certifiedBy || '',
      s.certificate ? s.certificate.kid : '',
    ]);
  return toBomCsv(
    [
      'SettlementID',
      'PartnerID',
      'PartnerName',
      'Period',
      'Currency',
      'VolumeRebateCents',
      'MdfReimbursementCents',
      'SpaBillbackCents',
      'PriorAdvanceCents',
      'NetPayableCents',
      'Method',
      'Status',
      'PreparedBy',
      'CertifiedBy',
      'CertKid',
    ],
    rows
  );
}

function exportDossierHtml(state, period = '2026-Q4', allowedPartnerIds = null) {
  const summary = computePortfolioSummary(state, period, allowedPartnerIds);
  const partners = (state.partners || []).filter(
    (p) => !Array.isArray(allowedPartnerIds) || allowedPartnerIds.includes(p.id)
  );
  const partnerRows = partners
    .map((p) => {
      const acc = computePartnerPeriodAccrual(state, p.id, period);
      const st = (state.settlements || []).find((s) => s.partnerId === p.id && s.period === period);
      return `<tr>
        <td>${escapeHtml(p.name)}<br><small>${escapeHtml(p.code)} (${escapeHtml(p.region)})</small></td>
        <td>${escapeHtml(formatMoney(acc.totalEligibleVolumeCents, p.currency))}</td>
        <td>${escapeHtml(formatMoney(acc.totalGrossRebateCents, p.currency))}</td>
        <td>${escapeHtml(formatMoney(acc.approvedMdfCents, p.currency))}</td>
        <td>${escapeHtml(formatMoney(acc.approvedSpaCents, p.currency))}</td>
        <td>${escapeHtml(formatMoney(acc.totalCombinedAccrualCents, p.currency))}</td>
        <td>${acc.locked ? 'LOCKED (RFAC1)' : 'OPEN'}</td>
        <td>${escapeHtml(st ? `${st.status} (${st.id})` : 'PENDING')}</td>
      </tr>`;
    })
    .join('');

  const jeRows = (state.journalEntries || [])
    .filter((je) => je.period === period && (!Array.isArray(allowedPartnerIds) || allowedPartnerIds.includes(je.partnerId)))
    .flatMap((je) =>
      (je.lines || []).map(
        (l) => `<tr>
          <td>${escapeHtml(je.id)}</td>
          <td>${escapeHtml(je.partnerId)}</td>
          <td>${escapeHtml(je.entryType)}</td>
          <td>${escapeHtml(l.accountCode)} - ${escapeHtml(l.accountName)}</td>
          <td>${escapeHtml(formatMoney(l.debitCents, je.currency))}</td>
          <td>${escapeHtml(formatMoney(l.creditCents, je.currency))}</td>
          <td>${escapeHtml(je.memo)}</td>
        </tr>`
      )
    )
    .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>RebateForge ASC 606 Accrual &amp; Settlement Audit Dossier — ${escapeHtml(period)}</title>
<link rel="stylesheet" href="/styles.css">
</head>
<body class="dossier-body">
  <main class="dossier-sheet">
    <header class="dossier-header">
      <div>
        <h1>RebateForge — B2B Channel Rebate &amp; ASC 606 Audit Dossier</h1>
        <p>Accounting Period: <strong>${escapeHtml(period)}</strong> | Generated: ${escapeHtml(new Date().toISOString())}</p>
      </div>
      <div class="dossier-badge">${summary.auditFreezeActive ? 'AUDIT FREEZE ACTIVE' : 'STANDARD OPERATIONS'}</div>
    </header>
    <section class="dossier-kpis">
      <div class="dossier-kpi"><span>Partners</span><strong>${summary.partnerCount}</strong></div>
      <div class="dossier-kpi"><span>Total Eligible Volume</span><strong>${escapeHtml(formatMoney(summary.totalVolumeCents, 'USD'))}</strong></div>
      <div class="dossier-kpi"><span>Combined ASC 606 Accrual</span><strong>${escapeHtml(formatMoney(summary.totalAccruedCents, 'USD'))}</strong></div>
      <div class="dossier-kpi"><span>Cleared / Blocked</span><strong>${summary.clearedPartners} / ${summary.blockedPartners}</strong></div>
    </section>
    <section>
      <h2>1. Partner Rebate, MDF &amp; SPA Billback Summary</h2>
      <table class="dossier-table">
        <thead>
          <tr><th>Partner</th><th>Eligible Volume</th><th>Volume Rebate</th><th>MDF Approved</th><th>SPA Billback</th><th>ASC 606 Accrual</th><th>Period Lock</th><th>Settlement</th></tr>
        </thead>
        <tbody>${partnerRows || '<tr><td colspan="8">No partners in scope</td></tr>'}</tbody>
      </table>
    </section>
    <section>
      <h2>2. Balanced Double-Entry Journal Entries (ASC 606 &amp; Settlement Clearance)</h2>
      <table class="dossier-table">
        <thead>
          <tr><th>JE ID</th><th>Partner</th><th>Type</th><th>GL Account</th><th>Debit</th><th>Credit</th><th>Memo</th></tr>
        </thead>
        <tbody>${jeRows || '<tr><td colspan="7">No journal entries posted for period</td></tr>'}</tbody>
      </table>
    </section>
    <footer class="dossier-footer">
      <p>Tamper-evident SHA-256 audit chain entries: ${(state.auditLog || []).length} | Cryptographic certificates verifiable offline via /.well-known/jwks.json</p>
    </footer>
  </main>
</body>
</html>`;
}

function renderPrometheusMetrics(state) {
  const summary = computePortfolioSummary(state, '2026-Q4');
  const lines = [
    '# HELP rebateforge_partners_total Total registered B2B channel partners',
    '# TYPE rebateforge_partners_total gauge',
    `rebateforge_partners_total ${(state.partners || []).length}`,
    '# HELP rebateforge_agreements_total Total rebate agreements by status',
    '# TYPE rebateforge_agreements_total gauge',
    `rebateforge_agreements_total{status="ACTIVE"} ${(state.agreements || []).filter((a) => a.status === 'ACTIVE').length}`,
    `rebateforge_agreements_total{status="DRAFT"} ${(state.agreements || []).filter((a) => a.status === 'DRAFT').length}`,
    '# HELP rebateforge_accrual_liability_cents Total combined ASC 606 accrual liability in integer cents',
    '# TYPE rebateforge_accrual_liability_cents gauge',
    `rebateforge_accrual_liability_cents{period="2026-Q4"} ${summary.totalAccruedCents}`,
    '# HELP rebateforge_open_disputes_total Open partner disputes blocking settlements',
    '# TYPE rebateforge_open_disputes_total gauge',
    `rebateforge_open_disputes_total ${summary.openDisputesCount}`,
    '# HELP rebateforge_audit_log_entries_total Tamper-evident SHA-256 audit chain length',
    '# TYPE rebateforge_audit_log_entries_total counter',
    `rebateforge_audit_log_entries_total ${(state.auditLog || []).length}`,
    '# HELP rebateforge_vault_artifacts_total Encrypted AES-256-GCM contract & PoP vault artifacts',
    '# TYPE rebateforge_vault_artifacts_total gauge',
    `rebateforge_vault_artifacts_total ${((state.vault && state.vault.artifacts) || []).filter((a) => !a.shredded).length}`,
  ];
  return `${lines.join('\n')}\n`;
}

module.exports = {
  csvCell,
  toBomCsv,
  escapeHtml,
  exportAgreementsCsv,
  exportAccrualsCsv,
  exportSettlementsCsv,
  exportDossierHtml,
  renderPrometheusMetrics,
};
