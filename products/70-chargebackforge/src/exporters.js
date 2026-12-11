'use strict';

const { csvEscape, escapeHtml, verifyAuditChain } = require('./security');
const { listAllVampMetrics } = require('./vamp-engine');
const { computeDisputeAnalytics } = require('./dispute-engine');

const UTF8_BOM = '\uFEFF';

function formatMoney(cents, currency = 'USD') {
  const n = Number(cents) || 0;
  return `${currency} ${(n / 100).toFixed(2)}`;
}

function buildDisputesCsv(state) {
  const headers = [
    'dispute_id',
    'external_dispute_id',
    'merchant_id',
    'network',
    'reason_code',
    'reason_category',
    'status',
    'disputed_amount_cents',
    'recovered_amount_cents',
    'currency',
    'ce3_qualified',
    'three_ds_shift',
    'recommendation',
    'respond_by_at',
    'representment_cert_id',
    'customer_email',
  ];
  const rows = [headers.map(csvEscape).join(',')];
  for (const d of state.disputes) {
    rows.push(
      [
        d.id,
        d.externalDisputeId,
        d.merchantId,
        d.network,
        d.reasonCode,
        d.reasonCategory,
        d.status,
        d.disputedAmountCents,
        d.recoveredAmountCents,
        d.currency,
        Boolean(d.ce3Result && d.ce3Result.qualified),
        Boolean(d.threeDsShift && d.threeDsShift.liabilityShift),
        d.roi ? d.roi.recommendation : '',
        d.respondByAt,
        d.representmentCertId || '',
        d.customerEmail || '',
      ]
        .map(csvEscape)
        .join(',')
    );
  }
  return `${UTF8_BOM}${rows.join('\r\n')}\r\n`;
}

function buildVampReportCsv(state) {
  const headers = [
    'merchant_id',
    'dba_name',
    'period',
    'visa_settled_count',
    'visa_tc40_fraud',
    'visa_tc15_dispute',
    'visa_ce3_deflected',
    'visa_rdr_deflected',
    'visa_gross_vamp_bps',
    'visa_net_vamp_bps',
    'visa_saved_bps',
    'visa_zone',
    'mc_settled_count',
    'mc_net_chargebacks',
    'mc_net_ecm_bps',
    'mc_zone',
    'overall_status',
  ];
  const rows = [headers.map(csvEscape).join(',')];
  for (const m of listAllVampMetrics(state)) {
    rows.push(
      [
        m.merchantId,
        m.dbaName,
        m.period,
        m.visa.settledCount,
        m.visa.tc40FraudCount,
        m.visa.tc15DisputeCount,
        m.visa.ce3DeflectedCount,
        m.visa.rdrDeflectedCount,
        m.visa.grossVampRatioBps,
        m.visa.netVampRatioBps,
        m.visa.savedVampBps,
        m.visa.zone,
        m.mastercard.settledCount,
        m.mastercard.netChargebacks,
        m.mastercard.netEcmRatioBps,
        m.mastercard.zone,
        m.overallStatus,
      ]
        .map(csvEscape)
        .join(',')
    );
  }
  return `${UTF8_BOM}${rows.join('\r\n')}\r\n`;
}

function buildCe3MatchesCsv(state) {
  const headers = [
    'ce3_match_id',
    'dispute_id',
    'merchant_id',
    'cert_id',
    'qualifying_tx_count',
    'qualifying_tx_ids',
    'shared_elements',
    'evaluated_at',
  ];
  const rows = [headers.map(csvEscape).join(',')];
  for (const m of state.ce3Matches) {
    rows.push(
      [
        m.id,
        m.disputeId || '',
        m.merchantId,
        m.certId,
        m.qualifyingCount,
        (m.qualifyingTxIds || []).join(';'),
        (m.sharedElements || []).join(';'),
        m.evaluatedAt,
      ]
        .map(csvEscape)
        .join(',')
    );
  }
  return `${UTF8_BOM}${rows.join('\r\n')}\r\n`;
}

function buildAuditPackHtml(state) {
  const analytics = computeDisputeAnalytics(state);
  const vampList = listAllVampMetrics(state);
  const auditCheck = verifyAuditChain(state);

  const midRows = vampList
    .map(
      (m) => `<tr>
        <td>${escapeHtml(m.merchantId)}</td>
        <td>${escapeHtml(m.dbaName)}</td>
        <td>${escapeHtml(m.visa.netVampRatioBps)} bps (${(m.visa.netVampRatioBps / 100).toFixed(2)}%)</td>
        <td>${escapeHtml(m.visa.zone)}</td>
        <td>${escapeHtml(m.mastercard.netEcmRatioBps)} bps</td>
        <td>${escapeHtml(m.mastercard.zone)}</td>
        <td>${escapeHtml(m.overallStatus)}</td>
      </tr>`
    )
    .join('\n');

  const disputeRows = state.disputes
    .map(
      (d) => `<tr>
        <td>${escapeHtml(d.externalDisputeId)}</td>
        <td>${escapeHtml(d.merchantId)}</td>
        <td>${escapeHtml(d.network)} ${escapeHtml(d.reasonCode)}</td>
        <td>${escapeHtml(formatMoney(d.disputedAmountCents, d.currency))}</td>
        <td>${escapeHtml(d.status)}</td>
        <td>${d.ce3Result && d.ce3Result.qualified ? 'CE3_QUALIFIED' : d.threeDsShift && d.threeDsShift.liabilityShift ? '3DS2_SHIFT' : 'STANDARD'}</td>
        <td>${escapeHtml(d.representmentCertId || '-')}</td>
      </tr>`
    )
    .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>ChargebackForge — Executive Acquirer & VAMP Audit Pack</title>
  <link rel="stylesheet" href="/styles.css">
</head>
<body class="a4-pack">
  <main class="a4-container">
    <header class="a4-header">
      <h1>ChargebackForge — Acquirer Dispute &amp; VAMP Compliance Dossier</h1>
      <p>Generated: ${escapeHtml(new Date().toISOString())} | Audit Chain: ${auditCheck.valid ? 'VERIFIED' : 'BROKEN'} (${escapeHtml(auditCheck.totalEntries)} entries, head ${escapeHtml(String(auditCheck.headHash).slice(0, 16))}...)</p>
    </header>
    <section>
      <h2>1. Portfolio Recovery Summary</h2>
      <p>Total Disputes: ${escapeHtml(analytics.totalDisputes)} | Won: ${escapeHtml(analytics.wonCount)} | Lost: ${escapeHtml(analytics.lostCount)} | Win Rate: ${(analytics.winRateBps / 100).toFixed(2)}% | Recovered: ${escapeHtml(formatMoney(analytics.totalRecoveredCents))} | CE 3.0 Qualified: ${escapeHtml(analytics.ce3QualifiedCount)} | Pre-Dispute RDR Deflected: ${escapeHtml(analytics.preDisputeDeflectedCount)}</p>
    </section>
    <section>
      <h2>2. Merchant VAMP &amp; Mastercard ECM Health</h2>
      <table class="data-table">
        <thead>
          <tr><th>MID</th><th>DBA</th><th>Visa Net VAMP</th><th>Visa Zone</th><th>MC Net ECM</th><th>MC Zone</th><th>Status</th></tr>
        </thead>
        <tbody>${midRows}</tbody>
      </table>
    </section>
    <section>
      <h2>3. Dispute &amp; Representment Register</h2>
      <table class="data-table">
        <thead>
          <tr><th>External ID</th><th>MID</th><th>Reason</th><th>Amount</th><th>Status</th><th>Path</th><th>CBRE1 Seal</th></tr>
        </thead>
        <tbody>${disputeRows}</tbody>
      </table>
    </section>
  </main>
</body>
</html>`;
}

function buildSingleDisputeEvidencePackHtml(state, dispute) {
  const evidenceRows = (dispute.evidenceItems || [])
    .map(
      (e) => `<tr>
        <td>${escapeHtml(e.type)}</td>
        <td>${escapeHtml(e.summary)}</td>
        <td>${escapeHtml(e.sha256.slice(0, 20))}...</td>
        <td>${escapeHtml(e.attachedAt)}</td>
      </tr>`
    )
    .join('\n');

  const ce3Section =
    dispute.ce3Result && dispute.ce3Result.qualified
      ? `<section>
          <h2>Visa Compelling Evidence 3.0 (RC 10.4) Attestation</h2>
          <p><strong>Certificate ID:</strong> ${escapeHtml(dispute.ce3Result.certId || 'N/A')} | <strong>Shared Elements:</strong> ${escapeHtml((dispute.ce3Result.sharedElements || []).join(', '))}</p>
          <p><strong>Qualifying Prior Settled Txns (120-365d):</strong> ${escapeHtml((dispute.ce3Result.qualifyingTransactions || []).map((q) => `${q.externalTxId} (${q.ageDays}d)`).join(', '))}</p>
        </section>`
      : '';

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Representment Evidence Pack — ${escapeHtml(dispute.externalDisputeId)}</title>
  <link rel="stylesheet" href="/styles.css">
</head>
<body class="a4-pack">
  <main class="a4-container">
    <header class="a4-header">
      <h1>Card-Network Representment Evidence Pack</h1>
      <p>Dispute: ${escapeHtml(dispute.externalDisputeId)} (${escapeHtml(dispute.id)}) | MID: ${escapeHtml(dispute.merchantId)} | ${escapeHtml(dispute.network)} RC ${escapeHtml(dispute.reasonCode)} — ${escapeHtml(dispute.reasonTitle)}</p>
    </header>
    <section>
      <h2>Transaction &amp; Dispute Metadata</h2>
      <p><strong>Amount:</strong> ${escapeHtml(formatMoney(dispute.disputedAmountCents, dispute.currency))} | <strong>Card Last4:</strong> ${escapeHtml(dispute.cardLast4)} | <strong>Status:</strong> ${escapeHtml(dispute.status)} | <strong>Respond By:</strong> ${escapeHtml(dispute.respondByAt)}</p>
      <p><strong>CBRE1 Seal:</strong> ${escapeHtml(dispute.representmentCertId || 'DRAFT')} | <strong>Pack SHA-256:</strong> ${escapeHtml(dispute.evidencePackSha256 || 'UNSEALED')}</p>
      <p><strong>Narrative:</strong> ${escapeHtml(dispute.narrative || 'No narrative provided.')}</p>
    </section>
    ${ce3Section}
    <section>
      <h2>Compiled Evidence Artifacts</h2>
      <table class="data-table">
        <thead>
          <tr><th>Type</th><th>Summary</th><th>SHA-256 Digest</th><th>Attached At</th></tr>
        </thead>
        <tbody>${evidenceRows}</tbody>
      </table>
    </section>
  </main>
</body>
</html>`;
}

function buildForensicJson(state) {
  return {
    product: 'ChargebackForge',
    version: '1.0.0',
    exportedAt: new Date().toISOString(),
    auditVerification: verifyAuditChain(state),
    analytics: computeDisputeAnalytics(state),
    vampMetrics: listAllVampMetrics(state),
    disputes: state.disputes,
    ce3Matches: state.ce3Matches,
    waivers: state.waivers,
    certificates: state.certificates,
    auditLogCount: state.auditLog.length,
  };
}

function buildPrometheusMetrics(state) {
  const analytics = computeDisputeAnalytics(state);
  const vampList = listAllVampMetrics(state);
  const lines = [
    '# HELP chargebackforge_disputes_total Total payment disputes tracked',
    '# TYPE chargebackforge_disputes_total gauge',
    `chargebackforge_disputes_total ${analytics.totalDisputes}`,
    '# HELP chargebackforge_disputes_open Open disputes awaiting representment',
    '# TYPE chargebackforge_disputes_open gauge',
    `chargebackforge_disputes_open ${analytics.openCount}`,
    '# HELP chargebackforge_recovered_cents_total Total recovered chargeback revenue in cents',
    '# TYPE chargebackforge_recovered_cents_total counter',
    `chargebackforge_recovered_cents_total ${analytics.totalRecoveredCents}`,
    '# HELP chargebackforge_win_rate_bps Representment win rate in basis points',
    '# TYPE chargebackforge_win_rate_bps gauge',
    `chargebackforge_win_rate_bps ${analytics.winRateBps}`,
    '# HELP chargebackforge_ce3_qualified_total Disputes qualified for Visa CE 3.0',
    '# TYPE chargebackforge_ce3_qualified_total gauge',
    `chargebackforge_ce3_qualified_total ${analytics.ce3QualifiedCount}`,
    '# HELP chargebackforge_mid_vamp_ratio_bps Net Visa VAMP ratio per MID in basis points',
    '# TYPE chargebackforge_mid_vamp_ratio_bps gauge',
  ];
  for (const m of vampList) {
    lines.push(`chargebackforge_mid_vamp_ratio_bps{merchant_id="${m.merchantId}"} ${m.visa.netVampRatioBps}`);
  }
  return `${lines.join('\n')}\n`;
}

module.exports = {
  buildDisputesCsv,
  buildVampReportCsv,
  buildCe3MatchesCsv,
  buildAuditPackHtml,
  buildSingleDisputeEvidencePackHtml,
  buildForensicJson,
  buildPrometheusMetrics,
};
