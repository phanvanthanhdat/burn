'use strict';

const { csvCell, escapeHtml, canAccessMemberState, verifyAuditChain, getJwks } = require('./security');
const { evaluatePspGate } = require('./compliance-engine');

const UTF8_BOM = Buffer.from([0xef, 0xbb, 0xbf]);

function toBomCsvBuffer(headers, rows) {
  const lines = [headers.map(csvCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(csvCell).join(','));
  }
  return Buffer.concat([UTF8_BOM, Buffer.from(`${lines.join('\r\n')}\r\n`, 'utf8')]);
}

function exportPspsCsv(state, actor) {
  const rows = (state.psps || [])
    .filter((p) => canAccessMemberState(actor, p.memberState))
    .map((p) => {
      const gate = evaluatePspGate(state, p.id);
      return [
        p.id,
        p.legalName,
        p.lei,
        p.bic,
        p.memberState,
        p.pspType,
        p.status,
        p.feeEvaluation && p.feeEvaluation.feeParityCompliant ? 'COMPLIANT' : 'BREACH',
        p.vopFeeEurCents,
        gate.decision,
        gate.blockers.join('; '),
      ];
    });
  return toBomCsvBuffer(
    ['PSP_ID', 'LEGAL_NAME', 'LEI', 'BIC', 'MEMBER_STATE', 'PSP_TYPE', 'STATUS', 'ART_5B_FEE_PARITY', 'VOP_FEE_EUR_CENTS', 'GATE', 'BLOCKERS'],
    rows
  );
}

function exportVopCsv(state, actor) {
  const rows = (state.vopChecks || [])
    .filter((v) => canAccessMemberState(actor, v.memberState))
    .map((v) => [
      v.id,
      v.pspId,
      v.memberState,
      v.payerType,
      v.iban,
      v.suppliedName,
      v.outcome,
      v.similarityBps === null ? '' : v.similarityBps,
      v.disclosedPayeeName || '',
      v.responseTimeMs,
      v.slaCompliant ? 'PASS' : 'BREACH',
      v.vopFeeEurCents,
      v.createdAt,
    ]);
  return toBomCsvBuffer(
    ['VOP_ID', 'PSP_ID', 'MEMBER_STATE', 'PAYER_TYPE', 'IBAN', 'SUPPLIED_NAME', 'OUTCOME', 'SIMILARITY_BPS', 'DISCLOSED_NAME', 'RESPONSE_MS', 'EPC_SLA', 'VOP_FEE_CENTS', 'CREATED_AT'],
    rows
  );
}

function exportTransfersCsv(state, actor) {
  const rows = (state.transfers || [])
    .filter((t) => canAccessMemberState(actor, t.memberState))
    .map((t) => [
      t.id,
      t.pspId,
      t.memberState,
      t.endToEndId,
      t.payerIban,
      t.payeeIban,
      t.amountEurCents,
      t.feeChargedEurCents,
      t.standardSctFeeEurCents,
      t.elapsedMs,
      t.sla10sCompliant ? 'PASS' : 'BREACH',
      t.vopOutcome,
      t.status,
      t.createdAt,
    ]);
  return toBomCsvBuffer(
    ['TRANSFER_ID', 'PSP_ID', 'MEMBER_STATE', 'END_TO_END_ID', 'PAYER_IBAN', 'PAYEE_IBAN', 'AMOUNT_EUR_CENTS', 'INST_FEE_CENTS', 'STD_SCT_FEE_CENTS', 'ELAPSED_MS', 'SLA_10S', 'VOP_OUTCOME', 'STATUS', 'CREATED_AT'],
    rows
  );
}

function exportFraudCsv(state, actor) {
  const rows = (state.fraudClaims || [])
    .filter((c) => canAccessMemberState(actor, c.memberState))
    .map((c) => [
      c.id,
      c.pspId,
      c.memberState,
      c.claimantRef,
      c.fraudScenario,
      c.payerType,
      c.amountEurCents,
      c.liabilityParty,
      c.refundEurCents,
      c.statutoryRefundDueAt,
      c.journalBalanced ? 'BALANCED' : 'UNBALANCED',
      c.status,
      c.createdAt,
    ]);
  return toBomCsvBuffer(
    ['CLAIM_ID', 'PSP_ID', 'MEMBER_STATE', 'CLAIMANT_REF', 'SCENARIO', 'PAYER_TYPE', 'AMOUNT_EUR_CENTS', 'LIABILITY_PARTY', 'REFUND_EUR_CENTS', 'STATUTORY_DUE_10BD', 'JE_BALANCED', 'STATUS', 'CREATED_AT'],
    rows
  );
}

function exportAuditCsv(state, actor) {
  const rows = (state.auditLog || [])
    .filter((e) => {
      const ms = (e.details && e.details.memberState) || e.memberStateScope;
      return canAccessMemberState(actor, ms);
    })
    .map((e) => [e.seq, e.timestamp, e.action, e.actorId, e.actorRole, e.memberStateScope, e.hash, e.prevHash]);
  return toBomCsvBuffer(
    ['SEQ', 'TIMESTAMP', 'ACTION', 'ACTOR_ID', 'ACTOR_ROLE', 'MEMBER_STATE_SCOPE', 'HASH', 'PREV_HASH'],
    rows
  );
}

function buildEpcVopPackage(state, vopId) {
  const vop = (state.vopChecks || []).find((v) => v.id === vopId);
  if (!vop) return null;
  const psp = (state.psps || []).find((p) => p.id === vop.pspId);
  const epcCodeMap = {
    MATCH: 'MTCH',
    CLOSE_MATCH: 'CMTC',
    NO_MATCH: 'NMTC',
    VERIFICATION_NOT_POSSIBLE: 'NOAP',
    OPTED_OUT_CORPORATE_BULK: 'OPTO',
  };
  return {
    schema: 'EPC-VOP-API-v1.0-ISO20022-pacs.008',
    regulation: 'EU 2024/886 Article 5c',
    requestingPsp: psp ? { id: psp.id, legalName: psp.legalName, lei: psp.lei, bic: psp.bic } : null,
    vopId: vop.id,
    payeeAccount: { iban: vop.iban },
    epcVerificationResultCode: epcCodeMap[vop.outcome] || 'NOAP',
    outcome: vop.outcome,
    similarityBps: vop.similarityBps,
    disclosedName: vop.outcome === 'CLOSE_MATCH' ? vop.disclosedPayeeName : null,
    responseTimeMs: vop.responseTimeMs,
    sla5000msMet: vop.slaCompliant,
    feeChargedEurCents: vop.vopFeeEurCents,
    signedReceipt: vop.certificate,
    timestamp: vop.createdAt,
  };
}

function buildEbaAnnualReport(state, pspId) {
  const psp = (state.psps || []).find((p) => p.id === pspId);
  if (!psp) return null;
  const gate = evaluatePspGate(state, psp.id);
  const transfers = (state.transfers || []).filter((t) => t.pspId === psp.id);
  const vops = (state.vopChecks || []).filter((v) => v.pspId === psp.id);
  const sweeps = (state.sanctionsSweeps || []).filter((s) => s.pspId === psp.id);
  const fraud = (state.fraudClaims || []).filter((c) => c.pspId === psp.id);
  const rejectedTransfers = transfers.filter((t) => t.status === 'REJECTED_PRE_SETTLEMENT').length;
  const avgElapsedMs =
    transfers.length > 0 ? Math.round(transfers.reduce((acc, t) => acc + Number(t.elapsedMs || 0), 0) / transfers.length) : 0;

  return {
    schema: 'EBA-ITS-EU-2024-886-ART-5B-REPORT-v1.0',
    generatedAt: new Date().toISOString(),
    psp: {
      id: psp.id,
      legalName: psp.legalName,
      lei: psp.lei,
      bic: psp.bic,
      memberState: psp.memberState,
      ncaAuthority: psp.ncaAuthority,
      pspType: psp.pspType,
    },
    gateDecision: gate.decision,
    blockers: gate.blockers,
    art5bFeeParity: psp.feeEvaluation,
    art5aInstantStats: {
      totalTransfers: transfers.length,
      rejectedTransfers,
      rejectionRatePct: transfers.length > 0 ? Number(((rejectedTransfers / transfers.length) * 100).toFixed(2)) : 0,
      avgExecutionMs: avgElapsedMs,
      sla10sBreaches: transfers.filter((t) => !t.sla10sCompliant).length,
    },
    art5cVopStats: {
      totalChecks: vops.length,
      matchCount: vops.filter((v) => v.outcome === 'MATCH').length,
      closeMatchCount: vops.filter((v) => v.outcome === 'CLOSE_MATCH').length,
      noMatchCount: vops.filter((v) => v.outcome === 'NO_MATCH').length,
      notPossibleCount: vops.filter((v) => v.outcome === 'VERIFICATION_NOT_POSSIBLE').length,
    },
    art5dDailySanctionsSweeps: {
      totalSweeps: sweeps.length,
      certifiedSweeps: sweeps.filter((s) => s.status === 'CERTIFIED').length,
      totalHitsFrozen: sweeps.reduce((acc, s) => acc + Number(s.hitsDetected || 0), 0),
    },
    psrArt59AppFraudStats: {
      totalClaims: fraud.length,
      reimbursedClaims: fraud.filter((c) => c.status === 'REIMBURSEMENT_CERTIFIED').length,
    },
  };
}

function buildEbaSupervisoryDossierHtml(state, pspId) {
  const psp = (state.psps || []).find((p) => p.id === pspId);
  if (!psp) return null;
  const gate = evaluatePspGate(state, psp.id);
  const vops = (state.vopChecks || []).filter((v) => v.pspId === psp.id);
  const transfers = (state.transfers || []).filter((t) => t.pspId === psp.id);
  const sweeps = (state.sanctionsSweeps || []).filter((s) => s.pspId === psp.id);
  const fraud = (state.fraudClaims || []).filter((c) => c.pspId === psp.id);

  const channelRows = (psp.feeEvaluation.evaluatedChannels || [])
    .map(
      (ch) =>
        `<tr><td>${escapeHtml(ch.channel)}</td><td>${escapeHtml(ch.sctStandardFeeEurCents)}</td><td>${escapeHtml(
          ch.sctInstFeeEurCents
        )}</td><td>${ch.compliant ? 'PASS' : 'BREACH'}</td></tr>`
    )
    .join('');

  const fraudRows = fraud
    .map(
      (c) =>
        `<tr><td>${escapeHtml(c.id)}</td><td>${escapeHtml(c.claimantRef)}</td><td>${escapeHtml(
          c.liabilityParty
        )}</td><td>${escapeHtml(c.refundEurCents)}</td><td>${escapeHtml(c.status)}</td></tr>`
    )
    .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>EBA / NCA Supervisory Dossier — ${escapeHtml(psp.legalName)}</title>
  <link rel="stylesheet" href="/styles.css">
</head>
<body class="dossier-page">
  <main class="dossier-sheet">
    <h1>EU IPR (2024/886) &amp; PSD3/PSR Supervisory Dossier</h1>
    <p><strong>PSP:</strong> ${escapeHtml(psp.legalName)} | <strong>LEI:</strong> ${escapeHtml(
    psp.lei
  )} | <strong>BIC:</strong> ${escapeHtml(psp.bic)} | <strong>Member State:</strong> ${escapeHtml(
    psp.memberState
  )} (${escapeHtml(psp.ncaAuthority)})</p>
    <p><strong>Gate Decision:</strong> ${escapeHtml(gate.decision)} | <strong>Blockers:</strong> ${escapeHtml(
    gate.blockers.length > 0 ? gate.blockers.join('; ') : 'None'
  )}</p>
    <h2>1. Article 5b SEPA Instant Fee Parity Matrix (EUR cents)</h2>
    <table>
      <thead><tr><th>Channel</th><th>Standard SCT</th><th>SCT Inst</th><th>Status</th></tr></thead>
      <tbody>${channelRows}</tbody>
    </table>
    <h2>2. Operational Telemetry Summary</h2>
    <ul>
      <li>EPC VoP Checks: ${vops.length} (SLA &le; 5000ms compliant: ${vops.filter((v) => v.slaCompliant).length})</li>
      <li>10-Second SEPA Instant Transfers: ${transfers.length} (10s SLA met: ${transfers.filter((t) => t.sla10sCompliant).length})</li>
      <li>Art. 5d Daily Sanctions Sweeps Certified: ${sweeps.filter((s) => s.status === 'CERTIFIED').length} / ${sweeps.length}</li>
    </ul>
    <h2>3. PSD3 / PSR Art. 59 APP Fraud Reimbursement Ledger</h2>
    <table>
      <thead><tr><th>Claim ID</th><th>Claimant</th><th>Liability</th><th>Refund (EUR cents)</th><th>Status</th></tr></thead>
      <tbody>${fraudRows || '<tr><td colspan="5">No APP fraud claims filed</td></tr>'}</tbody>
    </table>
    <p><small>Generated by PSRForge — Tamper-Evident Ed25519 Certificate: ${escapeHtml(
      psp.certificate || 'PENDING_CERTIFICATION'
    )}</small></p>
  </main>
</body>
</html>`;
}

function buildPrometheusMetrics(state) {
  const gates = (state.psps || []).map((p) => evaluatePspGate(state, p.id));
  const passing = gates.filter((g) => g.decision === 'PASS').length;
  const vops = state.vopChecks || [];
  const transfers = state.transfers || [];
  const sweeps = state.sanctionsSweeps || [];
  const fraud = state.fraudClaims || [];
  const lines = [
    '# HELP psrforge_psps_total Total registered SEPA PSPs',
    '# TYPE psrforge_psps_total gauge',
    `psrforge_psps_total ${gates.length}`,
    '# HELP psrforge_psps_passing Total PSPs passing EU 2024/886 & PSR gate',
    '# TYPE psrforge_psps_passing gauge',
    `psrforge_psps_passing ${passing}`,
    '# HELP psrforge_vop_checks_total Total EPC Verification of Payee checks',
    '# TYPE psrforge_vop_checks_total counter',
    `psrforge_vop_checks_total ${vops.length}`,
    '# HELP psrforge_sct_inst_transfers_total Total 10-second SEPA Instant transfers logged',
    '# TYPE psrforge_sct_inst_transfers_total counter',
    `psrforge_sct_inst_transfers_total ${transfers.length}`,
    '# HELP psrforge_art5d_sweeps_certified_total Certified Art. 5d daily sanctions sweeps',
    '# TYPE psrforge_art5d_sweeps_certified_total counter',
    `psrforge_art5d_sweeps_certified_total ${sweeps.filter((s) => s.status === 'CERTIFIED').length}`,
    '# HELP psrforge_app_fraud_claims_total Total PSD3/PSR APP fraud claims',
    '# TYPE psrforge_app_fraud_claims_total counter',
    `psrforge_app_fraud_claims_total ${fraud.length}`,
    '# HELP psrforge_supervisory_freeze_active Whether EBA/NCA supervisory freeze is active',
    '# TYPE psrforge_supervisory_freeze_active gauge',
    `psrforge_supervisory_freeze_active ${state.governance && state.governance.supervisoryFreeze ? 1 : 0}`,
  ];
  return `${lines.join('\n')}\n`;
}

function buildForensicBundle(state) {
  return {
    product: 'PSRForge',
    regulation: 'EU 2024/886 (IPR) & PSD3/PSR',
    exportedAt: new Date().toISOString(),
    auditChainVerification: verifyAuditChain(state.auditLog),
    jwks: getJwks(state),
    supervisoryFreeze: Boolean(state.governance && state.governance.supervisoryFreeze),
    counts: {
      psps: (state.psps || []).length,
      vopChecks: (state.vopChecks || []).length,
      transfers: (state.transfers || []).length,
      sanctionsSweeps: (state.sanctionsSweeps || []).length,
      fraudClaims: (state.fraudClaims || []).length,
      waivers: (state.waivers || []).length,
      vaultDocuments: (state.vault && state.vault.documents ? state.vault.documents.length : 0),
      auditEntries: (state.auditLog || []).length,
    },
    auditLog: state.auditLog || [],
  };
}

module.exports = {
  exportPspsCsv,
  exportVopCsv,
  exportTransfersCsv,
  exportFraudCsv,
  exportAuditCsv,
  buildEpcVopPackage,
  buildEbaAnnualReport,
  buildEbaSupervisoryDossierHtml,
  buildPrometheusMetrics,
  buildForensicBundle,
};
