'use strict';

const { csvCell, escapeHtml, canAccessMemberState, verifyAuditChain } = require('./security');
const { evaluateCaspMicaGate } = require('./compliance-engine');

const UTF8_BOM = Buffer.from([0xef, 0xbb, 0xbf]);

function toBomCsvBuffer(headers, rows) {
  const lines = [headers.map(csvCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(csvCell).join(','));
  }
  return Buffer.concat([UTF8_BOM, Buffer.from(`${lines.join('\r\n')}\r\n`, 'utf8')]);
}

function exportCaspsCsv(state, actor) {
  const rows = state.casps
    .filter((c) => canAccessMemberState(actor, c.memberState))
    .map((c) => {
      const gate = evaluateCaspMicaGate(state, c.id);
      return [
        c.id,
        c.legalName,
        c.lei,
        c.memberState,
        c.ncaName,
        c.authorizationNumber,
        c.authorizationStatus,
        c.prudential.prudentialClass,
        c.prudential.requiredOwnFundsEurCents,
        c.prudential.availableOwnFundsEurCents,
        c.prudential.shortfallEurCents,
        c.prudential.maxArt111FineEurCents,
        gate.decision,
      ];
    });
  return toBomCsvBuffer(
    [
      'casp_id',
      'legal_name',
      'lei',
      'member_state',
      'nca_name',
      'authorization_number',
      'authorization_status',
      'prudential_class',
      'required_own_funds_eur_cents',
      'available_own_funds_eur_cents',
      'shortfall_eur_cents',
      'max_art111_fine_eur_cents',
      'mica_gate',
    ],
    rows
  );
}

function exportReservesCsv(state, actor) {
  const rows = state.reserves
    .filter((r) => canAccessMemberState(actor, r.memberState))
    .map((r) => [
      r.id,
      r.caspId,
      r.memberState,
      r.tokenSymbol,
      r.dti,
      r.tokenType,
      r.referenceCurrency,
      r.circulatingSupplyEurCents,
      r.evaluation.eligibleReserveEurCents,
      r.evaluation.segregatedCashEurCents,
      r.evaluation.backingRatioBps,
      r.evaluation.cashRatioBps,
      r.evaluation.requiredCashFloorBps,
      r.evaluation.isSignificant ? 'YES' : 'NO',
      r.evaluation.compliant ? 'COMPLIANT' : 'BREACH',
      r.attestationStatus,
    ]);
  return toBomCsvBuffer(
    [
      'reserve_id',
      'casp_id',
      'member_state',
      'token_symbol',
      'iso24165_dti',
      'token_type',
      'ref_currency',
      'circulating_supply_eur_cents',
      'eligible_reserve_eur_cents',
      'segregated_cash_eur_cents',
      'backing_ratio_bps',
      'cash_ratio_bps',
      'required_cash_floor_bps',
      'significant',
      'compliance_status',
      'attestation_status',
    ],
    rows
  );
}

function exportTransfersCsv(state, actor) {
  const rows = state.transfers
    .filter((t) => canAccessMemberState(actor, t.memberState))
    .map((t) => [
      t.id,
      t.caspId,
      t.memberState,
      t.txHash,
      t.assetSymbol,
      t.direction,
      t.counterpartyType,
      t.counterpartyCaspLei || '',
      t.amountEurCents,
      (t.originator && t.originator.name) || '',
      (t.beneficiary && t.beneficiary.name) || '',
      t.evaluation.requiresSelfHostedProof ? 'YES' : 'NO',
      t.evaluation.selfHostedProofVerified ? 'YES' : 'NO',
      t.evaluation.decision,
      t.evaluation.riskScore,
    ]);
  return toBomCsvBuffer(
    [
      'transfer_id',
      'casp_id',
      'member_state',
      'tx_hash',
      'asset_symbol',
      'direction',
      'counterparty_type',
      'counterparty_casp_lei',
      'amount_eur_cents',
      'originator_name',
      'beneficiary_name',
      'self_hosted_proof_required',
      'self_hosted_proof_verified',
      'tfr_decision',
      'risk_score',
    ],
    rows
  );
}

function exportAuditCsv(state, actor) {
  const rows = (state.auditLog || [])
    .filter((e) => canAccessMemberState(actor, e.memberStateScope))
    .map((e) => [
      e.seq,
      e.timestamp,
      e.action,
      e.actorId,
      e.actorRole,
      e.memberStateScope,
      JSON.stringify(e.details || {}),
      e.prevHash,
      e.hash,
    ]);
  return toBomCsvBuffer(
    ['seq', 'timestamp', 'action', 'actor_id', 'actor_role', 'member_state_scope', 'details', 'prev_hash', 'hash'],
    rows
  );
}

function buildIvms101Payload(transfer) {
  return {
    schema: 'IVMS-101.2023 / EU-TFR-2023-1113',
    transferId: transfer.id,
    txHash: transfer.txHash,
    assetSymbol: transfer.assetSymbol,
    iso24165Dti: transfer.dti,
    amountEurCents: transfer.amountEurCents,
    direction: transfer.direction,
    counterpartyType: transfer.counterpartyType,
    counterpartyCaspLei: transfer.counterpartyCaspLei,
    originator: {
      originatorPersons: [
        {
          naturalOrLegalPersonName: (transfer.originator && transfer.originator.name) || '',
          lei: (transfer.originator && transfer.originator.lei) || null,
          nationalIdentification: (transfer.originator && transfer.originator.nationalId) || null,
          geographicAddress: (transfer.originator && transfer.originator.address) || null,
          dateOfBirth: (transfer.originator && transfer.originator.dateOfBirth) || null,
        },
      ],
      accountNumber: [(transfer.originator && transfer.originator.dltAddress) || ''],
    },
    beneficiary: {
      beneficiaryPersons: [
        {
          naturalOrLegalPersonName: (transfer.beneficiary && transfer.beneficiary.name) || '',
        },
      ],
      accountNumber: [(transfer.beneficiary && transfer.beneficiary.dltAddress) || ''],
    },
    selfHostedOwnershipProof: {
      required: transfer.evaluation.requiresSelfHostedProof,
      verified: transfer.evaluation.selfHostedProofVerified,
      method: transfer.selfHostedOwnershipProofMethod || null,
    },
    decision: transfer.evaluation.decision,
    certificate: transfer.certificate,
  };
}

function buildEsmaWhitepaperPackage(wp) {
  return {
    schema: 'ESMA-MiCA-Whitepaper-iXBRL-JSON-1.0',
    regulation: 'EU 2023/1114',
    whitepaperId: wp.id,
    category: wp.category,
    title: wp.title,
    tokenSymbol: wp.tokenSymbol,
    iso24165Dti: wp.dti,
    issuerLei: wp.issuerLei,
    retailWithdrawalRight14d: wp.retailWithdrawalRight14d,
    sustainabilityDisclosure: wp.sustainabilityDisclosure,
    sections: wp.sections,
    completenessPct: wp.validation.completenessPct,
    esmaConformant: wp.validation.esmaConformant,
    status: wp.status,
    certificate: wp.certificate,
  };
}

function buildNcaSupervisoryDossierHtml(state, casp) {
  const gate = evaluateCaspMicaGate(state, casp.id);
  const reserves = state.reserves.filter((r) => r.caspId === casp.id);
  const whitepapers = state.whitepapers.filter((w) => w.caspId === casp.id);
  const transfers = state.transfers.filter((t) => t.caspId === casp.id);
  const auditVerify = verifyAuditChain(state.auditLog);

  const reserveRows = reserves
    .map(
      (r) =>
        `<tr><td>${escapeHtml(r.tokenSymbol)}</td><td>${escapeHtml(r.dti)}</td><td>${escapeHtml(r.tokenType)}</td><td>${escapeHtml(r.evaluation.backingRatioBps)} bps</td><td>${escapeHtml(r.evaluation.cashRatioBps)} / ${escapeHtml(r.evaluation.requiredCashFloorBps)} bps</td><td>${escapeHtml(r.attestationStatus)}</td></tr>`
    )
    .join('');

  const wpRows = whitepapers
    .map(
      (w) =>
        `<tr><td>${escapeHtml(w.title)}</td><td>${escapeHtml(w.category)}</td><td>${escapeHtml(w.dti)}</td><td>${escapeHtml(w.validation.completenessPct)}%</td><td>${escapeHtml(w.status)}</td></tr>`
    )
    .join('');

  const txRows = transfers
    .map(
      (t) =>
        `<tr><td>${escapeHtml(t.id)}</td><td>${escapeHtml(t.counterpartyType)}</td><td>${escapeHtml(t.amountEurCents)}</td><td>${escapeHtml(t.evaluation.decision)}</td></tr>`
    )
    .join('');

  const blockerItems = gate.blockers.length
    ? gate.blockers.map((b) => `<li>${escapeHtml(b)}</li>`).join('')
    : '<li>None — All MiCA &amp; EU TFR supervisory gates satisfied.</li>';

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>MiCAForge NCA Supervisory Dossier — ${escapeHtml(casp.legalName)}</title>
  <link rel="stylesheet" href="/styles.css">
</head>
<body class="dossier-body">
  <main class="dossier-page">
    <header class="dossier-header">
      <h1>EU MiCA (2023/1114) &amp; TFR (2023/1113) NCA Supervisory Dossier</h1>
      <p>Entity: <strong>${escapeHtml(casp.legalName)}</strong> · LEI: <code>${escapeHtml(casp.lei)}</code> · MS: ${escapeHtml(casp.memberState)} (${escapeHtml(casp.ncaName)})</p>
      <p>Authorization: ${escapeHtml(casp.authorizationNumber)} (${escapeHtml(casp.authorizationStatus)}) · Class: ${escapeHtml(casp.prudential.prudentialClass)} · Gate: <strong>${escapeHtml(gate.decision)}</strong></p>
    </header>
    <section class="card">
      <h2>1. Art. 67 Prudential Own-Funds Summary</h2>
      <p>Required Own Funds: ${escapeHtml(casp.prudential.requiredOwnFundsEurCents)} EUR cents · Available: ${escapeHtml(casp.prudential.availableOwnFundsEurCents)} EUR cents · Shortfall: ${escapeHtml(casp.prudential.shortfallEurCents)} EUR cents · Max Art. 111 Fine: ${escapeHtml(casp.prudential.maxArt111FineEurCents)} EUR cents</p>
    </section>
    <section class="card">
      <h2>2. EMT / ART 1:1 Reserve Segregation Ledger</h2>
      <table>
        <thead><tr><th>Token</th><th>ISO 24165 DTI</th><th>Type</th><th>Backing</th><th>Cash / Floor</th><th>Attestation</th></tr></thead>
        <tbody>${reserveRows || '<tr><td colspan="6">No EMT/ART reserves registered.</td></tr>'}</tbody>
      </table>
    </section>
    <section class="card">
      <h2>3. ESMA Crypto-Asset Whitepapers</h2>
      <table>
        <thead><tr><th>Title</th><th>Category</th><th>DTI</th><th>Completeness</th><th>Status</th></tr></thead>
        <tbody>${wpRows || '<tr><td colspan="5">No whitepapers registered.</td></tr>'}</tbody>
      </table>
    </section>
    <section class="card">
      <h2>4. EU TFR (2023/1113) IVMS-101 Travel Rule Ledger</h2>
      <table>
        <thead><tr><th>Transfer ID</th><th>Counterparty</th><th>Amount (EUR cents)</th><th>Decision</th></tr></thead>
        <tbody>${txRows || '<tr><td colspan="4">No transfers recorded.</td></tr>'}</tbody>
      </table>
    </section>
    <section class="card">
      <h2>5. Gate Blockers &amp; Cryptographic Audit Chain</h2>
      <ul>${blockerItems}</ul>
      <p>Audit Chain Integrity: ${auditVerify.valid ? 'VERIFIED' : 'BROKEN'} (${escapeHtml(auditVerify.count)} entries · Head: <code>${escapeHtml(auditVerify.headHash || '')}</code>)</p>
    </section>
  </main>
</body>
</html>`;
}

function buildPrometheusMetrics(state) {
  const gates = state.casps.map((c) => evaluateCaspMicaGate(state, c.id));
  const passing = gates.filter((g) => g.decision === 'PASS').length;
  const failing = gates.length - passing;
  const compliantReserves = state.reserves.filter((r) => r.evaluation.compliant).length;
  const blockedTfr = state.transfers.filter((t) => !t.evaluation.tfrCompliant).length;
  const activeVaultDocs = (state.vault && state.vault.documents ? state.vault.documents : []).filter(
    (d) => d.status === 'ACTIVE'
  ).length;
  const lines = [
    '# HELP micaforge_casps_total Total registered MiCA CASP entities',
    '# TYPE micaforge_casps_total gauge',
    `micaforge_casps_total ${state.casps.length}`,
    '# HELP micaforge_casps_passing CASP entities passing all MiCA & TFR gates',
    '# TYPE micaforge_casps_passing gauge',
    `micaforge_casps_passing ${passing}`,
    '# HELP micaforge_casps_failing CASP entities failing MiCA & TFR gates',
    '# TYPE micaforge_casps_failing gauge',
    `micaforge_casps_failing ${failing}`,
    '# HELP micaforge_reserves_compliant Compliant 1:1 EMT/ART stablecoin reserves',
    '# TYPE micaforge_reserves_compliant gauge',
    `micaforge_reserves_compliant ${compliantReserves}`,
    '# HELP micaforge_tfr_blocked_transfers EU TFR Travel Rule transfers held or blocked',
    '# TYPE micaforge_tfr_blocked_transfers gauge',
    `micaforge_tfr_blocked_transfers ${blockedTfr}`,
    '# HELP micaforge_supervisory_freeze Global NCA/ESMA supervisory freeze state (1=frozen, 0=active)',
    '# TYPE micaforge_supervisory_freeze gauge',
    `micaforge_supervisory_freeze ${state.governance.supervisoryFreeze ? 1 : 0}`,
    '# HELP micaforge_vault_active_documents Active encrypted 5-year MiCA vault documents',
    '# TYPE micaforge_vault_active_documents gauge',
    `micaforge_vault_active_documents ${activeVaultDocs}`,
    '# HELP micaforge_audit_entries_total Total SHA-256 hash-chained audit entries',
    '# TYPE micaforge_audit_entries_total counter',
    `micaforge_audit_entries_total ${(state.auditLog || []).length}`,
  ];
  return `${lines.join('\n')}\n`;
}

function buildForensicBundle(state) {
  return {
    exportedAt: new Date().toISOString(),
    product: 'MiCAForge',
    regulation: 'EU 2023/1114 (MiCA) & EU 2023/1113 (TFR)',
    auditChainVerification: verifyAuditChain(state.auditLog),
    supervisoryFreeze: state.governance.supervisoryFreeze,
    casps: state.casps.length,
    reserves: state.reserves.length,
    whitepapers: state.whitepapers.length,
    transfers: state.transfers.length,
    waivers: state.waivers.length,
    auditLog: state.auditLog,
  };
}

module.exports = {
  exportCaspsCsv,
  exportReservesCsv,
  exportTransfersCsv,
  exportAuditCsv,
  buildIvms101Payload,
  buildEsmaWhitepaperPackage,
  buildNcaSupervisoryDossierHtml,
  buildPrometheusMetrics,
  buildForensicBundle,
};
