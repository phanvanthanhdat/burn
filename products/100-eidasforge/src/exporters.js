'use strict';

const { canAccessMemberState, csvCell, escapeHtml, verifyAuditChain } = require('./security');
const { evaluateQtspStatus } = require('./eidas-engine');
const { evaluateRpGate, getOverview } = require('./compliance-engine');

const UTF8_BOM = Buffer.from([0xef, 0xbb, 0xbf]);

function toBomCsvBuffer(headers, rows) {
  const lines = [headers.map(csvCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(csvCell).join(','));
  }
  return Buffer.concat([UTF8_BOM, Buffer.from(`${lines.join('\r\n')}\r\n`, 'utf8')]);
}

function exportRpsCsv(state, actor) {
  const rps = (state.relyingParties || []).filter((r) => canAccessMemberState(actor, r.memberState));
  const headers = [
    'RP_ID', 'EUDI_RP_ID', 'Name', 'LEI', 'Member_State', 'Sector',
    'Mandatory_Acceptance', 'Mandatory_Deadline', 'Purpose', 'Requested_Attributes',
    'Unlinkability_Mode', 'Wallet_Fee_Cents', 'Registration_Status', 'Gate_Decision',
  ];
  const rows = rps.map((r) => {
    const gate = evaluateRpGate(state, r.id);
    return [
      r.id, r.eudiRpId, r.name, r.lei, r.memberState, r.sector,
      r.mandatoryAcceptance ? 'YES' : 'NO', r.mandatoryDeadline || 'VOLUNTARY',
      r.purpose, (r.requestedAttributes || []).join(';'),
      r.unlinkabilityMode, r.walletFeeEurCents, r.registrationStatus, gate.decision,
    ];
  });
  return toBomCsvBuffer(headers, rows);
}

function exportVerificationsCsv(state, actor) {
  const verifs = (state.verifications || []).filter((v) => canAccessMemberState(actor, v.memberState));
  const headers = [
    'Verification_ID', 'RP_ID', 'EUDI_RP_ID', 'Member_State', 'Format',
    'Valid', 'LoA', 'Disclosed_Claim_Names', 'Holder_Binding', 'Excessive_Attributes', 'Verified_At',
  ];
  const rows = verifs.map((v) => [
    v.id, v.rpId, v.eudiRpId, v.memberState, v.format,
    v.valid ? 'PASS' : 'FAIL', v.loa, (v.disclosedClaimNames || []).join(';'),
    v.holderBindingVerified ? 'YES' : 'NO', (v.excessiveAttributes || []).join(';'), v.verifiedAt,
  ]);
  return toBomCsvBuffer(headers, rows);
}

function exportQtspsCsv(state, actor) {
  const qtsps = (state.qtsps || []).filter((q) => canAccessMemberState(actor, q.memberState));
  const headers = [
    'QTSP_ID', 'Name', 'LEI', 'Member_State', 'ETSI_Service_Type',
    'Qualified_Status', 'LOTL_Seq', 'CAB_Audit_Expires_At', 'Compliant',
  ];
  const rows = qtsps.map((q) => {
    const ev = evaluateQtspStatus(q);
    return [
      q.id, q.name, q.lei, q.memberState, q.serviceType,
      q.qualifiedStatus, q.lotlSequenceNumber, q.cabAuditExpiresAt, ev.compliant ? 'YES' : 'NO',
    ];
  });
  return toBomCsvBuffer(headers, rows);
}

function exportQesCsv(state, actor) {
  const list = (state.qesValidations || []).filter((q) => canAccessMemberState(actor, q.memberState));
  const headers = [
    'Validation_ID', 'RP_ID', 'QTSP_ID', 'Member_State', 'Document_Name',
    'Format', 'Level', 'ETSI_Status', 'Legal_Equivalence', 'Valid', 'Validated_At',
  ];
  const rows = list.map((q) => [
    q.id, q.rpId || '', q.qtspId, q.memberState, q.documentName,
    q.signatureFormat, q.signatureLevel, q.etsiStatus, q.legalEquivalence,
    q.valid ? 'PASS' : 'FAIL', q.validatedAt,
  ]);
  return toBomCsvBuffer(headers, rows);
}

function exportAuditCsv(state, actor) {
  const entries = (state.auditLog || []).filter((e) => canAccessMemberState(actor, e.memberStateScope));
  const headers = ['Seq', 'Timestamp', 'Action', 'Actor_ID', 'Actor_Role', 'Member_State_Scope', 'Prev_Hash', 'Hash'];
  const rows = entries.map((e) => [
    e.seq, e.timestamp, e.action, e.actorId, e.actorRole, e.memberStateScope, e.prevHash, e.hash,
  ]);
  return toBomCsvBuffer(headers, rows);
}

function buildArt5bRpRegistryPackage(state, actor) {
  const rps = (state.relyingParties || []).filter((r) => canAccessMemberState(actor, r.memberState));
  return {
    schema: 'urn:eu:eidas2:art5b:rp-registry:2024-1183:v1',
    generatedAt: new Date().toISOString(),
    memberStateScope: actor.memberStateScope || 'ALL',
    totalRelyingParties: rps.length,
    relyingParties: rps.map((r) => ({
      eudiRpId: r.eudiRpId,
      name: r.name,
      lei: r.lei,
      memberState: r.memberState,
      sector: r.sector,
      mandatoryAcceptance: r.mandatoryAcceptance,
      mandatoryDeadline: r.mandatoryDeadline,
      statutoryBasis: r.statutoryBasis,
      purpose: r.purpose,
      requestedAttributes: r.requestedAttributes,
      unlinkabilityMode: r.unlinkabilityMode,
      walletFeeEurCents: r.walletFeeEurCents,
      registrationStatus: r.registrationStatus,
      gateDecision: evaluateRpGate(state, r.id).decision,
      edrp1Certificate: r.certification ? r.certification.certificate : null,
    })),
  };
}

function buildEtsiLotlSnapshot(state, actor) {
  const qtsps = (state.qtsps || []).filter((q) => canAccessMemberState(actor, q.memberState));
  return {
    schema: 'urn:etsi:ts-119-612:eu-lotl-snapshot:v2',
    generatedAt: new Date().toISOString(),
    memberStateScope: actor.memberStateScope || 'ALL',
    totalTrustServices: qtsps.length,
    trustServiceProviders: qtsps.map((q) => ({
      id: q.id,
      tspName: q.name,
      lei: q.lei,
      schemeTerritory: q.memberState,
      serviceTypeIdentifier: `http://uri.etsi.org/TrstSvc/Svctype/${q.serviceType}`,
      serviceStatus: q.qualifiedStatus,
      lotlSequenceNumber: q.lotlSequenceNumber,
      supervisoryBody: q.supervisoryBody,
      cabName: q.cabName,
      cabAuditExpiresAt: q.cabAuditExpiresAt,
      art20Compliant: evaluateQtspStatus(q).compliant,
      edqt1Certificate: q.certification ? q.certification.certificate : null,
    })),
  };
}

function buildSupervisoryDossierHtml(state, actor) {
  const overview = getOverview(state, actor);
  const rps = (state.relyingParties || []).filter((r) => canAccessMemberState(actor, r.memberState));
  const qtsps = (state.qtsps || []).filter((q) => canAccessMemberState(actor, q.memberState));
  const chain = verifyAuditChain(state.auditLog || []);

  const rpRows = rps
    .map((r) => {
      const gate = evaluateRpGate(state, r.id);
      return `<tr>
        <td>${escapeHtml(r.eudiRpId)}</td>
        <td>${escapeHtml(r.name)}</td>
        <td>${escapeHtml(r.memberState)}</td>
        <td>${escapeHtml(r.sector)}</td>
        <td>${escapeHtml(r.purpose)}</td>
        <td>${escapeHtml((r.requestedAttributes || []).join(', '))}</td>
        <td>${escapeHtml(gate.decision)}</td>
      </tr>`;
    })
    .join('\n');

  const qtspRows = qtsps
    .map((q) => {
      const ev = evaluateQtspStatus(q);
      return `<tr>
        <td>${escapeHtml(q.name)}</td>
        <td>${escapeHtml(q.memberState)}</td>
        <td>${escapeHtml(q.serviceType)}</td>
        <td>${escapeHtml(q.qualifiedStatus)}</td>
        <td>${escapeHtml(q.cabAuditExpiresAt)}</td>
        <td>${ev.compliant ? 'COMPLIANT' : escapeHtml(ev.issues.join(', '))}</td>
      </tr>`;
    })
    .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>eIDASForge — EU eIDAS 2.0 (EU 2024/1183) Supervisory Dossier</title>
  <link rel="stylesheet" href="/styles.css">
</head>
<body class="print-dossier">
  <main class="dossier-sheet">
    <h1>EU eIDAS 2.0 (Regulation EU 2024/1183) Supervisory Compliance Dossier</h1>
    <p>Generated: ${escapeHtml(new Date().toISOString())} | Scope: ${escapeHtml(actor.memberStateScope || 'ALL')} | Audit Chain: ${chain.valid ? 'VERIFIED' : 'BROKEN'} (${escapeHtml(chain.count)} entries)</p>
    <section>
      <h2>Executive Posture Summary</h2>
      <p>Relying Parties Passing Gate: ${escapeHtml(overview.passingRps)} / ${escapeHtml(overview.totalRps)} (${escapeHtml(overview.postureScorePct)}%) | Compliant EU LOTL QTSPs: ${escapeHtml(overview.compliantQtsps)} / ${escapeHtml(overview.totalQtsps)} | Valid EUDI Wallet Verifications: ${escapeHtml(overview.validVerifications)} / ${escapeHtml(overview.totalVerifications)} | Valid QES/QSeal Reports: ${escapeHtml(overview.validQesValidations)} / ${escapeHtml(overview.totalQesValidations)}</p>
    </section>
    <section>
      <h2>Art. 5b Registered Relying Parties</h2>
      <table>
        <thead><tr><th>EUDI RP ID</th><th>Name</th><th>MS</th><th>Sector</th><th>Purpose</th><th>Attributes</th><th>Gate</th></tr></thead>
        <tbody>${rpRows}</tbody>
      </table>
    </section>
    <section>
      <h2>EU LOTL Qualified Trust Service Providers (QTSPs)</h2>
      <table>
        <thead><tr><th>QTSP</th><th>MS</th><th>Service Type</th><th>Status</th><th>CAB Audit Expiry</th><th>Art. 20 Verdict</th></tr></thead>
        <tbody>${qtspRows}</tbody>
      </table>
    </section>
  </main>
</body>
</html>`;
}

function buildPrometheusMetrics(state) {
  const rps = state.relyingParties || [];
  const gates = rps.map((r) => evaluateRpGate(state, r.id));
  const passing = gates.filter((g) => g.decision === 'PASS').length;
  const qtsps = state.qtsps || [];
  const compliantQtsps = qtsps.filter((q) => evaluateQtspStatus(q).compliant).length;
  const verifs = state.verifications || [];
  const validVerifs = verifs.filter((v) => v.valid).length;
  const qes = state.qesValidations || [];
  const validQes = qes.filter((q) => q.valid).length;
  const openIncidents = (state.incidents || []).filter((i) => i.status === 'OPEN').length;
  const frozen = state.governance && state.governance.supervisoryFreeze ? 1 : 0;

  return [
    '# HELP eidasforge_relying_parties_total Total Art. 5b registered Relying Parties',
    '# TYPE eidasforge_relying_parties_total gauge',
    `eidasforge_relying_parties_total ${rps.length}`,
    '# HELP eidasforge_relying_parties_passing_total Relying Parties passing the eIDAS 2.0 compliance gate',
    '# TYPE eidasforge_relying_parties_passing_total gauge',
    `eidasforge_relying_parties_passing_total ${passing}`,
    '# HELP eidasforge_qtsps_compliant_total Compliant EU LOTL QTSPs with active Art. 20 CAB audit',
    '# TYPE eidasforge_qtsps_compliant_total gauge',
    `eidasforge_qtsps_compliant_total ${compliantQtsps}`,
    '# HELP eidasforge_wallet_verifications_total Total SD-JWT VC and ISO 18013-5 mdoc verifications',
    '# TYPE eidasforge_wallet_verifications_total counter',
    `eidasforge_wallet_verifications_total ${verifs.length}`,
    '# HELP eidasforge_wallet_verifications_valid_total Valid EUDI Wallet selective-disclosure verifications',
    '# TYPE eidasforge_wallet_verifications_valid_total counter',
    `eidasforge_wallet_verifications_valid_total ${validVerifs}`,
    '# HELP eidasforge_qes_validations_valid_total Valid ETSI QES/QSeal/QTimestamp validations',
    '# TYPE eidasforge_qes_validations_valid_total counter',
    `eidasforge_qes_validations_valid_total ${validQes}`,
    '# HELP eidasforge_open_incidents_total Open Art. 19a/5c security incidents',
    '# TYPE eidasforge_open_incidents_total gauge',
    `eidasforge_open_incidents_total ${openIncidents}`,
    '# HELP eidasforge_supervisory_freeze_active Whether an eIDAS supervisory freeze is active (1=yes, 0=no)',
    '# TYPE eidasforge_supervisory_freeze_active gauge',
    `eidasforge_supervisory_freeze_active ${frozen}`,
    '',
  ].join('\n');
}

function buildForensicBundle(state, actor) {
  const chain = verifyAuditChain(state.auditLog || []);
  return {
    bundleType: 'EIDASFORGE_FORENSIC_VERIFICATION_BUNDLE',
    generatedAt: new Date().toISOString(),
    memberStateScope: actor.memberStateScope || 'ALL',
    auditChainVerification: chain,
    overview: getOverview(state, actor),
    rpRegistry: buildArt5bRpRegistryPackage(state, actor),
    lotlSnapshot: buildEtsiLotlSnapshot(state, actor),
  };
}

module.exports = {
  exportRpsCsv,
  exportVerificationsCsv,
  exportQtspsCsv,
  exportQesCsv,
  exportAuditCsv,
  buildArt5bRpRegistryPackage,
  buildEtsiLotlSnapshot,
  buildSupervisoryDossierHtml,
  buildPrometheusMetrics,
  buildForensicBundle,
};
