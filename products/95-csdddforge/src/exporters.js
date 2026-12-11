'use strict';

const { canAccessMemberState, csvCell, escapeHtml } = require('./security');
const { evaluateCsdddGate } = require('./duediligence-engine');

const UTF8_BOM = Buffer.from([0xef, 0xbb, 0xbf]);

function toBomCsvBuffer(headers, rows) {
  const lines = [headers.map(csvCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(csvCell).join(','));
  }
  return Buffer.concat([UTF8_BOM, Buffer.from(`${lines.join('\r\n')}\r\n`, 'utf8')]);
}

function exportSuppliersCsv(state, actor) {
  const rows = (state.suppliers || [])
    .filter((s) => canAccessMemberState(actor, s.memberState))
    .map((s) => [
      s.id,
      s.entityId,
      s.memberState,
      s.supplierRef,
      s.name,
      s.lei || '',
      s.countryCode,
      s.tier,
      s.isSme ? 'YES' : 'NO',
      s.smeAuditCostBorneByBuyer ? 'BUYER_BORNE' : 'SHIFTED_NON_COMPLIANT',
      s.annualSpendEurCents,
      s.status,
      s.contractLint.compliant ? 'COMPLIANT' : 'NON_COMPLIANT',
    ]);
  return toBomCsvBuffer(
    [
      'SupplierID',
      'EntityID',
      'MemberState',
      'SupplierRef',
      'SupplierName',
      'LEI',
      'Country',
      'Tier',
      'IsSME',
      'SmeAuditCostRule',
      'AnnualSpendEurCents',
      'Status',
      'Art10ContractCompliance',
    ],
    rows
  );
}

function exportImpactsCsv(state, actor) {
  const rows = (state.impacts || [])
    .filter((im) => canAccessMemberState(actor, im.memberState))
    .map((im) => [
      im.id,
      im.entityId,
      im.memberState,
      im.supplierId || '',
      im.reportingYear,
      im.rightCode,
      im.annexPart,
      im.isActual ? 'ACTUAL' : 'POTENTIAL',
      im.zeroTolerance ? 'YES' : 'NO',
      im.severityBps,
      im.likelihoodBps,
      im.priorityScoreBps,
      im.priorityTier,
      im.status,
      im.cap.status,
      im.remediationProvisionEurCents,
      im.summary,
    ]);
  return toBomCsvBuffer(
    [
      'ImpactID',
      'EntityID',
      'MemberState',
      'SupplierID',
      'ReportingYear',
      'RightCode',
      'AnnexPart',
      'ActualOrPotential',
      'ZeroTolerance',
      'SeverityBps',
      'LikelihoodBps',
      'PriorityScoreBps',
      'PriorityTier',
      'Status',
      'CapStatus',
      'RemediationProvisionEurCents',
      'Summary',
    ],
    rows
  );
}

function exportGrievancesCsv(state, actor) {
  const rows = (state.grievances || [])
    .filter((g) => canAccessMemberState(actor, g.memberState))
    .map((g) => [
      g.id,
      g.entityId,
      g.memberState,
      g.supplierId || '',
      g.stakeholderType,
      g.rightCode,
      g.anonymous ? 'ANONYMOUS' : 'NAMED',
      g.retaliationReported ? 'RETALIATION_ALERT' : 'NONE',
      g.status,
      g.submittedAt,
      g.ackDeadlineAt,
      g.followUpDeadlineAt,
      g.description,
    ]);
  return toBomCsvBuffer(
    [
      'GrievanceID',
      'EntityID',
      'MemberState',
      'SupplierID',
      'StakeholderType',
      'RightCode',
      'Anonymity',
      'RetaliationFlag',
      'Status',
      'SubmittedAt',
      'AckDeadlineAt',
      'FollowUpDeadlineAt',
      'Description',
    ],
    rows
  );
}

function escapeXml(value) {
  return String(value === null || value === undefined ? '' : value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function exportStatementXml(state, statementId, actor) {
  const st = (state.statements || []).find((s) => s.id === statementId);
  if (!st) {
    const err = new Error(`Statement ${statementId} not found`);
    err.status = 404;
    err.code = 'STATEMENT_NOT_FOUND';
    throw err;
  }
  if (!canAccessMemberState(actor, st.memberState)) {
    const err = new Error('Member-State scope cannot export this statement');
    err.status = 403;
    err.code = 'MEMBER_STATE_FORBIDDEN';
    throw err;
  }
  const entity = (state.entities || []).find((e) => e.id === st.entityId);
  const suppliers = (state.suppliers || []).filter((s) => s.entityId === st.entityId);
  const impacts = (state.impacts || []).filter(
    (im) => im.entityId === st.entityId && Number(im.reportingYear) === Number(st.reportingYear)
  );
  const climatePlan = (state.climatePlans || []).find((p) => p.id === st.summary.climatePlanId);

  const supplierXml = suppliers
    .map(
      (s) =>
        `    <BusinessPartner id="${escapeXml(s.id)}" ref="${escapeXml(s.supplierRef)}" tier="${escapeXml(s.tier)}" sme="${s.isSme}" country="${escapeXml(s.countryCode)}" status="${escapeXml(s.status)}"><Name>${escapeXml(s.name)}</Name><Art10Compliant>${s.contractLint.compliant}</Art10Compliant></BusinessPartner>`
    )
    .join('\n');

  const impactXml = impacts
    .map(
      (im) =>
        `    <AdverseImpact id="${escapeXml(im.id)}" rightCode="${escapeXml(im.rightCode)}" tier="${escapeXml(im.priorityTier)}" scoreBps="${im.priorityScoreBps}" status="${escapeXml(im.status)}"><Summary>${escapeXml(im.summary)}</Summary><CapStatus>${escapeXml(im.cap.status)}</CapStatus></AdverseImpact>`
    )
    .join('\n');

  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    `<CSDDDAnnualStatement xmlns="urn:eu:csddd:2024:1760:art16:lksg10" statementId="${escapeXml(st.id)}" reportingYear="${st.reportingYear}" status="${escapeXml(st.status)}">`,
    `  <ReportingEntity id="${escapeXml(entity.id)}" lei="${escapeXml(entity.lei)}" memberState="${escapeXml(entity.memberState)}">`,
    `    <LegalName>${escapeXml(entity.name)}</LegalName>`,
    `    <CsdddWave>${escapeXml(entity.scope.csdddWave)}</CsdddWave>`,
    `    <LksgInScope>${entity.scope.lksgInScope}</LksgInScope>`,
    `    <Art27MaxPenaltyEurCents>${escapeXml(entity.scope.art27MaxPenaltyEurCents)}</Art27MaxPenaltyEurCents>`,
    '  </ReportingEntity>',
    `  <ValueChainPartners count="${suppliers.length}">`,
    supplierXml,
    '  </ValueChainPartners>',
    `  <PrioritizedAdverseImpacts count="${impacts.length}">`,
    impactXml,
    '  </PrioritizedAdverseImpacts>',
    `  <Art22ClimateTransitionPlan certified="${Boolean(climatePlan)}" planId="${escapeXml(climatePlan ? climatePlan.id : '')}" target2030Bps="${climatePlan ? climatePlan.evaluation.targetsBps['2030'] : 0}" target2050Bps="${climatePlan ? climatePlan.evaluation.targetsBps['2050'] : 0}" />`,
    `  <GeneralLedgerReserves balanced="${st.glJournal.balanced}" totalDebitEurCents="${escapeXml(st.glJournal.totalDebitCents)}" totalCreditEurCents="${escapeXml(st.glJournal.totalCreditCents)}" />`,
    `  <Ed25519Seal>${escapeXml(st.certificate || '')}</Ed25519Seal>`,
    '</CSDDDAnnualStatement>',
  ].join('\n');
}

function exportSupervisoryDossierHtml(state, actor) {
  const entities = (state.entities || []).filter((e) => canAccessMemberState(actor, e.memberState));
  const entityIds = new Set(entities.map((e) => e.id));
  const suppliers = (state.suppliers || []).filter((s) => entityIds.has(s.entityId));
  const impacts = (state.impacts || []).filter((im) => entityIds.has(im.entityId));
  const grievances = (state.grievances || []).filter((g) => entityIds.has(g.entityId));
  const plans = (state.climatePlans || []).filter((p) => entityIds.has(p.entityId));

  const entityRows = entities
    .map((e) => {
      const gate = evaluateCsdddGate(state, e.id);
      return `<tr><td>${escapeHtml(e.name)}</td><td>${escapeHtml(e.lei)}</td><td>${escapeHtml(e.memberState)}</td><td>${escapeHtml(e.scope.csdddWave)}</td><td>${e.scope.lksgInScope ? 'YES' : 'NO'}</td><td>${escapeHtml(gate.decision)}</td></tr>`;
    })
    .join('');

  const impactRows = impacts
    .map(
      (im) =>
        `<tr><td>${escapeHtml(im.id)}</td><td>${escapeHtml(im.memberState)}</td><td>${escapeHtml(im.rightCode)}</td><td>${escapeHtml(im.priorityTier)} (${im.priorityScoreBps} bps)</td><td>${escapeHtml(im.status)}</td><td>${escapeHtml(im.summary)}</td></tr>`
    )
    .join('');

  const planRows = plans
    .map(
      (p) =>
        `<tr><td>${escapeHtml(p.id)}</td><td>${escapeHtml(p.title)}</td><td>${p.evaluation.targetsBps['2030']} bps</td><td>${p.evaluation.targetsBps['2050']} bps</td><td>${p.evaluation.parisAligned15C ? 'ALIGNED' : 'NON_ALIGNED'}</td><td>${escapeHtml(p.status)}</td></tr>`
    )
    .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>CSDDDForge — EU CSDDD (2024/1760) &amp; LkSG Supervisory Dossier</title>
<link rel="stylesheet" href="/styles.css">
</head>
<body class="print-dossier">
  <h1>EU CSDDD (2024/1760) &amp; German LkSG Supervisory Examination Dossier</h1>
  <p>Generated: ${escapeHtml(new Date().toISOString())} | Scope: ${escapeHtml(actor.memberStateScope || 'ALL')} | Entities: ${entities.length} | Suppliers: ${suppliers.length} | Grievances: ${grievances.length}</p>
  <h2>1. In-Scope Undertakings &amp; Compliance Gate</h2>
  <table><thead><tr><th>Entity</th><th>LEI</th><th>MS</th><th>CSDDD Wave</th><th>LkSG</th><th>Gate</th></tr></thead><tbody>${entityRows}</tbody></table>
  <h2>2. Prioritized Adverse Impacts &amp; CAP Register</h2>
  <table><thead><tr><th>ID</th><th>MS</th><th>Right</th><th>Priority</th><th>Status</th><th>Summary</th></tr></thead><tbody>${impactRows}</tbody></table>
  <h2>3. Art. 22 Paris 1.5°C Climate Transition Plans</h2>
  <table><thead><tr><th>ID</th><th>Plan</th><th>2030 Target</th><th>2050 Target</th><th>1.5°C Alignment</th><th>Status</th></tr></thead><tbody>${planRows}</tbody></table>
</body>
</html>`;
}

module.exports = {
  exportSuppliersCsv,
  exportImpactsCsv,
  exportGrievancesCsv,
  exportStatementXml,
  exportSupervisoryDossierHtml,
};
