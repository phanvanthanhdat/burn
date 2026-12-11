'use strict';

const { csvCell, escapeHtml, canAccessMemberState, verifyAuditChain, getJwks } = require('./security');
const { evaluateCsirtSla, scoreSupplierRisk, evaluateBoardGovernance } = require('./nis2-engine');
const { evaluateEntityNis2Gate } = require('./compliance-engine');

const UTF8_BOM = Buffer.from([0xef, 0xbb, 0xbf]);

function toBomCsvBuffer(headers, rows) {
  const lines = [
    headers.map(csvCell).join(','),
    ...rows.map((r) => r.map(csvCell).join(',')),
  ];
  return Buffer.concat([UTF8_BOM, Buffer.from(`${lines.join('\r\n')}\r\n`, 'utf8')]);
}

function xmlEscape(val) {
  return String(val === null || val === undefined ? '' : val)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function exportEntitiesCsv(state, actor) {
  const entities = (state.entities || []).filter((e) => canAccessMemberState(actor, e.memberState));
  const headers = [
    'EntityId',
    'Name',
    'LEI',
    'MemberState',
    'MainEstablishmentMs',
    'Sector',
    'Annex',
    'Subsector',
    'SizeTier',
    'Classification',
    'SupervisionRegime',
    'Art27Filed',
    'MaxFineEurCents',
    'GateDecision',
  ];
  const rows = entities.map((e) => {
    const gate = evaluateEntityNis2Gate(state, e.id);
    return [
      e.id,
      e.name,
      e.lei,
      e.memberState,
      e.mainEstablishmentMs,
      e.sector,
      e.annex,
      e.subsector,
      e.sizeTier,
      e.classification,
      e.supervisionRegime,
      e.art27RegistryFiled ? 'YES' : 'NO',
      (e.fineExposure && e.fineExposure.maxFineEurCents) || '0',
      gate.decision,
    ];
  });
  return toBomCsvBuffer(headers, rows);
}

function exportIncidentsCsv(state, actor) {
  const incidents = (state.incidents || []).filter((i) => canAccessMemberState(actor, i.memberState));
  const headers = [
    'IncidentId',
    'EntityId',
    'MemberState',
    'CSIRT',
    'Title',
    'Vector',
    'Significant',
    'Status',
    'Stage',
    'AwareAt',
    'EarlyWarningAt',
    'NotificationAt',
    'FinalReportAt',
    'SlaBreached',
  ];
  const rows = incidents.map((i) => {
    const sla = evaluateCsirtSla(i);
    return [
      i.id,
      i.entityId,
      i.memberState,
      i.csirtTarget,
      i.title,
      i.vector,
      i.significant ? 'YES' : 'NO',
      i.status,
      i.stage,
      i.awareAt,
      i.earlyWarningAt || '',
      i.incidentNotificationAt || '',
      i.finalReportAt || '',
      sla.slaBreached ? 'BREACHED' : 'COMPLIANT',
    ];
  });
  return toBomCsvBuffer(headers, rows);
}

function exportSuppliersCsv(state, actor) {
  const suppliers = (state.suppliers || []).filter((s) => canAccessMemberState(actor, s.memberState));
  const headers = [
    'SupplierId',
    'EntityId',
    'MemberState',
    'Name',
    'Category',
    'Criticality',
    'SecuritySla',
    'Notify24h',
    'ISO27001_SOC2',
    'Art22RiskFlag',
    'ReviewStatus',
    'RiskScore',
    'RiskTier',
  ];
  const rows = suppliers.map((s) => {
    const risk = scoreSupplierRisk(s);
    return [
      s.id,
      s.entityId,
      s.memberState,
      s.name,
      s.serviceCategory,
      s.criticality,
      s.hasSecuritySlaClause ? 'YES' : 'NO',
      s.hasIncidentNotify24hClause ? 'YES' : 'NO',
      s.iso27001OrSoc2Verified ? 'YES' : 'NO',
      s.art22CoordinatedRiskFlag ? 'YES' : 'NO',
      s.reviewStatus,
      risk.riskScore,
      risk.riskTier,
    ];
  });
  return toBomCsvBuffer(headers, rows);
}

function exportBoardCsv(state, actor) {
  const directors = (state.boardMembers || []).filter((d) => canAccessMemberState(actor, d.memberState));
  const evaluated = evaluateBoardGovernance(directors, null).evaluatedMembers;
  const headers = [
    'DirectorId',
    'EntityId',
    'MemberState',
    'FullName',
    'Title',
    'CourseRef',
    'LastCompletedAt',
    'ExpiresAt',
    'TrainingStatus',
    'LiabilityAck',
  ];
  const rows = evaluated.map((d) => [
    d.id,
    d.entityId,
    d.memberState,
    d.fullName,
    d.title,
    d.trainingCourseRef || '',
    d.lastTrainingCompletedAt || '',
    d.trainingExpiresAt || '',
    d.trainingStatus,
    d.liabilityAcknowledged ? 'YES' : 'NO',
  ]);
  return toBomCsvBuffer(headers, rows);
}

function exportAuditCsv(state, actor) {
  const logs = (state.auditLog || []).filter((l) => canAccessMemberState(actor, l.memberStateScope));
  const headers = ['Seq', 'Timestamp', 'Action', 'ActorId', 'ActorRole', 'Scope', 'Hash'];
  const rows = logs.map((l) => [l.seq, l.timestamp, l.action, l.actorId, l.actorRole, l.memberStateScope, l.hash]);
  return toBomCsvBuffer(headers, rows);
}

// EU NIS2 Art. 23 CSIRT / ENISA CyCLONe Structured XML Compiler
function buildCsirtIncidentXml(state, incident) {
  const entity = (state.entities || []).find((e) => e.id === incident.entityId) || {};
  const sla = evaluateCsirtSla(incident);
  const iocXml = (incident.iocs || [])
    .map((ioc) => `      <Indicator>${xmlEscape(ioc)}</Indicator>`)
    .join('\n');
  const criteriaXml = ((incident.significance && incident.significance.triggeredCriteria) || [])
    .map((c) => `      <Criterion>${xmlEscape(c)}</Criterion>`)
    .join('\n');

  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<NIS2CsirtIncidentReport xmlns="urn:eu:nis2:2022:2555:art23:csirt:v1">',
    `  <ReportId>${xmlEscape(incident.id)}</ReportId>`,
    `  <GeneratedAt>${xmlEscape(new Date().toISOString())}</GeneratedAt>`,
    `  <TargetCSIRT>${xmlEscape(incident.csirtTarget)}</TargetCSIRT>`,
    '  <ReportingEntity>',
    `    <EntityId>${xmlEscape(entity.id || incident.entityId)}</EntityId>`,
    `    <LegalName>${xmlEscape(entity.name || '')}</LegalName>`,
    `    <LEI>${xmlEscape(entity.lei || '')}</LEI>`,
    `    <MemberState>${xmlEscape(incident.memberState)}</MemberState>`,
    `    <Classification>${xmlEscape(entity.classification || '')}</Classification>`,
    `    <Sector>${xmlEscape(entity.sector || '')}</Sector>`,
    '  </ReportingEntity>',
    '  <IncidentDetails>',
    `    <Title>${xmlEscape(incident.title)}</Title>`,
    `    <AttackVector>${xmlEscape(incident.vector)}</AttackVector>`,
    `    <Significant>${incident.significant ? 'true' : 'false'}</Significant>`,
    `    <Stage>${xmlEscape(incident.stage)}</Stage>`,
    `    <Status>${xmlEscape(incident.status)}</Status>`,
    `    <AwareAt>${xmlEscape(incident.awareAt)}</AwareAt>`,
    `    <FinancialLossEurCents>${xmlEscape((incident.significance && incident.significance.financialLossEurCents) || '0')}</FinancialLossEurCents>`,
    `    <ServiceDowntimeMinutes>${xmlEscape((incident.significance && incident.significance.serviceDowntimeMinutes) || 0)}</ServiceDowntimeMinutes>`,
    `    <AffectedUsers>${xmlEscape((incident.significance && incident.significance.affectedUsers) || 0)}</AffectedUsers>`,
    `    <MaliciousSuspected>${incident.significance && incident.significance.maliciousSuspected ? 'true' : 'false'}</MaliciousSuspected>`,
    `    <CrossBorderImpact>${incident.significance && incident.significance.crossBorderImpact ? 'true' : 'false'}</CrossBorderImpact>`,
    '    <TriggeredCriteria>',
    criteriaXml || '      <Criterion>NONE</Criterion>',
    '    </TriggeredCriteria>',
    '    <IndicatorsOfCompromise>',
    iocXml || '      <Indicator>NONE</Indicator>',
    '    </IndicatorsOfCompromise>',
    '  </IncidentDetails>',
    '  <StatutoryTimelineArt23>',
    `    <EarlyWarningDue24h>${xmlEscape(sla.earlyWarningDueAt)}</EarlyWarningDue24h>`,
    `    <EarlyWarningSubmittedAt>${xmlEscape(incident.earlyWarningAt || '')}</EarlyWarningSubmittedAt>`,
    `    <IncidentNotificationDue>${xmlEscape(sla.incidentNotificationDueAt)}</IncidentNotificationDue>`,
    `    <IncidentNotificationSubmittedAt>${xmlEscape(incident.incidentNotificationAt || '')}</IncidentNotificationSubmittedAt>`,
    `    <FinalReportDue30d>${xmlEscape(sla.finalReportDueAt)}</FinalReportDue30d>`,
    `    <FinalReportSubmittedAt>${xmlEscape(incident.finalReportAt || '')}</FinalReportSubmittedAt>`,
    `    <RecipientAdvisoryAt>${xmlEscape(incident.recipientAdvisoryAt || '')}</RecipientAdvisoryAt>`,
    `    <SlaBreached>${sla.slaBreached ? 'true' : 'false'}</SlaBreached>`,
    '  </StatutoryTimelineArt23>',
    `  <Ed25519Certificate>${xmlEscape(incident.certificate || 'PENDING_DUAL_CONTROL_CLOSURE')}</Ed25519Certificate>`,
    '</NIS2CsirtIncidentReport>',
  ].join('\n');
}

// XSS-Safe Printable A4 NCA Supervisory Compliance Dossier HTML
function buildNcaSupervisoryDossierHtml(state, entityId) {
  const entity = (state.entities || []).find((e) => e.id === entityId);
  if (!entity) return null;
  const gate = evaluateEntityNis2Gate(state, entity.id);
  const assessments = (state.assessments || []).filter((a) => a.entityId === entity.id);
  const latestAsm = assessments[assessments.length - 1] || null;
  const directors = (state.boardMembers || []).filter((d) => d.entityId === entity.id);
  const boardEval = evaluateBoardGovernance(directors, null);
  const resolutions = (state.boardResolutions || []).filter((r) => r.entityId === entity.id);
  const incidents = (state.incidents || []).filter((i) => i.entityId === entity.id);
  const suppliers = (state.suppliers || []).filter((s) => s.entityId === entity.id);

  const controlsRows = latestAsm
    ? latestAsm.controls
        .map(
          (c) =>
            `<tr><td>${escapeHtml(c.article)}</td><td>${escapeHtml(c.title)}</td><td>${escapeHtml(c.status)}</td><td>${escapeHtml(c.evidenceRef || '—')}</td></tr>`
        )
        .join('')
    : '<tr><td colspan="4">No Art. 21 assessment recorded</td></tr>';

  const directorRows = boardEval.evaluatedMembers
    .map(
      (d) =>
        `<tr><td>${escapeHtml(d.fullName)}</td><td>${escapeHtml(d.title)}</td><td>${escapeHtml(d.trainingStatus)}</td><td>${escapeHtml(d.lastTrainingCompletedAt || 'Never')}</td></tr>`
    )
    .join('') || '<tr><td colspan="4">No management body members registered</td></tr>';

  const incidentRows = incidents
    .map(
      (i) =>
        `<tr><td>${escapeHtml(i.id)}</td><td>${escapeHtml(i.title)}</td><td>${escapeHtml(i.stage)}</td><td>${escapeHtml(i.status)}</td></tr>`
    )
    .join('') || '<tr><td colspan="4">No Art. 23 significant incidents</td></tr>';

  const supplierRows = suppliers
    .map((s) => {
      const r = scoreSupplierRisk(s);
      return `<tr><td>${escapeHtml(s.name)}</td><td>${escapeHtml(s.criticality)}</td><td>${escapeHtml(s.reviewStatus)}</td><td>${escapeHtml(r.riskTier)} (${r.riskScore})</td></tr>`;
    })
    .join('') || '<tr><td colspan="4">No direct ICT suppliers registered</td></tr>';

  const fineEur = (BigInt((entity.fineExposure && entity.fineExposure.maxFineEurCents) || '0') / 100n).toString();

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>EU NIS2 NCA Supervisory Dossier — ${escapeHtml(entity.name)}</title>
</head>
<body>
<main>
  <h1>EU NIS2 Directive (EU 2022/2555) — National Competent Authority Dossier</h1>
  <p><strong>Entity:</strong> ${escapeHtml(entity.name)} | <strong>LEI:</strong> ${escapeHtml(entity.lei)} | <strong>Member State:</strong> ${escapeHtml(entity.memberState)}</p>
  <p><strong>Classification:</strong> ${escapeHtml(entity.classification)} (${escapeHtml(entity.annex)} — ${escapeHtml(entity.sector)}) | <strong>Supervision:</strong> ${escapeHtml(entity.supervisionRegime)}</p>
  <p><strong>CSIRT / NCA:</strong> ${escapeHtml(entity.csirtAuthority)} / ${escapeHtml(entity.csirtName)} | <strong>Art. 27 Registry:</strong> ${escapeHtml(entity.art27RegistryRef || 'UNFILED')}</p>
  <p><strong>Art. 34 Max Fine Exposure:</strong> EUR ${escapeHtml(fineEur)} | <strong>NIS2 Gate Decision:</strong> ${escapeHtml(gate.decision)}</p>
  <p><strong>Active Blockers:</strong> ${escapeHtml(gate.blockers.join(', ') || 'None')}</p>
  <h2>1. Art. 21(2) Ten Cybersecurity Risk-Management Measures</h2>
  <table><thead><tr><th>Article</th><th>Measure</th><th>Status</th><th>Evidence</th></tr></thead><tbody>${controlsRows}</tbody></table>
  <h2>2. Art. 20 Governance &amp; Management Body Training Ledger</h2>
  <p>Resolutions Certified: ${resolutions.filter((r) => r.status === 'CERTIFIED').length} / ${resolutions.length}</p>
  <table><thead><tr><th>Director</th><th>Title</th><th>Training Status</th><th>Completed At</th></tr></thead><tbody>${directorRows}</tbody></table>
  <h2>3. Art. 23 CSIRT Significant Incidents (24h / 72h / 30d)</h2>
  <table><thead><tr><th>ID</th><th>Title</th><th>Stage</th><th>Status</th></tr></thead><tbody>${incidentRows}</tbody></table>
  <h2>4. Art. 21(2)(d) Direct ICT Supply-Chain Ledger</h2>
  <table><thead><tr><th>Supplier</th><th>Criticality</th><th>Review</th><th>Risk</th></tr></thead><tbody>${supplierRows}</tbody></table>
</main>
</body>
</html>`;
}

function buildPrometheusMetrics(state) {
  const entities = state.entities || [];
  const gates = entities.map((e) => evaluateEntityNis2Gate(state, e.id));
  const passCount = gates.filter((g) => g.decision === 'PASS').length;
  const blockedCount = gates.filter((g) => g.decision === 'BLOCKED').length;
  const openIncidents = (state.incidents || []).filter((i) => i.status !== 'CERTIFIED_CLOSED').length;
  const vaultActive = ((state.vault && state.vault.documents) || []).filter((d) => d.status === 'ACTIVE').length;
  const auditCount = (state.auditLog || []).length;

  return [
    '# HELP nis2forge_entities_total Total registered EU NIS2 entities',
    '# TYPE nis2forge_entities_total gauge',
    `nis2forge_entities_total ${entities.length}`,
    '# HELP nis2forge_entities_compliant Entities passing NIS2 Supervisory Gate',
    '# TYPE nis2forge_entities_compliant gauge',
    `nis2forge_entities_compliant ${passCount}`,
    '# HELP nis2forge_entities_blocked Entities blocked by NIS2 Supervisory Gate',
    '# TYPE nis2forge_entities_blocked gauge',
    `nis2forge_entities_blocked ${blockedCount}`,
    '# HELP nis2forge_incidents_open Open Art. 23 CSIRT incidents',
    '# TYPE nis2forge_incidents_open gauge',
    `nis2forge_incidents_open ${openIncidents}`,
    '# HELP nis2forge_vault_documents_active Active AES-256-GCM supervisory evidence files',
    '# TYPE nis2forge_vault_documents_active gauge',
    `nis2forge_vault_documents_active ${vaultActive}`,
    '# HELP nis2forge_audit_entries_total Total SHA-256 hash-chained audit entries',
    '# TYPE nis2forge_audit_entries_total counter',
    `nis2forge_audit_entries_total ${auditCount}`,
    '',
  ].join('\n');
}

function buildForensicBundle(state, actor) {
  const entities = (state.entities || []).filter((e) => canAccessMemberState(actor, e.memberState));
  const entityIds = new Set(entities.map((e) => e.id));
  return {
    product: 'NIS2Forge',
    directive: 'Directive (EU) 2022/2555 (EU NIS2)',
    generatedAt: new Date().toISOString(),
    scope: actor.memberStateScope || 'ALL',
    auditChainVerification: verifyAuditChain(state.auditLog || []),
    jwks: getJwks(state),
    entities,
    assessments: (state.assessments || []).filter((a) => entityIds.has(a.entityId)),
    boardMembers: (state.boardMembers || []).filter((d) => entityIds.has(d.entityId)),
    boardResolutions: (state.boardResolutions || []).filter((r) => entityIds.has(r.entityId)),
    incidents: (state.incidents || []).filter((i) => entityIds.has(i.entityId)),
    suppliers: (state.suppliers || []).filter((s) => entityIds.has(s.entityId)),
    waivers: (state.waivers || []).filter((w) => entityIds.has(w.entityId)),
    journalEntries: (state.journalEntries || []).filter((j) => entityIds.has(j.entityId)),
  };
}

module.exports = {
  exportEntitiesCsv,
  exportIncidentsCsv,
  exportSuppliersCsv,
  exportBoardCsv,
  exportAuditCsv,
  buildCsirtIncidentXml,
  buildNcaSupervisoryDossierHtml,
  buildPrometheusMetrics,
  buildForensicBundle,
};
