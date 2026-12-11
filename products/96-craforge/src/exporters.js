'use strict';

const { csvCell, escapeHtml, canAccessMemberState } = require('./security');
const { evaluateEnisaSla } = require('./cra-engine');
const { evaluateCraGate } = require('./compliance-engine');

const UTF8_BOM = '\uFEFF';

function xmlEscape(val) {
  return String(val === null || val === undefined ? '' : val)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function exportProductsCsv(state, actor) {
  const headers = [
    'ProductID',
    'Name',
    'Model',
    'Manufacturer',
    'EORI',
    'MemberState',
    'RiskClass',
    'ConformityPath',
    'SupportMonths',
    'SupportEndDate',
    'SupportStatus',
    'Tier1FineCapEurCents',
    'GateDecision',
  ];
  const rows = [headers.map(csvCell).join(',')];
  for (const p of state.products || []) {
    if (!canAccessMemberState(actor, p.memberState)) continue;
    const gate = evaluateCraGate(state, p.id);
    rows.push(
      [
        p.id,
        p.name,
        p.modelNumber,
        p.manufacturerName,
        p.eori,
        p.memberState,
        p.classification.riskClass,
        p.classification.conformityPath,
        p.support.supportPeriodMonths,
        p.support.supportEndDate,
        p.support.status,
        p.fineExposure.tier1AnnexIAndArt14CapCents,
        gate.decision,
      ]
        .map(csvCell)
        .join(',')
    );
  }
  return UTF8_BOM + rows.join('\r\n') + '\r\n';
}

function exportEnisaReportsCsv(state, actor) {
  const headers = [
    'ReportID',
    'SRPReference',
    'ProductID',
    'MemberState',
    'DesignatedCSIRT',
    'ReportType',
    'CVE',
    'CVSS',
    'Title',
    'Status',
    'AwareAt',
    'EarlyWarning24hDue',
    'EarlyWarningSubmitted',
    'Notification72hDue',
    'NotificationSubmitted',
    'FinalReportDue',
    'FinalReportSubmitted',
    'SLABreached',
  ];
  const rows = [headers.map(csvCell).join(',')];
  for (const r of state.enisaReports || []) {
    if (!canAccessMemberState(actor, r.memberState)) continue;
    const sla = evaluateEnisaSla(r);
    rows.push(
      [
        r.id,
        r.srpReference,
        r.productId,
        r.memberState,
        r.designatedCsirt,
        r.reportType,
        r.cveId || '',
        r.cvssScore,
        r.title,
        r.status,
        sla.awareAt,
        sla.earlyWarningDueAt,
        sla.earlyWarningSubmittedAt || '',
        sla.notificationDueAt,
        sla.notificationSubmittedAt || '',
        sla.finalReportDueAt || '',
        sla.finalReportSubmittedAt || '',
        sla.slaBreached ? 'YES' : 'NO',
      ]
        .map(csvCell)
        .join(',')
    );
  }
  return UTF8_BOM + rows.join('\r\n') + '\r\n';
}

function exportSbomComponentsCsv(state, actor) {
  const headers = [
    'ReleaseID',
    'ProductID',
    'MemberState',
    'Version',
    'SBOMFormat',
    'ComponentName',
    'ComponentVersion',
    'PURL',
    'License',
    'SHA256',
    'UnpatchedKEVs',
  ];
  const rows = [headers.map(csvCell).join(',')];
  for (const rel of state.releases || []) {
    if (!canAccessMemberState(actor, rel.memberState)) continue;
    for (const c of (rel.sbom && rel.sbom.components) || []) {
      const kevs = (c.vulnerabilities || []).filter((v) => v.activelyExploited && !v.patched).length;
      rows.push(
        [
          rel.id,
          rel.productId,
          rel.memberState,
          rel.version,
          rel.sbom.format,
          c.name,
          c.version,
          c.purl,
          c.license,
          c.sha256,
          kevs,
        ]
          .map(csvCell)
          .join(',')
      );
    }
  }
  return UTF8_BOM + rows.join('\r\n') + '\r\n';
}

function exportAuditCsv(state, actor) {
  const headers = ['Seq', 'Timestamp', 'Action', 'ActorID', 'ActorRole', 'MemberStateScope', 'Hash', 'PrevHash'];
  const rows = [headers.map(csvCell).join(',')];
  for (const entry of state.auditLog || []) {
    const ms = (entry.details && entry.details.memberState) || entry.memberStateScope;
    if (!canAccessMemberState(actor, ms)) continue;
    rows.push(
      [
        entry.seq,
        entry.timestamp,
        entry.action,
        entry.actorId,
        entry.actorRole,
        entry.memberStateScope,
        entry.hash,
        entry.prevHash,
      ]
        .map(csvCell)
        .join(',')
    );
  }
  return UTF8_BOM + rows.join('\r\n') + '\r\n';
}

function exportEnisaSrpXml(state, reportId, actor) {
  const report = (state.enisaReports || []).find((r) => r.id === reportId);
  if (!report) {
    const err = new Error(`ENISA report ${reportId} not found`);
    err.status = 404;
    err.code = 'ENISA_REPORT_NOT_FOUND';
    throw err;
  }
  if (!canAccessMemberState(actor, report.memberState)) {
    const err = new Error('Cross-Member-State ENISA XML export denied');
    err.status = 403;
    err.code = 'MEMBER_STATE_SCOPE_VIOLATION';
    throw err;
  }
  const product = (state.products || []).find((p) => p.id === report.productId);
  const sla = evaluateEnisaSla(report);
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<EnisaCraSrpSubmission xmlns="urn:eu:enisa:cra:srp:2024:2847" version="1.0">',
    `  <SrpReference>${xmlEscape(report.srpReference)}</SrpReference>`,
    `  <RegulationArticle>${report.reportType === 'ACTIVELY_EXPLOITED_VULNERABILITY' ? 'Art. 14(1)-(2)' : 'Art. 14(3)-(4)'}</RegulationArticle>`,
    `  <ReportType>${xmlEscape(report.reportType)}</ReportType>`,
    `  <MemberState>${xmlEscape(report.memberState)}</MemberState>`,
    `  <DesignatedCoordinatorCSIRT>${xmlEscape(report.designatedCsirt)}</DesignatedCoordinatorCSIRT>`,
    '  <ProductWithDigitalElements>',
    `    <ProductId>${xmlEscape(report.productId)}</ProductId>`,
    `    <Name>${xmlEscape(product ? product.name : '')}</Name>`,
    `    <Manufacturer>${xmlEscape(product ? product.manufacturerName : '')}</Manufacturer>`,
    `    <EORI>${xmlEscape(product ? product.eori : '')}</EORI>`,
    `    <RiskClass>${xmlEscape(product ? product.classification.riskClass : '')}</RiskClass>`,
    `    <AffectedVersions>${xmlEscape((report.affectedVersions || []).join(', '))}</AffectedVersions>`,
    '  </ProductWithDigitalElements>',
    '  <VulnerabilityOrIncident>',
    `    <Title>${xmlEscape(report.title)}</Title>`,
    `    <CVE>${xmlEscape(report.cveId || 'N/A')}</CVE>`,
    `    <CVSS>${xmlEscape(report.cvssScore)}</CVSS>`,
    `    <Status>${xmlEscape(report.status)}</Status>`,
    '  </VulnerabilityOrIncident>',
    '  <StatutoryClocks>',
    `    <AwareAt>${xmlEscape(sla.awareAt)}</AwareAt>`,
    `    <EarlyWarning24hDue>${xmlEscape(sla.earlyWarningDueAt)}</EarlyWarning24hDue>`,
    `    <EarlyWarningSubmitted>${xmlEscape(sla.earlyWarningSubmittedAt || '')}</EarlyWarningSubmitted>`,
    `    <Notification72hDue>${xmlEscape(sla.notificationDueAt)}</Notification72hDue>`,
    `    <NotificationSubmitted>${xmlEscape(sla.notificationSubmittedAt || '')}</NotificationSubmitted>`,
    `    <FinalReportDue>${xmlEscape(sla.finalReportDueAt || '')}</FinalReportDue>`,
    `    <FinalReportSubmitted>${xmlEscape(sla.finalReportSubmittedAt || '')}</FinalReportSubmitted>`,
    `    <UserAdvisorySent>${xmlEscape(sla.userAdvisorySentAt || '')}</UserAdvisorySent>`,
    `    <SlaBreached>${sla.slaBreached ? 'true' : 'false'}</SlaBreached>`,
    '  </StatutoryClocks>',
    `  <Ed25519Certificate>${xmlEscape(report.certificate || 'PENDING')}</Ed25519Certificate>`,
    '</EnisaCraSrpSubmission>',
  ].join('\n');
}

function exportCycloneDxJson(state, releaseId, actor) {
  const rel = (state.releases || []).find((r) => r.id === releaseId);
  if (!rel) {
    const err = new Error(`Release ${releaseId} not found`);
    err.status = 404;
    err.code = 'RELEASE_NOT_FOUND';
    throw err;
  }
  if (!canAccessMemberState(actor, rel.memberState)) {
    const err = new Error('Cross-Member-State SBOM export denied');
    err.status = 403;
    err.code = 'MEMBER_STATE_SCOPE_VIOLATION';
    throw err;
  }
  const product = (state.products || []).find((p) => p.id === rel.productId);
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber: `urn:uuid:${rel.id}`,
    version: 1,
    metadata: {
      timestamp: rel.createdAt,
      component: {
        type: 'device',
        name: product ? product.name : rel.productId,
        version: rel.version,
        cpe: product ? product.cpe23 : undefined,
        supplier: { name: product ? product.manufacturerName : 'Manufacturer' },
      },
      properties: [
        { name: 'eu:cra:euDocNumber', value: rel.euDocNumber },
        { name: 'eu:cra:riskClass', value: product ? product.classification.riskClass : 'DEFAULT' },
        { name: 'eu:cra:supportEndDate', value: product ? product.support.supportEndDate : '' },
      ],
    },
    components: (rel.sbom.components || []).map((c) => ({
      type: 'library',
      name: c.name,
      version: c.version,
      purl: c.purl,
      licenses: [{ license: { id: c.license } }],
      hashes: [{ alg: 'SHA-256', content: c.sha256 }],
    })),
    vulnerabilities: (rel.sbom.components || []).flatMap((c) =>
      (c.vulnerabilities || []).map((v) => ({
        id: v.cve,
        ratings: [{ score: v.cvss, method: 'CVSSv31' }],
        analysis: { state: v.patched ? 'resolved' : 'exploitable' },
        affects: [{ ref: c.purl }],
      }))
    ),
  };
}

function exportEuDocPackHtml(state, productId, actor) {
  const product = (state.products || []).find((p) => p.id === productId);
  if (!product) {
    const err = new Error(`Product ${productId} not found`);
    err.status = 404;
    err.code = 'PRODUCT_NOT_FOUND';
    throw err;
  }
  if (!canAccessMemberState(actor, product.memberState)) {
    const err = new Error('Cross-Member-State EU DoC dossier export denied');
    err.status = 403;
    err.code = 'MEMBER_STATE_SCOPE_VIOLATION';
    throw err;
  }

  const gate = evaluateCraGate(state, product.id);
  const releases = (state.releases || []).filter((r) => r.productId === product.id);
  const reports = (state.enisaReports || []).filter((r) => r.productId === product.id);
  const assessments = (state.assessments || []).filter((a) => a.productId === product.id);

  const relRows = releases
    .map(
      (r) =>
        `<tr><td>${escapeHtml(r.version)}</td><td>${escapeHtml(r.euDocNumber)}</td><td>${escapeHtml(r.docStatus)}</td><td>${escapeHtml(r.sbom.format)} (${r.sbom.componentCount} comps)</td><td>${r.sbom.unpatchedKevCount}</td></tr>`
    )
    .join('');

  const repRows = reports
    .map((r) => {
      const sla = evaluateEnisaSla(r);
      return `<tr><td>${escapeHtml(r.srpReference)}</td><td>${escapeHtml(r.cveId || 'N/A')}</td><td>${escapeHtml(r.title)}</td><td>${escapeHtml(r.status)}</td><td>${sla.slaBreached ? 'BREACHED' : 'ON_TIME'}</td></tr>`;
    })
    .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>EU CRA Annex V Declaration of Conformity &amp; Technical Dossier — ${escapeHtml(product.name)}</title>
  <link rel="stylesheet" href="/styles.css">
</head>
<body class="print-dossier">
  <h1>EU Declaration of Conformity (Annex V) &amp; CRA Technical Posture Pack</h1>
  <p><strong>Regulation:</strong> Regulation (EU) 2024/2847 (EU Cyber Resilience Act) | <strong>Generated:</strong> ${escapeHtml(new Date().toISOString())}</p>
  <h2>1. Product with Digital Elements (PDE) &amp; Economic Operator</h2>
  <table>
    <tr><th>Product Name</th><td>${escapeHtml(product.name)} (${escapeHtml(product.modelNumber)})</td></tr>
    <tr><th>Manufacturer / Operator</th><td>${escapeHtml(product.manufacturerName)} (${escapeHtml(product.operatorRole)})</td></tr>
    <tr><th>EU EORI / Member State</th><td>${escapeHtml(product.eori)} — ${escapeHtml(product.memberState)} (${escapeHtml(product.classification.authority.msa)})</td></tr>
    <tr><th>Annex III / IV Risk Class</th><td>${escapeHtml(product.classification.riskClass)} — ${escapeHtml(product.classification.conformityPath)}</td></tr>
    <tr><th>Art. 13(8) Support Period</th><td>${escapeHtml(product.support.supportPeriodMonths)} months (until ${escapeHtml(product.support.supportEndDate)}) — ${escapeHtml(product.support.status)}</td></tr>
    <tr><th>CRA Gate Decision</th><td><strong>${escapeHtml(gate.decision)}</strong> (${gate.blockers.length} blockers)</td></tr>
  </table>
  <h2>2. Annex I Essential Requirements Assessments (${assessments.length})</h2>
  <p>${assessments.length > 0 ? `Latest Assessment ${escapeHtml(assessments[assessments.length - 1].id)}: ${assessments[assessments.length - 1].passedCount}/${assessments[assessments.length - 1].totalControls} controls — ${escapeHtml(assessments[assessments.length - 1].status)}` : 'No Annex I assessment recorded yet.'}</p>
  <h2>3. Releases, SBOM &amp; EU DoC Seals</h2>
  <table>
    <thead><tr><th>Version</th><th>EU DoC Ref</th><th>Status</th><th>SBOM</th><th>Unpatched KEVs</th></tr></thead>
    <tbody>${relRows || '<tr><td colspan="5">No releases registered</td></tr>'}</tbody>
  </table>
  <h2>4. Art. 14 ENISA SRP Actively-Exploited Vulnerability &amp; Incident Reports</h2>
  <table>
    <thead><tr><th>SRP Ref</th><th>CVE</th><th>Title</th><th>Status</th><th>SLA</th></tr></thead>
    <tbody>${repRows || '<tr><td colspan="5">No Art. 14 reports filed</td></tr>'}</tbody>
  </table>
</body>
</html>`;
}

module.exports = {
  exportProductsCsv,
  exportEnisaReportsCsv,
  exportSbomComponentsCsv,
  exportAuditCsv,
  exportEnisaSrpXml,
  exportCycloneDxJson,
  exportEuDocPackHtml,
};
