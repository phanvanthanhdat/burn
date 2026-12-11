'use strict';

const { canAccessMemberState, csvCell, escapeHtml } = require('./security');
const { computeConcentrationAndSubcontracting } = require('./dora-engine');

const UTF8_BOM = Buffer.from([0xef, 0xbb, 0xbf]);

function exportRoiContractsCsv(state, actor) {
  const entityMap = new Map((state.entities || []).map((e) => [e.id, e]));
  const providerMap = new Map((state.providers || []).map((p) => [p.id, p]));
  const rows = (state.contracts || []).filter((c) => {
    const ent = entityMap.get(c.entityId);
    return ent && canAccessMemberState(actor, ent.memberState);
  });

  const headers = [
    'ContractRef',
    'EntityName',
    'EntityLEI',
    'MemberState',
    'ProviderName',
    'ProviderLEI',
    'CTPP',
    'ServiceType',
    'SupportsCIF',
    'AnnualSpendEUR',
    'Art30_2_Pass',
    'Art30_3_Pass',
    'SubcontractorsCount',
    'Status',
  ];

  const lines = [headers.map(csvCell).join(',')];
  for (const c of rows) {
    const ent = entityMap.get(c.entityId) || {};
    const prov = providerMap.get(c.providerId) || {};
    const eur = (Number(BigInt(c.annualSpendCents || '0')) / 100).toFixed(2);
    lines.push(
      [
        c.contractRef,
        ent.name || c.entityId,
        ent.lei || '',
        ent.memberState || '',
        prov.name || c.providerId,
        prov.lei || '',
        prov.isCtppDesignated ? 'YES' : 'NO',
        c.ictServiceType,
        c.supportsCif ? 'YES' : 'NO',
        eur,
        c.lintResult && c.lintResult.art30_2Passed ? 'PASS' : 'FAIL',
        c.lintResult && c.lintResult.art30_3Passed ? 'PASS' : 'FAIL',
        (c.subcontractors || []).length,
        c.status,
      ]
        .map(csvCell)
        .join(',')
    );
  }
  return Buffer.concat([UTF8_BOM, Buffer.from(`${lines.join('\r\n')}\r\n`, 'utf8')]);
}

function exportIncidentsCsv(state, actor) {
  const entityMap = new Map((state.entities || []).map((e) => [e.id, e]));
  const rows = (state.incidents || []).filter((inc) => {
    const ent = entityMap.get(inc.entityId);
    return ent && canAccessMemberState(actor, ent.memberState);
  });

  const headers = [
    'IncidentId',
    'Title',
    'EntityName',
    'MemberState',
    'Classification',
    'TriggerBasis',
    'TriggeredCriteria',
    'EstimatedLossEUR',
    'InitialDueAt',
    'InitialSubmittedAt',
    'IntermediateDueAt',
    'FinalDueAt',
    'Status',
    'CertificateKid',
  ];

  const lines = [headers.map(csvCell).join(',')];
  for (const inc of rows) {
    const ent = entityMap.get(inc.entityId) || {};
    const eur = (Number(BigInt(inc.estimatedLossCents || '0')) / 100).toFixed(2);
    lines.push(
      [
        inc.id,
        inc.title,
        ent.name || inc.entityId,
        ent.memberState || '',
        inc.classification,
        inc.triggerBasis,
        (inc.triggeredCriteria || []).join('|'),
        eur,
        inc.deadlines ? inc.deadlines.initialDueAt : '',
        inc.stages && inc.stages.initial ? inc.stages.initial.submittedAt : '',
        inc.deadlines ? inc.deadlines.intermediateDueAt : '',
        inc.deadlines ? inc.deadlines.finalDueAt : '',
        inc.status,
        inc.certificate ? inc.certificate.kid : '',
      ]
        .map(csvCell)
        .join(',')
    );
  }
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

function exportRoiXml(filing) {
  const pkg = filing.roiPackage || {};
  const b01 = pkg.B_01_02_entities || [];
  const b02 = pkg.B_02_01_contracts || [];
  const b05 = pkg.B_05_01_providers || [];
  const b05_2 = pkg.B_05_02_supplyChain || [];
  const b06 = pkg.B_06_01_functions || [];

  const xml = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    `<EsaDoraRegisterOfInformation xmlns="urn:eu:esa:dora:roi:its:2024" filingId="${xmlEscape(filing.id)}" reportingPeriod="${xmlEscape(filing.reportingPeriod)}" status="${xmlEscape(filing.status)}">`,
    `  <B_01_01_MaintainingEntity lei="${xmlEscape(filing.maintainingEntityLei)}" memberState="${xmlEscape(filing.memberState)}" generatedAt="${xmlEscape(filing.updatedAt || filing.createdAt)}" />`,
    '  <B_01_02_Entities>',
    ...b01.map(
      (e) =>
        `    <Entity id="${xmlEscape(e.id)}" lei="${xmlEscape(e.lei)}" name="${xmlEscape(e.name)}" type="${xmlEscape(e.entityType)}" esa="${xmlEscape(e.esa)}" memberState="${xmlEscape(e.memberState)}" />`
    ),
    '  </B_01_02_Entities>',
    '  <B_02_01_ContractualArrangements>',
    ...b02.map(
      (c) =>
        `    <Arrangement ref="${xmlEscape(c.contractRef)}" entityLei="${xmlEscape(c.entityLei)}" providerLei="${xmlEscape(c.providerLei)}" serviceType="${xmlEscape(c.ictServiceType)}" supportsCif="${c.supportsCif ? 'true' : 'false'}" annualSpendCents="${xmlEscape(c.annualSpendCents)}" art30Compliant="${c.art30Compliant ? 'true' : 'false'}" />`
    ),
    '  </B_02_01_ContractualArrangements>',
    '  <B_05_01_IctProviders>',
    ...b05.map(
      (p) =>
        `    <Provider lei="${xmlEscape(p.lei)}" name="${xmlEscape(p.name)}" country="${xmlEscape(p.hqCountry)}" ctpp="${p.isCtppDesignated ? 'true' : 'false'}" substitutability="${xmlEscape(p.substitutability)}" />`
    ),
    '  </B_05_01_IctProviders>',
    '  <B_05_02_SubcontractingChain>',
    ...b05_2.map(
      (s) =>
        `    <Subcontractor contractRef="${xmlEscape(s.contractRef)}" rank="${xmlEscape(s.rank)}" lei="${xmlEscape(s.lei)}" name="${xmlEscape(s.name)}" country="${xmlEscape(s.country)}" />`
    ),
    '  </B_05_02_SubcontractingChain>',
    '  <B_06_01_Functions>',
    ...b06.map(
      (f) =>
        `    <Function id="${xmlEscape(f.id)}" entityLei="${xmlEscape(f.entityLei)}" name="${xmlEscape(f.name)}" criticality="${xmlEscape(f.criticality)}" rtoMinutes="${xmlEscape(f.rtoMinutes)}" rpoMinutes="${xmlEscape(f.rpoMinutes)}" />`
    ),
    '  </B_06_01_Functions>',
    `  <AttestationCertificate prefix="${xmlEscape(filing.certificate ? filing.certificate.prefix : 'UNSEALED')}" kid="${xmlEscape(filing.certificate ? filing.certificate.kid : '')}" />`,
    '</EsaDoraRegisterOfInformation>',
  ];
  return xml.join('\n');
}

function exportAuditPackHtml(state, actor) {
  const entities = (state.entities || []).filter((e) => canAccessMemberState(actor, e.memberState));
  const entityIds = new Set(entities.map((e) => e.id));
  const contracts = (state.contracts || []).filter((c) => entityIds.has(c.entityId));
  const incidents = (state.incidents || []).filter((i) => entityIds.has(i.entityId));
  const tlpts = (state.tlptExercises || []).filter((t) => entityIds.has(t.entityId));
  const concentration = computeConcentrationAndSubcontracting(contracts, state.providers || []);

  const entityRows = entities
    .map(
      (e) =>
        `<tr><td>${escapeHtml(e.name)}</td><td>${escapeHtml(e.lei)}</td><td>${escapeHtml(e.entityType)}</td><td>${escapeHtml(e.esa)}</td><td>${escapeHtml(e.memberState)}</td></tr>`
    )
    .join('');

  const incidentRows = incidents
    .map(
      (i) =>
        `<tr><td>${escapeHtml(i.title)}</td><td>${escapeHtml(i.classification)}</td><td>${escapeHtml(i.triggerBasis)}</td><td>EUR ${(Number(BigInt(i.estimatedLossCents || '0')) / 100).toFixed(2)}</td><td>${escapeHtml(i.status)}</td></tr>`
    )
    .join('');

  const tlptRows = tlpts
    .map(
      (t) =>
        `<tr><td>${escapeHtml(t.exerciseRef)}</td><td>${escapeHtml(t.testerName)} (${escapeHtml(t.testerLei)})</td><td>${escapeHtml(t.status)}</td><td>${escapeHtml(t.nextDueAt || '')}</td></tr>`
    )
    .join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>DORAForge — EU 2022/2554 Operational Resilience &amp; NCA Dossier</title>
  <link rel="stylesheet" href="/styles.css" />
</head>
<body class="print-pack">
  <main class="pack-sheet">
    <header class="pack-header">
      <h1>EU DORA (Regulation 2022/2554) Supervisory Examination Dossier</h1>
      <p>Scope: ${escapeHtml(actor.memberStateScope || 'ALL')} | Role: ${escapeHtml(actor.role)} | Generated: ${escapeHtml(new Date().toISOString())}</p>
    </header>
    <section class="pack-section">
      <h2>1. ICT Concentration &amp; Subcontracting Summary</h2>
      <p>CIF Contracts: ${concentration.cifContractCount} | HHI: ${concentration.hhiBps} bps (${escapeHtml(concentration.concentrationBand)}) | Max Single Provider: ${(concentration.maxSingleProviderShareBps / 100).toFixed(2)}%</p>
    </section>
    <section class="pack-section">
      <h2>2. Financial Entities in Scope (ESA RoI B_01.02)</h2>
      <table>
        <thead><tr><th>Entity</th><th>ISO 17442 LEI</th><th>Type</th><th>ESA</th><th>MS</th></tr></thead>
        <tbody>${entityRows || '<tr><td colspan="5">No entities in scope</td></tr>'}</tbody>
      </table>
    </section>
    <section class="pack-section">
      <h2>3. Art. 19 Major ICT Incidents Ledger</h2>
      <table>
        <thead><tr><th>Incident</th><th>Classification</th><th>RTS Basis</th><th>Estimated Loss</th><th>Status</th></tr></thead>
        <tbody>${incidentRows || '<tr><td colspan="5">No incidents recorded</td></tr>'}</tbody>
      </table>
    </section>
    <section class="pack-section">
      <h2>4. Art. 26 TIBER-EU TLPT Exercises</h2>
      <table>
        <thead><tr><th>Ref</th><th>Independent Tester</th><th>Status</th><th>Next 3-Yr Due</th></tr></thead>
        <tbody>${tlptRows || '<tr><td colspan="4">No TLPT exercises recorded</td></tr>'}</tbody>
      </table>
    </section>
  </main>
</body>
</html>`;
}

module.exports = {
  exportRoiContractsCsv,
  exportIncidentsCsv,
  exportRoiXml,
  exportAuditPackHtml,
};
