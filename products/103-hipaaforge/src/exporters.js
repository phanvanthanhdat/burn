'use strict';

const { csvCell, escapeHtml, canAccessEntityScope, verifyAuditChain } = require('./security');
const { evaluateHipaaGate } = require('./compliance-engine');
const { evaluateEntityControls } = require('./hipaa-engine');

const UTF8_BOM = '\uFEFF';

function exportRisksCsv(state, actor, entityId = null) {
  const rows = [
    [
      'RISK_ID',
      'ENTITY_ID',
      'ENTITY_SCOPE',
      'CONTROL_ID',
      'ASSET_NAME',
      'TITLE',
      'LIKELIHOOD',
      'IMPACT',
      'RISK_SCORE',
      'SEVERITY',
      'SLA_DAYS',
      'STATUTORY_DUE_DATE',
      'REMEDIATION_BUDGET_CENTS',
      'STATUS',
    ],
  ];
  const risks = (state.risks || []).filter((r) => {
    if (!canAccessEntityScope(actor, r.entityScope)) return false;
    if (entityId && r.entityId !== entityId) return false;
    return true;
  });
  for (const r of risks) {
    rows.push([
      r.id,
      r.entityId,
      r.entityScope,
      r.controlId,
      r.assetName,
      r.title,
      r.likelihood,
      r.impact,
      r.riskScore,
      r.severity,
      r.slaDays,
      r.statutoryDueDate,
      r.remediationBudgetCents || '0',
      r.status,
    ]);
  }
  return UTF8_BOM + rows.map((r) => r.map(csvCell).join(',')).join('\r\n') + '\r\n';
}

function exportBaasCsv(state, actor, entityId = null) {
  const rows = [
    [
      'BAA_ID',
      'ENTITY_ID',
      'ENTITY_SCOPE',
      'COUNTERPARTY_NAME',
      'COUNTERPARTY_EIN',
      'ROLE',
      'BREACH_NOTICE_HOURS',
      'CLAUSES_COMPLIANT',
      'EXPIRES_AT',
      'STATUS',
    ],
  ];
  const baas = (state.baas || []).filter((b) => {
    if (!canAccessEntityScope(actor, b.entityScope)) return false;
    if (entityId && b.entityId !== entityId) return false;
    return true;
  });
  for (const b of baas) {
    rows.push([
      b.id,
      b.entityId,
      b.entityScope,
      b.counterpartyName,
      b.counterpartyEin,
      b.relationshipRole,
      b.breachNoticeHours,
      b.clausesCompliant ? 'YES' : 'NO',
      b.expiresAt,
      b.status,
    ]);
  }
  return UTF8_BOM + rows.map((r) => r.map(csvCell).join(',')).join('\r\n') + '\r\n';
}

function exportBreachesCsv(state, actor, entityId = null) {
  const rows = [
    [
      'BREACH_ID',
      'ENTITY_ID',
      'ENTITY_SCOPE',
      'INCIDENT_TITLE',
      'INDIVIDUALS_AFFECTED',
      'DETERMINATION',
      'LOPROCO_SCORE',
      'MAJOR_500_PLUS',
      'HHS_OCR_DEADLINE',
      'EST_MAX_CMP_CENTS',
      'STATUS',
    ],
  ];
  const breaches = (state.breaches || []).filter((b) => {
    if (!canAccessEntityScope(actor, b.entityScope)) return false;
    if (entityId && b.entityId !== entityId) return false;
    return true;
  });
  for (const b of breaches) {
    rows.push([
      b.id,
      b.entityId,
      b.entityScope,
      b.incidentTitle,
      b.individualsAffected,
      b.determination,
      b.compromiseProbabilityScore,
      b.isMajorBreach500Plus ? 'YES' : 'NO',
      b.hhsOcrNoticeDeadline,
      b.estimatedMaxPenaltyCents || '0',
      b.status,
    ]);
  }
  return UTF8_BOM + rows.map((r) => r.map(csvCell).join(',')).join('\r\n') + '\r\n';
}

function exportAuditCsv(state, actor) {
  const rows = [['SEQ', 'TIMESTAMP', 'ACTION', 'ACTOR_ID', 'ACTOR_ROLE', 'ENTITY_SCOPE', 'HASH']];
  const logs = (state.auditLog || []).filter((e) => canAccessEntityScope(actor, e.entityScope));
  for (const e of logs) {
    rows.push([e.seq, e.timestamp, e.action, e.actorId, e.actorRole, e.entityScope, e.hash]);
  }
  return UTF8_BOM + rows.map((r) => r.map(csvCell).join(',')).join('\r\n') + '\r\n';
}

function exportOcrDossierHtml(state, actor, entityId = null) {
  const entities = (state.entities || []).filter((e) => {
    if (!canAccessEntityScope(actor, e.entityScope)) return false;
    if (entityId && e.id !== entityId) return false;
    return true;
  });
  const auditCheck = verifyAuditChain(state.auditLog || []);

  const sections = entities
    .map((ent) => {
      const gate = evaluateHipaaGate(state, ent.id, actor);
      const ctrl = evaluateEntityControls(ent, (state.controlStates || {})[ent.id] || {});
      const risks = (state.risks || []).filter((r) => r.entityId === ent.id);
      const baas = (state.baas || []).filter((b) => b.entityId === ent.id);
      const breaches = (state.breaches || []).filter((b) => b.entityId === ent.id);

      const riskRows = risks.length
        ? risks
            .map(
              (r) =>
                `<tr><td>${escapeHtml(r.id)}</td><td>${escapeHtml(r.controlId)}</td><td>${escapeHtml(r.assetName)}</td><td>${escapeHtml(r.title)}</td><td>${escapeHtml(r.severity)} (${escapeHtml(r.riskScore)}/25)</td><td>${escapeHtml(r.status)}</td></tr>`
            )
            .join('')
        : '<tr><td colspan="6">No SRA risk findings recorded.</td></tr>';

      const baaRows = baas.length
        ? baas
            .map(
              (b) =>
                `<tr><td>${escapeHtml(b.counterpartyName)}</td><td>${escapeHtml(b.counterpartyEin)}</td><td>${escapeHtml(b.relationshipRole)}</td><td>${escapeHtml(b.breachNoticeHours)}h</td><td>${b.clausesCompliant ? 'COMPLIANT' : 'GAP'}</td><td>${escapeHtml(b.status)}</td></tr>`
            )
            .join('')
        : '<tr><td colspan="6">No Business Associate Agreements recorded.</td></tr>';

      const breachRows = breaches.length
        ? breaches
            .map(
              (b) =>
                `<tr><td>${escapeHtml(b.id)}</td><td>${escapeHtml(b.incidentTitle)}</td><td>${escapeHtml(b.individualsAffected)}</td><td>${escapeHtml(b.determination)}</td><td>${b.isMajorBreach500Plus ? 'YES (>=500)' : 'NO'}</td><td>${escapeHtml(b.status)}</td></tr>`
            )
            .join('')
        : '<tr><td colspan="6">No HITECH breach incidents recorded.</td></tr>';

      return `<section class="ent">
  <h2>${escapeHtml(ent.name)} (${escapeHtml(ent.entityType)}) — Scope: ${escapeHtml(ent.entityScope)}</h2>
  <p><strong>EIN:</strong> ${escapeHtml(ent.ein)} | <strong>NPI:</strong> ${escapeHtml(ent.npi || 'N/A')} | <strong>Security Officer:</strong> ${escapeHtml(ent.securityOfficer)} | <strong>Privacy Officer:</strong> ${escapeHtml(ent.privacyOfficer)}</p>
  <p><strong>HIPAA Gate:</strong> ${escapeHtml(gate.decision)} | <strong>45 CFR §164 Readiness:</strong> ${escapeHtml(ctrl.readinessPct)}% | <strong>2025/2026 NPRM Readiness:</strong> ${escapeHtml(ctrl.nprmReadinessPct)}% | <strong>Last SRA:</strong> ${escapeHtml(ent.lastSraCertifiedAt || 'NOT CERTIFIED')}</p>
  <h3>Security Risk Analysis (SRA) Findings Register</h3>
  <table><thead><tr><th>ID</th><th>CFR Control</th><th>ePHI Asset</th><th>Finding</th><th>Severity</th><th>Status</th></tr></thead><tbody>${riskRows}</tbody></table>
  <h3>Business Associate Agreement (BAA) Chain (45 CFR §164.504(e))</h3>
  <table><thead><tr><th>Counterparty</th><th>EIN</th><th>Role</th><th>Breach SLA</th><th>Clauses</th><th>Status</th></tr></thead><tbody>${baaRows}</tbody></table>
  <h3>HITECH 4-Factor LoProCo Breach Ledger (45 CFR §164.402 / §164.408)</h3>
  <table><thead><tr><th>ID</th><th>Incident</th><th>Individuals</th><th>Determination</th><th>Wall of Shame</th><th>Status</th></tr></thead><tbody>${breachRows}</tbody></table>
</section>`;
    })
    .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>HIPAAForge — HHS OCR Executive Compliance Dossier (A4)</title>
<style>
  @page { size: A4; margin: 16mm; }
  body { font-family: Arial, Helvetica, sans-serif; color: #0f172a; line-height: 1.45; margin: 24px; }
  h1 { border-bottom: 2px solid #0d9488; padding-bottom: 8px; }
  h2 { color: #0f766e; margin-top: 24px; }
  table { width: 100%; border-collapse: collapse; margin: 10px 0 18px; font-size: 12px; }
  th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; }
  th { background: #f0fdfa; }
  .meta { font-size: 12px; color: #475569; margin-bottom: 16px; }
</style>
</head>
<body>
<h1>HIPAAForge — US HIPAA Security Rule (45 CFR Part 164) &amp; HITECH Audit Dossier</h1>
<div class="meta">Generated: ${escapeHtml(new Date().toISOString())} | Scope: ${escapeHtml(actor.entityScope || 'ALL')} | Audit Chain: ${auditCheck.valid ? 'VERIFIED' : 'BROKEN'} (${escapeHtml(auditCheck.count)} events)</div>
${sections || '<p>No HIPAA entities in scope.</p>'}
</body>
</html>`;
}

function exportPrometheusMetrics(state) {
  const entities = state.entities || [];
  const risks = state.risks || [];
  const baas = state.baas || [];
  const breaches = state.breaches || [];
  const drills = state.restoreDrills || [];
  const vaultDocs = (state.vault && state.vault.documents) || [];
  const lines = [
    '# HELP hipaaforge_entities_total Total HIPAA Covered Entities & Business Associates registered',
    '# TYPE hipaaforge_entities_total gauge',
    `hipaaforge_entities_total ${entities.length}`,
    '# HELP hipaaforge_entities_sra_certified Total entities with certified Annual SRA',
    '# TYPE hipaaforge_entities_sra_certified gauge',
    `hipaaforge_entities_sra_certified ${entities.filter((e) => e.status === 'SRA_CERTIFIED').length}`,
    '# HELP hipaaforge_risks_open Total open ePHI SRA risks',
    '# TYPE hipaaforge_risks_open gauge',
    `hipaaforge_risks_open ${risks.filter((r) => r.status !== 'CLOSED').length}`,
    '# HELP hipaaforge_baas_pending Total unexecuted or non-compliant BAAs',
    '# TYPE hipaaforge_baas_pending gauge',
    `hipaaforge_baas_pending ${baas.filter((b) => b.status !== 'EXECUTED' || !b.clausesCompliant).length}`,
    '# HELP hipaaforge_breaches_major_open Total open HITECH >=500 Wall-of-Shame breaches',
    '# TYPE hipaaforge_breaches_major_open gauge',
    `hipaaforge_breaches_major_open ${breaches.filter((b) => b.isMajorBreach500Plus && b.status !== 'NOTIFIED_AND_CERTIFIED').length}`,
    '# HELP hipaaforge_restore_drills_compliant Total compliant <=72h ePHI restore drills',
    '# TYPE hipaaforge_restore_drills_compliant gauge',
    `hipaaforge_restore_drills_compliant ${drills.filter((d) => d.compliant && d.status === 'CERTIFIED').length}`,
    '# HELP hipaaforge_vault_documents_total Total 6-year AES-256-GCM ePHI-safe vault artifacts',
    '# TYPE hipaaforge_vault_documents_total gauge',
    `hipaaforge_vault_documents_total ${vaultDocs.length}`,
    '# HELP hipaaforge_global_freeze Active HHS OCR investigation freeze indicator (1=active,0=inactive)',
    '# TYPE hipaaforge_global_freeze gauge',
    `hipaaforge_global_freeze ${state.governance && state.governance.globalFreeze && state.governance.globalFreeze.active ? 1 : 0}`,
    '# HELP hipaaforge_audit_events_total Total SHA-256 tamper-evident audit entries',
    '# TYPE hipaaforge_audit_events_total counter',
    `hipaaforge_audit_events_total ${(state.auditLog || []).length}`,
  ];
  return lines.join('\n') + '\n';
}

module.exports = {
  exportRisksCsv,
  exportBaasCsv,
  exportBreachesCsv,
  exportAuditCsv,
  exportOcrDossierHtml,
  exportPrometheusMetrics,
};
