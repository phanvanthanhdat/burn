'use strict';

const { CONTROL_CATALOG, calculateSprsScore, evaluateDfarsIncidentSla, evaluateSubcontractorFlowdown } = require('./cmmc-engine');
const { evaluateCmmcGate } = require('./compliance-engine');
const { csvCell, escapeHtml, canAccessBranch } = require('./security');

const UTF8_BOM = '\uFEFF';

function buildCsv(headers, rows) {
  const lines = [headers.map(csvCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(csvCell).join(','));
  }
  return UTF8_BOM + lines.join('\r\n') + '\r\n';
}

function exportCsv(state, type, actor, enclaveIdFilter = null) {
  const enclaves = (state.enclaves || []).filter(
    (e) => canAccessBranch(actor, e.contractBranch) && (!enclaveIdFilter || e.id === enclaveIdFilter)
  );
  const allowedIds = new Set(enclaves.map((e) => e.id));

  if (type === 'enclaves') {
    const headers = [
      'enclave_id', 'name', 'cage_code', 'sam_uei', 'target_level', 'contract_branch',
      'ssp_version', 'status', 'sprs_score', 'met_count', 'certification_status', 'gate_decision',
    ];
    const rows = enclaves.map((e) => {
      const gate = evaluateCmmcGate(state, e.id, actor);
      return [
        e.id, e.name, e.cageCode, e.samUei, e.targetLevel, e.contractBranch,
        e.sspVersion, e.status, gate.sprsScore, gate.metCount, gate.certificationStatus, gate.decision,
      ];
    });
    return buildCsv(headers, rows);
  }

  if (type === 'controls') {
    const headers = [
      'enclave_id', 'cage_code', 'contract_branch', 'cmmc_id', 'nist_req',
      'family', 'weight', 'poam_eligible', 'status', 'implementation_notes',
    ];
    const rows = [];
    for (const e of enclaves) {
      for (const ctrl of CONTROL_CATALOG) {
        const st = (e.controlStates && e.controlStates[ctrl.cmmcId]) || { status: 'NOT_MET', implementationNotes: '' };
        rows.push([
          e.id, e.cageCode, e.contractBranch, ctrl.cmmcId, ctrl.reqId,
          ctrl.family, ctrl.weight, ctrl.poamEligible, st.status, st.implementationNotes || '',
        ]);
      }
    }
    return buildCsv(headers, rows);
  }

  if (type === 'poams') {
    const headers = [
      'poam_id', 'enclave_id', 'cage_code', 'contract_branch', 'control_id', 'weight',
      'status', 'opened_at', 'due_date', 'estimated_cost_cents', 'weakness_description', 'remediation_plan',
    ];
    const rows = (state.poams || [])
      .filter((p) => allowedIds.has(p.enclaveId))
      .map((p) => [
        p.id, p.enclaveId, p.cageCode, p.contractBranch, p.controlId, p.controlWeight,
        p.status, p.openedAt, p.dueDate, p.estimatedCostCents, p.weaknessDescription, p.remediationPlan,
      ]);
    return buildCsv(headers, rows);
  }

  if (type === 'incidents') {
    const headers = [
      'incident_id', 'enclave_id', 'cage_code', 'contract_branch', 'contract_number',
      'severity', 'status', 'discovered_at', 'dibnet_case', 'overdue_72h', 'forensic_preserved', 'summary',
    ];
    const rows = (state.incidents || [])
      .filter((i) => allowedIds.has(i.enclaveId))
      .map((i) => {
        const sla = evaluateDfarsIncidentSla(i);
        return [
          i.id, i.enclaveId, i.cageCode, i.contractBranch, i.contractNumber,
          i.severity, i.status, i.discoveredAt, i.dibnetCaseNumber || '', sla.overdue72h, i.forensicImagesPreserved, i.summary,
        ];
      });
    return buildCsv(headers, rows);
  }

  if (type === 'subcontractors') {
    const headers = [
      'subcontractor_id', 'enclave_id', 'contract_branch', 'name', 'cage_code', 'sam_uei',
      'handles_cui', 'certified_level', 'sprs_score', 'status', 'flowdown_compliant',
    ];
    const rows = (state.subcontractors || [])
      .filter((s) => allowedIds.has(s.enclaveId))
      .map((s) => {
        const check = evaluateSubcontractorFlowdown(s);
        return [
          s.id, s.enclaveId, s.contractBranch, s.name, s.cageCode, s.samUei,
          s.handlesCui, s.certifiedLevel, s.sprsScore, s.status, check.compliant,
        ];
      });
    return buildCsv(headers, rows);
  }

  if (type === 'audit') {
    const headers = ['seq', 'timestamp', 'action', 'actor_id', 'actor_role', 'branch_scope', 'hash'];
    const rows = (state.auditLog || [])
      .filter((a) => canAccessBranch(actor, a.branchScope))
      .map((a) => [a.seq, a.timestamp, a.action, a.actorId, a.actorRole, a.branchScope, a.hash]);
    return buildCsv(headers, rows);
  }

  const err = new Error(`Unsupported CSV export type "${type}"`);
  err.status = 400;
  err.code = 'INVALID_EXPORT_TYPE';
  throw err;
}

function exportExecutiveDossierHtml(state, actor) {
  const enclaves = (state.enclaves || []).filter((e) => canAccessBranch(actor, e.contractBranch));
  const allowedIds = new Set(enclaves.map((e) => e.id));
  const poams = (state.poams || []).filter((p) => allowedIds.has(p.enclaveId));
  const incidents = (state.incidents || []).filter((i) => allowedIds.has(i.enclaveId));

  const enclaveRows = enclaves
    .map((e) => {
      const score = calculateSprsScore(e.controlStates, {
        targetLevel: e.targetLevel,
        poams: poams.filter((p) => p.enclaveId === e.id),
      });
      const gate = evaluateCmmcGate(state, e.id, actor);
      return `<tr>
        <td>${escapeHtml(e.name)}</td>
        <td><code>${escapeHtml(e.cageCode)}</code> / <code>${escapeHtml(e.samUei)}</code></td>
        <td>${escapeHtml(e.contractBranch)}</td>
        <td>${escapeHtml(e.targetLevel)}</td>
        <td><strong>${escapeHtml(score.sprsScore)}</strong> / 110 (${escapeHtml(score.metCount)}/110)</td>
        <td>${escapeHtml(score.certificationStatus)}</td>
        <td>${escapeHtml(gate.decision)}</td>
      </tr>`;
    })
    .join('\n');

  const poamRows = poams
    .map(
      (p) => `<tr>
        <td><code>${escapeHtml(p.id)}</code></td>
        <td>${escapeHtml(p.controlId)} (wt ${escapeHtml(p.controlWeight)})</td>
        <td>${escapeHtml(p.cageCode)}</td>
        <td>${escapeHtml(p.status)}</td>
        <td>${escapeHtml(p.dueDate)}</td>
        <td>${escapeHtml(p.weaknessDescription)}</td>
      </tr>`
    )
    .join('\n');

  const incRows = incidents
    .map(
      (i) => `<tr>
        <td><code>${escapeHtml(i.id)}</code></td>
        <td>${escapeHtml(i.contractNumber)}</td>
        <td>${escapeHtml(i.status)}</td>
        <td>${escapeHtml(i.dibnetCaseNumber || 'PENDING')}</td>
        <td>${escapeHtml(i.summary)}</td>
      </tr>`
    )
    .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>CMMCForge — DoD CMMC 2.0 (32 CFR Part 170) Executive Assessment Dossier</title>
<link rel="stylesheet" href="/styles.css">
</head>
<body class="dossier-body">
  <main class="dossier-page">
    <header class="dossier-header">
      <h1>DoD CMMC 2.0 &amp; NIST SP 800-171 Executive Assessment Dossier</h1>
      <p>Generated by CMMCForge | Scope: ${escapeHtml(actor.branchScope || 'ALL')} | Date: ${escapeHtml(new Date().toISOString())}</p>
    </header>
    <section>
      <h2>1. CUI Enclaves &amp; SPRS Posture Matrix</h2>
      <table>
        <thead>
          <tr><th>Enclave</th><th>CAGE / UEI</th><th>Branch</th><th>Level</th><th>SPRS Score</th><th>CMMC Status</th><th>Award Gate</th></tr>
        </thead>
        <tbody>${enclaveRows || '<tr><td colspan="7">No enclaves in scope</td></tr>'}</tbody>
      </table>
    </section>
    <section>
      <h2>2. 180-Day Statutory POA&amp;M Ledger (32 CFR &sect;170.21)</h2>
      <table>
        <thead>
          <tr><th>POA&amp;M ID</th><th>Control</th><th>CAGE</th><th>Status</th><th>180-Day Cap Due</th><th>Weakness</th></tr>
        </thead>
        <tbody>${poamRows || '<tr><td colspan="6">No POA&amp;Ms recorded</td></tr>'}</tbody>
      </table>
    </section>
    <section>
      <h2>3. DFARS 252.204-7012 72-Hour Cyber Incident Register</h2>
      <table>
        <thead>
          <tr><th>Incident ID</th><th>Contract</th><th>Status</th><th>DIBNet Case</th><th>Summary</th></tr>
        </thead>
        <tbody>${incRows || '<tr><td colspan="5">No DFARS cyber incidents recorded</td></tr>'}</tbody>
      </table>
    </section>
  </main>
</body>
</html>`;
}

module.exports = {
  UTF8_BOM,
  exportCsv,
  exportExecutiveDossierHtml,
};
