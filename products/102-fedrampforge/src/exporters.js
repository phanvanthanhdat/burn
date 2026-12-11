'use strict';

const { csvCell, escapeHtml, canAccessAgency, verifyAuditChain } = require('./security');
const { evaluateFedRampGate } = require('./compliance-engine');
const { evaluatePackageControls: evalControlsRaw } = require('./fedramp-engine');

const UTF8_BOM = '\uFEFF';

function exportPoamsCsv(state, actor, packageId = null) {
  const rows = [
    [
      'POAM_ID',
      'PACKAGE_ID',
      'AGENCY',
      'CONTROL_ID',
      'CVE_ID',
      'TITLE',
      'SEVERITY',
      'CISA_KEV',
      'SLA_DAYS',
      'DETECTED_AT',
      'STATUTORY_DUE_DATE',
      'SCHEDULED_COMPLETION',
      'BUDGET_CENTS',
      'STATUS',
    ],
  ];
  const poams = (state.poams || []).filter((p) => {
    if (!canAccessAgency(actor, p.agencyCode)) return false;
    if (packageId && p.packageId !== packageId) return false;
    return true;
  });
  for (const p of poams) {
    rows.push([
      p.id,
      p.packageId,
      p.agencyCode,
      p.controlId,
      p.cveId || '',
      p.title,
      p.severity,
      p.isCisaKev ? 'YES' : 'NO',
      p.slaDays,
      p.detectedAt,
      p.statutoryDueDate,
      p.scheduledCompletionDate,
      p.remediationBudgetCents || '0',
      p.status,
    ]);
  }
  return UTF8_BOM + rows.map((r) => r.map(csvCell).join(',')).join('\r\n') + '\r\n';
}

function exportCryptoCsv(state, actor, packageId = null) {
  const rows = [
    [
      'CRYPTO_ID',
      'PACKAGE_ID',
      'AGENCY',
      'MODULE_NAME',
      'VENDOR',
      'SCOPE',
      'CMVP_CERT',
      'STANDARD',
      'SECURITY_LEVEL',
      'FIPS_MODE',
      'ALGORITHMS',
      'COMPLIANT',
      'STATUS',
    ],
  ];
  const mods = (state.cryptoModules || []).filter((c) => {
    if (!canAccessAgency(actor, c.agencyCode)) return false;
    if (packageId && c.packageId !== packageId) return false;
    return true;
  });
  for (const m of mods) {
    rows.push([
      m.id,
      m.packageId,
      m.agencyCode,
      m.moduleName,
      m.vendor,
      m.componentScope,
      m.cmvpNumber,
      m.standard,
      m.securityLevel,
      m.fipsModeEnforced ? 'ENFORCED' : 'DISABLED',
      (m.algorithms || []).join(';'),
      m.compliant ? 'YES' : 'NO',
      m.status,
    ]);
  }
  return UTF8_BOM + rows.map((r) => r.map(csvCell).join(',')).join('\r\n') + '\r\n';
}

function exportAuditCsv(state, actor) {
  const rows = [['SEQ', 'TIMESTAMP', 'ACTION', 'ACTOR_ID', 'ACTOR_ROLE', 'AGENCY_SCOPE', 'HASH']];
  const logs = (state.auditLog || []).filter((e) => canAccessAgency(actor, e.agencyScope));
  for (const e of logs) {
    rows.push([e.seq, e.timestamp, e.action, e.actorId, e.actorRole, e.agencyScope, e.hash]);
  }
  return UTF8_BOM + rows.map((r) => r.map(csvCell).join(',')).join('\r\n') + '\r\n';
}

function exportConMonPackHtml(state, actor, packageId = null) {
  const packages = (state.packages || []).filter((p) => {
    if (!canAccessAgency(actor, p.agencyCode)) return false;
    if (packageId && p.id !== packageId) return false;
    return true;
  });
  const auditCheck = verifyAuditChain(state.auditLog || []);

  const sections = packages
    .map((pkg) => {
      const gate = evaluateFedRampGate(state, pkg.id, actor);
      const ctrl = evalControlsRaw(pkg, (state.controlStates || {})[pkg.id] || {});
      const poams = (state.poams || []).filter((p) => p.packageId === pkg.id);
      const scrs = (state.scrs || []).filter((s) => s.packageId === pkg.id);
      const cryptos = (state.cryptoModules || []).filter((c) => c.packageId === pkg.id);

      const poamRows = poams.length
        ? poams
            .map(
              (p) =>
                `<tr><td>${escapeHtml(p.id)}</td><td>${escapeHtml(p.controlId)}</td><td>${escapeHtml(p.title)}</td><td>${escapeHtml(p.severity)}${p.isCisaKev ? ' (CISA KEV)' : ''}</td><td>${escapeHtml(p.statutoryDueDate)}</td><td>${escapeHtml(p.status)}</td></tr>`
            )
            .join('')
        : '<tr><td colspan="6">No POA&amp;M items recorded.</td></tr>';

      const cryptoRows = cryptos.length
        ? cryptos
            .map(
              (c) =>
                `<tr><td>${escapeHtml(c.moduleName)}</td><td>${escapeHtml(c.cmvpNumber)}</td><td>${escapeHtml(c.standard)} L${escapeHtml(c.securityLevel)}</td><td>${c.compliant ? 'COMPLIANT' : 'NON-COMPLIANT'}</td><td>${escapeHtml(c.status)}</td></tr>`
            )
            .join('')
        : '<tr><td colspan="5">No FIPS 140-3 modules registered.</td></tr>';

      const scrRows = scrs.length
        ? scrs
            .map(
              (s) =>
                `<tr><td>${escapeHtml(s.id)}</td><td>${escapeHtml(s.title)}</td><td>${escapeHtml(s.changeType)}</td><td>${escapeHtml(s.siaRiskScore)}/100</td><td>${escapeHtml(s.status)}</td></tr>`
            )
            .join('')
        : '<tr><td colspan="5">No Significant Change Requests recorded.</td></tr>';

      return `<section class="pkg">
  <h2>${escapeHtml(pkg.name)} (${escapeHtml(pkg.fedrampId)}) — ${escapeHtml(pkg.impactLevel)}</h2>
  <p><strong>CSO:</strong> ${escapeHtml(pkg.csoOrgName)} | <strong>Agency:</strong> ${escapeHtml(pkg.sponsoringAgency)} | <strong>3PAO:</strong> ${escapeHtml(pkg.threePaoOrgName)} (${escapeHtml(pkg.threePaoAccreditation)})</p>
  <p><strong>Gate Decision:</strong> ${escapeHtml(gate.decision)} | <strong>NIST 800-53 Readiness:</strong> ${escapeHtml(ctrl.readinessPct)}% | <strong>Annual Core Coverage:</strong> ${escapeHtml(ctrl.coreCoveragePct)}% | <strong>20x KSI Pass:</strong> ${escapeHtml(ctrl.ksiPassPct)}% | <strong>Avg Scan Coverage:</strong> ${escapeHtml(gate.averageScanCoveragePct)}%</p>
  <h3>Monthly ConMon POA&amp;M Register</h3>
  <table><thead><tr><th>ID</th><th>Control</th><th>Title</th><th>Severity</th><th>Statutory Due</th><th>Status</th></tr></thead><tbody>${poamRows}</tbody></table>
  <h3>FIPS 140-3 Cryptographic Modules (SC-13)</h3>
  <table><thead><tr><th>Module</th><th>CMVP Cert</th><th>Standard</th><th>Validation</th><th>Status</th></tr></thead><tbody>${cryptoRows}</tbody></table>
  <h3>Significant Change Requests (SCR)</h3>
  <table><thead><tr><th>ID</th><th>Title</th><th>Type</th><th>SIA Risk</th><th>Status</th></tr></thead><tbody>${scrRows}</tbody></table>
</section>`;
    })
    .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>FedRAMPForge — Executive ConMon Dossier (A4)</title>
<style>
  @page { size: A4; margin: 16mm; }
  body { font-family: Arial, Helvetica, sans-serif; color: #0f172a; line-height: 1.45; margin: 24px; }
  h1 { border-bottom: 2px solid #0ea5e9; padding-bottom: 8px; }
  h2 { color: #0369a1; margin-top: 24px; }
  table { width: 100%; border-collapse: collapse; margin: 10px 0 18px; font-size: 12px; }
  th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; }
  th { background: #f1f5f9; }
  .meta { font-size: 12px; color: #475569; margin-bottom: 16px; }
</style>
</head>
<body>
<h1>FedRAMPForge — US FedRAMP Rev. 5 / 20x Continuous Monitoring Dossier</h1>
<div class="meta">Generated: ${escapeHtml(new Date().toISOString())} | Scope: ${escapeHtml(actor.agencyScope || 'ALL')} | Audit Chain: ${auditCheck.valid ? 'VERIFIED' : 'BROKEN'} (${escapeHtml(auditCheck.count)} events)</div>
${sections || '<p>No packages in scope.</p>'}
</body>
</html>`;
}

function exportPrometheusMetrics(state) {
  const packages = state.packages || [];
  const poams = state.poams || [];
  const scrs = state.scrs || [];
  const cryptos = state.cryptoModules || [];
  const vaultDocs = (state.vault && state.vault.documents) || [];
  const lines = [
    '# HELP fedrampforge_packages_total Total FedRAMP CSO packages registered',
    '# TYPE fedrampforge_packages_total gauge',
    `fedrampforge_packages_total ${packages.length}`,
    '# HELP fedrampforge_packages_authorized Total FedRAMP packages with active ATO',
    '# TYPE fedrampforge_packages_authorized gauge',
    `fedrampforge_packages_authorized ${packages.filter((p) => p.status === 'AUTHORIZED').length}`,
    '# HELP fedrampforge_poams_open Total open FedRAMP POA&M items',
    '# TYPE fedrampforge_poams_open gauge',
    `fedrampforge_poams_open ${poams.filter((p) => p.status !== 'CLOSED').length}`,
    '# HELP fedrampforge_scrs_pending Total Significant Change Requests pending Agency AO approval',
    '# TYPE fedrampforge_scrs_pending gauge',
    `fedrampforge_scrs_pending ${scrs.filter((s) => s.requiresAoPreApproval && s.status !== 'APPROVED').length}`,
    '# HELP fedrampforge_crypto_noncompliant Total non-compliant FIPS 140-3 crypto modules',
    '# TYPE fedrampforge_crypto_noncompliant gauge',
    `fedrampforge_crypto_noncompliant ${cryptos.filter((c) => !c.compliant).length}`,
    '# HELP fedrampforge_vault_documents_total Total AES-256-GCM ConMon vault artifacts',
    '# TYPE fedrampforge_vault_documents_total gauge',
    `fedrampforge_vault_documents_total ${vaultDocs.length}`,
    '# HELP fedrampforge_global_freeze Active FedRAMP PMO audit freeze indicator (1=active,0=inactive)',
    '# TYPE fedrampforge_global_freeze gauge',
    `fedrampforge_global_freeze ${state.governance && state.governance.globalFreeze && state.governance.globalFreeze.active ? 1 : 0}`,
    '# HELP fedrampforge_audit_events_total Total SHA-256 tamper-evident audit entries',
    '# TYPE fedrampforge_audit_events_total counter',
    `fedrampforge_audit_events_total ${(state.auditLog || []).length}`,
  ];
  return lines.join('\n') + '\n';
}

module.exports = {
  exportPoamsCsv,
  exportCryptoCsv,
  exportAuditCsv,
  exportConMonPackHtml,
  exportPrometheusMetrics,
};
