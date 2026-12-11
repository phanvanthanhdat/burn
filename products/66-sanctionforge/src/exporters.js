'use strict';

const { toUtf8BomCsv, escapeHtml, verifyAuditChain, getJwks } = require('./security');
const { evaluateAllEntitiesFiftyPercentRule } = require('./ownership-engine');
const { evaluateComplianceGate } = require('./governance-engine');

function exportScreeningsCsv(state) {
  const headers = [
    'Screening ID',
    'Account ID',
    'Subject Name',
    'Country',
    'IP Country',
    'Verdict',
    'Active Matches',
    'Suppressed Matches',
    'UBO Blocked %',
    'Watchlist SHA-256',
    'Certificate ID',
    'Screened At',
  ];
  const rows = state.screenings.map((s) => [
    s.id,
    s.accountId || '',
    s.subjectName,
    s.country,
    s.ipCountry || '',
    s.verdict,
    s.activeMatchCount,
    s.suppressedMatchCount,
    (s.uboBlockedBps / 100).toFixed(2),
    s.listVersionSha256,
    s.certificate ? s.certificate.certId : '',
    s.screenedAt,
  ]);
  return toUtf8BomCsv(headers, rows);
}

function exportBisSelfClassificationCsv(state) {
  const headers = [
    'PRODUCT_NAME',
    'MODEL_NUMBER',
    'MANUFACTURER',
    'ECCN',
    'AUTHORIZATION_TYPE',
    'ITEM_TYPE',
    'SYMMETRIC_KEY_BITS',
    'ASYMMETRIC_KEY_BITS',
    'SELF_CLASSIFICATION_REQUIRED',
    'CERT_ID',
  ];
  const rows = state.exportProducts.map((p) => [
    p.name,
    p.version,
    state.workspace.organizationName,
    p.eccn,
    p.licenseException,
    p.productType,
    p.symmetricKeyBits,
    p.asymmetricKeyBits,
    p.bisSelfClassificationRequired ? 'YES' : 'NO',
    p.certificateId || '',
  ]);
  return toUtf8BomCsv(headers, rows);
}

function exportUboRegisterCsv(state) {
  const evals = evaluateAllEntitiesFiftyPercentRule(state);
  const headers = [
    'Entity ID',
    'Entity Name',
    'Country',
    'Directly Sanctioned',
    'OFAC Chained Blocked bps',
    'Diluted Transitive bps',
    'Effective Blocked %',
    'OFAC 50% Rule Status',
  ];
  const rows = evals.map((e) => [
    e.entityId,
    e.name,
    e.country || '',
    e.directlySanctioned ? 'YES' : 'NO',
    e.ofacChainedBlockedBps,
    e.dilutedTransitiveBps,
    (e.effectiveBlockedBps / 100).toFixed(2),
    e.directlySanctioned ? 'DIRECT_SDN' : e.status,
  ]);
  return toUtf8BomCsv(headers, rows);
}

function exportComplianceDossierHtml(state) {
  const gate = evaluateComplianceGate(state, {}, 'export_dossier');
  const auditVerify = verifyAuditChain(state);
  const uboEvals = evaluateAllEntitiesFiftyPercentRule(state);

  const accountRows = state.accounts
    .map(
      (a) =>
        `<tr><td>${escapeHtml(a.id)}</td><td>${escapeHtml(a.legalName)}</td><td>${escapeHtml(a.country)}</td><td>${escapeHtml(a.screeningStatus)}</td><td>${escapeHtml(a.lastCertificateId || 'N/A')}</td></tr>`
    )
    .join('');

  const productRows = state.exportProducts
    .map(
      (p) =>
        `<tr><td>${escapeHtml(p.name)}</td><td>${escapeHtml(p.version)}</td><td><strong>${escapeHtml(p.eccn)}</strong></td><td>${escapeHtml(p.licenseException)}</td><td>${escapeHtml(p.certificateId || 'N/A')}</td></tr>`
    )
    .join('');

  const uboRows = uboEvals
    .map(
      (u) =>
        `<tr><td>${escapeHtml(u.name)}</td><td>${escapeHtml(u.country || '')}</td><td>${escapeHtml((u.effectiveBlockedBps / 100).toFixed(2))}%</td><td>${escapeHtml(u.directlySanctioned ? 'DIRECT_SDN' : u.status)}</td></tr>`
    )
    .join('');

  const blockerItems = gate.blockers.length
    ? gate.blockers.map((b) => `<li><strong>${escapeHtml(b.code)}</strong>: ${escapeHtml(b.message)}</li>`).join('')
    : '<li>None — All monitored accounts and export controls cleared.</li>';

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>SanctionForge OFAC &amp; BIS Export Compliance Dossier — ${escapeHtml(state.workspace.organizationName)}</title>
<style>
  @page { size: A4; margin: 18mm; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; line-height: 1.45; font-size: 12px; }
  h1 { font-size: 20px; border-bottom: 2px solid #0f172a; padding-bottom: 6px; margin-bottom: 12px; }
  h2 { font-size: 14px; margin-top: 18px; color: #1e293b; border-bottom: 1px solid #cbd5e1; padding-bottom: 4px; }
  .meta { display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px; background: #f8fafc; border: 1px solid #cbd5e1; padding: 10px; margin-bottom: 14px; }
  table { width: 100%; border-collapse: collapse; margin-top: 8px; }
  th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; }
  th { background: #f1f5f9; font-weight: 600; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 4px; font-weight: 700; }
  .allow { background: #dcfce7; color: #166534; }
  .block { background: #fee2e2; color: #991b1b; }
</style>
</head>
<body>
  <h1>OFAC Sanctions &amp; BIS EAR Export Control Audit Dossier</h1>
  <div class="meta">
    <div><strong>Organization:</strong> ${escapeHtml(state.workspace.organizationName)}</div>
    <div><strong>Gate Decision:</strong> <span class="badge ${gate.decision === 'ALLOW' ? 'allow' : 'block'}">${escapeHtml(gate.decision)}</span></div>
    <div><strong>Audit Chain:</strong> ${auditVerify.valid ? 'VERIFIED' : 'TAMPERED'} (${auditVerify.total} entries)</div>
    <div><strong>Watchlist SHA-256:</strong> ${escapeHtml((state.watchlistMeta && state.watchlistMeta.listVersionSha256 || '').slice(0, 16))}...</div>
    <div><strong>Latest Posture Cert:</strong> ${escapeHtml(state.latestPostureCertId || 'None')}</div>
    <div><strong>Generated At:</strong> ${escapeHtml(new Date().toISOString())}</div>
  </div>
  <h2>1. Active Compliance Gate Blockers (${gate.blockers.length})</h2>
  <ul>${blockerItems}</ul>
  <h2>2. Monitored B2B Accounts &amp; Screening Status</h2>
  <table><thead><tr><th>ID</th><th>Legal Name</th><th>Country</th><th>Status</th><th>Certificate</th></tr></thead><tbody>${accountRows}</tbody></table>
  <h2>3. OFAC 50% Rule Beneficial Ownership (UBO) Register</h2>
  <table><thead><tr><th>Entity</th><th>Country</th><th>Blocked Ownership</th><th>Status</th></tr></thead><tbody>${uboRows}</tbody></table>
  <h2>4. BIS EAR / ECCN Software Export Classification Register</h2>
  <table><thead><tr><th>Product</th><th>Version</th><th>ECCN</th><th>Authorization</th><th>Certificate</th></tr></thead><tbody>${productRows}</tbody></table>
</body>
</html>`;
}

function exportForensicBundle(state) {
  return {
    exportedAt: new Date().toISOString(),
    product: 'SanctionForge',
    version: '1.0.0',
    workspace: state.workspace,
    watchlistMeta: state.watchlistMeta,
    jwks: getJwks(state),
    auditChainVerification: verifyAuditChain(state),
    complianceGate: evaluateComplianceGate(state, {}, 'forensic_export'),
    uboRegister: evaluateAllEntitiesFiftyPercentRule(state),
    exportProducts: state.exportProducts.map((p) => ({
      id: p.id,
      name: p.name,
      version: p.version,
      eccn: p.eccn,
      licenseException: p.licenseException,
      certificateId: p.certificateId,
    })),
    certificatesCount: Object.keys(state.certificates || {}).length,
    auditLogTail: (state.auditLog || []).slice(-50),
  };
}

function exportPrometheusMetrics(state) {
  const totalAccounts = state.accounts.length;
  const clearedAccounts = state.accounts.filter((a) => a.screeningStatus === 'CLEAR').length;
  const blockedAccounts = state.accounts.filter((a) => a.screeningStatus && a.screeningStatus.startsWith('BLOCKED')).length;
  const openHits = state.hits.filter((h) => h.status === 'OPEN' || h.status === 'PENDING_APPROVAL').length;
  const uboBlocked = evaluateAllEntitiesFiftyPercentRule(state).filter((u) => u.isBlockedBy50PercentRule).length;
  const auditValid = verifyAuditChain(state).valid ? 1 : 0;

  return [
    '# HELP sanctionforge_watchlist_entries_total Active sanctions watchlist entries',
    '# TYPE sanctionforge_watchlist_entries_total gauge',
    `sanctionforge_watchlist_entries_total ${state.watchlistEntries.filter((e) => e.active !== false).length}`,
    '# HELP sanctionforge_accounts_total Total monitored B2B accounts',
    '# TYPE sanctionforge_accounts_total gauge',
    `sanctionforge_accounts_total ${totalAccounts}`,
    '# HELP sanctionforge_accounts_cleared Total cleared accounts',
    '# TYPE sanctionforge_accounts_cleared gauge',
    `sanctionforge_accounts_cleared ${clearedAccounts}`,
    '# HELP sanctionforge_accounts_blocked Total blocked accounts',
    '# TYPE sanctionforge_accounts_blocked gauge',
    `sanctionforge_accounts_blocked ${blockedAccounts}`,
    '# HELP sanctionforge_hits_open Unresolved sanctions screening hits',
    '# TYPE sanctionforge_hits_open gauge',
    `sanctionforge_hits_open ${openHits}`,
    '# HELP sanctionforge_ubo_50pct_blocked Entities blocked under OFAC 50 percent rule',
    '# TYPE sanctionforge_ubo_50pct_blocked gauge',
    `sanctionforge_ubo_50pct_blocked ${uboBlocked}`,
    '# HELP sanctionforge_export_products_total Classified software export products',
    '# TYPE sanctionforge_export_products_total gauge',
    `sanctionforge_export_products_total ${state.exportProducts.length}`,
    '# HELP sanctionforge_audit_chain_valid SHA-256 audit log integrity (1=valid, 0=tampered)',
    '# TYPE sanctionforge_audit_chain_valid gauge',
    `sanctionforge_audit_chain_valid ${auditValid}`,
    '',
  ].join('\n');
}

module.exports = {
  exportScreeningsCsv,
  exportBisSelfClassificationCsv,
  exportUboRegisterCsv,
  exportComplianceDossierHtml,
  exportForensicBundle,
  exportPrometheusMetrics,
};
