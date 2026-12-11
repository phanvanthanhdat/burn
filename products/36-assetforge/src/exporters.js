'use strict';

const { csvSafeCell, escapeHtml, verifyAuditChain } = require('./security');
const { computeDepreciation } = require('./asset-engine');
const { evaluateAssetCompliance, getCompliancePolicy, computeFleetSummary } = require('./compliance-engine');

const UTF8_BOM = '\uFEFF';

function exportAssetsCsv(state) {
  const policy = getCompliancePolicy(state);
  const headers = [
    'AssetTag',
    'SerialNumber',
    'Category',
    'Manufacturer',
    'Model',
    'Status',
    'Condition',
    'AssignedToName',
    'AssignedToEmail',
    'Location',
    'PurchaseDate',
    'PurchasePriceUSD',
    'BookValueUSD',
    'DepreciationPct',
    'WarrantyStatus',
    'ComplianceStatus',
    'ComplianceScore',
    'DiskEncrypted',
    'MdmEnrolled',
    'EdrActive',
    'HandoverCertId',
    'LastWipeCertId'
  ];
  const rows = [headers.map(csvSafeCell).join(',')];
  for (const a of state.assets || []) {
    const dep = computeDepreciation(a);
    const comp = evaluateAssetCompliance(a, policy);
    rows.push([
      a.assetTag,
      a.serialNumber,
      a.category,
      a.manufacturer,
      a.model,
      a.status,
      a.conditionGrade,
      a.assignedToName || '',
      a.assignedToEmail || '',
      a.location || '',
      a.purchaseDate || '',
      (dep.purchasePriceCents / 100).toFixed(2),
      (dep.bookValueCents / 100).toFixed(2),
      `${dep.depreciationPct}%`,
      dep.warrantyStatus,
      comp.status,
      comp.score,
      a.endpointPosture ? (a.endpointPosture.diskEncrypted ? 'YES' : 'NO') : 'N/A',
      a.endpointPosture ? (a.endpointPosture.mdmEnrolled ? 'YES' : 'NO') : 'N/A',
      a.endpointPosture ? (a.endpointPosture.edrActive ? 'YES' : 'NO') : 'N/A',
      a.handoverCertificateId || '',
      a.lastWipeCertificateId || ''
    ].map(csvSafeCell).join(','));
  }
  return UTF8_BOM + rows.join('\r\n') + '\r\n';
}

function exportOffboardingCsv(state) {
  const headers = [
    'CaseId',
    'EmployeeName',
    'EmployeeEmail',
    'Department',
    'TerminationDate',
    'ReturnDueAt',
    'CaseStatus',
    'AssetTag',
    'SerialNumber',
    'Model',
    'ItemReturnStatus',
    'Carrier',
    'TrackingNumber',
    'BookValueUSD',
    'DamageFeeUSD',
    'WipeCertId'
  ];
  const rows = [headers.map(csvSafeCell).join(',')];
  for (const c of state.offboardingCases || []) {
    if (!c.items || c.items.length === 0) {
      rows.push([
        c.id, c.employeeName, c.employeeEmail, c.department, c.terminationDate, c.returnDueAt,
        c.status, '', '', '', 'NO_ASSETS', '', '', '0.00', '0.00', ''
      ].map(csvSafeCell).join(','));
      continue;
    }
    for (const item of c.items) {
      rows.push([
        c.id,
        c.employeeName,
        c.employeeEmail,
        c.department,
        c.terminationDate,
        c.returnDueAt,
        c.status,
        item.assetTag,
        item.serialNumber,
        item.model,
        item.returnStatus,
        item.carrier || '',
        item.trackingNumber || '',
        ((item.bookValueCents || 0) / 100).toFixed(2),
        ((item.damageFeeCents || 0) / 100).toFixed(2),
        item.wipeCertificateId || ''
      ].map(csvSafeCell).join(','));
    }
  }
  return UTF8_BOM + rows.join('\r\n') + '\r\n';
}

function exportAuditCsv(state) {
  const headers = ['Seq', 'Timestamp', 'Action', 'Actor', 'TargetType', 'TargetId', 'Hash', 'PrevHash', 'Details'];
  const rows = [headers.map(csvSafeCell).join(',')];
  for (const e of state.auditLog || []) {
    rows.push([
      e.seq,
      e.ts,
      e.action,
      e.actor,
      e.targetType,
      e.targetId,
      e.hash,
      e.prevHash,
      JSON.stringify(e.details || {})
    ].map(csvSafeCell).join(','));
  }
  return UTF8_BOM + rows.join('\r\n') + '\r\n';
}

function renderAuditPackHtml(state) {
  const summary = computeFleetSummary(state);
  const policy = getCompliancePolicy(state);
  const chain = verifyAuditChain(state.auditLog || []);
  const wsName = escapeHtml(state.workspace?.name || 'AssetForge Workspace');
  const generatedAt = escapeHtml(new Date().toISOString());

  const assetRows = (state.assets || []).map((a) => {
    const dep = computeDepreciation(a);
    const comp = evaluateAssetCompliance(a, policy);
    return `<tr>
      <td>${escapeHtml(a.assetTag)}</td>
      <td>${escapeHtml(a.manufacturer)} ${escapeHtml(a.model)}</td>
      <td><code>${escapeHtml(a.serialNumber)}</code></td>
      <td>${escapeHtml(a.status)}</td>
      <td>${escapeHtml(a.assignedToName || 'Stockroom')}</td>
      <td>${escapeHtml(comp.status)} (${comp.score})</td>
      <td>${a.endpointPosture ? (a.endpointPosture.diskEncrypted ? 'Encrypted' : 'UNENCRYPTED') : 'N/A'}</td>
      <td>$${(dep.bookValueCents / 100).toFixed(2)}</td>
    </tr>`;
  }).join('');

  const certRows = (state.certificates || []).slice(0, 25).map((c) => `<tr>
    <td><code>${escapeHtml(c.id)}</code></td>
    <td>${escapeHtml(c.typ)}</td>
    <td>${escapeHtml(c.assetTag || 'FLEET')}</td>
    <td>${escapeHtml(c.summary)}</td>
    <td><code>${escapeHtml(c.fingerprint)}</code></td>
    <td>${escapeHtml(c.issuedAt)}</td>
  </tr>`).join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>${wsName} — SOC2 CC6.1 / CC6.7 &amp; ISO 27001 A.5.9 Hardware Evidence Pack</title>
<style>
  @page { size: A4; margin: 16mm; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 0; padding: 24px; font-size: 12px; }
  h1 { font-size: 20px; margin: 0 0 4px 0; color: #0f172a; }
  h2 { font-size: 14px; margin: 20px 0 8px 0; border-bottom: 2px solid #0284c7; padding-bottom: 4px; }
  .meta { color: #475569; font-size: 11px; margin-bottom: 16px; }
  .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-bottom: 16px; }
  .kpi { border: 1px solid #cbd5e1; border-radius: 6px; padding: 10px; background: #f8fafc; }
  .kpi .lbl { font-size: 10px; color: #64748b; text-transform: uppercase; }
  .kpi .val { font-size: 18px; font-weight: 700; margin-top: 2px; }
  table { width: 100%; border-collapse: collapse; margin-top: 8px; }
  th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; font-size: 11px; }
  th { background: #f1f5f9; font-weight: 600; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 10px; }
  .badge-ok { color: #065f46; font-weight: 700; }
  .badge-bad { color: #991b1b; font-weight: 700; }
</style>
</head>
<body>
  <h1>${wsName} — SOC2 CC6.1 / CC6.7 &amp; ISO 27001 A.5.9 Evidence Pack</h1>
  <div class="meta">Generated: ${generatedAt} | Audit Chain: <span class="${chain.valid ? 'badge-ok' : 'badge-bad'}">${chain.valid ? 'VERIFIED' : 'TAMPERED'} (${chain.checked} entries, head ${escapeHtml(String(chain.headHash || '').slice(0, 16))})</span></div>
  <div class="grid">
    <div class="kpi"><div class="lbl">Endpoint Compliance</div><div class="val">${summary.complianceRatePct}%</div></div>
    <div class="kpi"><div class="lbl">Disk Encryption</div><div class="val">${summary.encryptionCoveragePct}%</div></div>
    <div class="kpi"><div class="lbl">MDM Enrollment</div><div class="val">${summary.mdmCoveragePct}%</div></div>
    <div class="kpi"><div class="lbl">Fleet Book Value</div><div class="val">$${(summary.totalBookValueCents / 100).toFixed(2)}</div></div>
  </div>
  <h2>1. Hardware Asset &amp; Endpoint Encryption Register (${summary.totalAssets} Assets)</h2>
  <table>
    <thead><tr><th>Tag</th><th>Device</th><th>Serial</th><th>Status</th><th>Custodian</th><th>Compliance</th><th>Encryption</th><th>Book Value</th></tr></thead>
    <tbody>${assetRows}</tbody>
  </table>
  <h2>2. Cryptographic Ed25519 Custody, Wipe &amp; Posture Certificates (${(state.certificates || []).length} Issued)</h2>
  <table>
    <thead><tr><th>Cert ID</th><th>Type</th><th>Target</th><th>Summary</th><th>Fingerprint</th><th>Issued At</th></tr></thead>
    <tbody>${certRows}</tbody>
  </table>
</body>
</html>`;
}

function renderCertificateHtml(cert, workspaceName = 'AssetForge') {
  const payloadRows = Object.entries(cert.payload || {}).map(([k, v]) => `<tr>
    <th>${escapeHtml(k)}</th>
    <td><code>${escapeHtml(typeof v === 'object' ? JSON.stringify(v) : String(v ?? ''))}</code></td>
  </tr>`).join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>${escapeHtml(cert.typ)} Certificate — ${escapeHtml(cert.id)}</title>
<style>
  @page { size: A4; margin: 18mm; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; padding: 28px; max-width: 780px; margin: 0 auto; }
  .frame { border: 2px solid #0284c7; border-radius: 10px; padding: 24px; background: #ffffff; }
  h1 { margin: 0 0 6px 0; font-size: 20px; }
  .sub { color: #475569; font-size: 12px; margin-bottom: 18px; }
  table { width: 100%; border-collapse: collapse; margin: 14px 0; }
  th, td { border: 1px solid #cbd5e1; padding: 7px 10px; text-align: left; font-size: 12px; }
  th { background: #f8fafc; width: 220px; }
  .token { word-break: break-all; background: #f1f5f9; padding: 10px; border-radius: 6px; font-family: ui-monospace, monospace; font-size: 10px; }
</style>
</head>
<body>
  <div class="frame">
    <h1>${escapeHtml(workspaceName)} — Cryptographic Attestation Certificate (${escapeHtml(cert.typ)})</h1>
    <div class="sub">Certificate ID: <code>${escapeHtml(cert.id)}</code> | Key ID: <code>${escapeHtml(cert.kid)}</code> | Fingerprint: <code>${escapeHtml(cert.fingerprint)}</code></div>
    <p><strong>${escapeHtml(cert.summary)}</strong></p>
    <table><tbody>${payloadRows}</tbody></table>
    <h3>Ed25519 Signed Certificate Token (Offline Verifiable via JWKS)</h3>
    <div class="token">${escapeHtml(cert.certificate)}</div>
  </div>
</body>
</html>`;
}

function renderPrometheusMetrics(state) {
  const s = computeFleetSummary(state);
  const chain = verifyAuditChain(state.auditLog || []);
  const lines = [
    '# HELP assetforge_assets_total Total hardware assets tracked',
    '# TYPE assetforge_assets_total gauge',
    `assetforge_assets_total ${s.totalAssets}`,
    '# HELP assetforge_active_endpoints_total Active managed endpoint devices',
    '# TYPE assetforge_active_endpoints_total gauge',
    `assetforge_active_endpoints_total ${s.activeEndpoints}`,
    '# HELP assetforge_compliance_rate_percent Percentage of active endpoints compliant or exempt',
    '# TYPE assetforge_compliance_rate_percent gauge',
    `assetforge_compliance_rate_percent ${s.complianceRatePct}`,
    '# HELP assetforge_encryption_coverage_percent Percentage of active endpoints with full-disk encryption',
    '# TYPE assetforge_encryption_coverage_percent gauge',
    `assetforge_encryption_coverage_percent ${s.encryptionCoveragePct}`,
    '# HELP assetforge_mdm_coverage_percent Percentage of active endpoints enrolled in MDM',
    '# TYPE assetforge_mdm_coverage_percent gauge',
    `assetforge_mdm_coverage_percent ${s.mdmCoveragePct}`,
    '# HELP assetforge_non_compliant_endpoints Active non-compliant endpoints',
    '# TYPE assetforge_non_compliant_endpoints gauge',
    `assetforge_non_compliant_endpoints ${s.nonCompliantEndpoints}`,
    '# HELP assetforge_pending_wipe_assets Returned assets awaiting NIST 800-88 wipe certification',
    '# TYPE assetforge_pending_wipe_assets gauge',
    `assetforge_pending_wipe_assets ${s.pendingWipeCount}`,
    '# HELP assetforge_open_offboarding_cases Active employee hardware offboarding cases',
    '# TYPE assetforge_open_offboarding_cases gauge',
    `assetforge_open_offboarding_cases ${s.openOffboardingCases}`,
    '# HELP assetforge_offboarding_at_risk_cents Unreturned offboarding hardware book value in cents',
    '# TYPE assetforge_offboarding_at_risk_cents gauge',
    `assetforge_offboarding_at_risk_cents ${s.offboardingAtRiskCents}`,
    '# HELP assetforge_fleet_book_value_cents Net depreciated fleet book value in cents',
    '# TYPE assetforge_fleet_book_value_cents gauge',
    `assetforge_fleet_book_value_cents ${s.totalBookValueCents}`,
    '# HELP assetforge_certificates_issued_total Total Ed25519 certificates issued',
    '# TYPE assetforge_certificates_issued_total counter',
    `assetforge_certificates_issued_total ${s.certificatesIssued}`,
    '# HELP assetforge_audit_chain_valid Audit log hash chain validity (1=valid, 0=tampered)',
    '# TYPE assetforge_audit_chain_valid gauge',
    `assetforge_audit_chain_valid ${chain.valid ? 1 : 0}`
  ];
  return lines.join('\n') + '\n';
}

function buildForensicBundle(state) {
  const summary = computeFleetSummary(state);
  const chain = verifyAuditChain(state.auditLog || []);
  const jwks = {
    keys: (state.signingKeys || []).map((k) => ({
      kid: k.kid,
      alg: k.alg,
      kty: k.kty,
      crv: k.crv,
      x: k.x,
      use: k.use,
      createdAt: k.createdAt
    }))
  };
  return {
    schema: 'assetforge.forensic_bundle.v1',
    generatedAt: new Date().toISOString(),
    workspace: state.workspace,
    summary,
    auditChainVerification: chain,
    jwks,
    certificates: state.certificates || [],
    offboardingCases: state.offboardingCases || [],
    auditLog: state.auditLog || []
  };
}

module.exports = {
  exportAssetsCsv,
  exportOffboardingCsv,
  exportAuditCsv,
  renderAuditPackHtml,
  renderCertificateHtml,
  renderPrometheusMetrics,
  buildForensicBundle
};
