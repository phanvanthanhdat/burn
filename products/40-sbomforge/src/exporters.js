'use strict';

const { csvSafeCell, escapeHtml, verifyAuditChain } = require('./security');
const { evaluateSbomLicenses, evaluateVulnerabilityForSbom } = require('./policy-engine');
const { computeCompliancePosture } = require('./compliance-engine');
const { getLatestSbomForProduct } = require('./vault-engine');

const UTF8_BOM = Buffer.from([0xef, 0xbb, 0xbf]);

function toBomCsvBuffer(headers, rows) {
  const lines = [headers.map(csvSafeCell).join(',')];
  for (const r of rows) {
    lines.push(r.map(csvSafeCell).join(','));
  }
  return Buffer.concat([UTF8_BOM, Buffer.from(`${lines.join('\r\n')}\r\n`, 'utf8')]);
}

function exportComponentsCsvBuffer(state, sbomId = null) {
  const headers = [
    'Product ID',
    'Product Name',
    'SBOM ID',
    'Release Version',
    'Component Name',
    'Version',
    'Ecosystem',
    'PURL',
    'Supplier',
    'License Expression',
    'Direct Dependency',
    'SHA-256'
  ];
  const rows = [];
  const targetSboms = sbomId
    ? state.sboms.filter((s) => s.id === sbomId)
    : state.products.map((p) => getLatestSbomForProduct(state, p.id)).filter(Boolean);

  for (const sbom of targetSboms) {
    const product = state.products.find((p) => p.id === sbom.productId) || { id: sbom.productId, name: sbom.productId };
    for (const c of (sbom.components || [])) {
      rows.push([
        product.id,
        product.name,
        sbom.id,
        sbom.releaseVersion,
        c.name,
        c.version,
        c.ecosystem,
        c.purl,
        c.supplier,
        c.licenseExpression,
        c.direct ? 'YES' : 'NO',
        (c.hashes && c.hashes.sha256) || ''
      ]);
    }
  }
  return toBomCsvBuffer(headers, rows);
}

function exportVexLedgerCsvBuffer(state) {
  const headers = [
    'VEX ID',
    'Product ID',
    'Release Version',
    'CVE ID',
    'Affected PURL',
    'Status',
    'Justification',
    'Impact Statement',
    'Authored By',
    'Sealed',
    'Sealed By',
    'Certificate Fingerprint'
  ];
  const rows = (state.vexStatements || []).map((v) => [
    v.id,
    v.productId,
    v.releaseVersion,
    v.cveId,
    v.affectedPurl,
    v.status,
    v.justification || '',
    v.impactStatement || '',
    v.authoredBy,
    v.sealed ? 'YES' : 'NO',
    v.sealedBy || '',
    v.certificateFingerprint || ''
  ]);
  return toBomCsvBuffer(headers, rows);
}

function generateNoticeTxt(state, sbomId) {
  const sbom = state.sboms.find((s) => s.id === sbomId);
  if (!sbom) {
    throw Object.assign(new Error(`SBOM not found: ${sbomId}`), { statusCode: 404, code: 'SBOM_NOT_FOUND' });
  }
  const product = state.products.find((p) => p.id === sbom.productId);
  const lines = [
    '==============================================================================',
    `THIRD-PARTY OPEN-SOURCE SOFTWARE ATTRIBUTION NOTICE`,
    `Product: ${product.name} (${sbom.releaseVersion})`,
    `Organization: ${state.org.name}`,
    `SBOM ID: ${sbom.id} | Canonical SHA-256: ${sbom.canonicalDigest}`,
    `Generated: ${new Date().toISOString()}`,
    '==============================================================================',
    '',
    'This software product incorporates the following third-party open-source components:',
    ''
  ];

  const sorted = [...(sbom.components || [])].sort((a, b) => a.name.localeCompare(b.name));
  sorted.forEach((c, idx) => {
    lines.push(`${idx + 1}. ${c.name} @ ${c.version}`);
    lines.push(`   License:  ${c.licenseExpression || 'NOASSERTION'}`);
    lines.push(`   PURL:     ${c.purl}`);
    if (c.supplier) lines.push(`   Supplier: ${c.supplier}`);
    if (c.homepage) lines.push(`   Homepage: ${c.homepage}`);
    if (c.hashes && c.hashes.sha256) lines.push(`   SHA-256:  ${c.hashes.sha256}`);
    lines.push('');
  });

  if (sbom.attestation) {
    lines.push('------------------------------------------------------------------------------');
    lines.push(`Cryptographic Attestation (SBAT1): ${sbom.attestation.fingerprint}`);
    lines.push(`Attested By: ${sbom.attestation.attestedBy} at ${sbom.attestation.attestedAt}`);
    lines.push('------------------------------------------------------------------------------');
  }
  return `${lines.join('\n')}\n`;
}

function exportComplianceDossierHtml(state) {
  const posture = computeCompliancePosture(state);
  const auditCheck = verifyAuditChain(state.auditLog);

  const productRows = posture.productMatrix.map((row) => `
    <tr>
      <td><strong>${escapeHtml(row.name)}</strong><br><small>${escapeHtml(row.productId)} · ${escapeHtml(row.distributionModel)}</small></td>
      <td>${escapeHtml(row.releaseVersion || '—')}</td>
      <td>${row.ntiaScore}/100</td>
      <td>${row.attested ? 'Sealed (SBAT1)' : 'Unattested'}</td>
      <td>${row.licenseDenied}</td>
      <td>${row.unresolvedKev} KEV / ${row.unresolvedCritical} Crit</td>
      <td><span class="badge ${row.gateStatus === 'PASS' ? 'pass' : 'fail'}">${escapeHtml(row.gateStatus)}</span></td>
    </tr>
  `).join('');

  const vexRows = (state.vexStatements || []).filter((v) => v.sealed).map((v) => `
    <tr>
      <td>${escapeHtml(v.id)}</td>
      <td>${escapeHtml(v.cveId)}</td>
      <td>${escapeHtml(v.productId)}</td>
      <td>${escapeHtml(v.status)}</td>
      <td>${escapeHtml(v.justification || '—')}</td>
      <td>${escapeHtml(v.impactStatement || '—')}</td>
      <td><code>${escapeHtml(v.certificateFingerprint || '')}</code></td>
    </tr>
  `).join('');

  const waiverRows = (state.licenseWaivers || []).filter((w) => w.status === 'APPROVED').map((w) => `
    <tr>
      <td>${escapeHtml(w.id)}</td>
      <td>${escapeHtml(w.productId)}</td>
      <td>${escapeHtml(w.componentName || w.purl)}</td>
      <td>${escapeHtml(w.licenseId)}</td>
      <td>${escapeHtml(w.approvedBy || '')}</td>
      <td>${escapeHtml(w.expiresAt)}</td>
      <td><code>${escapeHtml(w.certificateFingerprint || '')}</code></td>
    </tr>
  `).join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>${escapeHtml(state.org.name)} — EU CRA &amp; EO 14028 Supply-Chain Compliance Dossier</title>
<style>
  body { font-family: system-ui, -apple-system, Segoe UI, sans-serif; color: #0f172a; margin: 32px auto; max-width: 960px; line-height: 1.5; }
  h1, h2 { color: #0f172a; border-bottom: 2px solid #e2e8f0; padding-bottom: 6px; }
  .meta { background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 8px; padding: 14px 18px; margin-bottom: 20px; }
  .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 16px 0 24px; }
  .card { border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px; background: #fff; }
  .score { font-size: 26px; font-weight: 700; color: #0284c7; }
  table { width: 100%; border-collapse: collapse; margin: 12px 0 24px; font-size: 13px; }
  th, td { border: 1px solid #cbd5e1; padding: 8px; text-align: left; vertical-align: top; }
  th { background: #f1f5f9; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-weight: 600; font-size: 11px; }
  .badge.pass { background: #dcfce7; color: #166534; }
  .badge.fail { background: #fee2e2; color: #991b1b; }
  code { font-family: ui-monospace, Consolas, monospace; font-size: 11px; }
  @media print { body { margin: 12px; } }
</style>
</head>
<body>
  <h1>Software Supply-Chain Compliance Dossier (EU CRA / EO 14028 / OpenChain)</h1>
  <div class="meta">
    <strong>Organization:</strong> ${escapeHtml(state.org.name)} (${escapeHtml(state.org.slug)})<br>
    <strong>Security Contact:</strong> ${escapeHtml(state.org.securityEmail)}<br>
    <strong>Overall Readiness:</strong> ${posture.overallScore}/100 (Grade ${escapeHtml(posture.grade)})<br>
    <strong>Audit Chain Integrity:</strong> ${auditCheck.valid ? 'VERIFIED' : 'BROKEN'} (${auditCheck.checked} entries · head <code>${escapeHtml(String(auditCheck.headHash || '').slice(0, 16))}</code>)<br>
    <strong>Generated At:</strong> ${escapeHtml(posture.computedAt)}
  </div>

  <div class="grid">
    <div class="card"><div>EU CRA</div><div class="score">${posture.frameworks.euCra.score}%</div><small>${escapeHtml(posture.frameworks.euCra.status)}</small></div>
    <div class="card"><div>EO 14028 / NTIA</div><div class="score">${posture.frameworks.eo14028.score}%</div><small>${escapeHtml(posture.frameworks.eo14028.status)}</small></div>
    <div class="card"><div>ISO 5230 OpenChain</div><div class="score">${posture.frameworks.openChain.score}%</div><small>${escapeHtml(posture.frameworks.openChain.status)}</small></div>
    <div class="card"><div>SOC 2 CC8.1</div><div class="score">${posture.frameworks.soc2Cc81.score}%</div><small>${escapeHtml(posture.frameworks.soc2Cc81.status)}</small></div>
  </div>

  <h2>1. Product SBOM &amp; Release Gate Matrix</h2>
  <table>
    <thead>
      <tr><th>Product</th><th>Release</th><th>NTIA Score</th><th>Attestation</th><th>License Denies</th><th>Vulns</th><th>Gate</th></tr>
    </thead>
    <tbody>${productRows || '<tr><td colspan="7">No products registered</td></tr>'}</tbody>
  </table>

  <h2>2. Cryptographically Sealed VEX Statements (SBVX1)</h2>
  <table>
    <thead>
      <tr><th>VEX ID</th><th>CVE</th><th>Product</th><th>Status</th><th>Justification</th><th>Impact Statement</th><th>Ed25519 Fingerprint</th></tr>
    </thead>
    <tbody>${vexRows || '<tr><td colspan="7">No sealed VEX statements</td></tr>'}</tbody>
  </table>

  <h2>3. Approved Legal License Waivers (SBLW1)</h2>
  <table>
    <thead>
      <tr><th>Waiver ID</th><th>Product</th><th>Component</th><th>License</th><th>Approved By</th><th>Expires At</th><th>Ed25519 Fingerprint</th></tr>
    </thead>
    <tbody>${waiverRows || '<tr><td colspan="7">No active waivers</td></tr>'}</tbody>
  </table>
</body>
</html>`;
}

function exportPrometheusMetrics(state) {
  const posture = computeCompliancePosture(state);
  const lines = [
    '# HELP sbomforge_compliance_overall_score Overall supply-chain compliance score (0-100)',
    '# TYPE sbomforge_compliance_overall_score gauge',
    `sbomforge_compliance_overall_score ${posture.overallScore}`,
    '# HELP sbomforge_framework_score Framework readiness score by standard',
    '# TYPE sbomforge_framework_score gauge',
    `sbomforge_framework_score{framework="eu_cra"} ${posture.frameworks.euCra.score}`,
    `sbomforge_framework_score{framework="eo_14028"} ${posture.frameworks.eo14028.score}`,
    `sbomforge_framework_score{framework="openchain"} ${posture.frameworks.openChain.score}`,
    `sbomforge_framework_score{framework="soc2_cc81"} ${posture.frameworks.soc2Cc81.score}`,
    '# HELP sbomforge_products_total Registered software products',
    '# TYPE sbomforge_products_total gauge',
    `sbomforge_products_total ${posture.kpis.totalProducts}`,
    '# HELP sbomforge_sboms_total Stored SBOM releases',
    '# TYPE sbomforge_sboms_total gauge',
    `sbomforge_sboms_total ${posture.kpis.totalSboms}`,
    '# HELP sbomforge_components_total Components across latest product SBOMs',
    '# TYPE sbomforge_components_total gauge',
    `sbomforge_components_total ${posture.kpis.totalComponents}`,
    '# HELP sbomforge_ntia_score_avg Average NTIA minimum elements score',
    '# TYPE sbomforge_ntia_score_avg gauge',
    `sbomforge_ntia_score_avg ${posture.kpis.avgNtiaScore}`,
    '# HELP sbomforge_license_violations_open Unwaived license policy violations',
    '# TYPE sbomforge_license_violations_open gauge',
    `sbomforge_license_violations_open ${posture.kpis.openLicenseViolations}`,
    '# HELP sbomforge_kev_unresolved Unresolved CISA KEV vulnerabilities',
    '# TYPE sbomforge_kev_unresolved gauge',
    `sbomforge_kev_unresolved ${posture.kpis.unresolvedKev}`,
    '# HELP sbomforge_cra_sla_breaches EU CRA 24h early-warning SLA breaches',
    '# TYPE sbomforge_cra_sla_breaches gauge',
    `sbomforge_cra_sla_breaches ${posture.kpis.craSlaBreaches}`,
    '# HELP sbomforge_audit_chain_valid Audit chain integrity (1=valid, 0=broken)',
    '# TYPE sbomforge_audit_chain_valid gauge',
    `sbomforge_audit_chain_valid ${posture.kpis.auditChainValid ? 1 : 0}`
  ];
  return `${lines.join('\n')}\n`;
}

function exportForensicBundle(state) {
  const posture = computeCompliancePosture(state);
  const auditVerification = verifyAuditChain(state.auditLog);
  const publicJwks = {
    keys: (state.crypto.signingKeys || []).map((k) => ({
      kid: k.kid,
      kty: k.kty,
      crv: k.crv,
      alg: k.alg,
      use: k.use,
      x: k.x,
      createdAt: k.createdAt
    }))
  };
  return {
    schema: 'sbomforge.forensic_bundle.v1',
    exportedAt: new Date().toISOString(),
    organization: state.org,
    posture,
    jwks: publicJwks,
    auditVerification,
    auditLog: state.auditLog,
    products: state.products,
    sboms: state.sboms.map((s) => ({
      id: s.id,
      productId: s.productId,
      releaseVersion: s.releaseVersion,
      sourceFormat: s.sourceFormat,
      canonicalDigest: s.canonicalDigest,
      ntia: s.ntia,
      componentCount: s.components.length,
      attestation: s.attestation,
      createdAt: s.createdAt
    })),
    licenseWaivers: state.licenseWaivers.map((w) => ({
      ...w,
      internalLegalMemo: undefined
    })),
    vexStatements: state.vexStatements.map((v) => ({
      ...v,
      internalTriageNotes: undefined
    }))
  };
}

module.exports = {
  exportComponentsCsvBuffer,
  exportVexLedgerCsvBuffer,
  generateNoticeTxt,
  exportComplianceDossierHtml,
  exportPrometheusMetrics,
  exportForensicBundle
};
