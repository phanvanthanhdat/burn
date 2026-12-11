'use strict';

const { csvSafeCell, escapeHtml } = require('./security');
const { evaluateCertPolicy } = require('./x509-engine');
const { computeBlastRadius } = require('./blast-radius-engine');
const { computeCompliancePosture } = require('./compliance-engine');

const UTF8_BOM = '\uFEFF';

function exportCertificatesCsv(state) {
  const headers = [
    'cert_id', 'common_name', 'category', 'environment', 'issuer_cn',
    'serial_number', 'fingerprint256', 'valid_from', 'valid_to',
    'days_remaining', 'expiry_tier', 'key_alg', 'key_bits',
    'sig_alg', 'risk_score', 'grade', 'blast_radius_score',
    'hourly_impact_usd', 'owner_email'
  ];
  const lines = [headers.map(csvSafeCell).join(',')];
  for (const cert of (state.certificates || [])) {
    const ev = evaluateCertPolicy(cert, cert, state.policy || {});
    const br = computeBlastRadius(state, cert.id);
    lines.push([
      cert.id,
      cert.commonName,
      cert.category,
      cert.environment,
      cert.issuerCn,
      cert.serialNumber,
      cert.fingerprint256,
      cert.validFrom,
      cert.validTo,
      ev.daysRemaining,
      ev.expiryTier,
      cert.publicKeyAlgorithm,
      cert.publicKeyBits || '',
      cert.signatureAlgorithm,
      ev.riskScore,
      ev.grade,
      br ? br.blastRadiusScore : 0,
      br ? br.totalHourlyImpactUsd : 0,
      cert.ownerEmail
    ].map(csvSafeCell).join(','));
  }
  return UTF8_BOM + lines.join('\r\n') + '\r\n';
}

function exportRotationsCsv(state) {
  const headers = [
    'rotation_id', 'cert_id', 'common_name', 'category', 'status',
    'initiated_by', 'initiated_at', 'approved_by', 'completed_at',
    'old_fingerprint256', 'new_fingerprint256', 'cfrc1_fingerprint'
  ];
  const lines = [headers.map(csvSafeCell).join(',')];
  for (const rot of (state.rotations || [])) {
    lines.push([
      rot.id,
      rot.certId,
      rot.commonName,
      rot.category,
      rot.status,
      rot.initiatedBy,
      rot.initiatedAt,
      rot.approvedBy || '',
      rot.completedAt || '',
      rot.oldFingerprint256,
      rot.newFingerprint256 || '',
      rot.certificateFingerprint || ''
    ].map(csvSafeCell).join(','));
  }
  return UTF8_BOM + lines.join('\r\n') + '\r\n';
}

function exportBlastRadiusCsv(state) {
  const headers = [
    'cert_id', 'common_name', 'impact_level', 'blast_radius_score',
    'direct_services', 'transitive_services', 'max_tier',
    'hourly_impact_usd', 'affected_customers', 'spof'
  ];
  const lines = [headers.map(csvSafeCell).join(',')];
  for (const cert of (state.certificates || [])) {
    const br = computeBlastRadius(state, cert.id);
    if (!br) continue;
    lines.push([
      br.certId,
      br.commonName,
      br.impactLevel,
      br.blastRadiusScore,
      br.directCount,
      br.transitiveCount,
      br.maxTier,
      br.totalHourlyImpactUsd,
      br.affectedCustomers,
      br.singlePointOfFailure ? 'YES' : 'NO'
    ].map(csvSafeCell).join(','));
  }
  return UTF8_BOM + lines.join('\r\n') + '\r\n';
}

function exportAuditCsv(state) {
  const headers = ['seq', 'id', 'timestamp', 'action', 'actor', 'target_type', 'target_id', 'prev_hash', 'hash'];
  const lines = [headers.map(csvSafeCell).join(',')];
  for (const e of (state.auditLog || [])) {
    lines.push([
      e.seq, e.id, e.ts, e.action, e.actor, e.targetType, e.targetId, e.prevHash, e.hash
    ].map(csvSafeCell).join(','));
  }
  return UTF8_BOM + lines.join('\r\n') + '\r\n';
}

function exportComplianceJson(state) {
  const posture = computeCompliancePosture(state);
  return {
    standard: 'SOC2 CC6.7 / PCI-DSS 4.0 Req 4.2.1 / ISO 27001 A.8.24 / NIST SP 800-57',
    workspace: state.workspace,
    generatedAt: new Date().toISOString(),
    readinessScore: posture.readinessScore,
    grade: posture.grade,
    counts: posture.counts,
    controls: posture.controls,
    auditIntegrity: posture.auditIntegrity,
    activeSigningKid: state.ed25519Keys[0] ? state.ed25519Keys[0].kid : null
  };
}

function generateAuditPackHtml(state, certId = null) {
  const posture = computeCompliancePosture(state);
  const targetCerts = certId
    ? (state.certificates || []).filter((c) => c.id === certId)
    : (state.certificates || []);

  const certRows = targetCerts.map((c) => {
    const ev = evaluateCertPolicy(c, c, state.policy || {});
    const br = computeBlastRadius(state, c.id);
    return `<tr>
      <td><strong>${escapeHtml(c.commonName)}</strong><br><small>${escapeHtml(c.id)}</small></td>
      <td>${escapeHtml(c.category)}</td>
      <td>${escapeHtml(ev.expiryTier)} (${escapeHtml(ev.daysRemaining)}d)</td>
      <td>${escapeHtml(c.publicKeyAlgorithm)} ${escapeHtml(c.publicKeyBits || '')}b / ${escapeHtml(c.signatureAlgorithm)}</td>
      <td>${escapeHtml(br ? br.impactLevel : 'LOW')} ($${escapeHtml(br ? br.totalHourlyImpactUsd : 0)}/hr)</td>
      <td><code>${escapeHtml(String(c.fingerprint256 || '').slice(0, 23))}...</code></td>
    </tr>`;
  }).join('\n');

  const controlRows = posture.controls.map((ctrl) => `<tr>
    <td><code>${escapeHtml(ctrl.id)}</code></td>
    <td>${escapeHtml(ctrl.framework)}</td>
    <td>${escapeHtml(ctrl.title)}</td>
    <td><strong>${escapeHtml(ctrl.status)}</strong></td>
    <td>${escapeHtml(ctrl.detail)}</td>
  </tr>`).join('\n');

  const rotationRows = (state.rotations || [])
    .filter((r) => !certId || r.certId === certId)
    .slice(0, 20)
    .map((r) => `<tr>
      <td><code>${escapeHtml(r.id)}</code></td>
      <td>${escapeHtml(r.commonName)}</td>
      <td>${escapeHtml(r.status)}</td>
      <td>${escapeHtml(r.initiatedBy)} &rarr; ${escapeHtml(r.approvedBy || 'Pending')}</td>
      <td><code>${escapeHtml(r.certificateFingerprint || 'N/A')}</code></td>
    </tr>`).join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>CertForge PKI Audit Evidence Pack — ${escapeHtml(state.workspace.name)}</title>
<style>
  @page { size: A4; margin: 18mm; }
  body { font-family: system-ui, -apple-system, Segoe UI, sans-serif; color: #0f172a; line-height: 1.45; margin: 24px; }
  h1 { margin: 0 0 6px; font-size: 22px; border-bottom: 2px solid #0284c7; padding-bottom: 8px; }
  h2 { margin-top: 22px; font-size: 15px; color: #0369a1; text-transform: uppercase; letter-spacing: 0.04em; }
  .meta { display: flex; gap: 20px; flex-wrap: wrap; background: #f8fafc; border: 1px solid #cbd5e1; padding: 12px 16px; border-radius: 6px; font-size: 13px; margin: 12px 0 18px; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; margin-top: 8px; }
  th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; vertical-align: top; }
  th { background: #f1f5f9; font-weight: 600; }
  code { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 11px; background: #f1f5f9; padding: 1px 4px; border-radius: 3px; }
  .footer { margin-top: 24px; font-size: 11px; color: #475569; border-top: 1px solid #cbd5e1; padding-top: 8px; }
</style>
</head>
<body>
  <h1>CertForge — PKI &amp; Certificate Lifecycle Audit Evidence Pack</h1>
  <div class="meta">
    <div><strong>Workspace:</strong> ${escapeHtml(state.workspace.name)}</div>
    <div><strong>Compliance Readiness:</strong> ${escapeHtml(posture.readinessScore)}% (Grade ${escapeHtml(posture.grade)})</div>
    <div><strong>Audit Chain:</strong> ${posture.auditIntegrity.valid ? 'VERIFIED' : 'BROKEN'} (${escapeHtml(posture.auditIntegrity.checked)} entries)</div>
    <div><strong>Generated:</strong> ${escapeHtml(new Date().toISOString())}</div>
  </div>

  <h2>1. SOC2 CC6.7 / PCI-DSS 4.0 / ISO 27001 A.8.24 Control Matrix</h2>
  <table>
    <thead><tr><th>Control ID</th><th>Framework</th><th>Control</th><th>Status</th><th>Evidence</th></tr></thead>
    <tbody>${controlRows}</tbody>
  </table>

  <h2>2. Certificate Inventory &amp; Outage Blast-Radius Exposure</h2>
  <table>
    <thead><tr><th>Common Name</th><th>Category</th><th>Expiry Radar</th><th>Cryptography</th><th>Blast Radius</th><th>SHA-256 Fingerprint</th></tr></thead>
    <tbody>${certRows}</tbody>
  </table>

  <h2>3. Dual-Control Rotation Attestation Ledger (Ed25519 CFRC1)</h2>
  <table>
    <thead><tr><th>Rotation ID</th><th>Certificate</th><th>Status</th><th>Dual-Control SoD</th><th>CFRC1 Fingerprint</th></tr></thead>
    <tbody>${rotationRows || '<tr><td colspan="5">No rotations recorded</td></tr>'}</tbody>
  </table>

  <div class="footer">
    Tamper-Evident Audit Chain Head: <code>${escapeHtml(posture.auditIntegrity.headHash || 'GENESIS')}</code> |
    Active Ed25519 Signing Key: <code>${escapeHtml(state.ed25519Keys[0] ? state.ed25519Keys[0].kid : 'N/A')}</code>
  </div>
</body>
</html>`;
}

module.exports = {
  exportCertificatesCsv,
  exportRotationsCsv,
  exportBlastRadiusCsv,
  exportAuditCsv,
  exportComplianceJson,
  generateAuditPackHtml
};
