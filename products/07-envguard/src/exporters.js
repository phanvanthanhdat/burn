import { csvCell, escapeHtml } from './security.js';

/**
 * Generates a formula-injection-safe UTF-8 BOM CSV of the tamper-evident audit ledger.
 */
export function buildAuditCsv(auditLog) {
  const headers = ['Seq', 'Timestamp', 'Actor', 'Action', 'ResourceType', 'ResourceId', 'ProjectId', 'Env', 'IP', 'Hash'];
  const lines = [headers.map(csvCell).join(',')];
  for (const e of auditLog) {
    lines.push([
      e.seq,
      e.timestamp,
      e.actor,
      e.action,
      e.resourceType,
      e.resourceId,
      e.projectId || '',
      e.env || '',
      e.ip || '',
      e.hash
    ].map(csvCell).join(','));
  }
  return `\uFEFF${lines.join('\r\n')}\r\n`;
}

/**
 * Generates a formula-injection-safe UTF-8 BOM CSV of Secret Rotation Compliance.
 */
export function buildRotationCsv(radar) {
  const headers = ['Project', 'Environment', 'Key', 'Version', 'RotationPolicyDays', 'AgeDays', 'DaysRemaining', 'Status', 'LastRotatedAt'];
  const lines = [headers.map(csvCell).join(',')];
  for (const item of radar.items) {
    lines.push([
      item.projectSlug,
      item.env,
      item.key,
      `v${item.version}`,
      item.rotationDays,
      item.ageDays,
      item.daysRemaining,
      item.status,
      item.lastRotatedAt
    ].map(csvCell).join(','));
  }
  return `\uFEFF${lines.join('\r\n')}\r\n`;
}

/**
 * Generates Prometheus text-format operational metrics.
 */
export function buildPrometheusMetrics(store) {
  const ov = store.getOverview();
  const k = ov.kpis;
  const lines = [
    '# HELP envguard_projects_total Total managed vault projects',
    '# TYPE envguard_projects_total gauge',
    `envguard_projects_total ${k.projects}`,
    '# HELP envguard_environments_total Total project environments',
    '# TYPE envguard_environments_total gauge',
    `envguard_environments_total ${k.environments}`,
    '# HELP envguard_secrets_total Total encrypted secrets in vault',
    '# TYPE envguard_secrets_total gauge',
    `envguard_secrets_total ${k.totalSecrets}`,
    '# HELP envguard_rotations_overdue_total Secrets exceeding their rotation SLA',
    '# TYPE envguard_rotations_overdue_total gauge',
    `envguard_rotations_overdue_total ${k.overdueRotations}`,
    '# HELP envguard_rotations_due_soon_total Secrets due for rotation within 14 days',
    '# TYPE envguard_rotations_due_soon_total gauge',
    `envguard_rotations_due_soon_total ${k.dueSoonRotations}`,
    '# HELP envguard_service_tokens_active Active scoped service tokens',
    '# TYPE envguard_service_tokens_active gauge',
    `envguard_service_tokens_active ${k.activeTokens}`,
    '# HELP envguard_ephemeral_shares_active Active unburned ephemeral secret drops',
    '# TYPE envguard_ephemeral_shares_active gauge',
    `envguard_ephemeral_shares_active ${k.activeShares}`,
    '# HELP envguard_ephemeral_shares_burned Burned ephemeral secret drops',
    '# TYPE envguard_ephemeral_shares_burned counter',
    `envguard_ephemeral_shares_burned ${k.burnedShares}`,
    '# HELP envguard_audit_entries_total Total SHA-256 chained audit log entries',
    '# TYPE envguard_audit_entries_total counter',
    `envguard_audit_entries_total ${k.auditEntries}`,
    '# HELP envguard_audit_chain_valid Whether the SHA-256 audit chain integrity check passes (1=valid, 0=tampered)',
    '# TYPE envguard_audit_chain_valid gauge',
    `envguard_audit_chain_valid ${k.auditChainValid ? 1 : 0}`,
    '# HELP envguard_keyring_kek_version Current Master Key Encryption Key version',
    '# TYPE envguard_keyring_kek_version gauge',
    `envguard_keyring_kek_version ${ov.keyring.activeKekVersion}`
  ];
  return `${lines.join('\n')}\n`;
}

/**
 * Generates a Zero-Plaintext Forensic Security Audit Bundle (JSON).
 */
export function buildForensicBundle(store) {
  const ov = store.getOverview();
  return {
    product: 'EnvGuard',
    bundleType: 'FORENSIC_SECURITY_AUDIT',
    generatedAt: new Date().toISOString(),
    zeroPlaintextGuarantee: true,
    keyring: ov.keyring,
    auditVerification: ov.auditVerification,
    kpis: ov.kpis,
    projects: store.listProjects(),
    rotationRadar: ov.rotationRadar,
    activeTokens: store.listTokens(),
    ephemeralShares: store.listShares(),
    auditChain: store.state.auditLog
  };
}

/**
 * Generates a Printable A4 Executive Security & Secret Hygiene Compliance Report (XSS-safe HTML).
 * Strictly contains ZERO plaintext secret values.
 */
export function buildComplianceReportHtml(store) {
  const ov = store.getOverview();
  const projects = store.listProjects();
  const generatedAt = new Date().toISOString();
  const chainBadge = ov.auditVerification.valid
    ? '<span class="badge ok">SHA-256 CHAIN VERIFIED</span>'
    : '<span class="badge err">CHAIN TAMPER DETECTED</span>';

  const projectRows = projects.map((p) => `
    <tr>
      <td><strong>${escapeHtml(p.name)}</strong><br><small>${escapeHtml(p.slug)}</small></td>
      <td>${escapeHtml(p.clientName || 'Internal')}</td>
      <td>${escapeHtml(p.environments.join(', '))}</td>
      <td>${escapeHtml(p.totalSecrets)}</td>
      <td><code>DEK v${escapeHtml(p.dek.dekVersion)} / KEK v${escapeHtml(p.dek.kekVersion)}</code><br><small>${escapeHtml(p.dek.fingerprint)}</small></td>
    </tr>
  `).join('');

  const radarRows = ov.rotationRadar.items.slice(0, 25).map((r) => `
    <tr>
      <td>${escapeHtml(r.projectSlug)}</td>
      <td>${escapeHtml(r.env)}</td>
      <td><code>${escapeHtml(r.key)}</code></td>
      <td>${escapeHtml(r.ageDays)}d / ${escapeHtml(r.rotationDays)}d</td>
      <td><span class="badge ${r.status === 'OVERDUE' ? 'err' : r.status === 'DUE_SOON' ? 'warn' : 'ok'}">${escapeHtml(r.status)}</span></td>
    </tr>
  `).join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>EnvGuard Security & Secret Hygiene Compliance Report</title>
<style>
  @page { size: A4; margin: 18mm; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 0; padding: 24px; background: #fff; line-height: 1.5; }
  .header { display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #0f172a; padding-bottom: 14px; margin-bottom: 20px; }
  h1 { margin: 0; font-size: 22px; }
  .subtitle { color: #475569; font-size: 13px; margin-top: 4px; }
  .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 20px; }
  .card { border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px; background: #f8fafc; }
  .card .label { font-size: 11px; text-transform: uppercase; color: #64748b; font-weight: 700; }
  .card .val { font-size: 22px; font-weight: 800; margin-top: 4px; }
  h2 { font-size: 15px; margin: 22px 0 8px; border-bottom: 1px solid #e2e8f0; padding-bottom: 4px; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; margin-bottom: 16px; }
  th, td { border: 1px solid #e2e8f0; padding: 8px 10px; text-align: left; }
  th { background: #f1f5f9; font-weight: 700; }
  .badge { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }
  .badge.ok { background: #dcfce7; color: #166534; }
  .badge.warn { background: #fef3c7; color: #92400e; }
  .badge.err { background: #fee2e2; color: #991b1b; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; background: #f1f5f9; padding: 1px 4px; border-radius: 4px; }
  .footer { margin-top: 28px; font-size: 11px; color: #64748b; border-top: 1px solid #e2e8f0; padding-top: 10px; display: flex; justify-content: space-between; }
  @media print { .no-print { display: none; } body { padding: 0; } }
</style>
</head>
<body>
  <div class="header">
    <div>
      <h1>EnvGuard — Secret Vault Compliance Certificate</h1>
      <div class="subtitle">AES-256-GCM Envelope Encryption • Zero-Plaintext Audit Report • Generated ${escapeHtml(generatedAt)}</div>
    </div>
    <div>${chainBadge}</div>
  </div>

  <div class="grid">
    <div class="card"><div class="label">Encrypted Projects</div><div class="val">${escapeHtml(ov.kpis.projects)}</div></div>
    <div class="card"><div class="label">Encrypted Secrets</div><div class="val">${escapeHtml(ov.kpis.totalSecrets)}</div></div>
    <div class="card"><div class="label">Overdue Rotations</div><div class="val">${escapeHtml(ov.kpis.overdueRotations)}</div></div>
    <div class="card"><div class="label">Active KEK Version</div><div class="val">v${escapeHtml(ov.keyring.activeKekVersion)}</div></div>
  </div>

  <h2>1. Cryptographic Envelope Summary</h2>
  <p style="font-size:13px;">
    All environment secrets are encrypted at rest with per-project 256-bit Data Encryption Keys (DEKs) using <strong>AES-256-GCM</strong> with AAD binding (project + environment + key + version), wrapped under Master KEK <code>v${escapeHtml(ov.keyring.activeKekVersion)}</code> (fingerprint <code>${escapeHtml(ov.keyring.fingerprint)}</code>). Audit head hash: <code>${escapeHtml(ov.auditVerification.headHash)}</code> (${escapeHtml(ov.auditVerification.checked)} entries verified).
  </p>

  <h2>2. Vault Projects & Key Envelopes</h2>
  <table>
    <thead><tr><th>Project</th><th>Client</th><th>Environments</th><th>Secrets</th><th>Envelope Key</th></tr></thead>
    <tbody>${projectRows || '<tr><td colspan="5">No projects registered.</td></tr>'}</tbody>
  </table>

  <h2>3. Secret Rotation SLA Compliance</h2>
  <table>
    <thead><tr><th>Project</th><th>Env</th><th>Key</th><th>Age / Policy</th><th>Status</th></tr></thead>
    <tbody>${radarRows || '<tr><td colspan="5">No rotation-tracked secrets.</td></tr>'}</tbody>
  </table>

  <div class="footer">
    <span>EnvGuard Zero-Knowledge .env Vault • Strictly Zero Plaintext Values Exported</span>
    <button class="no-print" onclick="window.print()">Print / Save PDF</button>
  </div>
</body>
</html>`;
}
