import { verifyAuditChain } from './security.js';

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

// Formula-Injection Neutralization for Excel/Sheets CSV exports
function csvCell(val) {
  let s = String(val ?? '');
  let formulaNeutralized = false;
  if (/^[=+\-@\t\r]/.test(s)) {
    s = `'${s}`;
    formulaNeutralized = true;
  }
  if (formulaNeutralized || /[",\r\n]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

export function exportInspectionsCsv(inspections) {
  const headers = [
    'ID',
    'Timestamp',
    'TenantID',
    'Type',
    'Decision',
    'RiskScore',
    'Categories',
    'PiiEntitiesCount',
    'CanaryLeaked',
    'SchemaValid',
    'RouteName',
    'Model',
    'Tokens',
    'EstCostUSD',
    'LatencyMs',
    'Summary'
  ];
  const lines = [headers.join(',')];
  for (const row of (inspections || [])) {
    lines.push([
      row.id,
      row.ts,
      row.tenantId,
      row.type,
      row.decision,
      row.riskScore ?? 0,
      (row.categories || []).join('|'),
      row.piiCount ?? 0,
      row.canaryLeaked ? 'YES' : 'NO',
      row.schemaValid === null || row.schemaValid === undefined ? 'N/A' : (row.schemaValid ? 'PASS' : 'FAIL'),
      row.routeName || '',
      row.model || '',
      row.totalTokens ?? 0,
      row.estCostUsd ?? 0,
      row.latencyMs ?? 0,
      row.summary || ''
    ].map(csvCell).join(','));
  }
  // UTF-8 BOM (EF BB BF) for instant Excel UTF-8 rendering
  return Buffer.concat([Buffer.from([0xEF, 0xBB, 0xBF]), Buffer.from(lines.join('\r\n') + '\r\n', 'utf8')]);
}

export function exportPrometheusMetrics(store) {
  const inspections = store.state.inspections || [];
  const total = inspections.length;
  const blocked = inspections.filter((i) => i.decision === 'BLOCK').length;
  const warned = inspections.filter((i) => i.decision === 'WARN').length;
  const allowed = inspections.filter((i) => i.decision === 'ALLOW').length;
  const piiTotal = inspections.reduce((sum, i) => sum + (Number(i.piiCount) || 0), 0);
  const canaryLeaks = inspections.filter((i) => i.canaryLeaked).length;
  const schemaFailures = inspections.filter((i) => i.schemaValid === false).length;
  const failovers = inspections.filter((i) => i.failoverOccurred).length;
  const totalTokens = inspections.reduce((sum, i) => sum + (Number(i.totalTokens) || 0), 0);
  const activeVaults = (store.state.vaultSessions || []).filter((v) => !v.burnedAt && new Date(v.expiresAt).getTime() > Date.now()).length;
  const openCircuits = (store.state.routes || []).filter((r) => r.circuit?.state === 'OPEN').length;
  const auditVerify = verifyAuditChain(store.state.auditLog || []);

  const lines = [
    '# HELP promptguard_inspections_total Total AI firewall & proxy inspections processed',
    '# TYPE promptguard_inspections_total counter',
    `promptguard_inspections_total ${total}`,
    '# HELP promptguard_decisions_total Breakdown of firewall decisions',
    '# TYPE promptguard_decisions_total counter',
    `promptguard_decisions_total{decision="ALLOW"} ${allowed}`,
    `promptguard_decisions_total{decision="WARN"} ${warned}`,
    `promptguard_decisions_total{decision="BLOCK"} ${blocked}`,
    '# HELP promptguard_pii_entities_scrubbed_total Total PII and secret entities tokenized, masked, or blocked',
    '# TYPE promptguard_pii_entities_scrubbed_total counter',
    `promptguard_pii_entities_scrubbed_total ${piiTotal}`,
    '# HELP promptguard_canary_leaks_total System prompt canary leak attempts intercepted',
    '# TYPE promptguard_canary_leaks_total counter',
    `promptguard_canary_leaks_total ${canaryLeaks}`,
    '# HELP promptguard_schema_failures_total LLM output JSON schema validation failures',
    '# TYPE promptguard_schema_failures_total counter',
    `promptguard_schema_failures_total ${schemaFailures}`,
    '# HELP promptguard_route_failovers_total Multi-provider upstream failovers executed',
    '# TYPE promptguard_route_failovers_total counter',
    `promptguard_route_failovers_total ${failovers}`,
    '# HELP promptguard_tokens_processed_total Total estimated/actual LLM tokens governed',
    '# TYPE promptguard_tokens_processed_total counter',
    `promptguard_tokens_processed_total ${totalTokens}`,
    '# HELP promptguard_vault_sessions_active Active AES-256-GCM PII vault sessions',
    '# TYPE promptguard_vault_sessions_active gauge',
    `promptguard_vault_sessions_active ${activeVaults}`,
    '# HELP promptguard_routes_circuit_open Upstream routes currently in OPEN circuit breaker state',
    '# TYPE promptguard_routes_circuit_open gauge',
    `promptguard_routes_circuit_open ${openCircuits}`,
    '# HELP promptguard_audit_chain_valid Cryptographic SHA-256 governance audit chain validity (1=valid, 0=tampered)',
    '# TYPE promptguard_audit_chain_valid gauge',
    `promptguard_audit_chain_valid ${auditVerify.valid ? 1 : 0}`
  ];
  return `${lines.join('\n')}\n`;
}

export function exportComplianceReportHtml(store, { tenantId = null } = {}) {
  const inspections = tenantId
    ? store.state.inspections.filter((i) => i.tenantId === tenantId)
    : store.state.inspections;
  const auditVerify = verifyAuditChain(store.state.auditLog || []);
  const tenant = tenantId ? store.state.tenants.find((t) => t.id === tenantId) : null;

  const total = inspections.length;
  const blocked = inspections.filter((i) => i.decision === 'BLOCK').length;
  const warned = inspections.filter((i) => i.decision === 'WARN').length;
  const piiCount = inspections.reduce((s, i) => s + (i.piiCount || 0), 0);
  const canaryLeaks = inspections.filter((i) => i.canaryLeaked).length;
  const blockRate = total ? ((blocked / total) * 100).toFixed(1) : '0.0';

  const rowsHtml = inspections.slice(0, 40).map((i) => `
    <tr>
      <td><code>${escapeHtml(i.id)}</code></td>
      <td>${escapeHtml(i.ts)}</td>
      <td>${escapeHtml(i.tenantId)}</td>
      <td><span class="badge badge-${escapeHtml(String(i.decision).toLowerCase())}">${escapeHtml(i.decision)}</span></td>
      <td>${escapeHtml(i.riskScore ?? 0)}</td>
      <td>${escapeHtml(i.piiCount ?? 0)}</td>
      <td>${escapeHtml((i.categories || []).join(', ') || 'Clean')}</td>
      <td>${escapeHtml(i.summary || '')}</td>
    </tr>
  `).join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<title>PromptGuard AI Governance &amp; OWASP LLM Security Report</title>
<style>
  @page { size: A4; margin: 16mm; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 0; padding: 24px; background: #fff; font-size: 12px; }
  .header { display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #0f172a; padding-bottom: 12px; margin-bottom: 18px; }
  h1 { margin: 0; font-size: 20px; letter-spacing: -0.02em; }
  .subtitle { color: #475569; margin-top: 4px; }
  .seal { padding: 8px 12px; border-radius: 6px; font-weight: 700; font-size: 11px; border: 1px solid ${auditVerify.valid ? '#16a34a' : '#dc2626'}; color: ${auditVerify.valid ? '#15803d' : '#b91c1c'}; background: ${auditVerify.valid ? '#f0fdf4' : '#fef2f2'}; }
  .kpis { display: grid; grid-template-columns: repeat(5, 1fr); gap: 10px; margin-bottom: 20px; }
  .kpi { border: 1px solid #cbd5e1; border-radius: 8px; padding: 10px 12px; }
  .kpi-label { font-size: 10px; text-transform: uppercase; color: #64748b; font-weight: 600; }
  .kpi-val { font-size: 20px; font-weight: 700; margin-top: 4px; }
  table { width: 100%; border-collapse: collapse; margin-top: 10px; }
  th, td { border: 1px solid #e2e8f0; padding: 6px 8px; text-align: left; vertical-align: top; }
  th { background: #f8fafc; font-weight: 700; font-size: 11px; }
  .badge { display: inline-block; padding: 2px 6px; border-radius: 4px; font-weight: 700; font-size: 10px; }
  .badge-allow { background: #dcfce7; color: #166534; }
  .badge-warn { background: #fef9c3; color: #854d0e; }
  .badge-block { background: #fee2e2; color: #991b1b; }
  .footer { margin-top: 20px; padding-top: 10px; border-top: 1px solid #cbd5e1; color: #64748b; font-size: 10px; display: flex; justify-content: space-between; }
</style>
</head>
<body>
  <div class="header">
    <div>
      <h1>PromptGuard AI Security &amp; Governance Evidence Report</h1>
      <div class="subtitle">Scope: ${escapeHtml(tenant ? `${tenant.name} (${tenant.id})` : 'All Enterprise Tenants')} &bull; Generated: ${escapeHtml(new Date().toISOString())}</div>
    </div>
    <div class="seal">SHA-256 AUDIT CHAIN: ${auditVerify.valid ? 'VERIFIED INTACT' : 'INTEGRITY ALERT'} (${auditVerify.total} entries)</div>
  </div>

  <div class="kpis">
    <div class="kpi"><div class="kpi-label">Inspections</div><div class="kpi-val">${total}</div></div>
    <div class="kpi"><div class="kpi-label">Attacks Blocked</div><div class="kpi-val">${blocked} (${blockRate}%)</div></div>
    <div class="kpi"><div class="kpi-label">Warnings</div><div class="kpi-val">${warned}</div></div>
    <div class="kpi"><div class="kpi-label">PII / Secrets Scrubbed</div><div class="kpi-val">${piiCount}</div></div>
    <div class="kpi"><div class="kpi-label">Canary Leaks Caught</div><div class="kpi-val">${canaryLeaks}</div></div>
  </div>

  <h2>Recent Governance Inspection Log (Zero Raw PII Stored)</h2>
  <table>
    <thead>
      <tr>
        <th>ID</th><th>Timestamp</th><th>Tenant</th><th>Decision</th><th>Risk</th><th>PII</th><th>Categories</th><th>Summary</th>
      </tr>
    </thead>
    <tbody>
      ${rowsHtml || '<tr><td colspan="8">No inspections recorded.</td></tr>'}
    </tbody>
  </table>

  <div class="footer">
    <div>PromptGuard Self-Hosted AI Governance Proxy &bull; OWASP LLM01 / LLM02 / LLM06 Controls</div>
    <div>Head Hash: <code>${escapeHtml((auditVerify.headHash || 'GENESIS').slice(0, 24))}...</code></div>
  </div>
</body>
</html>`;
}

export function exportForensicBundle(store) {
  const auditVerify = verifyAuditChain(store.state.auditLog || []);
  return {
    schemaVersion: 'promptguard.forensic.v1',
    exportedAt: new Date().toISOString(),
    auditIntegrity: auditVerify,
    tenants: store.state.tenants.map(({ id, name, plan, dailyTokenLimit, dailyBudgetUsd, activePolicyId, createdAt }) => ({
      id, name, plan, dailyTokenLimit, dailyBudgetUsd, activePolicyId, createdAt
    })),
    policies: store.state.policies,
    routes: store.state.routes.map(({ apiKey, ...safeRoute }) => ({
      ...safeRoute,
      hasApiKey: Boolean(apiKey)
    })),
    schemas: store.state.schemas,
    vaultSessionsMetadata: store.state.vaultSessions.map(({ envelope, ...meta }) => ({
      ...meta,
      encryptedAlg: envelope?.alg || 'aes-256-gcm'
    })),
    inspections: store.state.inspections,
    auditLog: store.state.auditLog
  };
}
