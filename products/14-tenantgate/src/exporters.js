import { csvCell, escapeHtml, verifyAuditChain } from './security.js';

export function buildPrometheusMetrics(state) {
  const activeSessions = state.sessions.filter((s) => !s.revokedAt && Date.parse(s.expiresAt) > Date.now()).length;
  const activeUsers = state.users.filter((u) => u.active !== false).length;
  const inactiveUsers = state.users.length - activeUsers;
  const activeImp = state.impersonations.filter((i) => i.status === 'active').length;
  const pendingImp = state.impersonations.filter((i) => i.status === 'pending').length;
  const chain = verifyAuditChain(state.auditLog);

  const lines = [
    '# HELP tenantgate_tenants_total Total configured B2B enterprise tenants',
    '# TYPE tenantgate_tenants_total gauge',
    `tenantgate_tenants_total ${state.tenants.length}`,
    '# HELP tenantgate_sso_connections_total Total configured SAML/OIDC SSO connections',
    '# TYPE tenantgate_sso_connections_total gauge',
    `tenantgate_sso_connections_total ${state.ssoConnections.length}`,
    '# HELP tenantgate_users_total Directory users by active state',
    '# TYPE tenantgate_users_total gauge',
    `tenantgate_users_total{state="active"} ${activeUsers}`,
    `tenantgate_users_total{state="inactive"} ${inactiveUsers}`,
    '# HELP tenantgate_sessions_active Active non-revoked SSO sessions',
    '# TYPE tenantgate_sessions_active gauge',
    `tenantgate_sessions_active ${activeSessions}`,
    '# HELP tenantgate_sso_logins_total Cumulative SSO authentication attempts by outcome',
    '# TYPE tenantgate_sso_logins_total counter',
    `tenantgate_sso_logins_total{outcome="success"} ${state.metrics.ssoLoginsSucceeded}`,
    `tenantgate_sso_logins_total{outcome="failure"} ${state.metrics.ssoLoginsFailed}`,
    '# HELP tenantgate_scim_operations_total Cumulative SCIM 2.0 provisioning operations',
    '# TYPE tenantgate_scim_operations_total counter',
    `tenantgate_scim_operations_total{op="provision"} ${state.metrics.scimProvisions}`,
    `tenantgate_scim_operations_total{op="deprovision"} ${state.metrics.scimDeprovisions}`,
    `tenantgate_scim_operations_total{op="group_sync"} ${state.metrics.scimGroupSyncs}`,
    '# HELP tenantgate_policy_checks_total Cumulative RBAC/ReBAC policy checks by decision',
    '# TYPE tenantgate_policy_checks_total counter',
    `tenantgate_policy_checks_total{decision="allow"} ${state.metrics.policyChecksAllowed}`,
    `tenantgate_policy_checks_total{decision="deny"} ${state.metrics.policyChecksDenied}`,
    '# HELP tenantgate_impersonation_sessions Active and pending support impersonation sessions',
    '# TYPE tenantgate_impersonation_sessions gauge',
    `tenantgate_impersonation_sessions{status="active"} ${activeImp}`,
    `tenantgate_impersonation_sessions{status="pending"} ${pendingImp}`,
    '# HELP tenantgate_audit_chain_valid SHA-256 tamper-evident audit chain integrity (1=valid, 0=broken)',
    '# TYPE tenantgate_audit_chain_valid gauge',
    `tenantgate_audit_chain_valid ${chain.valid ? 1 : 0}`,
    '# HELP tenantgate_audit_entries_total Total entries in tamper-evident audit ledger',
    '# TYPE tenantgate_audit_entries_total counter',
    `tenantgate_audit_entries_total ${state.auditLog.length}`,
    '# HELP tenantgate_webhook_deliveries_total Total outbound webhook deliveries',
    '# TYPE tenantgate_webhook_deliveries_total counter',
    `tenantgate_webhook_deliveries_total ${state.metrics.webhookDeliveriesTotal}`
  ];
  return `${lines.join('\n')}\n`;
}

export function buildAuditCsv(auditLog = []) {
  const headers = ['Seq', 'Timestamp', 'TenantId', 'Category', 'Action', 'Actor', 'ResourceType', 'ResourceId', 'Summary', 'SHA256Hash'];
  const rows = [headers.map(csvCell).join(',')];
  for (const e of auditLog) {
    rows.push(
      [
        e.seq,
        e.ts,
        e.tenantId || '',
        e.category || 'system',
        e.action,
        e.actor,
        e.resourceType || '',
        e.resourceId || '',
        e.summary || '',
        e.hash
      ]
        .map(csvCell)
        .join(',')
    );
  }
  return `\uFEFF${rows.join('\r\n')}\r\n`;
}

export function buildUsersCsv(users = [], tenantsById = new Map()) {
  const headers = ['UserId', 'Tenant', 'Email', 'FirstName', 'LastName', 'Active', 'Source', 'Roles', 'Groups', 'CreatedAt'];
  const rows = [headers.map(csvCell).join(',')];
  for (const u of users) {
    rows.push(
      [
        u.id,
        tenantsById.get(u.tenantId)?.name || u.tenantId,
        u.email,
        u.firstName || '',
        u.lastName || '',
        u.active !== false ? 'ACTIVE' : 'DEPROVISIONED',
        u.source || 'manual',
        (u.roles || []).join('; '),
        (u.groups || []).join('; '),
        u.createdAt
      ]
        .map(csvCell)
        .join(',')
    );
  }
  return `\uFEFF${rows.join('\r\n')}\r\n`;
}

export function buildComplianceHtmlReport(state, tenantFilterId = null) {
  const chain = verifyAuditChain(state.auditLog);
  const tenants = tenantFilterId
    ? state.tenants.filter((t) => t.id === tenantFilterId)
    : state.tenants;
  const tenantIds = new Set(tenants.map((t) => t.id));
  const users = state.users.filter((u) => tenantIds.has(u.tenantId));
  const conns = state.ssoConnections.filter((c) => tenantIds.has(c.tenantId));
  const imps = state.impersonations.filter((i) => tenantIds.has(i.tenantId)).slice(0, 30);
  const audits = state.auditLog.filter((a) => !tenantFilterId || a.tenantId === tenantFilterId).slice(-40).reverse();

  const tenantRows = tenants
    .map((t) => {
      const tConns = conns.filter((c) => c.tenantId === t.id);
      const tUsers = users.filter((u) => u.tenantId === t.id);
      const verifiedDomains = (t.domains || []).filter((d) => d.verified).map((d) => d.domain).join(', ') || 'None';
      return `<tr>
        <td><strong>${escapeHtml(t.name)}</strong><br><small>${escapeHtml(t.slug)}</small></td>
        <td>${escapeHtml(verifiedDomains)}</td>
        <td>${t.enforceSso ? '<span class="badge ok">Enforced</span>' : '<span class="badge warn">Optional</span>'}</td>
        <td>${tConns.map((c) => escapeHtml(`${c.protocol.toUpperCase()} (${c.provider})`)).join(', ') || 'None'}</td>
        <td>${escapeHtml(t.impersonationPolicy || 'approval_required')}</td>
        <td>${tUsers.filter((u) => u.active !== false).length} active / ${tUsers.length} total</td>
      </tr>`;
    })
    .join('');

  const impRows =
    imps.length === 0
      ? '<tr><td colspan="6" style="text-align:center;color:#64748b">No support impersonation sessions recorded.</td></tr>'
      : imps
          .map(
            (i) => `<tr>
          <td><code>${escapeHtml(i.ticketRef)}</code></td>
          <td>${escapeHtml(i.actorEmail)} &rarr; ${escapeHtml(i.targetEmail)}</td>
          <td>${escapeHtml(i.reason)}</td>
          <td>${i.readOnly ? 'Read-Only' : 'Read-Write'} (${i.ttlMinutes}m)</td>
          <td>${escapeHtml(i.approvedBy || 'Pending')}</td>
          <td><span class="badge ${i.status === 'revoked' || i.status === 'expired' ? 'muted' : 'ok'}">${escapeHtml(i.status.toUpperCase())}</span></td>
        </tr>`
          )
          .join('');

  const auditRows = audits
    .map(
      (a) => `<tr>
      <td>#${a.seq}</td>
      <td>${escapeHtml(a.ts)}</td>
      <td><code>${escapeHtml(a.action)}</code></td>
      <td>${escapeHtml(a.actor)}</td>
      <td>${escapeHtml(a.summary)}</td>
      <td><code class="hash">${escapeHtml(String(a.hash).slice(0, 16))}…</code></td>
    </tr>`
    )
    .join('');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>TenantGate — SOC2 CC6.1 / ISO 27001 Identity &amp; Access Evidence Report</title>
  <style>
    @page { size: A4; margin: 16mm; }
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; background: #f8fafc; margin: 0; padding: 24px; }
    .sheet { max-width: 960px; margin: 0 auto; background: #ffffff; border: 1px solid #e2e8f0; border-radius: 10px; padding: 32px; box-shadow: 0 4px 20px rgba(15,23,42,.06); }
    .header { display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #0f172a; padding-bottom: 16px; margin-bottom: 20px; }
    .title { font-size: 22px; font-weight: 800; margin: 0 0 4px; color: #0f172a; }
    .sub { font-size: 13px; color: #475569; margin: 0; }
    .seal { padding: 8px 14px; border-radius: 8px; font-size: 12px; font-weight: 700; border: 1px solid; }
    .seal.valid { background: #ecfdf5; color: #065f46; border-color: #10b981; }
    .seal.invalid { background: #fef2f2; color: #991b1b; border-color: #ef4444; }
    .kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 24px; }
    .kpi { background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px; }
    .kpi-label { font-size: 11px; text-transform: uppercase; letter-spacing: .04em; color: #64748b; }
    .kpi-val { font-size: 22px; font-weight: 800; color: #0f172a; margin-top: 4px; }
    h2 { font-size: 15px; text-transform: uppercase; letter-spacing: .05em; color: #334155; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; margin: 24px 0 12px; }
    table { width: 100%; border-collapse: collapse; font-size: 12px; }
    th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
    th { background: #f1f5f9; font-weight: 700; color: #334155; }
    code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; background: #f1f5f9; padding: 2px 5px; border-radius: 4px; }
    .badge { display: inline-block; padding: 2px 7px; border-radius: 999px; font-size: 10px; font-weight: 700; }
    .badge.ok { background: #dcfce7; color: #166534; }
    .badge.warn { background: #fef3c7; color: #92400e; }
    .badge.muted { background: #e2e8f0; color: #475569; }
    .footer { margin-top: 28px; padding-top: 12px; border-top: 1px solid #e2e8f0; font-size: 11px; color: #64748b; display: flex; justify-content: space-between; }
  </style>
</head>
<body>
  <div class="sheet">
    <div class="header">
      <div>
        <h1 class="title">TenantGate Enterprise Identity &amp; Access Evidence Report</h1>
        <p class="sub">SOC2 CC6.1 / CC6.2 / ISO 27001 A.9 Compliance Attestation &bull; Generated ${escapeHtml(new Date().toISOString())}</p>
      </div>
      <div class="seal ${chain.valid ? 'valid' : 'invalid'}">
        SHA-256 AUDIT CHAIN: ${chain.valid ? 'VERIFIED INTACT' : 'TAMPER DETECTED'}<br>
        <small>Head: ${escapeHtml(String(chain.headHash || 'GENESIS').slice(0, 16))}…</small>
      </div>
    </div>

    <div class="kpis">
      <div class="kpi"><div class="kpi-label">Enterprise Tenants</div><div class="kpi-val">${tenants.length}</div></div>
      <div class="kpi"><div class="kpi-label">Active SSO / SCIM Users</div><div class="kpi-val">${users.filter((u) => u.active !== false).length}</div></div>
      <div class="kpi"><div class="kpi-label">SSO Logins Verified</div><div class="kpi-val">${state.metrics.ssoLoginsSucceeded}</div></div>
      <div class="kpi"><div class="kpi-label">SCIM Deprovisions</div><div class="kpi-val">${state.metrics.scimDeprovisions}</div></div>
    </div>

    <h2>1. Tenant SSO Enforcement &amp; Directory Coverage</h2>
    <table>
      <thead><tr><th>Tenant</th><th>Verified Domains</th><th>SSO Policy</th><th>Connections</th><th>Impersonation Policy</th><th>Directory Users</th></tr></thead>
      <tbody>${tenantRows}</tbody>
    </table>

    <h2>2. Break-Glass Support Impersonation Ledger</h2>
    <table>
      <thead><tr><th>Ticket</th><th>Actor &rarr; Target</th><th>Justification</th><th>Mode / TTL</th><th>Approved By</th><th>Status</th></tr></thead>
      <tbody>${impRows}</tbody>
    </table>

    <h2>3. Tamper-Evident Audit Ledger (Latest Entries)</h2>
    <table>
      <thead><tr><th>Seq</th><th>Timestamp</th><th>Action</th><th>Actor</th><th>Summary</th><th>SHA-256 Hash</th></tr></thead>
      <tbody>${auditRows}</tbody>
    </table>

    <div class="footer">
      <span>TenantGate Self-Hosted Enterprise IAM Broker &bull; Zero-Dependency Cryptographic Attestation</span>
      <span>Total Chain Entries: ${chain.totalEntries}</span>
    </div>
  </div>
</body>
</html>`;
}

export function buildForensicBundle(state) {
  const chain = verifyAuditChain(state.auditLog);
  return {
    schema: 'tenantgate.forensic.v1',
    generatedAt: new Date().toISOString(),
    auditChainVerification: chain,
    jwks: {
      keys: [
        state.signingKeys.active?.publicJwk,
        ...(state.signingKeys.previous || []).map((k) => k.publicJwk)
      ].filter(Boolean)
    },
    summary: {
      tenants: state.tenants.length,
      ssoConnections: state.ssoConnections.length,
      users: state.users.length,
      groups: state.groups.length,
      relationTuples: state.relationTuples.length,
      impersonationSessions: state.impersonations.length,
      auditEntries: state.auditLog.length
    },
    metrics: state.metrics,
    tenants: state.tenants.map((t) => ({
      id: t.id,
      slug: t.slug,
      name: t.name,
      enforceSso: t.enforceSso,
      impersonationPolicy: t.impersonationPolicy,
      domains: t.domains,
      groupRoleMappings: t.groupRoleMappings
    })),
    impersonations: state.impersonations,
    auditLog: state.auditLog
  };
}
