import { csvCell, escapeHtml } from './security.js';
import { verifyAuditChain } from './audit-chain.js';
import { analyzeExperiment } from './experiments.js';

/**
 * Detects stale / technical-debt flags (untouched for >= staleDays or rolled out to 100% single variation).
 */
export function detectStaleFlags(flags, { environment = 'production', staleDays = 30, nowMs = Date.now() } = {}) {
  const cutoffMs = nowMs - staleDays * 86_400_000;
  const stale = [];

  for (const flag of flags) {
    if (flag.archived) continue;
    const envCfg = flag.environments?.[environment];
    if (!envCfg) continue;

    const updatedMs = new Date(flag.updatedAt || flag.createdAt || nowMs).getTime();
    const ageDays = Math.max(0, Math.floor((nowMs - updatedMs) / 86_400_000));
    const reasons = [];

    if (updatedMs <= cutoffMs) {
      reasons.push(`Untouched for ${ageDays} days (threshold: ${staleDays}d)`);
    }

    const noTargets = !envCfg.targets || envCfg.targets.every((t) => !t.values || t.values.length === 0);
    const noRules = !envCfg.rules || envCfg.rules.length === 0;
    const noPrereqs = !envCfg.prerequisites || envCfg.prerequisites.length === 0;
    const isFixedFallthrough = !envCfg.fallthrough?.rollout;

    if (envCfg.enabled && noTargets && noRules && noPrereqs && isFixedFallthrough && flag.temporary !== false) {
      reasons.push(`100% statically serving "${envCfg.fallthrough?.variationKey}" with no targeting rules — ready for code cleanup`);
    }

    if (reasons.length > 0) {
      stale.push({
        flagKey: flag.key,
        name: flag.name,
        environment,
        ageDays,
        enabled: Boolean(envCfg.enabled),
        version: flag.version || 1,
        reasons
      });
    }
  }
  return stale;
}

/**
 * Formula-Safe UTF-8 BOM CSV export of feature flags & release status across environments.
 */
export function exportFlagsCsv(flags, { environment = 'production', evaluationCounts = {} } = {}) {
  const BOM = '\uFEFF';
  const headers = [
    'Flag Key',
    'Name',
    'Type',
    'Environment',
    'Enabled',
    'Kill Switch',
    'Client-Side Safe',
    'Rules Count',
    'Fallthrough',
    'Version',
    'Evaluations',
    'Tags',
    'Updated At'
  ];

  const rows = [headers.map(csvCell).join(',')];
  for (const f of flags) {
    const envCfg = f.environments?.[environment] || {};
    let fallthroughDesc = envCfg.fallthrough?.variationKey || f.offVariation || '';
    if (envCfg.fallthrough?.rollout?.variations) {
      fallthroughDesc = envCfg.fallthrough.rollout.variations
        .map((v) => `${v.variationKey}:${(Number(v.weight) / (v.weight <= 100 ? 1 : 100)).toFixed(1)}%`)
        .join(' | ');
    }
    const evals = evaluationCounts[`${environment}:${f.key}`] || 0;
    rows.push(
      [
        f.key,
        f.name,
        f.type,
        environment,
        envCfg.enabled ? 'ON' : 'OFF',
        envCfg.killSwitchActive ? 'ACTIVE' : 'CLEAR',
        f.clientSideAvailable ? 'YES' : 'NO',
        (envCfg.rules || []).length,
        fallthroughDesc,
        f.version || 1,
        evals,
        (f.tags || []).join('; '),
        f.updatedAt || ''
      ]
        .map(csvCell)
        .join(',')
    );
  }
  return BOM + rows.join('\r\n') + '\r\n';
}

/**
 * XSS-Safe Printable A4 Release Governance & Compliance Report HTML.
 */
export function exportGovernanceHtml(store, { environment = 'production' } = {}) {
  const flags = store.listFlags();
  const audit = store.getAuditChain();
  const auditVerification = verifyAuditChain(audit);
  const experiments = store.listExperiments().map((exp) =>
    analyzeExperiment(exp, store.getExperimentExposures(exp.id), store.getExperimentConversions(exp.id))
  );
  const stale = detectStaleFlags(flags, { environment });
  const envMeta = store.getEnvironment(environment);

  const flagRows = flags
    .map((f) => {
      const cfg = f.environments?.[environment] || {};
      const statusBadge = cfg.killSwitchActive
        ? '<span class="badge danger">KILL-SWITCH</span>'
        : cfg.enabled
          ? '<span class="badge ok">ENABLED</span>'
          : '<span class="badge muted">OFF</span>';
      return `<tr>
        <td><code>${escapeHtml(f.key)}</code></td>
        <td>${escapeHtml(f.name)}</td>
        <td>${escapeHtml(f.type)}</td>
        <td>${statusBadge}</td>
        <td>${(cfg.rules || []).length}</td>
        <td>v${escapeHtml(f.version || 1)}</td>
        <td>${escapeHtml((f.tags || []).join(', '))}</td>
      </tr>`;
    })
    .join('\n');

  const expRows = experiments
    .map((e) => {
      const winner = e.recommendedWinner ? escapeHtml(e.recommendedWinner) : e.srm.detected ? 'SRM ALERT' : 'Running';
      return `<tr>
        <td>${escapeHtml(e.name)}</td>
        <td><code>${escapeHtml(e.flagKey)}</code></td>
        <td>${escapeHtml(e.status)}</td>
        <td>${escapeHtml(e.totalExposures)}</td>
        <td>${escapeHtml(e.totalConversions)}</td>
        <td>${winner}</td>
      </tr>`;
    })
    .join('\n');

  const auditRows = audit
    .slice(-15)
    .reverse()
    .map(
      (a) => `<tr>
        <td>#${escapeHtml(a.seq)}</td>
        <td>${escapeHtml(a.timestamp)}</td>
        <td>${escapeHtml(a.actor)}</td>
        <td><code>${escapeHtml(a.action)}</code></td>
        <td>${escapeHtml(a.resourceType)}:${escapeHtml(a.resourceId)}</td>
        <td><code>${escapeHtml(a.hash.slice(0, 14))}…</code></td>
      </tr>`
    )
    .join('\n');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>FlagForge Release Governance Report — ${escapeHtml(environment)}</title>
  <style>
    @page { size: A4; margin: 16mm; }
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 0; padding: 24px; background: #fff; font-size: 13px; line-height: 1.5; }
    .header { display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 2px solid #0f172a; padding-bottom: 12px; margin-bottom: 18px; }
    h1 { margin: 0; font-size: 22px; }
    h2 { margin: 20px 0 8px; font-size: 15px; border-bottom: 1px solid #cbd5e1; padding-bottom: 4px; }
    .meta { text-align: right; font-size: 12px; color: #475569; }
    .kpis { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-bottom: 18px; }
    .kpi { border: 1px solid #cbd5e1; border-radius: 6px; padding: 10px; background: #f8fafc; }
    .kpi .label { font-size: 11px; color: #64748b; text-transform: uppercase; }
    .kpi .val { font-size: 18px; font-weight: 700; margin-top: 2px; }
    table { width: 100%; border-collapse: collapse; margin-bottom: 14px; font-size: 12px; }
    th, td { border: 1px solid #e2e8f0; padding: 6px 8px; text-align: left; }
    th { background: #f1f5f9; font-weight: 700; }
    code { font-family: ui-monospace, Consolas, monospace; font-size: 11.5px; background: #f1f5f9; padding: 1px 4px; border-radius: 3px; }
    .badge { display: inline-block; padding: 2px 6px; border-radius: 4px; font-size: 10.5px; font-weight: 700; }
    .badge.ok { background: #dcfce7; color: #166534; }
    .badge.danger { background: #fee2e2; color: #991b1b; }
    .badge.muted { background: #e2e8f0; color: #475569; }
    .footer { margin-top: 24px; padding-top: 10px; border-top: 1px solid #cbd5e1; font-size: 11px; color: #64748b; display: flex; justify-content: space-between; }
  </style>
</head>
<body>
  <div class="header">
    <div>
      <h1>FlagForge Release Governance Certificate</h1>
      <div>Environment: <strong>${escapeHtml(environment)}</strong> ${envMeta?.globalKillSwitch ? '— <strong style="color:#991b1b">GLOBAL KILL-SWITCH ACTIVE</strong>' : ''}</div>
    </div>
    <div class="meta">
      <div>Generated: ${escapeHtml(new Date().toISOString())}</div>
      <div>Audit Chain: <strong>${auditVerification.valid ? 'VERIFIED INTACT' : 'TAMPER DETECTED'}</strong> (${escapeHtml(auditVerification.totalEntries)} entries)</div>
      <div>Head Hash: <code>${escapeHtml((auditVerification.headHash || '').slice(0, 20))}…</code></div>
    </div>
  </div>

  <div class="kpis">
    <div class="kpi"><div class="label">Total Flags</div><div class="val">${flags.length}</div></div>
    <div class="kpi"><div class="label">Enabled (${escapeHtml(environment)})</div><div class="val">${flags.filter((f) => f.environments?.[environment]?.enabled && !f.environments?.[environment]?.killSwitchActive).length}</div></div>
    <div class="kpi"><div class="label">Active Kill-Switches</div><div class="val">${flags.filter((f) => f.environments?.[environment]?.killSwitchActive).length}</div></div>
    <div class="kpi"><div class="label">Stale Flag Candidates</div><div class="val">${stale.length}</div></div>
  </div>

  <h2>1. Feature Flags Inventory (${escapeHtml(environment)})</h2>
  <table>
    <thead><tr><th>Flag Key</th><th>Name</th><th>Type</th><th>State</th><th>Rules</th><th>Version</th><th>Tags</th></tr></thead>
    <tbody>${flagRows || '<tr><td colspan="7">No flags configured.</td></tr>'}</tbody>
  </table>

  <h2>2. A/B Experiments Summary</h2>
  <table>
    <thead><tr><th>Experiment</th><th>Flag</th><th>Status</th><th>Exposures</th><th>Conversions</th><th>Decision</th></tr></thead>
    <tbody>${expRows || '<tr><td colspan="6">No experiments recorded.</td></tr>'}</tbody>
  </table>

  <h2>3. Recent Hash-Chained Audit Trail</h2>
  <table>
    <thead><tr><th>Seq</th><th>Timestamp</th><th>Actor</th><th>Action</th><th>Resource</th><th>SHA-256 Hash</th></tr></thead>
    <tbody>${auditRows || '<tr><td colspan="6">No audit entries.</td></tr>'}</tbody>
  </table>

  <div class="footer">
    <span>FlagForge Self-Hosted Feature Flag &amp; Experimentation Engine v1.0.0</span>
    <span>Tamper-Evident SHA-256 Ledger Verified: ${auditVerification.valid ? 'PASS' : 'FAIL'}</span>
  </div>
</body>
</html>`;
}

/**
 * Prometheus OpenMetrics exposition format for /metrics.
 */
export function exportPrometheusMetrics(store, sseHub) {
  const flags = store.listFlags();
  const envs = store.listEnvironments();
  const experiments = store.listExperiments();
  const evalCounts = store.getEvaluationCounts();
  const totalEvals = store.getTotalEvaluations();
  const sseStats = sseHub.getStats();

  const lines = [
    '# HELP flagforge_flags_total Total number of feature flags defined',
    '# TYPE flagforge_flags_total gauge',
    `flagforge_flags_total ${flags.length}`,
    '# HELP flagforge_evaluations_total Total feature flag evaluations served',
    '# TYPE flagforge_evaluations_total counter',
    `flagforge_evaluations_total ${totalEvals}`,
    '# HELP flagforge_sse_clients_connected Active real-time SSE SDK clients connected',
    '# TYPE flagforge_sse_clients_connected gauge',
    `flagforge_sse_clients_connected ${sseStats.connectedClients}`,
    '# HELP flagforge_experiments_total Total A/B experiments configured',
    '# TYPE flagforge_experiments_total gauge',
    `flagforge_experiments_total ${experiments.length}`,
    '# HELP flagforge_killswitches_active Active flag or environment kill-switches by environment',
    '# TYPE flagforge_killswitches_active gauge'
  ];

  for (const env of envs) {
    const flagKills = flags.filter((f) => f.environments?.[env.key]?.killSwitchActive).length;
    const totalKills = flagKills + (env.globalKillSwitch ? 1 : 0);
    lines.push(`flagforge_killswitches_active{environment="${env.key}"} ${totalKills}`);
  }

  lines.push('# HELP flagforge_flag_evaluations_by_key Evaluations per environment and flag');
  lines.push('# TYPE flagforge_flag_evaluations_by_key counter');
  for (const [k, count] of Object.entries(evalCounts)) {
    const idx = k.indexOf(':');
    const env = k.slice(0, idx);
    const flagKey = k.slice(idx + 1);
    lines.push(`flagforge_flag_evaluations_by_key{environment="${env}",flag="${flagKey}"} ${count}`);
  }

  return lines.join('\n') + '\n';
}

/**
 * Forensic Compliance & Audit Bundle JSON.
 */
export function exportForensicBundle(store) {
  const auditChain = store.getAuditChain();
  const auditVerification = verifyAuditChain(auditChain);
  return {
    bundleVersion: '1.0',
    product: 'FlagForge',
    exportedAt: new Date().toISOString(),
    auditVerification,
    environments: store.listEnvironments(),
    flags: store.listFlags(),
    segments: store.listSegments(),
    experiments: store.listExperiments().map((exp) =>
      analyzeExperiment(exp, store.getExperimentExposures(exp.id), store.getExperimentConversions(exp.id))
    ),
    sdkKeys: store.listSdkKeys().map(({ keyHash, ...safe }) => safe),
    webhooks: store.listWebhooks().map(({ secret, ...safe }) => ({ ...safe, secretMasked: '***' })),
    auditChain
  };
}
