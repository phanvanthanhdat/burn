'use strict';

const { csvSafeCell, escapeHtml, formatCents, verifyAuditChain } = require('./security');
const { evaluatePlanHealth } = require('./health-engine');
const { computePortfolioAnalytics } = require('./analytics-engine');

const UTF8_BOM = Buffer.from([0xef, 0xbb, 0xbf]);

function toBomCsvBuffer(headers, rows) {
  const lines = [headers.map(csvSafeCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(csvSafeCell).join(','));
  }
  return Buffer.concat([UTF8_BOM, Buffer.from(`${lines.join('\r\n')}\r\n`, 'utf8')]);
}

function exportPlansCsv(state, workspaceId = null) {
  const wsMap = new Map((state.workspaces || []).map((w) => [w.id, w]));
  const plans = (state.plans || []).filter((p) => !workspaceId || p.workspaceId === workspaceId);
  const headers = [
    'Plan ID',
    'Workspace',
    'Client Name',
    'Plan Title',
    'Playbook',
    'Status',
    'Health Score',
    'Risk Tier',
    'Progress %',
    'Kickoff Date',
    'Target Go-Live',
    'Projected Go-Live',
    'Slip Days',
    'ARR',
    'CSM Name',
    'Client Contact'
  ];
  const rows = plans.map((p) => {
    const ws = wsMap.get(p.workspaceId) || {};
    const h = evaluatePlanHealth(p, ws);
    return [
      p.id,
      ws.name || p.workspaceId,
      p.clientName,
      p.title,
      p.playbookName,
      p.status,
      h.score,
      h.tier,
      `${h.progressPct}%`,
      p.kickoffDate,
      p.targetGoLiveDate,
      h.projectedGoLiveDate || p.projectedGoLiveDate,
      h.slipDays,
      formatCents(p.arrCents, p.currency),
      p.csmName,
      p.clientContactName
    ];
  });
  return toBomCsvBuffer(headers, rows);
}

function exportTasksCsv(state, workspaceId = null, planId = null) {
  const plans = (state.plans || []).filter(
    (p) => (!workspaceId || p.workspaceId === workspaceId) && (!planId || p.id === planId)
  );
  const headers = [
    'Plan ID',
    'Client Name',
    'Task ID',
    'Task Title',
    'Owner Role',
    'Assignee',
    'Status',
    'Priority',
    'Due Date',
    'Original Due Date',
    'Client Visible',
    'Dependencies',
    'Blocker Owner',
    'Blocker Reason',
    'Completed At'
  ];
  const rows = [];
  for (const p of plans) {
    for (const t of p.tasks || []) {
      rows.push([
        p.id,
        p.clientName,
        t.id,
        t.title,
        t.ownerRole,
        t.assigneeName,
        t.status,
        t.priority,
        t.dueDate,
        t.originalDueDate,
        t.isClientVisible ? 'Yes' : 'No',
        (t.dependsOn || []).join('; '),
        t.blocker?.owner || '',
        t.blocker?.reason || '',
        t.completedAt || ''
      ]);
    }
  }
  return toBomCsvBuffer(headers, rows);
}

function exportSignOffsCsv(state, workspaceId = null) {
  const items = (state.signOffs || []).filter((s) => !workspaceId || s.workspaceId === workspaceId);
  const headers = [
    'Sign-Off ID',
    'Plan ID',
    'Client Name',
    'Milestone',
    'Signer Name',
    'Signer Title',
    'Signer Email',
    'Signed At',
    'Key ID (Ed25519)',
    'Content Hash (SHA-256)',
    'Notes'
  ];
  const rows = items.map((s) => [
    s.id,
    s.planId,
    s.clientName,
    s.milestoneTitle,
    s.signerName,
    s.signerTitle,
    s.signerEmail,
    s.signedAt,
    s.kid,
    s.contentHash,
    s.notes
  ]);
  return toBomCsvBuffer(headers, rows);
}

function renderPlanPackHtml(state, plan, workspace, options = {}) {
  const clientSafe = Boolean(options.clientSafe);
  const health = evaluatePlanHealth(plan, workspace);
  const visibleTasks = clientSafe
    ? (plan.tasks || []).filter((t) => t.isClientVisible !== false)
    : plan.tasks || [];
  const signOffs = (state.signOffs || []).filter((s) => s.planId === plan.id);
  const criticalSet = new Set(health.criticalTaskIds || []);

  const milestoneRows = (plan.milestones || [])
    .map((ms) => {
      const so = signOffs.find((s) => s.id === ms.signOffId);
      return `<tr>
        <td><strong>${escapeHtml(ms.title)}</strong><div class="sub">${escapeHtml(ms.description)}</div></td>
        <td>${escapeHtml(ms.targetDate)}</td>
        <td><span class="badge">${escapeHtml(ms.status)}</span></td>
        <td>${
          so
            ? `<strong>${escapeHtml(so.signerName)}</strong> (${escapeHtml(so.signerTitle)})<br><span class="mono">Ed25519:${escapeHtml(so.kid)} | ${escapeHtml(so.contentHash.slice(0, 16))}</span>`
            : ms.requiresSignOff
              ? 'Pending Sign-Off'
              : 'Auto-Tracked'
        }</td>
      </tr>`;
    })
    .join('\n');

  const taskRows = visibleTasks
    .map((t) => {
      const isCrit = !clientSafe && criticalSet.has(t.id);
      const intakeText = t.intakeSubmission?.values
        ? Object.entries(t.intakeSubmission.values)
            .map(([k, v]) => `${k}: ${typeof v === 'object' ? JSON.stringify(v) : String(v)}`)
            .join(' | ')
        : '';
      return `<tr>
        <td>${escapeHtml(t.order)}</td>
        <td><strong>${escapeHtml(t.title)}</strong>${isCrit ? ' <span class="crit">CRITICAL</span>' : ''}${
          intakeText ? `<div class="sub">Intake: ${escapeHtml(intakeText)}</div>` : ''
        }</td>
        <td>${escapeHtml(t.ownerRole.toUpperCase())}</td>
        <td>${escapeHtml(t.assigneeName)}</td>
        <td>${escapeHtml(t.dueDate)}</td>
        <td><span class="badge">${escapeHtml(t.status)}</span></td>
      </tr>`;
    })
    .join('\n');

  const executiveMeta = clientSafe
    ? ''
    : `<div class="exec-box">
        <h3>Internal Implementation Summary (Executive Mode Only)</h3>
        <p><strong>Contract ARR:</strong> ${escapeHtml(formatCents(plan.arrCents, plan.currency))} |
           <strong>Health Score:</strong> ${escapeHtml(health.score)}/100 (${escapeHtml(health.tier.toUpperCase())}) |
           <strong>Go-Live Slip:</strong> ${escapeHtml(health.slipDays)} business day(s)</p>
        <p><strong>CSM Notes:</strong> ${escapeHtml(plan.internalNotes || 'None')}</p>
      </div>`;

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>${escapeHtml(plan.title)} — ${clientSafe ? 'Client Implementation Pack' : 'Executive Onboarding Pack'}</title>
<style>
  @page { size: A4; margin: 16mm; }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 0; padding: 24px; line-height: 1.45; }
  .header { border-bottom: 3px solid ${escapeHtml(workspace?.brandColor || '#4f46e5')}; padding-bottom: 14px; margin-bottom: 18px; display: flex; justify-content: space-between; align-items: flex-end; }
  h1 { margin: 0; font-size: 22px; }
  h2 { font-size: 15px; margin: 20px 0 8px; text-transform: uppercase; letter-spacing: 0.04em; color: #334155; }
  .meta-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin-bottom: 16px; }
  .meta-card { background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 6px; padding: 10px; }
  .meta-card label { display: block; font-size: 11px; color: #64748b; text-transform: uppercase; }
  .meta-card strong { font-size: 14px; }
  .exec-box { background: #fffbeb; border: 1px solid #fde68a; border-radius: 6px; padding: 12px; margin-bottom: 16px; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; margin-bottom: 14px; }
  th, td { border: 1px solid #cbd5e1; padding: 7px 8px; text-align: left; vertical-align: top; }
  th { background: #f1f5f9; font-weight: 600; }
  .sub { font-size: 11px; color: #64748b; margin-top: 2px; }
  .badge { display: inline-block; padding: 2px 7px; border-radius: 999px; background: #e2e8f0; font-size: 10px; font-weight: 600; text-transform: uppercase; }
  .crit { display: inline-block; padding: 1px 5px; border-radius: 4px; background: #fee2e2; color: #b91c1c; font-size: 9px; font-weight: 700; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 10px; color: #475569; }
  .footer { margin-top: 24px; font-size: 11px; color: #64748b; border-top: 1px solid #e2e8f0; padding-top: 8px; display: flex; justify-content: space-between; }
</style>
</head>
<body>
  <div class="header">
    <div>
      <div style="font-size:12px;color:#64748b;font-weight:600;">${escapeHtml(workspace?.name || 'OnboardForge')} — Mutual Action Plan</div>
      <h1>${escapeHtml(plan.title)}</h1>
    </div>
    <div style="text-align:right;font-size:12px;">
      <div><strong>Client:</strong> ${escapeHtml(plan.clientName)}</div>
      <div><strong>Generated:</strong> ${escapeHtml(new Date().toISOString().slice(0, 10))}</div>
    </div>
  </div>

  <div class="meta-grid">
    <div class="meta-card"><label>Kickoff Date</label><strong>${escapeHtml(plan.kickoffDate)}</strong></div>
    <div class="meta-card"><label>Target Go-Live</label><strong>${escapeHtml(plan.targetGoLiveDate)}</strong></div>
    <div class="meta-card"><label>Projected Go-Live</label><strong>${escapeHtml(health.projectedGoLiveDate || plan.projectedGoLiveDate)}</strong></div>
    <div class="meta-card"><label>Implementation Lead</label><strong>${escapeHtml(plan.csmName)}</strong></div>
  </div>

  ${executiveMeta}

  <h2>Milestones &amp; Cryptographic Sign-Offs</h2>
  <table>
    <thead><tr><th>Milestone</th><th>Target Date</th><th>Status</th><th>Ed25519 Sign-Off Verification</th></tr></thead>
    <tbody>${milestoneRows}</tbody>
  </table>

  <h2>Mutual Action Plan Checklist</h2>
  <table>
    <thead><tr><th>#</th><th>Task &amp; Collected Data</th><th>Owner</th><th>Assignee</th><th>Due Date</th><th>Status</th></tr></thead>
    <tbody>${taskRows}</tbody>
  </table>

  <div class="footer">
    <span>Verified by OnboardForge Implementation Hub</span>
    <span>Plan ID: ${escapeHtml(plan.id)} | Mode: ${clientSafe ? 'Client-Safe Zero-Leakage' : 'Executive'}</span>
  </div>
</body>
</html>`;
}

function renderPrometheusMetrics(state) {
  const analytics = computePortfolioAnalytics(state);
  const totalTasks = (state.plans || []).reduce((acc, p) => acc + (p.tasks || []).length, 0);
  const completedTasks = (state.plans || []).reduce(
    (acc, p) => acc + (p.tasks || []).filter((t) => t.status === 'completed').length,
    0
  );
  const lines = [
    '# HELP onboardforge_plans_total Total onboarding plans',
    '# TYPE onboardforge_plans_total gauge',
    `onboardforge_plans_total ${analytics.totalPlans}`,
    '# HELP onboardforge_plans_active Active onboarding plans',
    '# TYPE onboardforge_plans_active gauge',
    `onboardforge_plans_active ${analytics.activePlans}`,
    '# HELP onboardforge_plans_completed Completed onboarding plans',
    '# TYPE onboardforge_plans_completed gauge',
    `onboardforge_plans_completed ${analytics.completedPlans}`,
    '# HELP onboardforge_onboarding_arr_cents Total ARR currently onboarding in integer cents',
    '# TYPE onboardforge_onboarding_arr_cents gauge',
    `onboardforge_onboarding_arr_cents ${analytics.onboardingArrCents}`,
    '# HELP onboardforge_at_risk_arr_cents Total ARR in at_risk or critical onboarding plans',
    '# TYPE onboardforge_at_risk_arr_cents gauge',
    `onboardforge_at_risk_arr_cents ${analytics.atRiskArrCents}`,
    '# HELP onboardforge_avg_health_score Average onboarding Go-Live health score (0-100)',
    '# TYPE onboardforge_avg_health_score gauge',
    `onboardforge_avg_health_score ${analytics.avgHealthScore}`,
    '# HELP onboardforge_tasks_total Total tasks across all plans',
    '# TYPE onboardforge_tasks_total gauge',
    `onboardforge_tasks_total ${totalTasks}`,
    '# HELP onboardforge_tasks_completed Total completed tasks',
    '# TYPE onboardforge_tasks_completed gauge',
    `onboardforge_tasks_completed ${completedTasks}`,
    '# HELP onboardforge_signoffs_total Total Ed25519 milestone sign-offs',
    '# TYPE onboardforge_signoffs_total counter',
    `onboardforge_signoffs_total ${analytics.totalSignOffs}`,
    '# HELP onboardforge_nudges_total Total SLA overdue/due-soon nudges queued',
    '# TYPE onboardforge_nudges_total counter',
    `onboardforge_nudges_total ${analytics.totalNudges}`,
    '# HELP onboardforge_csm_fairness_index Jain fairness index across CSM workloads (0-1)',
    '# TYPE onboardforge_csm_fairness_index gauge',
    `onboardforge_csm_fairness_index ${analytics.csmFairnessIndex}`
  ];
  return `${lines.join('\n')}\n`;
}

function buildForensicBundle(state, workspaceId = null) {
  const auditVerification = verifyAuditChain(state.auditLog || []);
  const analytics = computePortfolioAnalytics(state, workspaceId);
  return {
    product: 'OnboardForge',
    version: '1.0.0',
    exportedAt: new Date().toISOString(),
    workspaceScope: workspaceId || 'all',
    auditVerification,
    analytics,
    jwks: {
      keys: (state.signingKeys || []).map((k) => k.publicJwk)
    },
    workspaces: (state.workspaces || []).filter((w) => !workspaceId || w.id === workspaceId),
    playbooks: (state.playbooks || []).filter((pb) => !workspaceId || pb.workspaceId === workspaceId),
    plans: (state.plans || [])
      .filter((p) => !workspaceId || p.workspaceId === workspaceId)
      .map((p) => ({ ...p, portalPinHash: p.portalPinHash ? '[REDACTED]' : null })),
    signOffs: (state.signOffs || []).filter((s) => !workspaceId || s.workspaceId === workspaceId),
    nudges: (state.nudges || []).filter((n) => !workspaceId || n.workspaceId === workspaceId),
    auditLog: (state.auditLog || []).filter((a) => !workspaceId || a.workspaceId === workspaceId || a.workspaceId === null)
  };
}

module.exports = {
  exportPlansCsv,
  exportTasksCsv,
  exportSignOffsCsv,
  renderPlanPackHtml,
  renderPrometheusMetrics,
  buildForensicBundle
};
