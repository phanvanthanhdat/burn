'use strict';

const { csvSafeCell, escapeHtml, formatUtcDate, diffDaysUtc } = require('./security');
const { computeWorkspacePosture } = require('./radar-engine');

const UTF8_BOM = '\uFEFF';

function exportApisCsv(store) {
  const header = ['Slug', 'Name', 'Owner Team', 'Owner Email', 'Tier', 'Protocol', 'Active Version', 'Lint Score', 'Base URL', 'Updated At'];
  const rows = store.state.apis.map((a) => [
    a.slug,
    a.name,
    a.ownerTeam,
    a.ownerEmail,
    a.tier,
    a.protocol,
    a.activeVersion || '',
    a.latestLintScore ?? '',
    a.baseUrl,
    a.updatedAt
  ]);
  const lines = [header, ...rows].map((r) => r.map(csvSafeCell).join(','));
  return UTF8_BOM + lines.join('\r\n') + '\r\n';
}

function exportDiffsCsv(store) {
  const header = ['Diff ID', 'API Slug', 'Base Version', 'Target Version', 'Breaking', 'Dangerous', 'Non-Breaking', 'Risk Grade', 'Recommended Bump', 'SemVer Violation', 'ARR At Risk USD', 'Created By', 'Created At'];
  const rows = store.state.diffs.map((d) => [
    d.id,
    d.apiSlug,
    d.baseVersion || '',
    d.targetVersion || '',
    d.breakingCount,
    d.dangerousCount,
    d.nonBreakingCount,
    d.riskGrade,
    d.recommendedSemverBump,
    d.semverViolation ? 'YES' : 'NO',
    d.blastRadius ? d.blastRadius.totalArrAtRiskUsd : 0,
    d.createdBy,
    d.createdAt
  ]);
  const lines = [header, ...rows].map((r) => r.map(csvSafeCell).join(','));
  return UTF8_BOM + lines.join('\r\n') + '\r\n';
}

function exportSunsetsCsv(store) {
  const today = formatUtcDate(Date.now());
  const header = ['Deprecation ID', 'API Slug', 'Endpoint', 'Successor', 'Deprecation Date', 'Sunset Date', 'Days Left', 'Status', 'Total Consumers', 'Unmigrated', 'ARR At Risk USD'];
  const rows = store.state.deprecations.map((d) => {
    const unmigrated = d.consumerMigrations.filter((m) => m.status !== 'VERIFIED_MIGRATED' && m.status !== 'WAIVED');
    const arr = unmigrated.reduce((acc, m) => acc + Number(m.arrUsd || 0), 0);
    return [
      d.id,
      d.apiSlug,
      d.endpoint,
      d.successorEndpoint || '',
      d.deprecationDate,
      d.sunsetDate,
      diffDaysUtc(today, d.sunsetDate),
      d.status,
      d.consumerMigrations.length,
      unmigrated.length,
      arr
    ];
  });
  const lines = [header, ...rows].map((r) => r.map(csvSafeCell).join(','));
  return UTF8_BOM + lines.join('\r\n') + '\r\n';
}

function exportConsumersCsv(store) {
  const header = ['Consumer ID', 'Name', 'API Slug', 'Tier', 'Owner Email', 'Pinned Version', 'ARR USD', 'Endpoints', 'Status'];
  const rows = store.state.consumers.map((c) => [
    c.id,
    c.name,
    c.apiSlug,
    c.tier,
    c.ownerEmail,
    c.pinnedVersion,
    c.arrUsd,
    (c.endpoints || []).join(' | '),
    c.status
  ]);
  const lines = [header, ...rows].map((r) => r.map(csvSafeCell).join(','));
  return UTF8_BOM + lines.join('\r\n') + '\r\n';
}

/**
 * Generates ready-to-deploy Nginx RFC 8594 Sunset & RFC 9745 Deprecation header snippets.
 */
function exportNginxSunsetConfig(store, apiSlug = null) {
  const active = store.state.deprecations.filter(
    (d) => d.status === 'ACTIVE' && (!apiSlug || d.apiSlug === apiSlug)
  );
  const lines = [
    '# SchemaForge RFC 8594 / RFC 9745 API Deprecation & Sunset Headers (Nginx)',
    `# Generated: ${new Date().toISOString()}`,
    `# Scope: ${apiSlug || 'ALL ACTIVE APIs'}`,
    ''
  ];

  if (active.length === 0) {
    lines.push('# No active endpoint deprecations.');
    return lines.join('\n') + '\n';
  }

  for (const dep of active) {
    const epPath = dep.endpoint.includes(' ') ? dep.endpoint.split(' ').slice(1).join(' ') : dep.endpoint;
    const safePath = epPath.replace(/["\r\n;{}]/g, '');
    const h = dep.rfc8594Headers || {};
    lines.push(`# API: ${dep.apiSlug} | Endpoint: ${dep.endpoint} | Sunset: ${dep.sunsetDate}`);
    lines.push(`location = ${safePath} {`);
    if (h.Deprecation) lines.push(`    add_header Deprecation "${String(h.Deprecation).replace(/"/g, '')}" always;`);
    if (h.Sunset) lines.push(`    add_header Sunset "${String(h.Sunset).replace(/"/g, '')}" always;`);
    if (h.Link) lines.push(`    add_header Link '${String(h.Link).replace(/'/g, '')}' always;`);
    lines.push('    proxy_pass $upstream_api;');
    lines.push('}');
    lines.push('');
  }
  return lines.join('\n');
}

function exportDiffMarkdown(diff) {
  const lines = [
    `# API Contract Diff Report — \`${diff.apiSlug}\``,
    '',
    `- **Base Version:** \`${diff.baseVersion || 'baseline'}\` (\`${String(diff.baseFingerprint || '').slice(0, 12)}\`)`,
    `- **Target Version:** \`${diff.targetVersion || 'candidate'}\` (\`${String(diff.targetFingerprint || '').slice(0, 12)}\`)`,
    `- **Compatibility Score:** **${diff.compatibilityScore}/100** (Risk Grade **${diff.riskGrade}**)`,
    `- **Recommended SemVer Bump:** \`${diff.recommendedSemverBump}\`${diff.semverViolation ? ' (**SEMVER VIOLATION**)' : ''}`,
    `- **Summary:** ${diff.breakingCount} Breaking, ${diff.dangerousCount} Dangerous, ${diff.nonBreakingCount} Non-Breaking`,
    ''
  ];

  if (diff.blastRadius) {
    lines.push(`## Consumer Blast Radius (${diff.blastRadius.severity})`);
    lines.push(`- **Impacted Consumers:** ${diff.blastRadius.impactedConsumerCount} (${diff.blastRadius.enterprisePartnerCount} enterprise)`);
    lines.push(`- **Total ARR at Risk:** $${Number(diff.blastRadius.totalArrAtRiskUsd || 0).toLocaleString('en-US')}`);
    lines.push('');
  }

  lines.push('## Detected Contract Changes');
  if (!diff.changes || diff.changes.length === 0) {
    lines.push('_No structural contract changes detected._');
  } else {
    lines.push('| Severity | Rule | Endpoint | Location | Details |');
    lines.push('| --- | --- | --- | --- | --- |');
    for (const c of diff.changes) {
      lines.push(`| **${c.severity}** | \`${c.rule}\` | \`${c.endpoint}\` | \`${c.location}\` | ${String(c.message).replace(/\|/g, '\\|')} |`);
    }
  }
  return lines.join('\n') + '\n';
}

function exportExecutiveHtml(store) {
  const posture = computeWorkspacePosture(store);
  const today = formatUtcDate(Date.now());
  const auditCheck = store.verifyAuditChain();

  const apiRows = store.state.apis.map((a) => `
    <tr>
      <td><strong>${escapeHtml(a.slug)}</strong><br><small>${escapeHtml(a.name)}</small></td>
      <td>${escapeHtml(a.ownerTeam)}</td>
      <td>${escapeHtml(a.tier)}</td>
      <td><code>${escapeHtml(a.activeVersion || 'unreleased')}</code></td>
      <td>${escapeHtml(a.latestLintScore ?? 'N/A')}/100</td>
    </tr>
  `).join('');

  const depRows = store.state.deprecations.map((d) => {
    const unmigrated = d.consumerMigrations.filter((m) => m.status !== 'VERIFIED_MIGRATED' && m.status !== 'WAIVED');
    const arr = unmigrated.reduce((acc, m) => acc + Number(m.arrUsd || 0), 0);
    return `
      <tr>
        <td><code>${escapeHtml(d.apiSlug)}</code></td>
        <td><code>${escapeHtml(d.endpoint)}</code></td>
        <td>${escapeHtml(d.sunsetDate)} (${escapeHtml(diffDaysUtc(today, d.sunsetDate))}d)</td>
        <td>${escapeHtml(d.status)}</td>
        <td>${escapeHtml(unmigrated.length)} / ${escapeHtml(d.consumerMigrations.length)}</td>
        <td>$${escapeHtml(arr.toLocaleString('en-US'))}</td>
      </tr>
    `;
  }).join('');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>SchemaForge Executive API Governance Pack — ${escapeHtml(posture.workspaceName)}</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; margin: 32px; line-height: 1.45; }
    h1 { margin: 0 0 6px 0; font-size: 22px; color: #0369a1; }
    h2 { margin-top: 24px; font-size: 15px; border-bottom: 1px solid #cbd5e1; padding-bottom: 4px; color: #0f172a; }
    .meta { color: #475569; font-size: 12px; margin-bottom: 18px; }
    .kpi-row { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 18px; }
    .kpi { border: 1px solid #cbd5e1; border-radius: 6px; padding: 10px 12px; background: #f8fafc; }
    .kpi .lbl { font-size: 11px; color: #64748b; text-transform: uppercase; }
    .kpi .val { font-size: 20px; font-weight: 700; margin-top: 4px; }
    table { width: 100%; border-collapse: collapse; font-size: 12px; margin-top: 8px; }
    th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; }
    th { background: #f1f5f9; text-transform: uppercase; font-size: 10px; color: #475569; }
    code { background: #f1f5f9; padding: 1px 4px; border-radius: 3px; font-family: Consolas, monospace; }
  </style>
</head>
<body>
  <h1>SchemaForge Executive API Contract Governance Report</h1>
  <div class="meta">
    Workspace: <strong>${escapeHtml(posture.workspaceName)}</strong> |
    Generated: ${escapeHtml(posture.evaluatedAt)} |
    Audit Chain: ${auditCheck.valid ? `VERIFIED (${escapeHtml(auditCheck.length)} entries)` : 'TAMPERED'}
  </div>
  <div class="kpi-row">
    <div class="kpi"><div class="lbl">Governance Posture</div><div class="val">${escapeHtml(posture.postureScore)}/100 (${escapeHtml(posture.postureGrade)})</div></div>
    <div class="kpi"><div class="lbl">Registered APIs</div><div class="val">${escapeHtml(posture.totalApis)} (${escapeHtml(posture.totalVersions)} versions)</div></div>
    <div class="kpi"><div class="lbl">Active Sunsets</div><div class="val">${escapeHtml(posture.activeDeprecations)} (${escapeHtml(posture.overdueSunsets)} overdue)</div></div>
    <div class="kpi"><div class="lbl">ARR At Risk</div><div class="val">$${escapeHtml(posture.totalArrAtRiskUsd.toLocaleString('en-US'))}</div></div>
  </div>

  <h2>1. Registered API Contracts</h2>
  <table>
    <thead><tr><th>API</th><th>Owner Team</th><th>Tier</th><th>Active Version</th><th>Lint Score</th></tr></thead>
    <tbody>${apiRows || '<tr><td colspan="5">No APIs registered.</td></tr>'}</tbody>
  </table>

  <h2>2. RFC 8594 Deprecation &amp; Sunset Readiness</h2>
  <table>
    <thead><tr><th>API</th><th>Endpoint</th><th>Sunset Date</th><th>Status</th><th>Unmigrated / Total</th><th>ARR At Risk</th></tr></thead>
    <tbody>${depRows || '<tr><td colspan="6">No active deprecations.</td></tr>'}</tbody>
  </table>
</body>
</html>`;
}

module.exports = {
  exportApisCsv,
  exportDiffsCsv,
  exportSunsetsCsv,
  exportConsumersCsv,
  exportNginxSunsetConfig,
  exportDiffMarkdown,
  exportExecutiveHtml
};
