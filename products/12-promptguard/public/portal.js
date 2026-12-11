const params = new URLSearchParams(window.location.search);
const portalToken = params.get('token') || '';

const $ = (id) => document.getElementById(id);
function esc(v) {
  return String(v ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function decisionPill(dec) {
  const d = String(dec || 'ALLOW').toUpperCase();
  const cls = d === 'BLOCK' ? 'danger' : (d === 'WARN' ? 'warn' : 'ok');
  return `<span class="pill ${cls}">${esc(d)}</span>`;
}

async function initPortal() {
  if (!portalToken) {
    $('portalError').style.display = 'block';
    $('portalError').textContent = 'Missing signed portal token (?token=...). Request a fresh link from your AI platform administrator.';
    return;
  }

  try {
    const headers = { 'x-portal-token': portalToken };
    const [sumRes, insRes] = await Promise.all([
      fetch('/api/portal/summary', { headers }),
      fetch('/api/portal/inspections?limit=50', { headers })
    ]);
    if (!sumRes.ok) {
      const err = await sumRes.json().catch(() => ({}));
      throw new Error(err?.error?.message || `Portal authentication failed (HTTP ${sumRes.status})`);
    }
    const summary = await sumRes.json();
    const list = await insRes.json();

    $('portalTenantName').textContent = `${summary.tenant.name} — AI Governance Portal`;
    $('portalSubtitle').textContent = `Plan: ${summary.tenant.plan} • Tenant ID: ${summary.tenant.id}`;
    $('portalAuditSeal').textContent = summary.auditIntegrity.valid
      ? `SHA-256 Chain Intact (${summary.auditIntegrity.totalEntries})`
      : 'Chain Alert';
    $('portalAuditSeal').className = summary.auditIntegrity.valid ? 'pill ok' : 'pill danger';

    $('portalKpis').innerHTML = [
      ['Total AI Inspections', summary.metrics.totalInspections, `${summary.metrics.blockRatePct}% threat block rate`],
      ['Threats Blocked', summary.metrics.blockedCount, `${summary.metrics.canaryCaughtCount} canary leaks prevented`],
      ['PII Entities Protected', summary.metrics.piiProtectedCount, 'AES-256-GCM vaulted before LLM'],
      ['Daily Token Usage', Number(summary.tenant.tokensUsedToday || 0).toLocaleString(), `Limit: ${Number(summary.tenant.dailyTokenLimit || 0).toLocaleString()}`]
    ].map(([label, val, sub]) => `
      <div class="card">
        <div class="kpi-label">${esc(label)}</div>
        <div class="kpi-value">${esc(val)}</div>
        <div class="kpi-sub">${esc(sub)}</div>
      </div>
    `).join('');

    $('portalPolicyInfo').textContent =
      `Policy: ${summary.policy.name} | Mode: ${summary.policy.mode.toUpperCase()} | PII Vault: ${summary.policy.piiEnabled ? 'ON' : 'OFF'} | Auto Re-Hydration: ${summary.policy.rehydrateResponses ? 'ON' : 'OFF'} | Outbound DLP: ${summary.policy.outboundDlp ? 'ON' : 'OFF'}`;

    $('portalInspectionsBody').innerHTML = (list.inspections || []).map((i) => `
      <tr>
        <td class="mono">${esc(String(i.ts).slice(0, 19).replace('T', ' '))}</td>
        <td>${esc(i.type)}</td>
        <td>${decisionPill(i.decision)}</td>
        <td class="mono">${esc(i.riskScore ?? 0)}</td>
        <td class="mono">${esc(i.piiCount ?? 0)}</td>
        <td class="mono">${esc(i.model || '-')}</td>
        <td>${esc(i.summary)}</td>
      </tr>
    `).join('') || '<tr><td colspan="7">No AI inspections recorded for your tenant yet.</td></tr>';

    $('portalExportCsv').onclick = () => {
      window.open(`/api/portal/export.csv?token=${encodeURIComponent(portalToken)}`, '_blank');
    };

    $('portalContent').style.display = 'block';
  } catch (err) {
    $('portalError').style.display = 'block';
    $('portalError').textContent = err.message;
  }
}

initPortal();
