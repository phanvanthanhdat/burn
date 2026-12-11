'use strict';

(() => {
  const DEFAULT_DEMO_KEY = 'acf_adm_demo_accessforge_admin_key_2026_v1';
  let apiKey = localStorage.getItem('accessforge_api_key') || DEFAULT_DEMO_KEY;
  let selectedCampaignId = null;
  let currentEntitlementFilter = 'all';
  let eventSource = null;

  const apiKeyInput = document.getElementById('apiKeyInput');
  apiKeyInput.value = apiKey;

  function esc(v) {
    return String(v ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function showToast(msg, isError = false) {
    const el = document.getElementById('toast');
    el.textContent = msg;
    el.className = isError ? 'toast error' : 'toast';
    el.style.display = 'block';
    clearTimeout(showToast._timer);
    showToast._timer = setTimeout(() => {
      el.style.display = 'none';
    }, 3800);
  }

  async function api(url, opts = {}) {
    const headers = {
      Authorization: `Bearer ${apiKey}`,
      ...(opts.headers || {})
    };
    if (opts.body && typeof opts.body === 'object') {
      headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(opts.body);
    }
    const res = await fetch(url, { ...opts, headers });
    const text = await res.text();
    let data;
    try {
      data = JSON.parse(text);
    } catch {
      data = { raw: text };
    }
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return data;
  }

  function connectSse() {
    if (eventSource) eventSource.close();
    const statusEl = document.getElementById('sseStatus');
    const dotEl = document.getElementById('sseDot');
    eventSource = new EventSource(`/api/events?api_key=${encodeURIComponent(apiKey)}`);
    eventSource.addEventListener('connected', () => {
      statusEl.textContent = 'Live SSE connected';
      dotEl.style.background = '#22c55e';
    });
    const refreshEvents = [
      'uar.campaign_created',
      'uar.item_decided',
      'uar.campaign_certified',
      'jit.requested',
      'jit.activated',
      'jit.expired',
      'jit.revoked',
      'revocation.completed',
      'sweep.completed'
    ];
    for (const ev of refreshEvents) {
      eventSource.addEventListener(ev, () => {
        loadOverview().catch(() => {});
      });
    }
    eventSource.onerror = () => {
      statusEl.textContent = 'Reconnecting stream...';
      dotEl.style.background = '#f59e0b';
    };
  }

  function switchView(viewId) {
    document.querySelectorAll('#mainNav button').forEach((b) => {
      b.classList.toggle('active', b.dataset.view === viewId);
    });
    document.querySelectorAll('.view').forEach((v) => {
      v.classList.toggle('active', v.id === `view-${viewId}`);
    });
    if (viewId === 'overview') loadOverview();
    if (viewId === 'campaigns') loadCampaigns();
    if (viewId === 'jit') loadJit();
    if (viewId === 'entitlements') loadEntitlementsView();
    if (viewId === 'vault') loadVault();
    if (viewId === 'integrations') loadIntegrations();
    if (viewId === 'audit') loadAudit();
  }

  async function loadOverview() {
    const data = await api('/api/overview');
    const p = data.posture;
    document.getElementById('workspaceTitle').textContent = `${data.workspace.name} — AccessForge`;
    document.getElementById('workspaceSub').textContent =
      `SOC2 CC6.2 Score: ${p.complianceScore}/100 (${p.postureGrade}) · Active Key: ${data.activeSigningKid}`;

    document.getElementById('overviewKpis').innerHTML = `
      <div class="kpi-card">
        <div class="kpi-label">SOC2 CC6.2 Score</div>
        <div class="kpi-val">${esc(p.complianceScore)}/100</div>
        <div class="kpi-meta">Grade: ${esc(p.postureGrade)}</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Orphaned Accounts</div>
        <div class="kpi-val" style="color:${p.orphanedAccountsCount > 0 ? '#fca5a5' : '#86efac'}">${esc(p.orphanedAccountsCount)}</div>
        <div class="kpi-meta">Terminated HR w/ active access</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">SoD Toxic Combos</div>
        <div class="kpi-val" style="color:${p.sodViolationsCount > 0 ? '#fca5a5' : '#86efac'}">${esc(p.sodViolationsCount)}</div>
        <div class="kpi-meta">Active rule violations</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Pending UAR Items</div>
        <div class="kpi-val">${esc(p.pendingUarItemsCount)}</div>
        <div class="kpi-meta">${esc(p.certifiedCampaignsCount)} certified campaign(s)</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Active JIT Grants</div>
        <div class="kpi-val">${esc(p.activeJitGrantsCount)}</div>
        <div class="kpi-meta">ZSP Ratio: ${esc(p.zspRatioPct)}% · ${esc(p.pendingJitGrantsCount)} pending</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Revocation MTTR</div>
        <div class="kpi-val">${esc(p.meanTimeToRevokeHours)}h</div>
        <div class="kpi-meta">${esc(p.openRevocationsCount)} open · ${esc(p.overdueRevocationsCount)} overdue</div>
      </div>
    `;

    const riskRows = [];
    for (const o of data.orphanedPreview || []) {
      riskRows.push(`<tr>
        <td><span class="pill danger">ORPHANED</span></td>
        <td><strong>${esc(o.userName)}</strong><br><span class="muted">${esc(o.userEmail)}</span></td>
        <td>${esc(o.appName)} (<code>${esc(o.role)}</code>)</td>
        <td>Score ${esc(o.analysis.score)}</td>
      </tr>`);
    }
    for (const v of data.sodViolations || []) {
      riskRows.push(`<tr>
        <td><span class="pill warn">SOD ${esc(v.code)}</span></td>
        <td><strong>${esc(v.userName)}</strong><br><span class="muted">${esc(v.userEmail)}</span></td>
        <td>${esc(v.name)}</td>
        <td>${esc(v.severity.toUpperCase())}</td>
      </tr>`);
    }
    document.getElementById('overviewRisks').innerHTML = riskRows.length
      ? `<table><thead><tr><th>Type</th><th>Identity</th><th>Finding</th><th>Risk</th></tr></thead><tbody>${riskRows.join('')}</tbody></table>`
      : '<p class="muted">Zero orphaned accounts or SoD toxic combinations detected.</p>';

    document.getElementById('overviewAudit').innerHTML = `
      <table>
        <thead><tr><th>Seq</th><th>Action</th><th>Actor</th><th>Time</th></tr></thead>
        <tbody>
          ${(data.recentAudit || [])
            .map(
              (a) => `<tr>
                <td>#${esc(a.seq)}</td>
                <td><code>${esc(a.action)}</code></td>
                <td>${esc(a.actor)}</td>
                <td class="muted">${esc(a.ts.slice(0, 19).replace('T', ' '))}</td>
              </tr>`
            )
            .join('')}
        </tbody>
      </table>
    `;

    if (data.demoPortal) {
      document.getElementById('openPortalBtn').href = data.demoPortal.url;
      document.getElementById('demoPortalInfo').innerHTML = `
        Demo Reviewer: <strong>${esc(data.demoPortal.reviewerEmail)}</strong> · Demo PIN: <code>${esc(data.demoPortal.demoPin)}</code> ·
        <a href="${esc(data.demoPortal.url)}" target="_blank" rel="noopener" style="color:#38bdf8">Open Zero-Leakage Manager Certification Portal</a>
      `;
    }
  }

  async function loadCampaigns() {
    const { campaigns } = await api('/api/campaigns');
    const html = `
      <table>
        <thead><tr><th>Campaign</th><th>Status</th><th>Progress</th><th>Decisions</th><th>Integrity</th><th>Certificate</th><th>Action</th></tr></thead>
        <tbody>
          ${campaigns
            .map((c) => {
              const s = c.summary;
              const pillCls = c.status === 'certified' ? 'ok' : 'info';
              return `<tr>
                <td><strong>${esc(c.name)}</strong><br><span class="muted">${esc(c.quarter)} · ${esc(c.framework)}</span></td>
                <td><span class="pill ${pillCls}">${esc(c.status.toUpperCase())}</span></td>
                <td>${esc(s.decided)}/${esc(s.total)} (${esc(s.completionPct)}%)</td>
                <td class="muted">Keep ${esc(s.kept)} · Revoke ${esc(s.revoked)} · Downgrade ${esc(s.downgraded)}</td>
                <td>${esc(s.integrityScore)}/100</td>
                <td>${c.certificate ? `<code>${esc(c.certificate.fingerprint)}</code>` : '<span class="muted">Unsealed</span>'}</td>
                <td><button type="button" class="btn btn-sm" data-open-campaign="${esc(c.id)}">Inspect</button></td>
              </tr>`;
            })
            .join('')}
        </tbody>
      </table>
    `;
    document.getElementById('campaignsList').innerHTML = html;
    document.querySelectorAll('[data-open-campaign]').forEach((btn) => {
      btn.addEventListener('click', () => loadCampaignDetail(btn.dataset.openCampaign));
    });
    if (selectedCampaignId) {
      await loadCampaignDetail(selectedCampaignId);
    } else if (campaigns.length > 0) {
      const active = campaigns.find((c) => c.status === 'active') || campaigns[0];
      await loadCampaignDetail(active.id);
    }
  }

  async function loadCampaignDetail(campaignId) {
    selectedCampaignId = campaignId;
    const { campaign } = await api(`/api/campaigns/${encodeURIComponent(campaignId)}`);
    const card = document.getElementById('campaignDetailCard');
    card.style.display = 'block';
    document.getElementById('campaignDetailTitle').textContent =
      `${campaign.name} (${campaign.summary.decided}/${campaign.summary.total} decided · ${campaign.status.toUpperCase()})`;
    document.getElementById('certifyCampaignBtn').disabled = campaign.status === 'certified';

    const rows = (campaign.items || [])
      .map((item) => {
        const flags = [];
        if (item.orphaned) flags.push('<span class="pill danger">ORPHANED</span>');
        if (item.dormant) flags.push('<span class="pill warn">DORMANT</span>');
        if ((item.sodConflicts || []).length > 0) flags.push('<span class="pill danger">SOD CONFLICT</span>');
        if (item.rubberStampFlagged) flags.push('<span class="pill warn">RUBBER STAMP</span>');
        const decisionBadge =
          item.decision === 'pending'
            ? '<span class="pill">PENDING</span>'
            : `<span class="pill ${item.decision === 'revoke' ? 'danger' : 'ok'}">${esc(item.decision.toUpperCase())}</span>`;
        const actions =
          campaign.status === 'active'
            ? `<div class="actions">
                <button type="button" class="btn btn-sm btn-ok" data-decide="${esc(item.id)}" data-action="keep">Keep</button>
                <button type="button" class="btn btn-sm btn-danger" data-decide="${esc(item.id)}" data-action="revoke">Revoke</button>
                <button type="button" class="btn btn-sm btn-warn" data-decide="${esc(item.id)}" data-action="downgrade">Downgrade</button>
              </div>`
            : `<span class="muted">${esc(item.decidedBy || '')}</span>`;
        return `<tr>
          <td><strong>${esc(item.userName)}</strong><br><span class="muted">${esc(item.userEmail)} (${esc(item.identityStatus)})</span></td>
          <td>${esc(item.appName)}<br><code>${esc(item.role)}</code></td>
          <td>${esc(item.riskScore)} (${esc(item.riskTier.toUpperCase())})<br>${flags.join(' ')}</td>
          <td class="muted">${esc(item.reviewerEmail)}</td>
          <td>${decisionBadge}<br><span class="muted">${esc(item.justification || '')}</span></td>
          <td>${actions}</td>
        </tr>`;
      })
      .join('');

    document.getElementById('campaignItemsTable').innerHTML = `
      <table>
        <thead><tr><th>Identity</th><th>Entitlement</th><th>Risk &amp; Flags</th><th>Reviewer</th><th>Decision</th><th>Actions</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
    `;

    document.querySelectorAll('[data-decide]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const itemId = btn.dataset.decide;
        const decision = btn.dataset.action;
        const justification =
          decision === 'keep'
            ? window.prompt('Enter business justification (min 15 chars for high/critical/SoD):', 'Verified quarterly least-privilege business need for operations.')
            : window.prompt('Enter revocation/downgrade note:', 'Access no longer required per SOC2 CC6.2 quarterly review.');
        if (justification === null) return;
        try {
          await api(`/api/campaigns/${encodeURIComponent(campaignId)}/items/${encodeURIComponent(itemId)}/decide`, {
            method: 'POST',
            body: { decision, justification }
          });
          showToast(`Item marked ${decision.toUpperCase()}`);
          await loadCampaigns();
        } catch (err) {
          showToast(err.message, true);
        }
      });
    });
  }

  async function loadJit() {
    const [jitData, idData, appData] = await Promise.all([
      api('/api/jit'),
      api('/api/identities'),
      api('/api/applications')
    ]);
    document.getElementById('jitIdentitySelect').innerHTML = (idData.identities || [])
      .map((u) => `<option value="${esc(u.id)}">${esc(u.name)} (${esc(u.status)})</option>`)
      .join('');
    document.getElementById('jitAppSelect').innerHTML = (appData.applications || [])
      .map((a) => `<option value="${esc(a.id)}">${esc(a.name)} (max ${esc(a.maxJitTtlMinutes)}m)</option>`)
      .join('');

    document.getElementById('jitGrantsTable').innerHTML = `
      <table>
        <thead><tr><th>Requester</th><th>Target App &amp; Role</th><th>TTL</th><th>Status &amp; Quorum</th><th>Approvers / Cert</th><th>Actions</th></tr></thead>
        <tbody>
          ${(jitData.grants || [])
            .slice()
            .reverse()
            .map((g) => {
              const cls = g.status === 'active' ? 'ok' : g.status === 'pending_approval' ? 'warn' : 'info';
              let actionHtml = '<span class="muted">—</span>';
              if (g.status === 'pending_approval') {
                actionHtml = `<div class="actions">
                  <button type="button" class="btn btn-sm btn-ok" data-jit-decide="${esc(g.id)}" data-action="approve">Approve</button>
                  <button type="button" class="btn btn-sm btn-danger" data-jit-decide="${esc(g.id)}" data-action="deny">Deny</button>
                </div>`;
              } else if (g.status === 'active') {
                actionHtml = `<button type="button" class="btn btn-sm btn-danger" data-jit-revoke="${esc(g.id)}">Revoke Now</button>`;
              }
              return `<tr>
                <td><strong>${esc(g.requesterName)}</strong><br><span class="muted">${esc(g.requesterEmail)}</span></td>
                <td>${esc(g.appName)}<br><code>${esc(g.role)}</code> · ${esc(g.ticketRef || '')}</td>
                <td>${esc(g.ttlMinutes)}m<br><span class="muted">${g.expiresAt ? `Exp: ${esc(g.expiresAt.slice(11, 19))}Z` : ''}</span></td>
                <td><span class="pill ${cls}">${esc(g.status.toUpperCase())}</span><br><span class="muted">${esc(g.approvals.length)}/${esc(g.requiredApprovals)} approvals</span></td>
                <td class="muted">${esc((g.approvals || []).map((a) => a.approverEmail).join(', ') || 'None')}<br>${g.certificate ? `<code>${esc(g.certificate.fingerprint)}</code>` : ''}</td>
                <td>${actionHtml}</td>
              </tr>`;
            })
            .join('')}
        </tbody>
      </table>
    `;

    document.querySelectorAll('[data-jit-decide]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          const res = await api(`/api/jit/${encodeURIComponent(btn.dataset.jitDecide)}/decide`, {
            method: 'POST',
            body: { decision: btn.dataset.action, comment: `Studio ${btn.dataset.action}` }
          });
          showToast(res.activated ? 'JIT Grant Activated & AFJG1 Certificate Issued' : `JIT decision recorded: ${res.grant.status}`);
          await loadJit();
        } catch (err) {
          showToast(err.message, true);
        }
      });
    });

    document.querySelectorAll('[data-jit-revoke]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          await api(`/api/jit/${encodeURIComponent(btn.dataset.jitRevoke)}/revoke`, {
            method: 'POST',
            body: { reason: 'Emergency revoke from Command Studio' }
          });
          showToast('JIT Grant revoked immediately');
          await loadJit();
        } catch (err) {
          showToast(err.message, true);
        }
      });
    });
  }

  async function loadEntitlementsView() {
    const [entData, sodData, revData] = await Promise.all([
      api(`/api/entitlements?filter=${encodeURIComponent(currentEntitlementFilter)}`),
      api('/api/sod/rules'),
      api('/api/revocations')
    ]);

    document.getElementById('entitlementsTable').innerHTML = `
      <table>
        <thead><tr><th>Identity</th><th>Application &amp; Role</th><th>Status</th><th>Risk Score</th><th>Flags &amp; SoD</th></tr></thead>
        <tbody>
          ${(entData.entitlements || [])
            .map((e) => {
              const badges = (e.analysis.flags || []).map((f) => `<span class="pill ${f.startsWith('ORPHANED') ? 'danger' : 'warn'}">${esc(f)}</span>`);
              for (const s of e.sodConflicts || []) {
                badges.push(`<span class="pill danger">${esc(s.code)}</span>`);
              }
              return `<tr>
                <td><strong>${esc(e.userName)}</strong><br><span class="muted">${esc(e.userEmail)} (${esc(e.analysis.identityStatus)})</span></td>
                <td>${esc(e.appName)}<br><code>${esc(e.role)}</code> · ${esc(e.privilegeLevel)}</td>
                <td><span class="pill ${e.status === 'active' ? 'ok' : ''}">${esc(e.status.toUpperCase())}</span></td>
                <td>${esc(e.analysis.score)} (${esc(e.analysis.riskTier.toUpperCase())})</td>
                <td>${badges.join(' ') || '<span class="muted">Clean</span>'}</td>
              </tr>`;
            })
            .join('')}
        </tbody>
      </table>
    `;

    document.getElementById('sodRulesTable').innerHTML = `
      <table>
        <thead><tr><th>Code</th><th>Toxic Combination</th><th>Enforcement</th></tr></thead>
        <tbody>
          ${(sodData.rules || [])
            .map(
              (r) => `<tr>
                <td><code>${esc(r.code)}</code></td>
                <td><strong>${esc(r.name)}</strong><br><span class="muted">${esc(r.sideA.appId)}:${esc(r.sideA.role)} + ${esc(r.sideB.appId)}:${esc(r.sideB.role)}</span></td>
                <td><span class="pill danger">${esc(r.enforcement.toUpperCase())}</span></td>
              </tr>`
            )
            .join('')}
        </tbody>
      </table>
    `;

    document.getElementById('revocationsTable').innerHTML = `
      <table>
        <thead><tr><th>Target</th><th>Action / Priority</th><th>Status</th><th>Execute</th></tr></thead>
        <tbody>
          ${(revData.revocations || [])
            .slice()
            .reverse()
            .map(
              (r) => `<tr>
                <td><strong>${esc(r.userEmail)}</strong><br><span class="muted">${esc(r.appName)} (${esc(r.currentRole)})</span></td>
                <td>${esc(r.action.toUpperCase())} · <span class="pill ${r.priority === 'critical' ? 'danger' : 'warn'}">${esc(r.priority.toUpperCase())}</span></td>
                <td><span class="pill ${r.status === 'completed' ? 'ok' : 'warn'}">${esc(r.status.toUpperCase())}</span></td>
                <td>${
                  r.status !== 'completed'
                    ? `<button type="button" class="btn btn-sm btn-ok" data-exec-rev="${esc(r.id)}">Mark Executed</button>`
                    : `<span class="muted">${esc(r.executionProof)}</span>`
                }</td>
              </tr>`
            )
            .join('')}
        </tbody>
      </table>
    `;

    document.querySelectorAll('[data-exec-rev]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        const proof = window.prompt('Enter IT deprovisioning proof / ticket ID:', 'Revoked via IdP Console & STS sessions terminated');
        if (!proof) return;
        try {
          await api(`/api/revocations/${encodeURIComponent(btn.dataset.execRev)}/execute`, {
            method: 'POST',
            body: { executionProof: proof }
          });
          showToast('Revocation executed and entitlement updated');
          await loadEntitlementsView();
        } catch (err) {
          showToast(err.message, true);
        }
      });
    });
  }

  async function loadVault() {
    const [evData, jwks] = await Promise.all([api('/api/evidence'), api('/api/jwks.json')]);
    document.getElementById('cryptoStatus').innerHTML = `
      <div class="muted">Active Vault KEK: <code>${esc(evData.activeVaultKid)}</code> · Public JWKS Keys: <strong>${esc((jwks.keys || []).length)}</strong></div>
    `;
    document.getElementById('evidenceTable').innerHTML = `
      <table>
        <thead><tr><th>Title</th><th>Category</th><th>Vault KEK</th><th>SHA-256</th><th>Action</th></tr></thead>
        <tbody>
          ${(evData.artifacts || [])
            .map(
              (a) => `<tr>
                <td><strong>${esc(a.title)}</strong><br><span class="muted">${esc(a.uploadedAt)}</span></td>
                <td><code>${esc(a.category)}</code></td>
                <td><code>${esc(a.vaultKid)}</code></td>
                <td><code>${esc(a.sha256.slice(0, 16))}...</code></td>
                <td><button type="button" class="btn btn-sm" data-decrypt-ev="${esc(a.id)}">Decrypt</button></td>
              </tr>`
            )
            .join('')}
        </tbody>
      </table>
    `;
    document.querySelectorAll('[data-decrypt-ev]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          const dec = await api(`/api/evidence/${encodeURIComponent(btn.dataset.decryptEv)}/decrypt`);
          const pre = document.getElementById('decryptedOutput');
          pre.style.display = 'block';
          pre.textContent = `[Decrypted ${dec.id} via ${dec.vaultKid}]\n${dec.content}`;
        } catch (err) {
          showToast(err.message, true);
        }
      });
    });
  }

  async function loadIntegrations() {
    const [whData, keyData] = await Promise.all([api('/api/webhooks'), api('/api/keys')]);
    document.getElementById('webhooksList').innerHTML = (whData.webhooks || []).length
      ? `<table><thead><tr><th>Name</th><th>URL</th><th>Format</th><th>Action</th></tr></thead><tbody>${whData.webhooks
          .map(
            (w) => `<tr>
              <td>${esc(w.name)}</td>
              <td class="muted">${esc(w.url)}</td>
              <td><code>${esc(w.format)}</code></td>
              <td>
                <button type="button" class="btn btn-sm" data-test-wh="${esc(w.id)}">Test</button>
                <button type="button" class="btn btn-sm btn-warn" data-rot-wh="${esc(w.id)}">Rotate</button>
              </td>
            </tr>`
          )
          .join('')}</tbody></table>`
      : '<p class="muted">No outbound webhooks registered yet.</p>';

    document.querySelectorAll('[data-test-wh]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          const r = await api(`/api/webhooks/${encodeURIComponent(btn.dataset.testWh)}/test`, { method: 'POST', body: {} });
          showToast(`Webhook delivery: ${r.delivery.status} (HTTP ${r.delivery.statusCode})`);
        } catch (err) {
          showToast(err.message, true);
        }
      });
    });
    document.querySelectorAll('[data-rot-wh]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          await api(`/api/webhooks/${encodeURIComponent(btn.dataset.rotWh)}/rotate-secret`, { method: 'POST', body: { graceHours: 24 } });
          showToast('Webhook secret rotated with 24h dual-secret grace window');
          await loadIntegrations();
        } catch (err) {
          showToast(err.message, true);
        }
      });
    });

    document.getElementById('keysList').innerHTML = `
      <table>
        <thead><tr><th>Name</th><th>Role</th><th>Prefix</th><th>Status</th><th>Action</th></tr></thead>
        <tbody>
          ${(keyData.keys || [])
            .map(
              (k) => `<tr>
                <td>${esc(k.name)}<br><span class="muted">${esc(k.actorEmail)}</span></td>
                <td><span class="pill info">${esc(k.role)}</span></td>
                <td><code>${esc(k.prefix)}...</code></td>
                <td><span class="pill ${k.enabled ? 'ok' : 'danger'}">${k.enabled ? 'ACTIVE' : 'REVOKED'}</span></td>
                <td>${k.enabled ? `<button type="button" class="btn btn-sm btn-danger" data-revoke-key="${esc(k.id)}">Revoke</button>` : ''}</td>
              </tr>`
            )
            .join('')}
        </tbody>
      </table>
    `;
    document.querySelectorAll('[data-revoke-key]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          await api(`/api/keys/${encodeURIComponent(btn.dataset.revokeKey)}/revoke`, { method: 'POST', body: {} });
          showToast('API key revoked');
          await loadIntegrations();
        } catch (err) {
          showToast(err.message, true);
        }
      });
    });
  }

  async function loadAudit() {
    const data = await api('/api/audit');
    const v = data.verification;
    document.getElementById('auditVerifyBanner').innerHTML = v.valid
      ? `<span class="pill ok">SHA-256 AUDIT CHAIN VERIFIED</span> <span class="muted">${esc(v.checked)} entries · Head: <code>${esc(String(v.headHash).slice(0, 24))}</code></span>`
      : `<span class="pill danger">TAMPER DETECTED AT SEQ #${esc(v.brokenAtSeq)}</span> <span class="muted">${esc(v.reason)}</span>`;

    document.getElementById('auditTable').innerHTML = `
      <table>
        <thead><tr><th>Seq</th><th>Timestamp</th><th>Action</th><th>Actor</th><th>Target</th><th>Hash</th></tr></thead>
        <tbody>
          ${(data.entries || [])
            .map(
              (e) => `<tr>
                <td>#${esc(e.seq)}</td>
                <td class="muted">${esc(e.ts.slice(0, 19).replace('T', ' '))}</td>
                <td><code>${esc(e.action)}</code></td>
                <td>${esc(e.actor)}</td>
                <td>${esc(e.targetType)}:${esc(e.targetId)}</td>
                <td><code>${esc(e.hash.slice(0, 14))}...</code></td>
              </tr>`
            )
            .join('')}
        </tbody>
      </table>
    `;
  }

  // Event wiring
  document.querySelectorAll('#mainNav button').forEach((btn) => {
    btn.addEventListener('click', () => switchView(btn.dataset.view));
  });

  document.getElementById('applyApiKeyBtn').addEventListener('click', () => {
    apiKey = apiKeyInput.value.trim() || DEFAULT_DEMO_KEY;
    localStorage.setItem('accessforge_api_key', apiKey);
    connectSse();
    loadOverview().then(() => showToast('API key applied')).catch((e) => showToast(e.message, true));
  });

  document.getElementById('refreshAllBtn').addEventListener('click', () => {
    const activeBtn = document.querySelector('#mainNav button.active');
    switchView(activeBtn ? activeBtn.dataset.view : 'overview');
  });

  document.getElementById('runSweepBtn').addEventListener('click', async () => {
    try {
      const res = await api('/api/sweep', { method: 'POST', body: {} });
      showToast(`Sweep done: ${res.expiredJit.length} JIT expired, ${res.alertsEmitted} alert(s)`);
      await loadOverview();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('createCampaignForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      const res = await api('/api/campaigns', {
        method: 'POST',
        body: {
          name: fd.get('name'),
          quarter: fd.get('quarter'),
          framework: fd.get('framework'),
          dueDays: Number(fd.get('dueDays')),
          privilegedOnly: fd.get('privilegedOnly') === 'true'
        }
      });
      ev.target.reset();
      selectedCampaignId = res.campaign.id;
      showToast(`Campaign launched with ${res.campaign.items.length} review items`);
      await loadCampaigns();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('certifyCampaignBtn').addEventListener('click', async () => {
    if (!selectedCampaignId) return;
    try {
      const res = await api(`/api/campaigns/${encodeURIComponent(selectedCampaignId)}/certify`, {
        method: 'POST',
        body: {}
      });
      showToast(`Campaign sealed! Ed25519 AFUR1 Fingerprint: ${res.certificate.fingerprint}`);
      await loadCampaigns();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('issuePortalLinkBtn').addEventListener('click', async () => {
    if (!selectedCampaignId) return;
    const reviewerEmail = window.prompt('Reviewer email for zero-leakage Manager Portal:', 'elena.vance@acmefincloud.io');
    if (!reviewerEmail) return;
    const pin = window.prompt('Set 4-6 digit portal PIN (leave blank for token-only):', '2026');
    try {
      const res = await api(`/api/campaigns/${encodeURIComponent(selectedCampaignId)}/portal-links`, {
        method: 'POST',
        body: { reviewerEmail, pin: pin || undefined }
      });
      document.getElementById('portalLinkOutput').innerHTML = `
        <div class="card" style="margin:0;padding:10px">
          Issued Manager Portal Link for <strong>${esc(res.link.reviewerEmail)}</strong> (JTI: <code>${esc(res.link.jti)}</code>):
          <a href="${esc(res.link.portalUrl)}" target="_blank" rel="noopener" style="color:#38bdf8">${esc(res.link.portalUrl)}</a>
        </div>
      `;
      showToast('Manager Certification Portal link issued');
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('createJitForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      await api('/api/jit', {
        method: 'POST',
        body: {
          identityId: fd.get('identityId'),
          appId: fd.get('appId'),
          role: fd.get('role'),
          privilegeLevel: fd.get('privilegeLevel'),
          ttlMinutes: Number(fd.get('ttlMinutes')),
          ticketRef: fd.get('ticketRef'),
          justification: fd.get('justification')
        }
      });
      ev.target.reset();
      showToast('JIT elevation request submitted (passed SoD pre-flight)');
      await loadJit();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('reapJitBtn').addEventListener('click', async () => {
    try {
      const res = await api('/api/jit/reap', { method: 'POST', body: {} });
      showToast(`Reaped ${res.reapedCount} expired JIT grant(s)`);
      await loadJit();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.querySelectorAll('#entitlementFilters button').forEach((btn) => {
    btn.addEventListener('click', () => {
      currentEntitlementFilter = btn.dataset.filter;
      loadEntitlementsView();
    });
  });

  document.getElementById('uploadEvidenceForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      await api('/api/evidence', {
        method: 'POST',
        body: {
          title: fd.get('title'),
          category: fd.get('category'),
          content: fd.get('content')
        }
      });
      ev.target.reset();
      showToast('Evidence encrypted with AES-256-GCM & stored');
      await loadVault();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('rotateSigningBtn').addEventListener('click', async () => {
    try {
      const r = await api('/api/crypto/rotate-signing-key', { method: 'POST', body: {} });
      showToast(`Rotated Ed25519 key -> ${r.activeSigningKid}`);
      await loadVault();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('rotateVaultBtn').addEventListener('click', async () => {
    try {
      const r = await api('/api/crypto/rotate-vault-key', { method: 'POST', body: {} });
      showToast(`Rotated Vault KEK -> ${r.activeVaultKid} (${r.rewrappedCount} re-wrapped)`);
      await loadVault();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('verifyCertForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      const res = await api('/api/crypto/verify-certificate', {
        method: 'POST',
        body: { certificate: fd.get('certificate') }
      });
      const pre = document.getElementById('verifyCertResult');
      pre.style.display = 'block';
      pre.textContent = JSON.stringify(res, null, 2);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('createWebhookForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      await api('/api/webhooks', {
        method: 'POST',
        body: { name: fd.get('name'), url: fd.get('url'), format: fd.get('format') }
      });
      ev.target.reset();
      showToast('Webhook registered');
      await loadIntegrations();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('createKeyForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      const res = await api('/api/keys', {
        method: 'POST',
        body: { name: fd.get('name'), role: fd.get('role'), actorEmail: fd.get('actorEmail') }
      });
      const pre = document.getElementById('newKeyOutput');
      pre.style.display = 'block';
      pre.textContent = `Copy once (shown only on creation):\n${res.key.rawKey}`;
      ev.target.reset();
      showToast('Scoped RBAC API key issued');
      await loadIntegrations();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('verifyAuditBtn').addEventListener('click', async () => {
    try {
      const v = await api('/api/audit/verify');
      showToast(v.valid ? `Audit chain verified (${v.checked} entries)` : `TAMPER DETECTED at #${v.brokenAtSeq}`, !v.valid);
      await loadAudit();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.querySelectorAll('[data-export]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const url = `${btn.dataset.export}?api_key=${encodeURIComponent(apiKey)}`;
      if (btn.dataset.open === 'true') {
        window.open(url, '_blank', 'noopener');
      } else {
        window.location.href = url;
      }
    });
  });

  connectSse();
  loadOverview().catch((e) => showToast(e.message, true));
})();
