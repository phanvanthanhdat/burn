'use strict';

(function () {
  let apiKey = document.getElementById('apiKeyInput').value.trim();
  let sseSource = null;
  let cachedVendors = [];
  let cachedWorkspace = { name: 'VendorForge', slug: 'acme-cloud' };

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function fmtUsd(cents) {
    const val = (Number(cents) || 0) / 100;
    return `$${val.toLocaleString('en-US', { minimumFractionDigits: 0, maximumFractionDigits: 0 })}`;
  }

  function showToast(msg) {
    const el = document.getElementById('toast');
    el.textContent = msg;
    el.style.display = 'block';
    clearTimeout(showToast._t);
    showToast._t = setTimeout(() => { el.style.display = 'none'; }, 3500);
  }

  async function apiFetch(path, options = {}) {
    const headers = {
      'Content-Type': 'application/json',
      'X-API-Key': apiKey,
      ...(options.headers || {})
    };
    const res = await fetch(path, { ...options, headers });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || `Request failed (${res.status})`);
    }
    return data;
  }

  async function downloadFile(path, filename) {
    const res = await fetch(path, { headers: { 'X-API-Key': apiKey } });
    if (!res.ok) throw new Error('Export failed');
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  function connectSse() {
    if (sseSource) sseSource.close();
    const badge = document.getElementById('sseBadge');
    const feed = document.getElementById('sseFeed');
    sseSource = new EventSource(`/api/stream?apiKey=${encodeURIComponent(apiKey)}`);
    sseSource.addEventListener('connected', () => {
      badge.textContent = 'LIVE SSE';
      badge.className = 'pill pill-approved';
    });
    const events = [
      'vendor.created', 'vendor.approved', 'vendor.conditionally_approved', 'vendor.rejected',
      'contract.created', 'contract.renewal_decision', 'assessment.dispatched', 'assessment.submitted',
      'finding.created', 'evidence.uploaded', 'renewal.deadline_approaching', 'renewal.window_missed'
    ];
    for (const ev of events) {
      sseSource.addEventListener(ev, (e) => {
        const line = `[${new Date().toLocaleTimeString()}] ${ev}: ${e.data}`;
        feed.textContent = `${line}\n${feed.textContent}`.slice(0, 4000);
      });
    }
    sseSource.onerror = () => {
      badge.textContent = 'RECONNECTING';
      badge.className = 'pill pill-high';
    };
  }

  function populateVendorSelects() {
    const ids = ['evidenceVendorSelect', 'contractVendorSelect', 'assessmentVendorSelect', 'findingVendorSelect'];
    const opts = cachedVendors.map((v) => `<option value="${esc(v.id)}">${esc(v.name)} (${esc(v.inherentTier)})</option>`).join('');
    for (const id of ids) {
      const el = document.getElementById(id);
      if (el) el.innerHTML = opts;
    }
  }

  async function loadOverview() {
    const data = await apiFetch('/api/overview');
    cachedWorkspace = data.workspace;
    document.getElementById('workspaceTitle').textContent = `${data.workspace.name} — VendorForge TPRM Studio`;
    const p = data.posture;
    const s = data.spend;
    document.getElementById('overviewKpis').innerHTML = `
      <div class="kpi-card"><div class="kpi-label">TPRM Posture Score</div><div class="kpi-value" style="color:var(--emerald)">${p.postureScore}/100</div><div class="kpi-sub">Avg Residual Risk: ${p.avgResidualRisk}</div></div>
      <div class="kpi-card"><div class="kpi-label">Active Vendors</div><div class="kpi-value">${p.activeVendorCount}</div><div class="kpi-sub">${p.subprocessorCount} Subprocessors &bull; ${p.aiVendorCount} AI/LLM</div></div>
      <div class="kpi-card"><div class="kpi-label">Annual SaaS Spend</div><div class="kpi-value">${fmtUsd(s.totalAnnualSpendCents)}</div><div class="kpi-sub">90d Renewal Exposure: ${fmtUsd(s.upcoming90dExposureCents)}</div></div>
      <div class="kpi-card"><div class="kpi-label">Auto-Renew At Risk (60d)</div><div class="kpi-value" style="color:var(--amber)">${fmtUsd(s.autoRenewAtRiskCents)}</div><div class="kpi-sub">Critical (&le;14d): ${s.urgencyCounts?.critical_14d || 0} &bull; Urgent: ${s.urgencyCounts?.urgent_30d || 0}</div></div>
      <div class="kpi-card"><div class="kpi-label">Open Risk Findings</div><div class="kpi-value" style="color:${p.criticalFindingsCount > 0 ? 'var(--rose)' : 'var(--accent)'}">${p.openFindingsCount}</div><div class="kpi-sub">${p.criticalFindingsCount} Critical &bull; ${p.expiredEvidenceCount} Expired Certs</div></div>
    `;
    const overlaps = s.overlaps || [];
    document.getElementById('overlapList').innerHTML = overlaps.length === 0
      ? '<p style="color:var(--text-muted);font-size:13px">No overlapping SaaS categories detected.</p>'
      : overlaps.map((o) => `
        <div style="padding:10px;border:1px solid var(--border);border-radius:8px;margin-bottom:8px;">
          <div style="display:flex;justify-content:space-between;align-items:center;">
            <strong>${esc(o.category)} (${o.vendorCount} overlapping tools)</strong>
            <span class="pill pill-high">Est. Save ${fmtUsd(o.potentialSavingsCents)}/yr</span>
          </div>
          <div style="font-size:12px;color:var(--text-secondary);margin-top:4px;">
            ${o.vendors.map((v) => `${esc(v.vendorName)} (${fmtUsd(v.annualSpendCents)})`).join(' vs ')}
          </div>
        </div>
      `).join('');

    const origin = window.location.origin;
    document.getElementById('widgetSnippet').textContent = `<div id="vendorforge-subprocessors"></div>\n<script src="${origin}/widget/${cachedWorkspace.slug}.js" data-target="#vendorforge-subprocessors" async></script>`;
  }

  async function loadVendors() {
    const data = await apiFetch('/api/vendors');
    cachedVendors = data.vendors || [];
    populateVendorSelects();
    document.getElementById('vendorsTableBody').innerHTML = cachedVendors.map((v) => {
      const blockers = v.riskSummary?.complianceBlockers || [];
      const assurances = v.riskSummary?.verifiedEvidenceTypes || [];
      return `
        <tr>
          <td><strong>${esc(v.name)}</strong><br><small style="color:var(--text-muted)">${esc(v.domain)} &bull; ${esc(v.category)} ${v.isSubprocessor ? '&bull; SUBPROCESSOR' : ''}</small></td>
          <td><span class="pill pill-${esc(v.inherentTier)}">${v.inherentScore} ${esc(v.inherentTier)}</span></td>
          <td><span class="pill pill-${esc(v.residualTier)}">${v.residualScore} ${esc(v.residualTier)}</span></td>
          <td><small>${esc(assurances.join(', ') || 'None')}</small></td>
          <td>
            <span class="pill pill-${esc(v.status)}">${esc(v.status)}</span>
            ${blockers.length > 0 ? `<br><small style="color:var(--rose)">Gate: ${esc(blockers.join(', '))}</small>` : ''}
          </td>
          <td>
            <button class="btn btn-sm btn-success" data-approve-vendor="${esc(v.id)}">Approve + Cert</button>
            <button class="btn btn-sm btn-danger" data-reject-vendor="${esc(v.id)}">Reject</button>
          </td>
        </tr>
      `;
    }).join('');
  }

  async function loadRadar() {
    const data = await apiFetch('/api/contracts');
    const contracts = data.contracts || [];
    document.getElementById('radarTableBody').innerHTML = contracts.map((c) => `
      <tr>
        <td><strong>${esc(c.vendorName)}</strong><br><small style="color:var(--text-muted)">${esc(c.contractTitle)}</small></td>
        <td><strong>${fmtUsd(c.annualSpendCents)}</strong><br><small style="color:var(--text-muted)">${c.seatCount} seats</small></td>
        <td><strong>${esc(c.cancelByDate || '—')}</strong><br><small style="color:var(--text-muted)">${c.daysUntilCancelDeadline ?? '—'} days left</small></td>
        <td>${esc(c.renewalDate)}</td>
        <td><span class="pill pill-${esc(c.urgency)}">${esc(c.urgency)}</span></td>
        <td><span class="pill pill-${esc(c.status)}">${esc(c.status)}</span></td>
        <td style="white-space:nowrap;">
          <button class="btn btn-sm btn-success" data-contract-decision="${esc(c.id)}" data-action="renew">Renew</button>
          <button class="btn btn-sm" data-contract-decision="${esc(c.id)}" data-action="renegotiate">Negotiate</button>
          <button class="btn btn-sm btn-danger" data-contract-decision="${esc(c.id)}" data-action="terminate">Kill-Switch</button>
          <button class="btn btn-sm" data-contract-link="${esc(c.id)}">Link</button>
        </td>
      </tr>
    `).join('');
  }

  async function loadAssessments() {
    const [tplRes, asmRes] = await Promise.all([apiFetch('/api/templates'), apiFetch('/api/assessments')]);
    document.getElementById('templateSelect').innerHTML = (tplRes.templates || [])
      .map((t) => `<option value="${esc(t.id)}">${esc(t.name)} (${t.questions.length} Qs)</option>`)
      .join('');
    document.getElementById('assessmentsTableBody').innerHTML = (asmRes.assessments || []).map((a) => `
      <tr>
        <td><strong>${esc(a.title)}</strong><br><small style="color:var(--text-muted)">Due ${esc(a.dueDate)} ${a.pinProtected ? '&bull; PIN Protected' : ''}</small></td>
        <td>${esc(a.framework)}</td>
        <td><span class="pill pill-${esc(a.status)}">${esc(a.status)}</span></td>
        <td>${a.scorePercent !== null ? `<strong>${a.scorePercent}%</strong>` : '—'}</td>
        <td>${(a.knockoutFailures || []).length}</td>
        <td>
          ${a.portalToken && a.portalToken !== '[REDACTED]' ? `<a class="btn btn-sm" href="/portal?token=${encodeURIComponent(a.portalToken)}" target="_blank">Open Portal</a>` : '—'}
          <button class="btn btn-sm btn-danger" data-revoke-jti="${esc(a.portalJti)}">Revoke</button>
        </td>
      </tr>
    `).join('') || '<tr><td colspan="6" style="color:var(--text-muted)">No assessments dispatched yet.</td></tr>';
  }

  async function loadFindings() {
    const data = await apiFetch('/api/findings');
    const vendorMap = new Map(cachedVendors.map((v) => [v.id, v.name]));
    document.getElementById('findingsTableBody').innerHTML = (data.findings || []).map((f) => `
      <tr>
        <td><span class="pill pill-${esc(f.severity)}">${esc(f.severity)}</span></td>
        <td><strong>${esc(f.title)}</strong><br><small style="color:var(--text-muted)">${esc(f.description || '')}</small></td>
        <td>${esc(vendorMap.get(f.vendorId) || f.vendorId)}</td>
        <td>${esc(f.dueDate || '—')}</td>
        <td><span class="pill pill-${esc(f.status)}">${esc(f.status)}</span></td>
        <td>
          ${f.status !== 'resolved' ? `<button class="btn btn-sm btn-success" data-resolve-finding="${esc(f.id)}">Resolve</button>` : 'Done'}
        </td>
      </tr>
    `).join('') || '<tr><td colspan="6" style="color:var(--text-muted)">No risk findings recorded.</td></tr>';
  }

  async function loadSubprocessors() {
    const res = await fetch('/api/public/subprocessors');
    const data = await res.json();
    document.getElementById('subprocessorsTableBody').innerHTML = (data.subprocessors || []).map((sp) => `
      <tr>
        <td><strong>${esc(sp.name)}</strong><br><small style="color:var(--text-muted)">${esc(sp.domain)}</small></td>
        <td>${esc(sp.category)}</td>
        <td>${esc(sp.purpose)}</td>
        <td>${esc(sp.hostingRegion)}</td>
        <td>${esc((sp.certifications || []).join(', '))}</td>
      </tr>
    `).join('');
  }

  async function loadSecurity() {
    const [auditData, whData, keysData] = await Promise.all([
      apiFetch('/api/audit'),
      apiFetch('/api/webhooks').catch(() => ({ webhooks: [], deliveries: [] })),
      apiFetch('/api/api-keys').catch(() => ({ apiKeys: [] }))
    ]);
    const badge = document.getElementById('auditIntegrityBadge');
    badge.textContent = auditData.verification.valid
      ? `SHA-256 VERIFIED (${auditData.verification.checked} entries)`
      : `TAMPER DETECTED AT #${auditData.verification.brokenAtSeq}`;
    badge.className = auditData.verification.valid ? 'pill pill-approved' : 'pill pill-critical';

    document.getElementById('auditTableBody').innerHTML = (auditData.entries || []).slice(0, 25).map((e) => `
      <tr>
        <td>${e.seq}</td>
        <td><small>${esc(e.ts.slice(0, 19).replace('T', ' '))}</small></td>
        <td><code>${esc(e.action)}</code></td>
        <td>${esc(e.actor)}</td>
        <td><small>${esc(e.targetType)}:${esc(e.targetId)}</small></td>
        <td><code>${esc(e.hash.slice(0, 14))}…</code></td>
      </tr>
    `).join('');

    document.getElementById('webhooksList').innerHTML = (whData.webhooks || []).map((w) => `
      <div style="display:flex;justify-content:space-between;align-items:center;padding:6px 0;border-bottom:1px solid var(--border);">
        <span><strong>${esc(w.name)}</strong> (${esc(w.format)}) &bull; ${esc(w.url)}</span>
        <button class="btn btn-sm" data-rotate-wh="${esc(w.id)}">Rotate Secret</button>
      </div>
    `).join('') || '<span style="color:var(--text-muted)">No webhooks configured.</span>';

    document.getElementById('apiKeysTableBody').innerHTML = (keysData.apiKeys || []).map((k) => `
      <tr>
        <td>${esc(k.name)}</td>
        <td><span class="pill pill-medium">${esc(k.role)}</span></td>
        <td><code>${esc(k.prefix)}…</code></td>
        <td><span class="pill ${k.active ? 'pill-approved' : 'pill-terminated'}">${k.active ? 'active' : 'revoked'}</span></td>
        <td>${k.active && k.id !== 'key_admin_bootstrap' ? `<button class="btn btn-sm btn-danger" data-revoke-key="${esc(k.id)}">Revoke</button>` : '—'}</td>
      </tr>
    `).join('');
  }

  async function refreshAll() {
    try {
      await loadOverview();
      await loadVendors();
      await Promise.all([loadRadar(), loadAssessments(), loadFindings(), loadSubprocessors(), loadSecurity()]);
    } catch (err) {
      showToast(`Error: ${err.message}`);
    }
  }

  // Navigation
  document.getElementById('navList').addEventListener('click', (e) => {
    const btn = e.target.closest('.nav-btn');
    if (!btn) return;
    document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
    document.querySelectorAll('.view').forEach((v) => v.classList.remove('active'));
    btn.classList.add('active');
    document.getElementById(`view-${btn.dataset.view}`).classList.add('active');
  });

  document.getElementById('connectBtn').addEventListener('click', () => {
    apiKey = document.getElementById('apiKeyInput').value.trim();
    document.getElementById('evidencePackBtn').href = `/api/exports/evidence-pack.html?apiKey=${encodeURIComponent(apiKey)}`;
    connectSse();
    refreshAll();
    showToast('Connected with updated API key');
  });

  document.getElementById('runSweepBtn').addEventListener('click', async () => {
    try {
      const res = await apiFetch('/api/radar/tick', { method: 'POST', body: JSON.stringify({}) });
      showToast(`Radar sweep complete: ${res.alertsTriggered} alert(s) triggered`);
      await refreshAll();
    } catch (err) {
      showToast(`Sweep failed: ${err.message}`);
    }
  });

  document.getElementById('createVendorForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const body = {
      name: fd.get('name'),
      domain: fd.get('domain'),
      category: fd.get('category'),
      department: fd.get('department'),
      dataClassification: fd.get('dataClassification'),
      accessPrivilege: fd.get('accessPrivilege'),
      operationalCriticality: fd.get('operationalCriticality'),
      hostingRegion: fd.get('hostingRegion'),
      isSubprocessor: fd.get('isSubprocessor') === 'on',
      aiTrainingExposure: fd.get('aiTrainingExposure') === 'on',
      customerFacing: fd.get('customerFacing') === 'on',
      crossBorderTransfer: fd.get('crossBorderTransfer') === 'on'
    };
    try {
      await apiFetch('/api/vendors', { method: 'POST', body: JSON.stringify(body) });
      e.target.reset();
      showToast('Vendor onboarded & risk scored');
      await refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('uploadEvidenceForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const vendorId = fd.get('vendorId');
    try {
      await apiFetch(`/api/vendors/${encodeURIComponent(vendorId)}/evidence`, {
        method: 'POST',
        body: JSON.stringify({
          evidenceType: fd.get('evidenceType'),
          title: fd.get('title'),
          expiresAt: fd.get('expiresAt'),
          content: fd.get('content'),
          verified: fd.get('verified') === 'on'
        })
      });
      e.target.reset();
      showToast('Evidence encrypted in AES-256-GCM vault');
      await refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('createContractForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await apiFetch('/api/contracts', {
        method: 'POST',
        body: JSON.stringify({
          vendorId: fd.get('vendorId'),
          contractTitle: fd.get('contractTitle'),
          annualSpendCents: Math.round(Number(fd.get('annualSpendUsd') || 0) * 100),
          seatCount: Number(fd.get('seatCount') || 0),
          renewalDate: fd.get('renewalDate'),
          noticeWindowDays: Number(fd.get('noticeWindowDays') || 60),
          autoRenew: fd.get('autoRenew') === 'on'
        })
      });
      e.target.reset();
      showToast('Contract added to Auto-Renewal Radar');
      await refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('dispatchAssessmentForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      const res = await apiFetch('/api/assessments', {
        method: 'POST',
        body: JSON.stringify({
          vendorId: fd.get('vendorId'),
          templateId: fd.get('templateId'),
          vendorContactEmail: fd.get('vendorContactEmail'),
          portalPin: fd.get('portalPin') || undefined,
          dueDays: Number(fd.get('dueDays') || 14)
        })
      });
      const box = document.getElementById('lastPortalBox');
      box.style.display = 'block';
      box.innerHTML = `<div class="code-block">Portal URL: <a href="${esc(res.portalUrl)}" target="_blank" style="color:#38bdf8">${esc(window.location.origin + res.portalUrl)}</a></div>`;
      showToast('Signed Vendor Assessment Portal link generated');
      await loadAssessments();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('createFindingForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await apiFetch('/api/findings', {
        method: 'POST',
        body: JSON.stringify({
          vendorId: fd.get('vendorId'),
          title: fd.get('title'),
          severity: fd.get('severity'),
          dueDate: fd.get('dueDate') || null,
          description: fd.get('description')
        })
      });
      e.target.reset();
      showToast('Risk finding logged');
      await refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('createWebhookForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await apiFetch('/api/webhooks', {
        method: 'POST',
        body: JSON.stringify({ name: fd.get('name'), url: fd.get('url'), format: fd.get('format') })
      });
      e.target.reset();
      showToast('Webhook registered');
      await loadSecurity();
    } catch (err) {
      showToast(err.message);
    }
  });

  // Delegated table actions
  document.body.addEventListener('click', async (e) => {
    const approveId = e.target.getAttribute('data-approve-vendor');
    if (approveId) {
      try {
        const res = await apiFetch(`/api/vendors/${encodeURIComponent(approveId)}/decision`, {
          method: 'POST',
          body: JSON.stringify({ decision: 'approved' })
        });
        showToast(`Approved! Ed25519 Cert: ${res.certificate.fingerprint}`);
        await refreshAll();
      } catch (err) {
        showToast(err.message);
      }
      return;
    }

    const rejectId = e.target.getAttribute('data-reject-vendor');
    if (rejectId) {
      try {
        await apiFetch(`/api/vendors/${encodeURIComponent(rejectId)}/decision`, {
          method: 'POST',
          body: JSON.stringify({ decision: 'rejected', justification: 'Rejected via Operations Studio' })
        });
        showToast('Vendor rejected');
        await refreshAll();
      } catch (err) {
        showToast(err.message);
      }
      return;
    }

    const contractId = e.target.getAttribute('data-contract-decision');
    if (contractId) {
      const action = e.target.getAttribute('data-action');
      try {
        await apiFetch(`/api/contracts/${encodeURIComponent(contractId)}/decision`, {
          method: 'POST',
          body: JSON.stringify({ decision: action, rationale: `Studio action: ${action}` })
        });
        showToast(`Contract updated: ${action}`);
        await refreshAll();
      } catch (err) {
        showToast(err.message);
      }
      return;
    }

    const killLinkId = e.target.getAttribute('data-contract-link');
    if (killLinkId) {
      try {
        const res = await apiFetch(`/api/contracts/${encodeURIComponent(killLinkId)}/killswitch-link`, {
          method: 'POST',
          body: JSON.stringify({})
        });
        window.open(res.portalUrl, '_blank');
      } catch (err) {
        showToast(err.message);
      }
      return;
    }

    const revokeJti = e.target.getAttribute('data-revoke-jti');
    if (revokeJti) {
      try {
        await apiFetch('/api/tokens/revoke', { method: 'POST', body: JSON.stringify({ jti: revokeJti }) });
        showToast(`Portal token revoked (${revokeJti})`);
        await loadSecurity();
      } catch (err) {
        showToast(err.message);
      }
      return;
    }

    const resolveFindingId = e.target.getAttribute('data-resolve-finding');
    if (resolveFindingId) {
      try {
        await apiFetch(`/api/findings/${encodeURIComponent(resolveFindingId)}`, {
          method: 'PATCH',
          body: JSON.stringify({ status: 'resolved' })
        });
        showToast('Finding marked resolved');
        await refreshAll();
      } catch (err) {
        showToast(err.message);
      }
      return;
    }

    const rotateWhId = e.target.getAttribute('data-rotate-wh');
    if (rotateWhId) {
      try {
        await apiFetch(`/api/webhooks/${encodeURIComponent(rotateWhId)}/rotate`, { method: 'POST', body: JSON.stringify({}) });
        showToast('Webhook secret rotated (24h dual-secret grace)');
        await loadSecurity();
      } catch (err) {
        showToast(err.message);
      }
      return;
    }

    const revokeKeyId = e.target.getAttribute('data-revoke-key');
    if (revokeKeyId) {
      try {
        await apiFetch(`/api/api-keys/${encodeURIComponent(revokeKeyId)}/revoke`, { method: 'POST', body: JSON.stringify({}) });
        showToast('API key revoked');
        await loadSecurity();
      } catch (err) {
        showToast(err.message);
      }
    }
  });

  document.getElementById('rotateSigningBtn').addEventListener('click', async () => {
    try {
      const res = await apiFetch('/api/keys/rotate-signing', { method: 'POST', body: JSON.stringify({}) });
      showToast(`Rotated Ed25519 JWKS key -> ${res.activeKid}`);
      await loadSecurity();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('rotateVaultBtn').addEventListener('click', async () => {
    try {
      const res = await apiFetch('/api/keys/rotate-vault', { method: 'POST', body: JSON.stringify({}) });
      showToast(`Vault rotated -> ${res.activeVaultKeyId} (${res.reencryptedCount} docs re-wrapped)`);
      await loadSecurity();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('createObserverKeyBtn').addEventListener('click', async () => {
    try {
      const res = await apiFetch('/api/api-keys', {
        method: 'POST',
        body: JSON.stringify({ name: 'Read-Only Auditor Key', role: 'observer' })
      });
      const banner = document.getElementById('newKeyBanner');
      banner.style.display = 'block';
      banner.textContent = `New Observer Key (copy once): ${res.rawKey}`;
      await loadSecurity();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('exportVendorsCsvBtn').addEventListener('click', () => downloadFile('/api/exports/vendors.csv', 'vendorforge-vendors.csv').catch((e) => showToast(e.message)));
  document.getElementById('exportRadarCsvBtn').addEventListener('click', () => downloadFile('/api/exports/radar.csv', 'vendorforge-renewal-radar.csv').catch((e) => showToast(e.message)));
  document.getElementById('exportFindingsCsvBtn').addEventListener('click', () => downloadFile('/api/exports/findings.csv', 'vendorforge-findings.csv').catch((e) => showToast(e.message)));
  document.getElementById('downloadForensicBtn').addEventListener('click', () => downloadFile('/api/exports/forensic-bundle.json', 'vendorforge-forensic-bundle.json').catch((e) => showToast(e.message)));

  document.getElementById('evidencePackBtn').href = `/api/exports/evidence-pack.html?apiKey=${encodeURIComponent(apiKey)}`;
  connectSse();
  refreshAll();
})();
