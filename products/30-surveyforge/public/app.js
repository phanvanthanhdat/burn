(() => {
  'use strict';

  const state = {
    apiKey: document.getElementById('apiKeyInput').value.trim(),
    sse: null,
    principal: null
  };

  function toast(msg) {
    const el = document.getElementById('toast');
    el.textContent = msg;
    el.classList.remove('hidden');
    setTimeout(() => el.classList.add('hidden'), 3200);
  }

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function fmtUsd(cents) {
    return `$${((Number(cents) || 0) / 100).toLocaleString('en-US', { maximumFractionDigits: 0 })}`;
  }

  async function api(method, url, body = null) {
    const opts = {
      method,
      headers: {
        'X-API-Key': state.apiKey
      }
    };
    if (body !== null) {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(url, opts);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return data;
  }

  function connectSse() {
    if (state.sse) state.sse.close();
    const badge = document.getElementById('sseState');
    const es = new EventSource(`/api/stream?apiKey=${encodeURIComponent(state.apiKey)}`);
    state.sse = es;
    es.addEventListener('connected', () => {
      badge.textContent = 'SSE Live';
    });
    es.addEventListener('response.submitted', () => {
      toast('Live: New survey response received!');
      loadAll();
    });
    es.addEventListener('detractor.alert', (ev) => {
      const d = JSON.parse(ev.data || '{}');
      toast(`Detractor Alert: ${d.accountName || 'Account'} (${d.priority || 'high'})`);
      loadFollowUps();
    });
    es.onerror = () => {
      badge.textContent = 'SSE Reconnecting';
    };
  }

  async function loadWorkspace() {
    const data = await api('GET', '/api/workspace');
    state.principal = data.principal;
    document.getElementById('principalStatus').textContent = `${data.principal.role} · ${data.principal.prefix}…`;
    document.getElementById('workspaceSubtitle').textContent = `${data.workspace.name} · Global Cooldown: ${data.workspace.globalCooldownDays}d`;
    document.getElementById('wsGlobalCooldown').value = data.workspace.globalCooldownDays;
    document.getElementById('wsDismissCooldown').value = data.workspace.dismissCooldownDays;
  }

  async function loadOverview() {
    const [{ analytics }, { attestations }] = await Promise.all([
      api('GET', '/api/analytics'),
      api('GET', '/api/attestations')
    ]);

    document.getElementById('overviewKpis').innerHTML = [
      { label: 'Standard NPS', val: analytics.nps.npsScore ?? 'N/A', sub: `${analytics.nps.promoters}P / ${analytics.nps.passives}Pa / ${analytics.nps.detractors}D` },
      { label: 'ARR-Weighted NPS', val: analytics.nps.arrWeightedNps ?? 'N/A', sub: `${analytics.nps.uniqueAccountsWeighted} unique accounts` },
      { label: 'CSAT %', val: analytics.csat.csatPct !== null ? `${analytics.csat.csatPct}%` : 'N/A', sub: `Avg ${analytics.csat.avgScore ?? '-'}/5` },
      { label: 'CES Score', val: analytics.ces.avgScore ?? 'N/A', sub: `${analytics.ces.lowEffortPct ?? 0}% low effort` },
      { label: 'At-Risk ARR', val: fmtUsd(analytics.nps.atRiskArrCents), sub: `${analytics.closeTheLoop.openCases} open cases` },
      { label: 'Saved ARR', val: fmtUsd(analytics.closeTheLoop.savedArrCents), sub: `Save Rate ${analytics.churnExit.saveRatePct}%` }
    ].map((k) => `
      <div class="card kpi-card">
        <div class="kpi-label">${esc(k.label)}</div>
        <div class="kpi-value">${esc(k.val)}</div>
        <div class="kpi-sub">${esc(k.sub)}</div>
      </div>`).join('');

    document.getElementById('themeMatrixBody').innerHTML = analytics.themeDrivers.map((t) => `
      <tr>
        <td><strong>${esc(t.label)}</strong></td>
        <td>${t.mentions}</td>
        <td>${t.negativeMentions}</td>
        <td><span class="badge ${t.avgSentiment >= 0.1 ? 'badge-positive' : (t.avgSentiment <= -0.1 ? 'badge-negative' : 'badge-neutral')}">${t.avgSentiment}</span></td>
        <td>${esc(fmtUsd(t.atRiskArrCents))}</td>
      </tr>`).join('') || '<tr><td colspan="5">No theme signals yet.</td></tr>';

    document.getElementById('atRiskBody').innerHTML = analytics.atRiskAccounts.map((a) => `
      <tr>
        <td><strong>${esc(a.accountName)}</strong></td>
        <td>${esc(a.plan)}</td>
        <td>${esc(fmtUsd(a.arrCents))}</td>
        <td><span class="badge badge-${esc(a.churnRiskBand)}">${a.churnRiskScore}/100</span></td>
        <td>${esc((a.themes || []).join(', '))}</td>
      </tr>`).join('') || '<tr><td colspan="5">No at-risk accounts.</td></tr>';

    document.getElementById('segmentPlanBody').innerHTML = analytics.segments.byPlan.map((s) => `
      <tr>
        <td><strong>${esc(s.segment)}</strong></td>
        <td>${s.responses}</td>
        <td>${s.npsScore ?? 'N/A'}</td>
        <td>${s.arrWeightedNps ?? 'N/A'}</td>
        <td>${s.csatPct !== null ? `${s.csatPct}%` : 'N/A'}</td>
      </tr>`).join('');

    document.getElementById('attestationsList').textContent = attestations.slice(0, 3)
      .map((a) => `[${a.certId}] ${a.periodLabel} · NPS ${a.claims.npsScore} · ARR-NPS ${a.claims.arrWeightedNps} · KID ${a.kid}`)
      .join('\n') || 'No Ed25519 attestations issued yet.';
  }

  async function loadSurveys() {
    const { surveys } = await api('GET', '/api/surveys');
    document.getElementById('surveysBody').innerHTML = surveys.map((s) => `
      <tr>
        <td><strong>${esc(s.title)}</strong><br/><small style="color:var(--muted);">/${esc(s.slug)} · v${s.version}</small></td>
        <td><span class="badge">${esc(s.type.toUpperCase())}</span></td>
        <td><span class="badge badge-${esc(s.status)}">${esc(s.status)}</span></td>
        <td>${s.responseCount}</td>
        <td>${((s.targeting?.sampleRateBps ?? 10000) / 100).toFixed(0)}%</td>
        <td>
          <button class="btn btn-secondary btn-sm" data-invite="${esc(s.id)}">Invite Link</button>
          <button class="btn btn-secondary btn-sm" data-clone="${esc(s.id)}">Clone</button>
          <a class="btn btn-secondary btn-sm" href="/portal?survey=${encodeURIComponent(s.slug)}" target="_blank" style="text-decoration:none;">Open</a>
        </td>
      </tr>`).join('');
  }

  async function loadResponses() {
    const sentiment = document.getElementById('filterSentiment').value;
    const qs = sentiment ? `?sentiment=${encodeURIComponent(sentiment)}` : '';
    const { responses } = await api('GET', `/api/responses${qs}`);
    document.getElementById('responsesBody').innerHTML = responses.map((r) => `
      <tr>
        <td><span class="badge">${esc(r.surveyType.toUpperCase())}</span><br/><small>${esc(r.surveySlug)}</small></td>
        <td><strong>${esc(r.account?.name || 'N/A')}</strong><br/><small style="color:var(--muted);">${esc(r.respondent?.email || r.respondent?.emailMasked || r.respondent?.hashedId)}</small></td>
        <td><strong>${r.primaryScore ?? '-'}</strong> <span class="badge badge-${esc(r.scoreBucket)}">${esc(r.scoreBucket)}</span></td>
        <td><span class="badge badge-${esc(r.sentiment?.label || 'neutral')}">${esc(r.sentiment?.label || 'neutral')} (${r.sentiment?.score ?? 0})</span></td>
        <td>${esc((r.sentiment?.themes || []).join(', '))}</td>
        <td><span class="badge badge-${esc(r.churnRisk?.band || 'low')}">${r.churnRisk?.score ?? 0}</span></td>
        <td style="max-width:260px;">${esc(r.comment || '')}</td>
        <td>
          <button class="btn btn-secondary btn-sm" data-testim="${esc(r.id)}" data-approved="${r.publicTestimonialApproved ? '0' : '1'}">${r.publicTestimonialApproved ? 'Unpublish' : 'Approve Quote'}</button>
          ${r.piiShredded ? '<span class="badge">PII Shredded</span>' : `<button class="btn btn-danger btn-sm" data-shred="${esc(r.id)}">Shred PII</button>`}
        </td>
      </tr>`).join('');
  }

  async function loadFatigue() {
    const data = await api('GET', '/api/fatigue');
    document.getElementById('optOutsList').textContent = data.optOuts.length
      ? JSON.stringify(data.optOuts, null, 2)
      : 'No global respondent opt-outs recorded.';
    document.getElementById('fatigueLogBox').textContent = data.recentEvents.slice(0, 20)
      .map((e) => `${e.ts.slice(0, 19)} · [${e.type}] ${e.respondentKey} (${e.surveyId})`)
      .join('\n') || 'No fatigue events logged yet.';
  }

  async function loadFollowUps() {
    const { followUps } = await api('GET', '/api/followups');
    document.getElementById('followUpsBody').innerHTML = followUps.map((f) => `
      <tr>
        <td><strong>${esc(f.accountName)}</strong><br/><small style="color:var(--muted);">${esc(fmtUsd(f.arrCents))}</small></td>
        <td><span class="badge badge-${esc(f.priority)}">${esc(f.priority)}</span></td>
        <td><span class="badge badge-${esc(f.status)}">${esc(f.status)}</span></td>
        <td>${esc(f.triggerReason)}</td>
        <td>${esc(f.owner)}</td>
        <td>${esc(f.slaDueAt.slice(0, 16))} ${f.slaBreached ? '<span class="badge badge-critical">BREACHED</span>' : ''}</td>
        <td>${esc(fmtUsd(f.savedArrCents))}</td>
        <td>
          <button class="btn btn-success btn-sm" data-case-save="${esc(f.id)}">Mark Saved</button>
          <button class="btn btn-secondary btn-sm" data-case-resolve="${esc(f.id)}">Resolve</button>
        </td>
      </tr>`).join('') || '<tr><td colspan="8">No follow-up cases open.</td></tr>';
  }

  async function loadPortals() {
    const { portals } = await api('GET', '/api/portals');
    document.getElementById('portalsBody').innerHTML = portals.map((p) => `
      <tr>
        <td><strong>${esc(p.label)}</strong></td>
        <td>${p.requirePin ? 'PIN Protected' : 'Open Link'}</td>
        <td><span class="badge ${p.revoked ? 'badge-critical' : 'badge-active'}">${p.revoked ? 'Revoked' : 'Active'}</span></td>
        <td>${esc(p.expiresAt.slice(0, 10))}</td>
        <td>
          <a class="btn btn-secondary btn-sm" href="${esc(p.portalUrl)}" target="_blank" style="text-decoration:none;">Open Portal</a>
          ${p.revoked ? '' : `<button class="btn btn-danger btn-sm" data-revoke-portal="${esc(p.jti)}">Revoke</button>`}
        </td>
      </tr>`).join('');
  }

  async function loadSecurity() {
    try {
      const [{ keys }, { webhooks }] = await Promise.all([
        api('GET', '/api/keys'),
        api('GET', '/api/webhooks')
      ]);
      document.getElementById('keysBody').innerHTML = keys.map((k) => `
        <tr>
          <td>${esc(k.name)}</td>
          <td><span class="badge">${esc(k.role)}</span></td>
          <td><code>${esc(k.prefix)}…</code></td>
          <td>${k.active ? 'Yes' : 'Revoked'}</td>
          <td>${k.active ? `<button class="btn btn-danger btn-sm" data-revoke-key="${esc(k.id)}">Revoke</button>` : ''}</td>
        </tr>`).join('');
      document.getElementById('webhooksBody').innerHTML = webhooks.map((w) => `
        <tr>
          <td>${esc(w.name)}</td>
          <td><code>${esc(w.url)}</code></td>
          <td>${esc(w.format)}</td>
          <td>
            <button class="btn btn-secondary btn-sm" data-test-wh="${esc(w.id)}">Test</button>
            <button class="btn btn-secondary btn-sm" data-rotate-wh="${esc(w.id)}">Rotate Secret</button>
          </td>
        </tr>`).join('') || '<tr><td colspan="4">No webhooks configured yet.</td></tr>';
    } catch {
      document.getElementById('keysBody').innerHTML = '<tr><td colspan="5">Admin key required to manage keys &amp; webhooks.</td></tr>';
    }
  }

  async function loadAll() {
    try {
      await loadWorkspace();
      await Promise.all([loadOverview(), loadSurveys(), loadResponses(), loadFatigue(), loadFollowUps(), loadPortals(), loadSecurity()]);
    } catch (err) {
      toast(`Error: ${err.message}`);
    }
  }

  // Navigation switching
  document.getElementById('navMenu').addEventListener('click', (e) => {
    const btn = e.target.closest('button[data-view]');
    if (!btn) return;
    document.querySelectorAll('#navMenu button').forEach((b) => b.classList.remove('active'));
    btn.classList.add('active');
    const view = btn.dataset.view;
    document.querySelectorAll('.view').forEach((v) => v.classList.remove('active'));
    document.getElementById(`view-${view}`).classList.add('active');
    document.getElementById('viewTitle').textContent = btn.textContent.replace(/^\d+\.\s*/, '');
  });

  // Topbar & Auth buttons
  document.getElementById('connectBtn').addEventListener('click', () => {
    state.apiKey = document.getElementById('apiKeyInput').value.trim();
    connectSse();
    loadAll();
  });
  document.getElementById('refreshBtn').addEventListener('click', () => loadAll());

  document.getElementById('issueAttestBtn').addEventListener('click', async () => {
    try {
      const { attestation } = await api('POST', '/api/attestations', { periodLabel: `Snapshot ${new Date().toISOString().slice(0, 10)}` });
      toast(`Signed Ed25519 Cert: ${attestation.certId}`);
      loadOverview();
    } catch (err) { toast(err.message); }
  });

  document.getElementById('printQbrBtn').addEventListener('click', () => {
    window.open(`/api/exports/report.html?mode=executive&apiKey=${encodeURIComponent(state.apiKey)}`, '_blank');
  });
  document.getElementById('exportResponsesBtn').addEventListener('click', () => {
    window.open(`/api/exports/responses.csv?apiKey=${encodeURIComponent(state.apiKey)}`, '_blank');
  });
  document.getElementById('exportThemesBtn').addEventListener('click', () => {
    window.open(`/api/exports/themes.csv?apiKey=${encodeURIComponent(state.apiKey)}`, '_blank');
  });
  document.getElementById('exportFollowUpsBtn').addEventListener('click', () => {
    window.open(`/api/exports/followups.csv?apiKey=${encodeURIComponent(state.apiKey)}`, '_blank');
  });
  document.getElementById('exportAuditCsvBtn').addEventListener('click', () => {
    window.open(`/api/exports/audit.csv?apiKey=${encodeURIComponent(state.apiKey)}`, '_blank');
  });

  // Create Survey
  document.getElementById('createSurveyBtn').addEventListener('click', async () => {
    try {
      const title = document.getElementById('newSurveyTitle').value.trim();
      const type = document.getElementById('newSurveyType').value;
      const samplePct = Number(document.getElementById('newSurveySample').value || 100);
      const accessPin = document.getElementById('newSurveyPin').value.trim();
      await api('POST', '/api/surveys', {
        title,
        type,
        accessPin: accessPin || undefined,
        targeting: { sampleRateBps: Math.round(samplePct * 100) }
      });
      document.getElementById('newSurveyTitle').value = '';
      toast('Survey created!');
      loadSurveys();
    } catch (err) { toast(err.message); }
  });

  // Survey table actions
  document.getElementById('surveysBody').addEventListener('click', async (e) => {
    const invBtn = e.target.closest('button[data-invite]');
    if (invBtn) {
      try {
        const res = await api('POST', `/api/surveys/${encodeURIComponent(invBtn.dataset.invite)}/invite-link`, {
          email: 'buyer@enterprise.example',
          name: 'Enterprise Buyer',
          accountName: 'Enterprise Demo Co',
          plan: 'enterprise',
          arrCents: 6000000
        });
        const box = document.getElementById('inviteOutput');
        box.classList.remove('hidden');
        box.textContent = `Personalized Signed Invite Link:\n${window.location.origin}${res.inviteUrl}\n\n1-Click Opt-Out Token (SFUN1):\n${res.optOutToken}`;
        toast('Issued signed SFSV1 invite link');
      } catch (err) { toast(err.message); }
    }
    const cloneBtn = e.target.closest('button[data-clone]');
    if (cloneBtn) {
      try {
        await api('POST', `/api/surveys/${encodeURIComponent(cloneBtn.dataset.clone)}/clone`, {});
        toast('Survey cloned');
        loadSurveys();
      } catch (err) { toast(err.message); }
    }
  });

  // Responses table actions
  document.getElementById('applyResponseFilterBtn').addEventListener('click', () => loadResponses());
  document.getElementById('responsesBody').addEventListener('click', async (e) => {
    const tBtn = e.target.closest('button[data-testim]');
    if (tBtn) {
      try {
        await api('PATCH', `/api/responses/${encodeURIComponent(tBtn.dataset.testim)}/testimonial`, {
          approved: tBtn.dataset.approved === '1'
        });
        toast('Testimonial approval updated');
        loadResponses();
      } catch (err) { toast(err.message); }
    }
    const sBtn = e.target.closest('button[data-shred]');
    if (sBtn) {
      try {
        await api('POST', `/api/responses/${encodeURIComponent(sBtn.dataset.shred)}/shred-pii`, {});
        toast('GDPR PII Shredded');
        loadResponses();
      } catch (err) { toast(err.message); }
    }
  });

  // Targeting Simulator & Fatigue Policy
  document.getElementById('runSimBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/targeting/simulate', {
        respondentKey: document.getElementById('simUserKey').value.trim(),
        pageUrl: document.getElementById('simUrl').value.trim(),
        traits: {
          plan: document.getElementById('simPlan').value.trim(),
          daysSinceSignup: Number(document.getElementById('simDays').value || 0)
        }
      });
      document.getElementById('simResult').textContent = JSON.stringify(res, null, 2);
    } catch (err) { toast(err.message); }
  });

  document.getElementById('saveCooldownBtn').addEventListener('click', async () => {
    try {
      await api('PATCH', '/api/workspace', {
        globalCooldownDays: Number(document.getElementById('wsGlobalCooldown').value),
        dismissCooldownDays: Number(document.getElementById('wsDismissCooldown').value)
      });
      toast('Fatigue cooldown policy updated');
      loadWorkspace();
    } catch (err) { toast(err.message); }
  });

  document.getElementById('addThemeBtn').addEventListener('click', async () => {
    try {
      await api('POST', '/api/themes', {
        id: document.getElementById('newThemeId').value.trim(),
        label: document.getElementById('newThemeLabel').value.trim(),
        keywords: document.getElementById('newThemeKeywords').value.trim()
      });
      toast('Custom theme added');
    } catch (err) { toast(err.message); }
  });

  // Follow-up Cases
  document.getElementById('runSlaSweepBtn').addEventListener('click', async () => {
    try {
      const { sweep } = await api('POST', '/api/followups/sweep', {});
      toast(`SLA Sweep: ${sweep.newlyBreachedCount} breached, ${sweep.nudgedCount} nudged`);
      loadFollowUps();
    } catch (err) { toast(err.message); }
  });

  document.getElementById('followUpsBody').addEventListener('click', async (e) => {
    const saveBtn = e.target.closest('button[data-case-save]');
    if (saveBtn) {
      try {
        await api('PATCH', `/api/followups/${encodeURIComponent(saveBtn.dataset.caseSave)}`, {
          status: 'saved',
          internalNote: 'CSM closed the loop and saved renewal.'
        });
        toast('Case marked SAVED & ARR credited');
        loadAll();
      } catch (err) { toast(err.message); }
    }
    const resBtn = e.target.closest('button[data-case-resolve]');
    if (resBtn) {
      try {
        await api('PATCH', `/api/followups/${encodeURIComponent(resBtn.dataset.caseResolve)}`, {
          status: 'resolved',
          resolutionSummary: 'Resolved via studio workflow'
        });
        toast('Case resolved');
        loadFollowUps();
      } catch (err) { toast(err.message); }
    }
  });

  // Portals
  document.getElementById('createPortalBtn').addEventListener('click', async () => {
    try {
      await api('POST', '/api/portals', {
        label: document.getElementById('portalLabelInput').value.trim() || 'Executive Voice Summary',
        pin: document.getElementById('portalPinInput').value.trim() || undefined,
        ttlDays: Number(document.getElementById('portalTtlInput').value || 30)
      });
      toast('Signed Zero-Leakage Portal created');
      loadPortals();
    } catch (err) { toast(err.message); }
  });

  document.getElementById('portalsBody').addEventListener('click', async (e) => {
    const revBtn = e.target.closest('button[data-revoke-portal]');
    if (revBtn) {
      try {
        await api('POST', `/api/portals/${encodeURIComponent(revBtn.dataset.revokePortal)}/revoke`, {});
        toast('Portal JTI revoked instantly');
        loadPortals();
      } catch (err) { toast(err.message); }
    }
  });

  // Security, Keys, Webhooks, Audit
  document.getElementById('createKeyBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/keys', {
        name: document.getElementById('newKeyName').value.trim() || 'Scoped Key',
        role: document.getElementById('newKeyRole').value
      });
      const box = document.getElementById('newKeyOutput');
      box.classList.remove('hidden');
      box.textContent = `Copy once — raw API Key:\n${res.apiKey}`;
      loadSecurity();
    } catch (err) { toast(err.message); }
  });

  document.getElementById('keysBody').addEventListener('click', async (e) => {
    const btn = e.target.closest('button[data-revoke-key]');
    if (btn) {
      try {
        await api('POST', `/api/keys/${encodeURIComponent(btn.dataset.revokeKey)}/revoke`, {});
        toast('API key revoked');
        loadSecurity();
      } catch (err) { toast(err.message); }
    }
  });

  document.getElementById('createWebhookBtn').addEventListener('click', async () => {
    try {
      await api('POST', '/api/webhooks', {
        name: document.getElementById('whName').value.trim(),
        url: document.getElementById('whUrl').value.trim(),
        format: document.getElementById('whFormat').value
      });
      toast('Webhook registered');
      loadSecurity();
    } catch (err) { toast(err.message); }
  });

  document.getElementById('webhooksBody').addEventListener('click', async (e) => {
    const tBtn = e.target.closest('button[data-test-wh]');
    if (tBtn) {
      try {
        const { delivery } = await api('POST', `/api/webhooks/${encodeURIComponent(tBtn.dataset.testWh)}/test`, {});
        toast(`Webhook test: ${delivery.status} (${delivery.statusCode})`);
      } catch (err) { toast(err.message); }
    }
    const rBtn = e.target.closest('button[data-rotate-wh]');
    if (rBtn) {
      try {
        const res = await api('POST', `/api/webhooks/${encodeURIComponent(rBtn.dataset.rotateWh)}/rotate-secret`, {});
        toast(`Secret rotated! Grace until ${res.previousSecretExpiresAt.slice(0, 16)}`);
        loadSecurity();
      } catch (err) { toast(err.message); }
    }
  });

  document.getElementById('rotateEd25519Btn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/signing-keys/rotate', {});
      document.getElementById('securityAuditBox').textContent = JSON.stringify(res, null, 2);
      toast(`Rotated Ed25519 Active KID -> ${res.activeKid}`);
    } catch (err) { toast(err.message); }
  });

  document.getElementById('verifyAuditBtn').addEventListener('click', async () => {
    try {
      const res = await api('GET', '/api/audit/verify');
      document.getElementById('securityAuditBox').textContent = JSON.stringify(res, null, 2);
      toast(res.verification.valid ? 'Audit chain 100% intact!' : 'Audit chain tampering detected!');
    } catch (err) { toast(err.message); }
  });

  document.getElementById('downloadForensicBtn').addEventListener('click', async () => {
    try {
      const bundle = await api('GET', '/api/forensic-bundle');
      document.getElementById('securityAuditBox').textContent = JSON.stringify(bundle, null, 2);
      toast('Forensic compliance bundle loaded');
    } catch (err) { toast(err.message); }
  });

  // Init
  connectSse();
  loadAll();
})();
