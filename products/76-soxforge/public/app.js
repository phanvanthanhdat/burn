'use strict';

(function () {
  const state = {
    apiKey: 'sox_adm_demo_master_key_0001',
    period: '2026-FY',
    me: null,
    entities: [],
    accounts: [],
    controls: [],
    walkthroughs: [],
    testRuns: [],
    deficiencies: [],
    auditFreezeActive: false,
    sse: null,
  };

  const VIEW_TITLES = {
    overview: 'Executive ICFR Overview',
    scoping: 'Top-Down Scoping & Risk-Control Matrix (RCM)',
    testing: 'Walkthroughs (TOD) & PCAOB AS 2201 Testing (TOE)',
    deficiencies: 'Deficiencies & Materiality Aggregation (CD/SD/MW)',
    governance: 'SOX §302/§404 Sub-Certifications & Governance',
    vault: '7-Year AES-256-GCM Workpaper Vault & Exports',
    security: 'External Big-4 Auditor Portal, Webhooks & Security',
  };

  function $(id) {
    return document.getElementById(id);
  }

  function showToast(msg, isError = false) {
    const el = $('toast');
    el.textContent = msg;
    el.className = isError ? 'toast visible error' : 'toast visible';
    setTimeout(() => {
      el.className = 'toast';
    }, 3600);
  }

  function fmtUsd(cents) {
    const n = Number(cents || 0);
    return `$${(n / 100).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
  }

  function clearEl(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function cell(text, className = '') {
    const td = document.createElement('td');
    td.textContent = text === null || text === undefined ? '' : String(text);
    if (className) td.className = className;
    return td;
  }

  function badgeEl(text, kind = 'info') {
    const span = document.createElement('span');
    span.className = `badge badge-${kind}`;
    span.textContent = text;
    return span;
  }

  async function api(method, path, body = undefined) {
    const headers = { Authorization: `Bearer ${state.apiKey}` };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(path, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let json = {};
    try {
      json = JSON.parse(text);
    } catch {
      json = { raw: text };
    }
    if (!res.ok) {
      throw new Error(json.error || `HTTP ${res.status}`);
    }
    return json;
  }

  function connectSse() {
    if (state.sse) state.sse.close();
    const feed = $('sseFeed');
    const es = new EventSource(`/api/events?apiKey=${encodeURIComponent(state.apiKey)}`);
    state.sse = es;
    const appendLine = (line) => {
      feed.textContent = `${line}\n${feed.textContent}`.slice(0, 2200);
    };
    es.addEventListener('connected', (ev) => appendLine(`[SSE connected] ${ev.data}`));
    [
      'control.created',
      'walkthrough.recorded',
      'walkthrough.certified',
      'test_run.recorded',
      'test_run.certified',
      'deficiency.logged',
      'deficiency.remediated',
      'subcert.certified',
      'governance.audit_freeze',
      'radar.sweep_completed',
      'pbc.submitted',
    ].forEach((evt) => {
      es.addEventListener(evt, (ev) => appendLine(`[${evt}] ${ev.data}`));
    });
  }

  function populateSelect(selectId, items, labelFn) {
    const sel = $(selectId);
    if (!sel) return;
    clearEl(sel);
    for (const item of items) {
      const opt = document.createElement('option');
      opt.value = item.id;
      opt.textContent = labelFn(item);
      sel.appendChild(opt);
    }
  }

  async function refreshAll() {
    try {
      const [me, summary, entitiesRes, accountsRes, controlsRes, wtRes, toeRes, defRes, subRes, wvrRes, vaultRes, pbcRes, auditRes] =
        await Promise.all([
          api('GET', '/api/me'),
          api('GET', `/api/portfolio/summary?period=${encodeURIComponent(state.period)}`),
          api('GET', '/api/entities'),
          api('GET', '/api/accounts'),
          api('GET', '/api/controls'),
          api('GET', '/api/walkthroughs'),
          api('GET', '/api/tests'),
          api('GET', `/api/deficiencies?period=${encodeURIComponent(state.period)}`),
          api('GET', '/api/subcertifications'),
          api('GET', '/api/waivers'),
          api('GET', '/api/vault/artifacts'),
          api('GET', '/api/pbc'),
          api('GET', '/api/audit-log'),
        ]);

      state.me = me;
      state.entities = entitiesRes.entities || [];
      state.accounts = accountsRes.accounts || [];
      state.controls = controlsRes.controls || [];
      state.walkthroughs = wtRes.walkthroughs || [];
      state.testRuns = toeRes.testRuns || [];
      state.deficiencies = defRes.deficiencies || [];
      state.auditFreezeActive = Boolean(summary.auditFreezeActive);

      $('actorBadge').textContent = `${me.name} [${me.role}]`;
      $('freezeBadge').textContent = summary.auditFreezeActive ? 'AUDIT FREEZE ACTIVE' : summary.periodLocked ? 'PERIOD LOCKED' : 'Normal Ops';
      $('freezeBadge').className = summary.auditFreezeActive ? 'badge badge-danger' : summary.periodLocked ? 'badge badge-warn' : 'badge badge-ok';

      renderOverview(summary);
      renderScoping(summary);
      renderTesting();
      renderDeficiencies(defRes.aggregation);
      renderGovernance(subRes, wvrRes);
      renderVault(vaultRes);
      renderPbc(pbcRes.pbcRequests || []);
      renderAuditChain(auditRes);

      if (['admin', 'cfo_approver', 'ia_manager'].includes(me.role)) {
        const [invRes, whRes, radRes] = await Promise.all([
          api('GET', '/api/portal/invites'),
          api('GET', '/api/webhooks'),
          api('GET', '/api/radar/sweeps'),
        ]);
        renderInvites(invRes.invites || []);
        renderWebhooks(whRes.webhooks || []);
        if (radRes.sweeps && radRes.sweeps.length > 0) {
          $('radarOutput').textContent = JSON.stringify(radRes.sweeps[0], null, 2);
        }
      }

      const gate = await api('POST', '/api/gate/evaluate', { period: state.period });
      $('gateSummaryBox').textContent = JSON.stringify(gate, null, 2);
    } catch (err) {
      showToast(err.message, true);
    }
  }

  function renderOverview(summary) {
    const kpis = [
      { label: 'ICFR Readiness Score', value: `${summary.icfrReadinessScore} / 100`, sub: summary.deficiencies.icfrOpinion },
      { label: 'Key Controls Effective', value: `${summary.toeCertifiedEffectiveCount} / ${summary.keyControlsCount}`, sub: `${summary.toeEffectivePct}% TOE Coverage` },
      { label: 'Overall Materiality (OM)', value: fmtUsd(summary.materiality.overallMaterialityCents), sub: `PM: ${fmtUsd(summary.materiality.performanceMaterialityCents)}` },
      { label: 'Open / Aggregated MWs', value: String(summary.deficiencies.totalEffectiveMaterialWeaknesses), sub: `SD: ${summary.deficiencies.openSignificantDeficiencies} | CD: ${summary.deficiencies.openControlDeficiencies}` },
      { label: 'Walkthrough Coverage', value: `${summary.walkthroughCoveragePct}%`, sub: `${summary.walkthroughCertifiedCount} certified (SXWT1)` },
      { label: 'ITGC Reliance Risk', value: String(summary.itgcAtRiskCount), sub: summary.itgcAtRiskCount === 0 ? 'All ITGCs Effective' : 'Escalation Required' },
    ];
    const grid = $('overviewKpis');
    clearEl(grid);
    for (const k of kpis) {
      const card = document.createElement('div');
      card.className = 'kpi-card';
      const l = document.createElement('div');
      l.className = 'kpi-label';
      l.textContent = k.label;
      const v = document.createElement('div');
      v.className = 'kpi-value';
      v.textContent = k.value;
      const s = document.createElement('div');
      s.className = 'kpi-sub';
      s.textContent = k.sub;
      card.append(l, v, s);
      grid.appendChild(card);
    }
  }

  function renderScoping(summary) {
    $('materialityInfo').textContent = JSON.stringify(summary.materiality, null, 2);
    populateSelect('ctlEntity', state.entities, (e) => `${e.name} (${e.country})`);
    populateSelect('vaultEntity', state.entities, (e) => `${e.name} (${e.country})`);
    populateSelect('ctlAccount', state.accounts, (a) => `${a.code} — ${a.name}`);
    populateSelect('wtControl', state.controls, (c) => `${c.id} — ${c.title}`);
    populateSelect('toeControl', state.controls, (c) => `${c.id} — ${c.title}`);
    populateSelect('defControl', state.controls, (c) => `${c.id} — ${c.title}`);
    populateSelect('wvrControl', state.controls, (c) => `${c.id} — ${c.title}`);

    const accBody = $('accountsTableBody');
    clearEl(accBody);
    for (const a of state.accounts) {
      const tr = document.createElement('tr');
      tr.append(cell(a.code, 'mono'), cell(a.name), cell(fmtUsd(a.balanceCents)));
      const tdScope = document.createElement('td');
      tdScope.appendChild(badgeEl(a.inScope ? 'IN SCOPE' : 'OUT', a.inScope ? 'ok' : 'warn'));
      tr.appendChild(tdScope);
      accBody.appendChild(tr);
    }

    const ctlBody = $('controlsTableBody');
    clearEl(ctlBody);
    for (const c of state.controls) {
      const tr = document.createElement('tr');
      tr.append(
        cell(c.id, 'mono'),
        cell(c.title),
        cell(`${c.controlType} / ${c.frequency}`),
        cell(c.riskRating),
        cell(`${c.ownerEmail} -> ${c.reviewerEmail}`),
        cell((c.itgcDependencyIds || []).join(', ') || '-')
      );
      ctlBody.appendChild(tr);
    }
  }

  function renderTesting() {
    const wtBody = $('walkthroughsTableBody');
    clearEl(wtBody);
    for (const w of state.walkthroughs) {
      const tr = document.createElement('tr');
      tr.append(cell(w.id, 'mono'), cell(w.controlId, 'mono'), cell(w.designConclusion));
      const stTd = document.createElement('td');
      stTd.appendChild(badgeEl(w.status, w.status === 'CERTIFIED' ? 'ok' : 'warn'));
      tr.appendChild(stTd);
      const actTd = document.createElement('td');
      if (w.status !== 'CERTIFIED') {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn btn-sm';
        btn.textContent = 'Certify SXWT1';
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/walkthroughs/${encodeURIComponent(w.id)}/review`, { notes: 'Certified from Studio' });
            showToast(`Walkthrough ${w.id} certified (SXWT1)`);
            refreshAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        actTd.appendChild(btn);
      } else {
        actTd.textContent = w.reviewedBy || 'Certified';
      }
      tr.appendChild(actTd);
      wtBody.appendChild(tr);
    }

    const toeBody = $('testsTableBody');
    clearEl(toeBody);
    for (const t of state.testRuns) {
      const tr = document.createElement('tr');
      tr.append(
        cell(t.id, 'mono'),
        cell(t.controlId, 'mono'),
        cell(`${t.testedSampleCount}/${t.sampling?.totalRequiredSampleSize || 0} (exc: ${t.exceptionsCount})`),
        cell(t.conclusion)
      );
      const actTd = document.createElement('td');
      if (t.status !== 'CERTIFIED') {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn btn-sm';
        btn.textContent = 'Certify SXTE1';
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/tests/${encodeURIComponent(t.id)}/review`, { notes: 'Certified from Studio' });
            showToast(`TOE ${t.id} certified (SXTE1)`);
            refreshAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        actTd.appendChild(btn);
      } else {
        actTd.appendChild(badgeEl('SXTE1', 'ok'));
      }
      tr.appendChild(actTd);
      toeBody.appendChild(tr);
    }
  }

  function renderDeficiencies(agg) {
    const aggBody = $('aggregationTableBody');
    clearEl(aggBody);
    for (const b of (agg && agg.buckets) || []) {
      const tr = document.createElement('tr');
      tr.append(cell(b.accountName), cell(String(b.deficiencyIds.length)), cell(fmtUsd(b.combinedResidualExposureCents)));
      const sevTd = document.createElement('td');
      const kind = b.aggregatedSeverity === 'MATERIAL_WEAKNESS' ? 'danger' : b.aggregatedSeverity === 'SIGNIFICANT_DEFICIENCY' ? 'warn' : 'info';
      sevTd.appendChild(badgeEl(b.aggregatedSeverity, kind));
      tr.appendChild(sevTd);
      tr.appendChild(cell(b.escalationReason || 'Direct classification'));
      aggBody.appendChild(tr);
    }

    const defBody = $('deficienciesTableBody');
    clearEl(defBody);
    for (const d of state.deficiencies) {
      const tr = document.createElement('tr');
      tr.append(cell(d.id, 'mono'), cell(d.controlId, 'mono'), cell(d.title));
      const sevTd = document.createElement('td');
      const kind = d.severity === 'MATERIAL_WEAKNESS' ? 'danger' : d.severity === 'SIGNIFICANT_DEFICIENCY' ? 'warn' : 'info';
      sevTd.appendChild(badgeEl(d.severity, kind));
      tr.appendChild(sevTd);
      tr.append(cell(fmtUsd(d.classification?.residualExposureCents || 0)), cell(d.status));
      const actTd = document.createElement('td');
      if (d.status !== 'REMEDIATED_VERIFIED') {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn btn-secondary btn-sm';
        btn.textContent = 'Mark Ready Retest';
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/deficiencies/${encodeURIComponent(d.id)}/remediation`, { status: 'READY_FOR_RETEST' });
            showToast(`Deficiency ${d.id} ready for independent retest`);
            refreshAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        actTd.appendChild(btn);
      } else {
        actTd.appendChild(badgeEl('VERIFIED', 'ok'));
      }
      tr.appendChild(actTd);
      defBody.appendChild(tr);
    }
  }

  function renderGovernance(subRes, wvrRes) {
    const subBody = $('subCertsTableBody');
    clearEl(subBody);
    for (const s of subRes.subCertifications || []) {
      const tr = document.createElement('tr');
      tr.append(cell(s.id, 'mono'), cell(s.period), cell(s.assertionType), cell(s.status));
      const actTd = document.createElement('td');
      if (s.status !== 'CERTIFIED') {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn btn-sm';
        btn.textContent = 'CFO Sign SXSC1';
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/subcertifications/${encodeURIComponent(s.id)}/approve`, { notes: 'CFO signed' });
            showToast(`Sub-cert ${s.id} signed & period locked`);
            refreshAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        actTd.appendChild(btn);
      } else {
        actTd.appendChild(badgeEl('LOCKED', 'ok'));
      }
      tr.appendChild(actTd);
      subBody.appendChild(tr);
    }

    const wvrBody = $('waiversTableBody');
    clearEl(wvrBody);
    for (const w of wvrRes.waivers || []) {
      const tr = document.createElement('tr');
      tr.append(cell(w.id, 'mono'), cell(w.controlId, 'mono'), cell(w.status), cell((w.expiresAt || '').slice(0, 10)));
      const actTd = document.createElement('td');
      if (w.status === 'PENDING_APPROVAL') {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn btn-sm';
        btn.textContent = 'Approve SXWA1';
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/waivers/${encodeURIComponent(w.id)}/approve`, {});
            showToast(`Waiver ${w.id} approved`);
            refreshAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        actTd.appendChild(btn);
      } else if (w.status === 'APPROVED') {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn btn-danger btn-sm';
        btn.textContent = 'Revoke';
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/waivers/${encodeURIComponent(w.id)}/revoke`, { reason: 'Revoked from studio' });
            showToast(`Waiver ${w.id} revoked`);
            refreshAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        actTd.appendChild(btn);
      }
      tr.appendChild(actTd);
      wvrBody.appendChild(tr);
    }
  }

  function renderVault(vaultRes) {
    $('activeKekBadge').textContent = `Active KEK: ${vaultRes.activeKekId}`;
    const body = $('vaultTableBody');
    clearEl(body);
    for (const a of vaultRes.artifacts || []) {
      const tr = document.createElement('tr');
      tr.append(
        cell(a.id, 'mono'),
        cell(a.controlId, 'mono'),
        cell(a.filename),
        cell(a.legalHold ? '7-YR HOLD' : 'None'),
        cell(a.shredded ? 'SHREDDED' : 'ENCRYPTED')
      );
      const actTd = document.createElement('td');
      const row = document.createElement('div');
      row.className = 'btn-row';
      if (!a.shredded) {
        const decBtn = document.createElement('button');
        decBtn.type = 'button';
        decBtn.className = 'btn btn-secondary btn-sm';
        decBtn.textContent = 'Decrypt';
        decBtn.addEventListener('click', async () => {
          try {
            const r = await api('POST', `/api/vault/artifacts/${encodeURIComponent(a.id)}/decrypt`, { reason: 'Studio audit inspection' });
            const out = $('vaultDecryptOutput');
            out.classList.remove('hidden');
            out.textContent = JSON.stringify({ id: r.id, filename: r.filename, sha256: r.plaintextSha256, content: r.content }, null, 2);
          } catch (err) {
            showToast(err.message, true);
          }
        });
        const holdBtn = document.createElement('button');
        holdBtn.type = 'button';
        holdBtn.className = 'btn btn-warn btn-sm';
        holdBtn.textContent = a.legalHold ? 'Release Hold' : 'Set Hold';
        holdBtn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/vault/artifacts/${encodeURIComponent(a.id)}/legal-hold`, { legalHold: !a.legalHold });
            refreshAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        const shredBtn = document.createElement('button');
        shredBtn.type = 'button';
        shredBtn.className = 'btn btn-danger btn-sm';
        shredBtn.textContent = 'Shred';
        shredBtn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/vault/artifacts/${encodeURIComponent(a.id)}/shred`, { reason: 'Retention expired' });
            showToast(`Workpaper ${a.id} crypto-shredded`);
            refreshAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        row.append(decBtn, holdBtn, shredBtn);
      }
      actTd.appendChild(row);
      tr.appendChild(actTd);
      body.appendChild(tr);
    }
  }

  function renderInvites(invites) {
    const body = $('invitesTableBody');
    clearEl(body);
    for (const inv of invites) {
      const tr = document.createElement('tr');
      tr.append(cell(inv.id, 'mono'), cell(inv.firmName), cell(inv.active ? 'ACTIVE' : 'REVOKED'));
      const actTd = document.createElement('td');
      if (inv.active) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn btn-danger btn-sm';
        btn.textContent = 'Revoke';
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/portal/invites/${encodeURIComponent(inv.id)}/revoke`, {});
            showToast(`Invite ${inv.id} revoked`);
            refreshAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        actTd.appendChild(btn);
      }
      tr.appendChild(actTd);
      body.appendChild(tr);
    }
  }

  function renderPbc(pbcs) {
    const body = $('pbcTableBody');
    clearEl(body);
    for (const p of pbcs) {
      const tr = document.createElement('tr');
      tr.append(cell(p.id, 'mono'), cell(p.subject), cell(p.status));
      const actTd = document.createElement('td');
      if (p.status !== 'ANSWERED') {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn btn-sm';
        btn.textContent = 'Answer PBC';
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/pbc/${encodeURIComponent(p.id)}/respond`, {
              response: 'Evidence uploaded to encrypted vault with tie-out to GL Trial Balance.',
            });
            showToast(`Answered PBC ${p.id}`);
            refreshAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        actTd.appendChild(btn);
      } else {
        actTd.textContent = p.respondedBy || 'Answered';
      }
      tr.appendChild(actTd);
      body.appendChild(tr);
    }
  }

  function renderWebhooks(webhooks) {
    const body = $('webhooksTableBody');
    clearEl(body);
    for (const w of webhooks) {
      const tr = document.createElement('tr');
      tr.append(cell(w.id, 'mono'), cell(w.url), cell(w.hasPreviousSecret ? 'Yes' : 'No'));
      const actTd = document.createElement('td');
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'btn btn-secondary btn-sm';
      btn.textContent = 'Rotate Secret';
      btn.addEventListener('click', async () => {
        try {
          await api('POST', `/api/webhooks/${encodeURIComponent(w.id)}/rotate`, {});
          showToast(`Rotated secret for ${w.id}`);
          refreshAll();
        } catch (err) {
          showToast(err.message, true);
        }
      });
      actTd.appendChild(btn);
      tr.appendChild(actTd);
      body.appendChild(tr);
    }
  }

  function renderAuditChain(auditRes) {
    $('auditChainBox').textContent = JSON.stringify(
      {
        chainVerification: auditRes.verification,
        latestEntries: (auditRes.entries || []).slice(0, 8),
      },
      null,
      2
    );
  }

  function bindEvents() {
    document.querySelectorAll('.nav-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        const view = btn.getAttribute('data-view');
        document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
        document.querySelectorAll('.view-panel').forEach((p) => p.classList.remove('active'));
        btn.classList.add('active');
        $(`view-${view}`).classList.add('active');
        $('viewTitle').textContent = VIEW_TITLES[view] || 'SOXForge';
      });
    });

    $('roleSelect').addEventListener('change', (e) => {
      state.apiKey = e.target.value;
      connectSse();
      refreshAll();
    });
    $('periodSelect').addEventListener('change', (e) => {
      state.period = e.target.value;
      refreshAll();
    });
    $('refreshAllBtn').addEventListener('click', refreshAll);

    $('evalGateBtn').addEventListener('click', async () => {
      try {
        const gate = await api('POST', '/api/gate/evaluate', { period: state.period });
        $('gateSummaryBox').textContent = JSON.stringify(gate, null, 2);
        showToast(`SOX 404 Filing Gate: ${gate.decision}`);
      } catch (err) {
        showToast(err.message, true);
      }
    });

    const triggerRadar = async (force) => {
      try {
        const sweep = await api('POST', '/api/radar/sweep', { period: state.period, force });
        $('radarOutput').textContent = JSON.stringify(sweep, null, 2);
        showToast(`Posture Radar complete: Score ${sweep.icfrReadinessScore}/100`);
        refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    };
    $('runRadarQuickBtn').addEventListener('click', () => triggerRadar(false));
    $('runRadarBtn').addEventListener('click', () => triggerRadar(false));
    $('forceRadarBtn').addEventListener('click', () => triggerRadar(true));

    $('materialityForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await api('POST', '/api/materiality', {
          period: state.period,
          benchmark: $('matBenchmark').value,
          baseCents: Number($('matBaseCents').value),
          overallBps: Number($('matOverallBps').value),
        });
        showToast('Materiality thresholds updated');
        refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    function buildControlPayload() {
      const type = $('ctlType').value;
      return {
        code: $('ctlCode').value,
        title: $('ctlTitle').value,
        entityId: $('ctlEntity').value,
        accountId: type === 'ITGC' ? null : $('ctlAccount').value,
        period: state.period,
        controlType: type,
        frequency: $('ctlFreq').value,
        riskRating: $('ctlRisk').value,
        ownerEmail: $('ctlOwner').value,
        reviewerEmail: $('ctlReviewer').value,
        assertions: type === 'ITGC' ? [] : ['EXISTENCE_OCCURRENCE', 'COMPLETENESS'],
        ipeSourceReport: $('ctlIpe').value || null,
        itgcDependencyIds: type === 'AUTOMATED' || type === 'IT_DEPENDENT_MANUAL' ? ['CTL-ITGC-01'] : [],
      };
    }

    $('lintControlBtn').addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/controls/lint', buildControlPayload());
        const out = $('lintOutput');
        out.classList.remove('hidden');
        out.textContent = JSON.stringify(res, null, 2);
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $('controlForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await api('POST', '/api/controls', buildControlPayload());
        showToast('Control registered in RCM');
        refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $('samplingForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const res = await api('POST', '/api/sampling/calculate', {
          frequency: $('sampFreq').value,
          riskRating: $('sampRisk').value,
          controlType: $('sampType').value,
          itgcEffective: $('sampItgc').value === 'true',
          rollForwardMonths: Number($('sampRf').value),
        });
        $('samplingOutput').textContent = JSON.stringify(res, null, 2);
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $('walkthroughForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await api('POST', '/api/walkthroughs', {
          controlId: $('wtControl').value,
          period: state.period,
          transactionRef: $('wtTxn').value,
          ipeVerified: $('wtIpe').value === 'true',
          designConclusion: $('wtConclusion').value,
        });
        showToast('Walkthrough recorded — awaiting independent reviewer');
        refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $('toeForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await api('POST', '/api/tests', {
          controlId: $('toeControl').value,
          period: state.period,
          phase: $('toePhase').value,
          testedSampleCount: Number($('toeSample').value),
          exceptionsCount: Number($('toeExceptions').value),
          ipeCompletenessChecked: true,
          ipeAccuracyChecked: true,
          conclusion: $('toeConclusion').value,
        });
        showToast('TOE test run recorded');
        refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $('deficiencyForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await api('POST', '/api/deficiencies', {
          controlId: $('defControl').value,
          period: state.period,
          title: $('defTitle').value,
          maxPotentialMisstatementCents: Number($('defExposure').value),
          likelihood: $('defLikelihood').value,
        });
        showToast('Deficiency classified and logged');
        refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $('subCertForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await api('POST', '/api/subcertifications', {
          period: state.period,
          section: $('subSection').value,
          assertionType: $('subAssertion').value,
        });
        showToast('Sub-certification initiated — awaiting CFO approval');
        refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $('toggleFreezeBtn').addEventListener('click', async () => {
      try {
        await api('POST', '/api/governance/audit-freeze', {
          active: !state.auditFreezeActive,
          reason: !state.auditFreezeActive ? 'PCAOB inspection freeze engaged' : 'Inspection freeze lifted',
        });
        showToast('Global Audit Freeze updated');
        refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $('waiverForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await api('POST', '/api/waivers', {
          controlId: $('wvrControl').value,
          period: state.period,
          reason: $('wvrReason').value,
          ttlDays: Number($('wvrTtl').value),
        });
        showToast('Waiver requested — awaiting independent CFO approval');
        refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $('vaultForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await api('POST', '/api/vault/artifacts', {
          entityId: $('vaultEntity').value,
          controlId: $('vaultControl').value,
          period: state.period,
          filename: $('vaultFilename').value,
          legalHold: $('vaultHold').value === 'true',
          content: $('vaultContent').value,
        });
        showToast('Workpaper encrypted with AES-256-GCM AAD');
        refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $('rotateKekBtn').addEventListener('click', async () => {
      try {
        const rot = await api('POST', '/api/vault/rotate-kek', {});
        showToast(`Rotated Vault KEK to ${rot.activeKekId} (${rot.rewrappedDeks} DEKs re-wrapped)`);
        refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.querySelectorAll('[data-export]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const ep = btn.getAttribute('data-export');
        const url = `${ep}?period=${encodeURIComponent(state.period)}&apiKey=${encodeURIComponent(state.apiKey)}`;
        window.open(url, '_blank', 'noopener');
      });
    });

    $('inviteForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const inv = await api('POST', '/api/portal/invites', {
          firmName: $('invFirm').value,
          auditorEmail: $('invEmail').value,
          period: state.period,
          pin: $('invPin').value,
        });
        showToast(`Portal invite ${inv.id} issued for ${inv.firmName}`);
        refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $('webhookForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await api('POST', '/api/webhooks', { url: $('whUrl').value, events: ['*'] });
        showToast('Webhook registered');
        refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $('rotateJwksBtn').addEventListener('click', async () => {
      try {
        const r = await api('POST', '/api/security/rotate-keys', {});
        showToast(`Ed25519 JWKS rotated: active kid ${r.activeKid}`);
        refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $('verifyChainBtn').addEventListener('click', async () => {
      try {
        const r = await api('GET', '/api/audit-log');
        renderAuditChain(r);
        showToast(`Audit chain verified: ${r.verification.valid ? 'VALID' : 'BROKEN'} (${r.verification.count} entries)`);
      } catch (err) {
        showToast(err.message, true);
      }
    });
  }

  bindEvents();
  connectSse();
  refreshAll();
})();
