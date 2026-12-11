'use strict';

(function () {
  const state = {
    apiKey: 'wf_adm_demo_2026',
    selectedCaseId: null,
    cases: [],
    investigators: [],
    sse: null,
  };

  function el(id) {
    return document.getElementById(id);
  }

  function clearEl(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function tdText(text, className) {
    const td = document.createElement('td');
    td.textContent = text === null || text === undefined ? '' : String(text);
    if (className) td.className = className;
    return td;
  }

  function pill(text, tone) {
    const span = document.createElement('span');
    span.className = `pill pill-${tone}`;
    span.textContent = text;
    return span;
  }

  function showToast(msg) {
    const box = el('globalToast');
    el('globalError').classList.add('hidden');
    box.textContent = msg;
    box.classList.remove('hidden');
    setTimeout(() => box.classList.add('hidden'), 5000);
  }

  function showError(msg) {
    const box = el('globalError');
    el('globalToast').classList.add('hidden');
    box.textContent = msg;
    box.classList.remove('hidden');
  }

  async function api(method, path, body) {
    const headers = { 'X-API-Key': state.apiKey };
    const opts = { method, headers };
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const resp = await fetch(path, opts);
    const contentType = resp.headers.get('content-type') || '';
    const data = contentType.includes('application/json') ? await resp.json() : await resp.text();
    if (!resp.ok) {
      const message = (data && data.error) || `HTTP ${resp.status}`;
      throw new Error(message);
    }
    return data;
  }

  function connectSse() {
    if (state.sse) state.sse.close();
    const badge = el('sseStatus');
    badge.textContent = 'SSE: Connecting';
    const es = new EventSource(`/api/events?apiKey=${encodeURIComponent(state.apiKey)}`);
    es.addEventListener('connected', () => {
      badge.textContent = 'SSE: Live';
      badge.className = 'pill pill-ok';
    });
    es.addEventListener('case.submitted', () => {
      showToast('Live alert: New anonymous whistleblower report received.');
      refreshAll();
    });
    es.addEventListener('case.acknowledged', () => refreshAll());
    es.addEventListener('case.closed', () => refreshAll());
    es.addEventListener('retaliation.reported', () => {
      showError('CRITICAL LIVE ALERT: Suspected retaliation reported.');
      refreshAll();
    });
    es.onerror = () => {
      badge.textContent = 'SSE: Reconnecting';
      badge.className = 'pill pill-warn';
    };
    state.sse = es;
  }

  function switchView(viewName) {
    document.querySelectorAll('.nav-btn').forEach((b) => {
      b.classList.toggle('active', b.getAttribute('data-view') === viewName);
    });
    document.querySelectorAll('.view').forEach((sec) => {
      sec.classList.toggle('active', sec.id === `view-${viewName}`);
    });
  }

  function renderKpis(overview) {
    const grid = el('overviewKpis');
    clearEl(grid);
    const m = overview.metrics;
    const cards = [
      { label: 'Compliance Gate', value: overview.complianceGate.decision },
      { label: 'Total Cases', value: String(m.totalCases) },
      { label: 'Open Investigations', value: String(m.openCases) },
      { label: 'Board/SOX Escalated', value: String(m.boardEscalatedCount) },
      { label: 'Ethical Wall Recusals', value: String(m.totalRecusalsEnforced) },
      { label: 'Open Retaliation Alerts', value: String(m.openRetaliationAlerts) },
    ];
    for (const item of cards) {
      const div = document.createElement('div');
      div.className = 'card';
      const lbl = document.createElement('div');
      lbl.className = 'kpi-label';
      lbl.textContent = item.label;
      const val = document.createElement('div');
      val.className = 'kpi-value';
      val.textContent = item.value;
      div.appendChild(lbl);
      div.appendChild(val);
      grid.appendChild(div);
    }
    el('gateSummary').textContent = `Workspace: ${overview.workspace.name} | Actor: ${overview.actor.name} (${overview.actor.role}) | Audit Chain: ${
      overview.auditChain.valid ? 'VALID' : 'BROKEN'
    } (${overview.auditChain.total} entries)`;
  }

  function renderOverviewCases(cases) {
    const tbody = el('overviewCasesBody');
    clearEl(tbody);
    for (const c of cases) {
      const tr = document.createElement('tr');
      tr.appendChild(tdText(c.caseCode, 'mono'));
      tr.appendChild(tdText(c.title));
      tr.appendChild(tdText(c.jurisdiction));
      const sevTd = document.createElement('td');
      sevTd.appendChild(pill(c.severity, c.severity === 'critical' ? 'danger' : c.severity === 'high' ? 'warn' : 'info'));
      tr.appendChild(sevTd);
      tr.appendChild(tdText(c.status));
      const ackTd = document.createElement('td');
      ackTd.appendChild(pill(c.sla.ackStatus, c.sla.ackStatus === 'BREACHED' ? 'danger' : 'ok'));
      tr.appendChild(ackTd);
      const fbTd = document.createElement('td');
      fbTd.appendChild(pill(c.sla.feedbackStatus, c.sla.feedbackStatus === 'BREACHED' ? 'danger' : 'ok'));
      tr.appendChild(fbTd);
      tr.appendChild(tdText(c.recusedForActor ? 'RECUSED' : String(c.recusalCount || 0)));
      tbody.appendChild(tr);
    }
  }

  function renderCasesTable(cases) {
    const tbody = el('casesTableBody');
    clearEl(tbody);
    for (const c of cases) {
      const tr = document.createElement('tr');
      tr.appendChild(tdText(c.caseCode, 'mono'));
      tr.appendChild(tdText(c.title));
      tr.appendChild(tdText(c.category));
      tr.appendChild(tdText(c.status));
      tr.appendChild(tdText(c.assignedInvestigatorId || 'Unassigned'));
      tr.appendChild(tdText(c.recusedForActor ? 'ETHICAL WALL' : String(c.recusalCount || 0)));
      const actTd = document.createElement('td');
      const openBtn = document.createElement('button');
      openBtn.type = 'button';
      openBtn.className = 'btn btn-secondary btn-sm';
      openBtn.textContent = c.recusedForActor ? 'Test Wall (403)' : 'Inspect';
      openBtn.addEventListener('click', () => loadCaseDetail(c.id));
      actTd.appendChild(openBtn);
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    }
  }

  async function loadCaseDetail(caseId) {
    try {
      const data = await api('GET', `/api/cases/${encodeURIComponent(caseId)}`);
      const c = data.case;
      state.selectedCaseId = c.id;
      const panel = el('caseDetailPanel');
      panel.classList.remove('hidden');
      el('caseDetailHeading').textContent = `${c.caseCode} — ${c.title}`;
      el('caseDetailMeta').textContent = `Jurisdiction: ${c.jurisdiction} | Status: ${c.status} | Board Escalated: ${
        c.boardAuditEscalated ? 'YES' : 'NO'
      } | Ack SLA: ${c.sla.ackStatus} | Feedback SLA: ${c.sla.feedbackStatus} | Recusals: ${c.recusals.length}`;
      const np = c.narrativePayload || {};
      el('caseNarrativeBox').textContent = `Decrypted Narrative (AES-256-GCM): ${np.narrative || ''}${
        np.evidenceNotes ? ` | Evidence Notes: ${np.evidenceNotes}` : ''
      }`;
      const list = el('caseMessagesList');
      clearEl(list);
      for (const m of c.messages || []) {
        const div = document.createElement('div');
        div.className = 'msg-item';
        const meta = document.createElement('div');
        meta.className = 'msg-meta';
        meta.textContent = `${m.senderLabel} (${m.sender}) — ${m.sentAt}`;
        const body = document.createElement('div');
        body.textContent = m.body;
        div.appendChild(meta);
        div.appendChild(body);
        list.appendChild(div);
      }
      if (!c.messages || c.messages.length === 0) {
        const empty = document.createElement('div');
        empty.className = 'status-bar';
        empty.textContent = 'No dialogue messages yet.';
        list.appendChild(empty);
      }
    } catch (err) {
      el('caseDetailPanel').classList.add('hidden');
      showError(err.message);
    }
  }

  function populateSelectors() {
    const invSelects = [el('assignInvestigatorSelect'), el('recuseInvSelect')];
    for (const sel of invSelects) {
      clearEl(sel);
      for (const inv of state.investigators) {
        const opt = document.createElement('option');
        opt.value = inv.id;
        opt.textContent = `${inv.name} (${inv.title})`;
        sel.appendChild(opt);
      }
    }
    const caseSelects = [el('recuseCaseSelect'), el('retCaseSelect'), el('vaultCaseSelect')];
    for (const sel of caseSelects) {
      clearEl(sel);
      for (const c of state.cases) {
        const opt = document.createElement('option');
        opt.value = c.id;
        opt.textContent = `${c.caseCode} — ${c.category}`;
        sel.appendChild(opt);
      }
    }
  }

  function renderInvestigators(investigators) {
    const tbody = el('investigatorsTableBody');
    clearEl(tbody);
    for (const inv of investigators) {
      const tr = document.createElement('tr');
      tr.appendChild(tdText(inv.id, 'mono'));
      tr.appendChild(tdText(inv.name));
      tr.appendChild(tdText(inv.title));
      tr.appendChild(tdText(inv.department));
      tr.appendChild(tdText(inv.isIndependentExternal ? 'YES' : 'No'));
      tr.appendChild(tdText(inv.isBoardAuditMember ? 'YES' : 'No'));
      tbody.appendChild(tr);
    }
  }

  function renderRetaliation(data) {
    const incBody = el('retaliationIncidentsBody');
    clearEl(incBody);
    for (const inc of data.incidents || []) {
      const tr = document.createElement('tr');
      tr.appendChild(tdText(inc.id, 'mono'));
      tr.appendChild(tdText(inc.caseCode, 'mono'));
      tr.appendChild(tdText(inc.actionType));
      tr.appendChild(tdText(inc.status));
      tr.appendChild(tdText(inc.description));
      const td = document.createElement('td');
      if (inc.status === 'open_escalated') {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn btn-sm';
        btn.textContent = 'Mitigate (WFRT1)';
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/retaliation/incidents/${encodeURIComponent(inc.id)}/resolve`, {
              resolutionSummary: 'Board Audit Committee intervened, reversed adverse action, and verified HR freeze compliance.',
            });
            showToast('Retaliation incident mitigated and WFRT1 certificate issued.');
            refreshAll();
          } catch (err) {
            showError(err.message);
          }
        });
        td.appendChild(btn);
      } else {
        td.textContent = inc.certificateId || 'Mitigated';
      }
      tr.appendChild(td);
      incBody.appendChild(tr);
    }

    const chkBody = el('retaliationCheckinsBody');
    clearEl(chkBody);
    for (const chk of (data.checkins || []).slice(0, 20)) {
      const tr = document.createElement('tr');
      tr.appendChild(tdText(chk.caseCode, 'mono'));
      tr.appendChild(tdText(`Day ${chk.dayMark}`));
      tr.appendChild(tdText(chk.dueAt.slice(0, 10)));
      tr.appendChild(tdText(chk.status));
      tr.appendChild(tdText(chk.welfareStatus || 'Pending'));
      const td = document.createElement('td');
      if (chk.status === 'scheduled') {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn btn-secondary btn-sm';
        btn.textContent = 'Mark Clear';
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/retaliation/checkins/${encodeURIComponent(chk.id)}/complete`, {
              welfareStatus: 'no_adverse_action',
              notes: 'Verified via anonymous two-way mailbox: no adverse employment action.',
            });
            showToast(`Check-in Day ${chk.dayMark} marked clear.`);
            refreshAll();
          } catch (err) {
            showError(err.message);
          }
        });
        td.appendChild(btn);
      } else {
        td.textContent = 'Completed';
      }
      tr.appendChild(td);
      chkBody.appendChild(tr);
    }
  }

  function renderVault(data) {
    el('vaultMetaBar').textContent = `Active KEK: ${data.activeKekId} | Total KEK Versions: ${data.kekCount} | Artifacts: ${data.artifacts.length}`;
    const tbody = el('vaultTableBody');
    clearEl(tbody);
    for (const a of data.artifacts) {
      const tr = document.createElement('tr');
      tr.appendChild(tdText(a.id, 'mono'));
      tr.appendChild(tdText(a.title));
      tr.appendChild(tdText(a.category));
      tr.appendChild(tdText(a.kekId, 'mono'));
      tr.appendChild(tdText(a.legalHold ? 'LOCKED' : 'No'));
      tr.appendChild(tdText(a.shredded ? 'SHREDDED' : 'ENCRYPTED'));
      const td = document.createElement('td');
      const wrap = document.createElement('div');
      wrap.className = 'row-actions';
      if (!a.shredded) {
        const decBtn = document.createElement('button');
        decBtn.type = 'button';
        decBtn.className = 'btn btn-secondary btn-sm';
        decBtn.textContent = 'Decrypt';
        decBtn.addEventListener('click', async () => {
          try {
            const res = await api('POST', `/api/vault/artifacts/${encodeURIComponent(a.id)}/decrypt`, {
              reason: 'Authorized compliance studio evidence review',
            });
            const box = el('vaultDecryptOutput');
            box.textContent = `Decrypted [${res.artifact.id}]: ${res.artifact.content}`;
            box.classList.remove('hidden');
          } catch (err) {
            showError(err.message);
          }
        });
        wrap.appendChild(decBtn);

        const holdBtn = document.createElement('button');
        holdBtn.type = 'button';
        holdBtn.className = 'btn btn-secondary btn-sm';
        holdBtn.textContent = a.legalHold ? 'Release Hold' : 'Legal Hold';
        holdBtn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/vault/artifacts/${encodeURIComponent(a.id)}/legal-hold`, {
              enabled: !a.legalHold,
              reason: 'Compliance Studio Legal Hold Toggle',
            });
            showToast('Legal hold updated.');
            refreshAll();
          } catch (err) {
            showError(err.message);
          }
        });
        wrap.appendChild(holdBtn);

        const shredBtn = document.createElement('button');
        shredBtn.type = 'button';
        shredBtn.className = 'btn btn-danger btn-sm';
        shredBtn.textContent = 'Shred';
        shredBtn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/vault/artifacts/${encodeURIComponent(a.id)}/shred`, {
              reason: 'GDPR Art. 17 Retention Purge',
            });
            showToast('Artifact cryptographically shredded.');
            refreshAll();
          } catch (err) {
            showError(err.message);
          }
        });
        wrap.appendChild(shredBtn);
      }
      td.appendChild(wrap);
      tr.appendChild(td);
      tbody.appendChild(tr);
    }
  }

  function renderGovernance(portalData, waiversData, certsData) {
    const pBody = el('portalLinksBody');
    clearEl(pBody);
    for (const l of portalData.portalLinks || []) {
      const tr = document.createElement('tr');
      tr.appendChild(tdText(l.id, 'mono'));
      tr.appendChild(tdText(l.label));
      tr.appendChild(tdText(l.expiresAt));
      tr.appendChild(tdText(l.revoked ? 'REVOKED' : 'ACTIVE'));
      const td = document.createElement('td');
      if (!l.revoked) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn btn-danger btn-sm';
        btn.textContent = 'Revoke JTI';
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/portal-links/${encodeURIComponent(l.id)}/revoke`, {});
            showToast('Board Portal link revoked immediately.');
            refreshAll();
          } catch (err) {
            showError(err.message);
          }
        });
        td.appendChild(btn);
      }
      tr.appendChild(td);
      pBody.appendChild(tr);
    }

    const wBody = el('waiversTableBody');
    clearEl(wBody);
    for (const w of waiversData.waivers || []) {
      const tr = document.createElement('tr');
      tr.appendChild(tdText(w.id, 'mono'));
      tr.appendChild(tdText(w.title));
      tr.appendChild(tdText(w.requestedBy));
      tr.appendChild(tdText(w.status));
      tr.appendChild(tdText(w.approvedBy || '-'));
      const td = document.createElement('td');
      if (w.status === 'pending_approval') {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'btn btn-sm';
        btn.textContent = 'Approve (SoD)';
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/waivers/${encodeURIComponent(w.id)}/approve`, {});
            showToast('Waiver approved & WFWA1 certificate issued.');
            refreshAll();
          } catch (err) {
            showError(err.message);
          }
        });
        td.appendChild(btn);
      }
      tr.appendChild(td);
      wBody.appendChild(tr);
    }

    const cBody = el('certsTableBody');
    clearEl(cBody);
    for (const c of (certsData.certificates || []).slice(-20).reverse()) {
      const tr = document.createElement('tr');
      tr.appendChild(tdText(c.certId, 'mono'));
      tr.appendChild(tdText(c.version));
      tr.appendChild(tdText(c.kid, 'mono'));
      tr.appendChild(tdText(c.issuedAt));
      tr.appendChild(tdText(c.payloadSha256.slice(0, 24) + '...', 'mono'));
      cBody.appendChild(tr);
    }
  }

  function renderWebhooksAndAudit(whData, auditData) {
    const whBody = el('webhooksTableBody');
    clearEl(whBody);
    for (const w of whData.webhooks || []) {
      const tr = document.createElement('tr');
      tr.appendChild(tdText(w.id, 'mono'));
      tr.appendChild(tdText(w.name));
      tr.appendChild(tdText(w.url, 'mono'));
      tr.appendChild(tdText((w.events || []).join(', ')));
      const td = document.createElement('td');
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'btn btn-secondary btn-sm';
      btn.textContent = 'Rotate Secret';
      btn.addEventListener('click', async () => {
        try {
          await api('POST', `/api/webhooks/${encodeURIComponent(w.id)}/rotate-secret`, {});
          showToast('Webhook HMAC secret rotated with dual-signature grace period.');
          refreshAll();
        } catch (err) {
          showError(err.message);
        }
      });
      td.appendChild(btn);
      tr.appendChild(td);
      whBody.appendChild(tr);
    }

    const dBody = el('deliveriesTableBody');
    clearEl(dBody);
    for (const d of whData.deliveries || []) {
      const tr = document.createElement('tr');
      tr.appendChild(tdText(d.id, 'mono'));
      tr.appendChild(tdText(d.event));
      tr.appendChild(tdText(d.status));
      tr.appendChild(tdText(String(d.statusCode)));
      const td = document.createElement('td');
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'btn btn-secondary btn-sm';
      btn.textContent = 'Replay';
      btn.addEventListener('click', async () => {
        try {
          await api('POST', `/api/webhooks/deliveries/${encodeURIComponent(d.id)}/replay`, {});
          showToast('Webhook delivery replayed.');
          refreshAll();
        } catch (err) {
          showError(err.message);
        }
      });
      td.appendChild(btn);
      tr.appendChild(td);
      dBody.appendChild(tr);
    }

    el('auditChainBanner').textContent = `Chain Integrity: ${auditData.integrity.valid ? 'VERIFIED VALID' : 'TAMPERED'} | Entries: ${
      auditData.integrity.total
    } | Head SHA-256: ${auditData.integrity.headHash}`;
    const aBody = el('auditTableBody');
    clearEl(aBody);
    for (const e of auditData.entries || []) {
      const tr = document.createElement('tr');
      tr.appendChild(tdText(String(e.seq)));
      tr.appendChild(tdText(e.timestamp));
      tr.appendChild(tdText(e.actor));
      tr.appendChild(tdText(e.action));
      tr.appendChild(tdText(`${e.resourceType}:${e.resourceId}`, 'mono'));
      tr.appendChild(tdText(e.entryHash.slice(0, 18) + '...', 'mono'));
      aBody.appendChild(tr);
    }
  }

  async function downloadWithKey(path, filename) {
    const resp = await fetch(path, { headers: { 'X-API-Key': state.apiKey } });
    if (!resp.ok) throw new Error(`Export failed (${resp.status})`);
    const blob = await resp.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  async function refreshAll() {
    try {
      const [overview, casesData, invData, retData, vaultData, portalData, waiversData, certsData, whData, auditData] =
        await Promise.all([
          api('GET', '/api/overview'),
          api('GET', '/api/cases'),
          api('GET', '/api/investigators'),
          api('GET', '/api/retaliation'),
          api('GET', '/api/vault/artifacts'),
          api('GET', '/api/portal-links'),
          api('GET', '/api/waivers'),
          api('GET', '/api/certificates'),
          api('GET', '/api/webhooks'),
          api('GET', '/api/audit'),
        ]);
      state.cases = casesData.cases || [];
      state.investigators = invData.investigators || [];
      renderKpis(overview);
      renderOverviewCases(overview.recentCases || []);
      renderCasesTable(state.cases);
      renderInvestigators(state.investigators);
      populateSelectors();
      renderRetaliation(retData);
      renderVault(vaultData);
      renderGovernance(portalData, waiversData, certsData);
      renderWebhooksAndAudit(whData, auditData);
    } catch (err) {
      showError(err.message);
    }
  }

  document.querySelectorAll('.nav-btn').forEach((btn) => {
    btn.addEventListener('click', () => switchView(btn.getAttribute('data-view')));
  });

  el('actorKeySelect').addEventListener('change', (ev) => {
    state.apiKey = ev.target.value;
    el('caseDetailPanel').classList.add('hidden');
    connectSse();
    refreshAll();
  });

  el('refreshAllBtn').addEventListener('click', () => refreshAll());

  el('runSweepBtn').addEventListener('click', async () => {
    try {
      const data = await api('POST', '/api/radar/sweep', {});
      const box = el('radarAlerts');
      clearEl(box);
      const summary = document.createElement('div');
      summary.className = 'notice';
      summary.textContent = `Sweep complete at ${data.sweep.sweptAt}: ${data.sweep.totalAlerts} alert(s) (${data.sweep.criticalCount} critical, ${data.sweep.highCount} high).`;
      box.appendChild(summary);
    } catch (err) {
      showError(err.message);
    }
  });

  el('evalGateBtn').addEventListener('click', async () => {
    try {
      const resp = await fetch('/api/gate/evaluate', {
        method: 'POST',
        headers: { 'X-API-Key': state.apiKey, 'Content-Type': 'application/json' },
        body: '{}',
      });
      const data = await resp.json();
      showToast(`Compliance Gate Decision: ${data.decision} (${data.blockers.length} blockers)`);
    } catch (err) {
      showError(err.message);
    }
  });

  el('issuePostureBtn').addEventListener('click', async () => {
    try {
      const data = await api('POST', '/api/certificates/posture', {});
      showToast(`Posture Certificate issued: ${data.certificate.certId}`);
      refreshAll();
    } catch (err) {
      showError(err.message);
    }
  });

  el('ackCaseBtn').addEventListener('click', async () => {
    if (!state.selectedCaseId) return;
    try {
      const res = await api('POST', `/api/cases/${encodeURIComponent(state.selectedCaseId)}/acknowledge`, {});
      showToast(`Case acknowledged! WFAK1 certificate: ${res.certificate.certId}`);
      await refreshAll();
      await loadCaseDetail(state.selectedCaseId);
    } catch (err) {
      showError(err.message);
    }
  });

  el('assignInvestigatorBtn').addEventListener('click', async () => {
    if (!state.selectedCaseId) return;
    try {
      await api('POST', `/api/cases/${encodeURIComponent(state.selectedCaseId)}/assign`, {
        investigatorId: el('assignInvestigatorSelect').value,
      });
      showToast('Case investigator updated.');
      await refreshAll();
      await loadCaseDetail(state.selectedCaseId);
    } catch (err) {
      showError(err.message);
    }
  });

  el('investigatorReplyForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    if (!state.selectedCaseId) return;
    try {
      await api('POST', `/api/cases/${encodeURIComponent(state.selectedCaseId)}/messages`, {
        body: el('investigatorReplyText').value,
      });
      el('investigatorReplyText').value = '';
      showToast('Encrypted reply sent to anonymous reporter mailbox.');
      await loadCaseDetail(state.selectedCaseId);
    } catch (err) {
      showError(err.message);
    }
  });

  el('extendCaseForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    if (!state.selectedCaseId) return;
    try {
      await api('POST', `/api/cases/${encodeURIComponent(state.selectedCaseId)}/extend`, {
        extraDays: Number(el('extendDaysInput').value),
        justification: el('extendJustificationInput').value,
      });
      el('extendJustificationInput').value = '';
      showToast('Feedback deadline extended within statutory cap.');
      await loadCaseDetail(state.selectedCaseId);
    } catch (err) {
      showError(err.message);
    }
  });

  el('proposeClosureForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    if (!state.selectedCaseId) return;
    try {
      await api('POST', `/api/cases/${encodeURIComponent(state.selectedCaseId)}/propose-closure`, {
        outcome: el('closureOutcomeSelect').value,
        remediationSummary: el('closureSummaryInput').value,
      });
      el('closureSummaryInput').value = '';
      showToast('Closure proposed. A second non-recused officer must approve under Dual-Control SoD.');
      await refreshAll();
      await loadCaseDetail(state.selectedCaseId);
    } catch (err) {
      showError(err.message);
    }
  });

  el('approveClosureBtn').addEventListener('click', async () => {
    if (!state.selectedCaseId) return;
    try {
      const res = await api('POST', `/api/cases/${encodeURIComponent(state.selectedCaseId)}/approve-closure`, {});
      showToast(`Case closed with Dual-Control SoD! WFCL1 certificate: ${res.certificate.certId}`);
      await refreshAll();
      await loadCaseDetail(state.selectedCaseId);
    } catch (err) {
      showError(err.message);
    }
  });

  el('addInvestigatorForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const t = el('invType').value;
      await api('POST', '/api/investigators', {
        name: el('invName').value,
        email: el('invEmail').value,
        title: el('invTitle').value,
        department: el('invDept').value,
        isIndependentExternal: t === 'external',
        isBoardAuditMember: t === 'board',
      });
      ev.target.reset();
      showToast('Designated handler added.');
      refreshAll();
    } catch (err) {
      showError(err.message);
    }
  });

  el('declareRecusalForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const res = await api('POST', `/api/cases/${encodeURIComponent(el('recuseCaseSelect').value)}/recuse`, {
        investigatorId: el('recuseInvSelect').value,
        reason: el('recuseReasonInput').value,
      });
      el('recuseReasonInput').value = '';
      showToast(`Ethical Wall enforced! WFRC1 certificate: ${res.certificate.certId}`);
      refreshAll();
    } catch (err) {
      showError(err.message);
    }
  });

  el('reportRetaliationForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await api('POST', '/api/retaliation/incidents', {
        caseId: el('retCaseSelect').value,
        actionType: el('retActionType').value,
        description: el('retDescInput').value,
      });
      el('retDescInput').value = '';
      showToast('Retaliation incident logged & escalated to Board Audit Committee.');
      refreshAll();
    } catch (err) {
      showError(err.message);
    }
  });

  el('storeVaultForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await api('POST', '/api/vault/artifacts', {
        title: el('vaultTitle').value,
        caseId: el('vaultCaseSelect').value,
        content: el('vaultContent').value,
      });
      ev.target.reset();
      showToast('Evidence encrypted and sealed in AES-256-GCM AAD Vault.');
      refreshAll();
    } catch (err) {
      showError(err.message);
    }
  });

  el('rotateKekBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/vault/rotate-kek', {});
      showToast(`Vault KEK rotated to ${res.activeKekId} (${res.rewrappedCount} DEKs re-wrapped).`);
      refreshAll();
    } catch (err) {
      showError(err.message);
    }
  });

  el('createPortalLinkForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const res = await api('POST', '/api/portal-links', {
        label: el('portalLabelInput').value,
        pin: el('portalPinInput').value,
        ttlHours: Number(el('portalTtlInput').value),
      });
      const box = el('newPortalTokenBox');
      box.textContent = `Portal URL: ${window.location.origin}${res.portalLink.portalPath}`;
      box.classList.remove('hidden');
      ev.target.reset();
      refreshAll();
    } catch (err) {
      showError(err.message);
    }
  });

  el('createWaiverForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await api('POST', '/api/waivers', {
        title: el('waiverTitleInput').value,
        reason: el('waiverReasonInput').value,
      });
      ev.target.reset();
      showToast('Waiver requested. Switch persona to approve under Dual-Control SoD.');
      refreshAll();
    } catch (err) {
      showError(err.message);
    }
  });

  el('rotateJwksBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/keys/rotate', {});
      showToast(`Ed25519 JWKS rotated. Active kid: ${res.activeKid}`);
    } catch (err) {
      showError(err.message);
    }
  });

  el('exportCasesCsvBtn').addEventListener('click', () => downloadWithKey('/api/exports/cases.csv', 'whistleforge-cases.csv').catch((e) => showError(e.message)));
  el('exportRecusalsCsvBtn').addEventListener('click', () => downloadWithKey('/api/exports/recusals.csv', 'whistleforge-recusals.csv').catch((e) => showError(e.message)));
  el('exportAuditCsvBtn').addEventListener('click', () => downloadWithKey('/api/exports/audit.csv', 'whistleforge-audit.csv').catch((e) => showError(e.message)));
  el('exportBoardHtmlBtn').addEventListener('click', async () => {
    try {
      const html = await api('GET', '/api/exports/board-pack.html');
      const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
      window.open(URL.createObjectURL(blob), '_blank', 'noopener');
    } catch (err) {
      showError(err.message);
    }
  });

  el('registerWebhookForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await api('POST', '/api/webhooks', {
        name: el('whNameInput').value,
        url: el('whUrlInput').value,
      });
      ev.target.reset();
      showToast('Webhook registered with SSRF guard.');
      refreshAll();
    } catch (err) {
      showError(err.message);
    }
  });

  connectSse();
  refreshAll();
})();
