'use strict';

(function () {
  const state = {
    apiKey: '',
    demoKeys: {},
    overview: null,
    incidents: [],
    selectedIncidentId: null,
    eventSource: null
  };

  function $(id) {
    return document.getElementById(id);
  }

  function showToast(msg) {
    const el = $('toast');
    if (!el) return;
    el.textContent = msg;
    el.classList.add('show');
    setTimeout(() => el.classList.remove('show'), 3200);
  }

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function statusPill(status) {
    const s = String(status || '').toUpperCase();
    let cls = 'pill-info';
    if (['OVERDUE', 'CRITICAL', 'FILED_LATE', 'BREACH_SLA_AT_RISK'].includes(s)) cls = 'pill-danger';
    else if (['URGENT', 'WARNING', 'HIGH', 'ELEVATED_RESPONSE'].includes(s)) cls = 'pill-warn';
    else if (['FILED_ON_TIME', 'ON_TRACK', 'COMPLIANT', 'LOW', 'CLOSED_REPORTED', 'CLOSED_NON_REPORTABLE', 'NOT_REPORTABLE'].includes(s)) cls = 'pill-ok';
    return `<span class="pill ${cls}">${esc(s)}</span>`;
  }

  async function api(method, url, body) {
    const headers = {};
    if (state.apiKey) headers['X-API-Key'] = state.apiKey;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(url, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined
    });
    const ct = res.headers.get('content-type') || '';
    const isJson = ct.includes('application/json');
    const data = isJson ? await res.json() : await res.text();
    if (!res.ok) {
      const msg = (data && (data.message || data.error)) || `HTTP ${res.status}`;
      throw new Error(msg);
    }
    return data;
  }

  function switchView(viewName) {
    document.querySelectorAll('.nav-btn').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.view === viewName);
    });
    document.querySelectorAll('.view-section').forEach((sec) => {
      sec.classList.toggle('hidden', sec.id !== `view-${viewName}`);
    });
  }

  function populateIncidentSelects() {
    const ids = [
      'fil-incident-select',
      'nr-incident-select',
      'sn-incident-select',
      'evd-incident-select',
      'prt-incident-select',
      'exp-incident-select'
    ];
    const options = (state.incidents || [])
      .map((i) => `<option value="${esc(i.id)}">${esc(i.referenceCode)} — ${esc(i.title.slice(0, 48))}</option>`)
      .join('');
    for (const id of ids) {
      const el = $(id);
      if (el) el.innerHTML = options;
    }
  }

  function renderOverview(data, gate) {
    const p = data.posture;
    $('workspace-title').textContent = `${data.workspace.name} — BreachForge Studio`;
    const kpis = [
      { label: 'Readiness Score', val: `${p.readinessScore}/100 (${p.grade})` },
      { label: 'Active Incidents', val: p.counts.activeIncidents },
      { label: 'Overdue Clocks', val: p.counts.overdueClocks },
      { label: 'Urgent (<12h)', val: p.counts.urgentClocks },
      { label: 'Sealed Filings', val: p.counts.totalFilings },
      { label: 'Custody Artifacts', val: `${p.counts.totalEvidence} (${p.counts.evidenceOnLegalHold} hold)` }
    ];
    $('overview-kpis').innerHTML = kpis.map((k) => `
      <div class="kpi-card">
        <div class="kpi-label">${esc(k.label)}</div>
        <div class="kpi-val">${esc(k.val)}</div>
      </div>
    `).join('');

    const deadlines = p.nextDeadlines || [];
    $('overview-deadlines-body').innerHTML = deadlines.length
      ? deadlines.map((d) => `
          <tr>
            <td><strong>${esc(d.referenceCode)}</strong><br><span class="muted small">${esc(d.incidentTitle)}</span></td>
            <td><strong>${esc(d.jurisdiction)}</strong></td>
            <td>${esc(d.statutoryWindowLabel)}</td>
            <td>${esc(d.primaryDueAt)}</td>
            <td>${d.remainingHours !== null ? `${esc(d.remainingHours)}h` : '—'}</td>
            <td>${statusPill(d.status)}</td>
          </tr>
        `).join('')
      : '<tr><td colspan="6" class="muted">No open statutory countdown clocks.</td></tr>';

    const filings = data.recentFilings || [];
    $('overview-filings-list').innerHTML = filings.length
      ? filings.map((f) => `
          <div class="small mt-12">
            <strong>${esc(f.referenceCode)} · ${esc(f.jurisdiction)} (${esc(f.stage)})</strong> —
            ${statusPill(f.onTime ? 'FILED_ON_TIME' : 'FILED_LATE')}
            <div class="muted">Ref: ${esc(f.regulatorReferenceNo)} · BFNR1: <code>${esc(f.fingerprint)}</code></div>
          </div>
        `).join('')
      : '<div class="muted">No regulator filings recorded yet.</div>';

    if (gate) {
      $('overview-gate-box').innerHTML = `
        <div>Gate Decision: ${statusPill(gate.allowed ? 'COMPLIANT' : 'BREACH_SLA_AT_RISK')} (${gate.allowed ? 'ALLOW' : 'BLOCK'})</div>
        <div class="muted small mt-12">Blockers: ${gate.blockersCount} · Audit Chain: ${p.auditChainValid ? 'VERIFIED' : 'TAMPERED'} (${p.auditEntries} entries)</div>
      `;
    }
  }

  function renderIncidents() {
    $('incidents-table-body').innerHTML = (state.incidents || []).map((inc) => `
      <tr>
        <td><strong>${esc(inc.referenceCode)}</strong></td>
        <td>${esc(inc.title)}</td>
        <td>${esc((inc.jurisdictions || []).join(', '))}</td>
        <td>${esc(inc.riskProfile.affectedSubjects)}</td>
        <td>${statusPill(inc.assessment.riskTier)} <span class="muted small">${inc.assessment.residualScore}/100</span></td>
        <td>${statusPill(inc.status)}</td>
        <td><button class="btn btn-secondary btn-sm btn-inspect-inc" data-inc-id="${esc(inc.id)}">Inspect</button></td>
      </tr>
    `).join('');

    document.querySelectorAll('.btn-inspect-inc').forEach((btn) => {
      btn.addEventListener('click', () => loadIncidentDetail(btn.dataset.incId));
    });
  }

  async function loadIncidentDetail(incId) {
    try {
      const data = await api('GET', `/api/incidents/${encodeURIComponent(incId)}`);
      state.selectedIncidentId = incId;
      const inc = data.incident;
      $('incident-detail-card').classList.remove('hidden');
      $('detail-title').textContent = `${inc.referenceCode} — ${inc.title}`;
      const clocksHtml = (inc.liveClocks || []).map((c) => `
        <li><strong>${esc(c.jurisdiction)}</strong> (${esc(c.statutoryWindowLabel)}): Due ${esc(c.primaryDueAt)} — ${statusPill(c.status)}</li>
      `).join('');
      const tlHtml = (inc.timeline || []).slice(-8).reverse().map((t) => `
        <li><code>${esc(t.ts)}</code> [${esc(t.category)}] ${esc(t.actor)}: ${esc(t.message)}</li>
      `).join('');
      $('detail-body').innerHTML = `
        <div class="muted">${esc(inc.summary)}</div>
        <div class="mt-12"><strong>Recommendation:</strong> ${esc(inc.assessment.reportabilityRecommendation)} · <strong>Safe Harbor:</strong> ${inc.assessment.encryptionSafeHarborApplied ? 'YES' : 'NO'} · <strong>Contained:</strong> ${inc.riskProfile.contained ? 'YES' : 'NO'}</div>
        <h3 class="mt-12">Statutory Clocks</h3>
        <ul>${clocksHtml}</ul>
        <h3>Recent Timeline</h3>
        <ul>${tlHtml}</ul>
      `;
    } catch (err) {
      showToast(`Detail error: ${err.message}`);
    }
  }

  async function loadFilings() {
    const data = await api('GET', '/api/filings');
    $('filings-table-body').innerHTML = (data.filings || []).map((f) => `
      <tr>
        <td><strong>${esc(f.referenceCode)}</strong></td>
        <td>${esc(f.jurisdiction)} / ${esc(f.stage)}</td>
        <td>${esc(f.regulatorReferenceNo)}</td>
        <td>${esc(f.filedAt)}</td>
        <td>${statusPill(f.onTime ? 'FILED_ON_TIME' : 'FILED_LATE')}</td>
        <td><code>${esc(f.fingerprint)}</code></td>
      </tr>
    `).join('');
  }

  async function loadEvidence() {
    const data = await api('GET', '/api/evidence');
    $('evidence-table-body').innerHTML = (data.evidence || []).map((e) => `
      <tr>
        <td><strong>${esc(e.title)}</strong><br><span class="muted small">${esc(e.incidentId)}</span></td>
        <td>${esc(e.evidenceType)}</td>
        <td><code>${esc(e.contentSha256.slice(0, 14))}...</code></td>
        <td>${esc(e.currentCustodian)} (${e.custodyChainLength} steps)</td>
        <td>${statusPill(e.legalHold ? 'URGENT' : 'ON_TRACK')} ${e.legalHold ? 'LOCKED' : 'RELEASED'}</td>
        <td class="btn-row">
          <button class="btn btn-secondary btn-sm btn-decrypt-evd" data-evd-id="${esc(e.id)}">Decrypt</button>
          <button class="btn btn-secondary btn-sm btn-transfer-evd" data-evd-id="${esc(e.id)}">Transfer</button>
          <button class="btn btn-secondary btn-sm btn-hold-evd" data-evd-id="${esc(e.id)}" data-hold="${e.legalHold ? '0' : '1'}">${e.legalHold ? 'Release Hold' : 'Lock Hold'}</button>
        </td>
      </tr>
    `).join('');

    document.querySelectorAll('.btn-decrypt-evd').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          const out = await api('POST', `/api/evidence/${encodeURIComponent(btn.dataset.evdId)}/decrypt`, { purpose: 'Studio authorized inspection' });
          const box = $('evidence-decrypt-box');
          box.classList.remove('hidden');
          box.textContent = `Evidence: ${out.evidence.title}\nSHA-256 Verified: ${out.evidence.integrityVerified}\nVault KEK: ${out.evidence.vaultKeyId}\n\n${out.evidence.plaintext}`;
          await loadEvidence();
        } catch (err) {
          showToast(`Decrypt failed: ${err.message}`);
        }
      });
    });

    document.querySelectorAll('.btn-transfer-evd').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          await api('POST', `/api/evidence/${encodeURIComponent(btn.dataset.evdId)}/transfer`, {
            toCustodian: 'counsel:external_litigation_hold',
            purpose: 'Transferred for regulatory dossier verification'
          });
          showToast('Custody transfer logged');
          await loadEvidence();
        } catch (err) {
          showToast(`Transfer failed: ${err.message}`);
        }
      });
    });

    document.querySelectorAll('.btn-hold-evd').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          await api('POST', `/api/evidence/${encodeURIComponent(btn.dataset.evdId)}/legal-hold`, {
            legalHold: btn.dataset.hold === '1',
            reason: btn.dataset.hold === '1' ? 'Litigation hold re-engaged' : 'Hold released post-closure'
          });
          showToast('Legal hold updated');
          await loadEvidence();
        } catch (err) {
          showToast(`Hold update failed: ${err.message}`);
        }
      });
    });
  }

  async function loadPortals() {
    const data = await api('GET', '/api/portals');
    $('portals-table-body').innerHTML = (data.portals || []).map((p) => `
      <tr>
        <td><strong>${esc(p.referenceCode)}</strong></td>
        <td>${esc(p.recipientName)}<br><span class="muted small">${esc(p.recipientOrg)}</span></td>
        <td>${esc(p.scope)}</td>
        <td>${esc(p.expiresAt)}</td>
        <td>${statusPill(p.revoked ? 'OVERDUE' : 'ON_TRACK')} ${p.revoked ? 'REVOKED' : 'ACTIVE'}</td>
        <td>${p.revoked ? '—' : `<button class="btn btn-danger btn-sm btn-revoke-prt" data-prt-id="${esc(p.id)}">Revoke</button>`}</td>
      </tr>
    `).join('');

    document.querySelectorAll('.btn-revoke-prt').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          await api('POST', `/api/portals/${encodeURIComponent(btn.dataset.prtId)}/revoke`, {});
          showToast('Portal JTI revoked immediately');
          await loadPortals();
        } catch (err) {
          showToast(`Revoke failed: ${err.message}`);
        }
      });
    });
  }

  async function loadGovernance() {
    const [whRes, audRes, verRes] = await Promise.all([
      api('GET', '/api/webhooks').catch(() => ({ webhooks: [] })),
      api('GET', '/api/audit?limit=40'),
      api('GET', '/api/audit/verify')
    ]);
    const list = whRes.webhooks || [];
    $('webhooks-list').innerHTML = list.length
      ? list.map((w) => `<div class="small mt-12"><strong>${esc(w.url)}</strong> (${esc((w.events || []).join(', '))}) — ${esc(w.lastStatus || 'READY')}</div>`).join('')
      : '<div class="muted small">No webhooks registered yet.</div>';

    $('audit-verify-badge').textContent = verRes.valid
      ? `VERIFIED (${verRes.checked} entries, head ${String(verRes.headHash || '').slice(0, 14)}...)`
      : `TAMPER DETECTED at seq ${verRes.brokenAtSeq}`;

    $('audit-table-body').innerHTML = (audRes.entries || []).map((e) => `
      <tr>
        <td>${esc(e.seq)}</td>
        <td>${esc(e.ts)}</td>
        <td><strong>${esc(e.action)}</strong></td>
        <td>${esc(e.actor)}</td>
        <td>${esc(e.targetType)}:${esc(e.targetId)}</td>
        <td><code>${esc(String(e.hash || '').slice(0, 14))}...</code></td>
      </tr>
    `).join('');
  }

  function connectSse() {
    if (state.eventSource) {
      state.eventSource.close();
      state.eventSource = null;
    }
    if (!state.apiKey) return;
    const es = new EventSource(`/api/events?apiKey=${encodeURIComponent(state.apiKey)}`);
    es.addEventListener('connected', () => {
      $('sse-status').textContent = 'SSE: live connected';
    });
    es.onerror = () => {
      $('sse-status').textContent = 'SSE: reconnecting...';
    };
    ['incident.created', 'filing.sealed', 'evidence.sealed', 'compliance.swept'].forEach((ev) => {
      es.addEventListener(ev, () => {
        refreshAll().catch(() => {});
      });
    });
    state.eventSource = es;
  }

  async function refreshAll() {
    const [ov, gate] = await Promise.all([
      api('GET', '/api/overview'),
      api('GET', '/api/compliance/readiness-gate')
    ]);
    state.overview = ov;
    state.incidents = ov.incidents || [];
    populateIncidentSelects();
    renderOverview(ov, gate);
    renderIncidents();
    await Promise.all([loadFilings(), loadEvidence(), loadPortals(), loadGovernance()]);
  }

  function collectIncidentPayload() {
    return {
      title: $('inc-title').value.trim(),
      summary: $('inc-summary').value.trim(),
      affectedSubjects: Number($('inc-subjects').value || 0),
      attackVector: $('inc-vector').value,
      dataCategories: $('inc-categories').value.split(',').map((s) => s.trim()).filter(Boolean),
      jurisdictions: $('inc-jurisdictions').value.split(',').map((s) => s.trim()).filter(Boolean),
      exfiltrationConfirmed: $('inc-exfil').checked,
      financiallyMaterial: $('inc-material').checked,
      dataEncryptedAtRest: $('inc-encrypted').checked,
      encryptionKeysUncompromised: $('inc-keys-safe').checked,
      contained: $('inc-contained').checked
    };
  }

  function bindEvents() {
    document.querySelectorAll('.nav-btn').forEach((btn) => {
      btn.addEventListener('click', () => switchView(btn.dataset.view));
    });

    $('demo-role-select').addEventListener('change', () => {
      const role = $('demo-role-select').value;
      if (state.demoKeys[role]) {
        state.apiKey = state.demoKeys[role];
        $('api-key-input').value = state.apiKey;
        connectSse();
        refreshAll().then(() => showToast(`Switched to demo role: ${role}`)).catch((e) => showToast(e.message));
      }
    });

    $('btn-connect').addEventListener('click', () => {
      state.apiKey = $('api-key-input').value.trim();
      connectSse();
      refreshAll().then(() => showToast('Connected to BreachForge')).catch((e) => showToast(e.message));
    });

    $('btn-refresh-all').addEventListener('click', () => {
      refreshAll().then(() => showToast('Dashboard refreshed')).catch((e) => showToast(e.message));
    });

    $('btn-run-sweep').addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/compliance/sweep', { force: true });
        showToast(`Sweep complete: ${res.emittedAlertsCount} alerts emitted`);
        await refreshAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    $('btn-certify-posture').addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/compliance/certify', {});
        showToast(`Sealed BFPR1 posture cert (${res.fingerprint})`);
        $('cert-verify-input').value = res.certificate;
        await refreshAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    $('btn-simulate-risk').addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/risk/simulate', collectIncidentPayload());
        const box = $('risk-sim-output');
        box.classList.remove('hidden');
        box.textContent = JSON.stringify(res.simulation, null, 2);
      } catch (err) {
        showToast(err.message);
      }
    });

    $('btn-create-incident').addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/incidents', collectIncidentPayload());
        showToast(`Declared ${res.incident.referenceCode} (${res.incident.assessment.riskTier})`);
        $('inc-title').value = '';
        await refreshAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    $('btn-add-timeline').addEventListener('click', async () => {
      if (!state.selectedIncidentId) return;
      try {
        await api('POST', `/api/incidents/${encodeURIComponent(state.selectedIncidentId)}/timeline`, {
          category: $('tl-category').value,
          message: $('tl-message').value.trim()
        });
        $('tl-message').value = '';
        showToast('Timeline milestone appended');
        await loadIncidentDetail(state.selectedIncidentId);
      } catch (err) {
        showToast(err.message);
      }
    });

    $('btn-mark-contained').addEventListener('click', async () => {
      if (!state.selectedIncidentId) return;
      try {
        await api('PATCH', `/api/incidents/${encodeURIComponent(state.selectedIncidentId)}/reassess`, { contained: true });
        showToast('Incident marked contained & reassessed');
        await refreshAll();
        await loadIncidentDetail(state.selectedIncidentId);
      } catch (err) {
        showToast(err.message);
      }
    });

    $('btn-submit-filing').addEventListener('click', async () => {
      try {
        const incId = $('fil-incident-select').value;
        const res = await api('POST', `/api/incidents/${encodeURIComponent(incId)}/filings`, {
          jurisdiction: $('fil-jurisdiction').value,
          stage: $('fil-stage').value,
          regulatorReferenceNo: $('fil-ref').value.trim() || undefined,
          delayExplanation: $('fil-delay').value.trim() || undefined
        });
        showToast(`Sealed BFNR1 filing (${res.filing.fingerprint})`);
        await refreshAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    $('btn-propose-nr').addEventListener('click', async () => {
      try {
        const incId = $('nr-incident-select').value;
        await api('POST', `/api/incidents/${encodeURIComponent(incId)}/non-reportable/propose`, {
          justification: $('nr-justification').value.trim()
        });
        showToast('Step 1 proposed — switch to independent DPO/Counsel role for Step 2');
        await refreshAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    $('btn-approve-nr').addEventListener('click', async () => {
      try {
        const incId = $('nr-incident-select').value;
        const res = await api('POST', `/api/incidents/${encodeURIComponent(incId)}/non-reportable/approve`, {
          note: $('nr-note').value.trim()
        });
        showToast(`Sealed BFAC1 Art. 33(5) closure (${res.fingerprint})`);
        await refreshAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    $('btn-submit-subject-notice').addEventListener('click', async () => {
      try {
        const incId = $('sn-incident-select').value;
        const res = await api('POST', `/api/incidents/${encodeURIComponent(incId)}/subject-notices`, {
          channel: $('sn-channel').value,
          recipientCount: Number($('sn-count').value || 1),
          messageSummary: $('sn-summary').value.trim()
        });
        showToast(`Sealed BFSN1 subject notice (${res.batch.fingerprint})`);
        await refreshAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    $('btn-add-evidence').addEventListener('click', async () => {
      try {
        const incId = $('evd-incident-select').value;
        const res = await api('POST', `/api/incidents/${encodeURIComponent(incId)}/evidence`, {
          title: $('evd-title').value.trim(),
          evidenceType: $('evd-type').value,
          sourceSystem: $('evd-source').value.trim(),
          content: $('evd-content').value
        });
        showToast(`Encrypted & sealed BFFC1 (${res.evidence.sealFingerprint})`);
        $('evd-title').value = '';
        $('evd-content').value = '';
        await refreshAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    $('btn-rotate-vault').addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/keys/vault/rotate', {});
        showToast(`Vault KEK rotated (${res.rewrappedEvidenceCount} artifacts re-wrapped)`);
        await refreshAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    $('btn-issue-portal').addEventListener('click', async () => {
      try {
        const incId = $('prt-incident-select').value;
        const res = await api('POST', `/api/incidents/${encodeURIComponent(incId)}/portals`, {
          recipientName: $('prt-name').value.trim(),
          recipientOrg: $('prt-org').value.trim(),
          pin: $('prt-pin').value.trim()
        });
        const box = $('portal-issued-box');
        box.classList.remove('hidden');
        box.textContent = `Portal URL: ${window.location.origin}${res.portalPath}\nToken: ${res.token}\nExpires: ${res.portal.expiresAt}`;
        showToast('Scoped BFCP1 portal issued');
        await loadPortals();
      } catch (err) {
        showToast(err.message);
      }
    });

    $('btn-export-dossier-html').addEventListener('click', async () => {
      try {
        const incId = $('exp-incident-select').value;
        const html = await api('GET', `/api/incidents/${encodeURIComponent(incId)}/dossier.html`);
        const win = window.open('', '_blank');
        if (win) {
          win.document.open();
          win.document.write(html);
          win.document.close();
        }
      } catch (err) {
        showToast(err.message);
      }
    });

    $('btn-export-filing-json').addEventListener('click', async () => {
      try {
        const incId = $('exp-incident-select').value;
        const data = await api('GET', `/api/incidents/${encodeURIComponent(incId)}/filing-bundle.json`);
        const box = $('export-preview-box');
        box.classList.remove('hidden');
        box.textContent = JSON.stringify(data, null, 2);
      } catch (err) {
        showToast(err.message);
      }
    });

    $('btn-export-register-html').addEventListener('click', async () => {
      try {
        const html = await api('GET', '/api/exports/register.html');
        const win = window.open('', '_blank');
        if (win) {
          win.document.open();
          win.document.write(html);
          win.document.close();
        }
      } catch (err) {
        showToast(err.message);
      }
    });

    async function previewTextExport(path) {
      try {
        const text = await api('GET', path);
        const box = $('export-preview-box');
        box.classList.remove('hidden');
        box.textContent = text;
      } catch (err) {
        showToast(err.message);
      }
    }

    $('btn-export-incidents-csv').addEventListener('click', () => previewTextExport('/api/exports/incidents.csv'));
    $('btn-export-deadlines-csv').addEventListener('click', () => previewTextExport('/api/exports/deadlines.csv'));
    $('btn-export-custody-csv').addEventListener('click', () => previewTextExport('/api/exports/custody.csv'));
    $('btn-load-metrics').addEventListener('click', () => previewTextExport('/metrics'));

    $('btn-rotate-signing').addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/keys/signing/rotate', {});
        showToast(`Rotated Ed25519 key -> ${res.activeKid}`);
        await loadGovernance();
      } catch (err) {
        showToast(err.message);
      }
    });

    $('btn-load-jwks').addEventListener('click', async () => {
      try {
        const res = await api('GET', '/.well-known/breachforge-keys.json');
        const box = $('gov-crypto-output');
        box.classList.remove('hidden');
        box.textContent = JSON.stringify(res, null, 2);
      } catch (err) {
        showToast(err.message);
      }
    });

    $('btn-verify-cert').addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/certificates/verify', {
          certificate: $('cert-verify-input').value.trim()
        });
        const box = $('gov-crypto-output');
        box.classList.remove('hidden');
        box.textContent = JSON.stringify(res, null, 2);
      } catch (err) {
        showToast(err.message);
      }
    });

    $('btn-add-webhook').addEventListener('click', async () => {
      try {
        const events = $('wh-events').value.split(',').map((s) => s.trim()).filter(Boolean);
        const res = await api('POST', '/api/webhooks', {
          url: $('wh-url').value.trim(),
          events
        });
        showToast(`Webhook registered (secret: ${res.secret.slice(0, 14)}...)`);
        $('wh-url').value = '';
        await loadGovernance();
      } catch (err) {
        showToast(err.message);
      }
    });

    $('btn-verify-audit').addEventListener('click', async () => {
      try {
        const res = await api('GET', '/api/audit/verify');
        showToast(res.valid ? `Audit chain verified (${res.checked} entries)` : `TAMPER DETECTED!`);
        await loadGovernance();
      } catch (err) {
        showToast(err.message);
      }
    });
  }

  async function boot() {
    bindEvents();
    try {
      const demo = await fetch('/api/demo/credentials').then((r) => (r.ok ? r.json() : null));
      if (demo && demo.keys) {
        state.demoKeys = demo.keys;
        state.apiKey = demo.keys.admin;
        $('api-key-input').value = state.apiKey;
        connectSse();
        await refreshAll();
      }
    } catch (err) {
      showToast(`Init error: ${err.message}`);
    }
  }

  document.addEventListener('DOMContentLoaded', boot);
})();
