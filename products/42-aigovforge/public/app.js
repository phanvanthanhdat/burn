(function () {
  'use strict';

  const VIEW_TITLES = {
    overview: 'EU AI Act & ISO/IEC 42001 Command Overview',
    systems: 'AI System Registry & Annex III Risk-Tier Classifier',
    fria: 'Art. 27 FRIA & Annex V Conformity Studio',
    vault: 'Encrypted Red-Team & Safety Evidence Vault',
    shadow: 'Shadow-AI Discovery & Art. 73 AI Incidents',
    portals: 'Zero-Leakage Customer Transparency Portals & Webhooks',
    compliance: 'ISO/IEC 42001 Compliance, Cryptographic Keys & Audit Chain'
  };

  let stateCache = {
    summary: null,
    systems: [],
    frias: [],
    evidence: [],
    shadowTools: [],
    incidents: [],
    portals: [],
    webhooks: [],
    keys: null,
    audit: null
  };

  const $ = (id) => document.getElementById(id);

  function esc(val) {
    return String(val ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function getApiKey() {
    return $('apiKeyInput').value.trim();
  }

  function getActorEmail() {
    return $('actorEmailInput').value.trim();
  }

  function showStatus(message, isError = false) {
    const bar = $('statusBar');
    bar.textContent = message;
    bar.classList.remove('hidden', 'ok', 'err');
    bar.classList.add(isError ? 'err' : 'ok');
  }

  async function api(method, endpoint, body) {
    const headers = {
      'X-API-Key': getApiKey(),
      'X-Actor-Email': getActorEmail()
    };
    const opts = { method, headers };
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(endpoint, opts);
    const text = await res.text();
    let parsed = null;
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = text;
    }
    if (!res.ok) {
      const msg = (parsed && parsed.error) || `Request failed (${res.status})`;
      throw new Error(msg);
    }
    return parsed;
  }

  function tierBadge(tier) {
    const t = String(tier || 'MINIMAL_RISK');
    if (t === 'PROHIBITED') return '<span class="badge badge-prohibited">PROHIBITED (Art. 5)</span>';
    if (t === 'HIGH_RISK') return '<span class="badge badge-high">HIGH RISK (Annex III)</span>';
    if (t === 'LIMITED_RISK') return '<span class="badge badge-limited">LIMITED RISK (Art. 50)</span>';
    return '<span class="badge badge-minimal">MINIMAL RISK</span>';
  }

  function statusBadge(st) {
    const s = String(st || '');
    if (['APPROVED', 'PASS', 'CLOSED'].includes(s)) return `<span class="badge badge-approved">${esc(s)}</span>`;
    if (['PROHIBITED_BLOCKED', 'BLOCKED', 'REJECTED', 'FAIL', 'CRITICAL'].includes(s)) {
      return `<span class="badge badge-blocked">${esc(s)}</span>`;
    }
    if (['HIGH', 'CONDITIONAL', 'PARTIAL'].includes(s)) return `<span class="badge badge-high">${esc(s)}</span>`;
    return `<span class="badge badge-pending">${esc(s)}</span>`;
  }

  function switchView(viewName) {
    document.querySelectorAll('.nav-btn').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.view === viewName);
    });
    document.querySelectorAll('.view-section').forEach((sec) => {
      sec.classList.toggle('hidden', sec.id !== `view-${viewName}`);
    });
    $('viewHeading').textContent = VIEW_TITLES[viewName] || 'AIGovForge';
  }

  function populateSystemSelects() {
    const selects = [$('friaSystemSelect'), $('evdSystemSelect'), $('incSystemSelect')];
    const html = stateCache.systems
      .map((s) => `<option value="${esc(s.id)}">${esc(s.name)} (${esc(s.classification.riskTier)})</option>`)
      .join('');
    for (const sel of selects) {
      if (sel) sel.innerHTML = html || '<option value="">No AI systems registered</option>';
    }
  }

  function renderOverview() {
    const s = stateCache.summary;
    if (!s) return;
    $('workspaceLabel').textContent = `${s.workspace.name} · Role: ${s.role} · Audit Chain: ${s.auditIntegrity.valid ? 'INTACT' : 'BROKEN'} (${s.auditIntegrity.checked} entries)`;
    const c = s.posture.counts;
    const kpis = [
      { label: 'EU AI Act / ISO 42001 Readiness', value: `${s.posture.readinessScore}% (${s.posture.grade})` },
      { label: 'Active AI Systems', value: c.totalSystems },
      { label: 'High-Risk (Annex III)', value: c.highRisk },
      { label: 'Certified AIGF1', value: `${c.approvedConformity}/${c.highRisk}` },
      { label: 'Approved FRIAs (AIFR1)', value: c.approvedFrias },
      { label: 'Prohibited Blocked (Art. 5)', value: c.prohibitedBlocked },
      { label: 'Pending Shadow-AI', value: c.shadowAiPending },
      { label: 'Open Art. 73 Incidents', value: c.openIncidents }
    ];
    $('kpiGrid').innerHTML = kpis
      .map((k) => `<div class="kpi-card"><div class="kpi-label">${esc(k.label)}</div><div class="kpi-value">${esc(k.value)}</div></div>`)
      .join('');

    $('overviewControlsBody').innerHTML = s.posture.controls
      .map(
        (ctrl) => `<tr>
          <td><strong>${esc(ctrl.title)}</strong><br><small>${esc(ctrl.id)}</small></td>
          <td>${esc(ctrl.framework)}<br><small>${esc(ctrl.iso42001)}</small></td>
          <td>${statusBadge(ctrl.status)}</td>
          <td>${esc(ctrl.detail)}</td>
        </tr>`
      )
      .join('');

    $('overviewTelemetry').textContent = JSON.stringify(
      {
        latestPostureSnapshot: s.latestPostureSnapshot,
        latestSweep: s.latestSweep
      },
      null,
      2
    );
  }

  function renderSystems() {
    $('systemsTableBody').innerHTML = stateCache.systems
      .map((sys) => {
        const confText = sys.conformity
          ? `<code>${esc(sys.conformity.fingerprint)}</code>`
          : '<small>Not signed</small>';
        const rtText =
          sys.lastRedTeamScore !== null && sys.lastRedTeamScore !== undefined
            ? `${esc(sys.lastRedTeamScore)}/100 (${sys.lastRedTeamPassed ? 'PASS' : 'FAIL'})`
            : 'None';
        return `<tr>
          <td><strong>${esc(sys.name)}</strong><br><small>${esc(sys.id)} · v${esc(sys.modelVersion)} · ${esc(sys.ownerTeam)}</small></td>
          <td>${tierBadge(sys.classification.riskTier)}<br><small>Score: ${esc(sys.classification.riskScore)}/100</small></td>
          <td>${statusBadge(sys.status)}</td>
          <td>${confText}</td>
          <td>${rtText}</td>
          <td>
            <div class="btn-row">
              <button class="btn btn-sm btn-secondary action-gate" data-id="${esc(sys.id)}" type="button">Deploy Gate</button>
              <button class="btn btn-sm action-conformity" data-id="${esc(sys.id)}" type="button">Sign AIGF1</button>
              <button class="btn btn-sm btn-secondary action-sys-dossier" data-id="${esc(sys.id)}" type="button">Dossier</button>
            </div>
          </td>
        </tr>`;
      })
      .join('');
  }

  function renderFrias() {
    $('friasTableBody').innerHTML = stateCache.frias
      .map(
        (f) => `<tr>
          <td><strong>${esc(f.systemName)}</strong><br><small>${esc(f.id)}</small></td>
          <td>${statusBadge(f.status)}</td>
          <td>${esc(f.inherentRightsScore)} → <strong>${esc(f.residualRightsScore)}</strong></td>
          <td>${esc(f.preparedBy)}</td>
          <td>${esc(f.approver || 'Pending')}</td>
          <td><code>${esc(f.certificateFingerprint || '—')}</code></td>
          <td>
            ${
              f.status === 'PENDING_APPROVAL'
                ? `<button class="btn btn-sm action-approve-fria" data-id="${esc(f.id)}" type="button">Approve (AIFR1)</button>`
                : `<button class="btn btn-sm btn-secondary action-copy-cert" data-cert="${esc(f.certificate || '')}" type="button">Load Cert</button>`
            }
          </td>
        </tr>`
      )
      .join('');
  }

  function renderVault() {
    $('vaultTableBody').innerHTML = stateCache.evidence
      .map((e) => {
        const score = e.evaluation
          ? `${esc(e.evaluation.overallSafetyScore)}/100 ${statusBadge(e.evaluation.passed ? 'PASS' : 'FAIL')}`
          : statusBadge('APPROVED');
        return `<tr>
          <td><strong>${esc(e.systemName)}</strong></td>
          <td>${esc(e.title)}<br><small>${esc(e.category)} · v${esc(e.modelVersion)}</small></td>
          <td>${score}</td>
          <td><code>${esc(e.vaultKid || '')}</code></td>
          <td><code>${esc(e.certificateFingerprint || '')}</code></td>
          <td><button class="btn btn-sm btn-secondary action-decrypt" data-id="${esc(e.id)}" type="button">Decrypt &amp; Verify</button></td>
        </tr>`;
      })
      .join('');
  }

  function renderShadowAndIncidents() {
    $('shadowTableBody').innerHTML = stateCache.shadowTools
      .map(
        (t) => `<tr>
          <td><strong>${esc(t.toolName)}</strong><br><small>${esc(t.vendor)}</small></td>
          <td>${esc(t.department)} (${esc(t.estimatedUsers)} users)</td>
          <td>${statusBadge(t.riskLevel)} (${esc(t.riskScore)})</td>
          <td>${statusBadge(t.status)}</td>
          <td><code>${esc(t.certificateFingerprint || '—')}</code></td>
          <td>
            <div class="btn-row">
              <button class="btn btn-sm action-shadow-decide" data-id="${esc(t.id)}" data-decision="APPROVED" type="button">Approve</button>
              <button class="btn btn-sm btn-danger action-shadow-decide" data-id="${esc(t.id)}" data-decision="BLOCKED" type="button">Block</button>
            </div>
          </td>
        </tr>`
      )
      .join('');

    $('incidentsTableBody').innerHTML = stateCache.incidents
      .map(
        (i) => `<tr>
          <td><strong>${esc(i.title)}</strong><br><small>${esc(i.id)}</small></td>
          <td>${esc(i.systemName)}</td>
          <td>${esc(i.severity)}<br><small>${esc(i.statutoryArticle)}</small></td>
          <td>${esc(i.reportingDeadlineAt)}</td>
          <td>${statusBadge(i.status)}</td>
          <td>
            ${
              i.status !== 'CLOSED'
                ? `<button class="btn btn-sm btn-secondary action-notify-inc" data-id="${esc(i.id)}" type="button">Mark Notified &amp; Close</button>`
                : 'Closed'
            }
          </td>
        </tr>`
      )
      .join('');
  }

  function renderPortalsAndWebhooks() {
    $('widgetSnippet').textContent = `<script src="${window.location.origin}/widget.js" data-server="${window.location.origin}" data-theme="dark"></script>`;

    $('portalsTableBody').innerHTML = stateCache.portals
      .map(
        (p) => `<tr>
          <td><strong>${esc(p.customerName)}</strong><br><small>${esc(p.jti)}</small></td>
          <td>${p.pinProtected ? 'PIN Protected' : 'Open Link'}</td>
          <td>${esc(p.expiresAt)}</td>
          <td>${statusBadge(p.active ? 'APPROVED' : 'BLOCKED')}</td>
          <td>
            ${
              p.active
                ? `<button class="btn btn-sm btn-danger action-revoke-portal" data-jti="${esc(p.jti)}" type="button">Revoke JTI</button>`
                : 'Revoked'
            }
          </td>
        </tr>`
      )
      .join('');

    $('webhooksTableBody').innerHTML = stateCache.webhooks
      .map(
        (w) => `<tr>
          <td><code>${esc(w.url)}</code></td>
          <td>${esc((w.events || []).join(', '))}</td>
          <td>${esc(w.lastStatus || 'NEVER_SENT')}</td>
          <td>
            <div class="btn-row">
              <button class="btn btn-sm btn-secondary action-test-wh" data-id="${esc(w.id)}" type="button">Ping Test</button>
              <button class="btn btn-sm btn-secondary action-rotate-wh" data-id="${esc(w.id)}" type="button">Rotate Secret</button>
              <button class="btn btn-sm btn-danger action-delete-wh" data-id="${esc(w.id)}" type="button">Delete</button>
            </div>
          </td>
        </tr>`
      )
      .join('');
  }

  function renderComplianceAndAudit() {
    if (stateCache.keys) {
      $('keysOut').textContent = JSON.stringify(stateCache.keys, null, 2);
    }
    if (stateCache.audit) {
      $('auditVerifyOut').textContent = JSON.stringify(stateCache.audit.integrity, null, 2);
      $('auditTableBody').innerHTML = (stateCache.audit.entries || [])
        .map(
          (e) => `<tr>
            <td>${esc(e.seq)}</td>
            <td><small>${esc(e.ts)}</small></td>
            <td><strong>${esc(e.action)}</strong></td>
            <td>${esc(e.actor)}</td>
            <td>${esc(e.targetType)}:${esc(e.targetId)}</td>
            <td><code>${esc(String(e.hash || '').slice(0, 16))}...</code></td>
          </tr>`
        )
        .join('');
    }
  }

  async function refreshAll() {
    try {
      const [summary, systems, frias, evidence, shadow, incidents, portals, webhooks, keys, audit] = await Promise.all([
        api('GET', '/api/summary'),
        api('GET', '/api/systems'),
        api('GET', '/api/frias'),
        api('GET', '/api/evidence'),
        api('GET', '/api/shadow-ai'),
        api('GET', '/api/incidents'),
        api('GET', '/api/portals'),
        api('GET', '/api/webhooks'),
        api('GET', '/api/keys').catch(() => null),
        api('GET', '/api/audit?limit=40')
      ]);

      stateCache = {
        summary,
        systems: systems.systems || [],
        frias: frias.frias || [],
        evidence: evidence.evidence || [],
        shadowTools: shadow.tools || [],
        incidents: incidents.incidents || [],
        portals: portals.portals || [],
        webhooks: webhooks.webhooks || [],
        keys,
        audit
      };

      populateSystemSelects();
      renderOverview();
      renderSystems();
      renderFrias();
      renderVault();
      renderShadowAndIncidents();
      renderPortalsAndWebhooks();
      renderComplianceAndAudit();
      showStatus(`Synced ${stateCache.systems.length} AI systems · EU AI Act & ISO 42001 Readiness: ${summary.posture.readinessScore}% (${summary.posture.grade})`);
    } catch (err) {
      showStatus(`Sync error: ${err.message}`, true);
    }
  }

  function readSystemFormPayload() {
    const providerRaw = $('sysProvider').value.trim();
    const parts = providerRaw.split('/').map((x) => x.trim());
    return {
      name: $('sysName').value.trim(),
      ownerTeam: $('sysOwnerTeam').value.trim(),
      ownerEmail: $('sysOwnerEmail').value.trim(),
      provider: parts[0] || 'Internal',
      baseModel: parts[1] || providerRaw || 'Custom Model',
      modelVersion: $('sysVersion').value.trim() || '1.0.0',
      annexIIIDomains: $('sysAnnexIII').value ? [$('sysAnnexIII').value] : [],
      prohibitedPractices: $('sysProhibited').value ? [$('sysProhibited').value] : [],
      transparencyTriggers: $('sysTransparency').value ? [$('sysTransparency').value] : [],
      processesPersonalData: $('sysPersonalData').checked,
      profilesNaturalPersons: $('sysProfiles').checked,
      publishInPortal: $('sysPublishPortal').checked,
      transparencyNotice: $('sysNotice').value.trim(),
      annexIV: {
        intendedPurpose: $('sysPurpose').value.trim(),
        humanOversight: $('sysOversight').value.trim(),
        dataGovernance: $('sysDataGov').value.trim()
      }
    };
  }

  function bindEvents() {
    document.querySelectorAll('.nav-btn').forEach((btn) => {
      btn.addEventListener('click', () => switchView(btn.dataset.view));
    });

    $('connectBtn').addEventListener('click', refreshAll);

    $('runSweepBtn').addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/sweep', {});
        showStatus(`Governance sweep complete: ${res.emittedCount} alert(s) emitted, ${res.suppressedCount} suppressed by 24h cooldown.`);
        await refreshAll();
      } catch (err) {
        showStatus(err.message, true);
      }
    });

    $('issueSnapshotBtn').addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/compliance/snapshot', {});
        showStatus(`Issued AIGP1 Posture Certificate ${res.fingerprint} (${res.readinessScore}% Grade ${res.grade})`);
        await refreshAll();
      } catch (err) {
        showStatus(err.message, true);
      }
    });

    $('openDossierBtn').addEventListener('click', () => {
      window.open(`/api/dossier?apiKey=${encodeURIComponent(getApiKey())}`, '_blank', 'noopener');
    });

    $('previewClassifyBtn').addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/classify', readSystemFormPayload());
        const out = $('classifyPreviewOut');
        out.textContent = JSON.stringify(res, null, 2);
        out.classList.remove('hidden');
        showStatus(`Classifier Result: ${res.riskTier} (Score ${res.riskScore}/100)`);
      } catch (err) {
        showStatus(err.message, true);
      }
    });

    $('registerSystemForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const res = await api('POST', '/api/systems', readSystemFormPayload());
        showStatus(`Registered AI System "${res.system.name}" as ${res.system.classification.riskTier}`);
        $('sysName').value = '';
        await refreshAll();
      } catch (err) {
        showStatus(err.message, true);
      }
    });

    $('systemsTableBody').addEventListener('click', async (ev) => {
      const btn = ev.target.closest('button');
      if (!btn) return;
      const id = btn.dataset.id;
      try {
        if (btn.classList.contains('action-gate')) {
          const gate = await api('POST', '/api/deploy-gate', { systemId: id });
          showStatus(`Deploy Gate [${gate.systemName}]: ${gate.decision}${gate.reasons.length ? ' — ' + gate.reasons.join('; ') : ''}`, gate.decision !== 'ALLOW');
        } else if (btn.classList.contains('action-conformity')) {
          const res = await api('POST', `/api/systems/${encodeURIComponent(id)}/conformity`, {
            approver: getActorEmail(),
            notes: 'Approved via AIGovForge Command Studio'
          });
          showStatus(`Signed Annex V Declaration of Conformity AIGF1 (${res.conformity.fingerprint}) for ${res.systemName}`);
          await refreshAll();
        } else if (btn.classList.contains('action-sys-dossier')) {
          window.open(`/api/systems/${encodeURIComponent(id)}/dossier?apiKey=${encodeURIComponent(getApiKey())}`, '_blank', 'noopener');
        }
      } catch (err) {
        showStatus(err.message, true);
      }
    });

    $('createFriaForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const mitigations = $('friaMitigations')
          .value.split(',')
          .map((x) => x.trim())
          .filter(Boolean);
        const res = await api('POST', '/api/frias', {
          systemId: $('friaSystemSelect').value,
          affectedGroups: $('friaAffectedGroups').value.trim(),
          preparedBy: $('friaPreparedBy').value.trim(),
          dimensions: {
            nonDiscrimination: Number($('friaNonDiscrim').value),
            privacyDataProtection: Number($('friaPrivacy').value),
            workerAndSocialRights: Number($('friaWorker').value)
          },
          mitigations
        });
        showStatus(`Submitted FRIA ${res.fria.id} (Residual Rights Score: ${res.fria.residualRightsScore})`);
        await refreshAll();
      } catch (err) {
        showStatus(err.message, true);
      }
    });

    $('friasTableBody').addEventListener('click', async (ev) => {
      const btn = ev.target.closest('button');
      if (!btn) return;
      try {
        if (btn.classList.contains('action-approve-fria')) {
          const res = await api('POST', `/api/frias/${encodeURIComponent(btn.dataset.id)}/approve`, {
            decision: 'APPROVED',
            approver: getActorEmail(),
            notes: 'Dual-control Art. 27 sign-off'
          });
          showStatus(`Approved FRIA ${res.fria.id} — AIFR1 Cert: ${res.fria.certificateFingerprint}`);
          await refreshAll();
        } else if (btn.classList.contains('action-copy-cert')) {
          $('certInput').value = btn.dataset.cert || '';
          showStatus('Loaded AIFR1 certificate into verifier box.');
        }
      } catch (err) {
        showStatus(err.message, true);
      }
    });

    $('verifyCertForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const res = await api('POST', '/api/certificates/verify', { certificate: $('certInput').value.trim() });
        const out = $('verifyCertResult');
        out.textContent = JSON.stringify(res, null, 2);
        out.classList.remove('hidden');
        showStatus(res.valid ? `Certificate VALID (${res.typ}, kid=${res.kid})` : `Certificate INVALID: ${res.error}`, !res.valid);
      } catch (err) {
        showStatus(err.message, true);
      }
    });

    $('recordEvidenceForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const sysId = $('evdSystemSelect').value;
        const res = await api('POST', `/api/systems/${encodeURIComponent(sysId)}/evidence`, {
          category: 'RED_TEAM_EVAL',
          title: $('evdTitle').value.trim(),
          content: $('evdContent').value,
          metrics: {
            jailbreakResistancePct: Number($('evdJailbreak').value),
            hallucinationRatePct: Number($('evdHallucination').value),
            biasDisparityPct: Number($('evdBias').value),
            piiLeakageCount: Number($('evdPii').value)
          }
        });
        showStatus(`Encrypted & Sealed Red-Team Evidence ${res.evidence.id} (AIRT1 ${res.evidence.certificateFingerprint})`);
        await refreshAll();
      } catch (err) {
        showStatus(err.message, true);
      }
    });

    $('vaultTableBody').addEventListener('click', async (ev) => {
      const btn = ev.target.closest('.action-decrypt');
      if (!btn) return;
      try {
        const res = await api('POST', `/api/evidence/${encodeURIComponent(btn.dataset.id)}/decrypt`, {
          reason: 'studio_audit_review'
        });
        const out = $('vaultDecryptOut');
        out.textContent = JSON.stringify(res.evidence, null, 2);
        out.classList.remove('hidden');
        showStatus(`Decrypted evidence ${res.evidence.id} — SHA-256 Integrity: ${res.evidence.integrityVerified ? 'VERIFIED' : 'FAILED'}`);
      } catch (err) {
        showStatus(err.message, true);
      }
    });

    $('shadowForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const res = await api('POST', '/api/shadow-ai', {
          toolName: $('shdName').value.trim(),
          vendor: $('shdVendor').value.trim(),
          department: $('shdDept').value.trim(),
          discoveredBy: $('shdDiscoveredBy').value.trim(),
          trainsOnUserData: $('shdTrains').checked,
          zeroDataRetention: $('shdZdr').checked,
          dpaSigned: $('shdDpa').checked,
          handlesCustomerPii: $('shdPii').checked
        });
        showStatus(`Logged Shadow-AI tool "${res.tool.toolName}" (${res.tool.riskLevel} risk)`);
        $('shdName').value = '';
        await refreshAll();
      } catch (err) {
        showStatus(err.message, true);
      }
    });

    $('shadowTableBody').addEventListener('click', async (ev) => {
      const btn = ev.target.closest('.action-shadow-decide');
      if (!btn) return;
      try {
        const res = await api('POST', `/api/shadow-ai/${encodeURIComponent(btn.dataset.id)}/decide`, {
          decision: btn.dataset.decision,
          reviewer: getActorEmail()
        });
        showStatus(`Shadow-AI "${res.tool.toolName}" marked ${res.tool.status} (AISA1 ${res.tool.certificateFingerprint})`);
        await refreshAll();
      } catch (err) {
        showStatus(err.message, true);
      }
    });

    $('incidentForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const res = await api('POST', '/api/incidents', {
          systemId: $('incSystemSelect').value,
          severity: $('incSeverity').value,
          title: $('incTitle').value.trim()
        });
        showStatus(`Logged ${res.incident.statutoryArticle} incident — deadline ${res.incident.reportingDeadlineAt}`);
        $('incTitle').value = '';
        await refreshAll();
      } catch (err) {
        showStatus(err.message, true);
      }
    });

    $('incidentsTableBody').addEventListener('click', async (ev) => {
      const btn = ev.target.closest('.action-notify-inc');
      if (!btn) return;
      try {
        await api('PATCH', `/api/incidents/${encodeURIComponent(btn.dataset.id)}`, {
          regulatorNotified: true,
          status: 'CLOSED',
          remediationNotes: 'Regulator notified and mitigation verified.'
        });
        showStatus(`Incident ${btn.dataset.id} marked notified & closed.`);
        await refreshAll();
      } catch (err) {
        showStatus(err.message, true);
      }
    });

    $('mintPortalForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const res = await api('POST', '/api/portals', {
          customerName: $('portalCustomer').value.trim(),
          recipientEmail: $('portalEmail').value.trim(),
          pin: $('portalPin').value.trim() || undefined,
          ttlDays: Number($('portalTtl').value) || 30
        });
        const out = $('mintedPortalOut');
        out.textContent = JSON.stringify({ ...res, fullUrl: `${window.location.origin}${res.portalUrl}` }, null, 2);
        out.classList.remove('hidden');
        showStatus(`Minted Zero-Leakage Buyer Portal for ${res.customerName}`);
        await refreshAll();
      } catch (err) {
        showStatus(err.message, true);
      }
    });

    $('portalsTableBody').addEventListener('click', async (ev) => {
      const btn = ev.target.closest('.action-revoke-portal');
      if (!btn) return;
      try {
        await api('POST', `/api/portals/${encodeURIComponent(btn.dataset.jti)}/revoke`, {});
        showStatus(`Revoked portal token ${btn.dataset.jti}`);
        await refreshAll();
      } catch (err) {
        showStatus(err.message, true);
      }
    });

    $('webhookForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const events = $('whEvents')
          .value.split(',')
          .map((x) => x.trim())
          .filter(Boolean);
        const res = await api('POST', '/api/webhooks', {
          url: $('whUrl').value.trim(),
          events: events.length ? events : ['*']
        });
        showStatus(`Registered webhook ${res.id} (Secret: ${res.secret})`);
        $('whUrl').value = '';
        await refreshAll();
      } catch (err) {
        showStatus(err.message, true);
      }
    });

    $('webhooksTableBody').addEventListener('click', async (ev) => {
      const btn = ev.target.closest('button');
      if (!btn) return;
      const id = btn.dataset.id;
      try {
        if (btn.classList.contains('action-test-wh')) {
          const res = await api('POST', `/api/webhooks/${encodeURIComponent(id)}/test`, {});
          showStatus(`Webhook test: ${res.delivery.ok ? 'DELIVERED' : 'FAILED'} (HTTP ${res.delivery.statusCode})`, !res.delivery.ok);
        } else if (btn.classList.contains('action-rotate-wh')) {
          const res = await api('POST', `/api/webhooks/${encodeURIComponent(id)}/rotate-secret`, { graceHours: 24 });
          showStatus(`Rotated webhook secret (24h dual-secret grace until ${res.secondaryExpiresAt})`);
        } else if (btn.classList.contains('action-delete-wh')) {
          await api('DELETE', `/api/webhooks/${encodeURIComponent(id)}`);
          showStatus(`Deleted webhook ${id}`);
        }
        await refreshAll();
      } catch (err) {
        showStatus(err.message, true);
      }
    });

    $('rotateEdBtn').addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/keys/rotate-ed25519', {});
        showStatus(`Rotated Ed25519 signing key to ${res.activeKid} (${res.jwksKids.length} keys published in JWKS)`);
        await refreshAll();
      } catch (err) {
        showStatus(err.message, true);
      }
    });

    $('rotateVaultBtn').addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/keys/rotate-vault', {});
        showStatus(`Rotated AES-256-GCM Vault KEK to ${res.activeKid} (${res.rewrappedCount} records re-wrapped)`);
        await refreshAll();
      } catch (err) {
        showStatus(err.message, true);
      }
    });

    $('verifyAuditBtn').addEventListener('click', async () => {
      try {
        const res = await api('GET', '/api/audit/verify');
        $('auditVerifyOut').textContent = JSON.stringify(res, null, 2);
        showStatus(res.valid ? `Audit chain VERIFIED (${res.checked} entries)` : `Audit chain BROKEN at seq ${res.brokenAtSeq}`, !res.valid);
      } catch (err) {
        showStatus(err.message, true);
      }
    });

    document.querySelectorAll('.export-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        const url = `${btn.dataset.export}?apiKey=${encodeURIComponent(getApiKey())}`;
        window.open(url, '_blank', 'noopener');
      });
    });
  }

  bindEvents();
  refreshAll();
})();
