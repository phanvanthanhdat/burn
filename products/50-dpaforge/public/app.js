'use strict';

(function () {
  let apiKey = sessionStorage.getItem('dpaforge_api_key') || '';
  let sseSource = null;

  const keyInput = document.getElementById('api-key-input');
  const roleBadge = document.getElementById('role-badge');
  const sseBadge = document.getElementById('sse-badge');
  const bannerEl = document.getElementById('global-banner');

  if (apiKey) {
    keyInput.value = apiKey;
  }

  function showBanner(msg, isError) {
    bannerEl.textContent = msg;
    bannerEl.className = `banner show ${isError ? 'err' : 'ok'}`;
  }

  function clearEl(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function tdText(text) {
    const td = document.createElement('td');
    td.textContent = String(text ?? '');
    return td;
  }

  function mkBtn(label, className, onClick) {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = className;
    b.textContent = label;
    b.addEventListener('click', onClick);
    return b;
  }

  async function api(method, url, body) {
    if (!apiKey) throw new Error('Connect an API key first.');
    const opts = {
      method,
      headers: {
        Authorization: `Bearer ${apiKey}`
      }
    };
    if (body !== undefined) {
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
    if (sseSource) {
      sseSource.close();
      sseSource = null;
    }
    if (!apiKey) return;
    sseSource = new EventSource(`/api/v1/events/stream?api_key=${encodeURIComponent(apiKey)}`);
    sseSource.addEventListener('connected', () => {
      sseBadge.textContent = 'SSE LIVE';
      sseBadge.className = 'status-pill ok';
    });
    sseSource.onerror = () => {
      sseBadge.textContent = 'SSE RECONNECT';
      sseBadge.className = 'status-pill warn';
    };
    const refreshEvents = [
      'dpa.created',
      'dpa.executed',
      'dpa.customer_signed',
      'subprocessor.notice_published',
      'subprocessor.activated',
      'subprocessor.objection_filed',
      'subprocessor.objection_resolved',
      'waiver.decided',
      'sweep.completed'
    ];
    for (const ev of refreshEvents) {
      sseSource.addEventListener(ev, () => {
        refreshAll().catch(() => {});
      });
    }
  }

  async function refreshOverview() {
    const [wsData, tomsData] = await Promise.all([api('GET', '/api/v1/workspace'), api('GET', '/api/v1/toms')]);
    document.getElementById('workspace-title').textContent = wsData.workspace.name;
    roleBadge.textContent = `ROLE: ${wsData.auth.role.toUpperCase()}`;
    roleBadge.className = 'status-pill ok';

    const m = wsData.readiness.metrics;
    const kpiGrid = document.getElementById('overview-kpis');
    clearEl(kpiGrid);
    const cards = [
      ['Privacy Readiness', `${wsData.readiness.score}/100 (${wsData.readiness.grade})`, `Audit Chain: ${wsData.auditChain.valid ? 'VERIFIED' : 'BROKEN'}`],
      ['Executed DPAs', `${m.executedAgreements} / ${m.totalAgreements}`, `Executed ARR: $${(m.totalExecutedArrCents / 100).toLocaleString()}`],
      ['Active Subprocessors', String(m.activeSubprocessorCount), `${m.noticePeriodSubprocessorCount} in 30d notice · ${m.subscriberCount} subscribers`],
      ['Open Objections', String(m.openObjectionCount), `${m.unwaivedHighRedlineCount} unwaived high redlines`],
      ['Vaulted Artifacts', String(m.vaultDocumentCount), `Active KEK: ${wsData.activeVaultKeyId}`]
    ];
    for (const [label, val, sub] of cards) {
      const card = document.createElement('div');
      card.className = 'kpi-card';
      const lEl = document.createElement('div');
      lEl.className = 'kpi-label';
      lEl.textContent = label;
      const vEl = document.createElement('div');
      vEl.className = 'kpi-val';
      vEl.textContent = val;
      const sEl = document.createElement('div');
      sEl.className = 'kpi-sub';
      sEl.textContent = sub;
      card.appendChild(lEl);
      card.appendChild(vEl);
      card.appendChild(sEl);
      kpiGrid.appendChild(card);
    }

    document.getElementById('overview-alerts').textContent = JSON.stringify(wsData.readiness.alerts, null, 2);

    const tomsBody = document.getElementById('toms-tbody');
    clearEl(tomsBody);
    for (const t of tomsData.tomsCatalog || []) {
      const tr = document.createElement('tr');
      tr.appendChild(tdText(t.code));
      tr.appendChild(tdText(t.category));
      tr.appendChild(tdText(t.control));
      tr.appendChild(tdText(t.standardRef));
      tomsBody.appendChild(tr);
    }
  }

  async function refreshAgreements() {
    const data = await api('GET', '/api/v1/agreements');
    const tbody = document.getElementById('agreements-tbody');
    clearEl(tbody);
    for (const a of data.agreements || []) {
      const tr = document.createElement('tr');
      tr.appendChild(tdText(a.referenceCode));
      tr.appendChild(tdText(`${a.customerLegalName} (${a.customerSlug})`));
      tr.appendChild(tdText(`${a.jurisdictions.join(', ')} · ${a.transferProfile.mechanisms.join(', ')}`));
      tr.appendChild(tdText(`${a.redlineEvaluation.riskTier} (${a.redlineEvaluation.riskScore})`));
      tr.appendChild(tdText(a.status.toUpperCase()));
      const actTd = document.createElement('td');
      const row = document.createElement('div');
      row.className = 'btn-row';
      if (a.status === 'draft') {
        row.appendChild(
          mkBtn('Send', 'btn sm secondary', async () => {
            try {
              await api('POST', `/api/v1/agreements/${encodeURIComponent(a.id)}/send`, {});
              showBanner(`Sent ${a.referenceCode} to customer.`, false);
              await refreshAll();
            } catch (err) {
              showBanner(err.message, true);
            }
          })
        );
      }
      if (a.status === 'customer_signed') {
        row.appendChild(
          mkBtn('Counter-Sign (DPAC1)', 'btn sm success', async () => {
            try {
              const out = await api('POST', `/api/v1/agreements/${encodeURIComponent(a.id)}/countersign`, {});
              showBanner(`Executed ${a.referenceCode} with Ed25519 cert ${out.certificate.certId}.`, false);
              await refreshAll();
            } catch (err) {
              showBanner(err.message, true);
            }
          })
        );
      }
      row.appendChild(
        mkBtn('A4 Legal DPA', 'btn sm secondary', () => {
          window.open(
            `/api/v1/agreements/${encodeURIComponent(a.id)}/dpa.html?api_key=${encodeURIComponent(apiKey)}`,
            '_blank',
            'noopener'
          );
        })
      );
      actTd.appendChild(row);
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    }
  }

  async function refreshSubprocessors() {
    const [subData, objData] = await Promise.all([api('GET', '/api/v1/subprocessors'), api('GET', '/api/v1/objections')]);
    const tbody = document.getElementById('subprocessors-tbody');
    clearEl(tbody);
    for (const s of subData.subprocessors || []) {
      const tr = document.createElement('tr');
      tr.appendChild(tdText(`${s.name} (${s.legalEntity})`));
      tr.appendChild(tdText(`${s.country} · ${s.adequacyStatus}`));
      tr.appendChild(tdText(s.status.toUpperCase()));
      const readyText = s.activationReadiness && s.activationReadiness.ready
        ? 'READY'
        : (s.activationReadiness && s.activationReadiness.blockers || []).map((b) => b.code).join(', ');
      tr.appendChild(tdText(readyText));

      const actTd = document.createElement('td');
      const row = document.createElement('div');
      row.className = 'btn-row';
      if (s.status === 'proposed') {
        row.appendChild(
          mkBtn('Publish 30d Notice', 'btn sm', async () => {
            try {
              const out = await api('POST', `/api/v1/subprocessors/${encodeURIComponent(s.id)}/notices`, { noticeWindowDays: 30 });
              showBanner(`Published 30-day GDPR Art. 28(2) notice ${out.notice.id}.`, false);
              await refreshAll();
            } catch (err) {
              showBanner(err.message, true);
            }
          })
        );
      }
      if (s.status === 'notice_period') {
        row.appendChild(
          mkBtn('Activate (Gate)', 'btn sm success', async () => {
            try {
              const out = await api('POST', `/api/v1/subprocessors/${encodeURIComponent(s.id)}/activate`, {});
              showBanner(`Activated ${s.name} with cert ${out.certificate.certId}.`, false);
              await refreshAll();
            } catch (err) {
              showBanner(err.message, true);
            }
          })
        );
      }
      actTd.appendChild(row);
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    }

    const objBody = document.getElementById('objections-tbody');
    clearEl(objBody);
    for (const o of objData.objections || []) {
      const tr = document.createElement('tr');
      tr.appendChild(tdText(o.id));
      tr.appendChild(tdText(o.customerSlug));
      tr.appendChild(tdText(o.subprocessorName));
      tr.appendChild(tdText(o.status.toUpperCase()));
      tr.appendChild(tdText(o.reason));
      const actTd = document.createElement('td');
      if (o.status === 'open') {
        actTd.appendChild(
          mkBtn('Resolve (Opt-Out)', 'btn sm success', async () => {
            try {
              const out = await api('POST', `/api/v1/objections/${encodeURIComponent(o.id)}/resolve`, {
                outcome: 'mitigated_opt_out',
                resolutionNotes: 'Customer tenant excluded from new subprocessor pipeline and pinned to EU cluster.'
              });
              showBanner(`Resolved objection ${o.id} with cert ${out.certificate.certId}.`, false);
              await refreshAll();
            } catch (err) {
              showBanner(err.message, true);
            }
          })
        );
      } else {
        actTd.textContent = o.resolutionOutcome || 'RESOLVED';
      }
      tr.appendChild(actTd);
      objBody.appendChild(tr);
    }
  }

  async function refreshWaivers() {
    const data = await api('GET', '/api/v1/waivers');
    const tbody = document.getElementById('waivers-tbody');
    clearEl(tbody);
    for (const w of data.waivers || []) {
      const tr = document.createElement('tr');
      tr.appendChild(tdText(w.id));
      tr.appendChild(tdText(`${w.customerLegalName} (${w.referenceCode})`));
      tr.appendChild(tdText(`${w.riskTier} (${w.riskScore})`));
      tr.appendChild(tdText(w.requestedBy));
      tr.appendChild(tdText(`${w.status.toUpperCase()}${w.approvedBy ? ` · ${w.approvedBy}` : ''}`));
      const actTd = document.createElement('td');
      if (w.status === 'pending_approval') {
        const row = document.createElement('div');
        row.className = 'btn-row';
        row.appendChild(
          mkBtn('Approve (SoD)', 'btn sm success', async () => {
            try {
              const out = await api('POST', `/api/v1/waivers/${encodeURIComponent(w.id)}/decide`, {
                decision: 'approve',
                notes: 'Approved via Command Studio under Dual-Control SoD'
              });
              showBanner(`Approved waiver ${w.id} with Ed25519 cert ${out.certificate.certId}.`, false);
              await refreshAll();
            } catch (err) {
              showBanner(err.message, true);
            }
          })
        );
        actTd.appendChild(row);
      } else {
        actTd.textContent = w.certId || w.status;
      }
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    }
  }

  async function refreshVault() {
    const data = await api('GET', '/api/v1/vault');
    const tbody = document.getElementById('vault-tbody');
    clearEl(tbody);
    for (const d of data.documents || []) {
      const tr = document.createElement('tr');
      tr.appendChild(tdText(d.id));
      tr.appendChild(tdText(d.title));
      tr.appendChild(tdText(d.docType));
      tr.appendChild(tdText(d.keyId));
      tr.appendChild(tdText((d.contentSha256 || '').slice(0, 16) + '...'));
      const actTd = document.createElement('td');
      actTd.appendChild(
        mkBtn('Decrypt', 'btn sm secondary', async () => {
          try {
            const out = await api('POST', `/api/v1/vault/${encodeURIComponent(d.id)}/decrypt`, {});
            document.getElementById('vault-decrypt-box').textContent = `[DECRYPTED ${out.document.title}]\nKey: ${out.document.keyId}\n\n${out.content}`;
          } catch (err) {
            showBanner(err.message, true);
          }
        })
      );
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    }
  }

  async function refreshPortals() {
    const data = await api('GET', '/api/v1/portals');
    const tbody = document.getElementById('portals-tbody');
    clearEl(tbody);
    for (const p of data.portals || []) {
      const tr = document.createElement('tr');
      tr.appendChild(tdText(p.id));
      tr.appendChild(tdText(`${p.customerLegalName} (${p.customerSlug})`));
      tr.appendChild(tdText(p.pinRequired ? 'PIN REQUIRED' : 'OPEN'));
      tr.appendChild(tdText(p.revoked ? 'REVOKED' : 'ACTIVE'));
      const linkTd = document.createElement('td');
      const a = document.createElement('a');
      a.href = `/portal/${encodeURIComponent(p.token)}`;
      a.target = '_blank';
      a.rel = 'noopener noreferrer';
      a.textContent = 'Open Portal';
      linkTd.appendChild(a);
      tr.appendChild(linkTd);
      const actTd = document.createElement('td');
      if (!p.revoked) {
        actTd.appendChild(
          mkBtn('Revoke JTI', 'btn sm danger', async () => {
            try {
              await api('POST', `/api/v1/portals/${encodeURIComponent(p.jti)}/revoke`, {});
              showBanner(`Revoked portal JTI ${p.jti}.`, false);
              await refreshAll();
            } catch (err) {
              showBanner(err.message, true);
            }
          })
        );
      } else {
        actTd.textContent = 'REVOKED';
      }
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    }
    document.getElementById('widget-snippet').textContent =
      `<script src="${window.location.origin}/widget.js" data-host="${window.location.origin}"></script>`;
  }

  async function refreshSecurity() {
    const [certsData, auditData, verifyData] = await Promise.all([
      api('GET', '/api/v1/certificates'),
      api('GET', '/api/v1/audit?limit=40'),
      api('GET', '/api/v1/audit/verify')
    ]);
    try {
      const whData = await api('GET', '/api/v1/webhooks');
      const whBody = document.getElementById('webhooks-tbody');
      clearEl(whBody);
      for (const w of whData.webhooks || []) {
        const tr = document.createElement('tr');
        tr.appendChild(tdText(w.id));
        tr.appendChild(tdText(w.name));
        tr.appendChild(tdText(w.url));
        tr.appendChild(tdText((w.events || []).join(', ')));
        const actTd = document.createElement('td');
        const row = document.createElement('div');
        row.className = 'btn-row';
        row.appendChild(
          mkBtn('Rotate Secret', 'btn sm secondary', async () => {
            try {
              await api('POST', `/api/v1/webhooks/${encodeURIComponent(w.id)}/rotate-secret`, { overlapHours: 24 });
              showBanner(`Rotated dual-secret for webhook ${w.id}.`, false);
              await refreshSecurity();
            } catch (err) {
              showBanner(err.message, true);
            }
          })
        );
        row.appendChild(
          mkBtn('Test', 'btn sm', async () => {
            try {
              const out = await api('POST', `/api/v1/webhooks/${encodeURIComponent(w.id)}/test`, {});
              showBanner(`Webhook test delivery: ${out.delivery.status}`, out.delivery.status !== 'delivered');
            } catch (err) {
              showBanner(err.message, true);
            }
          })
        );
        actTd.appendChild(row);
        tr.appendChild(actTd);
        whBody.appendChild(tr);
      }
    } catch {
      // Role may not have webhook listing access
    }

    const certsBody = document.getElementById('certs-tbody');
    clearEl(certsBody);
    for (const c of (certsData.certificates || []).slice().reverse()) {
      const tr = document.createElement('tr');
      tr.appendChild(tdText(c.certId));
      tr.appendChild(tdText(c.certType));
      tr.appendChild(tdText(c.kid));
      tr.appendChild(tdText(c.issuedAt));
      tr.appendChild(tdText((c.payloadSha256 || '').slice(0, 20) + '...'));
      certsBody.appendChild(tr);
    }

    document.getElementById('audit-verify-box').textContent = JSON.stringify(verifyData, null, 2);
    const auditBody = document.getElementById('audit-tbody');
    clearEl(auditBody);
    for (const item of auditData.auditLog || []) {
      const tr = document.createElement('tr');
      tr.appendChild(tdText(item.seq));
      tr.appendChild(tdText(item.timestamp));
      tr.appendChild(tdText(item.action));
      tr.appendChild(tdText(item.actor));
      tr.appendChild(tdText(`${item.resourceType}:${item.resourceId || ''}`));
      tr.appendChild(tdText((item.hash || '').slice(0, 16) + '...'));
      auditBody.appendChild(tr);
    }
  }

  async function refreshAll() {
    if (!apiKey) return;
    await Promise.all([
      refreshOverview(),
      refreshAgreements(),
      refreshSubprocessors(),
      refreshWaivers(),
      refreshVault(),
      refreshPortals(),
      refreshSecurity()
    ]);
  }

  // Navigation tabs
  document.getElementById('sidebar-nav').addEventListener('click', (e) => {
    const btn = e.target.closest('.nav-btn');
    if (!btn) return;
    const viewName = btn.getAttribute('data-view');
    document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
    document.querySelectorAll('.view').forEach((v) => v.classList.remove('active'));
    btn.classList.add('active');
    const target = document.getElementById(`view-${viewName}`);
    if (target) target.classList.add('active');
  });

  // Connect button
  document.getElementById('connect-btn').addEventListener('click', async () => {
    apiKey = keyInput.value.trim();
    sessionStorage.setItem('dpaforge_api_key', apiKey);
    try {
      await refreshAll();
      connectSse();
      showBanner('Connected to DPAForge workspace.', false);
    } catch (err) {
      roleBadge.textContent = 'AUTH FAILED';
      roleBadge.className = 'status-pill danger';
      showBanner(err.message, true);
    }
  });

  document.getElementById('run-sweep-btn').addEventListener('click', async () => {
    try {
      const out = await api('POST', '/api/v1/radar/sweep', {});
      showBanner(`Compliance Radar Sweep completed — score ${out.readiness.score}/100, ${out.events.length} event(s).`, false);
      await refreshAll();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('certify-posture-btn').addEventListener('click', async () => {
    try {
      const out = await api('POST', '/api/v1/posture/certify', {});
      showBanner(`Issued Ed25519 Workspace Posture Certificate ${out.certificate.certId}.`, false);
      await refreshAll();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('create-dpa-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const out = await api('POST', '/api/v1/agreements', {
        customerLegalName: document.getElementById('dpa-customer-name').value.trim(),
        customerSlug: document.getElementById('dpa-customer-slug').value.trim(),
        customerContactEmail: document.getElementById('dpa-customer-email').value.trim(),
        customerRole: document.getElementById('dpa-role').value,
        jurisdictions: document.getElementById('dpa-jurisdictions').value,
        annualArrCents: Math.round(Number(document.getElementById('dpa-arr').value || 0) * 100),
        deviations: {
          breachNoticeHours: Number(document.getElementById('dpa-breach-hours').value || 48),
          liabilityCapMultiplier: Number(document.getElementById('dpa-cap-mult').value || 2)
        }
      });
      showBanner(`Generated DPA ${out.agreement.referenceCode} (Risk: ${out.agreement.redlineEvaluation.riskTier}).`, false);
      await refreshAll();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('create-subp-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const out = await api('POST', '/api/v1/subprocessors', {
        name: document.getElementById('subp-name').value.trim(),
        legalEntity: document.getElementById('subp-entity').value.trim(),
        country: document.getElementById('subp-country').value.trim(),
        purpose: document.getElementById('subp-purpose').value.trim(),
        tiaCompleted: document.getElementById('subp-tia').value === 'true'
      });
      showBanner(`Registered proposed subprocessor ${out.subprocessor.name}.`, false);
      await refreshAll();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('eval-gate-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const out = await api('POST', '/api/v1/gates/evaluate', {
        customerSlug: document.getElementById('gate-customer-slug').value.trim(),
        requiredJurisdictions: document.getElementById('gate-jurisdictions').value,
        blockOnOpenObjection: document.getElementById('gate-block-obj').value === 'true'
      });
      document.getElementById('gate-result-box').textContent = JSON.stringify(out, null, 2);
      showBanner(`Deal Compliance Gate: ${out.evaluation.decision}`, !out.passed);
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('create-waiver-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const out = await api('POST', '/api/v1/waivers', {
        agreementId: document.getElementById('waiver-agreement-id').value.trim(),
        requestedBy: document.getElementById('waiver-requested-by').value.trim(),
        ttlDays: Number(document.getElementById('waiver-ttl').value || 90),
        justification: document.getElementById('waiver-justification').value.trim()
      });
      showBanner(`Requested SoD waiver ${out.waiver.id}. Distinct DPO/Admin must approve.`, false);
      await refreshAll();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('store-vault-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const out = await api('POST', '/api/v1/vault', {
        title: document.getElementById('vault-title').value.trim(),
        docType: document.getElementById('vault-type').value,
        jurisdiction: document.getElementById('vault-jurisdiction').value.trim(),
        content: document.getElementById('vault-content').value
      });
      showBanner(`Encrypted and vaulted document ${out.document.id}.`, false);
      await refreshAll();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('rotate-vault-key-btn').addEventListener('click', async () => {
    try {
      const out = await api('POST', '/api/v1/vault/rotate-key', {});
      showBanner(`Rotated vault KEK to ${out.activeKeyId} (${out.rewrappedCount} doc(s) re-wrapped).`, false);
      await refreshAll();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('create-portal-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const target = document.getElementById('portal-agreement-id').value.trim();
      const payload = {
        pin: document.getElementById('portal-pin').value.trim(),
        ttlDays: Number(document.getElementById('portal-ttl').value || 30)
      };
      if (target.startsWith('dpa_')) payload.agreementId = target;
      else payload.customerSlug = target;
      const out = await api('POST', '/api/v1/portals', payload);
      showBanner(`Issued Customer Privacy Portal ${out.portal.id}.`, false);
      await refreshAll();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('create-webhook-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const eventsRaw = document.getElementById('wh-events').value.trim();
      const out = await api('POST', '/api/v1/webhooks', {
        name: document.getElementById('wh-name').value.trim(),
        url: document.getElementById('wh-url').value.trim(),
        events: eventsRaw ? eventsRaw.split(',').map((s) => s.trim()).filter(Boolean) : ['*']
      });
      showBanner(`Registered webhook ${out.webhook.id}.`, false);
      await refreshSecurity();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('verify-audit-btn').addEventListener('click', async () => {
    try {
      const out = await api('GET', '/api/v1/audit/verify');
      document.getElementById('audit-verify-box').textContent = JSON.stringify(out, null, 2);
      showBanner(`SHA-256 Audit Chain: ${out.valid ? 'VERIFIED' : 'TAMPERED'} (${out.total} entries).`, !out.valid);
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('rotate-jwks-btn').addEventListener('click', async () => {
    try {
      const out = await api('POST', '/api/v1/jwks/rotate', {});
      showBanner(`Rotated Ed25519 JWKS active kid to ${out.activeKid}.`, false);
      await refreshAll();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.querySelectorAll('[data-export]').forEach((btn) => {
    btn.addEventListener('click', () => {
      if (!apiKey) {
        showBanner('Connect an API key before exporting.', true);
        return;
      }
      const path = btn.getAttribute('data-export');
      window.open(`${path}?api_key=${encodeURIComponent(apiKey)}`, '_blank', 'noopener');
    });
  });

  if (apiKey) {
    refreshAll().then(connectSse).catch(() => {});
  }
})();
