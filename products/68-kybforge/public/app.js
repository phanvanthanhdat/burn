'use strict';

(function () {
  const state = {
    apiKey: 'kb_adm_demo_2026',
  };

  function el(tag, attrs, text) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (k === 'className') node.className = v;
        else if (k === 'type') node.type = v;
        else node.setAttribute(k, v);
      }
    }
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function setStatus(msg) {
    const bar = document.getElementById('statusBar');
    if (bar) bar.textContent = `[${new Date().toLocaleTimeString()}] ${msg}`;
  }

  async function api(method, path, body) {
    const headers = { 'X-API-Key': state.apiKey };
    const opts = { method, headers };
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(path, opts);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || data.code || `HTTP ${res.status}`);
    }
    return data;
  }

  function pillClass(level) {
    const u = String(level || '').toUpperCase();
    if (u === 'APPROVED' || u === 'LOW' || u === 'ALLOW' || u === 'VERIFIED') return 'pill pill-ok';
    if (u === 'MEDIUM' || u === 'IN_REVIEW' || u === 'PENDING_APPROVAL') return 'pill pill-info';
    if (u === 'HIGH' || u === 'EDD_REQUIRED') return 'pill pill-warn';
    return 'pill pill-danger';
  }

  async function loadOverview() {
    const ov = await api('GET', '/api/overview');
    const grid = document.getElementById('kpiGrid');
    const items = [
      ['Total Applications', ov.totals.applications],
      ['Approved (KYBA1)', ov.totals.approved],
      ['EDD Required', ov.totals.eddRequired],
      ['Overdue Reviews', ov.radarSummary.overdueCount],
      ['Active Waivers', ov.totals.activeWaivers],
      ['Audit Chain', ov.auditIntegrity.valid ? `VALID (${ov.auditIntegrity.total})` : 'BROKEN'],
    ];
    const cards = items.map(([label, val]) => {
      const c = el('div', { className: 'card' });
      c.appendChild(el('div', { className: 'kpi-label' }, label));
      c.appendChild(el('div', { className: 'kpi-value' }, val));
      return c;
    });
    grid.replaceChildren(...cards);
    document.getElementById('gateOutput').textContent = JSON.stringify(ov.workspaceGate, null, 2);
  }

  async function loadApplications() {
    const { applications } = await api('GET', '/api/applications');
    const tbody = document.getElementById('applicationsTbody');
    const rows = applications.map((app) => {
      const risk = app.lastAssessment && app.lastAssessment.risk ? app.lastAssessment.risk : { score: '-', riskTier: 'UNKNOWN' };
      const tr = el('tr');
      tr.appendChild(el('td', { className: 'mono' }, app.id));
      tr.appendChild(el('td', null, app.legalName));
      tr.appendChild(el('td', null, `${app.incorporationCountry} • ${app.taxIdType}: ${app.taxId}`));

      const riskTd = el('td');
      riskTd.appendChild(el('span', { className: pillClass(risk.riskTier) }, `${risk.riskTier} (${risk.score})`));
      tr.appendChild(riskTd);

      const stTd = el('td');
      stTd.appendChild(el('span', { className: pillClass(app.status) }, app.status));
      tr.appendChild(stTd);

      tr.appendChild(el('td', { className: 'mono' }, app.periodicReviewDueAt ? app.periodicReviewDueAt.slice(0, 10) : '-'));

      const actTd = el('td', { className: 'row-actions' });
      const assessBtn = el('button', { className: 'btn btn-secondary btn-sm', type: 'button' }, 'Assess');
      assessBtn.addEventListener('click', async () => {
        try {
          await api('POST', `/api/applications/${encodeURIComponent(app.id)}/assess`, {});
          setStatus(`Assessed ${app.id}`);
          await refreshAll();
        } catch (err) {
          setStatus(`Error: ${err.message}`);
        }
      });

      const approveBtn = el('button', { className: 'btn btn-sm', type: 'button' }, 'Approve');
      approveBtn.addEventListener('click', async () => {
        try {
          const out = await api('POST', `/api/applications/${encodeURIComponent(app.id)}/approve`, {
            notes: 'Approved via KYBForge Command Studio',
          });
          setStatus(`Approved ${app.id} — Cert ${out.certificate.certId}`);
          await refreshAll();
        } catch (err) {
          setStatus(`Approve blocked: ${err.message}`);
        }
      });

      const rejectBtn = el('button', { className: 'btn btn-danger btn-sm', type: 'button' }, 'Reject');
      rejectBtn.addEventListener('click', async () => {
        try {
          const out = await api('POST', `/api/applications/${encodeURIComponent(app.id)}/reject`, {
            reason: 'Adverse BSA/AML compliance determination',
            sarFlagged: risk.riskTier === 'PROHIBITED',
          });
          setStatus(`Rejected ${app.id} — Cert ${out.certificate.certId}`);
          await refreshAll();
        } catch (err) {
          setStatus(`Reject failed: ${err.message}`);
        }
      });

      actTd.appendChild(assessBtn);
      actTd.appendChild(approveBtn);
      actTd.appendChild(rejectBtn);
      tr.appendChild(actTd);
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  async function loadRadarAndWaivers() {
    const radar = await api('GET', '/api/radar');
    document.getElementById('radarOutput').textContent = JSON.stringify(radar, null, 2);

    const { waivers } = await api('GET', '/api/waivers');
    const tbody = document.getElementById('waiversTbody');
    const rows = waivers.map((w) => {
      const tr = el('tr');
      tr.appendChild(el('td', { className: 'mono' }, w.id));
      tr.appendChild(el('td', null, w.legalName));
      tr.appendChild(el('td', null, `$${(w.monthlyVolumeCapCents / 100).toLocaleString('en-US')}`));
      const stTd = el('td');
      stTd.appendChild(el('span', { className: pillClass(w.status) }, w.status));
      tr.appendChild(stTd);
      tr.appendChild(el('td', null, `${w.requestedBy} / ${w.approvedBy || 'Pending'}`));

      const actTd = el('td');
      if (w.status === 'PENDING_APPROVAL') {
        const btn = el('button', { className: 'btn btn-sm', type: 'button' }, 'Approve (SoD)');
        btn.addEventListener('click', async () => {
          try {
            const res = await api('POST', `/api/waivers/${encodeURIComponent(w.id)}/approve`, {
              notes: 'Approved via studio',
            });
            setStatus(`Waiver ${w.id} approved (${res.certificate.certId})`);
            await refreshAll();
          } catch (err) {
            setStatus(`Waiver approve error: ${err.message}`);
          }
        });
        actTd.appendChild(btn);
      } else {
        actTd.textContent = w.certificateId || '-';
      }
      tr.appendChild(actTd);
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  async function loadVault() {
    const { artifacts } = await api('GET', '/api/vault/artifacts');
    const tbody = document.getElementById('vaultTbody');
    const rows = artifacts.map((a) => {
      const tr = el('tr');
      tr.appendChild(el('td', { className: 'mono' }, a.id));
      tr.appendChild(el('td', null, a.title));
      tr.appendChild(el('td', { className: 'mono' }, a.kekId));
      tr.appendChild(el('td', null, a.legalHold ? 'LOCKED' : 'None'));
      tr.appendChild(el('td', null, a.shredded ? 'SHREDDED' : 'ENCRYPTED'));

      const actTd = el('td', { className: 'row-actions' });
      const decBtn = el('button', { className: 'btn btn-secondary btn-sm', type: 'button' }, 'Decrypt');
      decBtn.addEventListener('click', async () => {
        try {
          const out = await api('POST', `/api/vault/artifacts/${encodeURIComponent(a.id)}/decrypt`, {
            reason: 'Routine BSA compliance examiner inspection',
          });
          setStatus(`Decrypted ${a.id}: ${out.artifact.content.slice(0, 80)}`);
        } catch (err) {
          setStatus(`Decrypt error: ${err.message}`);
        }
      });

      const holdBtn = el('button', { className: 'btn btn-secondary btn-sm', type: 'button' }, a.legalHold ? 'Release Hold' : 'Legal Hold');
      holdBtn.addEventListener('click', async () => {
        try {
          await api('POST', `/api/vault/artifacts/${encodeURIComponent(a.id)}/legal-hold`, {
            enabled: !a.legalHold,
            reason: 'BSA 5-Year Preservation Toggle',
          });
          setStatus(`Updated legal hold on ${a.id}`);
          await loadVault();
        } catch (err) {
          setStatus(`Legal hold error: ${err.message}`);
        }
      });

      const shredBtn = el('button', { className: 'btn btn-danger btn-sm', type: 'button' }, 'Shred');
      shredBtn.addEventListener('click', async () => {
        try {
          await api('POST', `/api/vault/artifacts/${encodeURIComponent(a.id)}/shred`, {
            reason: 'GDPR retention expiry purge',
          });
          setStatus(`Crypto-shredded ${a.id}`);
          await loadVault();
        } catch (err) {
          setStatus(`Shred blocked: ${err.message}`);
        }
      });

      actTd.appendChild(decBtn);
      actTd.appendChild(holdBtn);
      actTd.appendChild(shredBtn);
      tr.appendChild(actTd);
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  async function loadAudit() {
    const { entries } = await api('GET', '/api/audit');
    const tbody = document.getElementById('auditTbody');
    const rows = entries.slice(0, 35).map((e) => {
      const tr = el('tr');
      tr.appendChild(el('td', null, e.seq));
      tr.appendChild(el('td', { className: 'mono' }, e.timestamp.slice(0, 19)));
      tr.appendChild(el('td', null, e.actor));
      tr.appendChild(el('td', { className: 'mono' }, e.action));
      tr.appendChild(el('td', { className: 'mono' }, `${e.resourceType}:${e.resourceId}`));
      tr.appendChild(el('td', { className: 'mono' }, `${e.entryHash.slice(0, 16)}...`));
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  async function refreshAll() {
    try {
      await Promise.all([loadOverview(), loadApplications(), loadRadarAndWaivers(), loadVault(), loadAudit()]);
      setStatus('Synchronized live KYBForge workspace.');
    } catch (err) {
      setStatus(`Sync error: ${err.message}`);
    }
  }

  function wireNavigation() {
    const buttons = document.querySelectorAll('.nav-btn');
    buttons.forEach((btn) => {
      btn.addEventListener('click', () => {
        const viewName = btn.getAttribute('data-view');
        buttons.forEach((b) => b.classList.remove('active'));
        btn.classList.add('active');
        document.querySelectorAll('.view').forEach((v) => v.classList.remove('active'));
        const target = document.getElementById(`view-${viewName}`);
        if (target) target.classList.add('active');
      });
    });
  }

  function wireActions() {
    const keySelect = document.getElementById('apiKeySelect');
    keySelect.addEventListener('change', () => {
      state.apiKey = keySelect.value;
      refreshAll();
    });

    document.getElementById('refreshBtn').addEventListener('click', refreshAll);

    document.getElementById('evalGateBtn').addEventListener('click', async () => {
      try {
        const appId = document.getElementById('gateAppId').value.trim();
        const res = await api('POST', '/api/gate/evaluate', appId ? { applicationId: appId } : {});
        document.getElementById('gateOutput').textContent = JSON.stringify(res, null, 2);
        setStatus(`Gate decision: ${res.decision}`);
      } catch (err) {
        setStatus(`Gate error: ${err.message}`);
      }
    });

    document.getElementById('issuePostureBtn').addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/posture/certificate', {});
        document.getElementById('gateOutput').textContent = JSON.stringify(res.certificate, null, 2);
        setStatus(`Issued KYPS1 certificate ${res.certificate.certId}`);
      } catch (err) {
        setStatus(`Posture cert error: ${err.message}`);
      }
    });

    document.getElementById('exportAppsCsvBtn').addEventListener('click', () => {
      window.open(`/api/exports/applications.csv?apiKey=${encodeURIComponent(state.apiKey)}`, '_blank', 'noopener');
    });

    document.getElementById('exportRegPackBtn').addEventListener('click', () => {
      window.open(`/api/exports/regulatory-pack.html?apiKey=${encodeURIComponent(state.apiKey)}`, '_blank', 'noopener');
    });

    document.getElementById('exportRadarCsvBtn').addEventListener('click', () => {
      window.open(`/api/exports/radar.csv?apiKey=${encodeURIComponent(state.apiKey)}`, '_blank', 'noopener');
    });

    document.getElementById('exportAuditCsvBtn').addEventListener('click', () => {
      window.open(`/api/exports/audit.csv?apiKey=${encodeURIComponent(state.apiKey)}`, '_blank', 'noopener');
    });

    document.getElementById('createAppForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const res = await api('POST', '/api/applications', {
          legalName: document.getElementById('appLegalName').value,
          incorporationCountry: document.getElementById('appCountry').value,
          taxIdType: document.getElementById('appTaxType').value,
          taxId: document.getElementById('appTaxId').value,
          mcc: document.getElementById('appMcc').value,
          expectedMonthlyVolumeCents: Math.round(Number(document.getElementById('appVol').value || 0) * 100),
        });
        setStatus(`Created ${res.application.id} (Tier: ${res.assessment.risk.riskTier})`);
        ev.target.reset();
        await refreshAll();
      } catch (err) {
        setStatus(`Create error: ${err.message}`);
      }
    });

    document.getElementById('registryValidateForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const res = await api('POST', '/api/registry/validate', {
          type: document.getElementById('regType').value,
          value: document.getElementById('regValue').value,
        });
        document.getElementById('registryOutput').textContent = JSON.stringify(res.validation, null, 2);
        setStatus(`Validated ${res.validation.type}: ${res.validation.valid ? 'VALID' : 'INVALID'}`);
      } catch (err) {
        setStatus(`Validation error: ${err.message}`);
      }
    });

    document.getElementById('uboNodeForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const res = await api('POST', '/api/ubo/nodes', {
          name: document.getElementById('nodeName').value,
          nodeType: document.getElementById('nodeType').value,
          country: document.getElementById('nodeCountry').value,
          applicationId: document.getElementById('nodeAppId').value || null,
          isControlPerson: document.getElementById('nodeControl').value === 'true',
          idVerified: document.getElementById('nodeIdVerified').value === 'true',
        });
        document.getElementById('uboOutput').textContent = JSON.stringify(res.node, null, 2);
        setStatus(`Saved UBO node ${res.node.id}`);
      } catch (err) {
        setStatus(`UBO node error: ${err.message}`);
      }
    });

    document.getElementById('uboEdgeForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const res = await api('POST', '/api/ubo/edges', {
          ownerNodeId: document.getElementById('edgeOwner').value,
          ownedNodeId: document.getElementById('edgeOwned').value,
          ownershipBps: Number(document.getElementById('edgeBps').value),
        });
        document.getElementById('uboOutput').textContent = JSON.stringify(res.edge, null, 2);
        setStatus(`Recorded ownership edge ${res.edge.id}`);
      } catch (err) {
        setStatus(`UBO edge error: ${err.message}`);
      }
    });

    document.getElementById('evalUboBtn').addEventListener('click', async () => {
      try {
        const targetId = document.getElementById('uboTargetId').value.trim();
        const threshold = Number(document.getElementById('uboThreshold').value || 2500);
        const res = await api(
          'GET',
          `/api/ubo/evaluate/${encodeURIComponent(targetId)}?thresholdBps=${encodeURIComponent(threshold)}`
        );
        document.getElementById('uboOutput').textContent = JSON.stringify(res.evaluation, null, 2);
        setStatus(`UBO graph evaluated: ${res.evaluation.ubos.length} UBO(s) found.`);
      } catch (err) {
        setStatus(`UBO evaluate error: ${err.message}`);
      }
    });

    document.getElementById('runSweepBtn').addEventListener('click', async () => {
      try {
        const report = await api('POST', '/api/radar/sweep', {});
        document.getElementById('radarOutput').textContent = JSON.stringify(report, null, 2);
        setStatus(`Radar sweep complete (${report.summary.overdueCount} overdue).`);
      } catch (err) {
        setStatus(`Sweep error: ${err.message}`);
      }
    });

    document.getElementById('waiverForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const res = await api('POST', '/api/waivers', {
          applicationId: document.getElementById('waiverAppId').value,
          monthlyVolumeCapCents: Math.round(Number(document.getElementById('waiverCap').value || 0) * 100),
          ttlDays: Number(document.getElementById('waiverTtl').value || 30),
          justification: document.getElementById('waiverJust').value,
          compensatingControls: document.getElementById('waiverCtrl').value,
        });
        setStatus(`Waiver requested: ${res.waiver.id}`);
        await loadRadarAndWaivers();
      } catch (err) {
        setStatus(`Waiver error: ${err.message}`);
      }
    });

    document.getElementById('portalInviteForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const res = await api('POST', '/api/portal/invites', {
          applicationId: document.getElementById('invAppId').value,
          contactName: document.getElementById('invName').value,
          contactEmail: document.getElementById('invEmail').value,
        });
        document.getElementById('portalInviteOutput').textContent = JSON.stringify(
          {
            inviteId: res.invite.id,
            oneTimePin: res.oneTimePin,
            portalUrl: `${window.location.origin}/portal?invite=${encodeURIComponent(res.invite.id)}`,
          },
          null,
          2
        );
        setStatus(`Generated portal invite ${res.invite.id}`);
      } catch (err) {
        setStatus(`Invite error: ${err.message}`);
      }
    });

    document.getElementById('vaultStoreForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const res = await api('POST', '/api/vault/artifacts', {
          title: document.getElementById('vltTitle').value,
          category: document.getElementById('vltCategory').value,
          applicationId: document.getElementById('vltAppId').value || null,
          content: document.getElementById('vltContent').value,
        });
        setStatus(`Encrypted artifact ${res.artifact.id}`);
        ev.target.reset();
        await loadVault();
      } catch (err) {
        setStatus(`Vault store error: ${err.message}`);
      }
    });

    document.getElementById('rotateKekBtn').addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/vault/rotate-kek', {});
        setStatus(`Rotated Vault KEK -> ${res.activeKekId} (${res.rewrappedCount} rewrapped)`);
        await loadVault();
      } catch (err) {
        setStatus(`KEK rotate error: ${err.message}`);
      }
    });

    document.getElementById('webhookForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const res = await api('POST', '/api/webhooks', {
          name: document.getElementById('whName').value,
          url: document.getElementById('whUrl').value,
        });
        document.getElementById('opsOutput').textContent = JSON.stringify(res.webhook, null, 2);
        setStatus(`Registered webhook ${res.webhook.id}`);
      } catch (err) {
        setStatus(`Webhook error: ${err.message}`);
      }
    });

    document.getElementById('rotateJwksBtn').addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/keys/rotate', {});
        document.getElementById('opsOutput').textContent = JSON.stringify(res, null, 2);
        setStatus(`Rotated Ed25519 key -> ${res.activeKid}`);
      } catch (err) {
        setStatus(`Key rotate error: ${err.message}`);
      }
    });
  }

  document.addEventListener('DOMContentLoaded', () => {
    wireNavigation();
    wireActions();
    refreshAll();
  });
})();
