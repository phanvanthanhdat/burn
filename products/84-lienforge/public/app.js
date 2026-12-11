'use strict';

(function () {
  const apiKeySelect = document.getElementById('apiKeySelect');
  const statusBanner = document.getElementById('statusBanner');
  const viewTitle = document.getElementById('viewTitle');
  const actorBadge = document.getElementById('actorBadge');
  const freezeBadge = document.getElementById('freezeBadge');
  const chainBadge = document.getElementById('chainBadge');

  let currentFreezeActive = false;

  const VIEW_TITLES = {
    overview: 'Command Overview',
    projects: 'Projects & Subcontracts',
    notices: 'Statutory NTO & Deadline Radar',
    billing: 'AIA G702 Pay Apps & Statutory Waivers',
    draws: 'Lender Draws & Mechanics Lien Claims',
    vault: '7-Year Sworn Statement & Waiver Vault',
    governance: 'Governance, Exports & Audit Chain',
  };

  function showStatus(msg) {
    statusBanner.textContent = msg;
    statusBanner.classList.remove('hidden');
  }

  function clearEl(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function tdText(text) {
    const td = document.createElement('td');
    td.textContent = String(text ?? '');
    return td;
  }

  function formatCents(val) {
    const n = BigInt(val || 0);
    const neg = n < 0n;
    const abs = neg ? -n : n;
    const dollars = abs / 100n;
    const cents = String(abs % 100n).padStart(2, '0');
    return `${neg ? '-' : ''}$${dollars.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',')}.${cents}`;
  }

  function makeBtn(label, cls, onClick) {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = cls;
    b.textContent = label;
    b.addEventListener('click', onClick);
    return b;
  }

  async function api(path, opts = {}) {
    const headers = {
      'X-API-Key': apiKeySelect.value,
      'Content-Type': 'application/json',
      ...(opts.headers || {}),
    };
    const res = await fetch(path, { ...opts, headers });
    const contentType = res.headers.get('content-type') || '';
    if (contentType.includes('application/json')) {
      const data = await res.json();
      if (!res.ok) throw new Error(data.message || data.error || `HTTP ${res.status}`);
      return data;
    }
    const text = await res.text();
    if (!res.ok) throw new Error(text || `HTTP ${res.status}`);
    return text;
  }

  function populateSelect(selectId, items, labelFn) {
    const sel = document.getElementById(selectId);
    if (!sel) return;
    const prev = sel.value;
    clearEl(sel);
    for (const item of items) {
      const opt = document.createElement('option');
      opt.value = item.id;
      opt.textContent = labelFn(item);
      sel.appendChild(opt);
    }
    if (prev && items.some((i) => i.id === prev)) sel.value = prev;
  }

  async function refreshAll() {
    try {
      const [overview, statutesRes, projectsRes, subsRes, noticesRes, payAppsRes, waiversRes, drawsRes, liensRes, vaultRes, auditRes] =
        await Promise.all([
          api('/api/overview'),
          api('/api/statutes'),
          api('/api/projects'),
          api('/api/subcontracts'),
          api('/api/notices'),
          api('/api/pay-apps'),
          api('/api/waivers'),
          api('/api/draws'),
          api('/api/liens'),
          api('/api/vault').catch(() => ({ documents: [] })),
          api('/api/audit'),
        ]);

      actorBadge.textContent = `${overview.actor.name} (${overview.actor.role} | Scope: ${overview.actor.stateScope})`;
      currentFreezeActive = Boolean(overview.kpis.auditFreezeActive);
      freezeBadge.textContent = currentFreezeActive ? 'Audit Freeze: ACTIVE' : 'Audit Freeze: OFF';
      freezeBadge.className = `badge ${currentFreezeActive ? 'badge-danger' : 'badge-ok'}`;
      chainBadge.textContent = overview.auditChainValid ? 'Audit Chain: Verified' : 'Audit Chain: TAMPERED';
      chainBadge.className = `badge ${overview.auditChainValid ? 'badge-ok' : 'badge-danger'}`;

      // KPIs
      const kpiGrid = document.getElementById('kpiGrid');
      clearEl(kpiGrid);
      const cards = [
        ['Active Projects', overview.kpis.projectsCount],
        ['Subcontracts / Tiers', overview.kpis.subcontractsCount],
        ['Total Contract Volume', formatCents(overview.kpis.totalContractCents)],
        ['Retainage Held', formatCents(overview.kpis.totalRetainageHeldCents)],
        ['Approved Waivers', overview.kpis.approvedWaiversCount],
        ['Certified Draws', overview.kpis.certifiedDrawsCount],
        ['Active Lien Claims', overview.kpis.activeLienClaimsCount],
        ['Lien Exposure', formatCents(overview.kpis.activeLienExposureCents)],
      ];
      for (const [label, value] of cards) {
        const card = document.createElement('div');
        card.className = 'kpi-card';
        const lEl = document.createElement('div');
        lEl.className = 'kpi-label';
        lEl.textContent = label;
        const vEl = document.createElement('div');
        vEl.className = 'kpi-value';
        vEl.textContent = String(value);
        card.appendChild(lEl);
        card.appendChild(vEl);
        kpiGrid.appendChild(card);
      }

      // Statutes
      const stBody = document.getElementById('statutesBody');
      clearEl(stBody);
      for (const st of statutesRes.statutes || []) {
        const tr = document.createElement('tr');
        tr.appendChild(tdText(`${st.stateCode} (${st.name})`));
        tr.appendChild(tdText(st.citation));
        tr.appendChild(tdText(st.ntoDaysFromFirstFurnishing ? `${st.ntoDaysFromFirstFurnishing}d` : 'None'));
        tr.appendChild(tdText(`${st.lienFilingDaysFromCompletion}d`));
        tr.appendChild(tdText(st.mandatoryStatutoryForms ? 'Mandatory' : 'Custom OK'));
        tr.appendChild(tdText(`${st.maxRetainageBps} bps`));
        const guard = st.notarizationRequired
          ? 'Notarization Mandatory'
          : st.swornStatementRequired
            ? 'Sworn Stmt (§5)'
            : st.estimateToleranceBps
              ? '120% Estimate Rule'
              : 'No-Lien Void';
        tr.appendChild(tdText(guard));
        stBody.appendChild(tr);
      }

      // Projects & selects
      const projects = projectsRes.projects || [];
      populateSelect('subProjectId', projects, (p) => `${p.projectCode} (${p.stateCode})`);
      populateSelect('drawProjectId', projects, (p) => `${p.projectCode} (${p.stateCode})`);
      populateSelect('lienProjectId', projects, (p) => `${p.projectCode} (${p.stateCode})`);
      populateSelect('vaultProjectId', projects, (p) => `${p.projectCode} (${p.stateCode})`);

      const prjBody = document.getElementById('projectsBody');
      clearEl(prjBody);
      for (const p of projects) {
        const tr = document.createElement('tr');
        tr.appendChild(tdText(p.projectCode));
        tr.appendChild(tdText(p.name));
        tr.appendChild(tdText(p.stateCode));
        tr.appendChild(tdText(p.ownerName));
        tr.appendChild(tdText(p.lenderName));
        tr.appendChild(tdText(formatCents(p.contractSumCents)));
        tr.appendChild(tdText(`${p.defaultRetainageBps} bps`));
        prjBody.appendChild(tr);
      }

      // Subcontracts
      const subs = subsRes.subcontracts || [];
      populateSelect('ntoSubId', subs, (s) => `${s.subcontractCode} — ${s.vendorName} (${s.stateCode})`);
      populateSelect('paSubId', subs, (s) => `${s.subcontractCode} — ${s.vendorName} (${s.role})`);
      populateSelect('inviteSubId', subs, (s) => `${s.subcontractCode} — ${s.vendorName}`);

      const subBody = document.getElementById('subcontractsBody');
      clearEl(subBody);
      for (const s of subs) {
        const tr = document.createElement('tr');
        tr.appendChild(tdText(s.id));
        tr.appendChild(tdText(s.subcontractCode));
        tr.appendChild(tdText(s.vendorName));
        tr.appendChild(tdText(s.role));
        tr.appendChild(tdText(s.parentSubcontractId || '-'));
        tr.appendChild(tdText(s.stateCode));
        tr.appendChild(tdText(formatCents(s.contractSumCents)));
        tr.appendChild(tdText(`${s.retainageBps} bps`));
        subBody.appendChild(tr);
      }

      // Notices
      const ntoBody = document.getElementById('noticesBody');
      clearEl(ntoBody);
      for (const n of noticesRes.notices || []) {
        const tr = document.createElement('tr');
        tr.appendChild(tdText(n.id));
        tr.appendChild(tdText(n.vendorName));
        tr.appendChild(tdText(n.stateCode));
        tr.appendChild(tdText(n.trackingNumber));
        tr.appendChild(tdText(n.servedDate));
        tr.appendChild(tdText(n.timely ? 'TIMELY' : 'LATE'));
        tr.appendChild(tdText(n.status));
        const act = document.createElement('td');
        if (n.status !== 'CERTIFIED') {
          act.appendChild(
            makeBtn('Certify LFNW1', 'btn', async () => {
              try {
                await api(`/api/notices/${n.id}/certify`, { method: 'POST', body: '{}' });
                showStatus(`Certified Preliminary Notice ${n.id}`);
                await refreshAll();
              } catch (err) {
                showStatus(`Certify failed: ${err.message}`);
              }
            })
          );
        } else {
          act.textContent = n.certificate?.kid || 'Certified';
        }
        tr.appendChild(act);
        ntoBody.appendChild(tr);
      }

      // Pay Apps
      const payApps = payAppsRes.payApps || [];
      populateSelect('wvPayAppId', payApps, (pa) => `${pa.id} — ${pa.vendorName} (Draw #${pa.drawNumber})`);

      const paBody = document.getElementById('payAppsBody');
      clearEl(paBody);
      for (const pa of payApps) {
        const tr = document.createElement('tr');
        tr.appendChild(tdText(pa.id));
        tr.appendChild(tdText(pa.vendorName));
        tr.appendChild(tdText(`#${pa.drawNumber}`));
        tr.appendChild(tdText(formatCents(pa.workCompletedThisPeriodCents)));
        tr.appendChild(tdText(formatCents(pa.retainageThisPeriodCents)));
        tr.appendChild(tdText(formatCents(pa.currentPaymentDueCents)));
        tr.appendChild(tdText(pa.paymentCleared ? pa.paymentClearanceRef : 'NO'));
        const act = document.createElement('td');
        if (!pa.paymentCleared) {
          act.appendChild(
            makeBtn('Mark Cleared', 'btn btn-secondary', async () => {
              try {
                await api(`/api/pay-apps/${pa.id}/clear-payment`, {
                  method: 'POST',
                  body: JSON.stringify({ paymentClearanceRef: `ACH-${Date.now()}` }),
                });
                showStatus(`Payment cleared on ${pa.id}`);
                await refreshAll();
              } catch (err) {
                showStatus(`Clear failed: ${err.message}`);
              }
            })
          );
        } else {
          act.textContent = 'CLEARED';
        }
        tr.appendChild(act);
        paBody.appendChild(tr);
      }

      // Waivers
      const wvBody = document.getElementById('waiversBody');
      clearEl(wvBody);
      for (const w of waiversRes.waivers || []) {
        const tr = document.createElement('tr');
        tr.appendChild(tdText(w.id));
        tr.appendChild(tdText(w.vendorName));
        tr.appendChild(tdText(`#${w.drawNumber}`));
        tr.appendChild(tdText(w.waiverType));
        tr.appendChild(tdText(w.formCode));
        tr.appendChild(tdText(formatCents(w.waiverAmountCents)));
        tr.appendChild(tdText(w.status));
        const act = document.createElement('td');
        if (w.status !== 'APPROVED') {
          act.appendChild(
            makeBtn('Approve LFWV1', 'btn', async () => {
              try {
                await api(`/api/waivers/${w.id}/approve`, { method: 'POST', body: '{}' });
                showStatus(`Approved statutory waiver ${w.id}`);
                await refreshAll();
              } catch (err) {
                showStatus(`Approve failed: ${err.message}`);
              }
            })
          );
        } else {
          act.textContent = w.certificate?.kid || 'Approved';
        }
        tr.appendChild(act);
        wvBody.appendChild(tr);
      }

      // Draws
      const drBody = document.getElementById('drawsBody');
      clearEl(drBody);
      for (const d of drawsRes.draws || []) {
        const tr = document.createElement('tr');
        tr.appendChild(tdText(d.id));
        tr.appendChild(tdText(d.projectCode));
        tr.appendChild(tdText(`#${d.drawNumber}`));
        tr.appendChild(tdText(formatCents(d.totals?.grossBilledCents)));
        tr.appendChild(tdText(formatCents(d.totals?.retainageWithheldCents)));
        tr.appendChild(tdText(formatCents(d.totals?.netDisbursementCents)));
        tr.appendChild(tdText(d.readinessDecision));
        tr.appendChild(tdText(d.status));
        const act = document.createElement('td');
        if (d.status !== 'CERTIFIED_LOCKED') {
          act.appendChild(
            makeBtn('Certify LFDR1', 'btn', async () => {
              try {
                await api(`/api/draws/${d.id}/certify`, { method: 'POST', body: '{}' });
                showStatus(`Certified & locked Lender Draw ${d.id}`);
                await refreshAll();
              } catch (err) {
                showStatus(`Certify draw blocked: ${err.message}`);
              }
            })
          );
        } else {
          act.appendChild(
            makeBtn('Dossier TXT', 'btn btn-secondary', async () => {
              try {
                const txt = await api(`/api/exports/draw-dossier/${d.id}`);
                const box = document.getElementById('gateResult');
                box.textContent = txt;
                box.classList.remove('hidden');
              } catch (err) {
                showStatus(`Dossier failed: ${err.message}`);
              }
            })
          );
        }
        tr.appendChild(act);
        drBody.appendChild(tr);
      }

      // Lien Claims
      const lnBody = document.getElementById('liensBody');
      clearEl(lnBody);
      for (const lc of liensRes.lienClaims || []) {
        const tr = document.createElement('tr');
        tr.appendChild(tdText(lc.id));
        tr.appendChild(tdText(lc.projectCode));
        tr.appendChild(tdText(lc.claimantName));
        tr.appendChild(tdText(lc.instrumentNumber));
        tr.appendChild(tdText(formatCents(lc.claimAmountCents)));
        tr.appendChild(tdText(lc.status));
        const act = document.createElement('td');
        if (lc.status === 'ACTIVE_RECORDED') {
          act.appendChild(
            makeBtn('Bond Off', 'btn btn-secondary', async () => {
              try {
                await api(`/api/liens/${lc.id}/resolve`, {
                  method: 'POST',
                  body: JSON.stringify({ resolutionMethod: 'SURETY_BOND_OFF', resolutionRef: `BOND-${Date.now()}` }),
                });
                showStatus(`Bonded off lien claim ${lc.id}`);
                await refreshAll();
              } catch (err) {
                showStatus(`Resolve failed: ${err.message}`);
              }
            })
          );
        } else {
          act.textContent = lc.resolutionRef || lc.status;
        }
        tr.appendChild(act);
        lnBody.appendChild(tr);
      }

      // Vault
      const vBody = document.getElementById('vaultBody');
      clearEl(vBody);
      for (const doc of vaultRes.documents || []) {
        const tr = document.createElement('tr');
        tr.appendChild(tdText(doc.id));
        tr.appendChild(tdText(doc.title));
        tr.appendChild(tdText(doc.docType));
        tr.appendChild(tdText(doc.stateCode));
        tr.appendChild(tdText(doc.legalHold ? 'LOCKED (7yr)' : 'OFF'));
        tr.appendChild(tdText(doc.shredded ? 'SHREDDED' : 'ACTIVE'));
        const act = document.createElement('td');
        act.appendChild(
          makeBtn('Decrypt', 'btn btn-secondary', async () => {
            try {
              const res = await api(`/api/vault/${doc.id}/decrypt`, { method: 'POST', body: '{}' });
              const box = document.getElementById('vaultDecryptBox');
              box.textContent = JSON.stringify(res, null, 2);
              box.classList.remove('hidden');
            } catch (err) {
              showStatus(`Decrypt failed: ${err.message}`);
            }
          })
        );
        tr.appendChild(act);
        vBody.appendChild(tr);
      }

      // Audit
      const aBody = document.getElementById('auditBody');
      clearEl(aBody);
      for (const entry of (auditRes.entries || []).slice(0, 30)) {
        const tr = document.createElement('tr');
        tr.appendChild(tdText(entry.seq));
        tr.appendChild(tdText(entry.timestamp));
        tr.appendChild(tdText(entry.action));
        tr.appendChild(tdText(entry.actor));
        tr.appendChild(tdText(entry.stateCode || '-'));
        tr.appendChild(tdText(entry.targetId || '-'));
        aBody.appendChild(tr);
      }
    } catch (err) {
      showStatus(`Error refreshing studio: ${err.message}`);
    }
  }

  // Navigation
  document.querySelectorAll('.nav-btn[data-view]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = btn.getAttribute('data-view');
      document.querySelectorAll('.nav-btn[data-view]').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      document.querySelectorAll('.view').forEach((v) => v.classList.remove('active'));
      const section = document.getElementById(`view-${target}`);
      if (section) section.classList.add('active');
      viewTitle.textContent = VIEW_TITLES[target] || 'LienForge';
    });
  });

  document.getElementById('refreshAllBtn').addEventListener('click', refreshAll);
  apiKeySelect.addEventListener('change', refreshAll);

  // Forms
  document.getElementById('createProjectForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('/api/projects', {
        method: 'POST',
        body: JSON.stringify({
          projectCode: document.getElementById('prjCode').value.trim(),
          name: document.getElementById('prjName').value.trim(),
          stateCode: document.getElementById('prjState').value,
          ownerName: document.getElementById('prjOwner').value.trim(),
          lenderName: document.getElementById('prjLender').value.trim(),
          contractSumCents: Number(document.getElementById('prjSumCents').value),
          defaultRetainageBps: Number(document.getElementById('prjRetainageBps').value),
        }),
      });
      showStatus('Project created');
      await refreshAll();
    } catch (err) {
      showStatus(`Create project failed: ${err.message}`);
    }
  });

  document.getElementById('createSubForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('/api/subcontracts', {
        method: 'POST',
        body: JSON.stringify({
          projectId: document.getElementById('subProjectId').value,
          subcontractCode: document.getElementById('subCode').value.trim(),
          vendorName: document.getElementById('subVendor').value.trim(),
          role: document.getElementById('subRole').value,
          parentSubcontractId: document.getElementById('subParentId').value.trim() || null,
          contractSumCents: Number(document.getElementById('subSumCents').value),
          retainageBps: Number(document.getElementById('subRetainageBps').value),
          firstFurnishingDate: document.getElementById('subStartDate').value,
        }),
      });
      showStatus('Subcontract registered');
      await refreshAll();
    } catch (err) {
      showStatus(`Register subcontract blocked: ${err.message}`);
    }
  });

  document.getElementById('issueNoticeForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('/api/notices', {
        method: 'POST',
        body: JSON.stringify({
          subcontractId: document.getElementById('ntoSubId').value,
          deliveryMethod: document.getElementById('ntoMethod').value,
          trackingNumber: document.getElementById('ntoTracking').value.trim(),
          servedDate: document.getElementById('ntoServedDate').value,
        }),
      });
      showStatus('Preliminary notice recorded');
      await refreshAll();
    } catch (err) {
      showStatus(`Notice error: ${err.message}`);
    }
  });

  document.getElementById('deadlineForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const res = await api('/api/statutes/deadlines', {
        method: 'POST',
        body: JSON.stringify({
          stateCode: document.getElementById('dlState').value,
          role: document.getElementById('dlRole').value,
          firstFurnishingDate: document.getElementById('dlFirstDate').value,
          lastFurnishingDate: document.getElementById('dlLastDate').value,
        }),
      });
      const box = document.getElementById('deadlineResult');
      box.textContent = JSON.stringify(res, null, 2);
      box.classList.remove('hidden');
    } catch (err) {
      showStatus(`Deadline calculation failed: ${err.message}`);
    }
  });

  document.getElementById('payAppForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('/api/pay-apps', {
        method: 'POST',
        body: JSON.stringify({
          subcontractId: document.getElementById('paSubId').value,
          drawNumber: Number(document.getElementById('paDrawNum').value),
          workCompletedThisPeriodCents: Number(document.getElementById('paThisPeriod').value),
          storedMaterialsCents: Number(document.getElementById('paStored').value || 0),
          swornStatementRef: document.getElementById('paSwornRef').value.trim() || undefined,
        }),
      });
      showStatus('AIA G702 Pay Application submitted');
      await refreshAll();
    } catch (err) {
      showStatus(`Pay application rejected: ${err.message}`);
    }
  });

  document.getElementById('waiverForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('/api/waivers', {
        method: 'POST',
        body: JSON.stringify({
          payAppId: document.getElementById('wvPayAppId').value,
          waiverType: document.getElementById('wvType').value,
          signerName: document.getElementById('wvSigner').value.trim(),
          notaryCommissionId: document.getElementById('wvNotary').value.trim() || undefined,
          notarizedAt: document.getElementById('wvNotary').value.trim() ? new Date().toISOString() : undefined,
        }),
      });
      showStatus('Statutory mechanics lien waiver submitted');
      await refreshAll();
    } catch (err) {
      showStatus(`Waiver blocked: ${err.message}`);
    }
  });

  document.getElementById('prepareDrawForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const dr = await api('/api/draws/prepare', {
        method: 'POST',
        body: JSON.stringify({
          projectId: document.getElementById('drawProjectId').value,
          drawNumber: Number(document.getElementById('drawNumInput').value),
        }),
      });
      showStatus(`Prepared Draw ${dr.id} (Gate: ${dr.readinessDecision})`);
      await refreshAll();
    } catch (err) {
      showStatus(`Prepare draw failed: ${err.message}`);
    }
  });

  document.getElementById('checkGateBtn').addEventListener('click', async () => {
    try {
      const pid = document.getElementById('drawProjectId').value;
      const dn = document.getElementById('drawNumInput').value;
      const gate = await api(`/api/gate/draw?projectId=${encodeURIComponent(pid)}&drawNumber=${encodeURIComponent(dn)}`);
      const box = document.getElementById('gateResult');
      box.textContent = JSON.stringify(gate, null, 2);
      box.classList.remove('hidden');
    } catch (err) {
      showStatus(`Gate check failed: ${err.message}`);
    }
  });

  document.getElementById('lienForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('/api/liens', {
        method: 'POST',
        body: JSON.stringify({
          projectId: document.getElementById('lienProjectId').value,
          claimantName: document.getElementById('lienClaimant').value.trim(),
          instrumentNumber: document.getElementById('lienInstrument').value.trim(),
          claimAmountCents: Number(document.getElementById('lienAmount').value),
        }),
      });
      showStatus('Mechanics lien claim recorded');
      await refreshAll();
    } catch (err) {
      showStatus(`Record lien failed: ${err.message}`);
    }
  });

  document.getElementById('vaultForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('/api/vault', {
        method: 'POST',
        body: JSON.stringify({
          projectId: document.getElementById('vaultProjectId').value,
          title: document.getElementById('vaultTitle').value.trim(),
          docType: document.getElementById('vaultDocType').value,
          content: document.getElementById('vaultContent').value,
          legalHold: true,
        }),
      });
      showStatus('Encrypted document stored in 7-year vault');
      await refreshAll();
    } catch (err) {
      showStatus(`Vault store failed: ${err.message}`);
    }
  });

  document.getElementById('rotateKekBtn').addEventListener('click', async () => {
    try {
      const res = await api('/api/vault/rotate-kek', { method: 'POST', body: '{}' });
      showStatus(`Vault KEK rotated to ${res.activeKekId}`);
      await refreshAll();
    } catch (err) {
      showStatus(`KEK rotate failed: ${err.message}`);
    }
  });

  document.getElementById('runRadarBtn').addEventListener('click', async () => {
    try {
      const sweep = await api('/api/radar/run', { method: 'POST', body: JSON.stringify({ force: true }) });
      const box = document.getElementById('radarResult');
      box.textContent = JSON.stringify(sweep, null, 2);
      box.classList.remove('hidden');
      showStatus(`Radar sweep completed: Score ${sweep.postureScore}/100`);
      await refreshAll();
    } catch (err) {
      showStatus(`Radar failed: ${err.message}`);
    }
  });

  document.getElementById('toggleFreezeBtn').addEventListener('click', async () => {
    try {
      await api('/api/governance/freeze', {
        method: 'POST',
        body: JSON.stringify({ active: !currentFreezeActive, reason: 'Studio operator toggle' }),
      });
      showStatus(`Audit freeze ${!currentFreezeActive ? 'ENABLED' : 'LIFTED'}`);
      await refreshAll();
    } catch (err) {
      showStatus(`Toggle freeze failed: ${err.message}`);
    }
  });

  document.getElementById('rotateJwksBtn').addEventListener('click', async () => {
    try {
      await api('/api/security/keys/rotate', { method: 'POST', body: '{}' });
      showStatus('Ed25519 JWKS signing key rotated');
      await refreshAll();
    } catch (err) {
      showStatus(`Rotate JWKS failed: ${err.message}`);
    }
  });

  document.getElementById('inviteForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const inv = await api('/api/portal/invites', {
        method: 'POST',
        body: JSON.stringify({
          subcontractId: document.getElementById('inviteSubId').value,
          pin: document.getElementById('invitePin').value.trim() || undefined,
        }),
      });
      const box = document.getElementById('inviteOut');
      box.textContent = JSON.stringify(inv, null, 2);
      box.classList.remove('hidden');
      showStatus(`Portal invite ${inv.id} created`);
    } catch (err) {
      showStatus(`Invite failed: ${err.message}`);
    }
  });

  document.getElementById('webhookForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const wh = await api('/api/webhooks', {
        method: 'POST',
        body: JSON.stringify({
          name: document.getElementById('whName').value.trim(),
          url: document.getElementById('whUrl').value.trim(),
          events: ['*'],
        }),
      });
      showStatus(`Webhook ${wh.id} registered`);
    } catch (err) {
      showStatus(`Webhook failed: ${err.message}`);
    }
  });

  document.querySelectorAll('[data-export]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      try {
        const ep = btn.getAttribute('data-export');
        const content = await api(ep);
        const box = document.getElementById('radarResult');
        box.textContent = String(content).slice(0, 2000);
        box.classList.remove('hidden');
        showStatus(`Exported ${ep} (${String(content).length} chars)`);
      } catch (err) {
        showStatus(`Export failed: ${err.message}`);
      }
    });
  });

  refreshAll();
})();
