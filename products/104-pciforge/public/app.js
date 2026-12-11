'use strict';

(function initPciForgeStudio() {
  const stateCache = {
    apiKey: 'pci_adm_demo_001',
    cdes: [],
    freezeActive: false,
  };

  function el(tag, attrs = {}, text = null) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (k === 'className') node.className = v;
      else if (k.startsWith('data-')) node.setAttribute(k, v);
      else if (k === 'type') node.type = v;
      else if (k === 'value') node.value = v;
      else if (k === 'href') node.href = v;
      else if (k === 'target') node.target = v;
      else if (k === 'rel') node.rel = v;
      else node.setAttribute(k, v);
    }
    if (text !== null && text !== undefined) node.textContent = String(text);
    return node;
  }

  function showToast(msg, isError = false) {
    const toast = document.getElementById('statusToast');
    toast.textContent = msg;
    toast.className = isError ? 'toast error' : 'toast';
    setTimeout(() => {
      toast.classList.add('hidden');
    }, 5000);
  }

  async function apiFetch(url, options = {}) {
    const headers = {
      'X-API-Key': stateCache.apiKey,
      ...(options.body ? { 'Content-Type': 'application/json' } : {}),
      ...(options.headers || {}),
    };
    const res = await fetch(url, { ...options, headers });
    const ct = res.headers.get('content-type') || '';
    const data = ct.includes('application/json') ? await res.json() : await res.text();
    if (!res.ok) {
      throw new Error((data && data.error) || `HTTP ${res.status}`);
    }
    return data;
  }

  function badge(text, kind) {
    return el('span', { className: `badge badge-${kind}` }, text);
  }

  function statusKind(val) {
    const s = String(val || '').toUpperCase();
    if (['PASS', 'IN_PLACE', 'ATTESTED_CLEAN', 'VERIFIED_CLEAN', 'ATTESTED_PASS', 'ASV_PASS', 'APPROVED', 'ATTESTED_COMPLIANT', 'CERTIFIED_ACTIVE', 'ACTIVE', 'NOT_APPLICABLE'].includes(s)) {
      return 'pass';
    }
    if (['BLOCK', 'NOT_MET', 'TAMPER_ALERT', 'ASV_FAIL', 'NON_COMPLIANT', 'CRITICAL', 'REMEDIATION_REQUIRED', 'SHREDDED'].includes(s)) {
      return 'block';
    }
    return 'warn';
  }

  function populateCdeSelects(cdes) {
    const ids = ['controlCdeFilter', 'pageCdeSelect', 'scanCdeSelect', 'traCdeSelect'];
    for (const id of ids) {
      const sel = document.getElementById(id);
      if (!sel) continue;
      const prev = sel.value;
      const nodes = [];
      if (id === 'controlCdeFilter') {
        nodes.push(el('option', { value: '' }, 'All Visible CDEs'));
      }
      for (const c of cdes) {
        nodes.push(el('option', { value: c.id }, `${c.name} (${c.classification.validationInstrument})`));
      }
      sel.replaceChildren(...nodes);
      if (prev && cdes.some((c) => c.id === prev)) sel.value = prev;
    }
  }

  async function loadOverview() {
    const ov = await apiFetch('/api/overview');
    const cdeRes = await apiFetch('/api/cdes');
    stateCache.cdes = cdeRes.cdes || [];
    populateCdeSelects(stateCache.cdes);

    const freeze = ov.governance && ov.governance.acquirerFreeze;
    stateCache.freezeActive = Boolean(freeze && freeze.active);
    const banner = document.getElementById('freezeBanner');
    if (stateCache.freezeActive) {
      document.getElementById('freezeReasonText').textContent = freeze.reason || 'Active forensic freeze';
      banner.classList.remove('hidden');
    } else {
      banner.classList.add('hidden');
    }

    const kpis = [
      { label: 'Total CDEs', value: ov.kpis.totalCdes, cls: '' },
      { label: 'PCI Gates Passing', value: `${ov.kpis.passingGates}/${ov.kpis.totalCdes}`, cls: ov.kpis.blockedGates === 0 ? 'ok' : 'bad' },
      { label: 'v4.0.1 Controls Met', value: `${ov.kpis.metControls}/${ov.kpis.totalControls}`, cls: 'ok' },
      { label: 'Req. 6.4.3/11.6.1 Tamper Alerts', value: ov.kpis.tamperAlerts, cls: ov.kpis.tamperAlerts > 0 ? 'bad' : 'ok' },
      { label: 'ASV Passing / Failing', value: `${ov.kpis.asvPassing} / ${ov.kpis.asvFailing}`, cls: ov.kpis.asvFailing > 0 ? 'bad' : 'ok' },
      { label: 'Approved TRAs', value: ov.kpis.approvedTras, cls: '' },
    ];
    const kpiNodes = kpis.map((k) => {
      const card = el('div', { className: 'kpi-card' });
      card.append(el('div', { className: 'kpi-label' }, k.label));
      card.append(el('div', { className: `kpi-value ${k.cls}` }, k.value));
      return card;
    });
    document.getElementById('kpiGrid').replaceChildren(...kpiNodes);

    const rows = stateCache.cdes.map((c) => {
      const tr = el('tr');
      const g = c.gate || {};
      tr.append(
        el('td', {}, c.name),
        el('td', {}, `${c.mid} / ${c.acquirerBin}`),
        el('td', {}, `${c.classification.level} (${c.classification.validationInstrument})`),
        el('td', {}, `${g.readinessPct || '0.00'}% / ${g.march2025Pct || '0.00'}%`)
      );
      const tdGate = el('td');
      tdGate.append(badge(g.decision || 'UNKNOWN', statusKind(g.decision)));
      const tdAoc = el('td');
      tdAoc.append(badge(c.aocStatus, statusKind(c.aocStatus)));

      const tdAct = el('td');
      const rowBtns = el('div', { className: 'btn-row' });
      const certBtn = el('button', { className: 'btn btn-primary', type: 'button' }, 'Certify AOC');
      certBtn.addEventListener('click', async () => {
        try {
          await apiFetch(`/api/cdes/${encodeURIComponent(c.id)}/certify-aoc`, { method: 'POST', body: '{}' });
          showToast(`AOC certified for ${c.name}`);
          await refreshAll();
        } catch (err) {
          showToast(err.message, true);
        }
      });
      const dossierBtn = el('button', { className: 'btn btn-secondary', type: 'button' }, 'A4 Dossier');
      dossierBtn.addEventListener('click', async () => {
        try {
          const html = await apiFetch(`/api/exports/${encodeURIComponent(c.id)}/dossier.html`);
          const blob = new Blob([html], { type: 'text/html' });
          window.open(URL.createObjectURL(blob), '_blank', 'noopener');
        } catch (err) {
          showToast(err.message, true);
        }
      });
      rowBtns.append(certBtn, dossierBtn);
      tdAct.append(rowBtns);

      tr.append(tdGate, tdAoc, tdAct);
      return tr;
    });
    document.getElementById('cdesTableBody').replaceChildren(...rows);
  }

  async function loadControls() {
    const cdeId = document.getElementById('controlCdeFilter').value;
    const url = cdeId ? `/api/controls?cdeId=${encodeURIComponent(cdeId)}` : '/api/controls';
    const data = await apiFetch(url);
    const rows = (data.controls || []).map((c) => {
      const tr = el('tr');
      tr.append(
        el('td', {}, c.reqId),
        el('td', {}, c.principalReq),
        el('td', {}, c.title),
        el('td', {}, c.march2025Mandate ? 'March 2025' : 'Core v4.0.1'),
        el('td', {}, c.approach)
      );
      const tdStatus = el('td');
      tdStatus.append(badge(c.status, statusKind(c.status)));
      const tdAct = el('td');
      if (c.status !== 'IN_PLACE') {
        const markBtn = el('button', { className: 'btn btn-primary', type: 'button' }, 'Mark In Place');
        markBtn.addEventListener('click', async () => {
          try {
            await apiFetch(`/api/controls/${encodeURIComponent(c.id)}`, {
              method: 'PATCH',
              body: JSON.stringify({ status: 'IN_PLACE', evidenceRef: `UI-EV-${c.reqId}` }),
            });
            showToast(`Control Req. ${c.reqId} marked IN_PLACE`);
            await refreshAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        tdAct.append(markBtn);
      } else {
        tdAct.textContent = c.evidenceRef || 'Verified';
      }
      tr.append(tdStatus, tdAct);
      return tr;
    });
    document.getElementById('controlsTableBody').replaceChildren(...rows);
  }

  async function loadPages() {
    const data = await apiFetch('/api/payment-pages');
    const rows = (data.paymentPages || []).map((p) => {
      const tr = el('tr');
      const tdStatus = el('td');
      tdStatus.append(badge(p.status, statusKind(p.status)));
      const tdAct = el('td');
      const btns = el('div', { className: 'btn-row' });

      const cleanBtn = el('button', { className: 'btn btn-secondary', type: 'button' }, 'Verify Clean Snapshot');
      cleanBtn.addEventListener('click', async () => {
        try {
          await apiFetch(`/api/payment-pages/${encodeURIComponent(p.id)}/monitor`, {
            method: 'POST',
            body: JSON.stringify({
              scripts: (p.authorizedScripts || []).map((s) => ({ scriptUrl: s.scriptUrl, sha384Integrity: s.sha384Integrity })),
              headers: p.expectedHeaders || {},
            }),
          });
          showToast(`Verified clean snapshot for ${p.pageName}`);
          await refreshAll();
        } catch (err) {
          showToast(err.message, true);
        }
      });

      const attBtn = el('button', { className: 'btn btn-primary', type: 'button' }, 'Attest (PCIS1)');
      attBtn.addEventListener('click', async () => {
        try {
          await apiFetch(`/api/payment-pages/${encodeURIComponent(p.id)}/attest`, { method: 'POST', body: '{}' });
          showToast(`Attested Req. 6.4.3/11.6.1 for ${p.pageName}`);
          await refreshAll();
        } catch (err) {
          showToast(err.message, true);
        }
      });

      btns.append(cleanBtn, attBtn);
      tdAct.append(btns);

      tr.append(
        el('td', {}, p.pageName),
        el('td', {}, p.pageUrl),
        el('td', {}, (p.authorizedScripts || []).length),
        tdStatus,
        el('td', {}, p.lastEvaluation ? p.lastEvaluation.alertCount : 0),
        el('td', {}, p.lastCheckedAt || '—'),
        tdAct
      );
      return tr;
    });
    document.getElementById('pagesTableBody').replaceChildren(...rows);
  }

  async function loadScans() {
    const data = await apiFetch('/api/scans');
    const rows = (data.scans || []).map((s) => {
      const tr = el('tr');
      const tdStatus = el('td');
      tdStatus.append(badge(s.status, statusKind(s.status)));
      const tdAct = el('td');
      if (s.evaluation && s.evaluation.passed && !s.attestedAt) {
        const btn = el('button', { className: 'btn btn-primary', type: 'button' }, 'Attest (PCAV1)');
        btn.addEventListener('click', async () => {
          try {
            await apiFetch(`/api/scans/${encodeURIComponent(s.id)}/attest`, { method: 'POST', body: '{}' });
            showToast(`Attested scan ${s.quarter}`);
            await refreshAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        tdAct.append(btn);
      } else {
        tdAct.textContent = s.attestedAt ? 'Attested' : 'Needs Remediation';
      }
      tr.append(
        el('td', {}, s.quarter),
        el('td', {}, s.scanType),
        el('td', {}, s.vendorName),
        el('td', {}, s.evaluation ? s.evaluation.maxCvss : 0),
        el('td', {}, s.evaluation ? s.evaluation.blockingCount : 0),
        tdStatus,
        tdAct
      );
      return tr;
    });
    document.getElementById('scansTableBody').replaceChildren(...rows);
  }

  async function loadTrasAndWaivers() {
    const [traData, wvrData] = await Promise.all([apiFetch('/api/tras'), apiFetch('/api/waivers')]);
    const traRows = (traData.tras || []).map((t) => {
      const tr = el('tr');
      const tdTier = el('td');
      tdTier.append(badge(t.scoring.tier, statusKind(t.scoring.tier)));
      const tdStatus = el('td');
      tdStatus.append(badge(t.status, statusKind(t.status)));
      const tdAct = el('td');
      if (t.status !== 'APPROVED') {
        const btn = el('button', { className: 'btn btn-primary', type: 'button' }, 'Approve (PCTR1)');
        btn.addEventListener('click', async () => {
          try {
            await apiFetch(`/api/tras/${encodeURIComponent(t.id)}/approve`, { method: 'POST', body: '{}' });
            showToast(`TRA approved: ${t.title}`);
            await refreshAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        tdAct.append(btn);
      } else {
        tdAct.textContent = 'Approved';
      }
      tr.append(
        el('td', {}, t.title),
        el('td', {}, t.targetRequirement),
        tdTier,
        el('td', {}, `${t.scoring.proposedCadenceDays}d`),
        el('td', {}, t.scoring.totalExposureUsd),
        tdStatus,
        tdAct
      );
      return tr;
    });
    document.getElementById('trasTableBody').replaceChildren(...traRows);

    const wvrRows = (wvrData.waivers || []).map((w) => {
      const tr = el('tr');
      const tdSt = el('td');
      tdSt.append(badge(w.status, statusKind(w.status)));
      const tdAct = el('td');
      if (w.status !== 'APPROVED') {
        const btn = el('button', { className: 'btn btn-primary', type: 'button' }, 'Approve CCW');
        btn.addEventListener('click', async () => {
          try {
            await apiFetch(`/api/waivers/${encodeURIComponent(w.id)}/approve`, { method: 'POST', body: '{}' });
            showToast(`Waiver approved for Req. ${w.reqId}`);
            await refreshAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        tdAct.append(btn);
      } else {
        tdAct.textContent = 'Approved';
      }
      tr.append(el('td', {}, w.reqId), el('td', {}, w.justification), el('td', {}, w.compensatingControl), tdSt, tdAct);
      return tr;
    });
    document.getElementById('waiversTableBody').replaceChildren(...wvrRows);
  }

  async function loadTpspsAndVault() {
    const [tpspData, vaultData] = await Promise.all([apiFetch('/api/tpsps'), apiFetch('/api/vault/documents')]);
    const tpspRows = (tpspData.tpsps || []).map((t) => {
      const tr = el('tr');
      const tdSt = el('td');
      tdSt.append(badge(t.status, statusKind(t.status)));
      const tdAct = el('td');
      if (t.compliance && t.compliance.compliant && !t.attestedAt) {
        const btn = el('button', { className: 'btn btn-primary', type: 'button' }, 'Attest (PCTP1)');
        btn.addEventListener('click', async () => {
          try {
            await apiFetch(`/api/tpsps/${encodeURIComponent(t.id)}/attest`, { method: 'POST', body: '{}' });
            showToast(`Attested TPSP ${t.vendorName}`);
            await refreshAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        tdAct.append(btn);
      } else {
        tdAct.textContent = t.attestedAt ? 'Attested' : 'Action Required';
      }
      tr.append(
        el('td', {}, t.vendorName),
        el('td', {}, t.serviceCategory),
        el('td', {}, String(t.aocExpiresAt || '').slice(0, 10)),
        el('td', {}, t.writtenChdAcknowledgement ? 'YES' : 'NO'),
        el('td', {}, t.responsibilityMatrixDocumented ? 'YES' : 'NO'),
        tdSt,
        tdAct
      );
      return tr;
    });
    document.getElementById('tpspsTableBody').replaceChildren(...tpspRows);

    document.getElementById('vaultKekVersion').textContent = String(vaultData.kekVersion || 1);
    const vaultRows = (vaultData.documents || []).map((d) => {
      const tr = el('tr');
      const tdSt = el('td');
      tdSt.append(badge(d.status, statusKind(d.status)));
      tr.append(
        el('td', {}, d.title),
        el('td', {}, d.docType),
        el('td', {}, `${String(d.sha256 || '').slice(0, 14)}...`),
        el('td', {}, String(d.retainUntil || '').slice(0, 10)),
        el('td', {}, d.legalHold ? 'HOLD ACTIVE' : 'None'),
        tdSt
      );
      return tr;
    });
    document.getElementById('vaultTableBody').replaceChildren(...vaultRows);
  }

  async function loadGovernanceAndAudit() {
    const [jwksRes, auditRes] = await Promise.all([
      fetch('/.well-known/jwks.json').then((r) => r.json()),
      apiFetch('/api/audit'),
    ]);
    document.getElementById('jwksBox').textContent = JSON.stringify(jwksRes, null, 2);
    const ver = auditRes.verification || {};
    document.getElementById('auditChainStatus').textContent = ver.valid
      ? `VALID (${ver.count} chained entries)`
      : 'BROKEN';
    const rows = (auditRes.entries || []).slice(0, 30).map((e) => {
      const tr = el('tr');
      tr.append(
        el('td', {}, e.seq),
        el('td', {}, e.timestamp),
        el('td', {}, e.action),
        el('td', {}, `${e.actorId} (${e.actorRole})`),
        el('td', {}, `${String(e.hash || '').slice(0, 16)}...`)
      );
      return tr;
    });
    document.getElementById('auditTableBody').replaceChildren(...rows);
  }

  async function downloadCsv(url, filename) {
    try {
      const text = await apiFetch(url);
      const blob = new Blob([text], { type: 'text/csv;charset=utf-8' });
      const a = el('a', { href: URL.createObjectURL(blob), download: filename });
      document.body.appendChild(a);
      a.click();
      a.remove();
    } catch (err) {
      showToast(err.message, true);
    }
  }

  async function refreshAll() {
    try {
      await loadOverview();
      await Promise.all([loadControls(), loadPages(), loadScans(), loadTrasAndWaivers(), loadTpspsAndVault(), loadGovernanceAndAudit()]);
    } catch (err) {
      showToast(err.message, true);
    }
  }

  // Event bindings
  document.querySelectorAll('.tab-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.tab-btn').forEach((b) => b.classList.remove('active'));
      document.querySelectorAll('.view-section').forEach((s) => s.classList.remove('active'));
      btn.classList.add('active');
      const sec = document.getElementById(`view-${btn.dataset.view}`);
      if (sec) sec.classList.add('active');
    });
  });

  document.getElementById('apiKeySelect').addEventListener('change', (e) => {
    stateCache.apiKey = e.target.value;
    refreshAll();
  });
  document.getElementById('refreshAllBtn').addEventListener('click', refreshAll);
  document.getElementById('controlCdeFilter').addEventListener('change', loadControls);

  document.getElementById('exportControlsCsvBtn').addEventListener('click', () => downloadCsv('/api/exports/controls.csv', 'pciforge-controls.csv'));
  document.getElementById('exportPagesCsvBtn').addEventListener('click', () => downloadCsv('/api/exports/payment-pages.csv', 'pciforge-payment-pages.csv'));
  document.getElementById('exportScansCsvBtn').addEventListener('click', () => downloadCsv('/api/exports/scans.csv', 'pciforge-asv-scans.csv'));
  document.getElementById('exportTrasCsvBtn').addEventListener('click', () => downloadCsv('/api/exports/tras.csv', 'pciforge-tras.csv'));
  document.getElementById('exportTpspsCsvBtn').addEventListener('click', () => downloadCsv('/api/exports/tpsps.csv', 'pciforge-tpsps.csv'));

  document.getElementById('runRadarBtn').addEventListener('click', async () => {
    try {
      const snap = await apiFetch('/api/radar/run', { method: 'POST', body: '{}' });
      showToast(`Posture Radar complete: ${snap.passingCdes}/${snap.totalCdes} CDEs passing`);
      await refreshAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('toggleFreezeBtn').addEventListener('click', async () => {
    try {
      await apiFetch('/api/governance/freeze', {
        method: 'POST',
        body: JSON.stringify({
          active: !stateCache.freezeActive,
          reason: !stateCache.freezeActive ? 'Emergency Card-Brand PFI Forensic Hold' : null,
        }),
      });
      showToast(!stateCache.freezeActive ? 'Acquirer/PFI Freeze ENABLED' : 'Acquirer/PFI Freeze LIFTED');
      await refreshAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('rotateKekBtn').addEventListener('click', async () => {
    try {
      const res = await apiFetch('/api/vault/rotate-kek', { method: 'POST', body: '{}' });
      showToast(`Vault KEK rotated to v${res.kekVersion} (${res.rewrappedDeks} DEKs re-wrapped)`);
      await refreshAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('rotateEd25519Btn').addEventListener('click', async () => {
    try {
      const res = await apiFetch('/api/keys/rotate', { method: 'POST', body: '{}' });
      showToast(`Ed25519 signing key rotated -> ${res.activeKid}`);
      await refreshAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('createCdeForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await apiFetch('/api/cdes', {
        method: 'POST',
        body: JSON.stringify({
          name: fd.get('name'),
          cdeScope: fd.get('cdeScope'),
          mid: fd.get('mid'),
          acquirerBin: fd.get('acquirerBin'),
          entityRole: fd.get('entityRole'),
          annualTransactions: Number(fd.get('annualTransactions')),
          channel: fd.get('channel'),
          outsourcedIframeOnly: fd.get('outsourcedIframeOnly') === 'on',
        }),
      });
      e.target.reset();
      showToast('New CDE registered with 24 PCI-DSS v4.0.1 controls');
      await refreshAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('createPageForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await apiFetch('/api/payment-pages', {
        method: 'POST',
        body: JSON.stringify({
          cdeId: fd.get('cdeId'),
          pageName: fd.get('pageName'),
          pageUrl: fd.get('pageUrl'),
          authorizedScripts: [
            {
              scriptUrl: fd.get('scriptUrl'),
              sha384Integrity: fd.get('sha384Integrity'),
              businessJustification: fd.get('businessJustification'),
            },
          ],
        }),
      });
      showToast('Payment page registered under Req. 6.4.3 / 11.6.1 Guard');
      await refreshAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('createScanForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const cvss = Number(fd.get('maxCvssFinding') || 0);
    try {
      await apiFetch('/api/scans', {
        method: 'POST',
        body: JSON.stringify({
          cdeId: fd.get('cdeId'),
          scanType: fd.get('scanType'),
          quarter: fd.get('quarter'),
          vendorName: fd.get('vendorName'),
          findings: cvss > 0 ? [{ cveId: 'CVE-2026-0001', host: 'cde-edge', cvssScore: cvss }] : [],
        }),
      });
      showToast('ASV / Pentest scan recorded and evaluated');
      await refreshAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('createTraForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await apiFetch('/api/tras', {
        method: 'POST',
        body: JSON.stringify({
          cdeId: fd.get('cdeId'),
          title: fd.get('title'),
          targetRequirement: fd.get('targetRequirement'),
          likelihood: Number(fd.get('likelihood')),
          impact: Number(fd.get('impact')),
          proposedCadenceDays: Number(fd.get('proposedCadenceDays')),
          exposedCardCount: Number(fd.get('exposedCardCount')),
        }),
      });
      showToast('Req. 12.3.1 Targeted Risk Analysis created');
      await refreshAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('panToolForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      const res = await apiFetch('/api/tools/scan-chd', {
        method: 'POST',
        body: JSON.stringify({ text: fd.get('text') }),
      });
      document.getElementById('panToolResult').textContent = JSON.stringify(res, null, 2);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  refreshAll();
})();
