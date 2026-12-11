'use strict';

(() => {
  let currentKey = 'ef_admin_key';
  let currentCycle = '2026-FALL';
  let globalFrozen = false;

  const qs = (sel) => document.querySelector(sel);
  const qsa = (sel) => Array.from(document.querySelectorAll(sel));

  function el(tag, attrs = {}, children = []) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (k === 'className') node.className = v;
      else if (k === 'textContent') node.textContent = v;
      else if (k === 'onClick') node.addEventListener('click', v);
      else node.setAttribute(k, String(v));
    }
    for (const c of children) {
      if (typeof c === 'string') node.appendChild(document.createTextNode(c));
      else if (c) node.appendChild(c);
    }
    return node;
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function fmtUsd(cents) {
    const n = Number(cents || 0);
    return `${n < 0 ? '-' : ''}$${(Math.abs(n) / 100).toFixed(2)}`;
  }

  function showStatus(msg, isError = false) {
    const banner = qs('#statusBanner');
    banner.textContent = msg;
    banner.className = `status-banner ${isError ? 'badge-danger' : 'badge-info'}`;
  }

  async function api(method, path, body = null) {
    const headers = { 'X-API-Key': currentKey };
    const opts = { method, headers };
    if (body !== null) {
      headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(path, opts);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const msg = data.error || `HTTP ${res.status}`;
      showStatus(`${data.code || 'ERROR'}: ${msg}`, true);
      throw new Error(msg);
    }
    return data;
  }

  async function loadOverview() {
    const ov = await api('GET', `/api/overview?cycle=${encodeURIComponent(currentCycle)}`);
    globalFrozen = Boolean(ov.globalFreeze && ov.globalFreeze.active);
    const grid = qs('#kpiGrid');
    clear(grid);
    const cards = [
      ['Open Liability', fmtUsd(ov.metrics.totalOpenCents), `${ov.counts.items} tracked items`],
      ['Overdue Principal', fmtUsd(ov.metrics.overdueCents), `${ov.metrics.overdueCount} overdue item(s)`],
      ['Penalty + Interest Exposure', fmtUsd(ov.metrics.penaltyExposureCents + ov.metrics.interestExposureCents), 'Statutory late exposure'],
      ['Remitted to States', fmtUsd(ov.metrics.remittedCents), `${ov.counts.filings} state filings`],
      ['Saved via Reactivation', fmtUsd(ov.metrics.reactivatedCents), 'Owner contact / direct claim'],
      ['ERP Close Gate', ov.gate.status, `${ov.gate.blockerCount} blocker(s)`],
    ];
    for (const [label, val, sub] of cards) {
      grid.appendChild(
        el('div', { className: 'kpi-card' }, [
          el('div', { className: 'kpi-label', textContent: label }),
          el('div', { className: 'kpi-value', textContent: val }),
          el('div', { className: 'kpi-sub', textContent: sub }),
        ])
      );
    }

    const gateBox = qs('#gateBox');
    clear(gateBox);
    gateBox.appendChild(
      el('p', {}, [
        'Cycle ',
        el('strong', { textContent: ov.gate.cycleKey }),
        ' Gate Status: ',
        el('span', { className: `badge ${ov.gate.passed ? 'badge-ok' : 'badge-danger'}`, textContent: ov.gate.status }),
      ])
    );
    for (const b of ov.gate.blockers || []) {
      gateBox.appendChild(el('p', { className: 'badge badge-danger', textContent: `${b.code}: ${b.detail}` }));
    }

    const expBody = qs('#stateExposureBody');
    clear(expBody);
    for (const row of ov.metrics.byState || []) {
      expBody.appendChild(
        el('tr', {}, [
          el('td', { textContent: row.stateCode }),
          el('td', { className: 'num', textContent: String(row.count) }),
          el('td', { className: 'num', textContent: fmtUsd(row.openCents) }),
          el('td', { className: 'num', textContent: String(row.ddRequiredCount) }),
          el('td', { className: 'num', textContent: String(row.readyCount) }),
          el('td', { className: 'num', textContent: String(row.overdueCount) }),
        ])
      );
    }
  }

  async function loadItems() {
    const data = await api('GET', '/api/items');
    const tbody = qs('#itemsTableBody');
    clear(tbody);
    for (const it of data.items || []) {
      const ev = it.evaluation || {};
      const actions = el('div', { className: 'action-row' });
      if (ev.computedStatus === 'DUE_DILIGENCE_REQUIRED' || ev.computedStatus === 'OVERDUE_UNREMITTED') {
        actions.appendChild(
          el('button', {
            className: 'btn btn-sm',
            textContent: ev.ddCertifiedRequired ? 'Send Certified DD' : 'Send DD',
            onClick: async () => {
              await api('POST', `/api/items/${encodeURIComponent(it.id)}/due-diligence`, {
                mailClass: ev.ddCertifiedRequired ? 'CERTIFIED_MAIL_RRR' : 'FIRST_CLASS_MAIL',
              });
              showStatus(`Due diligence dispatched for ${it.externalRef}`);
              await refreshAll();
            },
          })
        );
      }
      if (it.status !== 'REMITTED' && it.status !== 'OWNER_CLAIMED') {
        actions.appendChild(
          el('button', {
            className: 'btn btn-sm btn-secondary',
            textContent: 'Reactivate',
            onClick: async () => {
              await api('POST', `/api/items/${encodeURIComponent(it.id)}/reactivate`, {
                channel: 'OWNER_CONTACT_VERIFIED',
              });
              showStatus(`Dormancy clock reset for ${it.externalRef}`);
              await refreshAll();
            },
          })
        );
      }
      tbody.appendChild(
        el('tr', {}, [
          el('td', { className: 'mono', textContent: it.externalRef }),
          el('td', { textContent: it.propertyType }),
          el('td', { textContent: it.ownerName }),
          el('td', { textContent: `${ev.reportingState || it.reportingState} (${ev.priorityRule || ''})` }),
          el('td', { className: 'num', textContent: fmtUsd(it.amountCents) }),
          el('td', { textContent: ev.cycleKey || 'EXEMPT' }),
          el('td', {}, [el('span', { className: 'badge badge-info', textContent: ev.computedStatus || it.status })]),
          el('td', {}, [actions]),
        ])
      );
    }
  }

  async function loadDueDiligence() {
    const data = await api('GET', '/api/due-diligence');
    const tbody = qs('#ddTableBody');
    clear(tbody);
    for (const n of data.notices || []) {
      const actions = el('div', { className: 'action-row' });
      if (!n.certificate) {
        actions.appendChild(
          el('button', {
            className: 'btn btn-sm',
            textContent: 'Certify (EFDD1)',
            onClick: async () => {
              await api('POST', `/api/due-diligence/${encodeURIComponent(n.id)}/certify`, {});
              showStatus(`Certified notice ${n.id}`);
              await refreshAll();
            },
          })
        );
      }
      if (!n.rpoReturned) {
        actions.appendChild(
          el('button', {
            className: 'btn btn-sm btn-secondary',
            textContent: 'Mark RPO',
            onClick: async () => {
              await api('POST', `/api/due-diligence/${encodeURIComponent(n.id)}/rpo`, { reason: 'Undeliverable' });
              showStatus(`Marked RPO on ${n.id}`);
              await refreshAll();
            },
          })
        );
      }
      tbody.appendChild(
        el('tr', {}, [
          el('td', { className: 'mono', textContent: n.id }),
          el('td', { className: 'mono', textContent: n.itemId }),
          el('td', { textContent: n.reportingState }),
          el('td', { textContent: n.mailClass }),
          el('td', { className: 'mono', textContent: n.trackingNumber }),
          el('td', { textContent: n.rpoReturned ? 'YES' : 'NO' }),
          el('td', { textContent: n.certificate ? 'CERTIFIED' : n.status }),
          el('td', {}, [actions]),
        ])
      );
    }
  }

  async function loadFilings() {
    const data = await api('GET', '/api/filings');
    const tbody = qs('#filingsTableBody');
    clear(tbody);
    for (const f of data.filings || []) {
      const actions = el('div', { className: 'action-row' });
      if (!f.locked) {
        actions.appendChild(
          el('button', {
            className: 'btn btn-sm',
            textContent: 'Certify & Remit (EFRT1)',
            onClick: async () => {
              await api('POST', `/api/filings/${encodeURIComponent(f.id)}/certify`, {});
              showStatus(`Certified and locked filing ${f.id}`);
              await refreshAll();
            },
          })
        );
      }
      actions.appendChild(
        el('a', {
          className: 'btn btn-sm btn-secondary',
          href: `/api/exports/naupa2.txt?filingId=${encodeURIComponent(f.id)}`,
          textContent: 'NAUPA II .txt',
        })
      );
      tbody.appendChild(
        el('tr', {}, [
          el('td', { className: 'mono', textContent: f.id }),
          el('td', { textContent: f.stateCode }),
          el('td', { textContent: f.cycleKey }),
          el('td', { textContent: f.negativeReport ? 'NEGATIVE ($0)' : 'POSITIVE' }),
          el('td', { className: 'num', textContent: fmtUsd(f.totalRemittanceCents) }),
          el('td', { textContent: f.jeBalanced ? 'BALANCED' : 'DRIFT' }),
          el('td', { textContent: f.status }),
          el('td', {}, [actions]),
        ])
      );
    }
  }

  async function loadRules() {
    const data = await api('GET', '/api/rules');
    const tbody = qs('#rulesTableBody');
    clear(tbody);
    for (const r of data.statutoryRules || []) {
      tbody.appendChild(
        el('tr', {}, [
          el('td', { textContent: `${r.stateCode} — ${r.stateName}` }),
          el('td', { textContent: r.statuteCitation }),
          el('td', { textContent: `${r.filingCycle} (${r.filingMonthDay})` }),
          el('td', { textContent: `${r.dormancyYears.CK01}y / ${r.dormancyYears.CK15}y / ${r.giftCardExempt ? 'EXEMPT' : r.dormancyYears.SD01 + 'y'}` }),
          el('td', { className: 'num', textContent: fmtUsd(r.ddThresholdCents) }),
          el('td', { textContent: r.ddCertifiedThresholdCents ? fmtUsd(r.ddCertifiedThresholdCents) : 'None' }),
          el('td', { textContent: r.negativeReportRequired ? 'REQUIRED' : 'Optional' }),
        ])
      );
    }
  }

  async function loadVault() {
    const data = await api('GET', '/api/vault');
    const tbody = qs('#vaultTableBody');
    clear(tbody);
    for (const d of data.documents || []) {
      const actions = el('div', { className: 'action-row' });
      if (!d.shredded) {
        actions.appendChild(
          el('button', {
            className: 'btn btn-sm btn-secondary',
            textContent: 'Decrypt',
            onClick: async () => {
              const dec = await api('POST', `/api/vault/${encodeURIComponent(d.id)}/decrypt`, {});
              showStatus(`Decrypted ${d.id}: ${dec.content}`);
            },
          })
        );
      }
      tbody.appendChild(
        el('tr', {}, [
          el('td', { className: 'mono', textContent: d.id }),
          el('td', { textContent: d.title }),
          el('td', { textContent: d.stateCode || 'ALL' }),
          el('td', { textContent: d.docType }),
          el('td', { textContent: d.legalHold ? '10-YR HOLD' : 'RELEASED' }),
          el('td', { textContent: d.shredded ? 'SHREDDED' : 'ENCRYPTED' }),
          el('td', {}, [actions]),
        ])
      );
    }
  }

  async function loadGovernance() {
    const [wData, aData] = await Promise.all([api('GET', '/api/waivers'), api('GET', '/api/audit')]);
    const wBody = qs('#waiversTableBody');
    clear(wBody);
    for (const w of wData.waivers || []) {
      const actions = el('div', { className: 'action-row' });
      if (w.status === 'PENDING') {
        actions.appendChild(
          el('button', {
            className: 'btn btn-sm',
            textContent: 'Approve (EFWA1)',
            onClick: async () => {
              await api('POST', `/api/waivers/${encodeURIComponent(w.id)}/approve`, {});
              showStatus(`Approved waiver ${w.id}`);
              await refreshAll();
            },
          })
        );
      }
      wBody.appendChild(
        el('tr', {}, [
          el('td', { className: 'mono', textContent: w.id }),
          el('td', { textContent: w.waiverType }),
          el('td', { textContent: w.stateCode || 'ALL' }),
          el('td', { textContent: w.reason }),
          el('td', { textContent: w.status }),
          el('td', {}, [actions]),
        ])
      );
    }

    qs('#auditChainStatus').textContent = `Audit Chain: ${aData.chain.valid ? 'VERIFIED' : 'TAMPERED'} (${aData.chain.count} events)`;
    const aBody = qs('#auditTableBody');
    clear(aBody);
    for (const ev of (aData.events || []).slice(0, 25)) {
      aBody.appendChild(
        el('tr', {}, [
          el('td', { textContent: String(ev.seq) }),
          el('td', { textContent: ev.action }),
          el('td', { textContent: ev.actor }),
          el('td', { className: 'mono', textContent: ev.targetId || '' }),
          el('td', { className: 'mono', textContent: String(ev.hash || '').slice(0, 16) }),
        ])
      );
    }
  }

  async function refreshAll() {
    try {
      await Promise.all([
        loadOverview(),
        loadItems(),
        loadDueDiligence(),
        loadFilings(),
        loadRules(),
        loadVault(),
        loadGovernance(),
      ]);
    } catch {
      // status banner already shows error
    }
  }

  qsa('.tab-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      qsa('.tab-btn').forEach((b) => b.classList.remove('active'));
      qsa('.view-panel').forEach((p) => p.classList.remove('active'));
      btn.classList.add('active');
      qs(`#view-${btn.dataset.view}`).classList.add('active');
    });
  });

  qs('#apiKeySelect').addEventListener('change', (e) => {
    currentKey = e.target.value;
    refreshAll();
  });
  qs('#cycleSelect').addEventListener('change', (e) => {
    currentCycle = e.target.value;
    refreshAll();
  });
  qs('#refreshBtn').addEventListener('click', refreshAll);

  qs('#runRadarBtn').addEventListener('click', async () => {
    const res = await api('POST', '/api/radar/run', { cycleKey: currentCycle, force: true });
    showStatus(`Posture Radar complete: Grade ${res.grade} (${res.score}/100)`);
    await refreshAll();
  });

  qs('#registerItemForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    await api('POST', '/api/items', {
      externalRef: fd.get('externalRef'),
      propertyType: fd.get('propertyType'),
      amountCents: Number(fd.get('amountCents')),
      ownerName: fd.get('ownerName'),
      ownerState: fd.get('ownerState'),
      lastActivityDate: fd.get('lastActivityDate'),
      description: fd.get('description'),
    });
    e.target.reset();
    showStatus('Property item registered');
    await refreshAll();
  });

  qs('#prepareFilingForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    await api('POST', '/api/filings/prepare', {
      stateCode: fd.get('stateCode'),
      cycleKey: fd.get('cycleKey'),
      negativeReport: fd.get('negativeReport') === 'true',
    });
    showStatus('State NAUPA II filing prepared');
    await refreshAll();
  });

  qs('#resolveJurisdictionForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const out = await api('POST', '/api/jurisdiction/resolve', {
      ownerState: fd.get('ownerState'),
      ownerCountry: fd.get('ownerCountry'),
      propertyType: fd.get('propertyType'),
    });
    qs('#resolverOutput').textContent = JSON.stringify(out, null, 2);
  });

  qs('#vaultStoreForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    await api('POST', '/api/vault', {
      title: fd.get('title'),
      stateCode: fd.get('stateCode'),
      docType: fd.get('docType'),
      content: fd.get('content'),
    });
    e.target.reset();
    showStatus('Encrypted document stored in 10-year RUUPA vault');
    await refreshAll();
  });

  qs('#rotateKekBtn').addEventListener('click', async () => {
    const r = await api('POST', '/api/vault/rotate-kek', {});
    showStatus(`Vault KEK rotated to ${r.activeKekId}`);
    await refreshAll();
  });

  qs('#freezeToggleBtn').addEventListener('click', async () => {
    await api('POST', '/api/governance/freeze', { active: !globalFrozen, reason: 'Studio toggle' });
    showStatus(`Global audit freeze ${!globalFrozen ? 'ENABLED' : 'CLEARED'}`);
    await refreshAll();
  });

  qs('#rotateKeysBtn').addEventListener('click', async () => {
    await api('POST', '/api/keys/rotate', {});
    showStatus('Ed25519 signing keys rotated cleanly');
    await refreshAll();
  });

  qs('#waiverForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    await api('POST', '/api/waivers', {
      waiverType: fd.get('waiverType'),
      stateCode: fd.get('stateCode'),
      reason: fd.get('reason'),
    });
    e.target.reset();
    showStatus('Dual-Control waiver requested');
    await refreshAll();
  });

  refreshAll();
})();
