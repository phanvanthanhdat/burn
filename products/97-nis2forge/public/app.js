'use strict';

(function initNis2Studio() {
  let apiKey = 'nis2_adm_demo_001';
  let cachedEntities = [];
  let deFrozen = false;

  const toastEl = document.getElementById('toast');
  function showToast(msg) {
    toastEl.textContent = String(msg);
    toastEl.classList.add('show');
    setTimeout(() => toastEl.classList.remove('show'), 3500);
  }

  async function api(method, url, body) {
    const opts = {
      method,
      headers: { 'X-API-Key': apiKey },
    };
    if (body !== undefined) {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(url, opts);
    const ct = res.headers.get('content-type') || '';
    const data = ct.includes('application/json') ? await res.json() : await res.text();
    if (!res.ok) {
      const msg = (data && data.error) || `HTTP ${res.status}`;
      throw new Error(msg);
    }
    return data;
  }

  function clearEl(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function td(text) {
    const cell = document.createElement('td');
    cell.textContent = text === null || text === undefined ? '' : String(text);
    return cell;
  }

  function badge(text, kind) {
    const span = document.createElement('span');
    span.className = kind ? `badge badge-${kind}` : 'badge';
    span.textContent = text;
    return span;
  }

  function formatEur(centsStr) {
    try {
      const eur = BigInt(centsStr || '0') / 100n;
      return `EUR ${eur.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',')}`;
    } catch {
      return 'EUR 0';
    }
  }

  function populateEntitySelects(entities) {
    const ids = ['asm-entity', 'dir-entity', 'res-entity', 'inc-entity', 'sup-entity', 'vlt-entity'];
    for (const selId of ids) {
      const sel = document.getElementById(selId);
      if (!sel) continue;
      clearEl(sel);
      for (const e of entities) {
        const opt = document.createElement('option');
        opt.value = e.id;
        opt.textContent = `${e.name} (${e.memberState} · ${e.classification})`;
        sel.appendChild(opt);
      }
    }
  }

  async function loadCatalog() {
    const cat = await api('GET', '/api/catalog');
    const secSel = document.getElementById('ent-sector');
    clearEl(secSel);
    for (const s of cat.sectors) {
      const opt = document.createElement('option');
      opt.value = s.code;
      opt.textContent = `${s.annex} · ${s.code}`;
      secSel.appendChild(opt);
    }
  }

  async function loadAll() {
    try {
      const [overview, entRes, asmRes, boardRes, incRes, supRes, vltRes, audRes] = await Promise.all([
        api('GET', '/api/overview'),
        api('GET', '/api/entities'),
        api('GET', '/api/assessments'),
        api('GET', '/api/board'),
        api('GET', '/api/incidents'),
        api('GET', '/api/suppliers'),
        api('GET', '/api/vault'),
        api('GET', '/api/audit'),
      ]);

      document.getElementById('actor-badge').textContent =
        `${overview.actor.role} (${overview.actor.memberStateScope})`;
      deFrozen = overview.activeFreezes.some((f) => f.scope === 'DE' || f.scope === 'GLOBAL');

      renderOverview(overview);
      cachedEntities = entRes.entities || [];
      populateEntitySelects(cachedEntities);
      renderEntities(cachedEntities);
      renderAssessments(asmRes.assessments || []);
      renderBoard(boardRes);
      renderIncidents(incRes.incidents || []);
      renderSuppliers(supRes.suppliers || []);
      renderVault(vltRes.documents || []);
      document.getElementById('audit-summary').textContent = JSON.stringify(audRes.verification, null, 2);
    } catch (err) {
      showToast(`Load error: ${err.message}`);
    }
  }

  function renderOverview(ov) {
    const k = ov.kpis;
    const grid = document.getElementById('kpi-grid');
    clearEl(grid);
    const items = [
      ['Entities (Ess / Imp)', `${k.totalEntities} (${k.essentialCount}E / ${k.importantCount}I)`],
      ['Gate PASS / BLOCKED', `${k.passCount} / ${k.blockedCount}`],
      ['Open CSIRT Incidents', `${k.openSignificantIncidents} (${k.overdueCsirtSlas} overdue)`],
      ['Expired Board Training', String(k.expiredDirectorTrainings)],
      ['Art. 34 Fine Exposure', formatEur(k.totalFineExposureEurCents)],
      ['GL Cyber Reserve', formatEur(k.totalReserveEurCents)],
    ];
    for (const [label, val] of items) {
      const card = document.createElement('div');
      card.className = 'kpi-card';
      const l = document.createElement('div');
      l.className = 'kpi-label';
      l.textContent = label;
      const v = document.createElement('div');
      v.className = 'kpi-value';
      v.textContent = val;
      card.appendChild(l);
      card.appendChild(v);
      grid.appendChild(card);
    }

    const tbody = document.getElementById('gates-tbody');
    clearEl(tbody);
    for (const g of ov.gates || []) {
      const tr = document.createElement('tr');
      tr.appendChild(td(g.entityName));
      tr.appendChild(td(g.memberState));
      tr.appendChild(td(g.classification));
      tr.appendChild(td(formatEur(g.fineExposure && g.fineExposure.maxFineEurCents)));
      const gateCell = document.createElement('td');
      gateCell.appendChild(
        badge(g.decision, g.decision === 'PASS' ? 'pass' : g.decision === 'FREEZE' ? 'freeze' : 'blocked')
      );
      tr.appendChild(gateCell);
      tr.appendChild(td((g.blockers || []).join(', ') || 'None'));
      const actCell = document.createElement('td');
      const btn = document.createElement('button');
      btn.className = 'secondary';
      btn.type = 'button';
      btn.textContent = 'A4 Dossier';
      btn.addEventListener('click', () => downloadText(`/api/entities/${g.entityId}/dossier.html`, `${g.entityId}-dossier.html`));
      actCell.appendChild(btn);
      tr.appendChild(actCell);
      tbody.appendChild(tr);
    }
  }

  function renderEntities(entities) {
    const tbody = document.getElementById('entities-tbody');
    clearEl(tbody);
    for (const e of entities) {
      const tr = document.createElement('tr');
      tr.appendChild(td(e.name));
      tr.appendChild(td(e.lei));
      tr.appendChild(td(`${e.sector} (${e.annex})`));
      tr.appendChild(td(e.classification));
      tr.appendChild(td(e.art27RegistryFiled ? e.art27RegistryRef : 'UNFILED'));
      const actCell = document.createElement('td');
      if (!e.art27RegistryFiled) {
        const btn = document.createElement('button');
        btn.className = 'secondary';
        btn.type = 'button';
        btn.textContent = 'File Art. 27';
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/entities/${e.id}/art27-registry`, {});
            showToast('Art. 27 national registry filed');
            loadAll();
          } catch (err) {
            showToast(err.message);
          }
        });
        actCell.appendChild(btn);
      } else {
        actCell.appendChild(badge('FILED', 'pass'));
      }
      tr.appendChild(actCell);
      tbody.appendChild(tr);
    }
  }

  function renderAssessments(list) {
    const tbody = document.getElementById('assessments-tbody');
    clearEl(tbody);
    for (const a of list) {
      const tr = document.createElement('tr');
      tr.appendChild(td(a.id));
      tr.appendChild(td(a.entityId));
      tr.appendChild(td(a.cycleLabel));
      tr.appendChild(td(`${a.passedCount}/${a.totalMeasures}`));
      const stCell = document.createElement('td');
      stCell.appendChild(badge(a.status, a.status === 'VERIFIED' ? 'pass' : 'warn'));
      tr.appendChild(stCell);
      const actCell = document.createElement('td');
      if (a.status !== 'VERIFIED') {
        const btn = document.createElement('button');
        btn.className = 'primary';
        btn.type = 'button';
        btn.textContent = 'Verify (NI2A1)';
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/assessments/${a.id}/verify`, {});
            showToast('Art. 21 assessment verified & NI2A1 sealed');
            loadAll();
          } catch (err) {
            showToast(err.message);
          }
        });
        actCell.appendChild(btn);
      } else {
        actCell.appendChild(badge('SEALED', 'pass'));
      }
      tr.appendChild(actCell);
      tbody.appendChild(tr);
    }
  }

  function renderBoard(boardRes) {
    const dBody = document.getElementById('directors-tbody');
    clearEl(dBody);
    for (const d of boardRes.directors || []) {
      const tr = document.createElement('tr');
      tr.appendChild(td(`${d.fullName} (${d.title})`));
      tr.appendChild(td(d.entityId));
      const stCell = document.createElement('td');
      stCell.appendChild(badge(d.trainingStatus, d.trainingStatus === 'CURRENT' ? 'pass' : 'blocked'));
      tr.appendChild(stCell);
      tr.appendChild(td(d.lastTrainingCompletedAt || 'Never'));
      const actCell = document.createElement('td');
      const btn = document.createElement('button');
      btn.className = 'secondary';
      btn.type = 'button';
      btn.textContent = 'Record Training';
      btn.addEventListener('click', async () => {
        try {
          await api('POST', `/api/board/directors/${d.id}/training`, {});
          showToast('Art. 20 training recorded');
          loadAll();
        } catch (err) {
          showToast(err.message);
        }
      });
      actCell.appendChild(btn);
      tr.appendChild(actCell);
      dBody.appendChild(tr);
    }

    const rBody = document.getElementById('resolutions-tbody');
    clearEl(rBody);
    for (const r of boardRes.resolutions || []) {
      const tr = document.createElement('tr');
      tr.appendChild(td(r.resolutionRef));
      tr.appendChild(td(r.entityId));
      tr.appendChild(td(formatEur(r.approvedBudgetEurCents)));
      const stCell = document.createElement('td');
      stCell.appendChild(badge(r.status, r.status === 'CERTIFIED' ? 'pass' : 'warn'));
      tr.appendChild(stCell);
      const actCell = document.createElement('td');
      if (r.status !== 'CERTIFIED') {
        const btn = document.createElement('button');
        btn.className = 'primary';
        btn.type = 'button';
        btn.textContent = 'Certify (NI2B1)';
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/board/resolutions/${r.id}/certify`, {});
            showToast('Art. 20 resolution certified & NI2B1 issued');
            loadAll();
          } catch (err) {
            showToast(err.message);
          }
        });
        actCell.appendChild(btn);
      } else {
        actCell.appendChild(badge('CERTIFIED', 'pass'));
      }
      tr.appendChild(actCell);
      rBody.appendChild(tr);
    }
  }

  function renderIncidents(list) {
    const tbody = document.getElementById('incidents-tbody');
    clearEl(tbody);
    for (const i of list) {
      const tr = document.createElement('tr');
      tr.appendChild(td(i.id));
      tr.appendChild(td(i.entityId));
      tr.appendChild(td(i.title));
      tr.appendChild(td(i.csirtTarget));
      const stCell = document.createElement('td');
      stCell.appendChild(badge(i.stage, i.sla && i.sla.slaBreached ? 'blocked' : 'pass'));
      tr.appendChild(stCell);
      const actCell = document.createElement('td');
      const wrap = document.createElement('div');
      wrap.className = 'actions-row';
      if (!i.earlyWarningAt) {
        const b1 = document.createElement('button');
        b1.className = 'secondary';
        b1.type = 'button';
        b1.textContent = '24h Early Warning';
        b1.addEventListener('click', () => advanceStage(i.id, 'EARLY_WARNING'));
        wrap.appendChild(b1);
      } else if (!i.incidentNotificationAt) {
        const b2 = document.createElement('button');
        b2.className = 'secondary';
        b2.type = 'button';
        b2.textContent = '72h Notify';
        b2.addEventListener('click', () => advanceStage(i.id, 'INCIDENT_NOTIFICATION'));
        wrap.appendChild(b2);
      } else if (!i.finalReportAt) {
        const b3 = document.createElement('button');
        b3.className = 'secondary';
        b3.type = 'button';
        b3.textContent = '30d Final';
        b3.addEventListener('click', () => advanceStage(i.id, 'FINAL_REPORT'));
        wrap.appendChild(b3);
      } else if (i.status !== 'CERTIFIED_CLOSED') {
        const b4 = document.createElement('button');
        b4.className = 'primary';
        b4.type = 'button';
        b4.textContent = 'Certify (NI2I1)';
        b4.addEventListener('click', async () => {
          try {
            await api('POST', `/api/incidents/${i.id}/certify`, {});
            showToast('Incident certified closed (NI2I1)');
            loadAll();
          } catch (err) {
            showToast(err.message);
          }
        });
        wrap.appendChild(b4);
      }
      const bXml = document.createElement('button');
      bXml.className = 'secondary';
      bXml.type = 'button';
      bXml.textContent = 'CSIRT XML';
      bXml.addEventListener('click', () => downloadText(`/api/incidents/${i.id}/xml`, `${i.id}-csirt.xml`));
      wrap.appendChild(bXml);
      actCell.appendChild(wrap);
      tr.appendChild(actCell);
      tbody.appendChild(tr);
    }
  }

  async function advanceStage(id, stage) {
    try {
      await api('POST', `/api/incidents/${id}/stage`, { stage });
      showToast(`Submitted ${stage}`);
      loadAll();
    } catch (err) {
      showToast(err.message);
    }
  }

  function renderSuppliers(list) {
    const tbody = document.getElementById('suppliers-tbody');
    clearEl(tbody);
    for (const s of list) {
      const tr = document.createElement('tr');
      tr.appendChild(td(s.name));
      tr.appendChild(td(s.entityId));
      tr.appendChild(td(s.criticality));
      tr.appendChild(td(s.risk ? `${s.risk.riskTier} (${s.risk.riskScore})` : '—'));
      tr.appendChild(td(s.reviewStatus));
      const actCell = document.createElement('td');
      if (s.reviewStatus !== 'VERIFIED') {
        const btn = document.createElement('button');
        btn.className = 'secondary';
        btn.type = 'button';
        btn.textContent = 'Verify SLA';
        btn.addEventListener('click', async () => {
          try {
            await api('PATCH', `/api/suppliers/${s.id}`, {
              hasSecuritySlaClause: true,
              hasIncidentNotify24hClause: true,
              iso27001OrSoc2Verified: true,
              reviewStatus: 'VERIFIED',
            });
            showToast('Supplier verified');
            loadAll();
          } catch (err) {
            showToast(err.message);
          }
        });
        actCell.appendChild(btn);
      } else {
        actCell.appendChild(badge('VERIFIED', 'pass'));
      }
      tr.appendChild(actCell);
      tbody.appendChild(tr);
    }
  }

  function renderVault(docs) {
    const tbody = document.getElementById('vault-tbody');
    clearEl(tbody);
    for (const d of docs) {
      const tr = document.createElement('tr');
      tr.appendChild(td(d.id));
      tr.appendChild(td(d.entityId));
      tr.appendChild(td(d.title));
      tr.appendChild(td(d.status));
      tr.appendChild(td(d.legalHold ? 'LOCKED' : 'NONE'));
      const actCell = document.createElement('td');
      const wrap = document.createElement('div');
      wrap.className = 'actions-row';
      if (d.status === 'ACTIVE') {
        const bDec = document.createElement('button');
        bDec.className = 'secondary';
        bDec.type = 'button';
        bDec.textContent = 'Decrypt';
        bDec.addEventListener('click', async () => {
          try {
            const res = await api('GET', `/api/vault/${d.id}/decrypt`);
            showToast(`Decrypted (${res.document.sizeBytes} bytes)`);
          } catch (err) {
            showToast(err.message);
          }
        });
        wrap.appendChild(bDec);
      }
      actCell.appendChild(wrap);
      tr.appendChild(actCell);
      tbody.appendChild(tr);
    }
  }

  async function downloadText(url, filename) {
    try {
      const res = await fetch(url, { headers: { 'X-API-Key': apiKey } });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const blob = await res.blob();
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = filename;
      a.click();
      showToast(`Exported ${filename}`);
    } catch (err) {
      showToast(err.message);
    }
  }

  // Navigation
  document.querySelectorAll('.nav-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
      document.querySelectorAll('.view').forEach((v) => v.classList.remove('active'));
      btn.classList.add('active');
      const target = document.getElementById(btn.dataset.view);
      if (target) target.classList.add('active');
    });
  });

  document.getElementById('role-select').addEventListener('change', (ev) => {
    apiKey = ev.target.value;
    loadAll();
  });
  document.getElementById('btn-refresh').addEventListener('click', loadAll);

  document.getElementById('btn-run-radar').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/radar/run', {});
      showToast(`Radar NI2P1 issued: ${res.snapshot.passCount} PASS / ${res.snapshot.blockedCount} BLOCKED`);
      loadAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('btn-rotate-jwks').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/keys/rotate', {});
      showToast(`Rotated Ed25519 JWKS: ${res.activeKid}`);
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('btn-classify-preview').addEventListener('click', async () => {
    try {
      const out = await api('POST', '/api/classify-preview', {
        sector: document.getElementById('ent-sector').value,
        employees: Number(document.getElementById('ent-employees').value),
        annualTurnoverEurCents: document.getElementById('ent-turnover').value,
        balanceSheetEurCents: document.getElementById('ent-balance').value,
      });
      document.getElementById('classify-preview-out').textContent = JSON.stringify(out, null, 2);
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('entity-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await api('POST', '/api/entities', {
        name: document.getElementById('ent-name').value,
        lei: document.getElementById('ent-lei').value,
        memberState: document.getElementById('ent-ms').value,
        sector: document.getElementById('ent-sector').value,
        employees: Number(document.getElementById('ent-employees').value),
        annualTurnoverEurCents: document.getElementById('ent-turnover').value,
        balanceSheetEurCents: document.getElementById('ent-balance').value,
      });
      showToast('Entity registered');
      loadAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('assessment-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await api('POST', '/api/assessments', {
        entityId: document.getElementById('asm-entity').value,
        cycleLabel: document.getElementById('asm-cycle').value,
      });
      showToast('Art. 21 draft assessment created');
      loadAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('director-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await api('POST', '/api/board/directors', {
        entityId: document.getElementById('dir-entity').value,
        fullName: document.getElementById('dir-name').value,
        title: document.getElementById('dir-title').value,
        email: document.getElementById('dir-email').value,
      });
      showToast('Director registered');
      loadAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('resolution-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await api('POST', '/api/board/resolutions', {
        entityId: document.getElementById('res-entity').value,
        resolutionRef: document.getElementById('res-ref').value,
        approvedBudgetEurCents: document.getElementById('res-budget').value,
      });
      showToast('Board resolution drafted');
      loadAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('incident-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await api('POST', '/api/incidents', {
        entityId: document.getElementById('inc-entity').value,
        title: document.getElementById('inc-title').value,
        vector: document.getElementById('inc-vector').value,
        financialLossEurCents: document.getElementById('inc-loss').value,
        serviceDowntimeMinutes: Number(document.getElementById('inc-downtime').value),
        affectedUsers: Number(document.getElementById('inc-users').value),
      });
      showToast('CSIRT incident opened');
      loadAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('supplier-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await api('POST', '/api/suppliers', {
        entityId: document.getElementById('sup-entity').value,
        name: document.getElementById('sup-name').value,
        serviceCategory: document.getElementById('sup-cat').value,
        criticality: document.getElementById('sup-crit').value,
      });
      showToast('Direct supplier registered');
      loadAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('vault-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const entityId = document.getElementById('vlt-entity').value;
      const ent = cachedEntities.find((e) => e.id === entityId);
      await api('POST', '/api/vault', {
        entityId,
        memberState: ent ? ent.memberState : 'DE',
        title: document.getElementById('vlt-title').value,
        content: document.getElementById('vlt-content').value,
      });
      showToast('Encrypted & stored in 7-yr vault');
      loadAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('btn-rotate-kek').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/vault/rotate-kek', {});
      showToast(`Vault KEK rotated to v${res.kekVersion}`);
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('btn-freeze-toggle').addEventListener('click', async () => {
    try {
      await api('POST', '/api/governance/freeze', {
        scope: 'DE',
        active: !deFrozen,
        reason: 'BSI Supervisory Inspection Hold',
      });
      showToast(deFrozen ? 'DE supervisory freeze cleared' : 'DE supervisory freeze enabled');
      loadAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('btn-exp-entities').addEventListener('click', () => downloadText('/api/exports/entities.csv', 'nis2-entities.csv'));
  document.getElementById('btn-exp-incidents').addEventListener('click', () => downloadText('/api/exports/incidents.csv', 'nis2-incidents.csv'));
  document.getElementById('btn-exp-suppliers').addEventListener('click', () => downloadText('/api/exports/suppliers.csv', 'nis2-suppliers.csv'));
  document.getElementById('btn-exp-board').addEventListener('click', () => downloadText('/api/exports/board.csv', 'nis2-board.csv'));
  document.getElementById('btn-exp-audit').addEventListener('click', () => downloadText('/api/exports/audit.csv', 'nis2-audit.csv'));
  document.getElementById('btn-exp-forensic').addEventListener('click', () => downloadText('/api/exports/forensic-bundle.json', 'nis2-forensic-bundle.json'));

  loadCatalog().then(loadAll);
})();
