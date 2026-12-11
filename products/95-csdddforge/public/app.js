'use strict';

(function initCsdddStudio() {
  const roleSelect = document.getElementById('roleSelect');
  const actorInput = document.getElementById('actorInput');
  const statusBanner = document.getElementById('statusBanner');

  function setStatus(msg) {
    statusBanner.textContent = msg;
  }

  function actorHeaders() {
    return {
      'x-role': roleSelect.value,
      'x-actor-id': actorInput.value.trim() || 'cso_primary',
    };
  }

  async function api(method, reqPath, body) {
    const headers = actorHeaders();
    const init = { method, headers };
    if (body !== undefined) {
      headers['content-type'] = 'application/json';
      init.body = JSON.stringify(body);
    }
    const res = await fetch(reqPath, init);
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return data;
  }

  function clearEl(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function makeTable(headers, rowNodes) {
    const table = document.createElement('table');
    const thead = document.createElement('thead');
    const trHead = document.createElement('tr');
    for (const h of headers) {
      const th = document.createElement('th');
      th.textContent = h;
      trHead.appendChild(th);
    }
    thead.appendChild(trHead);
    table.appendChild(thead);
    const tbody = document.createElement('tbody');
    for (const cells of rowNodes) {
      const tr = document.createElement('tr');
      for (const cell of cells) {
        const td = document.createElement('td');
        if (cell instanceof Node) {
          td.appendChild(cell);
        } else {
          td.textContent = String(cell === null || cell === undefined ? '' : cell);
        }
        tr.appendChild(td);
      }
      tbody.appendChild(tr);
    }
    table.appendChild(tbody);
    return table;
  }

  function badge(text, cls) {
    const span = document.createElement('span');
    span.className = `badge ${cls}`;
    span.textContent = text;
    return span;
  }

  function actionBtn(label, onClick) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'secondary';
    btn.textContent = label;
    btn.addEventListener('click', onClick);
    return btn;
  }

  async function refreshAll() {
    try {
      const [overview, entRes, supRes, impRes, grvRes, ctpRes, stmtRes, vltRes, wavRes, invRes, whRes, audRes] =
        await Promise.all([
          api('GET', '/api/overview'),
          api('GET', '/api/entities'),
          api('GET', '/api/suppliers'),
          api('GET', '/api/impacts'),
          api('GET', '/api/grievances'),
          api('GET', '/api/climate-plans'),
          api('GET', '/api/statements'),
          api('GET', '/api/vault'),
          api('GET', '/api/waivers'),
          api('GET', '/api/portal/invites').catch(() => ({ invites: [] })),
          api('GET', '/api/webhooks').catch(() => ({ webhooks: [], deliveries: [] })),
          api('GET', '/api/audit'),
        ]);

      renderKpis(overview);
      renderEntities(entRes.entities || [], overview.gateSummaries || []);
      renderSuppliers(supRes.suppliers || []);
      renderImpacts(impRes.impacts || []);
      renderGrievances(grvRes.grievances || []);
      renderClimate(ctpRes.climatePlans || []);
      renderStatements(stmtRes.statements || []);
      renderVault(vltRes);
      renderInvites(invRes.invites || []);
      renderWaivers(wavRes.waivers || []);
      renderWebhooks(whRes.webhooks || []);
      renderAudit(audRes);
      setStatus(`Synced live state as ${roleSelect.value} (${actorInput.value})`);
    } catch (err) {
      setStatus(`Error: ${err.message}`);
    }
  }

  function renderKpis(overview) {
    const grid = document.getElementById('kpiGrid');
    clearEl(grid);
    const c = overview.counts || {};
    const items = [
      ['Entities', c.entities],
      ['Verified Suppliers', `${c.verifiedSuppliers}/${c.suppliers}`],
      ['Open Zero-Tol Impacts', c.openZeroToleranceImpacts],
      ['Grievances', c.grievances],
      ['Certified 1.5°C Plans', c.certifiedClimatePlans],
      ['Sealed Statements', c.sealedStatements],
    ];
    for (const [label, val] of items) {
      const card = document.createElement('div');
      card.className = 'kpi-card';
      const l = document.createElement('div');
      l.className = 'kpi-label';
      l.textContent = label;
      const v = document.createElement('div');
      v.className = 'kpi-val';
      v.textContent = String(val ?? 0);
      card.appendChild(l);
      card.appendChild(v);
      grid.appendChild(card);
    }
  }

  function renderEntities(entities, gates) {
    const wrap = document.getElementById('entitiesTableWrap');
    clearEl(wrap);
    const gateMap = new Map(gates.map((g) => [g.entityId, g]));
    const rows = entities.map((e) => {
      const g = gateMap.get(e.id);
      const dec = g ? g.decision : 'UNKNOWN';
      return [
        e.id,
        e.name,
        e.lei,
        e.memberState,
        e.scope.csdddWave,
        e.scope.lksgInScope ? 'LkSG YES' : 'NO',
        badge(dec, dec === 'PASS' ? 'badge-pass' : 'badge-block'),
      ];
    });
    wrap.appendChild(makeTable(['ID', 'Entity', 'LEI', 'MS', 'CSDDD Wave', 'LkSG', 'Gate'], rows));
  }

  function renderSuppliers(suppliers) {
    const wrap = document.getElementById('suppliersTableWrap');
    clearEl(wrap);
    const rows = suppliers.map((s) => {
      const btn =
        s.status !== 'VERIFIED'
          ? actionBtn('Verify (SoD)', async () => {
              try {
                await api('POST', `/api/suppliers/${encodeURIComponent(s.id)}/verify`, {});
                await refreshAll();
              } catch (err) {
                setStatus(`Verify blocked: ${err.message}`);
              }
            })
          : badge('VERIFIED', 'badge-pass');
      return [
        s.supplierRef,
        s.name,
        s.countryCode,
        s.isSme ? 'SME' : 'LARGE',
        badge(s.contractLint.compliant ? 'COMPLIANT' : 'VIOLATION', s.contractLint.compliant ? 'badge-pass' : 'badge-block'),
        btn,
      ];
    });
    wrap.appendChild(makeTable(['Ref', 'Supplier', 'Country', 'Size', 'Art. 10 Lint', 'Action'], rows));
  }

  function renderImpacts(impacts) {
    const wrap = document.getElementById('impactsTableWrap');
    clearEl(wrap);
    const rows = impacts.map((im) => {
      const act =
        im.status !== 'REMEDIATED_VERIFIED'
          ? actionBtn('Verify CAP (CSDD1)', async () => {
              try {
                await api('POST', `/api/impacts/${encodeURIComponent(im.id)}/verify`, {});
                await refreshAll();
              } catch (err) {
                setStatus(`CAP verify blocked: ${err.message}`);
              }
            })
          : badge('CSDD1 VERIFIED', 'badge-pass');
      return [
        im.id,
        im.rightCode,
        `${im.priorityTier} (${im.priorityScoreBps} bps)`,
        im.status,
        im.cap.status,
        act,
      ];
    });
    wrap.appendChild(makeTable(['ID', 'Right', 'Art. 9 Priority', 'Status', 'CAP', 'Action'], rows));
  }

  function renderGrievances(grievances) {
    const wrap = document.getElementById('grievancesTableWrap');
    clearEl(wrap);
    const rows = grievances.map((g) => {
      const btn =
        g.status !== 'RESOLVED'
          ? actionBtn('Acknowledge', async () => {
              try {
                await api('PATCH', `/api/grievances/${encodeURIComponent(g.id)}`, { action: 'ACKNOWLEDGE' });
                await refreshAll();
              } catch (err) {
                setStatus(`Grievance update failed: ${err.message}`);
              }
            })
          : badge('RESOLVED', 'badge-pass');
      return [
        g.id,
        g.stakeholderType,
        g.rightCode,
        g.retaliationReported ? badge('RETALIATION', 'badge-block') : badge('PROTECTED', 'badge-pass'),
        g.status,
        btn,
      ];
    });
    wrap.appendChild(makeTable(['ID', 'Stakeholder', 'Right', 'Protection', 'Status', 'Action'], rows));
  }

  function renderClimate(plans) {
    const wrap = document.getElementById('climateTableWrap');
    clearEl(wrap);
    const rows = plans.map((p) => {
      const btn =
        p.status !== 'CERTIFIED'
          ? actionBtn('Certify (CSCT1)', async () => {
              try {
                await api('POST', `/api/climate-plans/${encodeURIComponent(p.id)}/certify`, {});
                await refreshAll();
              } catch (err) {
                setStatus(`Certify failed: ${err.message}`);
              }
            })
          : badge('CSCT1 CERTIFIED', 'badge-pass');
      return [
        p.id,
        p.title,
        `${p.evaluation.targetsBps['2030']} bps`,
        `${p.evaluation.targetsBps['2050']} bps`,
        badge(p.evaluation.parisAligned15C ? '1.5C ALIGNED' : 'NON-ALIGNED', p.evaluation.parisAligned15C ? 'badge-pass' : 'badge-block'),
        btn,
      ];
    });
    wrap.appendChild(makeTable(['ID', 'Plan', '2030 Target', '2050 Target', 'Paris 1.5°C', 'Action'], rows));
  }

  function renderStatements(statements) {
    const wrap = document.getElementById('statementsTableWrap');
    clearEl(wrap);
    const rows = statements.map((st) => {
      const box = document.createElement('div');
      box.className = 'btn-row';
      if (st.status !== 'SEALED') {
        box.appendChild(
          actionBtn('Seal (CSST1)', async () => {
            try {
              await api('POST', `/api/statements/${encodeURIComponent(st.id)}/seal`, {});
              await refreshAll();
            } catch (err) {
              setStatus(`Seal blocked: ${err.message}`);
            }
          })
        );
      } else {
        box.appendChild(badge('CSST1 SEALED', 'badge-pass'));
      }
      const xmlLink = document.createElement('a');
      xmlLink.className = 'secondary';
      xmlLink.href = `/api/statements/${encodeURIComponent(st.id)}/xml`;
      xmlLink.textContent = 'XML';
      xmlLink.target = '_blank';
      xmlLink.rel = 'noopener';
      box.appendChild(xmlLink);
      return [st.id, st.entityId, st.reportingYear, st.blockers.length, st.status, box];
    });
    wrap.appendChild(makeTable(['ID', 'Entity', 'Year', 'Blockers', 'Status', 'Action'], rows));
  }

  function renderVault(vltRes) {
    const wrap = document.getElementById('vaultTableWrap');
    clearEl(wrap);
    const rows = (vltRes.documents || []).map((d) => [
      d.id,
      d.entityId,
      d.docType,
      d.title,
      d.legalHold ? 'LEGAL_HOLD' : d.status,
      `v${d.kekVersionAtWrite}`,
    ]);
    wrap.appendChild(makeTable(['ID', 'Entity', 'Type', 'Title', 'Status', 'KEK'], rows));
  }

  function renderInvites(invites) {
    const wrap = document.getElementById('invitesTableWrap');
    clearEl(wrap);
    const rows = invites.map((i) => [i.id, i.entityId, i.partnerRole, i.partnerName, i.status]);
    wrap.appendChild(makeTable(['Invite ID', 'Entity', 'Role', 'Partner', 'Status'], rows));
  }

  function renderWaivers(waivers) {
    const wrap = document.getElementById('waiversTableWrap');
    clearEl(wrap);
    const rows = waivers.map((w) => [w.id, w.entityId, w.ruleCode, w.status, w.expiresAt]);
    wrap.appendChild(makeTable(['Waiver ID', 'Entity', 'Rule', 'Status', 'Expires'], rows));
  }

  function renderWebhooks(webhooks) {
    const wrap = document.getElementById('webhooksTableWrap');
    clearEl(wrap);
    const rows = webhooks.map((w) => [w.id, w.name, w.url, w.active ? 'ACTIVE' : 'OFF']);
    wrap.appendChild(makeTable(['Webhook ID', 'Name', 'URL', 'Status'], rows));
  }

  function renderAudit(audRes) {
    const wrap = document.getElementById('auditWrap');
    clearEl(wrap);
    const p = document.createElement('p');
    p.textContent = `Audit Chain Integrity: ${audRes.integrity.valid ? 'VERIFIED' : 'BROKEN'} (${audRes.integrity.count} entries)`;
    wrap.appendChild(p);
  }

  // Navigation switching
  for (const btn of document.querySelectorAll('.nav-btn')) {
    btn.addEventListener('click', () => {
      for (const b of document.querySelectorAll('.nav-btn')) b.classList.remove('active');
      for (const v of document.querySelectorAll('.view')) v.classList.remove('active');
      btn.classList.add('active');
      const target = document.getElementById(`view-${btn.dataset.view}`);
      if (target) target.classList.add('active');
    });
  }

  document.getElementById('refreshBtn').addEventListener('click', refreshAll);
  roleSelect.addEventListener('change', refreshAll);

  document.getElementById('runRadarBtn').addEventListener('click', async () => {
    try {
      await api('POST', '/api/radar/run', { force: false });
      await refreshAll();
    } catch (err) {
      setStatus(`Radar error: ${err.message}`);
    }
  });

  document.getElementById('rotateKeysBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/keys/rotate', {});
      setStatus(`Rotated Ed25519 JWKS active kid: ${res.activeKid}`);
    } catch (err) {
      setStatus(`Key rotation failed: ${err.message}`);
    }
  });

  document.getElementById('rotateKekBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/vault/rotate-kek', {});
      setStatus(`Rotated Vault KEK to v${res.kekVersion}`);
      await refreshAll();
    } catch (err) {
      setStatus(`KEK rotate failed: ${err.message}`);
    }
  });

  document.getElementById('entityForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await api('POST', '/api/entities', {
        name: document.getElementById('entName').value,
        lei: document.getElementById('entLei').value,
        memberState: document.getElementById('entMs').value,
        employeeCount: Number(document.getElementById('entEmp').value),
        globalTurnoverEurCents: document.getElementById('entTurnover').value,
      });
      await refreshAll();
    } catch (err) {
      setStatus(`Entity error: ${err.message}`);
    }
  });

  document.getElementById('supplierForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const isSme = document.getElementById('supIsSme').value === 'true';
      await api('POST', '/api/suppliers', {
        entityId: document.getElementById('supEntityId').value,
        supplierRef: document.getElementById('supRef').value,
        name: document.getElementById('supName').value,
        countryCode: document.getElementById('supCountry').value,
        isSme,
        smeAuditCostBorneByBuyer: true,
        clauses: {
          codeOfConductCascade: true,
          independentThirdPartyVerification: true,
          capCooperationClause: true,
          grievanceAccessNotice: true,
          nonRetaliationGuarantee: true,
          fairSmeCostSharing: true,
        },
      });
      await refreshAll();
    } catch (err) {
      setStatus(`Supplier error: ${err.message}`);
    }
  });

  document.getElementById('impactForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await api('POST', '/api/impacts', {
        entityId: document.getElementById('impEntityId').value,
        supplierId: document.getElementById('impSupplierId').value || null,
        rightCode: document.getElementById('impRightCode').value,
        summary: document.getElementById('impSummary').value,
        remediationProvisionEurCents: document.getElementById('impProvision').value || '0',
      });
      await refreshAll();
    } catch (err) {
      setStatus(`Impact error: ${err.message}`);
    }
  });

  document.getElementById('climateForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const t2030 = Number(document.getElementById('ctp2030').value);
      const t2050 = Number(document.getElementById('ctp2050').value);
      await api('POST', '/api/climate-plans', {
        entityId: document.getElementById('ctpEntityId').value,
        title: document.getElementById('ctpTitle').value,
        baseScope1Tonnes: '8000',
        baseScope2Tonnes: '4000',
        baseScope3Tonnes: document.getElementById('ctpS3').value,
        target2030Bps: t2030,
        target2035Bps: Math.round((t2030 * 3 + t2050) / 4),
        target2040Bps: Math.round((t2030 + t2050) / 2),
        target2045Bps: Math.round((t2030 + t2050 * 3) / 4),
        target2050Bps: t2050,
        decarbCapexEurCents: document.getElementById('ctpCapex').value,
        fossilFuelPhaseOutDisclosed: true,
        boardOversightAssigned: true,
      });
      await refreshAll();
    } catch (err) {
      setStatus(`Climate plan error: ${err.message}`);
    }
  });

  document.getElementById('statementForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await api('POST', '/api/statements', {
        entityId: document.getElementById('stmtEntityId').value,
        reportingYear: Number(document.getElementById('stmtYear').value),
      });
      await refreshAll();
    } catch (err) {
      setStatus(`Statement error: ${err.message}`);
    }
  });

  document.getElementById('vaultForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await api('POST', '/api/vault', {
        entityId: document.getElementById('vltEntityId').value,
        title: document.getElementById('vltTitle').value,
        content: document.getElementById('vltContent').value,
      });
      await refreshAll();
    } catch (err) {
      setStatus(`Vault error: ${err.message}`);
    }
  });

  document.getElementById('inviteForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await api('POST', '/api/portal/invites', {
        entityId: document.getElementById('invEntityId').value,
        partnerRole: document.getElementById('invRole').value,
        partnerName: document.getElementById('invName').value,
        supplierId: document.getElementById('invSupplierId').value || null,
        pin: document.getElementById('invPin').value,
      });
      await refreshAll();
    } catch (err) {
      setStatus(`Invite error: ${err.message}`);
    }
  });

  if (typeof EventSource !== 'undefined') {
    const sse = new EventSource('/api/events');
    sse.addEventListener('connected', () => {
      setStatus('Live SSE telemetry connected');
    });
  }

  refreshAll();
})();
