'use strict';

(function initDoraStudio() {
  const roleSelect = document.getElementById('roleSelect');
  const actorIdInput = document.getElementById('actorIdInput');
  const statusBanner = document.getElementById('statusBanner');
  const viewTitle = document.getElementById('viewTitle');

  const VIEW_TITLES = {
    overview: 'Overview & Concentration Radar',
    entities: 'EU Financial Entities & Critical Functions (B_01 / B_06)',
    contracts: 'ICT Third-Party Providers & Art. 30 Contracts (B_02 / B_05)',
    roi: 'ESA ITS Register of Information (RoI) Studio',
    incidents: 'DORA Art. 19 Major ICT Incidents (4h / 72h / 30d)',
    tlpt: 'Art. 26 TIBER-EU TLPT & Resilience Gate',
    vault: '5-Year AES-256-GCM Vault, Portal & Webhooks',
  };

  let currentFreeze = false;

  function setStatus(msg) {
    statusBanner.textContent = msg;
  }

  function authHeaders() {
    return {
      'Content-Type': 'application/json',
      'x-role': roleSelect.value,
      'x-actor-id': actorIdInput.value.trim() || 'studio_user',
    };
  }

  async function api(method, url, body) {
    const opts = { method, headers: authHeaders() };
    if (body !== undefined) opts.body = JSON.stringify(body);
    const res = await fetch(url, opts);
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return data;
  }

  function el(tag, text, className) {
    const node = document.createElement(tag);
    if (text !== undefined && text !== null) node.textContent = String(text);
    if (className) node.className = className;
    return node;
  }

  function formatEur(cents) {
    return `EUR ${(Number(cents || 0) / 100).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
  }

  function switchView(name) {
    document.querySelectorAll('.nav-btn').forEach((b) => {
      b.classList.toggle('active', b.dataset.view === name);
    });
    document.querySelectorAll('.view-panel').forEach((p) => {
      p.classList.toggle('active', p.id === `view-${name}`);
    });
    viewTitle.textContent = VIEW_TITLES[name] || 'DORAForge';
  }

  document.getElementById('navList').addEventListener('click', (e) => {
    const btn = e.target.closest('.nav-btn');
    if (btn && btn.dataset.view) switchView(btn.dataset.view);
  });

  async function loadAll() {
    try {
      const [overview, entities, functions, contracts, roi, incidents, tlpt, vault, audit] = await Promise.all([
        api('GET', '/api/overview'),
        api('GET', '/api/entities'),
        api('GET', '/api/functions'),
        api('GET', '/api/contracts'),
        api('GET', '/api/roi'),
        api('GET', '/api/incidents'),
        api('GET', '/api/tlpt'),
        api('GET', '/api/vault'),
        api('GET', '/api/audit'),
      ]);

      currentFreeze = Boolean(overview.governance && overview.governance.globalFreeze);
      renderOverview(overview, audit);
      renderEntities(entities.items || [], functions.items || []);
      renderContracts(contracts.items || []);
      renderRoi(roi.items || []);
      renderIncidents(incidents.items || []);
      renderTlpt(tlpt.items || []);
      renderVault(vault.items || []);

      if (roleSelect.value === 'ADMIN' || roleSelect.value === 'DORA_CRO' || roleSelect.value === 'ICT_RISK_LEAD') {
        const invites = await api('GET', '/api/portal/invites');
        renderInvites(invites.items || []);
      }
      setStatus(`Synced (${roleSelect.value} / scope ${overview.memberStateScope}). Global Freeze: ${currentFreeze ? 'ACTIVE' : 'OFF'}`);
    } catch (err) {
      setStatus(`Error: ${err.message}`);
    }
  }

  function renderOverview(ov, audit) {
    const grid = document.getElementById('kpiGrid');
    const c = ov.counts;
    const cards = [
      ['EU Entities', c.entities],
      ['CIF Contracts Compliant', `${c.compliantCifContracts}/${c.cifContracts}`],
      ['CIF Concentration HHI', `${ov.concentration.hhiBps} bps`],
      ['Sealed ESA RoI', c.sealedRoiFilings],
      ['Major Incidents', `${c.openMajorIncidents} open / ${c.majorIncidents}`],
      ['Sealed TLPT', c.sealedTlptExercises],
    ];
    grid.replaceChildren(
      ...cards.map(([label, val]) => {
        const card = el('div', null, 'kpi-card');
        card.append(el('div', label, 'kpi-label'), el('div', val, 'kpi-value'));
        return card;
      })
    );

    const concBox = document.getElementById('concentrationSummary');
    const summaryPre = el(
      'pre',
      JSON.stringify(
        {
          band: ov.concentration.concentrationBand,
          hhiBps: ov.concentration.hhiBps,
          maxSingleProviderShareBps: ov.concentration.maxSingleProviderShareBps,
          fourthPartyDependencies: ov.concentration.fourthPartyDependencies,
          alerts: ov.concentration.alerts,
        },
        null,
        2
      ),
      'mono-box'
    );
    concBox.replaceChildren(summaryPre);

    const auditBox = document.getElementById('auditSummary');
    const auditPre = el('pre', JSON.stringify(audit.verification, null, 2), 'mono-box');
    auditBox.replaceChildren(auditPre);
  }

  function renderEntities(entities, functions) {
    const et = document.getElementById('entitiesTable');
    et.replaceChildren(
      ...entities.map((e) => {
        const tr = el('tr');
        tr.append(
          el('td', e.id),
          el('td', e.name),
          el('td', e.lei),
          el('td', e.entityType),
          el('td', e.esa),
          el('td', e.memberState)
        );
        return tr;
      })
    );
    const ft = document.getElementById('functionsTable');
    ft.replaceChildren(
      ...functions.map((f) => {
        const tr = el('tr');
        tr.append(
          el('td', f.id),
          el('td', f.entityId),
          el('td', f.name),
          el('td', f.criticality),
          el('td', `${f.rtoMinutes}m / ${f.rpoMinutes}m`)
        );
        return tr;
      })
    );
  }

  function renderContracts(contracts) {
    const tbody = document.getElementById('contractsTable');
    tbody.replaceChildren(
      ...contracts.map((c) => {
        const tr = el('tr');
        const actionTd = el('td');
        if (c.status !== 'VERIFIED') {
          const btn = el('button', 'Verify SoD', 'btn btn-secondary');
          btn.addEventListener('click', async () => {
            try {
              await api('POST', `/api/contracts/${c.id}/verify`);
              setStatus(`Verified contract ${c.contractRef}`);
              loadAll();
            } catch (err) {
              setStatus(`Verify blocked: ${err.message}`);
            }
          });
          actionTd.append(btn);
        } else {
          actionTd.textContent = 'Verified';
        }
        tr.append(
          el('td', c.contractRef),
          el('td', c.entityId),
          el('td', c.providerId),
          el('td', c.supportsCif ? 'CIF' : 'NON-CIF'),
          el('td', formatEur(c.annualSpendCents)),
          el('td', c.lintResult && c.lintResult.compliant ? 'PASS' : 'FAIL'),
          el('td', c.status),
          actionTd
        );
        return tr;
      })
    );
  }

  function renderRoi(filings) {
    const tbody = document.getElementById('roiTable');
    tbody.replaceChildren(
      ...filings.map((f) => {
        const tr = el('tr');
        const act = el('td');
        if (f.status !== 'SEALED') {
          const btn = el('button', 'Seal DRRI1', 'btn');
          btn.addEventListener('click', async () => {
            try {
              await api('POST', `/api/roi/${f.id}/seal`);
              setStatus(`Sealed ESA RoI ${f.reportingPeriod}`);
              loadAll();
            } catch (err) {
              setStatus(`Seal blocked: ${err.message}`);
            }
          });
          act.append(btn);
        } else {
          const link = el('a', 'XML', 'btn btn-secondary');
          link.href = `/api/roi/${f.id}/xml`;
          link.target = '_blank';
          act.append(link);
        }
        tr.append(
          el('td', f.id),
          el('td', f.reportingPeriod),
          el('td', f.maintainingEntityLei),
          el('td', f.esa),
          el('td', f.roiPackage ? f.roiPackage.B_02_01_contracts.length : 0),
          el('td', f.roiPackage ? `${f.roiPackage.B_07_01_assessments.hhiBps} bps` : '-'),
          el('td', f.status),
          act
        );
        return tr;
      })
    );
  }

  function renderIncidents(incidents) {
    const tbody = document.getElementById('incidentsTable');
    tbody.replaceChildren(
      ...incidents.map((inc) => {
        const tr = el('tr');
        const act = el('td');
        if (inc.isMajor && inc.status !== 'CERTIFIED_FINAL') {
          const nextStage = !inc.stages.initial
            ? 'INITIAL_4H'
            : !inc.stages.intermediate
              ? 'INTERMEDIATE_72H'
              : !inc.stages.final
                ? 'FINAL_30D'
                : null;
          if (nextStage) {
            const btn = el('button', `Submit ${nextStage}`, 'btn btn-secondary');
            btn.addEventListener('click', async () => {
              try {
                await api('POST', `/api/incidents/${inc.id}/stages`, { stage: nextStage });
                setStatus(`Submitted ${nextStage} for ${inc.id}`);
                loadAll();
              } catch (err) {
                setStatus(`Stage error: ${err.message}`);
              }
            });
            act.append(btn);
          } else {
            const btn = el('button', 'Certify DRIN1', 'btn');
            btn.addEventListener('click', async () => {
              try {
                await api('POST', `/api/incidents/${inc.id}/certify`);
                setStatus(`Certified incident ${inc.id} with DRIN1`);
                loadAll();
              } catch (err) {
                setStatus(`Certify error: ${err.message}`);
              }
            });
            act.append(btn);
          }
        } else {
          act.textContent = inc.certificate ? inc.certificate.prefix : 'Logged';
        }
        tr.append(
          el('td', inc.id),
          el('td', inc.title),
          el('td', inc.classification),
          el('td', inc.deadlines ? inc.deadlines.initialDueAt.slice(0, 16) : '-'),
          el('td', formatEur(inc.estimatedLossCents)),
          el('td', inc.status),
          act
        );
        return tr;
      })
    );
  }

  function renderTlpt(items) {
    const tbody = document.getElementById('tlptTable');
    tbody.replaceChildren(
      ...items.map((t) => {
        const tr = el('tr');
        const act = el('td');
        if (t.status !== 'SEALED') {
          const btn = el('button', 'Seal DRTL1', 'btn');
          btn.addEventListener('click', async () => {
            try {
              await api('POST', `/api/tlpt/${t.id}/seal`);
              setStatus(`Sealed TLPT ${t.exerciseRef}`);
              loadAll();
            } catch (err) {
              setStatus(`TLPT seal error: ${err.message}`);
            }
          });
          act.append(btn);
        } else {
          act.textContent = 'DRTL1 Sealed';
        }
        tr.append(
          el('td', t.exerciseRef),
          el('td', t.entityId),
          el('td', t.testerLei),
          el('td', t.openCriticalFindings),
          el('td', t.nextDueAt ? t.nextDueAt.slice(0, 10) : '-'),
          el('td', t.status),
          act
        );
        return tr;
      })
    );
  }

  function renderVault(items) {
    const tbody = document.getElementById('vaultTable');
    tbody.replaceChildren(
      ...items.map((d) => {
        const tr = el('tr');
        tr.append(
          el('td', d.id),
          el('td', d.title),
          el('td', d.memberState),
          el('td', d.legalHold ? 'LOCKED' : 'NO'),
          el('td', d.status)
        );
        return tr;
      })
    );
  }

  function renderInvites(items) {
    const tbody = document.getElementById('portalInvitesTable');
    tbody.replaceChildren(
      ...items.map((inv) => {
        const tr = el('tr');
        const act = el('td');
        if (inv.status === 'ACTIVE') {
          const btn = el('button', 'Revoke', 'btn btn-danger');
          btn.addEventListener('click', async () => {
            await api('POST', `/api/portal/invites/${inv.id}/revoke`);
            setStatus(`Revoked portal invite ${inv.id}`);
            loadAll();
          });
          act.append(btn);
        } else {
          act.textContent = 'Revoked';
        }
        tr.append(el('td', inv.id), el('td', inv.partnerName), el('td', inv.partnerRole), el('td', inv.status), act);
        return tr;
      })
    );
  }

  document.getElementById('btnRefresh').addEventListener('click', loadAll);
  roleSelect.addEventListener('change', loadAll);

  document.getElementById('btnRunRadar').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/radar/run', { force: false });
      setStatus(`Posture Radar DRPS1 issued — Resilience Score: ${res.resilienceScore}/100`);
      loadAll();
    } catch (err) {
      setStatus(`Radar error: ${err.message}`);
    }
  });

  document.getElementById('btnCheckGate').addEventListener('click', async () => {
    try {
      const entityId = document.getElementById('gateEntityInput').value.trim();
      const contractId = document.getElementById('gateContractInput').value.trim();
      const params = new URLSearchParams();
      if (entityId) params.set('entityId', entityId);
      if (contractId) params.set('contractId', contractId);
      const gate = await api('GET', `/api/dora-gate?${params.toString()}`);
      document.getElementById('gateOutput').textContent = JSON.stringify(gate, null, 2);
    } catch (err) {
      document.getElementById('gateOutput').textContent = err.message;
    }
  });

  document.getElementById('btnToggleFreeze').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/governance/freeze', {
        frozen: !currentFreeze,
        reason: 'Studio Supervisory Freeze Toggle',
      });
      currentFreeze = Boolean(res.globalFreeze);
      setStatus(`Global Supervisory Freeze is now ${currentFreeze ? 'ACTIVE' : 'OFF'}`);
      loadAll();
    } catch (err) {
      setStatus(`Freeze error: ${err.message}`);
    }
  });

  document.getElementById('btnRotateKeys').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/keys/rotate', {});
      setStatus(`Rotated Ed25519 JWKS — active kid: ${res.activeKid}`);
    } catch (err) {
      setStatus(`Rotate keys error: ${err.message}`);
    }
  });

  document.getElementById('btnRotateKek').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/vault/rotate-kek', {});
      setStatus(`Vault KEK rotated to v${res.kekVersion}`);
      loadAll();
    } catch (err) {
      setStatus(`KEK rotate error: ${err.message}`);
    }
  });

  document.getElementById('formEntity').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await api('POST', '/api/entities', Object.fromEntries(fd.entries()));
      e.target.reset();
      setStatus('Registered EU financial entity.');
      loadAll();
    } catch (err) {
      setStatus(`Entity error: ${err.message}`);
    }
  });

  document.getElementById('formFunction').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const body = Object.fromEntries(fd.entries());
    body.rtoMinutes = Number(body.rtoMinutes || 60);
    try {
      await api('POST', '/api/functions', body);
      setStatus('Registered function.');
      loadAll();
    } catch (err) {
      setStatus(`Function error: ${err.message}`);
    }
  });

  document.getElementById('formProvider').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await api('POST', '/api/providers', Object.fromEntries(fd.entries()));
      e.target.reset();
      setStatus('Registered ICT provider.');
      loadAll();
    } catch (err) {
      setStatus(`Provider error: ${err.message}`);
    }
  });

  document.getElementById('formContract').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const raw = Object.fromEntries(fd.entries());
    const allTrue = {
      serviceDescription: true,
      dataLocations: true,
      dataProtectionAndAvailability: true,
      slaTargets: true,
      incidentAssistance: true,
      cooperationWithAuthorities: true,
      terminationRights: true,
      securityTrainingAwareness: true,
      unrestrictedAuditRights: true,
      subcontractingApprovalAndFlowdown: true,
      exitStrategyAndTransitionPeriod: true,
      tlptParticipationClause: true,
      businessContinuityTesting: true,
      noticePeriodForMaterialChanges: true,
    };
    try {
      await api('POST', '/api/contracts', {
        ...raw,
        supportsCif: raw.supportsCif === 'true',
        clauses: allTrue,
        dataStorageCountries: ['DE'],
      });
      setStatus('Registered draft ICT contract.');
      loadAll();
    } catch (err) {
      setStatus(`Contract error: ${err.message}`);
    }
  });

  document.getElementById('formRoi').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await api('POST', '/api/roi', Object.fromEntries(fd.entries()));
      setStatus('Compiled ESA RoI draft filing.');
      loadAll();
    } catch (err) {
      setStatus(`RoI error: ${err.message}`);
    }
  });

  document.getElementById('formIncident').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const raw = Object.fromEntries(fd.entries());
    try {
      await api('POST', '/api/incidents', {
        entityId: raw.entityId,
        title: raw.title,
        criticalServicesAffected: true,
        maliciousUnauthorizedAccess: raw.maliciousUnauthorizedAccess === 'true',
        clientsAffectedCount: Number(raw.clientsAffectedCount || 0),
        serviceDowntimeMinutes: Number(raw.serviceDowntimeMinutes || 0),
        estimatedLossCents: String(raw.estimatedLossCents || '0'),
        affectedMemberStates: ['DE', 'NL'],
      });
      setStatus('Logged Art. 19 ICT incident.');
      loadAll();
    } catch (err) {
      setStatus(`Incident error: ${err.message}`);
    }
  });

  document.getElementById('formTlpt').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await api('POST', '/api/tlpt', Object.fromEntries(fd.entries()));
      setStatus('Recorded TIBER-EU TLPT exercise.');
      loadAll();
    } catch (err) {
      setStatus(`TLPT error: ${err.message}`);
    }
  });

  document.getElementById('formVault').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await api('POST', '/api/vault', Object.fromEntries(fd.entries()));
      e.target.reset();
      setStatus('Encrypted & stored DORA vault document.');
      loadAll();
    } catch (err) {
      setStatus(`Vault error: ${err.message}`);
    }
  });

  document.getElementById('formPortalInvite').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      const inv = await api('POST', '/api/portal/invites', Object.fromEntries(fd.entries()));
      setStatus(`Created Portal Invite: ${inv.id}`);
      loadAll();
    } catch (err) {
      setStatus(`Invite error: ${err.message}`);
    }
  });

  loadAll();
})();
