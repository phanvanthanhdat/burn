'use strict';

(function () {
  const state = {
    activeView: 'overview',
  };

  function getApiKey() {
    return document.getElementById('apiKeyInput').value.trim();
  }

  function getEsigPin() {
    return document.getElementById('esigPinInput').value.trim();
  }

  function showToast(msg, isError = false) {
    const bar = document.getElementById('toastBar');
    bar.textContent = msg;
    bar.className = isError ? 'toast error' : 'toast';
    setTimeout(() => {
      bar.className = 'toast hidden';
    }, 4500);
  }

  async function api(method, route, body) {
    const headers = { 'X-API-Key': getApiKey() };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(route, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let json = null;
    try {
      json = JSON.parse(text);
    } catch {
      json = null;
    }
    if (!res.ok) {
      throw new Error((json && json.error) || `HTTP ${res.status}`);
    }
    return json !== null ? json : text;
  }

  function td(text) {
    const el = document.createElement('td');
    el.textContent = text === null || text === undefined ? '' : String(text);
    return el;
  }

  function badge(text, kind) {
    const span = document.createElement('span');
    span.className = `badge badge-${kind}`;
    span.textContent = text;
    return span;
  }

  function statusKind(status) {
    const s = String(status || '').toUpperCase();
    if (s === 'PASS' || s === 'VERIFIED' || s === 'APPROVED' || s === 'CLOSED' || s === 'PATCHED' || s === 'ACTIVE') return 'pass';
    if (s === 'FROZEN') return 'frozen';
    if (s === 'BLOCKED' || s === 'FAILED' || s === 'OPEN' || s === 'NON_COMPLIANT') return 'blocked';
    return 'warn';
  }

  function btn(label, className, onClick) {
    const b = document.createElement('button');
    b.type = 'button';
    b.textContent = label;
    if (className) b.className = className;
    b.addEventListener('click', onClick);
    return b;
  }

  function setActiveView(view) {
    state.activeView = view;
    document.querySelectorAll('.sidebar .nav-btn').forEach((b) => {
      b.classList.toggle('active', b.getAttribute('data-view') === view);
    });
    document.querySelectorAll('.view-section').forEach((s) => {
      s.classList.toggle('hidden', s.id !== `view-${view}`);
    });
  }

  async function loadOverview() {
    const ov = await api('GET', '/api/overview');
    const kpis = [
      ['Facilities in Scope', ov.totalFacilities],
      ['CFATS/RMP Cleared (PASS)', ov.facilitiesPassed],
      ['Blocked / Frozen', `${ov.facilitiesBlocked} / ${ov.facilitiesFrozen}`],
      ['IEC 61511 SIS / OT Assets', ov.totalSisAssets],
      ['Open 15m/24h Incidents', ov.openIncidents],
      ['Shutdown & CAA/CFATS Exposure', ov.totalExposureFormatted],
    ];
    const grid = document.getElementById('kpiGrid');
    grid.replaceChildren(
      ...kpis.map(([label, val]) => {
        const card = document.createElement('div');
        card.className = 'kpi-card';
        const l = document.createElement('div');
        l.className = 'kpi-label';
        l.textContent = label;
        const v = document.createElement('div');
        v.className = 'kpi-value';
        v.textContent = String(val);
        card.append(l, v);
        return card;
      })
    );

    const tbody = document.getElementById('overviewGatesBody');
    tbody.replaceChildren(
      ...(ov.facilityGates || []).map((g) => {
        const tr = document.createElement('tr');
        const decCell = document.createElement('td');
        decCell.append(badge(g.decision, statusKind(g.decision)));
        const actCell = document.createElement('td');
        actCell.className = 'actions-cell';
        actCell.append(
          btn('Certify (CSFC1)', '', async () => {
            try {
              const out = await api('POST', `/api/facilities/${encodeURIComponent(g.facilityId)}/certify`, {
                esigPin: getEsigPin(),
                signatureMeaning: 'CFATS_RMP_FACILITY_CERTIFIED',
              });
              showToast(`Issued CSFC1 readiness certificate (kid ${out.kid})`);
              await refreshAll();
            } catch (err) {
              showToast(err.message, true);
            }
          }),
          btn('RMP Dossier HTML', 'secondary', async () => {
            try {
              const html = await api('GET', `/api/facilities/${encodeURIComponent(g.facilityId)}/rmp-dossier.html`);
              const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
              const url = URL.createObjectURL(blob);
              window.open(url, '_blank', 'noopener');
            } catch (err) {
              showToast(err.message, true);
            }
          })
        );
        tr.append(
          td(`${g.facilityName} (${g.facilityId})`),
          td(g.epaRmpFormatted || g.epaRmpId),
          td(`${g.primaryCoiCas} • ${g.cfatsTier}`),
          td(g.chemRegion),
          td(`${g.controlsVerified}/${g.controlsTotal} (${g.controlScorePct}%)`),
          decCell,
          td(g.exposure.totalExposureFormatted),
          actCell
        );
        return tr;
      })
    );
  }

  async function loadControls() {
    const data = await api('GET', '/api/controls');
    const tbody = document.getElementById('controlsBody');
    tbody.replaceChildren(
      ...(data.controls || []).map((c) => {
        const tr = document.createElement('tr');
        const stCell = document.createElement('td');
        stCell.append(badge(c.status, statusKind(c.status)));
        const actCell = document.createElement('td');
        if (c.status !== 'VERIFIED') {
          actCell.append(
            btn('Verify', 'secondary', async () => {
              try {
                await api('PATCH', `/api/controls/${encodeURIComponent(c.id)}`, {
                  status: 'VERIFIED',
                  evidenceSummary: `Verified via Command Studio (${c.code})`,
                });
                showToast(`Verified control ${c.code}`);
                await refreshAll();
              } catch (err) {
                showToast(err.message, true);
              }
            })
          );
        }
        tr.append(td(c.facilityId), td(c.code), td(c.pillar), td(c.title), stCell, actCell);
        return tr;
      })
    );
  }

  async function loadSisAssets() {
    const data = await api('GET', '/api/sis-assets');
    const tbody = document.getElementById('sisBody');
    tbody.replaceChildren(
      ...(data.sisAssets || []).map((a) => {
        const tr = document.createElement('tr');
        const stCell = document.createElement('td');
        stCell.append(badge(a.approvalStatus, statusKind(a.approvalStatus)));
        const actCell = document.createElement('td');
        if (a.approvalStatus !== 'APPROVED') {
          actCell.append(
            btn('Approve (CSIS1)', '', async () => {
              try {
                await api('POST', `/api/sis-assets/${encodeURIComponent(a.id)}/approve`, {
                  esigPin: getEsigPin(),
                  signatureMeaning: 'IEC61511_SIS_AIRGAP_APPROVED',
                });
                showToast(`Approved SIS asset ${a.name}`);
                await refreshAll();
              } catch (err) {
                showToast(err.message, true);
              }
            })
          );
        }
        const posture = [
          a.bpcsSisAirGapped ? 'AIR-GAP OK' : 'SHARED BPCS/SIS',
          a.safetyPlcKeySwitchRunLocked ? 'KEY=RUN' : 'KEY=PROGRAM',
          a.unidirectionalDiodeOrDmz ? 'DIODE/DMZ' : 'NO DIODE',
          a.passiveOtDpiActive ? 'DPI ON' : 'DPI OFF',
        ].join(' | ');
        tr.append(td(a.name), td(a.facilityId), td(`${a.silLevel} / L${a.purdueLevel}`), td(posture), stCell, actCell);
        return tr;
      })
    );
  }

  async function loadPhaAndVendors() {
    const [phaData, vndData, wavData] = await Promise.all([
      api('GET', '/api/pha-reviews'),
      api('GET', '/api/vendors'),
      api('GET', '/api/waivers'),
    ]);

    const phaBody = document.getElementById('phaBody');
    phaBody.replaceChildren(
      ...(phaData.phaReviews || []).map((r) => {
        const tr = document.createElement('tr');
        const stCell = document.createElement('td');
        stCell.append(badge(r.status, statusKind(r.status)));
        tr.append(
          td(r.title),
          td(r.stage),
          td(r.rmpPhaAgeDays),
          td(r.esdSafeStateSeconds),
          td(r.unresolvedHighRiskLopaFindings),
          stCell
        );
        return tr;
      })
    );

    const combined = [
      ...(vndData.sisVendors || []).map((v) => ({
        name: `${v.vendorName} (${v.productLine})`,
        scope: v.facilityId,
        type: 'SIS/DCS Vendor',
        status: v.status,
      })),
      ...(wavData.waivers || []).map((w) => ({
        name: `${w.waivedRef} — ${w.justification}`,
        scope: w.facilityId,
        type: 'CFATS/RMP Waiver',
        status: w.status,
      })),
    ];

    const vwBody = document.getElementById('vendorsWaiversBody');
    vwBody.replaceChildren(
      ...combined.map((item) => {
        const tr = document.createElement('tr');
        const stCell = document.createElement('td');
        stCell.append(badge(item.status, statusKind(item.status)));
        tr.append(td(item.name), td(item.scope), td(item.type), stCell);
        return tr;
      })
    );
  }

  async function loadIncidentsAndMoc() {
    const [incData, mocData] = await Promise.all([
      api('GET', '/api/incidents'),
      api('GET', '/api/moc-patches'),
    ]);

    const incBody = document.getElementById('incidentsBody');
    incBody.replaceChildren(
      ...(incData.incidents || []).map((i) => {
        const tr = document.createElement('tr');
        const stCell = document.createElement('td');
        stCell.append(badge(i.status, statusKind(i.status)));
        const actCell = document.createElement('td');
        actCell.className = 'actions-cell';
        if (i.status !== 'CLOSED') {
          actCell.append(
            btn('Notify NRC/CISA', 'secondary', async () => {
              try {
                await api('POST', `/api/incidents/${encodeURIComponent(i.id)}/notify-regulators`, {
                  notifyNrcEpa: true,
                  notifyCisaCfats: true,
                  hardwiredEsdSafeStateVerified: true,
                });
                showToast(`Logged 15m NRC & 24h CISA notification for ${i.id}`);
                await refreshAll();
              } catch (err) {
                showToast(err.message, true);
              }
            }),
            btn('Close (CSIN1)', '', async () => {
              try {
                await api('POST', `/api/incidents/${encodeURIComponent(i.id)}/close`, {
                  esigPin: getEsigPin(),
                  signatureMeaning: 'NRC_CISA_CHEM_INCIDENT_CLOSED',
                  rootCause: 'Verified hardwired ESD safe state & locked Safety PLC key-switch in RUN',
                });
                showToast(`Closed incident ${i.id} with CSIN1 certificate`);
                await refreshAll();
              } catch (err) {
                showToast(err.message, true);
              }
            })
          );
        }
        const clockText = i.evaluation
          ? `${i.evaluation.elapsedHours}h elapsed (${i.evaluation.nrc15MinOverdue ? '15m NRC OVERDUE' : 'NRC OK'} / ${i.evaluation.cisaCfats24hOverdue ? '24h CISA OVERDUE' : 'CISA OK'})`
          : '';
        tr.append(
          td(i.category),
          td(i.facilityId),
          td(i.severity),
          td(clockText),
          td(i.hardwiredEsdSafeStateVerified ? 'VERIFIED' : 'PENDING'),
          stCell,
          actCell
        );
        return tr;
      })
    );

    const mocBody = document.getElementById('mocBody');
    mocBody.replaceChildren(
      ...(mocData.mocPatchItems || []).map((m) => {
        const tr = document.createElement('tr');
        const stCell = document.createElement('td');
        stCell.append(badge(m.status, statusKind(m.status)));
        tr.append(td(m.title), td(m.kind), td(m.facilityId), td(m.cveId || m.vendorName || ''), stCell);
        return tr;
      })
    );
  }

  async function loadVaultAndInvites() {
    const vaultData = await api('GET', '/api/vault');
    const vBody = document.getElementById('vaultBody');
    vBody.replaceChildren(
      ...(vaultData.records || []).map((r) => {
        const tr = document.createElement('tr');
        const stCell = document.createElement('td');
        stCell.append(badge(r.shredded ? 'SHREDDED' : 'SEALED CVI', r.shredded ? 'blocked' : 'pass'));
        tr.append(
          td(r.title),
          td(r.artifactType),
          td(`${r.retentionMonths} mo`),
          td(r.legalHold ? 'LEGAL HOLD' : 'None'),
          stCell
        );
        return tr;
      })
    );

    try {
      const invData = await api('GET', '/api/portal/invites');
      const iBody = document.getElementById('invitesBody');
      iBody.replaceChildren(
        ...(invData.invites || []).map((inv) => {
          const tr = document.createElement('tr');
          const stCell = document.createElement('td');
          stCell.append(badge(inv.status, statusKind(inv.status)));
          tr.append(td(inv.inviteCode), td(inv.portalRole), td(inv.organization), td(inv.facilityId), stCell);
          return tr;
        })
      );
    } catch {
      // non-admin actors may not have portal:admin
    }
  }

  async function loadGovernance() {
    const [jwks, auditData, auditVer] = await Promise.all([
      fetch('/.well-known/jwks.json').then((r) => r.json()),
      api('GET', '/api/audit'),
      api('GET', '/api/audit/verify'),
    ]);
    document.getElementById('governanceSummary').textContent =
      `Active/Previous Ed25519 JWKS Keys: ${(jwks.keys || []).map((k) => `${k.kid} (${k.status})`).join(', ')} | Audit Chain: ${auditVer.valid ? 'VALID' : 'BROKEN'} (${auditVer.count} entries)`;

    const aBody = document.getElementById('auditBody');
    aBody.replaceChildren(
      ...(auditData.auditLog || []).slice(0, 40).map((entry) => {
        const tr = document.createElement('tr');
        tr.append(td(entry.seq), td(entry.action), td(`${entry.actorId} (${entry.actorRole})`), td(entry.resourceId), td(entry.summary));
        return tr;
      })
    );
  }

  async function refreshAll() {
    try {
      await Promise.all([
        loadOverview(),
        loadControls(),
        loadSisAssets(),
        loadPhaAndVendors(),
        loadIncidentsAndMoc(),
        loadVaultAndInvites(),
        loadGovernance(),
      ]);
    } catch (err) {
      showToast(err.message, true);
    }
  }

  document.getElementById('sidebarNav').addEventListener('click', (ev) => {
    const target = ev.target.closest('button[data-view]');
    if (!target) return;
    setActiveView(target.getAttribute('data-view'));
  });

  document.getElementById('connectBtn').addEventListener('click', () => refreshAll());
  document.getElementById('refreshAllBtn').addEventListener('click', () => refreshAll());

  document.getElementById('runRadarBtn').addEventListener('click', async () => {
    try {
      const report = await api('POST', '/api/radar/run', {});
      showToast(`CSPR1 Posture Radar completed: ${report.facilitiesPassed}/${report.totalFacilities} PASS, ${report.alertsCount} alerts`);
      await refreshAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('facilityForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const res = await api('POST', '/api/facilities', {
        name: document.getElementById('facName').value.trim(),
        operatorName: document.getElementById('facOperator').value.trim(),
        epaRmpId: document.getElementById('facRmpId').value.trim(),
        primaryCoiCas: document.getElementById('facCas').value.trim(),
        coiQuantityLbs: Number(document.getElementById('facQty').value),
        facilityDomain: document.getElementById('facDomain').value,
        chemRegion: document.getElementById('facRegion').value,
      });
      showToast(`Registered ${res.facility.name} (${res.facility.cfatsTier}) with 12 CFATS/RMP controls`);
      await refreshAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  async function downloadCsv(route, filename) {
    try {
      const csv = await api('GET', route);
      const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = filename;
      a.click();
    } catch (err) {
      showToast(err.message, true);
    }
  }

  document.getElementById('exportSisCsvBtn').addEventListener('click', () =>
    downloadCsv('/api/exports/sis-assets.csv', 'chemsecforge-sis-assets.csv')
  );
  document.getElementById('exportIncidentsCsvBtn').addEventListener('click', () =>
    downloadCsv('/api/exports/incidents.csv', 'chemsecforge-incidents.csv')
  );

  document.getElementById('rotateKekBtn').addEventListener('click', async () => {
    try {
      const rot = await api('POST', '/api/vault/rotate-kek', {});
      showToast(`Rotated CVI Vault KEK to ${rot.newKekId} (${rot.rewrapped} DEKs re-wrapped)`);
      await refreshAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('rotateJwksBtn').addEventListener('click', async () => {
    try {
      const rot = await api('POST', '/api/keys/rotate', {});
      showToast(`Rotated active Ed25519 signing key to ${rot.activeKid}`);
      await refreshAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('verifyAuditBtn').addEventListener('click', async () => {
    try {
      const ver = await api('GET', '/api/audit/verify');
      showToast(`SHA-256 Audit Chain: ${ver.valid ? 'VALID' : 'BROKEN'} (${ver.count} entries)`);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  refreshAll();
})();
