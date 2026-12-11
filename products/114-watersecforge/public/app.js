'use strict';

(function () {
  const apiKeyInput = document.getElementById('apiKeyInput');
  const esigPinInput = document.getElementById('esigPinInput');
  const toastBar = document.getElementById('toastBar');

  function showToast(msg, isError = false) {
    toastBar.textContent = msg;
    toastBar.className = isError ? 'toast error' : 'toast';
    setTimeout(() => {
      toastBar.className = 'toast hidden';
    }, 4500);
  }

  function makeCell(text) {
    const td = document.createElement('td');
    td.textContent = text === null || text === undefined ? '' : String(text);
    return td;
  }

  function makeBadgeCell(text, tone) {
    const td = document.createElement('td');
    const span = document.createElement('span');
    span.className = `badge badge-${tone}`;
    span.textContent = String(text);
    td.appendChild(span);
    return td;
  }

  async function api(method, path, body) {
    const headers = { 'X-API-Key': apiKeyInput.value.trim() };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(path, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let data = null;
    try {
      data = JSON.parse(text);
    } catch {
      data = text;
    }
    if (!res.ok) {
      throw new Error((data && data.error) || `HTTP ${res.status}`);
    }
    return data;
  }

  function switchView(viewName) {
    document.querySelectorAll('.view-section').forEach((sec) => {
      sec.classList.toggle('hidden', sec.id !== `view-${viewName}`);
    });
    document.querySelectorAll('#sidebarNav .nav-btn').forEach((btn) => {
      btn.classList.toggle('active', btn.getAttribute('data-view') === viewName);
    });
  }

  document.querySelectorAll('#sidebarNav .nav-btn').forEach((btn) => {
    btn.addEventListener('click', () => switchView(btn.getAttribute('data-view')));
  });

  function renderKpis(ov) {
    const grid = document.getElementById('kpiGrid');
    const items = [
      ['Utilities in Scope', ov.totalUtilities],
      ['EPA AWIA Cleared (PASS)', ov.utilitiesPassed],
      ['Blocked / Frozen', `${ov.utilitiesBlocked} / ${ov.utilitiesFrozen}`],
      ['Chem-Dosing & OT Assets', ov.totalOtAssets],
      ['Open 24h Incidents', ov.openIncidents],
      ['BWA & SDWA Exposure', ov.totalExposureFormatted],
    ];
    grid.replaceChildren(
      ...items.map(([label, val]) => {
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
  }

  function renderOverviewGates(ov) {
    const tbody = document.getElementById('overviewGatesBody');
    const rows = (ov.utilityGates || []).map((g) => {
      const tr = document.createElement('tr');
      const tone = g.decision === 'PASS' ? 'pass' : g.decision === 'FROZEN' ? 'frozen' : 'blocked';
      const actTd = document.createElement('td');
      actTd.className = 'actions-cell';

      const certBtn = document.createElement('button');
      certBtn.type = 'button';
      certBtn.textContent = 'Certify WSUT1';
      certBtn.addEventListener('click', async () => {
        try {
          const out = await api('POST', `/api/utilities/${encodeURIComponent(g.utilityId)}/certify`, {
            esigPin: esigPinInput.value.trim(),
            signatureMeaning: 'AWIA_SDWA_UTILITY_CERTIFIED',
          });
          showToast(`Issued WSUT1 certificate (kid: ${out.kid}) for ${g.utilityName}`);
          await loadAll();
        } catch (err) {
          showToast(err.message, true);
        }
      });

      const dossierBtn = document.createElement('button');
      dossierBtn.type = 'button';
      dossierBtn.className = 'secondary';
      dossierBtn.textContent = 'EPA Dossier';
      dossierBtn.addEventListener('click', async () => {
        try {
          const bundle = await api('GET', `/api/utilities/${encodeURIComponent(g.utilityId)}/epa-dossier`);
          showToast(`Compiled EPA Dossier (${bundle.schema}) — ${bundle.controls.length} controls, audit valid=${bundle.auditChainVerification.valid}`);
        } catch (err) {
          showToast(err.message, true);
        }
      });

      actTd.append(certBtn, dossierBtn);
      tr.append(
        makeCell(g.utilityName),
        makeCell(g.pwsid),
        makeCell(`${g.awiaTier} (${Number(g.populationServed).toLocaleString()})`),
        makeCell(g.epaRegion),
        makeCell(`${g.controlsVerified}/${g.controlsTotal} (${g.controlScorePct}%)`),
        makeBadgeCell(g.decision, tone),
        makeCell(g.exposure.totalExposureFormatted),
        actTd
      );
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  function renderControls(controls) {
    const tbody = document.getElementById('controlsBody');
    const rows = (controls || []).map((c) => {
      const tr = document.createElement('tr');
      const tone = c.status === 'VERIFIED' ? 'pass' : c.status === 'FAILED' ? 'blocked' : 'warn';
      const actTd = document.createElement('td');
      if (c.status !== 'VERIFIED') {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.textContent = 'Mark Verified';
        btn.addEventListener('click', async () => {
          try {
            await api('PATCH', `/api/controls/${encodeURIComponent(c.id)}`, {
              status: 'VERIFIED',
              evidenceSummary: 'Verified in WaterSecForge Command Studio',
            });
            showToast(`Control ${c.code} verified`);
            await loadAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        actTd.appendChild(btn);
      } else {
        actTd.textContent = 'Verified';
      }
      tr.append(
        makeCell(c.utilityId),
        makeCell(c.code),
        makeCell(c.pillar),
        makeCell(c.title),
        makeBadgeCell(c.status, tone),
        actTd
      );
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  function renderAssets(assets) {
    const tbody = document.getElementById('assetsBody');
    const rows = (assets || []).map((a) => {
      const tr = document.createElement('tr');
      const flags = [
        a.noDirectInternetExposure ? 'NO-INET' : 'EXPOSED!',
        a.hardwareDosingInterlockVerified ? 'INTERLOCK' : 'NO-INTERLOCK',
        a.phishingResistantMfa ? 'MFA' : 'NO-MFA',
        a.passiveOtMonitoringActive ? 'IDS' : 'NO-IDS',
      ].join(' / ');
      const tone = a.approvalStatus === 'APPROVED' ? 'pass' : 'warn';
      const actTd = document.createElement('td');
      if (a.approvalStatus !== 'APPROVED') {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.textContent = 'Approve WSOT1';
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/assets/${encodeURIComponent(a.id)}/approve`, {
              esigPin: esigPinInput.value.trim(),
              signatureMeaning: 'CHEM_DOSING_PLC_INTERLOCK_APPROVED',
            });
            showToast(`Approved Water OT Asset ${a.name}`);
            await loadAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        actTd.appendChild(btn);
      } else {
        actTd.textContent = 'Signed WSOT1';
      }
      tr.append(
        makeCell(`${a.name} (${a.assetType})`),
        makeCell(a.utilityId),
        makeCell(`L${a.purdueLevel}`),
        makeCell(flags),
        makeBadgeCell(a.approvalStatus, tone),
        actTd
      );
      return tr;
    });
    tbody.replaceChildren(...rows);
  }

  function renderSurveysAndIntegrators(surveys, integrators, waivers) {
    const sBody = document.getElementById('surveysBody');
    sBody.replaceChildren(
      ...(surveys || []).map((s) => {
        const tr = document.createElement('tr');
        const tone = s.status === 'APPROVED' ? 'pass' : 'warn';
        tr.append(
          makeCell(s.title),
          makeCell(s.stage),
          makeCell(`${s.rraAgeDays}d / 1825d`),
          makeCell(`${s.manualSwitchoverMinutes}m`),
          makeCell(String(s.significantDeficienciesCount)),
          makeBadgeCell(s.status, tone)
        );
        return tr;
      })
    );

    const ivBody = document.getElementById('integratorsWaiversBody');
    const combined = [
      ...(integrators || []).map((v) => ({
        name: `${v.vendorName} (${v.productLine})`,
        scope: v.utilityId,
        type: 'SCADA_INTEGRATOR',
        status: v.status,
      })),
      ...(waivers || []).map((w) => ({
        name: `${w.waivedRef}: ${w.justification}`,
        scope: w.utilityId,
        type: 'EPA_COMPLIANCE_SCHEDULE',
        status: w.status,
      })),
    ];
    ivBody.replaceChildren(
      ...combined.map((row) => {
        const tr = document.createElement('tr');
        tr.append(
          makeCell(row.name),
          makeCell(row.scope),
          makeCell(row.type),
          makeBadgeCell(row.status, row.status === 'APPROVED' ? 'pass' : 'warn')
        );
        return tr;
      })
    );
  }

  function renderIncidentsAndAccess(incidents, accessItems) {
    const incBody = document.getElementById('incidentsBody');
    incBody.replaceChildren(
      ...(incidents || []).map((inc) => {
        const tr = document.createElement('tr');
        const ev = inc.evaluation || {};
        const clockText = ev.cisaWaterIsacOverdue ? `BREACHED (${ev.elapsedHours}h)` : `${ev.hoursRemaining24h}h left`;
        const actTd = document.createElement('td');
        if (inc.status !== 'CLOSED') {
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.textContent = 'Notify 24h CISA/EPA';
          btn.addEventListener('click', async () => {
            try {
              await api('POST', `/api/incidents/${encodeURIComponent(inc.id)}/notify`, {
                cisaWaterIsacNotified: true,
                epaPrimacyNotified: true,
                manualFallbackSafeWaterVerified: true,
              });
              showToast(`Filed 24h CISA/WaterISAC & EPA Primacy notice for ${inc.id}`);
              await loadAll();
            } catch (err) {
              showToast(err.message, true);
            }
          });
          actTd.appendChild(btn);
        } else {
          actTd.textContent = 'Closed WSIN1';
        }
        tr.append(
          makeCell(inc.category),
          makeCell(inc.utilityId),
          makeBadgeCell(inc.severity, inc.severity === 'CRITICAL' ? 'blocked' : 'warn'),
          makeCell(clockText),
          makeCell(inc.manualFallbackSafeWaterVerified ? 'VERIFIED' : 'UNVERIFIED'),
          makeBadgeCell(inc.status, inc.status === 'CLOSED' ? 'pass' : 'blocked'),
          actTd
        );
        return tr;
      })
    );

    const accBody = document.getElementById('accessBody');
    accBody.replaceChildren(
      ...(accessItems || []).map((m) => {
        const tr = document.createElement('tr');
        tr.append(
          makeCell(m.title),
          makeCell(m.kind),
          makeCell(m.utilityId),
          makeCell(m.cveId || m.vendorName || '-'),
          makeBadgeCell(m.status, m.status === 'APPROVED' || m.status === 'PATCHED' ? 'pass' : 'warn')
        );
        return tr;
      })
    );
  }

  function renderVaultAndPortal(vaultData, invites) {
    const vBody = document.getElementById('vaultBody');
    vBody.replaceChildren(
      ...(vaultData.records || []).map((r) => {
        const tr = document.createElement('tr');
        tr.append(
          makeCell(r.title),
          makeCell(r.artifactType),
          makeCell(`${r.retentionMonths} mo`),
          makeCell(r.legalHold ? 'LEGAL HOLD' : 'NONE'),
          makeBadgeCell(r.shredded ? 'SHREDDED' : 'ENCRYPTED', r.shredded ? 'blocked' : 'pass')
        );
        return tr;
      })
    );

    const iBody = document.getElementById('invitesBody');
    iBody.replaceChildren(
      ...(invites || []).map((inv) => {
        const tr = document.createElement('tr');
        tr.append(
          makeCell(inv.inviteCode),
          makeCell(inv.portalRole),
          makeCell(inv.organization),
          makeCell(inv.utilityId),
          makeBadgeCell(inv.status, inv.status === 'ACTIVE' ? 'pass' : 'blocked')
        );
        return tr;
      })
    );
  }

  function renderGovernance(jwks, webhooksData, auditData) {
    const summary = document.getElementById('governanceSummary');
    const activeKids = (jwks.keys || []).map((k) => `${k.kid} (${k.status})`).join(', ');
    summary.textContent = `Active JWKS: ${activeKids} | Webhooks: ${(webhooksData.webhooks || []).length} | Deliveries: ${(webhooksData.deliveries || []).length}`;

    const aBody = document.getElementById('auditBody');
    aBody.replaceChildren(
      ...(auditData.auditLog || []).slice(0, 30).map((a) => {
        const tr = document.createElement('tr');
        tr.append(
          makeCell(a.seq),
          makeCell(a.action),
          makeCell(`${a.actorId} (${a.actorRole})`),
          makeCell(`${a.resourceType}:${a.resourceId}`),
          makeCell(a.summary)
        );
        return tr;
      })
    );
  }

  async function loadAll() {
    try {
      const [ov, ctrls, assets, surveys, ints, wavs, incs, acc, vault, invs, jwks, whs, audit] =
        await Promise.all([
          api('GET', '/api/overview'),
          api('GET', '/api/controls'),
          api('GET', '/api/assets'),
          api('GET', '/api/surveys'),
          api('GET', '/api/integrators'),
          api('GET', '/api/waivers'),
          api('GET', '/api/incidents'),
          api('GET', '/api/access'),
          api('GET', '/api/vault'),
          api('GET', '/api/portal/invites'),
          api('GET', '/.well-known/jwks.json'),
          api('GET', '/api/webhooks'),
          api('GET', '/api/audit'),
        ]);
      renderKpis(ov);
      renderOverviewGates(ov);
      renderControls(ctrls.controls);
      renderAssets(assets.assets);
      renderSurveysAndIntegrators(surveys.surveys, ints.integrators, wavs.waivers);
      renderIncidentsAndAccess(incs.incidents, acc.items);
      renderVaultAndPortal(vault, invs.invites);
      renderGovernance(jwks, whs, audit);
    } catch (err) {
      showToast(err.message, true);
    }
  }

  document.getElementById('connectBtn').addEventListener('click', loadAll);
  document.getElementById('refreshAllBtn').addEventListener('click', loadAll);

  document.getElementById('runRadarBtn').addEventListener('click', async () => {
    try {
      const out = await api('POST', '/api/radar/run', {});
      showToast(`Utility Posture Radar complete: ${out.alertsCount} alerts, exposure ${out.totalExposureFormatted}`);
      await loadAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('utilityForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const res = await api('POST', '/api/utilities', {
        name: document.getElementById('utilName').value.trim(),
        operatorName: document.getElementById('utilOperator').value.trim(),
        pwsid: document.getElementById('utilPwsid').value.trim(),
        npdesPermitId: document.getElementById('utilNpdes').value.trim(),
        populationServed: Number(document.getElementById('utilPop').value),
        utilityDomain: document.getElementById('utilDomain').value,
        epaRegion: document.getElementById('utilRegion').value,
      });
      showToast(`Registered ${res.utility.name} (${res.utility.pwsid}) with 12 AWIA controls`);
      await loadAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('exportAssetsCsvBtn').addEventListener('click', async () => {
    try {
      const csv = await api('GET', '/api/exports/assets.csv');
      const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'watersecforge-ot-assets.csv';
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('exportIncidentsCsvBtn').addEventListener('click', async () => {
    try {
      const csv = await api('GET', '/api/exports/incidents.csv');
      const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'watersecforge-incidents.csv';
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('rotateKekBtn').addEventListener('click', async () => {
    try {
      const out = await api('POST', '/api/vault/rotate-kek', {});
      showToast(`Rotated Vault KEK to ${out.newKekId} (${out.rewrapped} DEKs rewrapped)`);
      await loadAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('rotateJwksBtn').addEventListener('click', async () => {
    try {
      const out = await api('POST', '/api/keys/rotate', {});
      showToast(`Rotated Ed25519 signing key to ${out.activeKid}`);
      await loadAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('verifyAuditBtn').addEventListener('click', async () => {
    try {
      const out = await api('GET', '/api/audit/verify');
      showToast(`Audit chain valid=${out.valid} (${out.count} entries, head ${String(out.headHash || '').slice(0, 14)}...)`);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  loadAll();
})();
