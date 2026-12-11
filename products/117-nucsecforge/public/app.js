'use strict';

(function () {
  let facilitiesCache = [];

  function el(tag, attrs = {}, children = []) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (k === 'className') node.className = v;
      else if (k === 'text') node.textContent = v;
      else if (k.startsWith('on') && typeof v === 'function') node.addEventListener(k.slice(2).toLowerCase(), v);
      else node.setAttribute(k, String(v));
    }
    for (const child of children) {
      if (child === null || child === undefined) continue;
      node.append(typeof child === 'string' ? document.createTextNode(child) : child);
    }
    return node;
  }

  function getApiKey() {
    return document.getElementById('apiKeyInput').value.trim();
  }

  function getEsigPin() {
    return document.getElementById('esigPinInput').value.trim();
  }

  function setStatus(msg) {
    document.getElementById('statusBanner').textContent = msg;
  }

  async function api(method, url, body) {
    const headers = { 'X-API-Key': getApiKey() };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(url, {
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

  function badge(text, kind) {
    return el('span', { className: `badge ${kind}`, text });
  }

  function decisionBadge(dec) {
    if (dec === 'PASS') return badge('PASS', 'pass');
    if (dec === 'FROZEN') return badge('FROZEN', 'freeze');
    return badge(dec || 'BLOCKED', 'block');
  }

  function populateFacilitySelects() {
    const ids = [
      'controlFacilityFilter',
      'cdaFacilitySelect',
      'auditFacilitySelect',
      'pmmdFacilitySelect',
      'incFacilitySelect',
      'vendorFacilitySelect',
      'vaultFacilitySelect',
      'inviteFacilitySelect',
    ];
    for (const id of ids) {
      const sel = document.getElementById(id);
      if (!sel) continue;
      const prev = sel.value;
      const opts = facilitiesCache.map((f) =>
        el('option', { value: f.id, text: `${f.name} (${f.nrcDocketFormatted || f.nrcDocket})` })
      );
      if (id === 'controlFacilityFilter') {
        opts.unshift(el('option', { value: '', text: 'All Accessible Facilities' }));
      }
      sel.replaceChildren(...opts);
      if (prev && facilitiesCache.some((f) => f.id === prev)) sel.value = prev;
    }
  }

  function buildTable(headers, rows) {
    const thead = el('thead', {}, [el('tr', {}, headers.map((h) => el('th', { text: h })))]);
    const tbody = el('tbody', {}, rows.map((r) => el('tr', {}, r.map((cell) => el('td', {}, [cell])))));
    return el('table', {}, [thead, tbody]);
  }

  async function loadOverview() {
    const [me, ov, facRes] = await Promise.all([
      api('GET', '/api/me'),
      api('GET', '/api/overview'),
      api('GET', '/api/facilities'),
    ]);
    facilitiesCache = facRes.facilities || [];
    populateFacilitySelects();

    setStatus(`Connected as ${me.name} (${me.role}, scope: ${me.regionScope}) — ${ov.facilitiesPassed}/${ov.totalFacilities} nuclear facilities PASS`);

    const kpis = [
      ['Facilities Cleared', `${ov.facilitiesPassed} / ${ov.totalFacilities}`],
      ['Blocked / Frozen', `${ov.facilitiesBlocked} / ${ov.facilitiesFrozen}`],
      ['Registered CDAs', String(ov.totalCdaAssets)],
      ['Reactor Units', String(ov.totalReactorUnits)],
      ['Open 73.77 Events', String(ov.openIncidents)],
      ['20-Yr SGI Vault Docs', String(ov.vaultRecords)],
      ['Outage + NRC Exposure', ov.totalExposureFormatted],
    ];
    document.getElementById('kpiGrid').replaceChildren(
      ...kpis.map(([label, val]) =>
        el('div', { className: 'card' }, [
          el('div', { className: 'kpi-label', text: label }),
          el('div', { className: 'kpi-value', text: val }),
        ])
      )
    );

    const rows = (ov.facilityGates || []).map((g) => {
      const actions = el('div', { className: 'actions' }, [
        el('button', {
          type: 'button',
          className: 'secondary',
          text: 'Certify (NSFC1)',
          onClick: async () => {
            try {
              const out = await api('POST', `/api/facilities/${encodeURIComponent(g.facilityId)}/certify`, {
                esigPin: getEsigPin(),
                signatureMeaning: 'NRC_CSP_FACILITY_CERTIFIED',
              });
              setStatus(`Certified ${g.facilityId} with NSFC1 (kid: ${out.kid})`);
              await refreshAll();
            } catch (err) {
              setStatus(`Certify failed: ${err.message}`);
            }
          },
        }),
        el('button', {
          type: 'button',
          className: 'secondary',
          text: 'Dossier JSON',
          onClick: async () => {
            const d = await api('GET', `/api/facilities/${encodeURIComponent(g.facilityId)}/dossier`);
            setStatus(`Compiled ${d.schema} for ${g.facilityName} (${d.cdaAssets.length} CDAs, audit chain ${d.auditChainVerification.valid ? 'VALID' : 'BROKEN'})`);
          },
        }),
      ]);
      return [
        el('div', {}, [el('strong', { text: g.facilityName }), el('div', { className: 'mono muted', text: `${g.nrcDocketFormatted} | ${g.iaeaPrisId} | ${g.licenseNumber}` })]),
        el('span', { text: g.nuclearRegion }),
        decisionBadge(g.decision),
        el('span', { text: `${g.controlsVerified}/${g.controlsTotal} (${g.controlScorePct}%)` }),
        el('span', { text: String(g.blockers.length) }),
        el('span', { className: 'mono', text: g.exposure.totalExposureFormatted }),
        actions,
      ];
    });

    document.getElementById('facilityGateList').replaceChildren(
      buildTable(['Facility / Docket / PRIS', 'Region', 'Gate', 'Controls', 'Blockers', 'Exposure', 'Actions'], rows)
    );
  }

  async function loadControls() {
    const fid = document.getElementById('controlFacilityFilter').value;
    const res = await api('GET', fid ? `/api/controls?facilityId=${encodeURIComponent(fid)}` : '/api/controls');
    const rows = (res.controls || []).map((c) => [
      el('span', { className: 'mono', text: c.code }),
      el('span', { text: c.pillar }),
      el('span', { text: c.title }),
      c.status === 'VERIFIED' ? badge(c.status, 'pass') : badge(c.status, 'warn'),
      el('button', {
        type: 'button',
        className: 'secondary',
        text: c.status === 'VERIFIED' ? 'Mark In Progress' : 'Verify',
        onClick: async () => {
          try {
            await api('PATCH', `/api/controls/${encodeURIComponent(c.id)}`, {
              status: c.status === 'VERIFIED' ? 'IN_PROGRESS' : 'VERIFIED',
              evidenceSummary: 'Updated via NucSecForge Command Studio',
            });
            await refreshAll();
          } catch (err) {
            setStatus(`Control update failed: ${err.message}`);
          }
        },
      }),
    ]);
    document.getElementById('controlsTableWrap').replaceChildren(
      buildTable(['Code', 'Pillar', 'Requirement', 'Status', 'Action'], rows)
    );
  }

  async function loadCdas() {
    const res = await api('GET', '/api/cdas');
    const rows = (res.cdaAssets || []).map((a) => [
      el('div', {}, [el('strong', { text: a.name }), el('div', { className: 'mono muted', text: a.id })]),
      el('span', { text: `${a.dcsaLevel} / ${a.ssepFunction}` }),
      a.hardwareDataDiodeEnforced && a.zeroInboundConnectivity ? badge('DIODE OK', 'pass') : badge('AIR-GAP BREACH', 'block'),
      a.approvalStatus === 'APPROVED' ? badge('APPROVED', 'pass') : badge(a.approvalStatus, 'warn'),
      el('button', {
        type: 'button',
        className: 'secondary',
        text: 'Approve (NSCD1)',
        onClick: async () => {
          try {
            await api('POST', `/api/cdas/${encodeURIComponent(a.id)}/approve`, {
              esigPin: getEsigPin(),
              signatureMeaning: 'DCSA_CDA_ASSET_APPROVED',
            });
            setStatus(`Approved CDA ${a.id} with NSCD1`);
            await refreshAll();
          } catch (err) {
            setStatus(`CDA approval blocked: ${err.message}`);
          }
        },
      }),
    ]);
    document.getElementById('cdasTableWrap').replaceChildren(
      buildTable(['CDA Asset', 'DCSA / SSEP', 'Data Diode', 'Status', 'Action'], rows)
    );
  }

  async function loadAuditsAndPmmd() {
    const [audRes, pmmdRes] = await Promise.all([api('GET', '/api/audits'), api('GET', '/api/pmmd-changes')]);
    const audRows = (audRes.audits || []).map((a) => [
      el('span', { text: a.title }),
      el('span', { text: a.stage }),
      el('span', { text: `Inbound L4: ${a.level4DirectInboundPaths} | PMMD: ${a.pmmdDualKioskPassRatePct}%` }),
      a.status === 'APPROVED' ? badge('APPROVED', 'pass') : badge(a.status, 'warn'),
      el('button', {
        type: 'button',
        className: 'secondary',
        text: 'Approve (NSAU1)',
        onClick: async () => {
          try {
            await api('POST', `/api/audits/${encodeURIComponent(a.id)}/approve`, {
              esigPin: getEsigPin(),
              signatureMeaning: 'CSP_INSPECTION_AUDIT_APPROVED',
            });
            await refreshAll();
          } catch (err) {
            setStatus(`Audit approval blocked: ${err.message}`);
          }
        },
      }),
    ]);
    document.getElementById('auditsTableWrap').replaceChildren(
      buildTable(['Audit Title', 'Stage', 'Metrics', 'Status', 'Action'], audRows)
    );

    const pmmdRows = (pmmdRes.items || []).map((m) => [
      el('span', { text: m.title }),
      el('span', { text: m.kind }),
      m.evaluation && m.evaluation.compliant ? badge('COMPLIANT', 'pass') : badge(m.status, 'warn'),
      el('button', {
        type: 'button',
        className: 'secondary',
        text: 'Approve (NSPM1)',
        onClick: async () => {
          try {
            await api('POST', `/api/pmmd-changes/${encodeURIComponent(m.id)}/approve`, {
              esigPin: getEsigPin(),
              signatureMeaning: 'PMMD_KIOSK_CSIA_APPROVED',
            });
            await refreshAll();
          } catch (err) {
            setStatus(`PMMD/CSIA approval blocked: ${err.message}`);
          }
        },
      }),
    ]);
    document.getElementById('pmmdTableWrap').replaceChildren(
      buildTable(['Record', 'Kind', 'Status', 'Action'], pmmdRows)
    );
  }

  async function loadIncidents() {
    const res = await api('GET', '/api/incidents');
    const rows = (res.incidents || []).map((i) => [
      el('div', {}, [el('strong', { text: i.category }), el('div', { className: 'muted', text: i.summary })]),
      el('span', { text: i.notificationTier }),
      i.evaluation && i.evaluation.nrcClockOverdue ? badge('CLOCK BREACHED', 'block') : badge(i.status, i.status === 'CLOSED' ? 'pass' : 'warn'),
      el('div', { className: 'actions' }, [
        el('button', {
          type: 'button',
          className: 'secondary',
          text: 'Log NRC Notice',
          onClick: async () => {
            try {
              await api('POST', `/api/incidents/${encodeURIComponent(i.id)}/notify-nrc`, {
                ssepSafeShutdownVerified: true,
              });
              await refreshAll();
            } catch (err) {
              setStatus(`NRC notify failed: ${err.message}`);
            }
          },
        }),
        el('button', {
          type: 'button',
          className: 'secondary',
          text: 'Close (NSIN1)',
          onClick: async () => {
            try {
              await api('POST', `/api/incidents/${encodeURIComponent(i.id)}/close`, {
                esigPin: getEsigPin(),
                signatureMeaning: 'NRC_7377_INCIDENT_CLOSED',
              });
              await refreshAll();
            } catch (err) {
              setStatus(`Close failed: ${err.message}`);
            }
          },
        }),
      ]),
    ]);
    document.getElementById('incidentsTableWrap').replaceChildren(
      buildTable(['Incident', '73.77 Tier', 'Status', 'Actions'], rows)
    );
  }

  async function loadVendorsWaiversFreezes() {
    const [vRes, wRes, fRes] = await Promise.all([
      api('GET', '/api/vendors'),
      api('GET', '/api/waivers'),
      api('GET', '/api/freezes'),
    ]);
    document.getElementById('vendorsTableWrap').replaceChildren(
      buildTable(
        ['Vendor', 'Product Line', 'Part 21', 'Status', 'Action'],
        (vRes.vendors || []).map((v) => [
          el('span', { text: v.vendorName }),
          el('span', { text: v.productLine }),
          v.nrc10Cfr21Compliant ? badge('PART 21 OK', 'pass') : badge('MISSING', 'block'),
          v.status === 'APPROVED' ? badge('APPROVED', 'pass') : badge(v.status, 'warn'),
          el('button', {
            type: 'button',
            className: 'secondary',
            text: 'Approve (NSVN1)',
            onClick: async () => {
              try {
                await api('POST', `/api/vendors/${encodeURIComponent(v.id)}/approve`, {
                  esigPin: getEsigPin(),
                  signatureMeaning: 'CLASS1E_VENDOR_SUPPLY_APPROVED',
                });
                await refreshAll();
              } catch (err) {
                setStatus(`Vendor approval failed: ${err.message}`);
              }
            },
          }),
        ])
      )
    );

    document.getElementById('waiversTableWrap').replaceChildren(
      buildTable(
        ['Waiver ID', 'Ref', 'Status', 'Expires'],
        (wRes.waivers || []).map((w) => [
          el('span', { className: 'mono', text: w.id }),
          el('span', { text: w.waivedRef }),
          badge(w.status, w.status === 'APPROVED' ? 'pass' : 'warn'),
          el('span', { className: 'mono', text: w.expiresAt }),
        ])
      )
    );

    document.getElementById('freezesTableWrap').replaceChildren(
      buildTable(
        ['Scope', 'Reason', 'Active', 'Action'],
        (fRes.freezes || []).map((f) => [
          el('span', { className: 'mono', text: f.facilityId }),
          el('span', { text: f.reason }),
          f.active ? badge('ACTIVE', 'freeze') : badge('RELEASED', 'pass'),
          f.active
            ? el('button', {
                type: 'button',
                className: 'secondary',
                text: 'Release',
                onClick: async () => {
                  await api('POST', `/api/freezes/${encodeURIComponent(f.id)}/release`, {});
                  await refreshAll();
                },
              })
            : el('span', { className: 'muted', text: '-' }),
        ])
      )
    );
  }

  async function loadVaultPortalAudit() {
    const [vaultRes, invRes, audRes] = await Promise.all([
      api('GET', '/api/vault'),
      api('GET', '/api/portal/invites').catch(() => ({ invites: [] })),
      api('GET', '/api/audit-log'),
    ]);

    document.getElementById('vaultTableWrap').replaceChildren(
      buildTable(
        ['Title', 'Retention', 'Hold', 'Action'],
        (vaultRes.records || []).map((r) => [
          el('div', {}, [el('strong', { text: r.title }), el('div', { className: 'mono muted', text: `${r.id} | KEK ${r.kekId}` })]),
          el('span', { text: `${r.retentionMonths}m` }),
          r.legalHold ? badge('HOLD', 'warn') : badge(r.shredded ? 'SHREDDED' : 'SEALED', r.shredded ? 'block' : 'pass'),
          el('button', {
            type: 'button',
            className: 'secondary',
            text: 'Decrypt',
            onClick: async () => {
              try {
                const dec = await api('GET', `/api/vault/${encodeURIComponent(r.id)}/decrypt`);
                setStatus(`Decrypted SGI record ${r.id} (${dec.byteLength} bytes, SHA-256 verified)`);
              } catch (err) {
                setStatus(`Decrypt failed: ${err.message}`);
              }
            },
          }),
        ])
      )
    );

    document.getElementById('invitesTableWrap').replaceChildren(
      buildTable(
        ['Invite Code', 'Role', 'Status', 'Action'],
        (invRes.invites || []).map((i) => [
          el('span', { className: 'mono', text: i.inviteCode }),
          el('span', { text: i.portalRole }),
          badge(i.status, i.status === 'ACTIVE' ? 'pass' : 'block'),
          i.status === 'ACTIVE'
            ? el('button', {
                type: 'button',
                className: 'danger',
                text: 'Revoke',
                onClick: async () => {
                  await api('POST', `/api/portal/invites/${encodeURIComponent(i.id)}/revoke`, {});
                  await refreshAll();
                },
              })
            : el('span', { className: 'muted', text: '-' }),
        ])
      )
    );

    const ver = audRes.chainVerification || {};
    document.getElementById('auditChainStatus').textContent = `SHA-256 Chain: ${ver.valid ? 'VALID' : 'BROKEN'} (${ver.count || 0} entries, head ${(ver.headHash || '').slice(0, 16)}...)`;
    document.getElementById('auditLogTableWrap').replaceChildren(
      buildTable(
        ['Seq', 'Action', 'Actor', 'Summary'],
        (audRes.entries || []).slice(0, 25).map((e) => [
          el('span', { className: 'mono', text: String(e.seq) }),
          el('span', { className: 'mono', text: e.action }),
          el('span', { text: `${e.actorId} (${e.actorRole})` }),
          el('span', { text: e.summary }),
        ])
      )
    );
  }

  async function refreshAll() {
    try {
      await loadOverview();
      await Promise.all([
        loadControls(),
        loadCdas(),
        loadAuditsAndPmmd(),
        loadIncidents(),
        loadVendorsWaiversFreezes(),
        loadVaultPortalAudit(),
      ]);
    } catch (err) {
      setStatus(`Error: ${err.message}`);
    }
  }

  function formToObject(form) {
    const out = {};
    const fd = new FormData(form);
    for (const [k, v] of fd.entries()) out[k] = v;
    for (const cb of form.querySelectorAll('input[type="checkbox"]')) {
      out[cb.name] = cb.checked;
    }
    return out;
  }

  function wireEvents() {
    document.getElementById('tabBar').addEventListener('click', (e) => {
      const btn = e.target.closest('button[data-view]');
      if (!btn) return;
      for (const b of document.querySelectorAll('#tabBar button')) b.classList.remove('active');
      for (const v of document.querySelectorAll('.view')) v.classList.remove('active');
      btn.classList.add('active');
      document.getElementById(`view-${btn.dataset.view}`).classList.add('active');
    });

    document.getElementById('connectBtn').addEventListener('click', refreshAll);
    document.getElementById('reloadControlsBtn').addEventListener('click', loadControls);
    document.getElementById('controlFacilityFilter').addEventListener('change', loadControls);

    document.getElementById('runRadarBtn').addEventListener('click', async () => {
      try {
        const rep = await api('POST', '/api/radar/run', { force: true });
        document.getElementById('radarSummary').textContent = `Signed NSPR1 Radar (${rep.kid}): ${rep.alertsCount} alerts, exposure ${rep.totalExposureFormatted}`;
      } catch (err) {
        setStatus(`Radar failed: ${err.message}`);
      }
    });

    document.getElementById('rotateKeyBtn').addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/keys/rotate', {});
        setStatus(`Rotated Ed25519 signing key to ${res.kid} (${res.jwks.keys.length} active/previous JWKs)`);
      } catch (err) {
        setStatus(`Key rotation failed: ${err.message}`);
      }
    });

    document.getElementById('exportCdasCsvBtn').addEventListener('click', async () => {
      const csv = await api('GET', '/api/exports/cdas.csv');
      setStatus(`Exported CDAs CSV (${csv.length} chars, UTF-8 BOM + OWASP formula-neutralized)`);
    });

    document.getElementById('exportIncidentsCsvBtn').addEventListener('click', async () => {
      const csv = await api('GET', '/api/exports/incidents.csv');
      setStatus(`Exported NRC 73.77 Incidents CSV (${csv.length} chars, UTF-8 BOM + OWASP formula-neutralized)`);
    });

    document.getElementById('rotateKekBtn').addEventListener('click', async () => {
      const out = await api('POST', '/api/vault/rotate-kek', {});
      setStatus(`Rotated SGI Vault KEK to ${out.newKekId} (${out.rewrapped} DEKs rewrapped)`);
      await loadVaultPortalAudit();
    });

    document.getElementById('createFacilityForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const data = formToObject(e.target);
        const res = await api('POST', '/api/facilities', data);
        setStatus(`Registered facility ${res.facility.name} (${res.facility.nrcDocketFormatted})`);
        e.target.reset();
        await refreshAll();
      } catch (err) {
        setStatus(`Create facility failed: ${err.message}`);
      }
    });

    document.getElementById('createCdaForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const res = await api('POST', '/api/cdas', formToObject(e.target));
        setStatus(`Registered CDA ${res.cda.id}`);
        await refreshAll();
      } catch (err) {
        setStatus(`Register CDA failed: ${err.message}`);
      }
    });

    document.getElementById('createAuditForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const res = await api('POST', '/api/audits', formToObject(e.target));
        setStatus(`Submitted CSP audit ${res.audit.id}`);
        await refreshAll();
      } catch (err) {
        setStatus(`Submit audit failed: ${err.message}`);
      }
    });

    document.getElementById('createPmmdForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const res = await api('POST', '/api/pmmd-changes', formToObject(e.target));
        setStatus(`Logged PMMD/CSIA record ${res.item.id}`);
        await refreshAll();
      } catch (err) {
        setStatus(`PMMD/CSIA log failed: ${err.message}`);
      }
    });

    document.getElementById('createIncidentForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const res = await api('POST', '/api/incidents', formToObject(e.target));
        setStatus(`Logged 10 CFR 73.77 event ${res.incident.id}`);
        await refreshAll();
      } catch (err) {
        setStatus(`Incident log failed: ${err.message}`);
      }
    });

    document.getElementById('createVendorForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const res = await api('POST', '/api/vendors', formToObject(e.target));
        setStatus(`Registered Class 1E vendor ${res.vendor.id}`);
        await refreshAll();
      } catch (err) {
        setStatus(`Vendor registration failed: ${err.message}`);
      }
    });

    document.getElementById('createFreezeForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const res = await api('POST', '/api/freezes', formToObject(e.target));
        setStatus(`Activated cyber change freeze ${res.freeze.id}`);
        await refreshAll();
      } catch (err) {
        setStatus(`Freeze failed: ${err.message}`);
      }
    });

    document.getElementById('createVaultForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const res = await api('POST', '/api/vault', formToObject(e.target));
        setStatus(`Stored encrypted SGI vault record ${res.record.id}`);
        await refreshAll();
      } catch (err) {
        setStatus(`Vault store failed: ${err.message}`);
      }
    });

    document.getElementById('createInviteForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const res = await api('POST', '/api/portal/invites', formToObject(e.target));
        setStatus(`Created external portal invite ${res.invite.inviteCode}`);
        await refreshAll();
      } catch (err) {
        setStatus(`Invite creation failed: ${err.message}`);
      }
    });
  }

  wireEvents();
  refreshAll();
})();
