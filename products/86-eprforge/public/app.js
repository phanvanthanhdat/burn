'use strict';

(function () {
  const state = {
    apiKey: 'epr_admin_key',
    activeView: 'overview',
    overview: null,
  };

  function el(tag, attrs = {}, children = []) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (k === 'className') node.className = v;
      else if (k === 'textContent') node.textContent = v;
      else if (k.startsWith('on') && typeof v === 'function') node.addEventListener(k.slice(2).toLowerCase(), v);
      else node.setAttribute(k, String(v));
    }
    for (const child of children) {
      if (child === null || child === undefined) continue;
      node.appendChild(typeof child === 'string' ? document.createTextNode(child) : child);
    }
    return node;
  }

  function showToast(msg, isErr = false) {
    const box = document.getElementById('globalToast');
    box.textContent = msg;
    box.className = isErr ? 'status-banner badge-danger' : 'status-banner badge-ok';
  }

  async function api(method, url, body = null, { raw = false } = {}) {
    const headers = { 'X-API-Key': state.apiKey };
    if (body !== null) headers['Content-Type'] = 'application/json';
    const res = await fetch(url, {
      method,
      headers,
      body: body !== null ? JSON.stringify(body) : undefined,
    });
    if (raw) {
      const text = await res.text();
      if (!res.ok) throw new Error(text || `HTTP ${res.status}`);
      return text;
    }
    const data = await res.json();
    if (!res.ok) throw new Error(data.message || data.error || `HTTP ${res.status}`);
    return data;
  }

  function renderTable(containerId, headers, rows) {
    const wrap = document.getElementById(containerId);
    wrap.textContent = '';
    const thead = el('thead', {}, [el('tr', {}, headers.map((h) => el('th', { textContent: h })))]);
    const tbody = el('tbody', {}, rows.map((r) => el('tr', {}, r.map((cell) => el('td', {}, [cell])))));
    wrap.appendChild(el('table', {}, [thead, tbody]));
  }

  function badge(text, kind = 'info') {
    return el('span', { className: `badge badge-${kind}`, textContent: text });
  }

  function formatMoney(cents, currency = 'EUR') {
    return `${currency} ${(Number(cents || 0) / 100).toFixed(2)}`;
  }

  async function loadOverview() {
    const [ov, regData, regimesData] = await Promise.all([
      api('GET', '/api/overview'),
      api('GET', '/api/registrations'),
      api('GET', '/api/regimes'),
    ]);
    state.overview = ov;
    const grid = document.getElementById('kpiGrid');
    grid.textContent = '';
    const cards = [
      ['Active PRO UINs', String(ov.kpis.activeRegistrations)],
      ['Certified SKU BOMs', `${ov.kpis.certifiedBoms} / ${ov.kpis.totalBoms}`],
      ['Placed Weight', `${ov.kpis.totalPlacedKg} kg`],
      ['Net PRO Fees', formatMoney(ov.kpis.totalNetFeeCents, 'EUR/USD')],
      ['PCR Eco-Bonus Saved', formatMoney(ov.kpis.totalBonusSavedCents, 'EUR/USD')],
      ['Malus Exposure', formatMoney(ov.kpis.totalMalusExposureCents, 'EUR/USD')],
      ['Certified Filings', String(ov.kpis.certifiedDeclarations)],
      ['Audit Freeze', ov.governance?.globalAuditFreeze ? 'ACTIVE' : 'OPEN'],
    ];
    for (const [label, value] of cards) {
      grid.appendChild(
        el('div', { className: 'kpi-card' }, [
          el('div', { className: 'kpi-label', textContent: label }),
          el('div', { className: 'kpi-value', textContent: value }),
        ])
      );
    }

    renderTable(
      'regTableWrap',
      ['Jurisdiction', 'PRO Authority', 'Producer UIN', 'Stream', 'Status'],
      (regData.registrations || []).map((r) => [
        r.jurisdictionCode,
        r.proAuthority,
        r.uin,
        r.stream,
        badge(r.status, r.status === 'ACTIVE' ? 'ok' : 'warn'),
      ])
    );

    renderTable(
      'regimesTableWrap',
      ['Code', 'Statutory Regime', 'Citation', 'De Minimis', 'Cadence'],
      (regimesData.regimes || []).map((r) => [
        r.code,
        r.name,
        r.citation,
        r.deMinimisMode,
        r.filingCadence,
      ])
    );

    document.getElementById('radarOutput').textContent = JSON.stringify(ov.radar || {}, null, 2);
  }

  async function loadBoms() {
    const data = await api('GET', '/api/boms');
    renderTable(
      'bomsTableWrap',
      ['SKU', 'Product', 'Markets', 'Weight', 'RAM Grade', 'Lint', 'Status', 'Action'],
      (data.boms || []).map((b) => [
        b.skuCode,
        b.productName,
        (b.targetJurisdictions || []).join(', '),
        `${b.totalWeightGrams} g`,
        badge(b.recyclabilityGrade, ['A', 'B'].includes(b.recyclabilityGrade) ? 'ok' : 'warn'),
        badge(b.lint?.passed ? 'PASS' : `${b.lint?.criticalCount || 0} CRIT`, b.lint?.passed ? 'ok' : 'danger'),
        badge(b.status, b.status === 'CERTIFIED' ? 'ok' : 'warn'),
        b.status === 'CERTIFIED'
          ? 'EPRB1 Sealed'
          : el('button', {
              className: 'btn btn-primary',
              type: 'button',
              textContent: 'Certify EPRB1',
              onClick: async () => {
                try {
                  await api('POST', `/api/boms/${encodeURIComponent(b.id)}/certify`, {});
                  showToast(`Certified BOM ${b.skuCode} with Ed25519 EPRB1`);
                  await refreshAll();
                } catch (err) {
                  showToast(err.message, true);
                }
              },
            }),
      ])
    );
  }

  async function loadFilings() {
    const [declData, salesData] = await Promise.all([api('GET', '/api/declarations'), api('GET', '/api/sales')]);
    renderTable(
      'declsTableWrap',
      ['Decl #', 'Market', 'Period', 'Weight', 'Payable', 'Status', 'Actions'],
      (declData.declarations || []).map((d) => [
        d.declarationNumber,
        d.jurisdictionCode,
        d.reportingPeriod,
        `${d.totalPlacedKg} kg`,
        formatMoney(d.effectivePayableCents, d.currency),
        badge(d.status, d.status === 'CERTIFIED' ? 'ok' : 'warn'),
        el('div', { className: 'btn-group' }, [
          d.status !== 'CERTIFIED'
            ? el('button', {
                className: 'btn btn-primary',
                type: 'button',
                textContent: 'Certify EPRD1',
                onClick: async () => {
                  try {
                    await api('POST', `/api/declarations/${encodeURIComponent(d.id)}/certify`, {});
                    showToast(`Certified PRO Declaration ${d.declarationNumber}`);
                    await refreshAll();
                  } catch (err) {
                    showToast(err.message, true);
                  }
                },
              })
            : badge('Locked', 'info'),
          el('button', {
            className: 'btn',
            type: 'button',
            textContent: 'Dossier',
            onClick: async () => {
              try {
                const txt = await api('GET', `/api/exports/pro-dossier/${encodeURIComponent(d.id)}`, null, { raw: true });
                document.getElementById('exportPreview').textContent = txt;
                switchView('audit');
              } catch (err) {
                showToast(err.message, true);
              }
            },
          }),
        ]),
      ])
    );

    renderTable(
      'salesTableWrap',
      ['Batch ID', 'Market', 'Period', 'SKU', 'Units', 'Placed (g)', 'Bonus', 'Malus', 'Net Fee'],
      (salesData.salesVolumes || []).map((s) => [
        s.id,
        s.jurisdictionCode,
        s.reportingPeriod,
        s.skuCode,
        String(s.unitsSold),
        String(s.totalPlacedGrams),
        formatMoney(s.totalBonusCents, s.currency),
        formatMoney(s.totalMalusCents, s.currency),
        formatMoney(s.totalNetFeeCents, s.currency),
      ])
    );
  }

  async function loadWaivers() {
    const data = await api('GET', '/api/exceptions');
    renderTable(
      'waiversTableWrap',
      ['ID', 'Market', 'SKU', 'Type', 'Status', 'Requested By', 'Actions'],
      (data.exceptions || []).map((w) => [
        w.id,
        w.jurisdictionCode,
        w.skuCode || 'ALL',
        w.waiverType,
        badge(w.status, w.status === 'APPROVED' ? 'ok' : w.status === 'REVOKED' ? 'danger' : 'warn'),
        w.requestedBy,
        el('div', { className: 'btn-group' }, [
          w.status === 'PENDING'
            ? el('button', {
                className: 'btn btn-primary',
                type: 'button',
                textContent: 'Approve EPRW1',
                onClick: async () => {
                  try {
                    await api('POST', `/api/exceptions/${encodeURIComponent(w.id)}/approve`, {});
                    showToast(`Approved waiver ${w.id}`);
                    await loadWaivers();
                  } catch (err) {
                    showToast(err.message, true);
                  }
                },
              })
            : null,
          w.status === 'APPROVED'
            ? el('button', {
                className: 'btn btn-danger',
                type: 'button',
                textContent: 'Revoke',
                onClick: async () => {
                  try {
                    await api('POST', `/api/exceptions/${encodeURIComponent(w.id)}/revoke`, { reason: 'Revoked from studio' });
                    showToast(`Revoked waiver ${w.id}`);
                    await loadWaivers();
                  } catch (err) {
                    showToast(err.message, true);
                  }
                },
              })
            : null,
        ]),
      ])
    );
  }

  async function loadVault() {
    const data = await api('GET', '/api/vault');
    renderTable(
      'vaultTableWrap',
      ['Doc ID', 'Supplier', 'Market', 'Type', 'Title', 'Hold', 'Status', 'Actions'],
      (data.documents || []).map((d) => [
        d.id,
        d.supplierId,
        d.jurisdictionCode,
        d.docType,
        d.title,
        badge(d.legalHold ? 'LOCKED' : 'NONE', d.legalHold ? 'warn' : 'info'),
        badge(d.shredded ? 'SHREDDED' : 'ENCRYPTED', d.shredded ? 'danger' : 'ok'),
        el('div', { className: 'btn-group' }, [
          !d.shredded
            ? el('button', {
                className: 'btn',
                type: 'button',
                textContent: 'Decrypt',
                onClick: async () => {
                  try {
                    const out = await api('POST', `/api/vault/${encodeURIComponent(d.id)}/decrypt`, {});
                    document.getElementById('vaultOutput').textContent = JSON.stringify(out, null, 2);
                  } catch (err) {
                    showToast(err.message, true);
                  }
                },
              })
            : null,
          !d.shredded
            ? el('button', {
                className: 'btn',
                type: 'button',
                textContent: d.legalHold ? 'Release Hold' : 'Set Hold',
                onClick: async () => {
                  try {
                    await api('POST', `/api/vault/${encodeURIComponent(d.id)}/legal-hold`, { enabled: !d.legalHold });
                    await loadVault();
                  } catch (err) {
                    showToast(err.message, true);
                  }
                },
              })
            : null,
          !d.shredded
            ? el('button', {
                className: 'btn btn-danger',
                type: 'button',
                textContent: 'Shred',
                onClick: async () => {
                  try {
                    await api('POST', `/api/vault/${encodeURIComponent(d.id)}/shred`, { reason: 'Retention fulfilled' });
                    await loadVault();
                  } catch (err) {
                    showToast(err.message, true);
                  }
                },
              })
            : null,
        ]),
      ])
    );
  }

  async function loadPortalAndWebhooks() {
    try {
      const inv = await api('GET', '/api/portal/invites');
      renderTable(
        'invitesTableWrap',
        ['Invite ID', 'Supplier', 'Market', 'Email', 'Active'],
        (inv.invites || []).map((i) => [i.id, i.supplierName, i.jurisdictionCode, i.contactEmail, badge(i.active ? 'ACTIVE' : 'OFF', 'ok')])
      );
    } catch {
      document.getElementById('invitesTableWrap').textContent = 'Role lacks portal:admin permission.';
    }
    try {
      const wh = await api('GET', '/api/webhooks');
      renderTable(
        'webhooksTableWrap',
        ['ID', 'Name', 'URL', 'Events', 'Action'],
        (wh.webhooks || []).map((w) => [
          w.id,
          w.name,
          w.url,
          (w.events || []).join(', '),
          el('button', {
            className: 'btn',
            type: 'button',
            textContent: 'Rotate Secret',
            onClick: async () => {
              try {
                await api('POST', `/api/webhooks/${encodeURIComponent(w.id)}/rotate`, {});
                showToast(`Rotated secret for webhook ${w.id}`);
              } catch (err) {
                showToast(err.message, true);
              }
            },
          }),
        ])
      );
    } catch {
      document.getElementById('webhooksTableWrap').textContent = 'Role lacks webhooks:read permission.';
    }
  }

  async function loadAudit() {
    const data = await api('GET', '/api/audit');
    const st = document.getElementById('auditChainStatus');
    st.textContent = `SHA-256 Chain Valid: ${data.chain.valid} | Entries: ${data.chain.count} | Head: ${data.chain.headHash || 'GENESIS'}`;
    renderTable(
      'auditTableWrap',
      ['Seq', 'Timestamp', 'Action', 'Actor', 'Market', 'Target'],
      (data.entries || []).slice(-30).reverse().map((e) => [
        String(e.seq),
        e.timestamp,
        e.action,
        e.actor,
        e.jurisdictionCode || '-',
        e.targetId || '-',
      ])
    );
  }

  function switchView(name) {
    state.activeView = name;
    document.querySelectorAll('.view').forEach((v) => v.classList.toggle('active', v.id === `view-${name}`));
    document.querySelectorAll('.nav-btn').forEach((b) => b.classList.toggle('active', b.dataset.view === name));
  }

  async function refreshAll() {
    try {
      await Promise.all([loadOverview(), loadBoms(), loadFilings(), loadWaivers(), loadVault(), loadPortalAndWebhooks(), loadAudit()]);
    } catch (err) {
      showToast(err.message, true);
    }
  }

  document.addEventListener('DOMContentLoaded', () => {
    document.querySelectorAll('.nav-btn').forEach((btn) => {
      btn.addEventListener('click', () => switchView(btn.dataset.view));
    });

    document.getElementById('apiKeySelect').addEventListener('change', (e) => {
      state.apiKey = e.target.value;
      refreshAll();
    });

    document.getElementById('refreshAllBtn').addEventListener('click', refreshAll);

    document.getElementById('registerProForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      try {
        await api('POST', '/api/registrations', Object.fromEntries(fd.entries()));
        showToast('PRO UIN registration saved.');
        await refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.getElementById('runRadarBtn').addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/radar/run', { force: state.apiKey === 'epr_admin_key' });
        document.getElementById('radarOutput').textContent = JSON.stringify(res.radar, null, 2);
        showToast('Compliance Posture Radar executed (Ed25519 EPRS1 issued).');
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.getElementById('toggleFreezeBtn').addEventListener('click', async () => {
      try {
        const currentlyFrozen = Boolean(state.overview?.governance?.globalAuditFreeze);
        await api('POST', '/api/governance/freeze', { enabled: !currentlyFrozen, reason: 'Toggled from Command Studio' });
        showToast(currentlyFrozen ? 'Global Audit Freeze released.' : 'Global Audit Freeze activated.');
        await refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.getElementById('rotateJwksBtn').addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/security/jwks/rotate', {});
        showToast(`Rotated Ed25519 JWKS: active kid ${res.jwks.keys[0].kid}`);
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.getElementById('ecoCalcForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      try {
        const out = await api('POST', '/api/regimes/calc-fee', {
          jurisdictionCode: fd.get('jurisdictionCode'),
          materialCode: fd.get('materialCode'),
          weightGrams: Number(fd.get('weightGrams')),
          pcrPercent: Number(fd.get('pcrPercent')),
          hasCarbonBlack: fd.get('hasCarbonBlack') === 'true',
          hasPvcSleeve: fd.get('hasPvcSleeve') === 'true',
        });
        document.getElementById('ecoCalcOutput').textContent = JSON.stringify(out, null, 2);
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.getElementById('createBomForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      try {
        await api('POST', '/api/boms', {
          skuCode: fd.get('skuCode'),
          productName: fd.get('productName'),
          targetJurisdictions: String(fd.get('targetJurisdictions')).split(',').map((s) => s.trim()).filter(Boolean),
          components: [
            {
              layer: 'PRIMARY',
              materialCode: fd.get('materialCode'),
              weightGrams: Number(fd.get('weightGrams')),
              pcrPercent: Number(fd.get('pcrPercent')),
              pcrCertRef: fd.get('pcrCertRef'),
            },
          ],
        });
        showToast('SKU Packaging BOM registered.');
        await refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.getElementById('ingestSalesForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      try {
        await api('POST', '/api/sales', {
          jurisdictionCode: fd.get('jurisdictionCode'),
          reportingPeriod: fd.get('reportingPeriod'),
          skuCode: fd.get('skuCode'),
          unitsSold: Number(fd.get('unitsSold')),
        });
        showToast('Placed-on-market sales volume ingested.');
        await refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.getElementById('prepareDeclForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      try {
        await api('POST', '/api/declarations/prepare', Object.fromEntries(fd.entries()));
        showToast('Periodic PRO declaration & balanced GAAP JEs prepared.');
        await refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.getElementById('gateCheckForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      const q = new URLSearchParams();
      q.set('skuCode', fd.get('skuCode'));
      q.set('jurisdictionCode', fd.get('jurisdictionCode'));
      if (fd.get('reportingPeriod')) q.set('reportingPeriod', fd.get('reportingPeriod'));
      try {
        const res = await api('GET', `/api/gate/marketplace?${q.toString()}`);
        document.getElementById('gateOutput').textContent = JSON.stringify(res, null, 2);
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.getElementById('createWaiverForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      try {
        await api('POST', '/api/exceptions', Object.fromEntries(fd.entries()));
        showToast('Governance waiver requested.');
        await loadWaivers();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.getElementById('vaultStoreForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      try {
        await api('POST', '/api/vault', Object.fromEntries(fd.entries()));
        showToast('Encrypted evidence stored in 7-yr vault.');
        await loadVault();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.getElementById('rotateKekBtn').addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/vault/rotate-kek', {});
        showToast(`Rotated Vault KEK (${res.activeKekId}), re-wrapped ${res.rewrappedSupplierDeks} DEK(s).`);
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.getElementById('portalInviteForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      try {
        const res = await api('POST', '/api/portal/invites', Object.fromEntries(fd.entries()));
        showToast(`Created invite ${res.invite.id} with one-time PIN: ${res.pin}`);
        await loadPortalAndWebhooks();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.getElementById('webhookForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      try {
        await api('POST', '/api/webhooks', Object.fromEntries(fd.entries()));
        showToast('Webhook endpoint registered.');
        await loadPortalAndWebhooks();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.querySelectorAll('[data-export]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          const text = await api('GET', btn.dataset.export, null, { raw: true });
          document.getElementById('exportPreview').textContent = text;
        } catch (err) {
          showToast(err.message, true);
        }
      });
    });

    refreshAll();
  });
})();
