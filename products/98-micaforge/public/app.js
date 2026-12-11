'use strict';

(function initMiCAForgeStudio() {
  let currentApiKey = 'mica_adm_demo_001';
  let catalog = null;
  let overviewCache = null;

  const toastEl = document.getElementById('toast');
  const actorBadge = document.getElementById('actor-badge');
  const roleSelect = document.getElementById('role-select');
  const freezeBanner = document.getElementById('freeze-banner');

  function showToast(msg) {
    toastEl.textContent = String(msg);
    toastEl.classList.add('show');
    setTimeout(() => toastEl.classList.remove('show'), 3500);
  }

  function clearEl(el) {
    el.replaceChildren();
  }

  function td(text, className) {
    const cell = document.createElement('td');
    if (className) cell.className = className;
    cell.textContent = text === null || text === undefined ? '' : String(text);
    return cell;
  }

  function badge(text, kind) {
    const span = document.createElement('span');
    span.className = kind ? `badge badge-${kind}` : 'badge';
    span.textContent = String(text);
    return span;
  }

  function actionBtn(label, className, onClick) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = className;
    btn.textContent = label;
    btn.addEventListener('click', onClick);
    return btn;
  }

  function formatEur(centsStr) {
    try {
      const eur = BigInt(centsStr || '0') / 100n;
      return `EUR ${eur.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',')}`;
    } catch {
      return 'EUR 0';
    }
  }

  function formatBps(bps) {
    return `${(Number(bps || 0) / 100).toFixed(2)}%`;
  }

  async function api(method, url, body) {
    const headers = { 'X-API-Key': currentApiKey };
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
      data = { raw: text };
    }
    if (!res.ok) {
      throw new Error((data && data.error) || `HTTP ${res.status}`);
    }
    return data;
  }

  async function downloadWithKey(url, filename) {
    const res = await fetch(url, { headers: { 'X-API-Key': currentApiKey } });
    if (!res.ok) {
      const errText = await res.text();
      throw new Error(errText || `HTTP ${res.status}`);
    }
    const blob = await res.blob();
    const objUrl = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = objUrl;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(objUrl);
  }

  function populateCaspSelects(casps) {
    const ids = ['res-casp', 'wp-casp', 'tfr-casp', 'wvr-casp', 'inv-casp', 'vlt-casp'];
    for (const id of ids) {
      const sel = document.getElementById(id);
      if (!sel) continue;
      const prev = sel.value;
      clearEl(sel);
      for (const c of casps) {
        const opt = document.createElement('option');
        opt.value = c.id;
        opt.textContent = `${c.legalName} (${c.memberState})`;
        sel.appendChild(opt);
      }
      if (prev && casps.some((c) => c.id === prev)) sel.value = prev;
    }
  }

  async function loadCatalog() {
    catalog = await api('GET', '/api/reference/catalog');
    const grid = document.getElementById('casp-services-grid');
    clearEl(grid);
    for (const svc of catalog.services) {
      const lbl = document.createElement('label');
      lbl.className = 'checkbox-item';
      const cb = document.createElement('input');
      cb.type = 'checkbox';
      cb.name = 'casp-service';
      cb.value = svc.code;
      if (svc.code === 'CUSTODY_ADMINISTRATION' || svc.code === 'TRANSFER_SERVICES') {
        cb.checked = true;
      }
      const span = document.createElement('span');
      span.textContent = `${svc.code} (${svc.prudentialClass})`;
      lbl.appendChild(cb);
      lbl.appendChild(span);
      grid.appendChild(lbl);
    }

    const wvrSel = document.getElementById('wvr-type');
    clearEl(wvrSel);
    for (const w of catalog.allowedWaiverTypes) {
      const opt = document.createElement('option');
      opt.value = w;
      opt.textContent = `${w} (Allowed)`;
      wvrSel.appendChild(opt);
    }
    for (const p of catalog.nonWaivableProhibitions) {
      const opt = document.createElement('option');
      opt.value = p;
      opt.textContent = `${p} (PROHIBITED)`;
      wvrSel.appendChild(opt);
    }
  }

  function getSelectedServices() {
    const boxes = document.querySelectorAll('input[name="casp-service"]:checked');
    return Array.from(boxes).map((b) => b.value);
  }

  function renderOverview(ov) {
    overviewCache = ov;
    if (ov.supervisoryFreeze) {
      freezeBanner.textContent = `ESMA / NCA SUPERVISORY FREEZE ACTIVE: ${ov.freezeReason || 'All MiCA gates locked (HTTP 423)'}`;
      freezeBanner.classList.remove('hidden');
    } else {
      freezeBanner.classList.add('hidden');
    }

    const kpiGrid = document.getElementById('kpi-grid');
    clearEl(kpiGrid);
    const items = [
      ['CASPs Passing Gate', `${ov.kpis.passingCasps} / ${ov.kpis.totalCasps}`, 'Art. 67 + Reserves + TFR'],
      ['EMT/ART 1:1 Reserves', `${ov.kpis.compliantReserves} / ${ov.kpis.totalReserves}`, formatEur(ov.kpis.totalReserveEurCents)],
      ['ESMA Whitepapers', `${ov.kpis.approvedWhitepapers} / ${ov.kpis.totalWhitepapers}`, 'Annex I / II / III Approved'],
      ['EU TFR IVMS-101', `${ov.kpis.tfrReleased} Released`, `${ov.kpis.tfrHeldOrBlocked} Held / Blocked`],
      ['Max Art. 111 Exposure', formatEur(ov.kpis.maxFineExposureEurCents), 'Elevated Stablecoin / Market Abuse Cap'],
    ];
    for (const [label, value, sub] of items) {
      const card = document.createElement('div');
      card.className = 'kpi-card';
      const l = document.createElement('div');
      l.className = 'kpi-label';
      l.textContent = label;
      const v = document.createElement('div');
      v.className = 'kpi-value';
      v.textContent = value;
      const s = document.createElement('div');
      s.className = 'kpi-sub';
      s.textContent = sub;
      card.appendChild(l);
      card.appendChild(v);
      card.appendChild(s);
      kpiGrid.appendChild(card);
    }

    const tbody = document.getElementById('gates-tbody');
    clearEl(tbody);
    for (const g of ov.gates) {
      const tr = document.createElement('tr');
      tr.appendChild(td(g.legalName));
      tr.appendChild(td(g.memberState));
      tr.appendChild(td(g.prudentialClass));
      const gateCell = document.createElement('td');
      const kind = g.decision === 'PASS' ? 'pass' : g.decision === 'FROZEN' ? 'freeze' : 'blocked';
      gateCell.appendChild(badge(g.decision, kind));
      tr.appendChild(gateCell);
      tr.appendChild(td(g.blockers.length > 0 ? g.blockers.join(' | ') : 'All clear'));
      const dCell = document.createElement('td');
      dCell.appendChild(
        actionBtn('Open Dossier', 'secondary', async () => {
          try {
            await downloadWithKey(`/api/casps/${encodeURIComponent(g.caspId)}/dossier.html`, `${g.caspId}-dossier.html`);
            showToast(`Downloaded NCA Dossier for ${g.legalName}`);
          } catch (err) {
            showToast(err.message);
          }
        })
      );
      tr.appendChild(dCell);
      tbody.appendChild(tr);
    }
  }

  function renderCasps(casps) {
    populateCaspSelects(casps);
    const tbody = document.getElementById('casps-tbody');
    clearEl(tbody);
    for (const c of casps) {
      const tr = document.createElement('tr');
      tr.appendChild(td(`${c.legalName} (${c.memberState})`));
      tr.appendChild(td(c.lei, 'mono'));
      tr.appendChild(td(c.prudential.prudentialClass));
      tr.appendChild(td(`${formatEur(c.prudential.availableOwnFundsEurCents)} / ${formatEur(c.prudential.requiredOwnFundsEurCents)}`));
      const stCell = document.createElement('td');
      stCell.appendChild(badge(c.authorizationStatus, c.authorizationStatus === 'AUTHORIZED' ? 'pass' : 'warn'));
      tr.appendChild(stCell);
      const actCell = document.createElement('td');
      actCell.appendChild(
        actionBtn('Certify MCAC1', 'primary', async () => {
          try {
            const res = await api('POST', `/api/casps/${encodeURIComponent(c.id)}/certify`, {});
            showToast(`Issued MCAC1 for ${c.legalName}`);
            document.getElementById('prudential-out').textContent = JSON.stringify(res, null, 2);
            document.getElementById('prudential-out').classList.remove('hidden');
            await refreshAll();
          } catch (err) {
            showToast(err.message);
          }
        })
      );
      tr.appendChild(actCell);
      tbody.appendChild(tr);
    }
  }

  function renderReserves(reserves) {
    const tbody = document.getElementById('reserves-tbody');
    clearEl(tbody);
    for (const r of reserves) {
      const tr = document.createElement('tr');
      tr.appendChild(td(`${r.tokenSymbol} · ${r.dti}`, 'mono'));
      tr.appendChild(td(`${r.tokenType} (${r.referenceCurrency})${r.evaluation.isSignificant ? ' SIG' : ''}`));
      tr.appendChild(td(formatBps(r.evaluation.backingRatioBps)));
      tr.appendChild(td(`${formatBps(r.evaluation.cashRatioBps)} / ${formatBps(r.evaluation.requiredCashFloorBps)}`));
      const cCell = document.createElement('td');
      cCell.appendChild(
        badge(
          `${r.evaluation.compliant ? 'COMPLIANT' : 'BREACH'} · ${r.attestationStatus}`,
          r.evaluation.compliant && r.attestationStatus === 'ATTESTED' ? 'pass' : 'warn'
        )
      );
      tr.appendChild(cCell);
      const aCell = document.createElement('td');
      aCell.appendChild(
        actionBtn('Attest MCAR1', 'primary', async () => {
          try {
            await api('POST', `/api/reserves/${encodeURIComponent(r.id)}/attest`, {});
            showToast(`Attested MCAR1 for ${r.tokenSymbol}`);
            await refreshAll();
          } catch (err) {
            showToast(err.message);
          }
        })
      );
      tr.appendChild(aCell);
      tbody.appendChild(tr);
    }
  }

  function renderWhitepapers(wps) {
    const tbody = document.getElementById('whitepapers-tbody');
    clearEl(tbody);
    for (const w of wps) {
      const tr = document.createElement('tr');
      tr.appendChild(td(w.title));
      tr.appendChild(td(w.category));
      tr.appendChild(td(w.dti, 'mono'));
      tr.appendChild(td(`${w.validation.completenessPct}%`));
      const stCell = document.createElement('td');
      stCell.appendChild(badge(w.status, w.status === 'APPROVED' ? 'pass' : 'warn'));
      tr.appendChild(stCell);
      const aCell = document.createElement('td');
      aCell.appendChild(
        actionBtn('Approve MCAW1', 'primary', async () => {
          try {
            await api('POST', `/api/whitepapers/${encodeURIComponent(w.id)}/approve`, {});
            showToast(`Approved MCAW1 for ${w.tokenSymbol}`);
            await refreshAll();
          } catch (err) {
            showToast(err.message);
          }
        })
      );
      aCell.appendChild(
        actionBtn('ESMA JSON', 'secondary', async () => {
          try {
            await downloadWithKey(`/api/whitepapers/${encodeURIComponent(w.id)}/esma.json`, `${w.id}-esma.json`);
          } catch (err) {
            showToast(err.message);
          }
        })
      );
      tr.appendChild(aCell);
      tbody.appendChild(tr);
    }
  }

  function renderTransfers(transfers) {
    const tbody = document.getElementById('transfers-tbody');
    clearEl(tbody);
    for (const t of transfers) {
      const tr = document.createElement('tr');
      tr.appendChild(td(t.id, 'mono'));
      tr.appendChild(td(t.counterpartyType));
      tr.appendChild(td(formatEur(t.amountEurCents)));
      const dCell = document.createElement('td');
      dCell.appendChild(badge(t.evaluation.decision, t.evaluation.decision === 'RELEASE' ? 'pass' : 'blocked'));
      tr.appendChild(dCell);
      tr.appendChild(td(`${t.evaluation.riskScore}/100`));
      const aCell = document.createElement('td');
      if (t.evaluation.decision === 'HOLD_SELF_HOSTED_PROOF') {
        aCell.appendChild(
          actionBtn('Verify AOPP Proof', 'primary', async () => {
            try {
              await api('POST', `/api/transfers/${encodeURIComponent(t.id)}/verify-proof`, {
                method: 'AOPP_SIGNED_MESSAGE',
                verified: true,
                proofSignature: '0xaopp_studio_verified',
              });
              showToast(`Verified ownership proof & issued MCAT1 for ${t.id}`);
              await refreshAll();
            } catch (err) {
              showToast(err.message);
            }
          })
        );
      }
      aCell.appendChild(
        actionBtn('IVMS-101 JSON', 'secondary', async () => {
          try {
            await downloadWithKey(`/api/transfers/${encodeURIComponent(t.id)}/ivms101.json`, `${t.id}-ivms101.json`);
          } catch (err) {
            showToast(err.message);
          }
        })
      );
      tr.appendChild(aCell);
      tbody.appendChild(tr);
    }
  }

  function renderWaivers(waivers) {
    const tbody = document.getElementById('waivers-tbody');
    clearEl(tbody);
    for (const w of waivers) {
      const tr = document.createElement('tr');
      tr.appendChild(td(w.id, 'mono'));
      tr.appendChild(td(w.waiverType));
      tr.appendChild(td(w.requestedBy));
      const stCell = document.createElement('td');
      stCell.appendChild(badge(w.status, w.status === 'APPROVED' ? 'pass' : 'warn'));
      tr.appendChild(stCell);
      const aCell = document.createElement('td');
      if (w.status !== 'APPROVED') {
        aCell.appendChild(
          actionBtn('Approve MCAV1', 'primary', async () => {
            try {
              await api('POST', `/api/waivers/${encodeURIComponent(w.id)}/approve`, {});
              showToast(`Approved MCAV1 waiver ${w.id}`);
              await refreshAll();
            } catch (err) {
              showToast(err.message);
            }
          })
        );
      }
      tr.appendChild(aCell);
      tbody.appendChild(tr);
    }
  }

  function renderInvites(invites) {
    const tbody = document.getElementById('invites-tbody');
    clearEl(tbody);
    for (const i of invites) {
      const tr = document.createElement('tr');
      tr.appendChild(td(i.id, 'mono'));
      tr.appendChild(td(i.caspId, 'mono'));
      tr.appendChild(td(i.portalRole));
      tr.appendChild(td(`${i.recipientName} (${i.organization})`));
      const stCell = document.createElement('td');
      stCell.appendChild(badge(i.status, i.status === 'ACTIVE' ? 'pass' : 'blocked'));
      tr.appendChild(stCell);
      const aCell = document.createElement('td');
      if (i.status === 'ACTIVE') {
        aCell.appendChild(
          actionBtn('Revoke', 'danger', async () => {
            try {
              await api('POST', '/api/portal/revoke', { inviteId: i.id });
              showToast(`Revoked invite ${i.id}`);
              await refreshAll();
            } catch (err) {
              showToast(err.message);
            }
          })
        );
      }
      tr.appendChild(aCell);
      tbody.appendChild(tr);
    }
  }

  function renderVault(docs) {
    const tbody = document.getElementById('vault-tbody');
    clearEl(tbody);
    for (const d of docs) {
      const tr = document.createElement('tr');
      tr.appendChild(td(d.id, 'mono'));
      tr.appendChild(td(d.title));
      tr.appendChild(td(d.docType));
      tr.appendChild(td(String(d.retainUntil || '').slice(0, 10)));
      const stCell = document.createElement('td');
      stCell.appendChild(badge(d.legalHold ? `${d.status} · HOLD` : d.status, d.status === 'ACTIVE' ? 'pass' : 'blocked'));
      tr.appendChild(stCell);
      const aCell = document.createElement('td');
      aCell.appendChild(
        actionBtn('Decrypt', 'secondary', async () => {
          try {
            const res = await api('POST', `/api/vault/documents/${encodeURIComponent(d.id)}/decrypt`, {});
            const out = document.getElementById('vault-out');
            out.textContent = JSON.stringify(res.document, null, 2);
            out.classList.remove('hidden');
          } catch (err) {
            showToast(err.message);
          }
        })
      );
      aCell.appendChild(
        actionBtn(d.legalHold ? 'Lift Hold' : 'Legal Hold', 'secondary', async () => {
          try {
            await api('POST', `/api/vault/documents/${encodeURIComponent(d.id)}/legal-hold`, {
              hold: !d.legalHold,
              reason: 'NCA Supervisory Inspection',
            });
            showToast(`Updated legal hold on ${d.id}`);
            await refreshAll();
          } catch (err) {
            showToast(err.message);
          }
        })
      );
      tr.appendChild(aCell);
      tbody.appendChild(tr);
    }
  }

  async function refreshAll() {
    try {
      const me = await api('GET', '/api/me');
      actorBadge.textContent = `${me.actor.role} (${me.actor.memberStateScope})`;
      const [ov, cRes, rRes, wRes, tRes, wvrRes, vltRes] = await Promise.all([
        api('GET', '/api/overview'),
        api('GET', '/api/casps'),
        api('GET', '/api/reserves'),
        api('GET', '/api/whitepapers'),
        api('GET', '/api/transfers'),
        api('GET', '/api/waivers'),
        api('GET', '/api/vault/documents'),
      ]);
      renderOverview(ov);
      renderCasps(cRes.casps || []);
      renderReserves(rRes.reserves || []);
      renderWhitepapers(wRes.whitepapers || []);
      renderTransfers(tRes.transfers || []);
      renderWaivers(wvrRes.waivers || []);
      renderVault(vltRes.documents || []);
      try {
        const invRes = await api('GET', '/api/portal/invites');
        renderInvites(invRes.invites || []);
      } catch {
        renderInvites([]);
      }
    } catch (err) {
      showToast(err.message);
    }
  }

  // Navigation switching
  document.querySelectorAll('.nav-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
      document.querySelectorAll('.view').forEach((v) => v.classList.remove('active'));
      btn.classList.add('active');
      const target = document.getElementById(btn.getAttribute('data-view'));
      if (target) target.classList.add('active');
    });
  });

  roleSelect.addEventListener('change', () => {
    currentApiKey = roleSelect.value;
    refreshAll();
  });
  document.getElementById('btn-refresh').addEventListener('click', refreshAll);

  document.getElementById('btn-run-radar').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/radar/run', {});
      const out = document.getElementById('overview-out');
      out.textContent = JSON.stringify(res, null, 2);
      out.classList.remove('hidden');
      showToast('Posture Radar MCAP1 completed');
      await refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('btn-rotate-jwks').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/security/rotate-keys', {});
      const out = document.getElementById('overview-out');
      out.textContent = JSON.stringify(res, null, 2);
      out.classList.remove('hidden');
      showToast(`Rotated Ed25519 JWKS -> ${res.activeKid}`);
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('btn-toggle-freeze').addEventListener('click', async () => {
    try {
      const nextActive = !(overviewCache && overviewCache.supervisoryFreeze);
      await api('POST', '/api/governance/freeze', {
        active: nextActive,
        reason: nextActive ? 'ESMA Art. 104 Supervisory Market Freeze' : null,
      });
      showToast(nextActive ? 'Supervisory freeze ENABLED' : 'Supervisory freeze RELEASED');
      await refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('btn-preview-prudential').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/validate/prudential', {
        services: getSelectedServices(),
        fixedOverheadsEurCents: document.getElementById('casp-overheads').value.trim(),
        availableOwnFundsEurCents: document.getElementById('casp-ownfunds').value.trim(),
        annualTurnoverEurCents: document.getElementById('casp-turnover').value.trim(),
      });
      const out = document.getElementById('prudential-out');
      out.textContent = JSON.stringify(res, null, 2);
      out.classList.remove('hidden');
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('casp-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await api('POST', '/api/casps', {
        legalName: document.getElementById('casp-name').value.trim(),
        lei: document.getElementById('casp-lei').value.trim(),
        memberState: document.getElementById('casp-ms').value.trim(),
        ncaName: document.getElementById('casp-nca').value.trim(),
        services: getSelectedServices(),
        fixedOverheadsEurCents: document.getElementById('casp-overheads').value.trim(),
        availableOwnFundsEurCents: document.getElementById('casp-ownfunds').value.trim(),
        annualTurnoverEurCents: document.getElementById('casp-turnover').value.trim(),
        clientAssetSegregationVerified: document.getElementById('casp-segregated').checked,
      });
      showToast('CASP registered');
      await refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('reserve-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await api('POST', '/api/reserves', {
        caspId: document.getElementById('res-casp').value,
        tokenSymbol: document.getElementById('res-symbol').value.trim(),
        tokenName: document.getElementById('res-name').value.trim(),
        dti: document.getElementById('res-dti').value.trim(),
        tokenType: document.getElementById('res-type').value,
        referenceCurrency: document.getElementById('res-ccy').value.trim(),
        circulatingSupplyEurCents: document.getElementById('res-supply').value.trim(),
        designatedSignificant: document.getElementById('res-significant').checked,
        offersInterest: document.getElementById('res-interest').checked,
        holdings: [
          {
            custodianName: 'EU Tier-1 Bank A',
            assetClass: 'EU_CREDIT_INSTITUTION_DEPOSIT',
            amountEurCents: document.getElementById('res-bank1').value.trim(),
            segregated: true,
          },
          {
            custodianName: 'EU Tier-1 Bank B',
            assetClass: 'EU_CREDIT_INSTITUTION_DEPOSIT',
            amountEurCents: document.getElementById('res-bank2').value.trim(),
            segregated: true,
          },
          {
            custodianName: 'EU Sovereign HQLA Custody',
            assetClass: 'HQLA_EU_SOVEREIGN_BOND',
            amountEurCents: document.getElementById('res-hqla').value.trim(),
            segregated: true,
          },
        ],
      });
      showToast('Reserve ledger created');
      await refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('wp-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const category = document.getElementById('wp-category').value;
      const sections = {};
      const list = (catalog && catalog.whitepaperSections && catalog.whitepaperSections[category]) || [];
      for (const s of list) {
        sections[s] = `Statutory MiCA ${category} disclosure for ${s} prepared in Studio.`;
      }
      await api('POST', '/api/whitepapers', {
        caspId: document.getElementById('wp-casp').value,
        title: document.getElementById('wp-title').value.trim(),
        tokenSymbol: document.getElementById('wp-symbol').value.trim(),
        category,
        dti: document.getElementById('wp-dti').value.trim(),
        retailWithdrawalRight14d: document.getElementById('wp-withdrawal').checked,
        esmaIxbrlReady: document.getElementById('wp-ixbrl').checked,
        sustainabilityDisclosure: {
          consensusMechanism: 'PoS',
          annualEnergyKwh: Number(document.getElementById('wp-kwh').value || 0),
        },
        sections,
      });
      showToast('Whitepaper created & validated');
      await refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('tfr-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await api('POST', '/api/transfers', {
        caspId: document.getElementById('tfr-casp').value,
        assetSymbol: document.getElementById('tfr-asset').value.trim(),
        amountEurCents: document.getElementById('tfr-amount').value.trim(),
        counterpartyType: document.getElementById('tfr-ctype').value,
        counterpartyCaspLei: document.getElementById('tfr-clei').value.trim() || null,
        originator: {
          name: document.getElementById('tfr-orig-name').value.trim(),
          dltAddress: document.getElementById('tfr-orig-dlt').value.trim(),
          nationalId: document.getElementById('tfr-orig-id').value.trim(),
        },
        beneficiary: {
          name: document.getElementById('tfr-ben-name').value.trim(),
          dltAddress: document.getElementById('tfr-ben-dlt').value.trim(),
        },
        sanctionsHit: document.getElementById('tfr-sanctions').checked,
      });
      showToast('TFR transfer recorded');
      await refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('waiver-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await api('POST', '/api/waivers', {
        caspId: document.getElementById('wvr-casp').value,
        waiverType: document.getElementById('wvr-type').value,
        ttlDays: Number(document.getElementById('wvr-ttl').value || 14),
        justification: document.getElementById('wvr-just').value.trim(),
      });
      showToast('Waiver requested');
      await refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('invite-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const res = await api('POST', '/api/portal/invites', {
        caspId: document.getElementById('inv-casp').value,
        portalRole: document.getElementById('inv-role').value,
        recipientName: document.getElementById('inv-name').value.trim(),
        organization: document.getElementById('inv-org').value.trim(),
        pin: document.getElementById('inv-pin').value,
      });
      showToast(`Portal invite created: ${res.invite.id}`);
      await refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('vault-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await api('POST', '/api/vault/documents', {
        caspId: document.getElementById('vlt-casp').value,
        memberState: document.getElementById('vlt-ms').value.trim(),
        docType: document.getElementById('vlt-type').value.trim(),
        title: document.getElementById('vlt-title').value.trim(),
        content: document.getElementById('vlt-content').value,
      });
      showToast('Document encrypted & stored in 5-yr vault');
      await refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('btn-rotate-kek').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/vault/rotate-kek', {});
      showToast(`Vault KEK rotated to v${res.kekVersion}`);
      await refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('webhook-form').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const res = await api('POST', '/api/webhooks', {
        name: document.getElementById('wh-name').value.trim(),
        url: document.getElementById('wh-url').value.trim(),
      });
      const out = document.getElementById('governance-out');
      out.textContent = JSON.stringify(res.webhook, null, 2);
      out.classList.remove('hidden');
      showToast('Webhook registered');
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('btn-verify-audit').addEventListener('click', async () => {
    try {
      const res = await api('GET', '/api/audit/verify');
      const out = document.getElementById('governance-out');
      out.textContent = JSON.stringify(res, null, 2);
      out.classList.remove('hidden');
      showToast(`Audit chain ${res.valid ? 'VERIFIED' : 'BROKEN'} (${res.count} entries)`);
    } catch (err) {
      showToast(err.message);
    }
  });

  document.getElementById('btn-export-casps').addEventListener('click', () =>
    downloadWithKey('/api/exports/casps.csv', 'micaforge-casps.csv').catch((e) => showToast(e.message))
  );
  document.getElementById('btn-export-reserves').addEventListener('click', () =>
    downloadWithKey('/api/exports/reserves.csv', 'micaforge-reserves.csv').catch((e) => showToast(e.message))
  );
  document.getElementById('btn-export-transfers').addEventListener('click', () =>
    downloadWithKey('/api/exports/transfers.csv', 'micaforge-transfers.csv').catch((e) => showToast(e.message))
  );
  document.getElementById('btn-export-audit').addEventListener('click', () =>
    downloadWithKey('/api/exports/audit.csv', 'micaforge-audit.csv').catch((e) => showToast(e.message))
  );
  document.getElementById('btn-export-forensic').addEventListener('click', () =>
    downloadWithKey('/api/exports/forensic-bundle.json', 'micaforge-forensic-bundle.json').catch((e) => showToast(e.message))
  );

  loadCatalog().then(refreshAll).catch((err) => showToast(err.message));
})();
