'use strict';

(function initPSRForgeStudio() {
  let apiKey = 'psr_adm_demo_001';
  let currentActor = null;
  let cachedPsps = [];
  let isFrozen = false;

  const $ = (id) => document.getElementById(id);

  function showToast(msg) {
    const el = $('toast');
    if (!el) return;
    el.textContent = String(msg);
    el.classList.add('visible');
    window.clearTimeout(el._timer);
    el._timer = window.setTimeout(() => el.classList.remove('visible'), 3600);
  }

  function makeEl(tag, opts = {}, children = []) {
    const el = document.createElement(tag);
    if (opts.className) el.className = opts.className;
    if (opts.text !== undefined) el.textContent = String(opts.text);
    if (opts.attrs) {
      for (const [k, v] of Object.entries(opts.attrs)) el.setAttribute(k, String(v));
    }
    if (opts.onClick) el.addEventListener('click', opts.onClick);
    for (const c of children) {
      if (c !== null && c !== undefined) el.appendChild(typeof c === 'string' ? document.createTextNode(c) : c);
    }
    return el;
  }

  async function api(method, url, body = null) {
    const headers = { 'X-API-Key': apiKey };
    if (body !== null) headers['Content-Type'] = 'application/json';
    const res = await fetch(url, {
      method,
      headers,
      body: body !== null ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let json = null;
    try {
      json = JSON.parse(text);
    } catch {
      json = { raw: text };
    }
    if (!res.ok) {
      throw new Error((json && json.error) || `HTTP ${res.status}`);
    }
    return json;
  }

  function setSelectOptions(selectId, psps) {
    const sel = $(selectId);
    if (!sel) return;
    const prev = sel.value;
    sel.replaceChildren();
    for (const p of psps) {
      const opt = makeEl('option', {
        text: `${p.legalName} (${p.memberState} · ${p.bic})`,
        attrs: { value: p.id },
      });
      sel.appendChild(opt);
    }
    if (prev && psps.some((p) => p.id === prev)) sel.value = prev;
  }

  function badgeClass(status) {
    const s = String(status || '').toUpperCase();
    if (['PASS', 'CERTIFIED', 'MATCH', 'SETTLED_COMPLIANT', 'APPROVED', 'REIMBURSEMENT_CERTIFIED', 'ACTIVE'].includes(s)) {
      return 'badge badge-pass';
    }
    if (['FROZEN'].includes(s)) return 'badge badge-freeze';
    if (['CLOSE_MATCH', 'PENDING_CERTIFICATION', 'PENDING_DECISION', 'PENDING_APPROVAL'].includes(s)) {
      return 'badge badge-warn';
    }
    return 'badge badge-blocked';
  }

  async function loadAll() {
    try {
      const [meRes, ovRes, pspsRes, vopRes, txRes, swpRes, frdRes, wavRes, vltRes] = await Promise.all([
        api('GET', '/api/me'),
        api('GET', '/api/overview'),
        api('GET', '/api/psps'),
        api('GET', '/api/vop'),
        api('GET', '/api/transfers'),
        api('GET', '/api/sanctions-sweeps'),
        api('GET', '/api/fraud-claims'),
        api('GET', '/api/waivers'),
        api('GET', '/api/vault'),
      ]);

      currentActor = meRes.actor;
      $('actor-badge').textContent = `${currentActor.role} (${currentActor.memberStateScope})`;

      isFrozen = Boolean(ovRes.supervisoryFreeze);
      const freezeBanner = $('freeze-banner');
      if (isFrozen) {
        freezeBanner.textContent = `EBA / NCA SUPERVISORY FREEZE ACTIVE: ${ovRes.freezeReason || 'Mutations locked (HTTP 423)'}`;
        freezeBanner.classList.remove('hidden');
      } else {
        freezeBanner.classList.add('hidden');
      }

      // KPIs
      const k = ovRes.kpis;
      const kpiCards = [
        { label: 'Passing PSPs', value: `${k.passingPsps}/${k.totalPsps}`, sub: `Posture ${k.postureScorePct}%` },
        { label: 'EPC VoP Checks', value: k.vopChecksTotal, sub: `${k.vopExactOrCloseMatches} Match / Close Match` },
        { label: '10s SEPA Instant', value: k.transfersTotal, sub: `${k.sctInst10sSlaPct}% within 10s SLA` },
        { label: 'Art. 5d Sweeps', value: k.certifiedDailySweeps, sub: 'Certified <=24h sweeps' },
        { label: 'APP Fraud Liability', value: `€${(Number(k.appFraudLiabilityEurCents) / 100).toFixed(2)}`, sub: `${k.appFraudClaimsTotal} PSR claims` },
      ];
      const kpiGrid = $('kpi-grid');
      kpiGrid.replaceChildren();
      for (const item of kpiCards) {
        kpiGrid.appendChild(
          makeEl('div', { className: 'kpi-card' }, [
            makeEl('div', { className: 'kpi-label', text: item.label }),
            makeEl('div', { className: 'kpi-value', text: item.value }),
            makeEl('div', { className: 'kpi-sub', text: item.sub }),
          ])
        );
      }

      // Overview Gates
      const gatesBody = $('gates-tbody');
      gatesBody.replaceChildren();
      for (const g of ovRes.gates) {
        const dossierLink = makeEl('a', {
          text: 'A4 Dossier',
          attrs: { href: `/api/psps/${encodeURIComponent(g.pspId)}/dossier.html?apiKey=${encodeURIComponent(apiKey)}`, target: '_blank' },
        });
        const ebaBtn = makeEl('button', {
          className: 'secondary',
          text: 'EBA JSON',
          attrs: { type: 'button' },
          onClick: async () => {
            try {
              const rpt = await api('GET', `/api/psps/${encodeURIComponent(g.pspId)}/eba-report`);
              const out = $('overview-out');
              out.textContent = JSON.stringify(rpt, null, 2);
              out.classList.remove('hidden');
            } catch (e) {
              showToast(e.message);
            }
          },
        });
        gatesBody.appendChild(
          makeEl('tr', {}, [
            makeEl('td', { text: g.legalName }),
            makeEl('td', { text: g.memberState }),
            makeEl('td', { text: `${g.bic} · ${g.pspType}` }),
            makeEl('td', {}, [makeEl('span', { className: badgeClass(g.decision), text: g.decision })]),
            makeEl('td', { text: g.blockers.length > 0 ? g.blockers.join('; ') : 'None' }),
            makeEl('td', {}, [dossierLink, ' ', ebaBtn]),
          ])
        );
      }

      // PSPs & dropdowns
      cachedPsps = pspsRes.psps || [];
      for (const selId of ['vop-psp', 'tx-psp', 'sweep-psp', 'fraud-psp', 'wav-psp', 'inv-psp', 'vlt-psp']) {
        setSelectOptions(selId, cachedPsps);
      }
      const pspsBody = $('psps-tbody');
      pspsBody.replaceChildren();
      for (const p of cachedPsps) {
        const certBtn = makeEl('button', {
          className: 'primary',
          text: p.status === 'CERTIFIED' ? 'Certified' : 'Certify PSPS1',
          attrs: { type: 'button' },
          onClick: async () => {
            try {
              await api('POST', `/api/psps/${encodeURIComponent(p.id)}/certify`, {});
              showToast(`Certified ${p.legalName} (PSPS1)`);
              loadAll();
            } catch (e) {
              showToast(e.message);
            }
          },
        });
        pspsBody.appendChild(
          makeEl('tr', {}, [
            makeEl('td', { text: p.legalName }),
            makeEl('td', { text: `${p.lei} / ${p.bic}` }),
            makeEl('td', { text: p.memberState }),
            makeEl('td', {}, [
              makeEl('span', {
                className: badgeClass(p.feeEvaluation && p.feeEvaluation.feeParityCompliant ? 'PASS' : 'BLOCKED'),
                text: p.feeEvaluation && p.feeEvaluation.feeParityCompliant ? 'COMPLIANT' : 'BREACH',
              }),
            ]),
            makeEl('td', {}, [makeEl('span', { className: badgeClass(p.status), text: p.status })]),
            makeEl('td', {}, [certBtn]),
          ])
        );
      }

      // VoP Table
      const vopBody = $('vop-tbody');
      vopBody.replaceChildren();
      for (const v of vopRes.vopChecks || []) {
        const epcBtn = makeEl('button', {
          className: 'secondary',
          text: 'EPC JSON',
          attrs: { type: 'button' },
          onClick: async () => {
            try {
              const pkg = await api('GET', `/api/vop/${encodeURIComponent(v.id)}/epc-package`);
              const out = $('vop-preview-out');
              out.textContent = JSON.stringify(pkg, null, 2);
              out.classList.remove('hidden');
            } catch (e) {
              showToast(e.message);
            }
          },
        });
        vopBody.appendChild(
          makeEl('tr', {}, [
            makeEl('td', { text: v.id }),
            makeEl('td', { text: v.iban }),
            makeEl('td', { text: v.suppliedName }),
            makeEl('td', {}, [makeEl('span', { className: badgeClass(v.outcome), text: `${v.outcome} (${v.similarityBps ?? '-'} bps)` })]),
            makeEl('td', { text: v.disclosedPayeeName || 'Redacted (GDPR)' }),
            makeEl('td', { text: `${v.responseTimeMs} ms` }),
            makeEl('td', {}, [epcBtn]),
          ])
        );
      }

      // Transfers Table
      const txBody = $('tx-tbody');
      txBody.replaceChildren();
      for (const tx of txRes.transfers || []) {
        txBody.appendChild(
          makeEl('tr', {}, [
            makeEl('td', { text: tx.id }),
            makeEl('td', { text: tx.amountEurCents }),
            makeEl('td', { text: `${tx.elapsedMs} ms` }),
            makeEl('td', { text: tx.vopOutcome }),
            makeEl('td', {}, [makeEl('span', { className: badgeClass(tx.status), text: tx.status })]),
            makeEl('td', { text: (tx.violations || []).join(', ') || 'None' }),
          ])
        );
      }

      // Sweeps Table
      const swpBody = $('sweeps-tbody');
      swpBody.replaceChildren();
      for (const s of swpRes.sweeps || []) {
        const btn = makeEl('button', {
          className: 'primary',
          text: s.status === 'CERTIFIED' ? 'Certified' : 'Certify PSSW1',
          attrs: { type: 'button' },
          onClick: async () => {
            try {
              await api('POST', `/api/sanctions-sweeps/${encodeURIComponent(s.id)}/certify`, {});
              showToast(`Sweep ${s.id} certified (PSSW1)`);
              loadAll();
            } catch (e) {
              showToast(e.message);
            }
          },
        });
        swpBody.appendChild(
          makeEl('tr', {}, [
            makeEl('td', { text: s.id }),
            makeEl('td', { text: s.euSanctionsListVersion }),
            makeEl('td', { text: `${s.totalCustomersScreened} / ${s.hitsDetected} hits` }),
            makeEl('td', { text: `${s.hoursSincePreviousSweep}h` }),
            makeEl('td', {}, [makeEl('span', { className: badgeClass(s.status), text: s.status })]),
            makeEl('td', {}, [btn]),
          ])
        );
      }

      // Fraud Table
      const frdBody = $('fraud-tbody');
      frdBody.replaceChildren();
      for (const c of frdRes.fraudClaims || []) {
        const settleBtn = makeEl('button', {
          className: 'primary',
          text: c.status === 'REIMBURSEMENT_CERTIFIED' ? 'Certified' : 'Approve PSFR1',
          attrs: { type: 'button' },
          onClick: async () => {
            try {
              await api('POST', `/api/fraud-claims/${encodeURIComponent(c.id)}/decide`, { decision: 'SETTLE' });
              showToast(`APP Fraud Claim ${c.id} certified (PSFR1)`);
              loadAll();
            } catch (e) {
              showToast(e.message);
            }
          },
        });
        frdBody.appendChild(
          makeEl('tr', {}, [
            makeEl('td', { text: c.id }),
            makeEl('td', { text: c.claimantRef }),
            makeEl('td', { text: c.liabilityParty }),
            makeEl('td', { text: c.refundEurCents }),
            makeEl('td', {}, [makeEl('span', { className: badgeClass(c.status), text: c.status })]),
            makeEl('td', {}, [settleBtn]),
          ])
        );
      }

      // Waivers Table
      const wavBody = $('waivers-tbody');
      wavBody.replaceChildren();
      for (const w of wavRes.waivers || []) {
        const appBtn = makeEl('button', {
          className: 'primary',
          text: w.status === 'APPROVED' ? 'Approved' : 'Approve PSWA1',
          attrs: { type: 'button' },
          onClick: async () => {
            try {
              await api('POST', `/api/waivers/${encodeURIComponent(w.id)}/approve`, {});
              showToast(`Waiver ${w.id} approved (PSWA1)`);
              loadAll();
            } catch (e) {
              showToast(e.message);
            }
          },
        });
        wavBody.appendChild(
          makeEl('tr', {}, [
            makeEl('td', { text: w.id }),
            makeEl('td', { text: w.waiverType }),
            makeEl('td', { text: w.expiresAt }),
            makeEl('td', {}, [makeEl('span', { className: badgeClass(w.status), text: w.status })]),
            makeEl('td', {}, [appBtn]),
          ])
        );
      }

      // Portal Invites (admin / officer / hop only)
      const invBody = $('invites-tbody');
      invBody.replaceChildren();
      try {
        const invRes = await api('GET', '/api/portal/invites');
        for (const inv of invRes.invites || []) {
          const revBtn = makeEl('button', {
            className: 'danger',
            text: inv.status === 'REVOKED' ? 'Revoked' : 'Revoke',
            attrs: { type: 'button' },
            onClick: async () => {
              try {
                await api('POST', '/api/portal/revoke', { inviteId: inv.id });
                showToast(`Revoked invite ${inv.id}`);
                loadAll();
              } catch (e) {
                showToast(e.message);
              }
            },
          });
          invBody.appendChild(
            makeEl('tr', {}, [
              makeEl('td', { text: inv.id }),
              makeEl('td', { text: inv.pspId }),
              makeEl('td', { text: inv.externalRole }),
              makeEl('td', { text: inv.recipientName }),
              makeEl('td', {}, [makeEl('span', { className: badgeClass(inv.status), text: inv.status })]),
              makeEl('td', {}, [revBtn]),
            ])
          );
        }
      } catch {
        // Role without portal:admin permission
      }

      // Vault Table
      const vltBody = $('vault-tbody');
      vltBody.replaceChildren();
      for (const d of vltRes.documents || []) {
        const decBtn = makeEl('button', {
          className: 'secondary',
          text: 'Decrypt',
          attrs: { type: 'button' },
          onClick: async () => {
            try {
              const dec = await api('GET', `/api/vault/${encodeURIComponent(d.id)}/decrypt`);
              const out = $('vault-out');
              out.textContent = JSON.stringify(dec.document, null, 2);
              out.classList.remove('hidden');
            } catch (e) {
              showToast(e.message);
            }
          },
        });
        const holdBtn = makeEl('button', {
          className: 'secondary',
          text: d.legalHold ? 'Clear Hold' : 'Legal Hold',
          attrs: { type: 'button' },
          onClick: async () => {
            try {
              await api('POST', `/api/vault/${encodeURIComponent(d.id)}/legal-hold`, {
                legalHold: !d.legalHold,
                reason: 'EBA / NCA Supervisory Examination',
              });
              showToast(`Updated legal hold for ${d.id}`);
              loadAll();
            } catch (e) {
              showToast(e.message);
            }
          },
        });
        vltBody.appendChild(
          makeEl('tr', {}, [
            makeEl('td', { text: d.id }),
            makeEl('td', { text: d.title }),
            makeEl('td', { text: d.memberState }),
            makeEl('td', { text: `v${d.kekVersionAtWrite}` }),
            makeEl('td', { text: d.retainUntil.slice(0, 10) }),
            makeEl('td', {}, [makeEl('span', { className: badgeClass(d.status), text: d.legalHold ? 'LEGAL_HOLD' : d.status })]),
            makeEl('td', {}, [decBtn, ' ', holdBtn]),
          ])
        );
      }

      // Webhooks
      const whBody = $('wh-tbody');
      whBody.replaceChildren();
      try {
        const whRes = await api('GET', '/api/webhooks');
        for (const w of whRes.webhooks || []) {
          const rotBtn = makeEl('button', {
            className: 'secondary',
            text: 'Rotate Secret',
            attrs: { type: 'button' },
            onClick: async () => {
              try {
                const rot = await api('POST', `/api/webhooks/${encodeURIComponent(w.id)}/rotate-secret`, { graceSeconds: 3600 });
                const out = $('export-out');
                out.textContent = JSON.stringify(rot, null, 2);
                out.classList.remove('hidden');
                showToast(`Rotated secret for ${w.id}`);
              } catch (e) {
                showToast(e.message);
              }
            },
          });
          whBody.appendChild(
            makeEl('tr', {}, [
              makeEl('td', { text: w.id }),
              makeEl('td', { text: w.name }),
              makeEl('td', { text: w.url }),
              makeEl('td', { text: w.active ? 'ACTIVE' : 'DISABLED' }),
              makeEl('td', {}, [rotBtn]),
            ])
          );
        }
      } catch {
        // Role without webhooks:read permission
      }
    } catch (err) {
      showToast(err.message);
    }
  }

  // Navigation
  for (const btn of document.querySelectorAll('.nav-btn')) {
    btn.addEventListener('click', () => {
      for (const b of document.querySelectorAll('.nav-btn')) b.classList.remove('active');
      for (const v of document.querySelectorAll('.view')) v.classList.remove('active');
      btn.classList.add('active');
      const target = $(btn.getAttribute('data-view'));
      if (target) target.classList.add('active');
    });
  }

  $('role-select').addEventListener('change', (e) => {
    apiKey = e.target.value;
    loadAll();
  });

  $('btn-refresh').addEventListener('click', loadAll);

  $('btn-run-radar').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/radar/run', { force: false });
      const out = $('overview-out');
      out.textContent = JSON.stringify(res, null, 2);
      out.classList.remove('hidden');
      showToast(`Radar PSPR1 complete (${res.radar.postureScorePct}%)`);
      loadAll();
    } catch (e) {
      showToast(e.message);
    }
  });

  $('btn-rotate-jwks').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/keys/rotate', {});
      const out = $('overview-out');
      out.textContent = JSON.stringify(res, null, 2);
      out.classList.remove('hidden');
      showToast(`Rotated Ed25519 JWKS -> ${res.activeKid}`);
    } catch (e) {
      showToast(e.message);
    }
  });

  $('btn-toggle-freeze').addEventListener('click', async () => {
    try {
      await api('POST', '/api/governance/freeze', {
        frozen: !isFrozen,
        reason: 'EBA / NCA Supervisory Directive',
      });
      showToast(isFrozen ? 'Supervisory freeze cleared' : 'Supervisory freeze activated');
      loadAll();
    } catch (e) {
      showToast(e.message);
    }
  });

  $('btn-preview-fee').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/preview/fee-parity', {
        channelSchedules: [
          {
            channel: 'ONLINE_BANKING',
            sctStandardFeeEurCents: $('psp-sct-fee').value,
            sctInstFeeEurCents: $('psp-inst-fee').value,
            monthlyTxCount: '10000',
          },
        ],
        vopFeeEurCents: $('psp-vop-fee').value,
      });
      const out = $('fee-preview-out');
      out.textContent = JSON.stringify(res, null, 2);
      out.classList.remove('hidden');
    } catch (e) {
      showToast(e.message);
    }
  });

  $('psp-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('POST', '/api/psps', {
        legalName: $('psp-name').value,
        lei: $('psp-lei').value,
        bic: $('psp-bic').value,
        memberState: $('psp-ms').value,
        ncaAuthority: $('psp-nca').value,
        pspType: $('psp-type').value,
        vopFeeEurCents: $('psp-vop-fee').value,
        channelSchedules: [
          {
            channel: 'ONLINE_BANKING',
            sctStandardFeeEurCents: $('psp-sct-fee').value,
            sctInstFeeEurCents: $('psp-inst-fee').value,
            monthlyTxCount: '10000',
          },
        ],
      });
      showToast('PSP registered');
      $('psp-form').reset();
      loadAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  $('btn-preview-vop').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/preview/vop', {
        iban: $('vop-iban').value,
        suppliedName: $('vop-supplied').value,
        registeredName: $('vop-registered').value,
        payerType: $('vop-payer-type').value,
        responseTimeMs: Number($('vop-ms').value),
      });
      const out = $('vop-preview-out');
      out.textContent = JSON.stringify(res, null, 2);
      out.classList.remove('hidden');
    } catch (err) {
      showToast(err.message);
    }
  });

  $('vop-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const res = await api('POST', '/api/vop/check', {
        pspId: $('vop-psp').value,
        iban: $('vop-iban').value,
        suppliedName: $('vop-supplied').value,
        registeredName: $('vop-registered').value,
        payerType: $('vop-payer-type').value,
        responseTimeMs: Number($('vop-ms').value),
      });
      showToast(`VoP ${res.vop.outcome} (${res.vop.similarityBps} bps)`);
      loadAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  $('tx-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const res = await api('POST', '/api/transfers', {
        pspId: $('tx-psp').value,
        vopCheckId: $('tx-vop-id').value.trim() || undefined,
        vopOutcome: $('tx-vop-id').value.trim() ? undefined : 'MATCH',
        payerIban: $('tx-payer-iban').value,
        payeeIban: $('tx-payee-iban').value,
        amountEurCents: $('tx-amount').value,
        elapsedMs: Number($('tx-elapsed').value),
        feeChargedEurCents: $('tx-inst-fee').value,
        standardSctFeeEurCents: $('tx-std-fee').value,
        payerOverrideConfirmed: $('tx-override').checked,
      });
      showToast(`SCT Inst ${res.transfer.status}`);
      loadAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  $('sweep-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('POST', '/api/sanctions-sweeps', {
        pspId: $('sweep-psp').value,
        euSanctionsListVersion: $('sweep-list-ver').value,
        hoursSincePreviousSweep: Number($('sweep-hours').value),
        txScreeningDisabledVerified: $('sweep-tx-disabled').checked,
        triggeredByListUpdate: $('sweep-list-trigger').checked,
        customers: [
          { id: 'PSU-01', name: 'Clara Weber' },
          { id: 'PSU-02', name: 'Nordic Components GmbH' },
        ],
        sanctionsList: [{ id: 'EU-269-01', name: 'Sanctioned Holding Corp' }],
      });
      showToast('Art. 5d daily sanctions sweep recorded');
      loadAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  $('fraud-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('POST', '/api/fraud-claims', {
        pspId: $('fraud-psp').value,
        claimantRef: $('fraud-claimant').value,
        amountEurCents: $('fraud-amount').value,
        fraudScenario: $('fraud-scenario').value,
        payerType: $('fraud-payer-type').value,
        policeReportFiled: $('fraud-police').checked,
        ecpNotified: $('fraud-ecp').checked,
      });
      showToast('APP fraud claim submitted');
      loadAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  $('waiver-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('POST', '/api/waivers', {
        pspId: $('wav-psp').value,
        waiverType: $('wav-type').value,
        durationDays: Number($('wav-days').value),
        reason: $('wav-reason').value,
      });
      showToast('Operational waiver requested');
      loadAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  $('invite-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const res = await api('POST', '/api/portal/invites', {
        pspId: $('inv-psp').value,
        externalRole: $('inv-role').value,
        recipientName: $('inv-name').value,
        pin: $('inv-pin').value,
      });
      showToast(`Portal invite created: ${res.invite.id}`);
      loadAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  $('vault-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('POST', '/api/vault', {
        pspId: $('vlt-psp').value,
        docType: $('vlt-type').value,
        title: $('vlt-title').value,
        content: $('vlt-content').value,
      });
      showToast('Encrypted vault document stored (AES-256-GCM)');
      loadAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  $('btn-rotate-kek').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/vault/rotate-kek', {});
      showToast(`Vault KEK rotated to v${res.kekVersion}`);
      loadAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  $('wh-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('POST', '/api/webhooks', {
        name: $('wh-name').value,
        url: $('wh-url').value,
      });
      showToast('Webhook registered');
      loadAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  for (const btn of document.querySelectorAll('.export-btn')) {
    btn.addEventListener('click', () => {
      const path = btn.getAttribute('data-export');
      window.open(`${path}?apiKey=${encodeURIComponent(apiKey)}`, '_blank');
    });
  }

  $('btn-verify-audit').addEventListener('click', async () => {
    try {
      const res = await api('GET', '/api/audit/verify');
      const out = $('export-out');
      out.textContent = JSON.stringify(res, null, 2);
      out.classList.remove('hidden');
      showToast(`Audit chain valid: ${res.valid} (${res.count} entries)`);
    } catch (err) {
      showToast(err.message);
    }
  });

  loadAll();
})();
