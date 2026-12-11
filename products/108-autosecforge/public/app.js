'use strict';

(function () {
  const state = {
    apiKey: 'autosec_adm_demo_001',
    programs: [],
  };

  function el(tag, text, className) {
    const node = document.createElement(tag);
    if (text !== undefined && text !== null) node.textContent = String(text);
    if (className) node.className = className;
    return node;
  }

  function makePill(text, kind) {
    return el('span', text, `pill pill-${kind}`);
  }

  function setStatus(msg) {
    const banner = document.getElementById('statusBanner');
    if (banner) banner.textContent = msg;
  }

  async function api(method, path, body) {
    const opts = {
      method,
      headers: {
        'X-API-Key': state.apiKey,
      },
    };
    if (body !== undefined) {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(path, opts);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return data;
  }

  function populateProgramSelects() {
    const ids = ['taraProgramSelect', 'otaProgramSelect', 'vaultProgramSelect'];
    for (const id of ids) {
      const sel = document.getElementById(id);
      if (!sel) continue;
      const nodes = state.programs.map((p) => {
        const opt = el('option', `${p.name} (${p.region})`);
        opt.value = p.id;
        return opt;
      });
      sel.replaceChildren(...nodes);
    }
  }

  function renderKpis(overview) {
    const grid = document.getElementById('kpiGrid');
    if (!grid) return;
    const s = overview.summary;
    const cards = [
      ['Vehicle Programs', s.totalPrograms],
      ['Gate PASS', s.passedPrograms],
      ['Gate BLOCKED', s.blockedPrograms],
      ['Open PSIRT CVEs', s.openPsirtIncidents],
      ['Open TARA Risks', s.openHighTaras],
      ['15-Yr Vault Docs', s.vaultRecords],
    ];
    grid.replaceChildren(
      ...cards.map(([label, val]) => {
        const card = el('div', null, 'kpi-card');
        card.append(el('div', label, 'label'), el('div', val, 'value'));
        return card;
      })
    );
  }

  function renderPrograms(programs) {
    const tbody = document.getElementById('programsTbody');
    if (!tbody) return;
    tbody.replaceChildren(
      ...programs.map((p) => {
        const tr = el('tr');
        const gate = p.gate;
        const kind = gate.decision === 'PASS' ? 'pass' : gate.decision === 'FROZEN' ? 'warn' : 'blocked';
        const tdExports = el('td');
        const linkDossier = el('a', 'A4 Dossier');
        linkDossier.href = `/api/exports/dossier/${encodeURIComponent(p.id)}.html?apiKey=${encodeURIComponent(state.apiKey)}`;
        linkDossier.target = '_blank';
        const linkBundle = el('a', ' | JSON');
        linkBundle.href = `/api/programs/${encodeURIComponent(p.id)}/type-approval-bundle?apiKey=${encodeURIComponent(state.apiKey)}`;
        linkBundle.target = '_blank';
        tdExports.append(linkDossier, linkBundle);

        const tdGate = el('td');
        tdGate.append(makePill(gate.decision, kind));

        tr.append(
          el('td', `${p.name} (${p.oemName})`),
          el('td', `${p.region} / ${p.uneceCategory}`),
          el('td', `${p.referenceVin} | ${p.eMark} | ${p.rxswin}`),
          el('td', `${gate.controlsSummary.passed}/${gate.controlsSummary.total}`),
          el('td', gate.financialExposure.totalExposureEur),
          tdGate,
          tdExports
        );
        return tr;
      })
    );
  }

  function renderTara(list) {
    const tbody = document.getElementById('taraTbody');
    if (!tbody) return;
    tbody.replaceChildren(
      ...list.map((t) => {
        const tr = el('tr');
        const tdStatus = el('td');
        tdStatus.append(makePill(t.status, t.status === 'APPROVED' ? 'pass' : 'warn'));
        tr.append(
          el('td', t.assetName),
          el('td', t.programId),
          el('td', t.r155Category),
          el('td', t.evaluation.cal),
          el('td', `${t.evaluation.preMitigation.riskValue} -> ${t.evaluation.effectiveRiskValue}`),
          el('td', t.evaluation.riskTreatment),
          tdStatus
        );
        return tr;
      })
    );
  }

  function renderOta(list) {
    const tbody = document.getElementById('otaTbody');
    if (!tbody) return;
    tbody.replaceChildren(
      ...list.map((o) => {
        const tr = el('tr');
        const tdStatus = el('td');
        tdStatus.append(makePill(o.status, o.status === 'APPROVED_RELEASED' ? 'pass' : o.status === 'FAILED_INTEGRITY' ? 'blocked' : 'warn'));
        tr.append(
          el('td', o.ecuTarget),
          el('td', o.rxswin),
          el('td', `v${o.previousSecurityVersion} -> v${o.securityVersion}`),
          el('td', `${o.minBatterySocPercent}% / ${o.requiresStandstillSafeState ? 'STANDSTILL' : 'UNSAFE'}`),
          el('td', o.integrityCheck && o.integrityCheck.passed ? 'PASS' : 'FAIL'),
          tdStatus
        );
        return tr;
      })
    );
  }

  function renderSuppliers(list) {
    const tbody = document.getElementById('suppliersTbody');
    if (!tbody) return;
    tbody.replaceChildren(
      ...list.map((c) => {
        const tr = el('tr');
        tr.append(
          el('td', c.supplierName),
          el('td', c.tier),
          el('td', c.ecuSupplied),
          el('td', c.tisaxLabel),
          el('td', `${c.psirtSlaHours}h`),
          el('td', c.status)
        );
        return tr;
      })
    );
  }

  function renderPentests(list) {
    const tbody = document.getElementById('pentestsTbody');
    if (!tbody) return;
    tbody.replaceChildren(
      ...list.map((p) => {
        const tr = el('tr');
        tr.append(
          el('td', p.labName),
          el('td', p.targetCal),
          el('td', p.fuzzingHours),
          el('td', `${p.openCriticalFindings} / ${p.openHighFindings}`),
          el('td', p.status)
        );
        return tr;
      })
    );
  }

  function renderIncidents(list) {
    const tbody = document.getElementById('incidentsTbody');
    if (!tbody) return;
    tbody.replaceChildren(
      ...list.map((i) => {
        const tr = el('tr');
        tr.append(
          el('td', i.cveId),
          el('td', i.ecuAffected),
          el('td', `${i.severity} (${i.cvssScore})`),
          el('td', `${i.fleetPatchedPercent}%`),
          el('td', i.taaNotifyDeadlineAt),
          el('td', i.status)
        );
        return tr;
      })
    );
  }

  function renderWaivers(list) {
    const tbody = document.getElementById('waiversTbody');
    if (!tbody) return;
    tbody.replaceChildren(
      ...list.map((w) => {
        const tr = el('tr');
        tr.append(
          el('td', w.targetCode),
          el('td', w.programId),
          el('td', w.justification),
          el('td', w.expiresAt),
          el('td', w.status)
        );
        return tr;
      })
    );
  }

  function renderVault(records) {
    const tbody = document.getElementById('vaultTbody');
    if (!tbody) return;
    tbody.replaceChildren(
      ...records.map((r) => {
        const tr = el('tr');
        tr.append(
          el('td', r.id),
          el('td', r.title),
          el('td', r.programId),
          el('td', `${r.retentionMonths} mos`),
          el('td', r.legalHold ? 'LOCKED' : 'No'),
          el('td', r.shredded ? 'SHREDDED' : 'ENCRYPTED')
        );
        return tr;
      })
    );
  }

  function renderInvites(invites) {
    const tbody = document.getElementById('invitesTbody');
    if (!tbody) return;
    tbody.replaceChildren(
      ...invites.map((i) => {
        const tr = el('tr');
        tr.append(
          el('td', i.id),
          el('td', i.partnerName),
          el('td', i.partnerRole),
          el('td', (i.programIds || []).join(', ')),
          el('td', i.status)
        );
        return tr;
      })
    );
  }

  function renderWebhooks(hooks) {
    const tbody = document.getElementById('webhooksTbody');
    if (!tbody) return;
    tbody.replaceChildren(
      ...hooks.map((h) => {
        const tr = el('tr');
        tr.append(
          el('td', h.name),
          el('td', h.url),
          el('td', (h.events || []).join(', ')),
          el('td', h.active ? 'YES' : 'NO')
        );
        return tr;
      })
    );
  }

  function renderAudit(audit) {
    const sum = document.getElementById('auditChainSummary');
    if (sum) {
      sum.textContent = `SHA-256 Hash Chain: ${audit.chain.valid ? 'VERIFIED INTACT' : 'BROKEN'} (${audit.chain.count} records)`;
    }
    const tbody = document.getElementById('auditTbody');
    if (!tbody) return;
    tbody.replaceChildren(
      ...(audit.entries || []).slice(0, 30).map((e) => {
        const tr = el('tr');
        tr.append(
          el('td', e.seq),
          el('td', e.ts),
          el('td', e.action),
          el('td', `${e.actorId} (${e.actorRole})`),
          el('td', e.summary),
          el('td', String(e.hash || '').slice(0, 14))
        );
        return tr;
      })
    );
  }

  async function refreshAll() {
    try {
      const overview = await api('GET', '/api/overview');
      renderKpis(overview);
      setStatus(`Connected as ${overview.actor.name} [${overview.actor.role} | Scope: ${overview.actor.regionScope}]`);

      const [progs, tara, ota, sups, pts, incs, wavs, vault, audit] = await Promise.all([
        api('GET', '/api/programs'),
        api('GET', '/api/tara'),
        api('GET', '/api/ota'),
        api('GET', '/api/suppliers'),
        api('GET', '/api/pentests'),
        api('GET', '/api/incidents'),
        api('GET', '/api/waivers'),
        api('GET', '/api/vault'),
        api('GET', '/api/audit'),
      ]);

      state.programs = progs.programs || [];
      populateProgramSelects();
      renderPrograms(state.programs);
      renderTara(tara.taraThreats || []);
      renderOta(ota.otaPackages || []);
      renderSuppliers(sups.supplierCias || []);
      renderPentests(pts.pentests || []);
      renderIncidents(incs.incidents || []);
      renderWaivers(wavs.waivers || []);
      renderVault(vault.records || []);
      renderAudit(audit);

      try {
        const inv = await api('GET', '/api/portal/invites');
        renderInvites(inv.invites || []);
      } catch {
        renderInvites([]);
      }
      try {
        const wh = await api('GET', '/api/webhooks');
        renderWebhooks(wh.webhooks || []);
      } catch {
        renderWebhooks([]);
      }
    } catch (err) {
      setStatus(`Error: ${err.message}`);
    }
  }

  function wireNavigation() {
    document.querySelectorAll('.nav-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
        document.querySelectorAll('.view').forEach((v) => v.classList.remove('active'));
        btn.classList.add('active');
        const target = document.getElementById(`view-${btn.dataset.view}`);
        if (target) target.classList.add('active');
      });
    });
  }

  function wireActions() {
    const preset = document.getElementById('rolePresetSelect');
    const keyInput = document.getElementById('apiKeyInput');
    if (preset && keyInput) {
      preset.addEventListener('change', () => {
        keyInput.value = preset.value;
        state.apiKey = preset.value;
        refreshAll();
      });
    }
    const connectBtn = document.getElementById('connectBtn');
    if (connectBtn) {
      connectBtn.addEventListener('click', () => {
        state.apiKey = keyInput.value.trim();
        refreshAll();
      });
    }

    const createProgBtn = document.getElementById('createProgBtn');
    if (createProgBtn) {
      createProgBtn.addEventListener('click', async () => {
        try {
          await api('POST', '/api/programs', {
            name: document.getElementById('progName').value || 'New SDV Program',
            oemName: document.getElementById('progOem').value,
            region: document.getElementById('progRegion').value,
            referenceVin: document.getElementById('progVin').value,
            rxswin: document.getElementById('progRxswin').value,
            eMark: document.getElementById('progEmark').value,
          });
          setStatus('Vehicle program registered with 12 ISO 21434 / UNECE R155-R156 controls.');
          refreshAll();
        } catch (err) {
          setStatus(`Error: ${err.message}`);
        }
      });
    }

    const runRadarBtn = document.getElementById('runRadarBtn');
    if (runRadarBtn) {
      runRadarBtn.addEventListener('click', async () => {
        try {
          await api('POST', '/api/radar/run', {});
          setStatus('24h CSMS/SUMS Posture Radar signed (ASPR1).');
          refreshAll();
        } catch (err) {
          setStatus(`Error: ${err.message}`);
        }
      });
    }

    const createTaraBtn = document.getElementById('createTaraBtn');
    if (createTaraBtn) {
      createTaraBtn.addEventListener('click', async () => {
        try {
          await api('POST', '/api/tara', {
            programId: document.getElementById('taraProgramSelect').value,
            assetName: document.getElementById('taraAsset').value,
            r155Category: document.getElementById('taraR155Cat').value,
            damageScenario: document.getElementById('taraDamage').value,
            impact: { safety: document.getElementById('taraSafety').value, financial: 'MAJOR', operational: 'MAJOR', privacy: 'NEGLIGIBLE' },
            attackVector: 'REMOTE_BACKEND_OTA',
          });
          setStatus('TARA scenario evaluated & recorded.');
          refreshAll();
        } catch (err) {
          setStatus(`Error: ${err.message}`);
        }
      });
    }

    const createOtaBtn = document.getElementById('createOtaBtn');
    if (createOtaBtn) {
      createOtaBtn.addEventListener('click', async () => {
        try {
          await api('POST', '/api/ota', {
            programId: document.getElementById('otaProgramSelect').value,
            ecuTarget: document.getElementById('otaEcu').value,
            rxswin: document.getElementById('otaRxswin').value,
            previousSecurityVersion: Number(document.getElementById('otaPrevSec').value),
            securityVersion: Number(document.getElementById('otaNewSec').value),
            minBatterySocPercent: Number(document.getElementById('otaSoc').value),
            imageSha256: 'a'.repeat(64),
            cryptographicSignaturePresent: true,
            affectsTypeApproval: true,
            safetyRelevant: true,
            requiresStandstillSafeState: true,
            rollbackTested: true,
            userNotificationEnabled: true,
          });
          setStatus('OTA package checked against UNECE R156 integrity gate.');
          refreshAll();
        } catch (err) {
          setStatus(`Error: ${err.message}`);
        }
      });
    }

    const storeVaultBtn = document.getElementById('storeVaultBtn');
    if (storeVaultBtn) {
      storeVaultBtn.addEventListener('click', async () => {
        try {
          await api('POST', '/api/vault', {
            programId: document.getElementById('vaultProgramSelect').value,
            title: document.getElementById('vaultTitle').value,
            content: document.getElementById('vaultContent').value,
          });
          setStatus('Evidence encrypted with AES-256-GCM & locked for 15 years.');
          refreshAll();
        } catch (err) {
          setStatus(`Error: ${err.message}`);
        }
      });
    }

    const rotateKekBtn = document.getElementById('rotateKekBtn');
    if (rotateKekBtn) {
      rotateKekBtn.addEventListener('click', async () => {
        try {
          await api('POST', '/api/vault/rotate-kek', {});
          setStatus('Vault KEK rotated & active DEKs rewrapped.');
          refreshAll();
        } catch (err) {
          setStatus(`Error: ${err.message}`);
        }
      });
    }

    const createWhBtn = document.getElementById('createWhBtn');
    if (createWhBtn) {
      createWhBtn.addEventListener('click', async () => {
        try {
          await api('POST', '/api/webhooks', {
            name: document.getElementById('whName').value,
            url: document.getElementById('whUrl').value,
          });
          setStatus('Webhook registered.');
          refreshAll();
        } catch (err) {
          setStatus(`Error: ${err.message}`);
        }
      });
    }

    const rotateJwksBtn = document.getElementById('rotateJwksBtn');
    if (rotateJwksBtn) {
      rotateJwksBtn.addEventListener('click', async () => {
        try {
          await api('POST', '/api/keys/rotate', {});
          setStatus('Ed25519 JWKS signing key rotated.');
          refreshAll();
        } catch (err) {
          setStatus(`Error: ${err.message}`);
        }
      });
    }
  }

  document.addEventListener('DOMContentLoaded', () => {
    wireNavigation();
    wireActions();
    refreshAll();
  });
})();
