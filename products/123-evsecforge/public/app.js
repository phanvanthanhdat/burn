(function () {
  'use strict';

  var state = {
    apiKey: 'evf_cpo_dev_key_123',
    overview: null,
  };

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function setStatus(msg) {
    var banner = document.getElementById('statusBanner');
    if (banner) banner.textContent = msg;
  }

  async function api(method, path, body) {
    var headers = { Accept: 'application/json', 'X-API-Key': state.apiKey };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    var res = await fetch(path, {
      method: method,
      headers: headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    var json = await res.json().catch(function () {
      return {};
    });
    if (!res.ok) {
      throw new Error(json.message || json.error || 'HTTP ' + res.status);
    }
    return json;
  }

  function renderTable(containerId, headers, rows) {
    var wrap = document.getElementById(containerId);
    if (!wrap) return;
    var table = el('table');
    var thead = el('thead');
    var htr = el('tr');
    headers.forEach(function (h) {
      htr.appendChild(el('th', null, h));
    });
    thead.appendChild(htr);
    table.appendChild(thead);

    var tbody = el('tbody');
    if (rows.length === 0) {
      var emptyTr = el('tr');
      var emptyTd = el('td', null, 'No records found.');
      emptyTd.colSpan = headers.length;
      emptyTr.appendChild(emptyTd);
      tbody.appendChild(emptyTr);
    } else {
      rows.forEach(function (cols) {
        var tr = el('tr');
        cols.forEach(function (cell) {
          var td = el('td');
          if (cell instanceof Node) td.appendChild(cell);
          else td.textContent = cell === undefined || cell === null ? '' : String(cell);
          tr.appendChild(td);
        });
        tbody.appendChild(tr);
      });
    }
    table.appendChild(tbody);
    wrap.replaceChildren(table);
  }

  async function loadAll() {
    try {
      var overview = await api('GET', '/api/overview');
      state.overview = overview;
      var badge = document.getElementById('actorBadge');
      if (badge && overview.actor) {
        badge.textContent = overview.actor.role + ' (' + overview.actor.regionScope + ')';
      }

      var kpis = [
        ['Stations Cleared', overview.passedStations + ' / ' + overview.totalStations],
        ['Open Blockers', overview.totalBlockers],
        ['Open Grid Incidents', overview.openIncidentCount],
        ['10-Yr Vault Records', overview.vaultCount],
        ['Regulatory Exposure', overview.totalExposureUsd],
        ['Audit Chain', overview.auditChain && overview.auditChain.valid ? 'VERIFIED' : 'BROKEN'],
      ];
      var kpiGrid = document.getElementById('kpiGrid');
      var cards = kpis.map(function (item) {
        var card = el('div', 'card');
        card.appendChild(el('div', 'kpi-label', item[0]));
        card.appendChild(el('div', 'kpi-value', item[1]));
        return card;
      });
      kpiGrid.replaceChildren.apply(kpiGrid, cards);

      renderTable(
        'overviewStationsWrap',
        ['Station', 'Registry ID', 'Tier', 'Region', 'Gate', 'Controls', 'Exposure'],
        (overview.stations || []).map(function (s) {
          var pillClass = s.status === 'PASS' ? 'pill' : s.status === 'FROZEN' ? 'pill danger' : 'pill warn';
          return [
            s.stationName,
            s.stationRegistryId,
            s.chargerTier,
            s.evRegion,
            el('span', pillClass, s.status),
            s.controlsPassed + '/' + s.controlsTotal,
            s.exposure ? s.exposure.totalExposureUsd : '$0.00',
          ];
        })
      );

      var [sts, ctrls, evses, fws, incs, auds, vnds, waivs, invs, vault, whs, audit] = await Promise.all([
        api('GET', '/api/stations'),
        api('GET', '/api/controls'),
        api('GET', '/api/evse-assets'),
        api('GET', '/api/firmware-pki'),
        api('GET', '/api/incidents'),
        api('GET', '/api/audits'),
        api('GET', '/api/vendors'),
        api('GET', '/api/waivers'),
        api('GET', '/api/portal/invites').catch(function () {
          return { invites: [] };
        }),
        api('GET', '/api/vault'),
        api('GET', '/api/webhooks').catch(function () {
          return { webhooks: [], deliveries: [] };
        }),
        api('GET', '/api/audit'),
      ]);

      renderTable(
        'stationsTableWrap',
        ['ID', 'Station', 'Registry ID', 'Tier', 'Status', 'Gate'],
        (sts.stations || []).map(function (s) {
          return [s.id, s.name, s.stationRegistryId, s.chargerTier, s.status, s.gate ? s.gate.status : ''];
        })
      );

      renderTable(
        'controlsTableWrap',
        ['Code', 'Pillar', 'Title', 'Status'],
        (ctrls.controls || []).slice(0, 24).map(function (c) {
          return [c.code, c.pillar, c.title, c.status];
        })
      );

      renderTable(
        'evseTableWrap',
        ['ID', 'EVSE ID', 'Charger', 'OCPP', 'PKI', 'Uptime', 'Status'],
        (evses.evseAssets || []).map(function (a) {
          return [
            a.id,
            a.evseId,
            a.name,
            'Profile ' + a.ocppSecurityProfile,
            a.iso15118PkiValid ? 'VALID' : 'INVALID',
            (Number(a.uptimeBps || 0) / 100).toFixed(2) + '%',
            a.status,
          ];
        })
      );

      renderTable(
        'fwTableWrap',
        ['ID', 'Type', 'Title', 'Compliant', 'Status'],
        (fws.firmwarePki || []).map(function (f) {
          return [f.id, f.recordType, f.title, f.evaluation && f.evaluation.compliant ? 'YES' : 'NO', f.status];
        })
      );

      renderTable(
        'incidentsTableWrap',
        ['ID', 'Type', 'Title', 'Status', 'NIS2/CISA Deadline'],
        (incs.incidents || []).map(function (i) {
          return [i.id, i.incidentType, i.title, i.status, i.nis2CisaDeadlineAt || ''];
        })
      );

      renderTable(
        'auditsTableWrap',
        ['ID', 'Type', 'Title', 'Days Ago', 'Status'],
        (auds.audits || []).map(function (a) {
          return [a.id, a.auditType, a.title, a.conductedWithinDays, a.status];
        })
      );

      renderTable(
        'invitesTableWrap',
        ['Invite ID', 'Recipient', 'Role', 'Station', 'Status', 'Expires'],
        (invs.invites || []).map(function (i) {
          return [i.id, i.recipientName, i.recipientRole, i.stationId, i.status, i.expiresAt];
        })
      );

      renderTable(
        'vendorsTableWrap',
        ['ID', 'OEM / eMSP Partner', 'Category', 'Status'],
        (vnds.vendors || []).map(function (v) {
          return [v.id, v.name, v.category, v.status];
        })
      );

      renderTable(
        'waiversTableWrap',
        ['ID', 'Control', 'Compensating Safeguard', 'Status', 'Expires'],
        (waivs.waivers || []).map(function (w) {
          return [w.id, w.controlCode, w.compensatingControl, w.status, w.expiresAt];
        })
      );

      renderTable(
        'vaultTableWrap',
        ['ID', 'Title', 'Type', 'Retention (mo)', 'Legal Hold', 'Shredded'],
        (vault.records || []).map(function (v) {
          return [v.id, v.title, v.artifactType, v.retentionMonths, v.legalHold ? 'YES' : 'NO', v.shredded ? 'YES' : 'NO'];
        })
      );

      renderTable(
        'webhooksTableWrap',
        ['ID', 'Name', 'URL', 'Events'],
        (whs.webhooks || []).map(function (w) {
          return [w.id, w.name, w.url, (w.events || []).join(', ')];
        })
      );

      renderTable(
        'auditTableWrap',
        ['Seq', 'Time', 'Action', 'Actor', 'Summary'],
        (audit.entries || []).slice(0, 25).map(function (e) {
          return [e.seq, e.ts, e.action, e.actorId, e.summary];
        })
      );

      setStatus('Loaded EVSecForge live state (' + overview.passedStations + '/' + overview.totalStations + ' stations cleared).');
    } catch (err) {
      setStatus('Error: ' + err.message);
    }
  }

  document.getElementById('sidebarNav').addEventListener('click', function (ev) {
    var btn = ev.target.closest('.nav-btn');
    if (!btn) return;
    var view = btn.getAttribute('data-view');
    document.querySelectorAll('.nav-btn').forEach(function (b) {
      b.classList.toggle('active', b === btn);
    });
    document.querySelectorAll('.view').forEach(function (sec) {
      sec.classList.toggle('active', sec.id === 'view-' + view);
    });
  });

  document.getElementById('connectBtn').addEventListener('click', function () {
    state.apiKey = document.getElementById('apiKeyInput').value.trim();
    loadAll();
  });

  document.getElementById('runRadarBtn').addEventListener('click', async function () {
    try {
      await api('POST', '/api/radar/run', {});
      setStatus('Posture Radar sweep completed and signed with EVPR1.');
      loadAll();
    } catch (err) {
      setStatus('Radar error: ' + err.message);
    }
  });

  document.getElementById('toggleFreezeBtn').addEventListener('click', async function () {
    try {
      var nextFreeze = !(state.overview && state.overview.globalFreeze);
      await api('POST', '/api/governance/freeze', {
        freeze: nextFreeze,
        reason: nextFreeze ? 'Studio Manual V2G Grid Hold' : null,
      });
      setStatus(nextFreeze ? 'Global Grid Freeze ENABLED.' : 'Global Grid Freeze CLEARED.');
      loadAll();
    } catch (err) {
      setStatus('Freeze error: ' + err.message);
    }
  });

  document.getElementById('rotateKeyBtn').addEventListener('click', async function () {
    try {
      var res = await api('POST', '/api/keys/rotate', {});
      setStatus('Rotated Ed25519 JWKS key -> ' + res.activeKid);
      loadAll();
    } catch (err) {
      setStatus('Key rotation error: ' + err.message);
    }
  });

  document.getElementById('rotateKekBtn').addEventListener('click', async function () {
    try {
      var res = await api('POST', '/api/vault/rotate-kek', {});
      setStatus('Rotated AES-256-GCM Vault KEK -> ' + res.newKekId + ' (' + res.rewrapped + ' rewrapped)');
      loadAll();
    } catch (err) {
      setStatus('KEK rotation error: ' + err.message);
    }
  });

  document.getElementById('stationForm').addEventListener('submit', async function (ev) {
    ev.preventDefault();
    try {
      await api('POST', '/api/stations', {
        name: document.getElementById('stName').value,
        stationRegistryId: document.getElementById('stRegId').value,
        evRegion: document.getElementById('stRegion').value,
        chargerTier: document.getElementById('stTier').value,
      });
      setStatus('Station registered.');
      loadAll();
    } catch (err) {
      setStatus('Station error: ' + err.message);
    }
  });

  document.getElementById('evseForm').addEventListener('submit', async function (ev) {
    ev.preventDefault();
    try {
      await api('POST', '/api/evse-assets', {
        stationId: document.getElementById('evseStId').value,
        evseId: document.getElementById('evseIdInput').value,
        name: document.getElementById('evseName').value,
        ocppSecurityProfile: 3,
        tlsVersion: 'TLSv1.3',
        iso15118PkiValid: true,
        ocspStaplingEnabled: true,
        tpm2HsmEnabled: true,
        signedFirmwareBootVerified: true,
        tamperSwitchSealed: true,
        paymentTerminalAntiSkimVerified: true,
        uptimeBps: 9910,
      });
      setStatus('EVSE charger registered.');
      loadAll();
    } catch (err) {
      setStatus('EVSE error: ' + err.message);
    }
  });

  document.getElementById('fwForm').addEventListener('submit', async function (ev) {
    ev.preventDefault();
    try {
      await api('POST', '/api/firmware-pki', {
        stationId: document.getElementById('fwStId').value,
        recordType: document.getElementById('fwType').value,
        title: document.getElementById('fwTitle').value,
        signatureVerified: true,
        secureBootCompatible: true,
        rollbackImageVerified: true,
        canaryRolloutPct: 10,
        offlineAvEngines: 2,
        certChainValidated: true,
        ocspResponderReachable: true,
        dualControlCeremonyWitnessed: true,
      });
      setStatus('Firmware OTA / PKI rotation recorded.');
      loadAll();
    } catch (err) {
      setStatus('Firmware/PKI error: ' + err.message);
    }
  });

  document.getElementById('incidentForm').addEventListener('submit', async function (ev) {
    ev.preventDefault();
    try {
      await api('POST', '/api/incidents', {
        stationId: document.getElementById('incStId').value,
        incidentType: document.getElementById('incType').value,
        title: document.getElementById('incTitle').value,
      });
      setStatus('Grid / NIS2 incident opened.');
      loadAll();
    } catch (err) {
      setStatus('Incident error: ' + err.message);
    }
  });

  document.getElementById('inviteForm').addEventListener('submit', async function (ev) {
    ev.preventDefault();
    try {
      var res = await api('POST', '/api/portal/invites', {
        stationId: document.getElementById('invStId').value,
        recipientName: document.getElementById('invName').value,
        pin: document.getElementById('invPin').value,
      });
      setStatus('Portal invite created: ' + res.invite.id);
      loadAll();
    } catch (err) {
      setStatus('Invite error: ' + err.message);
    }
  });

  loadAll();
})();
