(function () {
  'use strict';

  var state = {
    apiKey: 'bess_dir_dev_key_125',
    overview: null,
    sites: [],
    controls: [],
    bessUnits: [],
    audits: [],
    firmwareInterlocks: [],
    incidents: [],
    vendors: [],
    waivers: [],
    vaultRecords: [],
    portalInvites: [],
    webhooks: [],
    webhookDeliveries: [],
    auditEntries: [],
    sse: null,
  };

  function el(tag, attrs, text) {
    var node = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        if (k === 'className') node.className = attrs[k];
        else node.setAttribute(k, attrs[k]);
      });
    }
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function showToast(msg) {
    var toast = document.getElementById('toast');
    toast.textContent = msg;
    toast.classList.remove('hidden');
    window.clearTimeout(showToast._t);
    showToast._t = window.setTimeout(function () {
      toast.classList.add('hidden');
    }, 4500);
  }

  function api(method, path, body) {
    var headers = { Accept: 'application/json', 'X-API-Key': state.apiKey };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    return fetch(path, {
      method: method,
      headers: headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    }).then(function (res) {
      return res.text().then(function (txt) {
        var json = null;
        try {
          json = JSON.parse(txt);
        } catch (_e) {
          json = { raw: txt };
        }
        return { ok: res.ok, status: res.status, json: json, raw: txt };
      });
    });
  }

  function statusPill(text) {
    var cls = 'pill-warn';
    if (text === 'PASS' || text === 'APPROVED' || text === 'IMPLEMENTED' || text === 'CERTIFIED' || text === 'CLOSED' || text === 'ACTIVE') {
      cls = 'pill-ok';
    } else if (text === 'BLOCKED' || text === 'FROZEN' || text === 'GAP' || text === 'OPEN' || text === 'REVOKED') {
      cls = 'pill-danger';
    }
    return el('span', { className: 'pill ' + cls }, text);
  }

  function populateSiteSelects() {
    var ids = [
      'certifySiteSelect',
      'controlsSiteFilter',
      'unitSiteSelect',
      'auditSiteSelect',
      'fwSiteSelect',
      'incSiteSelect',
      'vendorSiteSelect',
      'waiverSiteSelect',
      'vaultSiteSelect',
      'inviteSiteSelect',
    ];
    ids.forEach(function (id) {
      var sel = document.getElementById(id);
      if (!sel) return;
      var prev = sel.value;
      clearNode(sel);
      if (id === 'controlsSiteFilter') {
        sel.appendChild(el('option', { value: '' }, 'All BESS Sites'));
      }
      state.sites.forEach(function (s) {
        sel.appendChild(el('option', { value: s.id }, s.name + ' (' + s.interconnectionId + ')'));
      });
      if (prev) sel.value = prev;
    });
  }

  function renderOverview() {
    var ov = state.overview;
    if (!ov) return;
    var sum = ov.summary;
    document.getElementById('actorBadge').textContent = ov.actor.name + ' · ' + ov.actor.role;

    var freezeBanner = document.getElementById('freezeBanner');
    freezeBanner.textContent = sum.globalFreeze ? 'EMERGENCY FROZEN' : 'OPERATIONAL';
    freezeBanner.className = 'pill ' + (sum.globalFreeze ? 'pill-danger' : 'pill-ok');

    var freezeBtn = document.getElementById('freezeToggleBtn');
    freezeBtn.textContent = sum.globalFreeze ? 'Lift Freeze' : 'Emergency Freeze';

    var kpiGrid = document.getElementById('kpiGrid');
    clearNode(kpiGrid);
    var cards = [
      ['Fleet Capacity', sum.totalCapacityMwh + ' MWh'],
      ['Energization Cleared', sum.passedSites + ' / ' + sum.totalSites],
      ['Open Blockers', String(sum.totalBlockers)],
      ['Open Incidents', String(sum.openIncidentCount)],
      ['Encrypted AHJ Vault', String(sum.vaultCount)],
      ['Statutory Exposure', sum.totalExposureUsd],
    ];
    cards.forEach(function (pair) {
      var c = el('div', { className: 'kpi-card' });
      c.appendChild(el('div', { className: 'kpi-label' }, pair[0]));
      c.appendChild(el('div', { className: 'kpi-val' }, pair[1]));
      kpiGrid.appendChild(c);
    });

    var tbody = document.getElementById('overviewSitesBody');
    clearNode(tbody);
    sum.sites.forEach(function (g) {
      var tr = el('tr');
      tr.appendChild(el('td', null, g.siteName));
      tr.appendChild(el('td', null, g.interconnectionId));
      tr.appendChild(el('td', null, g.ahjPermitId));
      tr.appendChild(el('td', null, g.powerMw + ' MW / ' + g.capacityMwh + ' MWh'));
      tr.appendChild(el('td', null, g.controlsPassed + '/' + g.controlsTotal));
      tr.appendChild(el('td', null, String(g.blockerCount)));
      tr.appendChild(el('td', null, g.exposure.totalExposureUsd));
      var tdGate = el('td');
      tdGate.appendChild(statusPill(g.status));
      tr.appendChild(tdGate);
      var tdQ = el('td');
      var inspBtn = el('button', { type: 'button', className: 'btn btn-ghost btn-sm' }, 'Inspect');
      inspBtn.addEventListener('click', function () {
        renderBlockerInspector(g);
      });
      tdQ.appendChild(inspBtn);
      if (g.quarantined) {
        var relBtn = el('button', { type: 'button', className: 'btn btn-emerald btn-sm' }, 'Release BSQR1');
        relBtn.addEventListener('click', function () {
          var pin = window.prompt('Enter 2FA e-Sig PIN (Dual-Control) to release quarantine (BSQR1):');
          if (!pin) return;
          api('POST', '/api/sites/' + encodeURIComponent(g.siteId) + '/release-quarantine', {
            esigPin: pin,
            signatureMeaning: 'BESS_SITE_QUARANTINE_RELEASED',
          }).then(function (r) {
            showToast(r.ok ? 'Released quarantine (BSQR1) on ' + g.siteName : r.json.message || 'Release failed');
            refreshAll();
          });
        });
        tdQ.appendChild(relBtn);
      } else {
        var qBtn = el('button', { type: 'button', className: 'btn btn-danger btn-sm' }, 'Isolate Site');
        qBtn.addEventListener('click', function () {
          api('POST', '/api/sites/' + encodeURIComponent(g.siteId) + '/quarantine', {
            reason: 'Operator Studio Emergency Fire-Dept Disconnect Hold',
          }).then(function (r) {
            showToast(r.ok ? 'Isolated BESS site ' + g.siteName : r.json.message || 'Isolation failed');
            refreshAll();
          });
        });
        tdQ.appendChild(qBtn);
      }
      tr.appendChild(tdQ);
      tbody.appendChild(tr);
    });
  }

  function renderBlockerInspector(gate) {
    var pill = document.getElementById('blockerInspectorSite');
    var list = document.getElementById('blockerInspectorList');
    if (!pill || !list) return;
    pill.textContent = gate.siteName + ' (' + gate.status + ')';
    pill.className = 'pill ' + (gate.status === 'PASS' ? 'pill-ok' : 'pill-danger');
    clearNode(list);
    if (!gate.blockers || gate.blockers.length === 0) {
      list.appendChild(el('div', null, 'Zero active NFPA 855 / UL 9540A / IEEE 1547 energization blockers.'));
    } else {
      gate.blockers.forEach(function (b) {
        list.appendChild(el('div', null, '[' + b.severity + '] ' + b.code + ' — ' + b.message));
      });
    }
    if (gate.warnings && gate.warnings.length > 0) {
      gate.warnings.forEach(function (w) {
        list.appendChild(el('div', null, '[WAIVER WARNING] ' + w.code + ' — ' + w.message));
      });
    }
  }

  function renderControls() {
    var filterSite = document.getElementById('controlsSiteFilter').value;
    var tbody = document.getElementById('controlsBody');
    clearNode(tbody);
    state.controls
      .filter(function (c) {
        return !filterSite || c.siteId === filterSite;
      })
      .forEach(function (c) {
        var tr = el('tr');
        tr.appendChild(el('td', null, c.code));
        tr.appendChild(el('td', null, c.pillar));
        tr.appendChild(el('td', null, c.title));
        tr.appendChild(el('td', null, c.nonWaivable ? 'NON-WAIVABLE' : 'Standard'));
        var tdStatus = el('td');
        tdStatus.appendChild(statusPill(c.status));
        tr.appendChild(tdStatus);
        var tdAct = el('td');
        var nextStatus = c.status === 'IMPLEMENTED' ? 'GAP' : 'IMPLEMENTED';
        var btn = el('button', { type: 'button', className: 'btn btn-ghost btn-sm' }, 'Set ' + nextStatus);
        btn.addEventListener('click', function () {
          api('PATCH', '/api/controls/' + encodeURIComponent(c.id), {
            status: nextStatus,
            evidenceRef: 'UI-VERIFIED-' + c.code,
          }).then(function (r) {
            showToast(r.ok ? 'Updated ' + c.code + ' -> ' + nextStatus : r.json.message || 'Update failed');
            refreshAll();
          });
        });
        tdAct.appendChild(btn);
        tr.appendChild(tdAct);
        tbody.appendChild(tr);
      });
  }

  function renderUnits() {
    var tbody = document.getElementById('unitsBody');
    clearNode(tbody);
    state.bessUnits.forEach(function (u) {
      var tr = el('tr');
      tr.appendChild(el('td', null, u.unitTag));
      tr.appendChild(el('td', null, u.siteId));
      tr.appendChild(el('td', null, u.offGasDetectorLflPct + '% LFL'));
      tr.appendChild(el('td', null, u.separationDistanceFt + ' ft'));
      tr.appendChild(el('td', null, u.ieee1547CyberProtocol + ' (' + u.tlsVersion + ')'));
      tr.appendChild(el('td', null, u.hardwiredFireDisconnectTested ? 'TESTED' : 'PENDING'));
      var tdSt = el('td');
      tdSt.appendChild(statusPill(u.status));
      tr.appendChild(tdSt);
      var tdAct = el('td');
      if (u.status !== 'APPROVED') {
        var btn = el('button', { type: 'button', className: 'btn btn-emerald btn-sm' }, 'Approve BSUN1');
        btn.addEventListener('click', function () {
          var pin = window.prompt('Enter 2FA e-Sig PIN to sign BSUN1:');
          if (!pin) return;
          api('POST', '/api/bess-units/' + encodeURIComponent(u.id) + '/approve', {
            esigPin: pin,
            signatureMeaning: 'BESS_UNIT_UL9540A_CLEARED',
          }).then(function (r) {
            showToast(r.ok ? 'Approved ' + u.unitTag : r.json.message || 'Approval blocked');
            refreshAll();
          });
        });
        tdAct.appendChild(btn);
      } else {
        tdAct.textContent = 'BSUN1 Signed';
      }
      tr.appendChild(tdAct);
      tbody.appendChild(tr);
    });
  }

  function renderAuditsAndFirmware() {
    var aBody = document.getElementById('auditsBody');
    clearNode(aBody);
    state.audits.forEach(function (a) {
      var tr = el('tr');
      tr.appendChild(el('td', null, a.title));
      tr.appendChild(el('td', null, a.assessor));
      tr.appendChild(el('td', null, a.hmaApprovedByAhj ? 'AHJ APPROVED' : 'PENDING'));
      tr.appendChild(el('td', null, a.emergencyDisconnectLiveTripPassed ? 'PASS' : 'FAIL'));
      var tdSt = el('td');
      tdSt.appendChild(statusPill(a.status));
      tr.appendChild(tdSt);
      var tdAct = el('td');
      if (a.status !== 'APPROVED') {
        var btn = el('button', { type: 'button', className: 'btn btn-emerald btn-sm' }, 'Sign BSAU1');
        btn.addEventListener('click', function () {
          var pin = window.prompt('Enter 2FA e-Sig PIN to sign BSAU1:');
          if (!pin) return;
          api('POST', '/api/audits/' + encodeURIComponent(a.id) + '/approve', {
            esigPin: pin,
            signatureMeaning: 'AHJ_HMA_COMMISSIONING_APPROVED',
          }).then(function (r) {
            showToast(r.ok ? 'Approved audit ' + a.id : r.json.message || 'Failed');
            refreshAll();
          });
        });
        tdAct.appendChild(btn);
      } else {
        tdAct.textContent = 'BSAU1 Signed';
      }
      tr.appendChild(tdAct);
      aBody.appendChild(tr);
    });

    var fBody = document.getElementById('firmwareBody');
    clearNode(fBody);
    state.firmwareInterlocks.forEach(function (f) {
      var tr = el('tr');
      tr.appendChild(el('td', null, f.recordType));
      tr.appendChild(el('td', null, f.title));
      tr.appendChild(
        el(
          'td',
          null,
          f.recordType === 'THERMAL_SAFETY_INTERLOCK_TEST'
            ? f.bmsContactorTripMs + ' ms'
            : (f.canaryBlockPct || 0) + '% canary'
        )
      );
      tr.appendChild(el('td', null, f.compliance && f.compliance.compliant ? 'YES' : 'NO'));
      var tdSt = el('td');
      tdSt.appendChild(statusPill(f.status));
      tr.appendChild(tdSt);
      var tdAct = el('td');
      if (f.status !== 'APPROVED') {
        var btn = el('button', { type: 'button', className: 'btn btn-emerald btn-sm' }, 'Sign BSFW1');
        btn.addEventListener('click', function () {
          var pin = window.prompt('Enter 2FA e-Sig PIN to sign BSFW1:');
          if (!pin) return;
          api('POST', '/api/firmware-interlocks/' + encodeURIComponent(f.id) + '/approve', {
            esigPin: pin,
            signatureMeaning: 'BMS_INVERTER_OTA_INTERLOCK_APPROVED',
          }).then(function (r) {
            showToast(r.ok ? 'Approved ' + f.id : r.json.message || 'Failed');
            refreshAll();
          });
        });
        tdAct.appendChild(btn);
      } else {
        tdAct.textContent = 'BSFW1 Signed';
      }
      tr.appendChild(tdAct);
      fBody.appendChild(tr);
    });
  }

  function renderIncidentsVendorsWaivers() {
    var iBody = document.getElementById('incidentsBody');
    clearNode(iBody);
    state.incidents.forEach(function (i) {
      var tr = el('tr');
      tr.appendChild(el('td', null, i.title));
      tr.appendChild(el('td', null, i.incidentType));
      tr.appendChild(el('td', null, i.ahjFireDeadlineAt || 'N/A'));
      tr.appendChild(el('td', null, i.doeNis2DeadlineAt || 'N/A'));
      var tdSt = el('td');
      tdSt.appendChild(statusPill(i.status));
      tr.appendChild(tdSt);
      var tdAct = el('td');
      if (i.status !== 'CLOSED') {
        var btn = el('button', { type: 'button', className: 'btn btn-emerald btn-sm' }, 'Close BSIN1');
        btn.addEventListener('click', function () {
          var pin = window.prompt('Enter 2FA e-Sig PIN to close incident (BSIN1):');
          if (!pin) return;
          api('POST', '/api/incidents/' + encodeURIComponent(i.id) + '/close', {
            esigPin: pin,
            signatureMeaning: 'BESS_THERMAL_CYBER_INCIDENT_CLOSED',
          }).then(function (r) {
            showToast(r.ok ? 'Closed incident ' + i.id : r.json.message || 'Failed');
            refreshAll();
          });
        });
        tdAct.appendChild(btn);
      } else {
        tdAct.textContent = 'BSIN1 Signed';
      }
      tr.appendChild(tdAct);
      iBody.appendChild(tr);
    });

    var vBody = document.getElementById('vendorsBody');
    clearNode(vBody);
    state.vendors.forEach(function (v) {
      var tr = el('tr');
      tr.appendChild(el('td', null, v.name));
      tr.appendChild(el('td', null, v.category));
      var tdSt = el('td');
      tdSt.appendChild(statusPill(v.status));
      tr.appendChild(tdSt);
      var tdAct = el('td');
      if (v.status !== 'APPROVED') {
        var btn = el('button', { type: 'button', className: 'btn btn-emerald btn-sm' }, 'Approve BSVN1');
        btn.addEventListener('click', function () {
          var pin = window.prompt('Enter 2FA e-Sig PIN to approve vendor (BSVN1):');
          if (!pin) return;
          api('POST', '/api/vendors/' + encodeURIComponent(v.id) + '/approve', {
            esigPin: pin,
            signatureMeaning: 'BESS_OEM_EPC_VENDOR_APPROVED',
          }).then(function (r) {
            showToast(r.ok ? 'Approved vendor ' + v.name : r.json.message || 'Failed');
            refreshAll();
          });
        });
        tdAct.appendChild(btn);
      } else {
        tdAct.textContent = 'BSVN1 Signed';
      }
      tr.appendChild(tdAct);
      vBody.appendChild(tr);
    });

    var wBody = document.getElementById('waiversBody');
    clearNode(wBody);
    state.waivers.forEach(function (w) {
      var tr = el('tr');
      tr.appendChild(el('td', null, w.controlCode));
      tr.appendChild(el('td', null, w.compensatingControl));
      var tdSt = el('td');
      tdSt.appendChild(statusPill(w.status));
      tr.appendChild(tdSt);
      var tdAct = el('td');
      if (w.status !== 'APPROVED') {
        var btn = el('button', { type: 'button', className: 'btn btn-emerald btn-sm' }, 'Approve BSWA1');
        btn.addEventListener('click', function () {
          var pin = window.prompt('Enter 2FA e-Sig PIN to sign BSWA1:');
          if (!pin) return;
          api('POST', '/api/waivers/' + encodeURIComponent(w.id) + '/approve', {
            esigPin: pin,
            signatureMeaning: 'BESS_ALTERNATIVE_WAIVER_APPROVED',
          }).then(function (r) {
            showToast(r.ok ? 'Approved waiver ' + w.controlCode : r.json.message || 'Failed');
            refreshAll();
          });
        });
        tdAct.appendChild(btn);
      } else {
        tdAct.textContent = 'BSWA1 Signed';
      }
      tr.appendChild(tdAct);
      wBody.appendChild(tr);
    });
  }

  function renderVaultAndInvites() {
    var vBody = document.getElementById('vaultBody');
    clearNode(vBody);
    state.vaultRecords.forEach(function (rec) {
      var tr = el('tr');
      tr.appendChild(el('td', null, rec.title));
      tr.appendChild(el('td', null, rec.artifactType));
      tr.appendChild(el('td', null, rec.retentionMonths + ' mo'));
      tr.appendChild(el('td', null, rec.legalHold ? 'HOLD' : 'None'));
      var tdSt = el('td');
      tdSt.appendChild(statusPill(rec.shredded ? 'SHREDDED' : 'ACTIVE'));
      tr.appendChild(tdSt);
      var tdAct = el('td');
      if (!rec.shredded) {
        var decBtn = el('button', { type: 'button', className: 'btn btn-ghost btn-sm' }, 'Decrypt');
        decBtn.addEventListener('click', function () {
          api('POST', '/api/vault/' + encodeURIComponent(rec.id) + '/decrypt', {}).then(function (r) {
            var out = document.getElementById('vaultDecryptOutput');
            if (r.ok && out) {
              out.textContent =
                '[' + r.json.record.id + '] SHA-256: ' + r.json.record.sha256 + ' | Payload: ' + r.json.record.content;
            }
            showToast(r.ok ? 'Decrypted SHA-256: ' + r.json.record.sha256.slice(0, 16) : r.json.message);
          });
        });
        tdAct.appendChild(decBtn);

        var holdBtn = el(
          'button',
          { type: 'button', className: 'btn btn-amber btn-sm' },
          rec.legalHold ? 'Release Hold' : 'Legal Hold'
        );
        holdBtn.addEventListener('click', function () {
          api('POST', '/api/vault/' + encodeURIComponent(rec.id) + '/legal-hold', {
            legalHold: !rec.legalHold,
            reason: 'Studio Regulatory Legal Hold Toggle',
          }).then(function (r) {
            showToast(r.ok ? (r.json.record.legalHold ? 'Legal hold applied' : 'Legal hold released') : r.json.message);
            refreshAll();
          });
        });
        tdAct.appendChild(holdBtn);

        var shredBtn = el('button', { type: 'button', className: 'btn btn-danger btn-sm' }, 'Shred');
        shredBtn.addEventListener('click', function () {
          api('POST', '/api/vault/' + encodeURIComponent(rec.id) + '/shred', {}).then(function (r) {
            showToast(r.ok ? 'Cryptographically shredded ' + rec.id : r.json.message);
            refreshAll();
          });
        });
        tdAct.appendChild(shredBtn);
      }
      tr.appendChild(tdAct);
      vBody.appendChild(tr);
    });

    var pBody = document.getElementById('invitesBody');
    clearNode(pBody);
    state.portalInvites.forEach(function (inv) {
      var tr = el('tr');
      tr.appendChild(el('td', null, inv.id));
      tr.appendChild(el('td', null, inv.partnerName));
      tr.appendChild(el('td', null, inv.partnerType));
      tr.appendChild(el('td', null, inv.siteId));
      var tdSt = el('td');
      tdSt.appendChild(statusPill(inv.status));
      tr.appendChild(tdSt);
      var tdAct = el('td');
      if (inv.status === 'ACTIVE') {
        var revBtn = el('button', { type: 'button', className: 'btn btn-danger btn-sm' }, 'Revoke');
        revBtn.addEventListener('click', function () {
          api('POST', '/api/portal/invites/' + encodeURIComponent(inv.id) + '/revoke', {}).then(function (r) {
            showToast(r.ok ? 'Revoked invite ' + inv.id : r.json.message);
            refreshAll();
          });
        });
        tdAct.appendChild(revBtn);
      }
      tr.appendChild(tdAct);
      pBody.appendChild(tr);
    });
  }

  function renderWebhooks() {
    var wBody = document.getElementById('webhooksBody');
    if (wBody) {
      clearNode(wBody);
      state.webhooks.forEach(function (wh) {
        var tr = el('tr');
        tr.appendChild(el('td', null, wh.name));
        tr.appendChild(el('td', null, wh.url));
        tr.appendChild(el('td', null, wh.secretHint || 'redacted'));
        var tdSt = el('td');
        tdSt.appendChild(statusPill(wh.active ? 'ACTIVE' : 'REVOKED'));
        tr.appendChild(tdSt);
        var tdAct = el('td');
        var togBtn = el('button', { type: 'button', className: 'btn btn-ghost btn-sm' }, wh.active ? 'Pause' : 'Enable');
        togBtn.addEventListener('click', function () {
          api('PATCH', '/api/webhooks/' + encodeURIComponent(wh.id), { active: !wh.active }).then(function (r) {
            showToast(r.ok ? 'Webhook updated' : r.json.message);
            refreshAll();
          });
        });
        var rotBtn = el('button', { type: 'button', className: 'btn btn-amber btn-sm' }, 'Rotate');
        rotBtn.addEventListener('click', function () {
          api('POST', '/api/webhooks/' + encodeURIComponent(wh.id) + '/rotate-secret', {}).then(function (r) {
            showToast(r.ok ? 'Rotated webhook HMAC secret' : r.json.message);
            refreshAll();
          });
        });
        var delBtn = el('button', { type: 'button', className: 'btn btn-danger btn-sm' }, 'Delete');
        delBtn.addEventListener('click', function () {
          api('DELETE', '/api/webhooks/' + encodeURIComponent(wh.id)).then(function (r) {
            showToast(r.ok ? 'Deleted webhook ' + wh.id : r.json.message);
            refreshAll();
          });
        });
        tdAct.appendChild(togBtn);
        tdAct.appendChild(rotBtn);
        tdAct.appendChild(delBtn);
        tr.appendChild(tdAct);
        wBody.appendChild(tr);
      });
    }

    var dBody = document.getElementById('deliveriesBody');
    if (dBody) {
      clearNode(dBody);
      state.webhookDeliveries.slice(0, 15).forEach(function (d) {
        var tr = el('tr');
        tr.appendChild(el('td', null, d.event));
        var tdSt = el('td');
        tdSt.appendChild(statusPill(d.status === 'DELIVERED' ? 'PASS' : 'BLOCKED'));
        tr.appendChild(tdSt);
        tr.appendChild(el('td', null, d.httpStatus ? String(d.httpStatus) : d.error || 'ERR'));
        var tdAct = el('td');
        var repBtn = el('button', { type: 'button', className: 'btn btn-ghost btn-sm' }, 'Replay');
        repBtn.addEventListener('click', function () {
          api('POST', '/api/webhooks/deliveries/' + encodeURIComponent(d.id) + '/replay', {}).then(function (r) {
            showToast(r.ok ? 'Replayed -> ' + r.json.delivery.status : r.json.message);
            refreshAll();
          });
        });
        tdAct.appendChild(repBtn);
        tr.appendChild(tdAct);
        dBody.appendChild(tr);
      });
    }
  }

  function renderAudit() {
    var tbody = document.getElementById('auditBody');
    clearNode(tbody);
    state.auditEntries.forEach(function (e) {
      var tr = el('tr');
      tr.appendChild(el('td', null, String(e.seq)));
      tr.appendChild(el('td', null, e.ts));
      tr.appendChild(el('td', null, e.action));
      tr.appendChild(el('td', null, e.actorId));
      tr.appendChild(el('td', null, e.summary));
      tbody.appendChild(tr);
    });
  }

  function connectSse() {
    if (state.sse) {
      state.sse.close();
      state.sse = null;
    }
    var statusEl = document.getElementById('liveStatus');
    try {
      var es = new EventSource('/api/events?apiKey=' + encodeURIComponent(state.apiKey));
      es.addEventListener('connected', function () {
        statusEl.textContent = 'SSE: Live Telemetry Connected';
      });
      var liveEvents = [
        'bess.site.created',
        'bess.site.certified',
        'bess.site.quarantined',
        'bess.site.quarantine_released',
        'bess.unit.approved',
        'bess.incident.opened',
        'bess.incident.closed',
        'bess.vendor.submitted',
        'bess.governance.frozen',
        'bess.governance.unfrozen',
        'bess.radar.completed',
      ];
      liveEvents.forEach(function (evtName) {
        es.addEventListener(evtName, function () {
          statusEl.textContent = 'SSE: Event ' + evtName;
          refreshAll();
        });
      });
      es.onerror = function () {
        statusEl.textContent = 'SSE: Reconnecting...';
      };
      state.sse = es;
    } catch (_e) {
      statusEl.textContent = 'SSE: Unavailable';
    }
  }

  function refreshAll() {
    return Promise.all([
      api('GET', '/api/overview'),
      api('GET', '/api/sites'),
      api('GET', '/api/controls'),
      api('GET', '/api/bess-units'),
      api('GET', '/api/audits'),
      api('GET', '/api/firmware-interlocks'),
      api('GET', '/api/incidents'),
      api('GET', '/api/vendors'),
      api('GET', '/api/waivers'),
      api('GET', '/api/vault'),
      api('GET', '/api/portal/invites'),
      api('GET', '/api/audit'),
      api('GET', '/api/webhooks'),
    ]).then(function (results) {
      if (!results[0].ok) {
        showToast('Auth failed: ' + (results[0].json.message || results[0].status));
        return;
      }
      state.overview = results[0].json;
      state.sites = results[1].ok ? results[1].json.sites : [];
      state.controls = results[2].ok ? results[2].json.controls : [];
      state.bessUnits = results[3].ok ? results[3].json.bessUnits : [];
      state.audits = results[4].ok ? results[4].json.audits : [];
      state.firmwareInterlocks = results[5].ok ? results[5].json.firmwareInterlocks : [];
      state.incidents = results[6].ok ? results[6].json.incidents : [];
      state.vendors = results[7].ok ? results[7].json.vendors : [];
      state.waivers = results[8].ok ? results[8].json.waivers : [];
      state.vaultRecords = results[9].ok ? results[9].json.records : [];
      state.portalInvites = results[10].ok ? results[10].json.invites : [];
      state.auditEntries = results[11].ok ? results[11].json.entries : [];
      state.webhooks = results[12].ok ? results[12].json.webhooks : [];
      state.webhookDeliveries = results[12].ok ? results[12].json.deliveries : [];

      if (results[11].ok && results[11].json.integrity) {
        var pill = document.getElementById('auditIntegrityPill');
        pill.textContent = results[11].json.integrity.valid ? 'CHAIN VERIFIED' : 'TAMPER DETECTED';
        pill.className = 'pill ' + (results[11].json.integrity.valid ? 'pill-ok' : 'pill-danger');
      }

      populateSiteSelects();
      renderOverview();
      renderControls();
      renderUnits();
      renderAuditsAndFirmware();
      renderIncidentsVendorsWaivers();
      renderVaultAndInvites();
      renderWebhooks();
      renderAudit();
    });
  }

  function bindEvents() {
    var navBtns = document.querySelectorAll('.nav-btn');
    var viewTitles = {
      overview: 'Overview & BESS Energization Gate Radar',
      sites: 'Utility-Scale BESS Sites & NFPA 855 Controls',
      units: 'Battery Blocks, Off-Gas Interlocks & IEEE 1547 Inverters',
      audits: 'AHJ Commissioning Audits, Signed OTA & Thermal Interlocks',
      incidents: 'Thermal / Grid Cyber Incidents, OEM Vendors & Waivers',
      vault: '10-Year AES-256-GCM AHJ Vault & External Portal',
      ops: 'SSRF-Guarded Webhooks, Exports & SHA-256 Audit Chain',
    };

    navBtns.forEach(function (btn) {
      btn.addEventListener('click', function () {
        var target = btn.getAttribute('data-view');
        navBtns.forEach(function (b) {
          b.classList.toggle('active', b === btn);
        });
        document.querySelectorAll('.view').forEach(function (v) {
          v.classList.toggle('active', v.id === 'view-' + target);
        });
        document.getElementById('viewTitle').textContent = viewTitles[target] || 'BESSForge';
      });
    });

    document.getElementById('connectBtn').addEventListener('click', function () {
      state.apiKey = document.getElementById('apiKeyInput').value.trim();
      connectSse();
      refreshAll();
    });

    document.getElementById('refreshBtn').addEventListener('click', refreshAll);

    document.getElementById('runRadarBtn').addEventListener('click', function () {
      api('POST', '/api/radar/run', { force: true }).then(function (r) {
        showToast(r.ok ? 'Posture Radar BSPR1 signed (' + r.json.certificate.kid + ')' : r.json.message);
        refreshAll();
      });
    });

    document.getElementById('freezeToggleBtn').addEventListener('click', function () {
      var frozen = state.overview && state.overview.summary.globalFreeze;
      var route = frozen ? '/api/governance/unfreeze' : '/api/governance/freeze';
      api('POST', route, { reason: 'Operator Studio Emergency Energization Hold' }).then(function (r) {
        showToast(r.ok ? (frozen ? 'Global BESS freeze lifted' : 'Global BESS freeze activated') : r.json.message);
        refreshAll();
      });
    });

    document.getElementById('controlsSiteFilter').addEventListener('change', renderControls);

    document.getElementById('createSiteForm').addEventListener('submit', function (ev) {
      ev.preventDefault();
      var fd = new FormData(ev.target);
      api('POST', '/api/sites', {
        name: fd.get('name'),
        interconnectionId: fd.get('interconnectionId'),
        ahjPermitId: fd.get('ahjPermitId'),
        ul9540aReportId: fd.get('ul9540aReportId'),
        bessRegion: fd.get('bessRegion'),
        chemistryTier: fd.get('chemistryTier'),
        powerMw: Number(fd.get('powerMw')),
        capacityMwh: Number(fd.get('capacityMwh')),
      }).then(function (r) {
        showToast(r.ok ? 'Registered BESS site ' + r.json.site.id : r.json.message);
        if (r.ok) ev.target.reset();
        refreshAll();
      });
    });

    document.getElementById('certifySiteForm').addEventListener('submit', function (ev) {
      ev.preventDefault();
      var fd = new FormData(ev.target);
      var siteId = fd.get('siteId');
      api('POST', '/api/sites/' + encodeURIComponent(siteId) + '/certify', {
        esigPin: fd.get('esigPin'),
        signatureMeaning: 'BESS_SITE_NFPA855_CERTIFIED',
      }).then(function (r) {
        showToast(r.ok ? 'Signed BSST1 for ' + siteId : r.json.message);
        refreshAll();
      });
    });

    document.getElementById('nfpaCalcForm').addEventListener('submit', function (ev) {
      ev.preventDefault();
      var fd = new FormData(ev.target);
      api('POST', '/api/calculators/nfpa855', {
        chemistryTier: fd.get('chemistryTier'),
        unitEnergyKwh: Number(fd.get('unitEnergyKwh')),
        unitCount: Number(fd.get('unitCount')),
        proposedSeparationFt: Number(fd.get('proposedSeparationFt')),
        nominalFrequencyHz: Number(fd.get('nominalFrequencyHz') || 60),
        installationType: fd.get('installationType') || 'OUTDOOR_REMOTE',
        ul9540aLargeScaleTested: true,
      }).then(function (r) {
        var out = document.getElementById('nfpaCalcOutput');
        if (!r.ok) {
          out.textContent = r.json.message || 'Calculation error';
          return;
        }
        var d = r.json;
        out.textContent =
          (d.compliant ? 'COMPLIANT' : 'FINDINGS: ' + d.findings.length) +
          ' · ' +
          d.totalSiteEnergyMwh +
          ' MWh · Min Sep ' +
          d.minContainerSeparationFt +
          'ft · Exhaust ' +
          d.requiredExhaustCfm +
          ' CFM · Vent ' +
          d.recommendedVentAreaSqFt +
          ' sq ft · ' +
          d.ieee1547CategoryIII.standard;
        showToast('NFPA 855 engineering calculation complete');
      });
    });

    document.getElementById('createUnitForm').addEventListener('submit', function (ev) {
      ev.preventDefault();
      var fd = new FormData(ev.target);
      api('POST', '/api/bess-units', {
        siteId: fd.get('siteId'),
        unitTag: fd.get('unitTag'),
        name: fd.get('name'),
        ul9540aReportId: fd.get('ul9540aReportId'),
        ul9540Listed: true,
        ul9540aPropagationCleared: true,
        offGasDetectorLflPct: Number(fd.get('offGasDetectorLflPct')),
        deflagrationControlVerified: true,
        hardwiredFireDisconnectTested: true,
        ul9540aSeparationJustified: true,
        separationDistanceFt: Number(fd.get('separationDistanceFt')),
        ieee1547CyberProtocol: fd.get('ieee1547CyberProtocol'),
        tlsVersion: fd.get('tlsVersion'),
        bmsEmsSegmented: true,
        signedFirmwareBootVerified: true,
        ieee1547RideThroughPassed: true,
        unpatchedCriticalCveCount: 0,
        mtlsCertDaysRemaining: 180,
      }).then(function (r) {
        showToast(r.ok ? 'Registered BESS block ' + r.json.bessUnit.unitTag : r.json.message);
        if (r.ok) ev.target.reset();
        refreshAll();
      });
    });

    document.getElementById('createAuditForm').addEventListener('submit', function (ev) {
      ev.preventDefault();
      var fd = new FormData(ev.target);
      api('POST', '/api/audits', {
        siteId: fd.get('siteId'),
        title: fd.get('title'),
        assessor: fd.get('assessor'),
        conductedWithinDays: Number(fd.get('conductedWithinDays')),
        hmaApprovedByAhj: true,
        fireDeptTabletopCompleted: true,
        emergencyDisconnectLiveTripPassed: true,
        gasExhaustInterlockTested: true,
        bmsModbusIsolationTested: true,
        openCriticalFindings: 0,
      }).then(function (r) {
        showToast(r.ok ? 'Logged AHJ commissioning audit' : r.json.message);
        if (r.ok) ev.target.reset();
        refreshAll();
      });
    });

    document.getElementById('createFirmwareForm').addEventListener('submit', function (ev) {
      ev.preventDefault();
      var fd = new FormData(ev.target);
      var type = fd.get('recordType');
      api('POST', '/api/firmware-interlocks', {
        siteId: fd.get('siteId'),
        recordType: type,
        title: fd.get('title'),
        firmwareVersion: type === 'SIGNED_BMS_INVERTER_OTA' ? 'v4.8.2-signed' : null,
        signatureVerified: true,
        ul9540RevalidationCleared: true,
        rollbackImageVerified: true,
        cveSeverity: 'CRITICAL',
        patchAgeDays: 4,
        canaryBlockPct: 10,
        offlineAvEngines: 2,
        gasSensorCalibrated: true,
        bmsContactorTripMs: Number(fd.get('bmsContactorTripMs')),
        firePanelShuntTripVerified: true,
        deflagrationVentUnobstructed: true,
        dualControlWitnessed: true,
      }).then(function (r) {
        showToast(r.ok ? 'Logged ' + type : r.json.message);
        if (r.ok) ev.target.reset();
        refreshAll();
      });
    });

    document.getElementById('createIncidentForm').addEventListener('submit', function (ev) {
      ev.preventDefault();
      var fd = new FormData(ev.target);
      api('POST', '/api/incidents', {
        siteId: fd.get('siteId'),
        incidentType: fd.get('incidentType'),
        title: fd.get('title'),
      }).then(function (r) {
        showToast(r.ok ? 'Incident opened — AHJ/DOE deadlines armed' : r.json.message);
        if (r.ok) ev.target.reset();
        refreshAll();
      });
    });

    var vendorForm = document.getElementById('createVendorForm');
    if (vendorForm) {
      vendorForm.addEventListener('submit', function (ev) {
        ev.preventDefault();
        var fd = new FormData(ev.target);
        api('POST', '/api/vendors', {
          siteId: fd.get('siteId'),
          name: fd.get('name'),
          category: fd.get('category'),
          ul9540aCertified: true,
          iec62443Certified: true,
          sbomSubmitted: true,
        }).then(function (r) {
          showToast(r.ok ? 'Registered OEM/EPC vendor ' + r.json.vendor.name : r.json.message);
          if (r.ok) ev.target.reset();
          refreshAll();
        });
      });
    }

    document.getElementById('createWaiverForm').addEventListener('submit', function (ev) {
      ev.preventDefault();
      var fd = new FormData(ev.target);
      api('POST', '/api/waivers', {
        siteId: fd.get('siteId'),
        controlCode: fd.get('controlCode'),
        compensatingControl: fd.get('compensatingControl'),
        durationDays: Number(fd.get('durationDays')),
      }).then(function (r) {
        showToast(r.ok ? 'Waiver requested' : r.json.message);
        if (r.ok) ev.target.reset();
        refreshAll();
      });
    });

    document.getElementById('createVaultForm').addEventListener('submit', function (ev) {
      ev.preventDefault();
      var fd = new FormData(ev.target);
      api('POST', '/api/vault', {
        siteId: fd.get('siteId'),
        title: fd.get('title'),
        artifactType: fd.get('artifactType'),
        content: fd.get('content'),
      }).then(function (r) {
        showToast(r.ok ? 'Encrypted artifact stored (' + r.json.record.id + ')' : r.json.message);
        if (r.ok) ev.target.reset();
        refreshAll();
      });
    });

    document.getElementById('rotateKekBtn').addEventListener('click', function () {
      api('POST', '/api/vault/rotate-kek', {}).then(function (r) {
        showToast(r.ok ? 'Rotated Vault KEK -> ' + r.json.newKekId : r.json.message);
        refreshAll();
      });
    });

    document.getElementById('createInviteForm').addEventListener('submit', function (ev) {
      ev.preventDefault();
      var fd = new FormData(ev.target);
      api('POST', '/api/portal/invites', {
        siteId: fd.get('siteId'),
        partnerName: fd.get('partnerName'),
        partnerType: fd.get('partnerType'),
        pin: fd.get('pin'),
      }).then(function (r) {
        showToast(r.ok ? 'Created invite ' + r.json.invite.id : r.json.message);
        if (r.ok) ev.target.reset();
        refreshAll();
      });
    });

    document.getElementById('createWebhookForm').addEventListener('submit', function (ev) {
      ev.preventDefault();
      var fd = new FormData(ev.target);
      api('POST', '/api/webhooks', {
        name: fd.get('name'),
        url: fd.get('url'),
      }).then(function (r) {
        showToast(r.ok ? 'Registered webhook ' + r.json.webhook.id : r.json.message);
        if (r.ok) ev.target.reset();
        refreshAll();
      });
    });

    document.getElementById('rotateJwksBtn').addEventListener('click', function () {
      api('POST', '/api/keys/rotate', {}).then(function (r) {
        showToast(r.ok ? 'Rotated Ed25519 JWKS -> ' + r.json.activeKid : r.json.message);
        refreshAll();
      });
    });

    document.querySelectorAll('.export-btn').forEach(function (btn) {
      btn.addEventListener('click', function () {
        var exportPath = btn.getAttribute('data-export');
        fetch(exportPath, {
          headers: { 'X-API-Key': state.apiKey },
        })
          .then(function (res) {
            if (!res.ok) {
              showToast('Export failed (HTTP ' + res.status + ')');
              return null;
            }
            return res.blob().then(function (blob) {
              var objUrl = URL.createObjectURL(blob);
              var a = document.createElement('a');
              a.href = objUrl;
              a.download = exportPath.split('/').pop() || 'bessforge-export';
              document.body.appendChild(a);
              a.click();
              document.body.removeChild(a);
              window.setTimeout(function () {
                URL.revokeObjectURL(objUrl);
              }, 2000);
              showToast('Downloaded ' + a.download + ' (authenticated via X-API-Key header)');
            });
          })
          .catch(function (err) {
            showToast('Export error: ' + err.message);
          });
      });
    });
  }

  bindEvents();
  connectSse();
  refreshAll();
})();
