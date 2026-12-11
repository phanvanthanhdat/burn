(function () {
  'use strict';

  var portalToken = null;

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function setStatus(msg) {
    var node = document.getElementById('portalStatus');
    if (node) node.textContent = msg;
  }

  async function portalApi(method, path, body) {
    var headers = { Accept: 'application/json' };
    if (portalToken) headers['X-Portal-Token'] = portalToken;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    var res = await fetch(path, {
      method: method,
      headers: headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    var json = await res.json().catch(function () {
      return {};
    });
    if (!res.ok) throw new Error(json.message || json.error || 'HTTP ' + res.status);
    return json;
  }

  async function loadPortalView() {
    var data = await portalApi('GET', '/api/portal/view');
    document.getElementById('portalContent').classList.remove('hidden');
    document.getElementById('portalStationTitle').textContent =
      data.station.name + ' (' + data.station.stationRegistryId + ' · ' + data.station.chargerTier + ')';

    var summaryWrap = document.getElementById('portalStationSummary');
    var info = el('div');
    info.appendChild(el('p', null, 'Gate Status: ' + data.gate.status + ' (' + data.gate.controlsPassed + '/' + data.gate.controlsTotal + ' controls passed)'));
    info.appendChild(el('p', null, 'Region: ' + data.station.evRegion + ' | Status: ' + data.station.status));
    summaryWrap.replaceChildren(info);

    var qWrap = document.getElementById('portalQuestionsWrap');
    var ul = el('ul');
    (data.questions || []).forEach(function (q) {
      ul.appendChild(el('li', null, '[' + q.recipientRole + '] ' + q.askedBy + ': ' + q.question));
    });
    qWrap.replaceChildren(ul);
  }

  document.getElementById('portalAuthForm').addEventListener('submit', async function (ev) {
    ev.preventDefault();
    try {
      var res = await portalApi('POST', '/api/portal/auth', {
        inviteId: document.getElementById('portalInviteId').value.trim(),
        pin: document.getElementById('portalPin').value.trim(),
      });
      portalToken = res.token;
      setStatus('Authenticated as ' + res.session.recipientName + ' (' + res.session.recipientRole + ').');
      await loadPortalView();
    } catch (err) {
      setStatus('Auth failed: ' + err.message);
    }
  });

  document.getElementById('portalQuestionForm').addEventListener('submit', async function (ev) {
    ev.preventDefault();
    try {
      await portalApi('POST', '/api/portal/questions', {
        question: document.getElementById('portalQuestionInput').value.trim(),
      });
      document.getElementById('portalQuestionInput').value = '';
      setStatus('Question submitted to CPO Security Director.');
      await loadPortalView();
    } catch (err) {
      setStatus('Submit failed: ' + err.message);
    }
  });

  document.getElementById('portalVendorForm').addEventListener('submit', async function (ev) {
    ev.preventDefault();
    try {
      await portalApi('POST', '/api/portal/vendor-submission', {
        name: document.getElementById('portalVendorName').value.trim(),
        category: document.getElementById('portalVendorCategory').value,
        ocpp3Certified: true,
        iso15118Compliant: true,
        signedFirmwareSbomProvided: true,
      });
      document.getElementById('portalVendorName').value = '';
      setStatus('Attestation submitted for CPO Director dual-control approval.');
      await loadPortalView();
    } catch (err) {
      setStatus('Attestation failed: ' + err.message);
    }
  });
})();
