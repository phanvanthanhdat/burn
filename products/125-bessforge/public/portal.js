(function () {
  'use strict';

  var portalToken = null;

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

  function toast(msg) {
    var t = document.getElementById('portalToast');
    t.textContent = msg;
    t.classList.remove('hidden');
  }

  function loadView() {
    return fetch('/api/portal/view', {
      headers: { Authorization: 'Bearer ' + portalToken },
    })
      .then(function (r) {
        return r.json().then(function (d) {
          return { ok: r.ok, data: d };
        });
      })
      .then(function (res) {
        if (!res.ok) {
          toast(res.data.message || 'Session invalid');
          return;
        }
        var d = res.data;
        document.getElementById('portalContent').classList.remove('hidden');
        document.getElementById('portalSiteName').textContent = d.site.name;
        var pill = document.getElementById('portalGatePill');
        pill.textContent = d.gate.status;
        pill.className = 'pill ' + (d.gate.status === 'PASS' ? 'pill-ok' : 'pill-danger');

        var meta = document.getElementById('portalMeta');
        clearNode(meta);
        [
          'Interconnection ID: ' + d.site.interconnectionId,
          'AHJ Fire Permit: ' + d.site.ahjPermitId,
          'UL 9540A Report: ' + d.site.ul9540aReportId,
          'Capacity: ' + d.site.powerMw + ' MW / ' + d.site.capacityMwh + ' MWh',
          'Controls Passed: ' + d.gate.controlsPassed + '/' + d.gate.controlsTotal,
        ].forEach(function (line) {
          meta.appendChild(el('div', null, line));
        });

        var certBadge = document.getElementById('portalCertBadge');
        if (certBadge) {
          certBadge.textContent = d.site.certificateToken
            ? 'Ed25519 BSST1 Certificate Present (' + d.site.certificateToken.slice(0, 28) + '...)'
            : 'Site BSST1 Certification Pending';
        }

        var blockersEl = document.getElementById('portalBlockersList');
        if (blockersEl) {
          clearNode(blockersEl);
          if (!d.gate.blockers || d.gate.blockers.length === 0) {
            blockersEl.appendChild(el('div', null, 'Zero active NFPA 855 / IEEE 1547 energization blockers.'));
          } else {
            d.gate.blockers.forEach(function (b) {
              blockersEl.appendChild(el('div', null, '[' + b.severity + '] ' + b.code + ' — ' + b.message));
            });
          }
          (d.gate.warnings || []).forEach(function (w) {
            blockersEl.appendChild(el('div', null, '[WAIVER] ' + w.code + ' — ' + w.message));
          });
        }

        var tbody = document.getElementById('portalUnitsBody');
        clearNode(tbody);
        d.bessUnits.forEach(function (u) {
          var tr = el('tr');
          tr.appendChild(el('td', null, u.unitTag));
          tr.appendChild(el('td', null, u.ul9540aReportId));
          tr.appendChild(el('td', null, u.offGasDetectorLflPct + '% LFL'));
          tr.appendChild(el('td', null, u.ieee1547CyberProtocol + ' (' + u.tlsVersion + ')'));
          tr.appendChild(el('td', null, u.hardwiredFireDisconnectTested ? 'TESTED' : 'PENDING'));
          tr.appendChild(el('td', null, u.status));
          tbody.appendChild(tr);
        });

        var aBody = document.getElementById('portalAuditsBody');
        if (aBody) {
          clearNode(aBody);
          (d.audits || []).forEach(function (a) {
            var tr = el('tr');
            tr.appendChild(el('td', null, a.title));
            tr.appendChild(el('td', null, a.assessor));
            tr.appendChild(el('td', null, a.hmaApprovedByAhj ? 'APPROVED' : 'PENDING'));
            tr.appendChild(el('td', null, a.emergencyDisconnectLiveTripPassed ? 'PASS' : 'FAIL'));
            tr.appendChild(el('td', null, a.status));
            aBody.appendChild(tr);
          });
        }
      });
  }

  document.getElementById('portalAuthForm').addEventListener('submit', function (ev) {
    ev.preventDefault();
    var fd = new FormData(ev.target);
    fetch('/api/portal/auth', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        inviteId: fd.get('inviteId'),
        pin: fd.get('pin'),
      }),
    })
      .then(function (r) {
        return r.json().then(function (d) {
          return { ok: r.ok, data: d };
        });
      })
      .then(function (res) {
        if (!res.ok) {
          toast(res.data.message || 'Authentication failed');
          return;
        }
        portalToken = res.data.token;
        toast('Authenticated as ' + res.data.partnerName);
        loadView();
      });
  });

  document.getElementById('portalVendorForm').addEventListener('submit', function (ev) {
    ev.preventDefault();
    if (!portalToken) return toast('Authenticate first');
    var fd = new FormData(ev.target);
    fetch('/api/portal/vendor-submission', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: 'Bearer ' + portalToken,
      },
      body: JSON.stringify({
        name: fd.get('name'),
        category: fd.get('category'),
        ul9540aCertified: true,
        iec62443Certified: true,
        sbomSubmitted: true,
      }),
    })
      .then(function (r) {
        return r.json().then(function (d) {
          return { ok: r.ok, data: d };
        });
      })
      .then(function (res) {
        toast(res.ok ? 'Submission logged — site gate paused until dual-control approval' : res.data.message);
        if (res.ok) ev.target.reset();
        loadView();
      });
  });
})();
