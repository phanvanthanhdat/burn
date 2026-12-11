(function () {
  'use strict';

  var activeToken = '';
  var activePin = '';

  function $(id) {
    return document.getElementById(id);
  }

  function showToast(msg, isError) {
    var t = $('toast');
    t.textContent = msg;
    t.className = 'toast visible' + (isError ? ' error' : '');
    setTimeout(function () {
      t.className = 'toast';
    }, 3200);
  }

  async function downloadScopedExport(productId, format) {
    try {
      var res = await fetch('/api/portal/export/' + encodeURIComponent(productId) + '/' + encodeURIComponent(format), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token: activeToken, pin: activePin })
      });
      if (!res.ok) {
        var errData = await res.json().catch(function () { return {}; });
        throw new Error(errData.message || 'Export failed');
      }
      var text = await res.text();
      var ext = format === 'notice' ? 'txt' : 'json';
      var blob = new Blob([text], { type: format === 'notice' ? 'text/plain' : 'application/json' });
      var url = URL.createObjectURL(blob);
      var a = document.createElement('a');
      a.href = url;
      a.download = productId + '-' + format + '.' + ext;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      showToast('Downloaded ' + format.toUpperCase() + ' artifact');
    } catch (err) {
      showToast(err.message, true);
    }
  }

  function renderPortal(data) {
    $('portal-auth-card').classList.add('hidden');
    $('portal-content').classList.remove('hidden');

    var headerCard = $('portal-header-card');
    headerCard.textContent = '';
    var h2 = document.createElement('h2');
    h2.textContent = data.organization.name + ' — Scoped Supply-Chain Room';
    var info = document.createElement('div');
    info.className = 'muted';
    info.textContent = 'Authorized Buyer: ' + data.buyer.buyerOrg + ' (' + data.buyer.buyerEmail + ') · Expires: ' + data.buyer.expiresAt;
    headerCard.appendChild(h2);
    headerCard.appendChild(info);

    var container = $('portal-products-list');
    container.textContent = '';

    (data.products || []).forEach(function (prod) {
      var card = document.createElement('div');
      card.className = 'card';

      var title = document.createElement('h2');
      title.textContent = prod.name + ' (' + prod.id + ') · ' + prod.distributionModel;
      card.appendChild(title);

      var desc = document.createElement('p');
      desc.className = 'muted';
      desc.textContent = prod.description || '';
      card.appendChild(desc);

      if (prod.latestSbom) {
        var s = prod.latestSbom;
        var summary = document.createElement('div');
        summary.className = 'muted';
        summary.textContent =
          'Latest Release: v' + s.releaseVersion +
          ' · NTIA Score: ' + s.ntiaScore + '/100' +
          ' · Components: ' + s.componentCount +
          ' · Attestation: ' + (s.attestation ? 'Verified Ed25519 SBAT1 (' + s.attestation.fingerprint + ')' : 'Pending');
        card.appendChild(summary);

        var actions = document.createElement('div');
        actions.className = 'btn-row mt-12';
        ['cyclonedx', 'spdx', 'openvex', 'notice'].forEach(function (fmt) {
          var btn = document.createElement('button');
          btn.className = 'btn btn-secondary btn-sm';
          btn.textContent = 'Download ' + fmt.toUpperCase();
          btn.addEventListener('click', function () {
            downloadScopedExport(prod.id, fmt);
          });
          actions.appendChild(btn);
        });
        card.appendChild(actions);

        var tbl = document.createElement('table');
        tbl.className = 'mt-12';
        var thead = document.createElement('thead');
        var hr = document.createElement('tr');
        ['Component', 'Version', 'Ecosystem', 'License', 'Supplier'].forEach(function (h) {
          var th = document.createElement('th');
          th.textContent = h;
          hr.appendChild(th);
        });
        thead.appendChild(hr);
        tbl.appendChild(thead);

        var tbody = document.createElement('tbody');
        (s.components || []).forEach(function (c) {
          var tr = document.createElement('tr');
          [c.name, c.version, c.ecosystem, c.licenseExpression, c.supplier || '—'].forEach(function (val) {
            var td = document.createElement('td');
            td.textContent = String(val);
            tr.appendChild(td);
          });
          tbody.appendChild(tr);
        });
        tbl.appendChild(tbody);
        card.appendChild(tbl);
      }

      if (prod.sealedVexStatements && prod.sealedVexStatements.length > 0) {
        var vh = document.createElement('h3');
        vh.className = 'mt-12';
        vh.textContent = 'Sealed OpenVEX Statements (SBVX1)';
        card.appendChild(vh);

        prod.sealedVexStatements.forEach(function (v) {
          var box = document.createElement('div');
          box.className = 'code-box mt-12';
          box.textContent =
            v.cveId + ' [' + v.status + '] ' +
            (v.justification ? '(' + v.justification + ') — ' : '— ') +
            v.impactStatement +
            ' | SBVX1 Fingerprint: ' + v.certificateFingerprint;
          card.appendChild(box);
        });
      }

      container.appendChild(card);
    });
  }

  async function unlockPortal() {
    activeToken = $('portal-token-input').value.trim();
    activePin = $('portal-pin-input').value.trim();
    $('portal-error').textContent = '';
    try {
      var res = await fetch('/api/portal/auth', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token: activeToken, pin: activePin })
      });
      var data = await res.json();
      if (!res.ok) {
        throw new Error(data.message || data.error || 'Authentication failed');
      }
      renderPortal(data);
    } catch (err) {
      $('portal-error').textContent = err.message;
      showToast(err.message, true);
    }
  }

  async function fillDemo() {
    try {
      var res = await fetch('/api/bootstrap/demo-info');
      var data = await res.json();
      if (data.bootstrapPortalDemo) {
        $('portal-token-input').value = data.bootstrapPortalDemo.token;
        $('portal-pin-input').value = data.bootstrapPortalDemo.pin;
        showToast('Loaded FinTrust demo buyer token & PIN');
      }
    } catch {
      showToast('Demo credentials unavailable', true);
    }
  }

  var params = new URLSearchParams(window.location.search);
  if (params.get('token')) {
    $('portal-token-input').value = params.get('token');
  }

  $('btn-portal-unlock').addEventListener('click', unlockPortal);
  $('btn-portal-demo').addEventListener('click', fillDemo);
})();
