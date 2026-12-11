(function () {
  'use strict';

  var pathParts = window.location.pathname.split('/').filter(Boolean);
  var slug = pathParts.length >= 2 && pathParts[0] === 'portal' ? pathParts[1] : 'acme-cloud-vendor';
  var portalToken = '';

  function $(id) {
    return document.getElementById(id);
  }

  function clearEl(el) {
    while (el && el.firstChild) {
      el.removeChild(el.firstChild);
    }
  }

  function formatUsd(cents) {
    return '$' + ((Number(cents) || 0) / 100).toFixed(2);
  }

  function renderTable(containerId, headers, rows) {
    var container = $(containerId);
    clearEl(container);
    var table = document.createElement('table');
    var thead = document.createElement('thead');
    var trH = document.createElement('tr');
    headers.forEach(function (h) {
      var th = document.createElement('th');
      th.textContent = h;
      trH.appendChild(th);
    });
    thead.appendChild(trH);
    table.appendChild(thead);

    var tbody = document.createElement('tbody');
    if (!rows || rows.length === 0) {
      var emptyTr = document.createElement('tr');
      var emptyTd = document.createElement('td');
      emptyTd.colSpan = headers.length;
      emptyTd.textContent = 'No records available.';
      emptyTr.appendChild(emptyTd);
      tbody.appendChild(emptyTr);
    } else {
      rows.forEach(function (r) {
        var tr = document.createElement('tr');
        r.forEach(function (cell) {
          var td = document.createElement('td');
          td.textContent = cell === undefined || cell === null ? '' : String(cell);
          tr.appendChild(td);
        });
        tbody.appendChild(tr);
      });
    }
    table.appendChild(tbody);
    container.appendChild(table);
  }

  async function loadOverview() {
    var res = await fetch('/api/portal/' + encodeURIComponent(slug) + '/overview', {
      headers: { 'x-portal-token': portalToken },
    });
    var data = await res.json();
    if (res.status !== 200) {
      $('portalStatus').textContent = 'Access error: ' + (data.error || res.status);
      return;
    }

    $('portalStatus').textContent = 'Authenticated as ' + data.portal.vendorName + ' (' + data.portal.vendorId + ')';
    $('portalContent').classList.add('active');

    var poRows = (data.purchaseOrders || []).map(function (po) {
      return [po.poNumber, formatUsd(po.totalCents), po.status, po.notes || '', po.issuedAt];
    });
    renderTable('portalPosTable', ['PO Number', 'Total', 'Status', 'Notes', 'Issued At'], poRows);

    var invRows = (data.invoices || []).map(function (inv) {
      return [inv.invoiceNumber, inv.poNumber, formatUsd(inv.totalCents), inv.status, inv.matchStatus || '-'];
    });
    renderTable('portalInvoicesTable', ['Invoice #', 'PO Number', 'Total', 'Invoice Status', '3-Way Match'], invRows);
  }

  document.addEventListener('DOMContentLoaded', function () {
    $('portalSlugLabel').textContent = '/portal/' + slug;

    $('portalLoginBtn').addEventListener('click', async function () {
      var pin = $('portalPinInput').value.trim();
      var res = await fetch('/api/portal/' + encodeURIComponent(slug) + '/auth', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ pin: pin }),
      });
      var data = await res.json();
      if (res.status !== 200) {
        $('portalStatus').textContent = 'Authentication failed: ' + (data.error || res.status);
        return;
      }
      portalToken = data.token;
      $('portalLoginCard').classList.add('view-section');
      loadOverview();
    });

    $('portalSubmitInvBtn').addEventListener('click', async function () {
      var res = await fetch('/api/portal/' + encodeURIComponent(slug) + '/invoices', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-portal-token': portalToken,
        },
        body: JSON.stringify({
          poNumber: $('portalInvPo').value.trim(),
          invoiceNumber: $('portalInvNum').value.trim(),
        }),
      });
      var data = await res.json();
      $('portalStatus').textContent = res.status === 201
        ? ('Submitted invoice ' + data.invoice.invoiceNumber + ' -> Match: ' + (data.match ? data.match.status : 'pending'))
        : ('Invoice rejected: ' + (data.error || res.status));
      loadOverview();
    });
  });
})();
