(function () {
  'use strict';

  var apiKey = '';

  function $(id) {
    return document.getElementById(id);
  }

  function clearEl(el) {
    while (el && el.firstChild) {
      el.removeChild(el.firstChild);
    }
  }

  function formatUsd(cents) {
    var num = Number(cents) || 0;
    var sign = num < 0 ? '-' : '';
    return sign + '$' + (Math.abs(num) / 100).toFixed(2);
  }

  function setStatus(msg) {
    var banner = $('statusBanner');
    if (banner) banner.textContent = msg;
  }

  async function api(method, endpoint, body) {
    var headers = {};
    if (apiKey) headers['x-api-key'] = apiKey;
    var opts = { method: method, headers: headers };
    if (body !== undefined) {
      headers['content-type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    var res = await fetch(endpoint, opts);
    var text = await res.text();
    var json = null;
    try {
      json = JSON.parse(text);
    } catch (_) {
      json = null;
    }
    return { status: res.status, json: json, text: text };
  }

  function renderTable(containerId, headers, rows) {
    var container = $(containerId);
    if (!container) return;
    clearEl(container);
    var table = document.createElement('table');
    var thead = document.createElement('thead');
    var trHead = document.createElement('tr');
    headers.forEach(function (h) {
      var th = document.createElement('th');
      th.textContent = h;
      trHead.appendChild(th);
    });
    thead.appendChild(trHead);
    table.appendChild(thead);

    var tbody = document.createElement('tbody');
    if (!rows || rows.length === 0) {
      var emptyRow = document.createElement('tr');
      var emptyTd = document.createElement('td');
      emptyTd.colSpan = headers.length;
      emptyTd.textContent = 'No records available.';
      emptyRow.appendChild(emptyTd);
      tbody.appendChild(emptyRow);
    } else {
      rows.forEach(function (rowCells) {
        var tr = document.createElement('tr');
        rowCells.forEach(function (cell) {
          var td = document.createElement('td');
          if (cell instanceof Node) {
            td.appendChild(cell);
          } else {
            td.textContent = cell === undefined || cell === null ? '' : String(cell);
          }
          tr.appendChild(td);
        });
        tbody.appendChild(tr);
      });
    }
    table.appendChild(tbody);
    container.appendChild(table);
  }

  function makeBadge(text, variant) {
    var span = document.createElement('span');
    span.className = 'badge' + (variant ? ' ' + variant : '');
    span.textContent = text;
    return span;
  }

  function makeActionBtn(label, onClick, cls) {
    var btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'btn ' + (cls || 'secondary');
    btn.textContent = label;
    btn.addEventListener('click', onClick);
    return btn;
  }

  function switchView(viewName) {
    document.querySelectorAll('.nav-btn').forEach(function (btn) {
      btn.classList.toggle('active', btn.getAttribute('data-view') === viewName);
    });
    document.querySelectorAll('.view-section').forEach(function (sec) {
      sec.classList.toggle('active', sec.id === 'view-' + viewName);
    });
  }

  async function refreshAll() {
    if (!apiKey) {
      setStatus('Enter an API key first.');
      return;
    }
    try {
      var ov = await api('GET', '/api/overview');
      if (ov.status !== 200) {
        setStatus('Authentication failed (' + ov.status + '): ' + (ov.json && ov.json.error ? ov.json.error : 'Unauthorized'));
        return;
      }
      renderOverview(ov.json);

      var reqs = await api('GET', '/api/requisitions');
      if (reqs.status === 200) renderRequisitions(reqs.json.requisitions || []);

      var pos = await api('GET', '/api/purchase-orders');
      if (pos.status === 200) renderPurchaseOrders(pos.json.purchaseOrders || []);

      var matches = await api('GET', '/api/matches');
      if (matches.status === 200) renderMatches(matches.json.matches || []);

      var budgets = await api('GET', '/api/budgets');
      if (budgets.status === 200) renderBudgets(budgets.json.budgets || []);

      var policies = await api('GET', '/api/policies');
      if (policies.status === 200) renderPolicies(policies.json.policies || []);

      var waivers = await api('GET', '/api/waivers');
      if (waivers.status === 200) renderWaivers(waivers.json.waivers || []);

      var vault = await api('GET', '/api/vault/artifacts');
      if (vault.status === 200) renderVault(vault.json.artifacts || []);

      var portals = await api('GET', '/api/portals');
      if (portals.status === 200) renderPortals(portals.json.portals || []);

      var webhooks = await api('GET', '/api/webhooks');
      if (webhooks.status === 200) renderWebhooks(webhooks.json.webhooks || []);

      var audit = await api('GET', '/api/audit');
      if (audit.status === 200) renderAudit(audit.json.entries || []);

      setStatus('Connected to ' + ov.json.workspaceName + ' | Posture: ' + ov.json.posture.postureScore + '/100 (' + ov.json.posture.grade + ') | Signing KID: ' + ov.json.activeSigningKid);
    } catch (err) {
      setStatus('Error loading workspace: ' + err.message);
    }
  }

  function renderOverview(data) {
    var grid = $('overviewKpis');
    clearEl(grid);
    var p = data.posture;
    var items = [
      { label: 'SOX Spend Posture', value: p.postureScore + '/100 (' + p.grade + ')' },
      { label: 'Total Allocated', value: formatUsd(p.totalAllocatedCents) },
      { label: 'Encumbered + Spent', value: formatUsd(p.totalEncumberedCents + p.totalSpentCents) },
      { label: 'Available Budget', value: formatUsd(p.totalAvailableCents) },
      { label: '3-Way Clean Rate', value: p.cleanMatchRatePct + '%' },
      { label: 'Open Variance Holds', value: String(p.openVarianceHolds) },
    ];
    items.forEach(function (it) {
      var card = document.createElement('div');
      card.className = 'card';
      var lbl = document.createElement('div');
      lbl.className = 'kpi-label';
      lbl.textContent = it.label;
      var val = document.createElement('div');
      val.className = 'kpi-value';
      val.textContent = it.value;
      card.appendChild(lbl);
      card.appendChild(val);
      grid.appendChild(card);
    });

    var alertRows = (data.recentAlerts || []).map(function (a) {
      return [a.severity, a.category, a.resourceId, a.message, a.createdAt];
    });
    renderTable('alertsContainer', ['Severity', 'Category', 'Resource', 'Message', 'Created At'], alertRows);
  }

  function renderRequisitions(list) {
    var rows = list.map(function (r) {
      var actCell = document.createElement('div');
      actCell.className = 'row';
      if (r.status === 'pending_approval') {
        actCell.appendChild(makeActionBtn('Approve Step', async function () {
          var res = await api('POST', '/api/requisitions/' + encodeURIComponent(r.id) + '/decide', {
            decision: 'approve',
            approverEmail: 'studio.approver@company.io',
          });
          setStatus(res.status === 200 ? 'Approved step on ' + r.id : ('Error: ' + (res.json && res.json.error)));
          refreshAll();
        }));
      } else {
        actCell.textContent = r.poNumber || r.status;
      }
      var variant = r.status === 'approved' ? 'ok' : (r.status === 'rejected' ? 'danger' : 'warn');
      return [r.id, r.title, r.department + ' / ' + r.costCenter, r.vendorName, formatUsd(r.totalCents), makeBadge(r.status, variant), actCell];
    });
    renderTable('requisitionsTable', ['ID', 'Title', 'Dept / CC', 'Vendor', 'Total', 'Status', 'Action'], rows);
  }

  function renderPurchaseOrders(list) {
    var rows = list.map(function (po) {
      var variant = po.status === 'matched_cleared' ? 'ok' : (po.status === 'voided' ? 'danger' : 'warn');
      return [po.poNumber, po.vendorName, po.costCenter, formatUsd(po.totalCents), makeBadge(po.status, variant), po.certificate ? po.certificate.kid : '-'];
    });
    renderTable('posTable', ['PO Number', 'Vendor', 'Cost Center', 'Total', 'Status', 'AFPO1 KID'], rows);
  }

  function renderMatches(list) {
    var rows = list.map(function (m) {
      var actCell = document.createElement('div');
      if (m.status === 'variance_hold') {
        actCell.appendChild(makeActionBtn('Approve Exception', async function () {
          var res = await api('POST', '/api/matches/' + encodeURIComponent(m.id) + '/resolve', {
            decision: 'approve_exception',
            note: 'Approved via studio',
          });
          setStatus(res.status === 200 ? 'Resolved variance on ' + m.id : ('Error: ' + (res.json && res.json.error)));
          refreshAll();
        }));
      } else {
        actCell.textContent = m.certificate ? m.certificate.kid : '-';
      }
      var variant = m.status === 'matched_cleared' ? 'ok' : (m.status === 'variance_hold' ? 'danger' : 'warn');
      return [m.id, m.poNumber, m.invoiceNumber, formatUsd(m.invoicedTotalCents), formatUsd(m.totalVarianceCents), makeBadge(m.status, variant), actCell];
    });
    renderTable('matchesTable', ['Match ID', 'PO', 'Invoice #', 'Invoiced', 'Variance', 'Status', 'Resolution / AFMT1'], rows);
  }

  function renderBudgets(list) {
    var rows = list.map(function (b) {
      var variant = b.health === 'healthy' ? 'ok' : (b.health === 'warning' ? 'warn' : 'danger');
      return [b.department, b.costCenter, b.fiscalPeriod, formatUsd(b.allocatedCents), formatUsd(b.encumberedCents), formatUsd(b.spentCents), formatUsd(b.availableCents), makeBadge(b.health, variant)];
    });
    renderTable('budgetsTable', ['Department', 'Cost Center', 'Period', 'Allocated', 'Encumbered', 'Spent', 'Available', 'Health'], rows);
  }

  function renderPolicies(list) {
    var rows = list.map(function (p) {
      return [p.policyKey, p.name, 'v' + p.version, String(p.tiers.length) + ' tiers', p.priceTolerancePct + '%', p.policyVersionSha256.slice(0, 12)];
    });
    renderTable('policiesTable', ['Policy Key', 'Name', 'Version', 'Tiers', 'Price Tol.', 'SHA-256'], rows);
  }

  function renderWaivers(list) {
    var rows = list.map(function (w) {
      var actCell = document.createElement('div');
      if (w.status === 'pending') {
        actCell.appendChild(makeActionBtn('Approve', async function () {
          var res = await api('POST', '/api/waivers/' + encodeURIComponent(w.id) + '/decide', { decision: 'approve', note: 'CFO studio approval' });
          setStatus(res.status === 200 ? 'Approved waiver ' + w.id : ('Error: ' + (res.json && res.json.error)));
          refreshAll();
        }));
      } else {
        actCell.textContent = w.decidedBy || '-';
      }
      var variant = w.status === 'approved' ? 'ok' : (w.status === 'pending' ? 'warn' : 'danger');
      return [w.id, w.waiverType, w.costCenter, formatUsd(w.extraCents), w.requestedBy, makeBadge(w.status, variant), actCell];
    });
    renderTable('waiversTable', ['ID', 'Type', 'Cost Center', 'Extra Budget', 'Requester', 'Status', 'Action'], rows);
  }

  function renderVault(list) {
    var rows = list.map(function (a) {
      return [a.id, a.vendorId, a.category, a.title, a.kekVersion, a.shredded ? 'SHREDDED' : 'ENCRYPTED'];
    });
    renderTable('vaultTable', ['Artifact ID', 'Vendor', 'Category', 'Title', 'KEK', 'State'], rows);
  }

  function renderPortals(list) {
    var rows = list.map(function (p) {
      return [p.slug, p.vendorId, p.vendorName, '/portal/' + p.slug, p.active ? 'active' : 'inactive'];
    });
    renderTable('portalsTable', ['Slug', 'Vendor ID', 'Vendor Name', 'URL Path', 'Status'], rows);
  }

  function renderWebhooks(list) {
    var rows = list.map(function (w) {
      return [w.id, w.label, w.url, (w.events || []).join(', '), w.enabled ? 'enabled' : 'disabled'];
    });
    renderTable('webhooksTable', ['ID', 'Label', 'URL', 'Events', 'Status'], rows);
  }

  function renderAudit(list) {
    var rows = list.slice(0, 30).map(function (e) {
      return [String(e.seq), e.action, e.actor, e.resourceType + ':' + e.resourceId, e.entryHash.slice(0, 14)];
    });
    renderTable('auditTable', ['Seq', 'Action', 'Actor', 'Resource', 'SHA-256'], rows);
  }

  async function downloadEndpoint(endpoint, filename) {
    if (!apiKey) return;
    var res = await fetch(endpoint, { headers: { 'x-api-key': apiKey } });
    var blob = await res.blob();
    var url = URL.createObjectURL(blob);
    var a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  function wireEvents() {
    document.querySelectorAll('.nav-btn').forEach(function (btn) {
      btn.addEventListener('click', function () {
        switchView(btn.getAttribute('data-view'));
      });
    });

    $('connectBtn').addEventListener('click', function () {
      apiKey = $('apiKeyInput').value.trim();
      refreshAll();
    });

    $('refreshBtn').addEventListener('click', refreshAll);

    $('sweepRadarBtn').addEventListener('click', async function () {
      var res = await api('POST', '/api/radar/sweep', {});
      setStatus(res.status === 200 ? 'Radar sweep completed; AFPS1 posture cert sealed.' : 'Radar sweep failed.');
      refreshAll();
    });

    $('rotateSigningKeyBtn').addEventListener('click', async function () {
      var res = await api('POST', '/api/keys/signing/rotate', {});
      setStatus(res.status === 200 ? 'Rotated Ed25519 signing key to ' + res.json.activeKid : 'Rotation failed.');
      refreshAll();
    });

    $('createReqBtn').addEventListener('click', async function () {
      var res = await api('POST', '/api/requisitions', {
        title: $('reqTitle').value.trim() || 'New Purchase Requisition',
        department: $('reqDept').value.trim(),
        costCenter: $('reqCostCenter').value.trim(),
        vendorId: $('reqVendorId').value.trim(),
        vendorName: $('reqVendorName').value.trim(),
        lineItems: [{
          sku: $('reqSku').value.trim(),
          description: $('reqDesc').value.trim(),
          qty: Number($('reqQty').value),
          unitPriceCents: Number($('reqUnitPrice').value),
        }],
      });
      setStatus(res.status === 201 ? 'Created requisition ' + res.json.requisition.id : ('Error: ' + (res.json && res.json.error)));
      refreshAll();
    });

    $('recordGrnBtn').addEventListener('click', async function () {
      var res = await api('POST', '/api/receipts', {
        poNumber: $('grnPoNumber').value.trim(),
        deliveryReference: $('grnDeliveryRef').value.trim(),
      });
      setStatus(res.status === 201 ? 'Recorded GRN ' + res.json.receipt.id : ('Error: ' + (res.json && res.json.error)));
      refreshAll();
    });

    $('submitInvBtn').addEventListener('click', async function () {
      var poNum = $('invPoNumber').value.trim();
      var unitPrice = $('invUnitPrice').value.trim();
      var payload = {
        poNumber: poNum,
        invoiceNumber: $('invNumber').value.trim(),
      };
      if (unitPrice) {
        payload.lineItems = [{ sku: 'ITEM-1', qty: 1, unitPriceCents: Number(unitPrice) }];
      }
      var res = await api('POST', '/api/invoices', payload);
      setStatus(res.status === 201 ? 'Submitted invoice ' + res.json.invoice.id : ('Error: ' + (res.json && res.json.error)));
      refreshAll();
    });

    $('createBudgetBtn').addEventListener('click', async function () {
      var res = await api('POST', '/api/budgets', {
        department: $('bdgDept').value.trim(),
        costCenter: $('bdgCc').value.trim(),
        fiscalPeriod: $('bdgPeriod').value.trim(),
        allocatedCents: Number($('bdgCents').value),
      });
      setStatus(res.status === 201 ? 'Created budget ' + res.json.budget.costCenter : ('Error: ' + (res.json && res.json.error)));
      refreshAll();
    });

    $('lintPolicyBtn').addEventListener('click', async function () {
      try {
        var parsed = JSON.parse($('policyLintJson').value || '{}');
        var res = await api('POST', '/api/policies/lint', parsed);
        setStatus(res.status === 200 ? 'DoA policy lint PASSED.' : ('Lint blocked: ' + JSON.stringify(res.json.errors)));
      } catch (err) {
        setStatus('Invalid policy JSON: ' + err.message);
      }
    });

    $('freezeWorkspaceBtn').addEventListener('click', async function () {
      var res = await api('POST', '/api/workspace/freeze', { frozen: true, reason: $('freezeReason').value.trim() || 'Manual CFO freeze' });
      setStatus(res.status === 200 ? 'Global workspace spend FROZEN.' : 'Freeze failed.');
      refreshAll();
    });

    $('unfreezeWorkspaceBtn').addEventListener('click', async function () {
      var res = await api('POST', '/api/workspace/freeze', { frozen: false });
      setStatus(res.status === 200 ? 'Global workspace spend UNFROZEN.' : 'Unfreeze failed.');
      refreshAll();
    });

    $('evalGateBtn').addEventListener('click', async function () {
      var res = await api('POST', '/api/gate/evaluate', { poNumber: $('gatePoNumber').value.trim() });
      $('gateResultBox').textContent = JSON.stringify(res.json, null, 2);
    });

    $('reqWaiverBtn').addEventListener('click', async function () {
      var res = await api('POST', '/api/waivers', {
        waiverType: 'budget_override',
        costCenter: $('wavCostCenter').value.trim(),
        extraCents: Number($('wavExtraCents').value),
        justification: $('wavJustification').value.trim(),
      });
      setStatus(res.status === 201 ? 'Requested waiver ' + res.json.waiver.id : ('Error: ' + (res.json && res.json.error)));
      refreshAll();
    });

    $('storeVaultBtn').addEventListener('click', async function () {
      var res = await api('POST', '/api/vault/artifacts', {
        vendorId: $('vltVendorId').value.trim(),
        title: $('vltTitle').value.trim(),
        payload: $('vltPayload').value.trim(),
      });
      setStatus(res.status === 201 ? 'Encrypted vault artifact ' + res.json.artifact.id : ('Error: ' + (res.json && res.json.error)));
      refreshAll();
    });

    $('rotateKekBtn').addEventListener('click', async function () {
      var res = await api('POST', '/api/vault/rotate-kek', {});
      setStatus(res.status === 200 ? 'Rotated Vault KEK to ' + res.json.activeVersion : 'KEK rotation failed.');
      refreshAll();
    });

    $('createPortalBtn').addEventListener('click', async function () {
      var res = await api('POST', '/api/portals', {
        slug: $('prtSlug').value.trim(),
        vendorId: $('prtVendorId').value.trim(),
        vendorName: $('prtVendorName').value.trim(),
        pin: $('prtPin').value.trim(),
      });
      setStatus(res.status === 201 ? 'Created vendor portal /portal/' + res.json.portal.slug : ('Error: ' + (res.json && res.json.error)));
      refreshAll();
    });

    $('regWhBtn').addEventListener('click', async function () {
      var res = await api('POST', '/api/webhooks', {
        label: $('whLabel').value.trim(),
        url: $('whUrl').value.trim(),
      });
      setStatus(res.status === 201 ? 'Registered webhook ' + res.json.webhook.id : ('Error: ' + (res.json && res.json.error)));
      refreshAll();
    });

    $('expPosCsvBtn').addEventListener('click', function () {
      downloadEndpoint('/api/exports/purchase-orders.csv', 'approvalforge-purchase-orders.csv');
    });
    $('expMatchesCsvBtn').addEventListener('click', function () {
      downloadEndpoint('/api/exports/matches.csv', 'approvalforge-matches.csv');
    });
    $('expBudgetsCsvBtn').addEventListener('click', function () {
      downloadEndpoint('/api/exports/budgets.csv', 'approvalforge-budgets.csv');
    });
    $('expAuditHtmlBtn').addEventListener('click', function () {
      downloadEndpoint('/api/exports/audit-pack.html', 'approvalforge-audit-pack.html');
    });
  }

  document.addEventListener('DOMContentLoaded', wireEvents);
})();
