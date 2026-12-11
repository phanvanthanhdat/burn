(function () {
  'use strict';

  var apiKey = '';
  var sseSource = null;
  var cachedProducts = [];
  var cachedSboms = [];

  function $(id) {
    return document.getElementById(id);
  }

  function showToast(msg, isError) {
    var t = $('toast');
    t.textContent = msg;
    t.className = 'toast visible' + (isError ? ' error' : '');
    setTimeout(function () {
      t.className = 'toast';
    }, 3400);
  }

  async function api(method, url, body) {
    var headers = {};
    if (apiKey) headers['X-API-Key'] = apiKey;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    var res = await fetch(url, {
      method: method,
      headers: headers,
      body: body !== undefined ? JSON.stringify(body) : undefined
    });
    var ct = res.headers.get('content-type') || '';
    var data = ct.indexOf('application/json') >= 0 ? await res.json() : await res.text();
    if (!res.ok) {
      throw new Error((data && data.message) || (data && data.error) || ('HTTP ' + res.status));
    }
    return data;
  }

  function makeCell(text) {
    var td = document.createElement('td');
    td.textContent = String(text === undefined || text === null ? '' : text);
    return td;
  }

  function makeBadge(text, variant) {
    var span = document.createElement('span');
    span.className = 'badge badge-' + (variant || 'info');
    span.textContent = text;
    return span;
  }

  function populateProductSelects(products) {
    var ids = ['ingest-product-id', 'waiver-product-id', 'vex-product-id', 'portal-product-id'];
    ids.forEach(function (selId) {
      var sel = $(selId);
      if (!sel) return;
      sel.textContent = '';
      products.forEach(function (p) {
        var opt = document.createElement('option');
        opt.value = p.id;
        opt.textContent = p.id + ' — ' + p.name;
        sel.appendChild(opt);
      });
    });
  }

  function populateSbomDiffSelects(sboms) {
    ['diff-from-id', 'diff-to-id'].forEach(function (selId, idx) {
      var sel = $(selId);
      if (!sel) return;
      sel.textContent = '';
      sboms.forEach(function (s) {
        var opt = document.createElement('option');
        opt.value = s.id;
        opt.textContent = s.id + ' (' + s.productName + ' v' + s.releaseVersion + ')';
        sel.appendChild(opt);
      });
      if (sboms.length >= 2) {
        sel.selectedIndex = idx === 0 ? 1 : 0;
      }
    });
  }

  function connectSse() {
    if (sseSource) {
      sseSource.close();
      sseSource = null;
    }
    if (!apiKey) return;
    sseSource = new EventSource('/api/stream?apiKey=' + encodeURIComponent(apiKey));
    sseSource.addEventListener('connected', function () {
      $('sse-pill').textContent = 'SSE: Connected';
      $('sse-pill').className = 'status-pill ok';
    });
    ['sbom.ingested', 'sbom.attested', 'vex.sealed', 'license_waiver.decided', 'governance.sweep', 'crypto.vault_key_rotated', 'crypto.signing_key_rotated'].forEach(function (evName) {
      sseSource.addEventListener(evName, function (ev) {
        var log = $('sse-log');
        log.textContent = '[' + evName + '] ' + ev.data + '\n' + log.textContent;
      });
    });
    sseSource.onerror = function () {
      $('sse-pill').textContent = 'SSE: Reconnecting';
      $('sse-pill').className = 'status-pill warn';
    };
  }

  async function refreshAll() {
    if (!apiKey) return;
    try {
      var overview = await api('GET', '/api/overview');
      var productsRes = await api('GET', '/api/products');
      var sbomsRes = await api('GET', '/api/sboms');
      var policyRes = await api('GET', '/api/license-policy');
      var waiversRes = await api('GET', '/api/license-waivers');
      var vulnsRes = await api('GET', '/api/vulnerabilities');
      var vexRes = await api('GET', '/api/vex');
      var evRes = await api('GET', '/api/evidence');
      var portalsRes = await api('GET', '/api/portal-grants');
      var webhooksRes = await api('GET', '/api/webhooks');
      var auditRes = await api('GET', '/api/audit?limit=40');

      cachedProducts = productsRes.products || [];
      cachedSboms = sbomsRes.sboms || [];

      $('actor-badge').textContent = overview.actor.label + ' (' + overview.actor.role + ')';
      renderOverview(overview);
      populateProductSelects(cachedProducts);
      populateSbomDiffSelects(cachedSboms);
      renderSboms(cachedSboms);
      renderLicensePolicy(policyRes.policy);
      renderWaivers(waiversRes.waivers || []);
      renderVulns(vulnsRes.vulnerabilities || []);
      renderVex(vexRes.vexStatements || []);
      renderEvidence(evRes.evidence || []);
      renderPortals(portalsRes.grants || [], overview.org.slug);
      renderWebhooks(webhooksRes.webhooks || []);
      renderAudit(auditRes.entries || []);
    } catch (err) {
      showToast(err.message, true);
    }
  }

  function renderOverview(overview) {
    var p = overview.posture;
    var k = p.kpis;
    var kpiGrid = $('overview-kpis');
    kpiGrid.textContent = '';
    var cards = [
      { label: 'Overall Supply-Chain Grade', value: p.grade + ' (' + p.overallScore + '%)', cls: p.overallScore >= 80 ? 'ok' : 'warn' },
      { label: 'Avg NTIA EO 14028 Score', value: k.avgNtiaScore + '/100', cls: 'accent' },
      { label: 'Tracked Components', value: String(k.totalComponents), cls: 'accent' },
      { label: 'Open License Denies', value: String(k.openLicenseViolations), cls: k.openLicenseViolations > 0 ? 'danger' : 'ok' },
      { label: 'Unresolved CISA KEV', value: String(k.unresolvedKev), cls: k.unresolvedKev > 0 ? 'danger' : 'ok' },
      { label: 'Attested Releases (SBAT1)', value: k.attestedProducts + '/' + k.totalProducts, cls: 'ok' }
    ];
    cards.forEach(function (item) {
      var div = document.createElement('div');
      div.className = 'card';
      var lbl = document.createElement('div');
      lbl.className = 'kpi-label';
      lbl.textContent = item.label;
      var val = document.createElement('div');
      val.className = 'kpi-value ' + item.cls;
      val.textContent = item.value;
      div.appendChild(lbl);
      div.appendChild(val);
      kpiGrid.appendChild(div);
    });

    var fwBox = $('framework-bars');
    fwBox.textContent = '';
    Object.values(p.frameworks).forEach(function (fw) {
      var row = document.createElement('div');
      row.className = 'topbar';
      var name = document.createElement('span');
      name.textContent = fw.name;
      var badge = makeBadge(fw.score + '% · ' + fw.status, fw.score >= 80 ? 'ok' : 'warn');
      row.appendChild(name);
      row.appendChild(badge);
      fwBox.appendChild(row);
    });

    var tbody = $('product-matrix-body');
    tbody.textContent = '';
    (p.productMatrix || []).forEach(function (row) {
      var tr = document.createElement('tr');
      tr.appendChild(makeCell(row.name + ' (' + row.productId + ')'));
      tr.appendChild(makeCell(row.distributionModel));
      tr.appendChild(makeCell(row.releaseVersion || '—'));
      tr.appendChild(makeCell(row.ntiaScore + '/100'));
      var attTd = document.createElement('td');
      attTd.appendChild(makeBadge(row.attested ? 'SBAT1 Sealed' : 'Unattested', row.attested ? 'ok' : 'warn'));
      tr.appendChild(attTd);
      tr.appendChild(makeCell(row.licenseDenied));
      tr.appendChild(makeCell(row.unresolvedKev + ' / ' + row.unresolvedCritical));
      var gateTd = document.createElement('td');
      gateTd.appendChild(makeBadge(row.gateStatus, row.gateStatus === 'PASS' ? 'ok' : 'danger'));
      tr.appendChild(gateTd);
      tbody.appendChild(tr);
    });
  }

  function renderSboms(sboms) {
    var tbody = $('sboms-table-body');
    tbody.textContent = '';
    sboms.forEach(function (s) {
      var tr = document.createElement('tr');
      tr.appendChild(makeCell(s.id));
      tr.appendChild(makeCell(s.productName));
      tr.appendChild(makeCell(s.releaseVersion));
      tr.appendChild(makeCell(s.sourceFormat.toUpperCase()));
      tr.appendChild(makeCell(s.componentCount));
      tr.appendChild(makeCell((s.ntia ? s.ntia.score : 0) + '/100'));
      var attTd = document.createElement('td');
      attTd.appendChild(makeBadge(s.attestation ? s.attestation.fingerprint.slice(0, 12) : 'Pending', s.attestation ? 'ok' : 'warn'));
      tr.appendChild(attTd);

      var actTd = document.createElement('td');
      actTd.className = 'btn-row';
      if (!s.attestation) {
        var btnAtt = document.createElement('button');
        btnAtt.className = 'btn btn-sm';
        btnAtt.textContent = 'Attest SBAT1';
        btnAtt.addEventListener('click', async function () {
          try {
            await api('POST', '/api/sboms/' + encodeURIComponent(s.id) + '/attest', {});
            showToast('SBAT1 Attestation sealed for ' + s.id);
            refreshAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        actTd.appendChild(btnAtt);
      }
      var btnCdx = document.createElement('button');
      btnCdx.className = 'btn btn-secondary btn-sm';
      btnCdx.textContent = 'CDX';
      btnCdx.addEventListener('click', function () {
        downloadAuthEndpoint('/api/sboms/' + encodeURIComponent(s.id) + '/export/cyclonedx', s.id + '.cdx.json');
      });
      var btnNotice = document.createElement('button');
      btnNotice.className = 'btn btn-secondary btn-sm';
      btnNotice.textContent = 'NOTICE.txt';
      btnNotice.addEventListener('click', function () {
        downloadAuthEndpoint('/api/sboms/' + encodeURIComponent(s.id) + '/export/notice', s.id + '-NOTICE.txt');
      });
      actTd.appendChild(btnCdx);
      actTd.appendChild(btnNotice);
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    });
  }

  function renderLicensePolicy(policy) {
    if (!policy) return;
    $('policy-block-unknown').value = policy.blockUnknownLicenses ? 'true' : 'false';
    $('policy-explicit-deny').value = (policy.explicitDenyLicenses || []).join(', ');
    $('policy-explicit-allow').value = (policy.explicitAllowLicenses || []).join(', ');
  }

  function renderWaivers(waivers) {
    var tbody = $('waivers-table-body');
    tbody.textContent = '';
    waivers.forEach(function (w) {
      var tr = document.createElement('tr');
      tr.appendChild(makeCell(w.id));
      tr.appendChild(makeCell(w.productId));
      tr.appendChild(makeCell(w.componentName || w.purl));
      tr.appendChild(makeCell(w.licenseId));
      var stTd = document.createElement('td');
      stTd.appendChild(makeBadge(w.status, w.status === 'APPROVED' ? 'ok' : w.status === 'PENDING_LEGAL' ? 'warn' : 'danger'));
      tr.appendChild(stTd);
      tr.appendChild(makeCell(w.expiresAt ? w.expiresAt.slice(0, 10) : '—'));
      var actTd = document.createElement('td');
      if (w.status === 'PENDING_LEGAL') {
        var btnApp = document.createElement('button');
        btnApp.className = 'btn btn-sm';
        btnApp.textContent = 'Approve SBLW1';
        btnApp.addEventListener('click', async function () {
          try {
            await api('POST', '/api/license-waivers/' + encodeURIComponent(w.id) + '/decision', { decision: 'APPROVE' });
            showToast('Waiver ' + w.id + ' approved with SBLW1 certificate');
            refreshAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        actTd.appendChild(btnApp);
      } else {
        actTd.textContent = w.certificateFingerprint ? w.certificateFingerprint.slice(0, 12) : '—';
      }
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    });
  }

  function renderVulns(vulns) {
    var tbody = $('vulns-table-body');
    tbody.textContent = '';
    vulns.forEach(function (v) {
      var tr = document.createElement('tr');
      tr.appendChild(makeCell(v.id));
      tr.appendChild(makeCell(v.cveId));
      tr.appendChild(makeCell(v.productId));
      tr.appendChild(makeCell(v.severity.toUpperCase() + ' (' + v.cvssScore + ')'));
      var kevTd = document.createElement('td');
      if (v.cisaKev) {
        var lbl = v.enisaNotifiedAt ? 'KEV · ENISA Filed' : ('KEV · ' + (v.craHoursRemaining !== null ? v.craHoursRemaining + 'h left' : 'Resolved'));
        kevTd.appendChild(makeBadge(lbl, v.craSlaBreached ? 'danger' : 'warn'));
      } else {
        kevTd.textContent = 'Standard';
      }
      tr.appendChild(kevTd);
      var stTd = document.createElement('td');
      stTd.appendChild(makeBadge(v.effectiveStatus, (v.effectiveStatus === 'not_affected' || v.effectiveStatus === 'fixed') ? 'ok' : 'danger'));
      tr.appendChild(stTd);

      var actTd = document.createElement('td');
      if (v.cisaKev && !v.enisaNotifiedAt) {
        var btnEnisa = document.createElement('button');
        btnEnisa.className = 'btn btn-secondary btn-sm';
        btnEnisa.textContent = 'Record ENISA 24h';
        btnEnisa.addEventListener('click', async function () {
          try {
            await api('POST', '/api/vulnerabilities/' + encodeURIComponent(v.id) + '/enisa-notify', {
              enisaReferenceId: 'ENISA-CRA-' + Date.now()
            });
            showToast('EU CRA ENISA early warning logged for ' + v.cveId);
            refreshAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        actTd.appendChild(btnEnisa);
      } else {
        actTd.textContent = v.enisaReferenceId || '—';
      }
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    });
  }

  function renderVex(list) {
    var tbody = $('vex-table-body');
    tbody.textContent = '';
    list.forEach(function (v) {
      var tr = document.createElement('tr');
      tr.appendChild(makeCell(v.id));
      tr.appendChild(makeCell(v.cveId));
      tr.appendChild(makeCell(v.status));
      var sealTd = document.createElement('td');
      sealTd.appendChild(makeBadge(v.sealed ? 'SBVX1 Sealed' : 'Draft', v.sealed ? 'ok' : 'warn'));
      tr.appendChild(sealTd);
      var actTd = document.createElement('td');
      if (!v.sealed) {
        var btn = document.createElement('button');
        btn.className = 'btn btn-sm';
        btn.textContent = 'Seal SBVX1';
        btn.addEventListener('click', async function () {
          try {
            await api('POST', '/api/vex/' + encodeURIComponent(v.id) + '/seal', {});
            showToast('VEX ' + v.id + ' sealed with Ed25519 SBVX1');
            refreshAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        actTd.appendChild(btn);
      } else {
        actTd.textContent = v.certificateFingerprint ? v.certificateFingerprint.slice(0, 12) : '—';
      }
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    });
  }

  function renderEvidence(items) {
    var tbody = $('evidence-table-body');
    tbody.textContent = '';
    items.forEach(function (e) {
      var tr = document.createElement('tr');
      tr.appendChild(makeCell(e.id));
      tr.appendChild(makeCell(e.title));
      tr.appendChild(makeCell(e.category));
      tr.appendChild(makeCell(e.kid));
      tr.appendChild(makeCell(e.sizeBytes + ' B'));
      var actTd = document.createElement('td');
      var btn = document.createElement('button');
      btn.className = 'btn btn-secondary btn-sm';
      btn.textContent = 'Decrypt';
      btn.addEventListener('click', async function () {
        try {
          var dec = await api('GET', '/api/evidence/' + encodeURIComponent(e.id) + '/decrypt');
          var box = $('evidence-decrypt-output');
          box.classList.remove('hidden');
          box.textContent = dec.plaintext;
        } catch (err) {
          showToast(err.message, true);
        }
      });
      actTd.appendChild(btn);
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    });
  }

  function renderPortals(grants, orgSlug) {
    $('widget-snippet-box').textContent =
      '<script src="' + window.location.origin + '/widget/' + orgSlug + '.js" defer></script>';
    var tbody = $('portals-table-body');
    tbody.textContent = '';
    grants.forEach(function (g) {
      var tr = document.createElement('tr');
      tr.appendChild(makeCell(g.id));
      tr.appendChild(makeCell(g.buyerOrg));
      tr.appendChild(makeCell((g.productIds || []).join(', ')));
      var stTd = document.createElement('td');
      stTd.appendChild(makeBadge(g.revoked ? 'REVOKED' : 'ACTIVE', g.revoked ? 'danger' : 'ok'));
      tr.appendChild(stTd);
      tr.appendChild(makeCell(g.expiresAt ? g.expiresAt.slice(0, 10) : '—'));
      var actTd = document.createElement('td');
      if (!g.revoked) {
        var btn = document.createElement('button');
        btn.className = 'btn btn-danger btn-sm';
        btn.textContent = 'Revoke';
        btn.addEventListener('click', async function () {
          try {
            await api('POST', '/api/portal-grants/' + encodeURIComponent(g.id) + '/revoke', {});
            showToast('Revoked grant ' + g.id);
            refreshAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        actTd.appendChild(btn);
      } else {
        actTd.textContent = 'Revoked';
      }
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    });
  }

  function renderWebhooks(webhooks) {
    var tbody = $('webhooks-table-body');
    tbody.textContent = '';
    webhooks.forEach(function (w) {
      var tr = document.createElement('tr');
      tr.appendChild(makeCell(w.id));
      tr.appendChild(makeCell(w.name));
      tr.appendChild(makeCell(w.url));
      tr.appendChild(makeCell(w.lastStatus || 'READY'));
      var actTd = document.createElement('td');
      var btn = document.createElement('button');
      btn.className = 'btn btn-secondary btn-sm';
      btn.textContent = 'Rotate Secret';
      btn.addEventListener('click', async function () {
        try {
          var rot = await api('POST', '/api/webhooks/' + encodeURIComponent(w.id) + '/rotate-secret', {});
          showToast('Secret rotated; 24h dual-signature grace active until ' + rot.secondaryGraceUntil);
          refreshAll();
        } catch (err) {
          showToast(err.message, true);
        }
      });
      actTd.appendChild(btn);
      tr.appendChild(actTd);
      tbody.appendChild(tr);
    });
  }

  function renderAudit(entries) {
    var tbody = $('audit-table-body');
    tbody.textContent = '';
    entries.forEach(function (a) {
      var tr = document.createElement('tr');
      tr.appendChild(makeCell(a.seq));
      tr.appendChild(makeCell(a.ts.replace('T', ' ').slice(0, 19)));
      tr.appendChild(makeCell(a.action));
      tr.appendChild(makeCell(a.actor));
      tr.appendChild(makeCell(a.targetType + ':' + a.targetId));
      tr.appendChild(makeCell(String(a.hash || '').slice(0, 14)));
      tbody.appendChild(tr);
    });
  }

  async function downloadAuthEndpoint(url, filename) {
    try {
      var res = await fetch(url, { headers: { 'X-API-Key': apiKey } });
      if (!res.ok) throw new Error('Export failed (' + res.status + ')');
      var blob = await res.blob();
      var objUrl = URL.createObjectURL(blob);
      var a = document.createElement('a');
      a.href = objUrl;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(objUrl);
      showToast('Downloaded ' + filename);
    } catch (err) {
      showToast(err.message, true);
    }
  }

  // Navigation switching
  document.querySelectorAll('.nav-btn').forEach(function (btn) {
    btn.addEventListener('click', function () {
      document.querySelectorAll('.nav-btn').forEach(function (b) { b.classList.remove('active'); });
      document.querySelectorAll('.view-panel').forEach(function (v) { v.classList.remove('active'); });
      btn.classList.add('active');
      var viewId = btn.getAttribute('data-view');
      var panel = $('view-' + viewId);
      if (panel) panel.classList.add('active');
      $('page-title').textContent = btn.textContent;
    });
  });

  // Event bindings
  $('btn-connect').addEventListener('click', function () {
    apiKey = $('api-key-input').value.trim();
    connectSse();
    refreshAll();
  });

  $('btn-load-demo').addEventListener('click', async function () {
    try {
      var res = await fetch('/api/bootstrap/demo-info');
      var data = await res.json();
      if (data.bootstrapKeys && data.bootstrapKeys.admin) {
        apiKey = data.bootstrapKeys.admin;
        $('api-key-input').value = apiKey;
        connectSse();
        await refreshAll();
        showToast('Connected with Admin Demo Key');
      }
    } catch {
      showToast('Demo key unavailable', true);
    }
  });

  $('btn-refresh').addEventListener('click', refreshAll);

  $('btn-certify-posture').addEventListener('click', async function () {
    try {
      var data = await api('POST', '/api/compliance/certify', {});
      var box = $('posture-cert-box');
      box.classList.remove('hidden');
      box.textContent = JSON.stringify(data.certificate, null, 2);
      showToast('Ed25519 SBCP1 posture certificate issued');
    } catch (err) {
      showToast(err.message, true);
    }
  });

  $('btn-ingest-sbom').addEventListener('click', async function () {
    try {
      var doc = JSON.parse($('ingest-document').value);
      var res = await api('POST', '/api/sboms/ingest', {
        productId: $('ingest-product-id').value,
        releaseVersion: $('ingest-version').value.trim() || '1.0.0',
        gitCommitSha: $('ingest-commit').value.trim(),
        document: doc
      });
      showToast('Ingested ' + res.sbom.id + ' (NTIA ' + res.sbom.ntia.score + '/100, Gate ' + res.gate.status + ')');
      refreshAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  $('btn-run-diff').addEventListener('click', async function () {
    try {
      var fromId = $('diff-from-id').value;
      var toId = $('diff-to-id').value;
      var diff = await api('GET', '/api/sboms/diff?from=' + encodeURIComponent(fromId) + '&to=' + encodeURIComponent(toId));
      $('diff-result-box').textContent = JSON.stringify(diff, null, 2);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  $('btn-save-policy').addEventListener('click', async function () {
    try {
      await api('PUT', '/api/license-policy', {
        blockUnknownLicenses: $('policy-block-unknown').value === 'true',
        explicitDenyLicenses: $('policy-explicit-deny').value.split(',').map(function (s) { return s.trim(); }).filter(Boolean),
        explicitAllowLicenses: $('policy-explicit-allow').value.split(',').map(function (s) { return s.trim(); }).filter(Boolean)
      });
      showToast('License policy updated');
      refreshAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  $('btn-request-waiver').addEventListener('click', async function () {
    try {
      await api('POST', '/api/license-waivers', {
        productId: $('waiver-product-id').value,
        componentName: $('waiver-component').value.trim(),
        licenseId: $('waiver-license').value.trim(),
        expiresInDays: Number($('waiver-days').value) || 90,
        justification: $('waiver-justification').value.trim()
      });
      showToast('Waiver request submitted for Legal approval');
      refreshAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  $('btn-create-vex').addEventListener('click', async function () {
    try {
      await api('POST', '/api/vex', {
        productId: $('vex-product-id').value,
        cveId: $('vex-cve').value.trim(),
        affectedPurl: $('vex-purl').value.trim(),
        status: $('vex-status').value,
        justification: $('vex-justification').value,
        impactStatement: $('vex-impact').value.trim()
      });
      showToast('VEX statement created (awaiting independent SBVX1 seal)');
      refreshAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  $('btn-export-openvex').addEventListener('click', function () {
    downloadAuthEndpoint('/api/vex/openvex.json', 'sbomforge.openvex.json');
  });

  $('btn-store-evidence').addEventListener('click', async function () {
    try {
      var res = await api('POST', '/api/evidence', {
        title: $('ev-title').value.trim(),
        category: $('ev-category').value.trim(),
        content: $('ev-content').value
      });
      showToast('Encrypted & stored ' + res.evidence.id);
      refreshAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  $('btn-rotate-vault').addEventListener('click', async function () {
    try {
      var res = await api('POST', '/api/crypto/rotate-vault-key', {});
      showToast('Vault KEK rotated to ' + res.activeVaultKid + ' (' + res.rewrappedCount + ' blobs re-wrapped)');
      refreshAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  $('btn-rotate-signing').addEventListener('click', async function () {
    try {
      var res = await api('POST', '/api/crypto/rotate-signing-key', {});
      showToast('Ed25519 signing key rotated to ' + res.activeSigningKid);
      refreshAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  $('btn-verify-cert').addEventListener('click', async function () {
    try {
      var res = await api('POST', '/api/crypto/verify-certificate', {
        certificate: $('verify-cert-input').value.trim()
      });
      var box = $('verify-cert-output');
      box.classList.remove('hidden');
      box.textContent = JSON.stringify(res, null, 2);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  $('btn-create-portal').addEventListener('click', async function () {
    try {
      var res = await api('POST', '/api/portal-grants', {
        buyerOrg: $('portal-buyer-org').value.trim(),
        buyerEmail: $('portal-buyer-email').value.trim(),
        pin: $('portal-pin').value.trim(),
        productIds: [$('portal-product-id').value]
      });
      var box = $('portal-created-box');
      box.classList.remove('hidden');
      box.textContent = 'Portal URL: ' + window.location.origin + res.portalUrl + '\nToken: ' + res.token;
      showToast('Created SBBP1 portal grant for ' + res.grant.buyerOrg);
      refreshAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  $('btn-run-sweep').addEventListener('click', async function () {
    try {
      var res = await api('POST', '/api/compliance/sweep', { force: false });
      var box = $('ops-output-box');
      box.classList.remove('hidden');
      box.textContent = JSON.stringify(res, null, 2);
      showToast('Governance sweep completed (' + res.alertsFired + ' alerts fired)');
      refreshAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  $('btn-verify-audit').addEventListener('click', async function () {
    try {
      var res = await api('GET', '/api/audit/verify');
      var box = $('ops-output-box');
      box.classList.remove('hidden');
      box.textContent = JSON.stringify(res, null, 2);
      showToast(res.valid ? 'Audit chain verified (' + res.checked + ' entries)' : 'Audit chain BROKEN!', !res.valid);
    } catch (err) {
      showToast(err.message, true);
    }
  });

  $('btn-dl-components-csv').addEventListener('click', function () {
    downloadAuthEndpoint('/api/exports/components.csv', 'sbomforge-components.csv');
  });
  $('btn-dl-vex-csv').addEventListener('click', function () {
    downloadAuthEndpoint('/api/exports/vex.csv', 'sbomforge-vex-ledger.csv');
  });
  $('btn-dl-dossier').addEventListener('click', function () {
    downloadAuthEndpoint('/api/exports/dossier.html', 'sbomforge-eu-cra-dossier.html');
  });
  $('btn-dl-forensic').addEventListener('click', function () {
    downloadAuthEndpoint('/api/exports/forensic.json', 'sbomforge-forensic-bundle.json');
  });

  $('btn-create-webhook').addEventListener('click', async function () {
    try {
      var res = await api('POST', '/api/webhooks', {
        name: $('wh-name').value.trim(),
        url: $('wh-url').value.trim()
      });
      showToast('Webhook registered: ' + res.webhook.id);
      refreshAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  // Auto-load demo key on local sandbox startup
  $('btn-load-demo').click();
})();
