'use strict';

(function () {
  const state = {
    apiKey: localStorage.getItem('keyforge_api_key') || '',
    overview: null,
    identities: [],
    owners: [],
    rotations: [],
    waivers: [],
    findings: [],
    certificates: [],
    vaultDocuments: [],
    portals: [],
    webhooks: [],
    auditEntries: [],
    sseSource: null,
  };

  function el(tag, attrs, text) {
    const node = document.createElement(tag);
    if (attrs) {
      Object.keys(attrs).forEach((k) => {
        if (k === 'className') node.className = attrs[k];
        else node.setAttribute(k, attrs[k]);
      });
    }
    if (text !== undefined && text !== null) {
      node.textContent = String(text);
    }
    return node;
  }

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function showToast(msg, isError) {
    const banner = document.getElementById('toastBanner');
    banner.textContent = msg;
    banner.className = isError ? 'status-banner error' : 'status-banner';
  }

  async function apiRequest(path, opts) {
    const headers = Object.assign({ 'Content-Type': 'application/json' }, (opts && opts.headers) || {});
    if (state.apiKey) {
      headers.Authorization = 'Bearer ' + state.apiKey;
    }
    const resp = await fetch(path, Object.assign({}, opts || {}, { headers }));
    const contentType = resp.headers.get('content-type') || '';
    const data = contentType.includes('application/json') ? await resp.json() : await resp.text();
    if (!resp.ok) {
      const msg = (data && data.error && data.error.message) || ('HTTP ' + resp.status);
      throw new Error(msg);
    }
    return data;
  }

  function badge(text, variant) {
    return el('span', { className: 'badge badge-' + String(variant || text).toLowerCase() }, text);
  }

  function renderOverview() {
    const ov = state.overview;
    if (!ov) return;
    document.getElementById('workspaceHeading').textContent = ov.workspace.name;
    document.getElementById('actorBadge').textContent = ov.actor.name + ' (' + ov.actor.role + ')';

    const killBtn = document.getElementById('toggleKillSwitchBtn');
    killBtn.textContent = ov.workspace.globalKillSwitchActive ? 'Release Kill-Switch' : 'Engage Kill-Switch';

    const kpiGrid = document.getElementById('overviewKpis');
    clearNode(kpiGrid);
    const t = ov.posture.totals;
    const cards = [
      ['Posture Score', ov.posture.postureScore + '/100 (' + ov.posture.grade + ')', 'SOC2 / PCI-DSS / ISO 27001'],
      ['Active NHIs', String(t.activeIdentities), t.revokedIdentities + ' revoked / ' + t.rotatingIdentities + ' rotating'],
      ['Orphaned NHIs', String(t.orphanedCount), 'Offboarded or missing owner'],
      ['Overdue Unwaived', String(t.overdueUnwaivedCount), t.overdueWaivedCount + ' waived via KFEX1'],
      ['Open Findings', String(t.openFindings), t.openCriticalFindings + ' critical severity'],
      ['Audit Chain', ov.auditChain.valid ? 'VERIFIED' : 'TAMPERED', ov.auditChain.total + ' SHA-256 entries'],
    ];
    cards.forEach((c) => {
      const card = el('div', { className: 'kpi-card' });
      card.appendChild(el('div', { className: 'kpi-label' }, c[0]));
      card.appendChild(el('div', { className: 'kpi-value' }, c[1]));
      card.appendChild(el('div', { className: 'kpi-sub' }, c[2]));
      kpiGrid.appendChild(card);
    });

    const fwBody = document.getElementById('frameworksBody');
    clearNode(fwBody);
    ov.posture.frameworks.forEach((fw) => {
      const tr = el('tr');
      tr.appendChild(el('td', null, fw.code + ' — ' + fw.name));
      const tdStatus = el('td');
      tdStatus.appendChild(badge(fw.status, fw.status));
      tr.appendChild(tdStatus);
      tr.appendChild(el('td', null, fw.detail));
      fwBody.appendChild(tr);
    });

    const fBody = document.getElementById('findingsBody');
    clearNode(fBody);
    state.findings.filter((f) => f.status === 'open').slice(0, 12).forEach((f) => {
      const tr = el('tr');
      const tdSev = el('td');
      tdSev.appendChild(badge(f.severity, f.severity));
      tr.appendChild(tdSev);
      tr.appendChild(el('td', null, f.title));
      const tdAct = el('td');
      const resBtn = el('button', { className: 'btn btn-sm', type: 'button' }, 'Resolve');
      resBtn.addEventListener('click', async () => {
        try {
          await apiRequest('/api/findings/' + f.id + '/resolve', {
            method: 'POST',
            body: JSON.stringify({ resolutionNotes: 'Resolved via Studio UI' }),
          });
          showToast('Finding resolved.');
          await refreshAll();
        } catch (err) {
          showToast(err.message, true);
        }
      });
      tdAct.appendChild(resBtn);
      tr.appendChild(tdAct);
      fBody.appendChild(tr);
    });

    const slug = ov.workspace.slug || 'nexacloud-nhi';
    document.getElementById('widgetSnippetBox').value =
      '<script src="' + window.location.origin + '/widget/' + slug + '.js" async></script>';
  }

  function renderInventory() {
    const ownerSelect = document.getElementById('nhiOwner');
    clearNode(ownerSelect);
    state.owners.forEach((o) => {
      ownerSelect.appendChild(el('option', { value: o.id }, o.name + ' (' + o.status + ')'));
    });

    const waiverSelect = document.getElementById('waiverNhiId');
    clearNode(waiverSelect);
    state.identities.filter((i) => i.status !== 'revoked').forEach((i) => {
      waiverSelect.appendChild(el('option', { value: i.id }, i.name + ' [' + i.environment + ']'));
    });

    const tbody = document.getElementById('identitiesBody');
    clearNode(tbody);
    state.identities.forEach((nhi) => {
      const tr = el('tr');
      tr.appendChild(el('td', null, nhi.name + ' (' + nhi.provider + ')'));
      tr.appendChild(el('td', null, nhi.environment));
      tr.appendChild(el('td', null, nhi.ownerName + ' [' + nhi.ownerStatus + ']'));
      const tdSt = el('td');
      tdSt.appendChild(badge(nhi.status, nhi.status));
      tr.appendChild(tdSt);
      const tdRisk = el('td');
      tdRisk.appendChild(badge(nhi.riskTier + ' ' + nhi.riskScore, nhi.riskTier));
      tdRisk.appendChild(el('div', { className: 'brand-sub' }, 'Blast: ' + nhi.blastRadiusScore));
      tr.appendChild(tdRisk);
      tr.appendChild(el('td', null, nhi.rotationSlaDays + 'd SLA / ' + nhi.entropyBits + 'b'));

      const tdAct = el('td');
      const wrap = el('div', { className: 'inline-actions' });
      if (nhi.status !== 'revoked') {
        const rotBtn = el('button', { className: 'btn btn-sm', type: 'button' }, 'Rotate');
        rotBtn.addEventListener('click', async () => {
          try {
            await apiRequest('/api/identities/' + nhi.id + '/rotate', {
              method: 'POST',
              body: JSON.stringify({ reason: 'studio_initiated_rotation' }),
            });
            showToast('Dual-stage rotation initiated for ' + nhi.name);
            await refreshAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        wrap.appendChild(rotBtn);

        const killBtn = el('button', { className: 'btn btn-danger btn-sm', type: 'button' }, 'Kill-Switch');
        killBtn.addEventListener('click', async () => {
          try {
            const res = await apiRequest('/api/identities/' + nhi.id + '/revoke', {
              method: 'POST',
              body: JSON.stringify({ reason: 'studio_kill_switch' }),
            });
            showToast('Revoked ' + nhi.name + ' (Cert: ' + res.certificate.certId + ')');
            await refreshAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        wrap.appendChild(killBtn);
      }
      tdAct.appendChild(wrap);
      tr.appendChild(tdAct);
      tbody.appendChild(tr);
    });

    const ownersBody = document.getElementById('ownersBody');
    clearNode(ownersBody);
    state.owners.forEach((o) => {
      const tr = el('tr');
      tr.appendChild(el('td', null, o.name));
      tr.appendChild(el('td', null, o.team));
      const tdSt = el('td');
      tdSt.appendChild(badge(o.status, o.status === 'offboarded' ? 'critical' : 'active'));
      tr.appendChild(tdSt);
      tr.appendChild(el('td', null, String(o.ownedIdentityCount || 0)));
      const tdAct = el('td');
      if (o.status !== 'offboarded') {
        const offBtn = el('button', { className: 'btn btn-danger btn-sm', type: 'button' }, 'Offboard HR Sync');
        offBtn.addEventListener('click', async () => {
          try {
            const res = await apiRequest('/api/owners/' + o.id + '/offboard', {
              method: 'POST',
              body: JSON.stringify({ reason: 'hr_offboarding_sync', autoQuarantine: true }),
            });
            showToast('Offboarded ' + o.name + '; flagged ' + res.affectedIdentities.length + ' NHIs.');
            await refreshAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        tdAct.appendChild(offBtn);
      }
      tr.appendChild(tdAct);
      ownersBody.appendChild(tr);
    });
  }

  function renderRotationsAndWaivers() {
    const rBody = document.getElementById('rotationsBody');
    clearNode(rBody);
    state.rotations.forEach((rot) => {
      const tr = el('tr');
      tr.appendChild(el('td', { className: 'mono' }, rot.id));
      tr.appendChild(el('td', null, rot.identityName));
      const tdSt = el('td');
      tdSt.appendChild(badge(rot.stage, rot.stage));
      tr.appendChild(tdSt);
      tr.appendChild(el('td', null, rot.graceEndsAt ? rot.graceEndsAt.slice(0, 16) : '-'));
      tr.appendChild(el('td', { className: 'mono' }, rot.newPrefixHint + ' (' + rot.newEntropyBits + 'b)'));
      const tdAct = el('td');
      const wrap = el('div', { className: 'inline-actions' });
      if (rot.stage === 'dual_active' || rot.stage === 'pending_cutover') {
        const verBtn = el('button', { className: 'btn btn-sm', type: 'button' }, 'Verify Cutover');
        verBtn.addEventListener('click', async () => {
          try {
            await apiRequest('/api/rotations/' + rot.id + '/verify-cutover', {
              method: 'POST',
              body: JSON.stringify({ zeroOldTrafficConfirmed: true }),
            });
            showToast('Consumer cutover verified.');
            await refreshAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        wrap.appendChild(verBtn);

        const cmpBtn = el('button', { className: 'btn btn-primary btn-sm', type: 'button' }, 'Complete');
        cmpBtn.addEventListener('click', async () => {
          try {
            const res = await apiRequest('/api/rotations/' + rot.id + '/complete', {
              method: 'POST',
              body: JSON.stringify({}),
            });
            showToast('Rotation completed. Minted ' + res.certificate.certId);
            await refreshAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        wrap.appendChild(cmpBtn);
      }
      tdAct.appendChild(wrap);
      tr.appendChild(tdAct);
      rBody.appendChild(tr);
    });

    const wBody = document.getElementById('waiversBody');
    clearNode(wBody);
    state.waivers.forEach((w) => {
      const tr = el('tr');
      tr.appendChild(el('td', { className: 'mono' }, w.id));
      tr.appendChild(el('td', null, w.identityName));
      const tdSt = el('td');
      tdSt.appendChild(badge(w.status, w.status));
      tr.appendChild(tdSt);
      tr.appendChild(el('td', null, w.requestedBy + ' / ' + (w.approvedBy || '-')));
      tr.appendChild(el('td', null, w.expiresAt ? w.expiresAt.slice(0, 10) : '-'));
      const tdAct = el('td');
      if (w.status === 'pending') {
        const appBtn = el('button', { className: 'btn btn-primary btn-sm', type: 'button' }, 'Approve');
        appBtn.addEventListener('click', async () => {
          try {
            const res = await apiRequest('/api/waivers/' + w.id + '/approve', {
              method: 'POST',
              body: JSON.stringify({ notes: 'Approved via Studio Dual-Control' }),
            });
            showToast('Waiver approved. Issued ' + res.certificate.certId);
            await refreshAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        tdAct.appendChild(appBtn);
      }
      tr.appendChild(tdAct);
      wBody.appendChild(tr);
    });
  }

  function renderCertsVaultPortalsGov() {
    const cBody = document.getElementById('certsBody');
    clearNode(cBody);
    state.certificates.slice(0, 25).forEach((c) => {
      const tr = el('tr');
      tr.appendChild(el('td', { className: 'mono' }, c.certId));
      const tdType = el('td');
      tdType.appendChild(badge(c.type, 'active'));
      tr.appendChild(tdType);
      tr.appendChild(el('td', { className: 'mono' }, c.kid));
      tr.appendChild(el('td', null, c.issuedAt));
      tr.appendChild(el('td', { className: 'mono' }, String(c.payloadSha256 || '').slice(0, 24) + '...'));
      cBody.appendChild(tr);
    });

    const vBody = document.getElementById('vaultBody');
    clearNode(vBody);
    state.vaultDocuments.forEach((doc) => {
      const tr = el('tr');
      tr.appendChild(el('td', null, doc.title));
      tr.appendChild(el('td', null, doc.classification));
      tr.appendChild(el('td', null, 'v' + doc.version));
      tr.appendChild(el('td', { className: 'mono' }, doc.keyId));
      const tdAct = el('td');
      const decBtn = el('button', { className: 'btn btn-sm', type: 'button' }, 'Decrypt');
      decBtn.addEventListener('click', async () => {
        try {
          const res = await apiRequest('/api/vault/documents/' + doc.id + '/decrypt', {
            method: 'POST',
            body: JSON.stringify({}),
          });
          const box = document.getElementById('vaultDecryptBox');
          box.className = 'code-block';
          box.textContent = '[DECRYPTED ' + res.document.title + ' v' + res.document.version + ']\n' + res.document.content;
        } catch (err) {
          showToast(err.message, true);
        }
      });
      tdAct.appendChild(decBtn);
      tr.appendChild(tdAct);
      vBody.appendChild(tr);
    });

    const pBody = document.getElementById('portalsBody');
    clearNode(pBody);
    state.portals.forEach((p) => {
      const tr = el('tr');
      tr.appendChild(el('td', null, p.partnerOrg));
      tr.appendChild(el('td', { className: 'mono' }, p.slug));
      tr.appendChild(el('td', null, String((p.identityIds || []).length)));
      const tdLink = el('td');
      tdLink.appendChild(el('a', { href: '/portal?slug=' + encodeURIComponent(p.slug), target: '_blank' }, '/portal?slug=' + p.slug));
      tr.appendChild(tdLink);
      pBody.appendChild(tr);
    });

    const whBody = document.getElementById('webhooksBody');
    clearNode(whBody);
    state.webhooks.forEach((w) => {
      const tr = el('tr');
      tr.appendChild(el('td', null, w.name));
      tr.appendChild(el('td', { className: 'mono' }, w.url));
      tr.appendChild(el('td', null, w.format));
      const tdAct = el('td');
      const rotBtn = el('button', { className: 'btn btn-sm', type: 'button' }, 'Rotate Secret');
      rotBtn.addEventListener('click', async () => {
        try {
          await apiRequest('/api/webhooks/' + w.id + '/rotate-secret', {
            method: 'POST',
            body: JSON.stringify({ graceHours: 24 }),
          });
          showToast('Webhook dual-secret rotated with 24h grace.');
          await refreshAll();
        } catch (err) {
          showToast(err.message, true);
        }
      });
      tdAct.appendChild(rotBtn);
      tr.appendChild(tdAct);
      whBody.appendChild(tr);
    });

    const aBody = document.getElementById('auditBody');
    clearNode(aBody);
    state.auditEntries.slice(0, 30).forEach((e) => {
      const tr = el('tr');
      tr.appendChild(el('td', null, String(e.seq)));
      tr.appendChild(el('td', null, e.timestamp));
      tr.appendChild(el('td', { className: 'mono' }, e.action));
      tr.appendChild(el('td', null, e.actor));
      tr.appendChild(el('td', { className: 'mono' }, String(e.hash || '').slice(0, 18) + '...'));
      aBody.appendChild(tr);
    });
  }

  async function refreshAll() {
    try {
      const [ov, ids, own, rots, wavs, fnds, certs, vault, audit] = await Promise.all([
        apiRequest('/api/overview'),
        apiRequest('/api/identities'),
        apiRequest('/api/owners'),
        apiRequest('/api/rotations'),
        apiRequest('/api/waivers'),
        apiRequest('/api/findings'),
        apiRequest('/api/certificates'),
        apiRequest('/api/vault/documents'),
        apiRequest('/api/audit'),
      ]);
      state.overview = ov;
      state.identities = ids.identities || [];
      state.owners = own.owners || [];
      state.rotations = rots.rotations || [];
      state.waivers = wavs.waivers || [];
      state.findings = fnds.findings || [];
      state.certificates = certs.certificates || [];
      state.vaultDocuments = vault.documents || [];
      state.auditEntries = audit.entries || [];

      try {
        const prt = await apiRequest('/api/portals');
        state.portals = prt.portals || [];
      } catch {
        state.portals = [];
      }
      try {
        const wh = await apiRequest('/api/webhooks');
        state.webhooks = wh.webhooks || [];
      } catch {
        state.webhooks = [];
      }

      renderOverview();
      renderInventory();
      renderRotationsAndWaivers();
      renderCertsVaultPortalsGov();
    } catch (err) {
      showToast('Failed to load workspace: ' + err.message, true);
    }
  }

  function wireEvents() {
    const keyInput = document.getElementById('apiKeyInput');
    keyInput.value = state.apiKey;

    document.getElementById('connectBtn').addEventListener('click', async () => {
      state.apiKey = keyInput.value.trim();
      localStorage.setItem('keyforge_api_key', state.apiKey);
      await refreshAll();
    });

    document.getElementById('refreshAllBtn').addEventListener('click', refreshAll);

    document.getElementById('studioNav').addEventListener('click', (e) => {
      const btn = e.target.closest('.nav-btn');
      if (!btn) return;
      const view = btn.getAttribute('data-view');
      document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
      btn.classList.add('active');
      document.querySelectorAll('.view-section').forEach((s) => s.classList.remove('active'));
      const target = document.getElementById('view-' + view);
      if (target) target.classList.add('active');
    });

    document.getElementById('runSweepBtn').addEventListener('click', async () => {
      try {
        const sweep = await apiRequest('/api/radar/tick', { method: 'POST', body: JSON.stringify({ cooldownHours: 0 }) });
        showToast('Radar sweep completed: ' + sweep.alertsEmitted + ' alert(s), ' + sweep.findingsCreated + ' new finding(s).');
        await refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.getElementById('toggleKillSwitchBtn').addEventListener('click', async () => {
      try {
        const currentlyActive = Boolean(state.overview && state.overview.workspace.globalKillSwitchActive);
        await apiRequest('/api/kill-switch', {
          method: 'POST',
          body: JSON.stringify({ active: !currentlyActive, reason: 'Studio manual toggle' }),
        });
        showToast(!currentlyActive ? 'Global Kill-Switch ENGAGED' : 'Global Kill-Switch RELEASED');
        await refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.getElementById('createNhiForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await apiRequest('/api/identities', {
          method: 'POST',
          body: JSON.stringify({
            name: document.getElementById('nhiName').value,
            type: document.getElementById('nhiType').value,
            provider: document.getElementById('nhiProvider').value,
            environment: document.getElementById('nhiEnv').value,
            team: document.getElementById('nhiTeam').value,
            ownerId: document.getElementById('nhiOwner').value,
            scopes: document.getElementById('nhiScopes').value.split(',').map((s) => s.trim()).filter(Boolean),
            dependentServices: document.getElementById('nhiServices').value.split(',').map((s) => s.trim()).filter(Boolean),
            rawSecret: document.getElementById('nhiSecret').value || undefined,
          }),
        });
        document.getElementById('nhiSecret').value = '';
        showToast('NHI registered with zero-knowledge fingerprint.');
        await refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.getElementById('requestWaiverForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await apiRequest('/api/waivers', {
          method: 'POST',
          body: JSON.stringify({
            identityId: document.getElementById('waiverNhiId').value,
            reason: document.getElementById('waiverReason').value,
            compensatingControls: document.getElementById('waiverControls').value,
            durationDays: Number(document.getElementById('waiverDays').value),
          }),
        });
        showToast('SoD waiver requested.');
        await refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.getElementById('scanForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const res = await apiRequest('/api/scanner/scan', {
          method: 'POST',
          body: JSON.stringify({
            source: document.getElementById('scanSource').value,
            content: document.getElementById('scanContent').value,
            createFindings: true,
          }),
        });
        document.getElementById('scanResultBox').textContent = JSON.stringify(res.scan, null, 2);
        showToast('Scan complete: ' + res.scan.detectionCount + ' secret(s) detected.');
        await refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.getElementById('gateForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const res = await apiRequest('/api/gates/evaluate', {
          method: 'POST',
          body: JSON.stringify({
            environment: document.getElementById('gateEnv').value || undefined,
            service: document.getElementById('gateService').value || undefined,
          }),
        });
        document.getElementById('gateResultBox').textContent = JSON.stringify(res.evaluation, null, 2);
        showToast('Gate Decision: ' + res.evaluation.decision);
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.getElementById('issuePostureCertBtn').addEventListener('click', async () => {
      try {
        const res = await apiRequest('/api/certificates/posture', { method: 'POST', body: '{}' });
        showToast('Issued KFPS1 Posture Cert: ' + res.certificate.certId);
        await refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.getElementById('rotateJwksBtn').addEventListener('click', async () => {
      try {
        const res = await apiRequest('/api/signing-keys/rotate', { method: 'POST', body: '{}' });
        showToast('Rotated Ed25519 JWKS active kid: ' + res.activeKid);
        await refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.getElementById('vaultForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await apiRequest('/api/vault/documents', {
          method: 'POST',
          body: JSON.stringify({
            title: document.getElementById('vaultTitle').value,
            classification: document.getElementById('vaultClass').value,
            content: document.getElementById('vaultContent').value,
          }),
        });
        showToast('Encrypted vault document stored.');
        await refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.getElementById('rotateKekBtn').addEventListener('click', async () => {
      try {
        const res = await apiRequest('/api/vault/rotate-key', { method: 'POST', body: '{}' });
        showToast('Vault KEK rotated to ' + res.activeKeyId + ' (' + res.rewrappedVersions + ' versions re-wrapped).');
        await refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.getElementById('webhookForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await apiRequest('/api/webhooks', {
          method: 'POST',
          body: JSON.stringify({
            name: document.getElementById('whName').value,
            url: document.getElementById('whUrl').value,
            format: document.getElementById('whFormat').value,
          }),
        });
        showToast('Webhook registered.');
        await refreshAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.getElementById('exportIdentitiesCsvBtn').addEventListener('click', async () => {
      try {
        const csv = await apiRequest('/api/exports/identities.csv');
        const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        const a = el('a', { href: url, download: 'keyforge-identities.csv' });
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.getElementById('exportReportHtmlBtn').addEventListener('click', async () => {
      try {
        const html = await apiRequest('/api/exports/report.html');
        const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        window.open(url, '_blank');
      } catch (err) {
        showToast(err.message, true);
      }
    });

    document.getElementById('verifyAuditBtn').addEventListener('click', async () => {
      try {
        const res = await apiRequest('/api/audit/verify');
        showToast('Audit Chain: ' + (res.verification.valid ? 'VERIFIED' : 'TAMPERED') + ' (' + res.verification.total + ' entries)');
      } catch (err) {
        showToast(err.message, true);
      }
    });
  }

  wireEvents();
  if (state.apiKey) {
    refreshAll();
  }
})();
