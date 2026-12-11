'use strict';

(function initIpForgeStudio() {
  let apiKey = '';
  let globalFreeze = false;

  const $ = (id) => document.getElementById(id);

  function setStatus(msg) {
    const el = $('statusBanner');
    if (el) el.textContent = msg;
  }

  function clearNode(node) {
    while (node && node.firstChild) node.removeChild(node.firstChild);
  }

  function appendCell(tr, text, className) {
    const td = document.createElement('td');
    if (className) td.className = className;
    td.textContent = text === null || text === undefined ? '' : String(text);
    tr.appendChild(td);
    return td;
  }

  function appendBadgeCell(tr, text, tone) {
    const td = document.createElement('td');
    const span = document.createElement('span');
    span.className = `badge ${tone || ''}`.trim();
    span.textContent = String(text);
    td.appendChild(span);
    tr.appendChild(td);
    return td;
  }

  async function apiRequest(method, url, body) {
    const headers = {};
    if (apiKey) headers['X-API-Key'] = apiKey;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(url, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined
    });
    const ct = res.headers.get('content-type') || '';
    const data = ct.includes('application/json') ? await res.json() : await res.text();
    if (!res.ok) {
      const msg = (data && data.error) || `HTTP ${res.status}`;
      throw new Error(msg);
    }
    return data;
  }

  async function downloadFile(url, filename) {
    const res = await fetch(url, { headers: { 'X-API-Key': apiKey } });
    if (!res.ok) throw new Error(`Export failed: HTTP ${res.status}`);
    const blob = await res.blob();
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  }

  async function refreshAll() {
    if (!apiKey) return;
    try {
      const [overview, ctrs, invs, crms, ais, oss, assets, alerts, packs, waivers, vault, hooks, audit] = await Promise.all([
        apiRequest('GET', '/api/overview'),
        apiRequest('GET', '/api/contributors'),
        apiRequest('GET', '/api/prior-inventions'),
        apiRequest('GET', '/api/clean-rooms'),
        apiRequest('GET', '/api/ai-provenance'),
        apiRequest('GET', '/api/oss-findings'),
        apiRequest('GET', '/api/ip-assets'),
        apiRequest('GET', '/api/radar/alerts'),
        apiRequest('GET', '/api/diligence-packs'),
        apiRequest('GET', '/api/waivers'),
        apiRequest('GET', '/api/vault/documents'),
        apiRequest('GET', '/api/webhooks'),
        apiRequest('GET', '/api/audit')
      ]);

      globalFreeze = Boolean(overview.workspace.globalFreeze);
      $('workspaceSubtitle').textContent = `${overview.workspace.legalEntityName} (${overview.workspace.corporateForm}) — Incorporated ${overview.workspace.incorporationDate}`;
      $('kpiGate').textContent = overview.gate.decision;
      $('kpiCommitCov').textContent = `${(overview.coverage.commitCoverageBps / 100).toFixed(2)}%`;
      $('kpiCtrCov').textContent = `${overview.coverage.coveredContributors}/${overview.coverage.totalContributors}`;
      $('kpiBlockers').textContent = String(overview.gate.blockerCount);
      $('kpiAudit').textContent = overview.auditIntegrity.valid ? 'VERIFIED' : 'BROKEN';
      $('gateDetailBox').textContent = JSON.stringify(overview.gate, null, 2);

      // Repo Matrix
      const repoBody = $('repoMatrixBody');
      clearNode(repoBody);
      for (const r of overview.coverage.byRepo || []) {
        const tr = document.createElement('tr');
        appendCell(tr, r.name);
        appendCell(tr, r.tier);
        appendCell(tr, `${r.coveredContributorCount}/${r.contributorCount}`);
        appendCell(tr, `${(r.commitCoverageBps / 100).toFixed(2)}%`);
        appendBadgeCell(tr, r.criticalCount, r.criticalCount > 0 ? 'badge-danger' : 'badge-ok');
        repoBody.appendChild(tr);
      }

      // Contributors
      const ctrBody = $('contributorsBody');
      clearNode(ctrBody);
      for (const c of ctrs.coverage.evaluations || []) {
        const tr = document.createElement('tr');
        appendCell(tr, c.contributorId, 'mono');
        appendCell(tr, c.fullName);
        appendCell(tr, c.contributorType);
        appendCell(tr, c.jurisdictionState);
        appendCell(tr, c.commitCount);
        appendBadgeCell(tr, c.status, c.chainOfTitleClear ? 'badge-ok' : 'badge-danger');
        appendCell(tr, c.gaps.map((g) => g.code).join(', ') || 'None');
        ctrBody.appendChild(tr);
      }

      // Prior Inventions
      const invBody = $('inventionsBody');
      clearNode(invBody);
      for (const p of invs.priorInventions || []) {
        const tr = document.createElement('tr');
        appendCell(tr, p.id, 'mono');
        appendCell(tr, p.contributorName);
        appendCell(tr, p.title);
        appendCell(tr, `${p.overlapScore}/100`);
        appendBadgeCell(tr, p.riskLevel, p.riskLevel === 'critical' ? 'badge-danger' : p.riskLevel === 'low' ? 'badge-ok' : 'badge-warn');
        appendCell(tr, p.status);
        const td = document.createElement('td');
        const btn = document.createElement('button');
        btn.textContent = 'License to Co.';
        btn.addEventListener('click', async () => {
          try {
            await apiRequest('PATCH', `/api/prior-inventions/${encodeURIComponent(p.id)}/review`, {
              status: 'licensed_to_company',
              counselReviewNotes: 'Perpetual non-exclusive commercial license recorded by legal counsel.'
            });
            setStatus(`Remediated prior invention ${p.id}.`);
            await refreshAll();
          } catch (err) {
            setStatus(`Error: ${err.message}`);
          }
        });
        td.appendChild(btn);
        tr.appendChild(td);
        invBody.appendChild(tr);
      }

      // Clean-Room Sessions
      const crmBody = $('cleanRoomsBody');
      clearNode(crmBody);
      for (const c of crms.cleanRooms || []) {
        const tr = document.createElement('tr');
        appendCell(tr, c.id, 'mono');
        appendCell(tr, c.name);
        appendCell(tr, c.repoName);
        appendBadgeCell(tr, c.status, c.status === 'certified' ? 'badge-ok' : 'badge-warn');
        appendCell(tr, c.certificateId || 'Pending', 'mono');
        crmBody.appendChild(tr);
      }

      // AI Provenance
      const aiBody = $('aiBody');
      clearNode(aiBody);
      for (const a of ais.aiProvenance || []) {
        const tr = document.createElement('tr');
        appendCell(tr, a.repoName);
        appendCell(tr, a.toolName);
        appendCell(tr, a.licenseTier);
        appendCell(tr, `${(a.estimatedAiLocPctBps / 100).toFixed(2)}%`);
        appendCell(tr, a.copyrightabilityStatus);
        appendCell(tr, (a.policyFlags || []).map((f) => f.code).join(', ') || 'None');
        aiBody.appendChild(tr);
      }

      // OSS Findings
      const ossBody = $('ossBody');
      clearNode(ossBody);
      for (const o of oss.ossFindings || []) {
        const tr = document.createElement('tr');
        appendCell(tr, o.repoName);
        appendCell(tr, `${o.packageName}@${o.version}`);
        appendCell(tr, o.spdxLicense);
        appendBadgeCell(tr, o.severity, o.severity === 'critical' ? 'badge-danger' : o.severity === 'low' ? 'badge-ok' : 'badge-warn');
        appendCell(tr, o.status);
        ossBody.appendChild(tr);
      }

      // IP Assets
      const assetsBody = $('assetsBody');
      clearNode(assetsBody);
      for (const a of assets.ipAssets || []) {
        const tr = document.createElement('tr');
        appendCell(tr, a.assetType);
        appendCell(tr, a.title);
        appendCell(tr, a.registeredOwner);
        appendBadgeCell(tr, a.titleMatchesEntity ? 'ALIGNED' : 'MISMATCH', a.titleMatchesEntity ? 'badge-ok' : 'badge-danger');
        appendCell(tr, a.renewalOrConversionDate || 'N/A');
        assetsBody.appendChild(tr);
      }

      // Radar Alerts
      const radarBody = $('radarBody');
      clearNode(radarBody);
      for (const al of (alerts.alerts || []).slice(-25).reverse()) {
        const tr = document.createElement('tr');
        appendBadgeCell(tr, al.severity, al.severity === 'critical' ? 'badge-danger' : 'badge-warn');
        appendCell(tr, al.category);
        appendCell(tr, al.title);
        appendCell(tr, al.message);
        radarBody.appendChild(tr);
      }

      // Packs
      const packsBody = $('packsBody');
      clearNode(packsBody);
      for (const pk of packs.diligencePacks || []) {
        const tr = document.createElement('tr');
        appendCell(tr, pk.id, 'mono');
        appendCell(tr, pk.name);
        appendCell(tr, pk.packType);
        appendBadgeCell(tr, pk.status, pk.status === 'certified' ? 'badge-ok' : 'badge-warn');
        appendCell(tr, pk.certificateId || 'Pending', 'mono');
        packsBody.appendChild(tr);
      }

      // Waivers
      const waiversBody = $('waiversBody');
      clearNode(waiversBody);
      for (const w of waivers.waivers || []) {
        const tr = document.createElement('tr');
        appendCell(tr, w.id, 'mono');
        appendCell(tr, w.blockerCode);
        appendCell(tr, w.requestedBy);
        appendBadgeCell(tr, w.status, w.status === 'approved' ? 'badge-ok' : 'badge-warn');
        appendCell(tr, w.approvedBy || 'Pending');
        waiversBody.appendChild(tr);
      }

      // Vault
      const vaultBody = $('vaultBody');
      clearNode(vaultBody);
      for (const v of vault.documents || []) {
        const tr = document.createElement('tr');
        appendCell(tr, v.id, 'mono');
        appendCell(tr, v.title);
        appendCell(tr, v.docType);
        appendCell(tr, v.kekId);
        appendBadgeCell(tr, v.legalHold ? 'HOLD' : 'OPEN', v.legalHold ? 'badge-warn' : 'badge-ok');
        appendCell(tr, v.shredded ? 'SHREDDED' : 'ENCRYPTED');
        vaultBody.appendChild(tr);
      }

      // Webhooks
      const whBody = $('webhooksBody');
      clearNode(whBody);
      for (const w of hooks.webhooks || []) {
        const tr = document.createElement('tr');
        appendCell(tr, w.id, 'mono');
        appendCell(tr, w.name);
        appendCell(tr, w.url);
        appendCell(tr, (w.events || []).join(', '));
        whBody.appendChild(tr);
      }

      // Audit
      const auditBody = $('auditBody');
      clearNode(auditBody);
      for (const e of (audit.entries || []).slice(-30).reverse()) {
        const tr = document.createElement('tr');
        appendCell(tr, e.seq);
        appendCell(tr, e.action);
        appendCell(tr, e.actorEmail);
        appendCell(tr, `${e.resourceType}:${e.resourceId}`);
        appendCell(tr, e.entryHash.slice(0, 16), 'mono');
        auditBody.appendChild(tr);
      }

      setStatus(`Connected. Commit Chain-of-Title: ${(overview.coverage.commitCoverageBps / 100).toFixed(2)}% | Gate: ${overview.gate.decision}`);
    } catch (err) {
      setStatus(`Error: ${err.message}`);
    }
  }

  // Navigation tabs
  document.querySelectorAll('.nav-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
      document.querySelectorAll('.view-panel').forEach((p) => p.classList.remove('active'));
      btn.classList.add('active');
      const panel = $(`view-${btn.dataset.view}`);
      if (panel) panel.classList.add('active');
    });
  });

  $('connectBtn').addEventListener('click', () => {
    apiKey = $('apiKeyInput').value.trim();
    refreshAll();
  });

  $('demoBootstrapBtn').addEventListener('click', async () => {
    try {
      const data = await fetch('/api/demo-bootstrap').then((r) => r.json());
      if (data.demoAdminKey) {
        apiKey = data.demoAdminKey;
        $('apiKeyInput').value = apiKey;
        await refreshAll();
      }
    } catch (err) {
      setStatus(`Bootstrap error: ${err.message}`);
    }
  });

  $('refreshAllBtn').addEventListener('click', refreshAll);

  $('evalGateBtn').addEventListener('click', async () => {
    try {
      const res = await fetch('/api/gate/evaluate', {
        method: 'POST',
        headers: { 'X-API-Key': apiKey, 'Content-Type': 'application/json' },
        body: JSON.stringify({})
      });
      const data = await res.json();
      $('gateDetailBox').textContent = JSON.stringify(data, null, 2);
      setStatus(`Gate evaluated: ${data.decision} (${data.blockerCount} blockers).`);
    } catch (err) {
      setStatus(`Gate error: ${err.message}`);
    }
  });

  $('toggleFreezeBtn').addEventListener('click', async () => {
    try {
      await apiRequest('POST', '/api/workspace/freeze', {
        enabled: !globalFreeze,
        reason: !globalFreeze ? 'Manual Legal Hold via Command Studio' : ''
      });
      await refreshAll();
    } catch (err) {
      setStatus(`Freeze error: ${err.message}`);
    }
  });

  $('rotateJwkBtn').addEventListener('click', async () => {
    try {
      const rot = await apiRequest('POST', '/api/crypto/rotate-signing-key', {});
      setStatus(`Rotated Ed25519 signing key -> activeKid: ${rot.activeKid}`);
      await refreshAll();
    } catch (err) {
      setStatus(`Rotate error: ${err.message}`);
    }
  });

  $('createRepoBtn').addEventListener('click', async () => {
    try {
      await apiRequest('POST', '/api/repositories', {
        name: $('repoName').value.trim(),
        tier: $('repoTier').value,
        techDomains: $('repoDomains').value.split(',').map((s) => s.trim()).filter(Boolean),
        keywords: $('repoKeywords').value.split(',').map((s) => s.trim()).filter(Boolean)
      });
      setStatus('Repository registered.');
      await refreshAll();
    } catch (err) {
      setStatus(`Repo error: ${err.message}`);
    }
  });

  $('createCtrBtn').addEventListener('click', async () => {
    try {
      await apiRequest('POST', '/api/contributors', {
        fullName: $('ctrName').value.trim(),
        email: $('ctrEmail').value.trim(),
        contributorType: $('ctrType').value,
        jurisdictionState: $('ctrState').value.trim() || 'DE',
        commitCount: Number($('ctrCommits').value || 0),
        firstCommitDate: $('ctrFirstCommit').value.trim(),
        repoIds: [$('ctrRepoId').value.trim()].filter(Boolean)
      });
      setStatus('Contributor registered.');
      await refreshAll();
    } catch (err) {
      setStatus(`Contributor error: ${err.message}`);
    }
  });

  $('lintAsgnBtn').addEventListener('click', async () => {
    try {
      const res = await apiRequest('POST', '/api/assignments/lint', {
        agreementType: $('asgnType').value,
        assignmentText: $('asgnText').value
      });
      $('lintOutput').textContent = JSON.stringify(res, null, 2);
    } catch (err) {
      setStatus(`Lint error: ${err.message}`);
    }
  });

  $('recordAsgnBtn').addEventListener('click', async () => {
    try {
      await apiRequest('POST', '/api/assignments', {
        contributorId: $('asgnCtrId').value.trim(),
        agreementType: $('asgnType').value,
        effectiveDate: $('asgnDate').value.trim(),
        assignmentText: $('asgnText').value
      });
      setStatus('Assignment recorded & IPAS1 certificate sealed.');
      await refreshAll();
    } catch (err) {
      setStatus(`Assignment error: ${err.message}`);
    }
  });

  $('disclosePinvBtn').addEventListener('click', async () => {
    try {
      await apiRequest('POST', '/api/prior-inventions', {
        contributorId: $('pinvCtrId').value.trim(),
        title: $('pinvTitle').value.trim(),
        description: $('pinvDesc').value.trim(),
        techDomains: $('pinvDomains').value.split(',').map((s) => s.trim()).filter(Boolean),
        keywords: $('pinvKeywords').value.split(',').map((s) => s.trim()).filter(Boolean)
      });
      setStatus('Prior invention disclosed & scored.');
      await refreshAll();
    } catch (err) {
      setStatus(`Prior invention error: ${err.message}`);
    }
  });

  $('createCrmBtn').addEventListener('click', async () => {
    try {
      await apiRequest('POST', '/api/clean-rooms', {
        name: $('crmName').value.trim(),
        repoId: $('crmRepoId').value.trim(),
        specificationTeam: $('crmSpecTeam').value.split(',').map((s) => s.trim()).filter(Boolean),
        implementationTeam: $('crmImplTeam').value.split(',').map((s) => s.trim()).filter(Boolean)
      });
      setStatus('Clean-room session created.');
      await refreshAll();
    } catch (err) {
      setStatus(`Clean-room error: ${err.message}`);
    }
  });

  $('recordAiBtn').addEventListener('click', async () => {
    try {
      await apiRequest('POST', '/api/ai-provenance', {
        repoId: $('aiRepoId').value.trim(),
        toolName: $('aiToolName').value.trim(),
        licenseTier: $('aiTier').value,
        trainingOptOut: $('aiTier').value !== 'individual_unindemnified',
        estimatedAiLocPctBps: Number($('aiLocBps').value || 0),
        humanSubstantialModificationVerified: true
      });
      setStatus('AI provenance recorded.');
      await refreshAll();
    } catch (err) {
      setStatus(`AI provenance error: ${err.message}`);
    }
  });

  $('recordOssBtn').addEventListener('click', async () => {
    try {
      await apiRequest('POST', '/api/oss-findings', {
        repoId: $('ossRepoId').value.trim(),
        packageName: $('ossPkg').value.trim(),
        spdxLicense: $('ossLicense').value.trim()
      });
      setStatus('OSS finding recorded.');
      await refreshAll();
    } catch (err) {
      setStatus(`OSS error: ${err.message}`);
    }
  });

  $('createAssetBtn').addEventListener('click', async () => {
    try {
      await apiRequest('POST', '/api/ip-assets', {
        assetType: $('assetType').value,
        title: $('assetTitle').value.trim(),
        registeredOwner: $('assetOwner').value.trim(),
        renewalOrConversionDate: $('assetDeadline').value.trim()
      });
      setStatus('IP asset registered.');
      await refreshAll();
    } catch (err) {
      setStatus(`Asset error: ${err.message}`);
    }
  });

  $('runRadarBtn').addEventListener('click', async () => {
    try {
      const res = await apiRequest('POST', '/api/radar/sweep', { force: true });
      setStatus(`Radar sweep complete: ${res.totalFindings} findings, IPPS1 cert ${res.postureCertificate.certId}`);
      await refreshAll();
    } catch (err) {
      setStatus(`Radar error: ${err.message}`);
    }
  });

  $('requestWaiverBtn').addEventListener('click', async () => {
    try {
      await apiRequest('POST', '/api/waivers', {
        blockerCode: $('waivBlocker').value.trim(),
        rationale: $('waivRationale').value.trim()
      });
      setStatus('Waiver requested (awaiting independent SoD approval).');
      await refreshAll();
    } catch (err) {
      setStatus(`Waiver error: ${err.message}`);
    }
  });

  $('storeVaultBtn').addEventListener('click', async () => {
    try {
      await apiRequest('POST', '/api/vault/documents', {
        title: $('vaultTitle').value.trim(),
        docType: $('vaultType').value,
        content: $('vaultContent').value
      });
      setStatus('Document encrypted (AES-256-GCM AAD) and stored.');
      await refreshAll();
    } catch (err) {
      setStatus(`Vault error: ${err.message}`);
    }
  });

  $('rotateKekBtn').addEventListener('click', async () => {
    try {
      const rot = await apiRequest('POST', '/api/vault/rotate-kek', {});
      setStatus(`Vault KEK rotated to ${rot.activeKekId} (${rot.reEncryptedCount} docs re-encrypted).`);
      await refreshAll();
    } catch (err) {
      setStatus(`KEK rotate error: ${err.message}`);
    }
  });

  $('addWhBtn').addEventListener('click', async () => {
    try {
      await apiRequest('POST', '/api/webhooks', {
        name: $('whName').value.trim(),
        url: $('whUrl').value.trim(),
        events: ['*']
      });
      setStatus('Webhook registered.');
      await refreshAll();
    } catch (err) {
      setStatus(`Webhook error: ${err.message}`);
    }
  });

  $('dlContributorsCsvBtn').addEventListener('click', () => downloadFile('/api/exports/contributors.csv', 'ipforge-contributors-piia.csv').catch((e) => setStatus(e.message)));
  $('dlInventionsCsvBtn').addEventListener('click', () => downloadFile('/api/exports/prior-inventions.csv', 'ipforge-prior-inventions.csv').catch((e) => setStatus(e.message)));
  $('dlAssetsCsvBtn').addEventListener('click', () => downloadFile('/api/exports/assets.csv', 'ipforge-ip-assets.csv').catch((e) => setStatus(e.message)));
  $('dlAuditCsvBtn').addEventListener('click', () => downloadFile('/api/exports/audit.csv', 'ipforge-audit-chain.csv').catch((e) => setStatus(e.message)));
  $('openDossierBtn').addEventListener('click', async () => {
    try {
      const html = await apiRequest('GET', '/api/exports/diligence-dossier.html');
      const blob = new Blob([html], { type: 'text/html' });
      window.open(URL.createObjectURL(blob), '_blank', 'noopener');
    } catch (err) {
      setStatus(`Dossier error: ${err.message}`);
    }
  });
})();
