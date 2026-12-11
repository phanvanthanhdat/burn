'use strict';

(function initEscrowForgeApp() {
  let apiKey = '';
  let workspaceFrozen = false;

  const $ = (id) => document.getElementById(id);

  function setStatus(msg) {
    const el = $('statusBanner');
    if (el) el.textContent = String(msg || '');
  }

  async function api(method, path, body = null) {
    const headers = {};
    if (apiKey) headers.Authorization = `Bearer ${apiKey}`;
    if (body !== null) headers['Content-Type'] = 'application/json';
    const res = await fetch(path, {
      method,
      headers,
      body: body !== null ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch (_) {
      data = { raw: text };
    }
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return data;
  }

  function makeCell(text) {
    const td = document.createElement('td');
    td.textContent = String(text ?? '');
    return td;
  }

  function makeBadgeCell(text, tone) {
    const td = document.createElement('td');
    const span = document.createElement('span');
    span.className = `badge badge-${tone}`;
    span.textContent = String(text ?? '');
    td.appendChild(span);
    return td;
  }

  function renderKpis(summary) {
    const grid = $('kpiGrid');
    grid.replaceChildren();
    const items = [
      { label: 'Readiness Score', val: `${summary.readinessScore}/100 (${summary.verdict})` },
      { label: 'Active Agreements', val: String(summary.counts.agreements) },
      { label: 'Enrolled Beneficiaries', val: String(summary.counts.beneficiaries) },
      { label: 'Verified Deposits', val: `${summary.counts.verifiedDeposits}/${summary.counts.deposits}` },
      { label: 'Split-Custody Deposits', val: String(summary.counts.splitCustodyDeposits) },
      { label: 'Open Release Requests', val: String(summary.counts.openReleases) },
      { label: 'Active JWKS Key', val: summary.activeKid },
      { label: 'Vault KEK Version', val: summary.activeVaultKek },
    ];
    for (const item of items) {
      const card = document.createElement('div');
      card.className = 'kpi';
      const lbl = document.createElement('div');
      lbl.className = 'kpi-label';
      lbl.textContent = item.label;
      const val = document.createElement('div');
      val.className = 'kpi-val';
      val.textContent = item.val;
      card.appendChild(lbl);
      card.appendChild(val);
      grid.appendChild(card);
    }
  }

  function renderAlerts(alerts) {
    const tbody = $('alertsTbody');
    tbody.replaceChildren();
    for (const a of alerts || []) {
      const tr = document.createElement('tr');
      const tone = a.severity === 'CRITICAL' ? 'danger' : a.severity === 'HIGH' ? 'warn' : 'ok';
      tr.appendChild(makeBadgeCell(a.severity, tone));
      tr.appendChild(makeCell(a.title));
      tr.appendChild(makeCell(a.createdAt));
      tbody.appendChild(tr);
    }
  }

  function renderAgreements(list) {
    const tbody = $('agreementsTbody');
    tbody.replaceChildren();
    for (const a of list || []) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(a.id));
      tr.appendChild(makeCell(a.name));
      tr.appendChild(makeCell(a.depositorName));
      tr.appendChild(makeCell(a.requiredVerificationLevel));
      tr.appendChild(makeCell(`${a.depositCadenceDays}d`));
      tr.appendChild(makeCell(a.splitCustody ? `${a.splitThreshold}-of-${a.splitTotalShares} Shamir` : 'Vault KEK'));
      tr.appendChild(makeBadgeCell(a.legalHold ? 'LEGAL HOLD' : 'CLEAR', a.legalHold ? 'danger' : 'ok'));
      tbody.appendChild(tr);
    }
  }

  function renderBeneficiaries(list) {
    const tbody = $('beneficiariesTbody');
    tbody.replaceChildren();
    for (const b of list || []) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(b.id));
      tr.appendChild(makeCell(b.agreementId));
      tr.appendChild(makeCell(b.organizationName));
      tr.appendChild(makeCell(b.contactEmail));
      tr.appendChild(makeCell(b.tier));
      tr.appendChild(makeBadgeCell(b.status, b.status === 'active' ? 'ok' : 'warn'));
      tbody.appendChild(tr);
    }
  }

  function renderDeposits(list) {
    const tbody = $('depositsTbody');
    tbody.replaceChildren();
    for (const d of list || []) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(d.depositNumber));
      tr.appendChild(makeCell(d.agreementId));
      tr.appendChild(makeCell(d.releaseTag));
      const tone = d.verificationStatus === 'VERIFIED' ? 'ok' : d.verificationStatus === 'FAILED' ? 'danger' : 'warn';
      tr.appendChild(makeBadgeCell(`${d.verificationStatus} (${d.verifiedLevel || '-'})`, tone));
      tr.appendChild(makeCell(String(d.fileCount)));
      tr.appendChild(makeCell(d.splitCustody && d.splitCustody.enabled ? `${d.splitCustody.threshold}-of-${d.splitCustody.totalShares}` : 'KEK'));
      tr.appendChild(makeCell(d.certificate ? d.certificate.certId : '-'));
      tbody.appendChild(tr);
    }
  }

  function renderVault(list) {
    const tbody = $('vaultTbody');
    tbody.replaceChildren();
    for (const v of list || []) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(v.id));
      tr.appendChild(makeCell(v.title));
      tr.appendChild(makeCell(v.agreementId));
      tr.appendChild(makeCell(v.kekVersion));
      tr.appendChild(makeCell(v.splitCustody && v.splitCustody.enabled ? 'Shamir 2-of-3' : 'Standard'));
      tr.appendChild(makeCell(`${v.sizeBytes} B`));
      tr.appendChild(makeBadgeCell(v.shredded ? 'SHREDDED' : 'SEALED', v.shredded ? 'danger' : 'ok'));
      tbody.appendChild(tr);
    }
  }

  function renderVerifications(list) {
    const tbody = $('verificationsTbody');
    tbody.replaceChildren();
    for (const v of list || []) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(v.id));
      tr.appendChild(makeCell(v.depositNumber));
      tr.appendChild(makeCell(v.level));
      tr.appendChild(makeBadgeCell(v.status, v.status === 'PASSED' ? 'ok' : 'danger'));
      tr.appendChild(makeCell(`${v.readinessScore}/100`));
      tr.appendChild(makeCell(v.verifiedBy));
      tr.appendChild(makeCell(v.certificate ? v.certificate.certId : '-'));
      tbody.appendChild(tr);
    }
  }

  function renderReleases(list) {
    const tbody = $('releasesTbody');
    tbody.replaceChildren();
    for (const r of list || []) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(r.releaseNumber));
      tr.appendChild(makeCell(r.agreementId));
      tr.appendChild(makeCell(r.beneficiaryName));
      tr.appendChild(makeCell(r.triggerType));
      const tone = r.status === 'RELEASED' ? 'ok' : r.status === 'DISPUTED' || r.status === 'DENIED' ? 'danger' : 'warn';
      tr.appendChild(makeBadgeCell(r.status, tone));
      tr.appendChild(makeCell(r.noticeDeadlineAt));
      tr.appendChild(makeCell(r.certificate ? r.certificate.certId : '-'));
      tbody.appendChild(tr);
    }
  }

  function renderPortals(list) {
    const tbody = $('portalsTbody');
    tbody.replaceChildren();
    for (const p of list || []) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(p.slug));
      tr.appendChild(makeCell(p.title));
      tr.appendChild(makeCell(p.agreementId));
      tr.appendChild(makeCell(p.beneficiaryId));
      tr.appendChild(makeCell(p.portalUrl));
      tbody.appendChild(tr);
    }
  }

  function renderWaivers(list) {
    const tbody = $('waiversTbody');
    tbody.replaceChildren();
    for (const w of list || []) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(w.id));
      tr.appendChild(makeCell(w.agreementId));
      tr.appendChild(makeCell(w.waiverType));
      tr.appendChild(makeCell(`${w.durationDays}d`));
      const tone = w.status === 'APPROVED' ? 'ok' : w.status === 'REJECTED' ? 'danger' : 'warn';
      tr.appendChild(makeBadgeCell(w.status, tone));
      tr.appendChild(makeCell(w.requestedBy));
      tr.appendChild(makeCell(w.expiresAt || '-'));
      tbody.appendChild(tr);
    }
  }

  function renderWebhooks(list) {
    const tbody = $('webhooksTbody');
    tbody.replaceChildren();
    for (const w of list || []) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(w.id));
      tr.appendChild(makeCell(w.name));
      tr.appendChild(makeCell(w.url));
      tr.appendChild(makeCell(w.format));
      tr.appendChild(makeCell(w.createdAt));
      tbody.appendChild(tr);
    }
  }

  function renderKeys(list) {
    const tbody = $('keysTbody');
    tbody.replaceChildren();
    for (const k of list || []) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(k.id));
      tr.appendChild(makeCell(k.name));
      tr.appendChild(makeCell(k.role));
      tr.appendChild(makeCell(k.agreementScope || 'workspace'));
      tr.appendChild(makeCell(k.keyPrefix));
      tr.appendChild(makeBadgeCell(k.active ? 'ACTIVE' : 'REVOKED', k.active ? 'ok' : 'danger'));
      tbody.appendChild(tr);
    }
  }

  function renderAudit(entries) {
    const tbody = $('auditTbody');
    tbody.replaceChildren();
    for (const e of entries || []) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(String(e.seq)));
      tr.appendChild(makeCell(e.action));
      tr.appendChild(makeCell(e.actor));
      tr.appendChild(makeCell(`${e.resourceType}:${e.resourceId}`));
      tr.appendChild(makeCell(e.timestamp));
      tr.appendChild(makeCell(String(e.hash || '').slice(0, 14)));
      tbody.appendChild(tr);
    }
  }

  async function refreshAll() {
    if (!apiKey) {
      setStatus('Please paste a valid EscrowForge API key and click Connect.');
      return;
    }
    try {
      const [summary, agreements, beneficiaries, deposits, verifications, releases, waivers, audit] = await Promise.all([
        api('GET', '/api/summary'),
        api('GET', '/api/agreements'),
        api('GET', '/api/beneficiaries'),
        api('GET', '/api/deposits'),
        api('GET', '/api/verifications'),
        api('GET', '/api/releases'),
        api('GET', '/api/waivers'),
        api('GET', '/api/audit'),
      ]);
      workspaceFrozen = Boolean(summary.workspaceFreeze && summary.workspaceFreeze.frozen);
      renderKpis(summary);
      renderAlerts(summary.alerts);
      renderAgreements(agreements.agreements);
      renderBeneficiaries(beneficiaries.beneficiaries);
      renderDeposits(deposits.deposits);
      renderVerifications(verifications.verifications);
      renderReleases(releases.releases);
      renderWaivers(waivers.waivers);
      renderAudit(audit.entries);

      try {
        const vault = await api('GET', '/api/vault');
        renderVault(vault.artifacts);
      } catch (_) {
        // Role may not have vault access
      }
      try {
        const portals = await api('GET', '/api/portals');
        renderPortals(portals.portals);
      } catch (_) {
        // Role may not have portal management access
      }
      try {
        const webhooks = await api('GET', '/api/webhooks');
        renderWebhooks(webhooks.webhooks);
      } catch (_) {
        // Role may not have webhook admin access
      }
      try {
        const keys = await api('GET', '/api/keys');
        renderKeys(keys.keys);
      } catch (_) {
        // Non-admin role
      }

      setStatus(`Connected as ${summary.actor.role} (${summary.actor.actorId}) · Audit chain ${summary.auditChain.valid ? 'VERIFIED' : 'INVALID'}.`);
    } catch (err) {
      setStatus(`Error: ${err.message}`);
    }
  }

  function buildAgreementSpecFromForm() {
    return {
      name: $('agrName').value.trim(),
      depositorName: $('agrDepositor').value.trim(),
      applicationName: $('agrApp').value.trim(),
      requiredVerificationLevel: $('agrTier').value,
      depositCadenceDays: Number($('agrCadence').value || 30),
      disputeWindowDays: Number($('agrDisputeWindow').value || 10),
      splitCustody: $('agrSplit').value === 'true',
      releaseTriggers: ['bankruptcy_insolvency', 'cessation_of_business', 'sla_material_breach'],
      requiredArtifactKinds: ['source_archive', 'build_manifest', 'db_schema', 'deploy_runbook'],
    };
  }

  document.querySelectorAll('.nav-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = btn.getAttribute('data-view');
      document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
      document.querySelectorAll('.view-section').forEach((s) => s.classList.remove('active'));
      btn.classList.add('active');
      const section = $(`view-${target}`);
      if (section) section.classList.add('active');
    });
  });

  $('connectBtn').addEventListener('click', () => {
    apiKey = $('apiKeyInput').value.trim();
    refreshAll();
  });
  $('refreshAllBtn').addEventListener('click', refreshAll);

  $('runRadarBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/radar/sweep', {});
      $('radarOutput').textContent = JSON.stringify(res, null, 2);
      refreshAll();
    } catch (err) {
      $('radarOutput').textContent = err.message;
    }
  });

  $('toggleFreezeBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/freeze/workspace', {
        frozen: !workspaceFrozen,
        reason: !workspaceFrozen ? 'Operator freeze via Command Studio' : 'Freeze lifted via Command Studio',
      });
      $('radarOutput').textContent = JSON.stringify(res, null, 2);
      refreshAll();
    } catch (err) {
      $('radarOutput').textContent = err.message;
    }
  });

  $('rotateSigningKeyBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/signing-keys/rotate', {});
      $('radarOutput').textContent = JSON.stringify(res, null, 2);
      refreshAll();
    } catch (err) {
      $('radarOutput').textContent = err.message;
    }
  });

  $('rotateVaultKeyBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/vault/rotate-key', {});
      $('radarOutput').textContent = JSON.stringify(res, null, 2);
      refreshAll();
    } catch (err) {
      $('radarOutput').textContent = err.message;
    }
  });

  $('lintAgreementBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/agreements/lint', buildAgreementSpecFromForm());
      $('agreementLintOutput').textContent = JSON.stringify(res, null, 2);
    } catch (err) {
      $('agreementLintOutput').textContent = err.message;
    }
  });

  $('createAgreementBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/agreements', buildAgreementSpecFromForm());
      $('agreementLintOutput').textContent = JSON.stringify(res, null, 2);
      refreshAll();
    } catch (err) {
      $('agreementLintOutput').textContent = err.message;
    }
  });

  $('enrollBeneficiaryBtn').addEventListener('click', async () => {
    try {
      const agrId = $('benAgreementId').value.trim();
      await api('POST', `/api/agreements/${encodeURIComponent(agrId)}/beneficiaries`, {
        organizationName: $('benOrg').value.trim(),
        contactEmail: $('benEmail').value.trim(),
        arrCoveredCents: Number($('benArrCents').value || 0),
      });
      refreshAll();
    } catch (err) {
      setStatus(`Error enrolling beneficiary: ${err.message}`);
    }
  });

  $('submitDepositBtn').addEventListener('click', async () => {
    try {
      const files = JSON.parse($('depFilesJson').value);
      const res = await api('POST', '/api/deposits', {
        agreementId: $('depAgreementId').value.trim(),
        releaseTag: $('depTag').value.trim(),
        gitCommitSha: $('depSha').value.trim(),
        buildInstructions: $('depBuildCmd').value.trim(),
        files,
      });
      $('depositOutput').textContent = JSON.stringify(res, null, 2);
      refreshAll();
    } catch (err) {
      $('depositOutput').textContent = err.message;
    }
  });

  $('runVerificationBtn').addEventListener('click', async () => {
    try {
      const depId = $('verDepositId').value.trim();
      const buildSha = $('verBuildSha').value.trim();
      const res = await api('POST', `/api/deposits/${encodeURIComponent(depId)}/verify`, {
        level: $('verLevel').value,
        buildExitCode: 0,
        expectedBuildSha256: buildSha || undefined,
        observedBuildSha256: buildSha || undefined,
        smokeTestPassRatePct: 100,
        dbMigrationDryRunPassed: true,
        observedRtoMinutes: Number($('verRto').value || 45),
      });
      $('verificationOutput').textContent = JSON.stringify(res, null, 2);
      refreshAll();
    } catch (err) {
      $('verificationOutput').textContent = err.message;
    }
  });

  $('createReleaseBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/releases', {
        agreementId: $('relAgreementId').value.trim(),
        beneficiaryId: $('relBeneficiaryId').value.trim(),
        triggerType: $('relTrigger').value,
        evidenceSummary: $('relEvidence').value.trim(),
      });
      $('releaseOutput').textContent = JSON.stringify(res, null, 2);
      refreshAll();
    } catch (err) {
      $('releaseOutput').textContent = err.message;
    }
  });

  $('evalGateBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/gate/evaluate', {
        agreementId: $('gateAgreementId').value.trim() || null,
      });
      $('gateOutput').textContent = JSON.stringify(res, null, 2);
    } catch (err) {
      $('gateOutput').textContent = err.message;
    }
  });

  $('createPortalBtn').addEventListener('click', async () => {
    try {
      await api('POST', '/api/portals', {
        slug: $('prtSlug').value.trim(),
        agreementId: $('prtAgreementId').value.trim(),
        beneficiaryId: $('prtBeneficiaryId').value.trim(),
        pin: $('prtPin').value.trim(),
      });
      refreshAll();
    } catch (err) {
      setStatus(`Error creating portal: ${err.message}`);
    }
  });

  $('createWebhookBtn').addEventListener('click', async () => {
    try {
      await api('POST', '/api/webhooks', {
        name: $('whName').value.trim(),
        url: $('whUrl').value.trim(),
        format: $('whFormat').value,
      });
      refreshAll();
    } catch (err) {
      setStatus(`Error registering webhook: ${err.message}`);
    }
  });

  $('createKeyBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/keys', {
        name: $('keyName').value.trim(),
        role: $('keyRole').value,
        agreementScope: $('keyScope').value.trim() || null,
      });
      $('newKeyOutput').textContent = JSON.stringify(res, null, 2);
      refreshAll();
    } catch (err) {
      $('newKeyOutput').textContent = err.message;
    }
  });

  $('verifyAuditBtn').addEventListener('click', async () => {
    try {
      const res = await api('GET', '/api/audit/verify');
      $('auditVerifyOutput').textContent = JSON.stringify(res, null, 2);
    } catch (err) {
      $('auditVerifyOutput').textContent = err.message;
    }
  });
})();
