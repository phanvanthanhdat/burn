'use strict';

(function initCertForgeStudio() {
  const state = {
    apiKey: document.getElementById('apiKeyInput').value.trim(),
    actorEmail: document.getElementById('actorEmailInput').value.trim(),
    sse: null
  };

  function esc(val) {
    return String(val ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function showToast(msg, isError = false) {
    const el = document.getElementById('toastBanner');
    el.textContent = msg;
    el.classList.remove('hidden');
    if (isError) {
      el.classList.add('badge-danger');
    } else {
      el.classList.remove('badge-danger');
    }
    setTimeout(() => el.classList.add('hidden'), 4500);
  }

  function tierBadge(tier) {
    if (tier === 'EXPIRED' || tier === 'CRITICAL_7D') return 'badge-danger';
    if (tier === 'URGENT_14D' || tier === 'WARNING_30D') return 'badge-warn';
    if (tier === 'UPCOMING_60D') return 'badge-info';
    return 'badge-ok';
  }

  async function api(method, url, body) {
    const headers = {
      'X-API-Key': state.apiKey,
      'X-Actor-Email': state.actorEmail
    };
    const opts = { method, headers };
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(url, opts);
    const text = await res.text();
    let parsed = text;
    try { parsed = JSON.parse(text); } catch { /* raw text */ }
    if (!res.ok) {
      throw new Error((parsed && parsed.error) || `HTTP ${res.status}`);
    }
    return parsed;
  }

  function addFeedItem(label, detail) {
    const ul = document.getElementById('liveEventFeed');
    const li = document.createElement('li');
    li.textContent = `[${new Date().toLocaleTimeString()}] ${label} — ${detail}`;
    ul.prepend(li);
    while (ul.children.length > 25) ul.removeChild(ul.lastChild);
  }

  function connectSse() {
    if (state.sse) state.sse.close();
    const pill = document.getElementById('sseStatus');
    pill.textContent = 'SSE: Ready (API Authenticated)';
  }

  async function refreshAll() {
    try {
      const [summary, certsRes, svcsRes, rotsRes, vaultRes, compRes, portalsRes, waiversRes, whRes, auditRes, auditVer] = await Promise.all([
        api('GET', '/api/summary'),
        api('GET', buildCertFilterUrl()),
        api('GET', '/api/services'),
        api('GET', '/api/rotations'),
        api('GET', '/api/vault'),
        api('GET', '/api/compliance'),
        api('GET', '/api/portals'),
        api('GET', '/api/waivers'),
        api('GET', '/api/webhooks'),
        api('GET', '/api/audit?limit=40'),
        api('GET', '/api/audit/verify')
      ]);

      document.getElementById('workspaceTitle').textContent = summary.workspace.name;
      renderRadar(summary);
      renderCertificates(certsRes.certificates);
      renderServices(svcsRes.services);
      renderRotations(rotsRes.rotations);
      renderVault(vaultRes.artifacts);
      renderCompliance(compRes.posture);
      renderPortals(portalsRes.portals);
      renderWaivers(waiversRes.waivers);
      renderWebhooks(whRes.webhooks);
      renderAudit(auditRes.entries, auditVer);
      connectSse();
    } catch (err) {
      showToast(`Load error: ${err.message}`, true);
    }
  }

  function buildCertFilterUrl() {
    const qs = new URLSearchParams();
    const cat = document.getElementById('filterCategory').value;
    const tier = document.getElementById('filterTier').value;
    if (cat) qs.set('category', cat);
    if (tier) qs.set('expiryTier', tier);
    return `/api/certificates${qs.toString() ? `?${qs.toString()}` : ''}`;
  }

  function renderRadar(summary) {
    const p = summary.posture;
    const c = p.counts;
    const kpis = [
      { label: 'PKI Readiness', val: `${p.readinessScore}%`, sub: `Grade ${p.grade} • SOC2/PCI-DSS` },
      { label: 'Active Certs', val: c.total, sub: `${c.healthy} Healthy (>60d)` },
      { label: 'Expired / <=7d', val: `${c.expired} / ${c.critical7d}`, sub: 'Immediate Outage Risk' },
      { label: 'Urgent <=14d', val: c.urgent14d, sub: `${c.warning30d} in 30d window` },
      { label: 'Weak Crypto', val: c.weakCrypto, sub: 'SHA-1 / RSA < 2048' },
      { label: 'Pending Approvals', val: summary.rotationsSummary.awaitingApproval, sub: `${summary.rotationsSummary.completed} CFRC1 Signed` }
    ];
    document.getElementById('radarKpis').innerHTML = kpis.map((k) => `
      <div class="kpi-card">
        <div class="kpi-label">${esc(k.label)}</div>
        <div class="kpi-val">${esc(k.val)}</div>
        <div class="kpi-sub">${esc(k.sub)}</div>
      </div>
    `).join('');

    document.getElementById('priorityQueueBody').innerHTML = p.priorityQueue.map((row) => `
      <tr>
        <td><strong>${esc(row.commonName)}</strong><br><small>${esc(row.certId)} (${esc(row.category)})</small></td>
        <td><span class="badge ${tierBadge(row.expiryTier)}">${esc(row.expiryTier)}</span></td>
        <td>${esc(row.daysRemaining)}d</td>
        <td>${esc(row.blastRadiusScore)} (${esc(row.impactLevel)})</td>
        <td>$${esc(row.totalHourlyImpactUsd.toLocaleString())}/hr</td>
        <td><strong>${esc(row.priorityScore)}</strong></td>
      </tr>
    `).join('');
  }

  function renderCertificates(certs) {
    document.getElementById('certTableBody').innerHTML = certs.map((c) => `
      <tr>
        <td><strong>${esc(c.commonName)}</strong><br><small>${esc(c.id)}</small></td>
        <td>${esc(c.category)}</td>
        <td><span class="badge ${tierBadge(c.expiryTier)}">${esc(c.expiryTier)} (${esc(c.daysRemaining)}d)</span></td>
        <td>${esc(c.publicKeyAlgorithm)} ${esc(c.publicKeyBits || '')}b<br><small>${esc(c.signatureAlgorithm)}</small></td>
        <td><span class="badge ${c.grade === 'A' || c.grade === 'B' ? 'badge-ok' : 'badge-danger'}">Grade ${esc(c.grade)} (${esc(c.riskScore)})</span></td>
        <td>${esc(c.ownerEmail)}</td>
        <td><button class="btn btn-sm btn-ghost verify-chain-btn" data-cert-id="${esc(c.id)}">Verify Chain</button></td>
      </tr>
    `).join('');
  }

  function renderServices(services) {
    document.getElementById('servicesTableBody').innerHTML = services.map((s) => `
      <tr>
        <td><strong>${esc(s.name)}</strong><br><small>${esc(s.id)}</small></td>
        <td><span class="badge ${s.tier === 'TIER_0_CRITICAL' ? 'badge-danger' : 'badge-info'}">${esc(s.tier)}</span></td>
        <td>${esc((s.dependsOnServiceIds || []).join(', ') || 'Root Service')}</td>
        <td>$${esc(Number(s.hourlyImpactUsd || 0).toLocaleString())}/hr</td>
        <td>${esc(s.activeCustomers)}</td>
      </tr>
    `).join('');
  }

  function renderRotations(rotations) {
    document.getElementById('rotationsContainer').innerHTML = rotations.map((r) => {
      const stepsHtml = (r.steps || []).map((st) => `<li>[${st.completed ? 'DONE' : 'TODO'}] Step ${esc(st.stepNumber)}: ${esc(st.title)}</li>`).join('');
      const approveBtn = r.status === 'AWAITING_APPROVAL'
        ? `<button class="btn btn-sm btn-accent approve-rot-btn" data-rot-id="${esc(r.id)}">Dual-Control Approve &amp; Cutover (CFRC1)</button>`
        : '';
      return `
        <div class="runbook-card">
          <div class="card-header">
            <div><strong>${esc(r.commonName)}</strong> <small>(${esc(r.id)} • ${esc(r.category)})</small></div>
            <div class="inline-controls">
              <span class="badge ${r.status === 'COMPLETED' ? 'badge-ok' : 'badge-warn'}">${esc(r.status)}</span>
              ${approveBtn}
            </div>
          </div>
          <div><small>Initiated by: ${esc(r.initiatedBy)} | Approved by: ${esc(r.approvedBy || 'Pending')} | CFRC1: ${esc(r.certificateFingerprint || 'N/A')}</small></div>
          <ul class="step-list">${stepsHtml}</ul>
        </div>
      `;
    }).join('');
  }

  function renderVault(artifacts) {
    document.getElementById('vaultTableBody').innerHTML = artifacts.map((a) => `
      <tr>
        <td><strong>${esc(a.label)}</strong><br><small>${esc(a.id)}</small></td>
        <td>${esc(a.certId)}</td>
        <td>${esc(a.artifactType)}</td>
        <td><code>${esc(a.kid)}</code></td>
        <td>${esc(a.decryptCount)}</td>
        <td><button class="btn btn-sm btn-ghost decrypt-vlt-btn" data-vlt-id="${esc(a.id)}">Audited Decrypt</button></td>
      </tr>
    `).join('');
  }

  function renderCompliance(posture) {
    document.getElementById('complianceTableBody').innerHTML = posture.controls.map((c) => `
      <tr>
        <td><code>${esc(c.id)}</code></td>
        <td>${esc(c.framework)}</td>
        <td>${esc(c.title)}</td>
        <td><span class="badge ${c.status === 'PASS' ? 'badge-ok' : (c.status === 'WARN' ? 'badge-warn' : 'badge-danger')}">${esc(c.status)}</span></td>
        <td>${esc(c.detail)}</td>
      </tr>
    `).join('');
  }

  function renderPortals(portals) {
    document.getElementById('portalsTableBody').innerHTML = portals.map((p) => `
      <tr>
        <td><strong>${esc(p.partnerName)}</strong><br><small>${esc(p.partnerEmail)}</small></td>
        <td>${esc(p.commonName)}</td>
        <td><span class="badge ${p.revoked ? 'badge-danger' : 'badge-ok'}">${p.revoked ? 'REVOKED' : 'ACTIVE'}</span></td>
        <td>${esc(p.submissionsCount)}</td>
        <td>${p.revoked ? '' : `<button class="btn btn-sm btn-danger revoke-portal-btn" data-jti="${esc(p.jti)}">Revoke JTI</button>`}</td>
      </tr>
    `).join('');
  }

  function renderWaivers(waivers) {
    document.getElementById('waiversTableBody').innerHTML = waivers.map((w) => `
      <tr>
        <td><strong>${esc(w.commonName)}</strong><br><small>${esc(w.findingCode)}</small></td>
        <td><span class="badge ${w.status === 'APPROVED' ? 'badge-ok' : 'badge-warn'}">${esc(w.status)}</span></td>
        <td>${esc(w.expiresAt.slice(0, 10))}</td>
        <td>${w.status === 'PENDING' ? `<button class="btn btn-sm btn-accent approve-waiver-btn" data-waiver-id="${esc(w.id)}">Approve CFEX1</button>` : esc(w.certificateFingerprint || '-')}</td>
      </tr>
    `).join('');
  }

  function renderWebhooks(webhooks) {
    document.getElementById('webhooksTableBody').innerHTML = webhooks.map((w) => `
      <tr>
        <td>${esc(w.url)}</td>
        <td>${esc((w.events || []).join(', '))}</td>
        <td>${esc(w.lastStatus || 'IDLE')}</td>
        <td>
          <button class="btn btn-sm btn-ghost test-wh-btn" data-wh-id="${esc(w.id)}">Ping</button>
          <button class="btn btn-sm btn-danger del-wh-btn" data-wh-id="${esc(w.id)}">Delete</button>
        </td>
      </tr>
    `).join('');
  }

  function renderAudit(entries, verify) {
    const box = document.getElementById('auditStatusBox');
    box.textContent = verify.valid
      ? `VERIFIED — ${verify.checked} hash-chained audit entries intact (head ${String(verify.headHash).slice(0, 16)}...)`
      : `TAMPER DETECTED at seq ${verify.brokenAtSeq}: ${verify.reason}`;
    document.getElementById('auditTableBody').innerHTML = entries.map((e) => `
      <tr>
        <td>#${esc(e.seq)}</td>
        <td><code>${esc(e.action)}</code></td>
        <td>${esc(e.actor)}</td>
        <td>${esc(e.targetType)}:${esc(e.targetId)}</td>
        <td><code>${esc(String(e.hash).slice(0, 14))}...</code></td>
      </tr>
    `).join('');
  }

  async function downloadWithAuth(endpoint, filename) {
    const res = await fetch(endpoint, { headers: { 'X-API-Key': state.apiKey } });
    if (!res.ok) throw new Error(`Export failed: HTTP ${res.status}`);
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  // Navigation switching
  document.getElementById('navList').addEventListener('click', (e) => {
    const btn = e.target.closest('.nav-btn');
    if (!btn) return;
    document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
    document.querySelectorAll('.view').forEach((v) => v.classList.remove('active'));
    btn.classList.add('active');
    document.getElementById(`view-${btn.dataset.view}`).classList.add('active');
  });

  document.getElementById('connectBtn').addEventListener('click', () => {
    state.apiKey = document.getElementById('apiKeyInput').value.trim();
    state.actorEmail = document.getElementById('actorEmailInput').value.trim();
    refreshAll();
    showToast('Session credentials updated');
  });

  document.getElementById('filterCategory').addEventListener('change', refreshAll);
  document.getElementById('filterTier').addEventListener('change', refreshAll);

  document.getElementById('runSweepBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/sweep', { force: true });
      addFeedItem('radar.sweep', `${res.alertsTriggered} alert(s) triggered, ${res.suppressedCount} suppressed`);
      showToast(`Radar sweep complete: ${res.alertsTriggered} alert(s)`);
      refreshAll();
    } catch (err) { showToast(err.message, true); }
  });

  document.getElementById('openAuditPackBtn').addEventListener('click', async () => {
    try {
      const html = await api('GET', '/api/audit-pack');
      const win = window.open('', '_blank');
      if (win) { win.document.write(html); win.document.close(); }
    } catch (err) { showToast(err.message, true); }
  });

  document.getElementById('inspectPemBtn').addEventListener('click', async () => {
    try {
      const pem = document.getElementById('inspectPemInput').value;
      const hostname = document.getElementById('inspectHostInput').value.trim() || null;
      const res = await api('POST', '/api/inspect', { pem, hostname });
      document.getElementById('inspectResultBox').textContent = JSON.stringify(res, null, 2);
    } catch (err) {
      document.getElementById('inspectResultBox').textContent = `ERROR: ${err.message}`;
    }
  });

  document.getElementById('regCertBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/certificates', {
        generateManaged: true,
        commonName: document.getElementById('regCnInput').value.trim() || 'edge.cloudpay.io',
        category: document.getElementById('regCatInput').value,
        keyType: document.getElementById('regKeyTypeInput').value,
        validityDays: Number(document.getElementById('regDaysInput').value) || 90,
        ownerEmail: document.getElementById('regOwnerInput').value.trim() || state.actorEmail
      });
      addFeedItem('certificate.registered', `${res.certificate.commonName} (${res.certificate.id})`);
      showToast(`Registered ${res.certificate.commonName}`);
      refreshAll();
    } catch (err) { showToast(err.message, true); }
  });

  document.getElementById('addServiceBtn').addEventListener('click', async () => {
    try {
      const certId = document.getElementById('svcCertIdInput').value.trim();
      const depId = document.getElementById('svcDepIdInput').value.trim();
      await api('POST', '/api/services', {
        name: document.getElementById('svcNameInput').value.trim(),
        tier: document.getElementById('svcTierInput').value,
        hourlyImpactUsd: Number(document.getElementById('svcImpactInput').value) || 0,
        certificateIds: certId ? [certId] : [],
        dependsOnServiceIds: depId ? [depId] : []
      });
      showToast('Service node registered in blast-radius topology');
      refreshAll();
    } catch (err) { showToast(err.message, true); }
  });

  document.getElementById('initRotBtn').addEventListener('click', async () => {
    try {
      const certId = document.getElementById('initRotCertId').value.trim();
      const res = await api('POST', '/api/rotations', { certId, notes: 'Initiated from CertForge Studio' });
      addFeedItem('rotation.initiated', `${res.rotation.id} for ${res.rotation.commonName}`);
      showToast(`Initiated runbook ${res.rotation.id}`);
      refreshAll();
    } catch (err) { showToast(err.message, true); }
  });

  document.getElementById('storeVaultBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/vault', {
        certId: document.getElementById('vltCertIdInput').value.trim(),
        artifactType: document.getElementById('vltTypeInput').value,
        label: document.getElementById('vltLabelInput').value.trim(),
        content: document.getElementById('vltContentInput').value
      });
      showToast(`Encrypted artifact ${res.artifact.id} under ${res.artifact.kid}`);
      refreshAll();
    } catch (err) { showToast(err.message, true); }
  });

  document.getElementById('rotateVaultBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/keys/rotate-vault', {});
      showToast(`Vault KEK rotated to ${res.newKid} (${res.rewrappedArtifacts} artifacts re-wrapped)`);
      refreshAll();
    } catch (err) { showToast(err.message, true); }
  });

  document.getElementById('rotateEdBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/keys/rotate-ed25519', {});
      showToast(`Ed25519 JWKS rotated to ${res.newKid} (${res.totalKeysInJwks} keys published)`);
      refreshAll();
    } catch (err) { showToast(err.message, true); }
  });

  document.getElementById('snapshotBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/compliance/snapshot', {});
      showToast(`Signed CFPS1 Posture Snapshot: ${res.snapshot.fingerprint}`);
      refreshAll();
    } catch (err) { showToast(err.message, true); }
  });

  document.getElementById('mintPortalBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/portals', {
        certId: document.getElementById('portalCertIdInput').value.trim(),
        partnerName: document.getElementById('portalPartnerInput').value.trim(),
        pin: document.getElementById('portalPinInput').value.trim() || '4343'
      });
      const box = document.getElementById('portalMintBox');
      box.classList.remove('hidden');
      box.textContent = `Portal URL: ${location.origin}${res.portal.portalUrl}\nPIN: ${res.portal.pin}\nJTI: ${res.portal.jti}`;
      showToast('Partner rotation portal minted');
      refreshAll();
    } catch (err) { showToast(err.message, true); }
  });

  document.getElementById('reqWaiverBtn').addEventListener('click', async () => {
    try {
      await api('POST', '/api/waivers', {
        certId: document.getElementById('waiverCertIdInput').value.trim(),
        justification: document.getElementById('waiverJustInput').value.trim(),
        expiresInDays: 30
      });
      showToast('Policy exception waiver requested');
      refreshAll();
    } catch (err) { showToast(err.message, true); }
  });

  document.getElementById('addWhBtn').addEventListener('click', async () => {
    try {
      await api('POST', '/api/webhooks', { url: document.getElementById('whUrlInput').value.trim() });
      showToast('Webhook registered');
      refreshAll();
    } catch (err) { showToast(err.message, true); }
  });

  document.getElementById('verifyAuditBtn').addEventListener('click', async () => {
    try {
      const res = await api('GET', '/api/audit/verify');
      showToast(res.valid ? `Audit chain VERIFIED (${res.checked} entries)` : `Audit chain BROKEN`, !res.valid);
      refreshAll();
    } catch (err) { showToast(err.message, true); }
  });

  document.getElementById('exportCertsCsvBtn').addEventListener('click', () => downloadWithAuth('/api/exports/certificates.csv', 'certforge-certificates.csv'));
  document.getElementById('exportBlastCsvBtn').addEventListener('click', () => downloadWithAuth('/api/exports/blast-radius.csv', 'certforge-blast-radius.csv'));
  document.getElementById('exportRotCsvBtn').addEventListener('click', () => downloadWithAuth('/api/exports/rotations.csv', 'certforge-rotations.csv'));

  // Delegated dynamic button actions
  document.body.addEventListener('click', async (e) => {
    try {
      if (e.target.classList.contains('verify-chain-btn')) {
        const res = await api('POST', `/api/certificates/${encodeURIComponent(e.target.dataset.certId)}/verify-chain`, {});
        showToast(`Chain ${res.chain.valid ? 'VALID' : 'ISSUES'} • CFCA1 ${res.attestation.fingerprint}`);
      } else if (e.target.classList.contains('approve-rot-btn')) {
        const res = await api('POST', `/api/rotations/${encodeURIComponent(e.target.dataset.rotId)}/approve`, { notes: 'Approved in Studio' });
        showToast(`Rotation COMPLETED • CFRC1 ${res.attestation.fingerprint}`);
        refreshAll();
      } else if (e.target.classList.contains('decrypt-vlt-btn')) {
        const res = await api('POST', `/api/vault/${encodeURIComponent(e.target.dataset.vltId)}/decrypt`, { reason: 'studio_operator_inspection' });
        document.getElementById('vaultDecryptBox').textContent = res.artifact.content;
        showToast(`Decrypted ${res.artifact.label} (audit logged)`);
        refreshAll();
      } else if (e.target.classList.contains('revoke-portal-btn')) {
        await api('POST', `/api/portals/${encodeURIComponent(e.target.dataset.jti)}/revoke`, {});
        showToast('Portal JTI revoked immediately');
        refreshAll();
      } else if (e.target.classList.contains('approve-waiver-btn')) {
        const res = await api('POST', `/api/waivers/${encodeURIComponent(e.target.dataset.waiverId)}/decide`, { decision: 'APPROVE' });
        showToast(`Waiver approved • CFEX1 ${res.waiver.certificateFingerprint}`);
        refreshAll();
      } else if (e.target.classList.contains('test-wh-btn')) {
        const res = await api('POST', `/api/webhooks/${encodeURIComponent(e.target.dataset.whId)}/test`, {});
        showToast(`Webhook test: ${res.delivery.ok ? 'DELIVERED' : res.delivery.error}`);
        refreshAll();
      } else if (e.target.classList.contains('del-wh-btn')) {
        await api('DELETE', `/api/webhooks/${encodeURIComponent(e.target.dataset.whId)}`);
        showToast('Webhook deleted');
        refreshAll();
      }
    } catch (err) {
      showToast(err.message, true);
    }
  });

  refreshAll();
})();
