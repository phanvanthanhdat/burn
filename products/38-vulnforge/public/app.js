'use strict';

(function () {
  const state = {
    apiKey: '',
    demoKeys: {},
    dashboard: null,
    assets: [],
    findings: [],
    engagements: [],
    waivers: [],
    vault: [],
    sse: null
  };

  const $ = (id) => document.getElementById(id);

  function showToast(msg, isError = false) {
    const el = $('toast');
    el.textContent = msg;
    el.className = isError ? 'toast show error' : 'toast show';
    clearTimeout(el._timer);
    el._timer = setTimeout(() => {
      el.className = 'toast';
    }, 3600);
  }

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  async function api(method, path, body = null, raw = false) {
    const headers = {};
    if (state.apiKey) headers['X-API-Key'] = state.apiKey;
    if (body !== null) headers['Content-Type'] = 'application/json';
    const res = await fetch(path, {
      method,
      headers,
      body: body !== null ? JSON.stringify(body) : undefined
    });
    const text = await res.text();
    if (raw) {
      if (!res.ok) throw new Error(`HTTP ${res.status}: ${text}`);
      return text;
    }
    let data = {};
    try { data = JSON.parse(text); } catch { data = { raw: text }; }
    if (!res.ok) {
      throw new Error(data.message || data.error || `HTTP ${res.status}`);
    }
    return data;
  }

  function connectSse() {
    if (state.sse) state.sse.close();
    if (!state.apiKey) return;
    const statusEl = $('sse-status');
    const es = new EventSource(`/api/stream?apiKey=${encodeURIComponent(state.apiKey)}`);
    es.addEventListener('connected', () => {
      statusEl.textContent = 'Stream: live (SSE)';
    });
    es.addEventListener('audit', () => {
      refreshAll().catch(() => {});
    });
    es.onerror = () => {
      statusEl.textContent = 'Stream: reconnecting...';
    };
    state.sse = es;
  }

  function switchView(viewId) {
    document.querySelectorAll('.nav-btn').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.view === viewId);
    });
    document.querySelectorAll('.view').forEach((sec) => {
      sec.classList.toggle('active', sec.id === `view-${viewId}`);
    });
  }

  function populateSelect(el, items, labelFn) {
    if (!el) return;
    const prev = el.value;
    el.innerHTML = '';
    for (const item of items) {
      const opt = document.createElement('option');
      opt.value = item.id;
      opt.textContent = labelFn(item);
      el.appendChild(opt);
    }
    if (prev && items.some((i) => i.id === prev)) el.value = prev;
  }

  function renderOverview() {
    const d = state.dashboard;
    if (!d) return;
    const p = d.posture;
    $('org-title').textContent = `${d.org.name} — VulnForge Studio`;

    const kpis = [
      { label: 'Posture Score', val: `${p.postureScore}/100`, sub: `Active Key: ${d.activeSigningKid}` },
      { label: 'SLA Compliance', val: `${p.slaCompliancePct}%`, sub: `${p.slaBreachedCount} breached / ${p.slaAtRiskCount} at risk` },
      { label: 'Open Findings', val: String(p.openTotal), sub: `C:${p.bySeverity.critical} H:${p.bySeverity.high} M:${p.bySeverity.medium} L:${p.bySeverity.low}` },
      { label: 'Open CISA KEV', val: String(p.kevOpenCount), sub: p.kevOpenCount === 0 ? 'Zero Active KEV' : 'Immediate P0 Action' },
      { label: 'Verified Retests', val: String(p.passedRetestsCount), sub: `${p.readyForRetestCount} awaiting retest` },
      { label: 'Active Waivers', val: String(p.activeWaiversCount), sub: `Team Jain Fairness: ${p.teamLoadFairnessJain}` }
    ];
    $('kpi-grid').innerHTML = kpis.map((k) => `
      <div class="kpi-card">
        <div class="kpi-label">${esc(k.label)}</div>
        <div class="kpi-value">${esc(k.val)}</div>
        <div class="kpi-sub">${esc(k.sub)}</div>
      </div>
    `).join('');

    $('framework-tbody').innerHTML = p.frameworkControls.map((c) => `
      <tr>
        <td><strong>${esc(c.framework)}</strong></td>
        <td>${esc(c.control)}</td>
        <td><span class="pill pill-${esc(c.status.toLowerCase())}">${esc(c.status)}</span></td>
        <td>${esc(c.detail)}</td>
      </tr>
    `).join('');

    $('aging-summary').textContent = JSON.stringify({
      agingBuckets: p.agingBuckets,
      mttrBySeverityHours: p.mttrBySeverityHours,
      teamOpenCounts: p.teamOpenCounts
    }, null, 2);

    $('sla-critical').value = d.slaPolicy.criticalDays;
    $('sla-kev').value = d.slaPolicy.kevCriticalDays;
    $('sla-high').value = d.slaPolicy.highDays;
    $('sla-medium').value = d.slaPolicy.mediumDays;

    if (d.recentCertificates && d.recentCertificates.length > 0) {
      $('posture-certs-box').textContent = JSON.stringify(d.recentCertificates[0], null, 2);
    }

    $('widget-snippet').textContent = `<script src="${window.location.origin}/widget/${d.org.slug}.js" async></script>`;
  }

  function renderFindings() {
    const assetNameMap = new Map(state.assets.map((a) => [a.id, a.name]));
    const sevFilter = $('filter-severity').value;
    const statusFilter = $('filter-status').value;

    const rows = state.findings.filter((f) => {
      if (sevFilter && (f.effectiveSeverity || f.severity) !== sevFilter) return false;
      if (statusFilter && f.status !== statusFilter) return false;
      return true;
    });

    $('findings-tbody').innerHTML = rows.map((f) => {
      const sev = f.effectiveSeverity || f.severity;
      const sla = f.sla || {};
      const slaCls = sla.slaState === 'BREACHED' ? 'pill-fail' : (sla.slaState === 'AT_RISK' ? 'pill-warn' : 'pill-pass');
      return `
        <tr>
          <td><code>${esc(f.refCode)}</code><div class="muted">${esc(f.cveId || f.cweId || f.source)}</div></td>
          <td><strong>${esc(f.title)}</strong><div class="muted">${esc(assetNameMap.get(f.assetId) || f.assetId)} &bull; ${esc(f.ownerTeam)}</div></td>
          <td>
            <span class="pill sev-${esc(sev)}">${esc(sev)}</span>
            ${f.isKev ? '<span class="pill pill-kev">KEV</span>' : ''}
            <div class="muted">CVSS ${esc(f.cvssScore)} | Risk ${esc(f.compositeRiskScore)}/100</div>
          </td>
          <td><code>${esc(f.status)}</code></td>
          <td><span class="pill ${slaCls}">${esc(sla.slaState || 'N/A')}</span><div class="muted">${esc(sla.dueAt ? sla.dueAt.slice(0, 10) : '')}</div></td>
          <td><code>${esc(f.retestCertificate ? f.retestCertificate.fingerprint : '—')}</code></td>
        </tr>
      `;
    }).join('') || '<tr><td colspan="6" class="muted">No matching findings.</td></tr>';

    populateSelect($('f-asset'), state.assets, (a) => `${a.name} (${a.exposure})`);
    populateSelect($('sarif-asset'), state.assets, (a) => a.name);
    populateSelect($('eng-scope'), state.assets, (a) => a.name);
    populateSelect($('act-finding'), state.findings, (f) => `${f.refCode} [${f.status}] ${f.title.slice(0, 48)}`);
    populateSelect($('w-finding'), state.findings, (f) => `${f.refCode} [${f.effectiveSeverity}] ${f.title.slice(0, 45)}`);
    populateSelect($('v-finding'), state.findings, (f) => `${f.refCode} ${f.title.slice(0, 48)}`);
  }

  function renderEngagements() {
    populateSelect($('sarif-engagement'), state.engagements, (e) => e.name);
    populateSelect($('pl-engagement'), state.engagements, (e) => `${e.name} (${e.vendorName})`);
    $('engagements-tbody').innerHTML = state.engagements.map((e) => {
      const links = (e.activePortalLinks || []).map((l) => `
        <div class="row-inline mt-8">
          <code>${esc(l.pentesterEmail)}</code>
          <button class="btn btn-danger btn-sm" data-revoke-jti="${esc(l.jti)}">Revoke</button>
        </div>
      `).join('') || '<span class="muted">None</span>';
      return `
        <tr>
          <td><strong>${esc(e.name)}</strong><div class="muted">${esc(e.startDate)} &rarr; ${esc(e.endDate)}</div></td>
          <td>${esc(e.vendorName)}</td>
          <td>${esc(e.leadPentesterEmail)}</td>
          <td>${esc(e.findingCount)}</td>
          <td><code>${esc(e.status)}</code></td>
          <td>${links}</td>
        </tr>
      `;
    }).join('');
  }

  function renderWaivers() {
    $('waivers-tbody').innerHTML = state.waivers.map((w) => `
      <tr>
        <td><code>${esc(w.id)}</code></td>
        <td><code>${esc(w.refCode)}</code></td>
        <td><code>${esc(w.status)}</code></td>
        <td>${esc(w.requesterEmail)} &rarr; ${esc(w.approverEmail || 'Pending')}</td>
        <td>${esc(w.compensatingControls)}</td>
        <td>${esc(w.expiresAt ? w.expiresAt.slice(0, 10) : `${w.durationDays}d`)}</td>
        <td>
          ${w.status === 'pending_approval'
            ? `<button class="btn btn-primary btn-sm" data-approve-waiver="${esc(w.id)}">Approve (VFRA1)</button>`
            : `<code>${esc(w.certificate ? w.certificate.fingerprint : '—')}</code>`}
        </td>
      </tr>
    `).join('') || '<tr><td colspan="7" class="muted">No waivers recorded.</td></tr>';
  }

  function renderAssetsAndVault() {
    $('assets-tbody').innerHTML = state.assets.map((a) => {
      const g = a.gate || {};
      return `
        <tr>
          <td><strong>${esc(a.name)}</strong><div class="muted">${esc(a.id)}</div></td>
          <td>${esc(a.exposure)} / ${esc(a.tier)}</td>
          <td>${esc(a.ownerTeam)}</td>
          <td>${esc(g.openTotal)} / ${esc(g.kevCount)} KEV / ${esc(g.slaBreachedCount)} breached</td>
          <td><strong>${esc(g.score)}/100</strong></td>
          <td><span class="pill ${g.passed ? 'pill-pass' : 'pill-fail'}">${g.passed ? 'PASS' : 'BLOCKED'}</span></td>
        </tr>
      `;
    }).join('');

    $('vault-tbody').innerHTML = state.vault.map((v) => `
      <tr>
        <td><code>${esc(v.id)}</code></td>
        <td><code>${esc(v.findingId)}</code></td>
        <td>${esc(v.title)}</td>
        <td><code>${esc(v.alg)} / ${esc(v.kid)}</code></td>
        <td>${esc(v.byteLength)}</td>
        <td><button class="btn btn-sm" data-decrypt-vault="${esc(v.id)}">Decrypt</button></td>
      </tr>
    `).join('') || '<tr><td colspan="6" class="muted">No PoC vault artifacts stored.</td></tr>';
  }

  async function renderAuditAndWebhooks() {
    try {
      const [aud, wh] = await Promise.all([api('GET', '/api/audit'), api('GET', '/api/webhooks')]);
      $('audit-tbody').innerHTML = (aud.auditLog || []).slice(0, 25).map((e) => `
        <tr>
          <td>${esc(e.seq)}</td>
          <td>${esc(e.ts.slice(0, 19))}</td>
          <td><code>${esc(e.action)}</code></td>
          <td>${esc(e.actor)}</td>
          <td>${esc(e.targetType)}:${esc(e.targetId)}</td>
          <td><code>${esc(String(e.hash).slice(0, 16))}</code></td>
        </tr>
      `).join('');
      $('webhooks-list').textContent = JSON.stringify(wh, null, 2);
    } catch {
      // Lower privilege roles may not access audit/webhooks
    }
  }

  async function refreshAll() {
    const [dash, assetsRes, findingsRes, engRes] = await Promise.all([
      api('GET', '/api/dashboard'),
      api('GET', '/api/assets'),
      api('GET', '/api/findings'),
      api('GET', '/api/engagements')
    ]);
    state.dashboard = dash;
    state.assets = assetsRes.assets || [];
    state.findings = findingsRes.findings || [];
    state.engagements = engRes.engagements || [];

    try {
      const [waivRes, vaultRes] = await Promise.all([api('GET', '/api/waivers'), api('GET', '/api/vault')]);
      state.waivers = waivRes.waivers || [];
      state.vault = vaultRes.items || [];
    } catch {
      state.waivers = [];
      state.vault = [];
    }

    renderOverview();
    renderFindings();
    renderEngagements();
    renderWaivers();
    renderAssetsAndVault();
    await renderAuditAndWebhooks();
  }

  function bindEvents() {
    $('main-nav').addEventListener('click', (e) => {
      const btn = e.target.closest('.nav-btn');
      if (btn && btn.dataset.view) switchView(btn.dataset.view);
    });

    $('role-select').addEventListener('change', async (e) => {
      const role = e.target.value;
      if (state.demoKeys[role]) {
        state.apiKey = state.demoKeys[role];
        $('api-key-input').value = state.apiKey;
        connectSse();
        await refreshAll();
        showToast(`Switched studio persona to ${role}`);
      }
    });

    $('btn-apply-key').addEventListener('click', async () => {
      state.apiKey = $('api-key-input').value.trim();
      connectSse();
      try {
        await refreshAll();
        showToast('Reconnected with API key');
      } catch (err) {
        showToast(err.message, true);
      }
    });

    $('btn-run-sweep').addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/governance/sweep', { force: true });
        showToast(`Governance sweep complete: ${res.sweep.alertsEmitted} alerts`);
        await refreshAll();
      } catch (err) { showToast(err.message, true); }
    });

    $('btn-mint-posture').addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/certificates/posture', {});
        $('posture-certs-box').textContent = JSON.stringify(res.record, null, 2);
        showToast(`Minted VFPS1 cert ${res.record.fingerprint}`);
        await refreshAll();
      } catch (err) { showToast(err.message, true); }
    });

    $('btn-export-html').addEventListener('click', () => {
      window.open(`/api/exports/evidence-pack.html?apiKey=${encodeURIComponent(state.apiKey)}`, '_blank', 'noopener');
    });

    $('btn-export-csv').addEventListener('click', () => {
      window.open(`/api/exports/findings.csv?apiKey=${encodeURIComponent(state.apiKey)}`, '_blank', 'noopener');
    });

    $('sla-policy-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await api('PATCH', '/api/sla-policy', {
          criticalDays: Number($('sla-critical').value),
          kevCriticalDays: Number($('sla-kev').value),
          highDays: Number($('sla-high').value),
          mediumDays: Number($('sla-medium').value)
        });
        showToast('SLA policy updated');
        await refreshAll();
      } catch (err) { showToast(err.message, true); }
    });

    $('btn-calc-cvss').addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/cvss/calculate', { vector: $('f-cvss-vector').value });
        $('cvss-preview').textContent = `CVSS v3.1 Base: ${res.baseScore} (${res.severity.toUpperCase()})`;
      } catch (err) {
        $('cvss-preview').textContent = err.message;
      }
    });

    $('create-finding-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await api('POST', '/api/findings', {
          assetId: $('f-asset').value,
          title: $('f-title').value,
          cvssVector: $('f-cvss-vector').value,
          epssScore: Number($('f-epss').value),
          cweId: $('f-cwe').value || null,
          isKev: $('f-kev').value === 'true',
          pocPayload: $('f-poc').value.trim() || undefined
        });
        $('f-title').value = '';
        $('f-poc').value = '';
        showToast('Vulnerability finding created');
        await refreshAll();
      } catch (err) { showToast(err.message, true); }
    });

    $('submit-fix-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const id = $('act-finding').value;
        await api('POST', `/api/findings/${encodeURIComponent(id)}/submit-fix`, {
          fixedBy: $('fix-by').value,
          commitSha: $('fix-sha').value,
          fixNotes: $('fix-notes').value
        });
        showToast('Fix submitted; finding ready for independent retest');
        await refreshAll();
      } catch (err) { showToast(err.message, true); }
    });

    $('retest-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const id = $('act-finding').value;
        const res = await api('POST', `/api/findings/${encodeURIComponent(id)}/retest`, {
          verifierEmail: $('ret-verifier').value,
          outcome: $('ret-outcome').value,
          notes: $('ret-notes').value
        });
        showToast(res.certificate ? `Retest PASSED! VFRR1 ${res.certificate.fingerprint}` : 'Retest recorded');
        await refreshAll();
      } catch (err) { showToast(err.message, true); }
    });

    $('filter-severity').addEventListener('change', renderFindings);
    $('filter-status').addEventListener('change', renderFindings);

    $('btn-load-sample-sarif').addEventListener('click', () => {
      const sample = {
        version: '2.1.0',
        runs: [{
          tool: {
            driver: {
              name: 'Semgrep',
              rules: [{
                id: 'js.sql-injection',
                shortDescription: { text: 'Unsanitized SQL query interpolation' },
                properties: { 'security-severity': '8.8', tags: ['CWE-89', 'security'] }
              }]
            }
          },
          results: [{
            ruleId: 'js.sql-injection',
            level: 'error',
            message: { text: 'User input concatenated directly into SQL query' },
            locations: [{ physicalLocation: { artifactLocation: { uri: 'src/payouts/repo.js' }, region: { startLine: 74 } } }]
          }]
        }]
      };
      $('sarif-json').value = JSON.stringify(sample, null, 2);
    });

    $('sarif-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const sarif = JSON.parse($('sarif-json').value);
        const res = await api('POST', '/api/ingest/sarif', {
          assetId: $('sarif-asset').value,
          engagementId: $('sarif-engagement').value || null,
          sarif
        });
        $('sarif-result').textContent = JSON.stringify(res.summary, null, 2);
        showToast(`SARIF ingested: ${res.summary.createdCount} new, ${res.summary.deduplicatedCount} deduped`);
        await refreshAll();
      } catch (err) { showToast(err.message, true); }
    });

    $('engagement-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await api('POST', '/api/engagements', {
          name: $('eng-name').value,
          vendorName: $('eng-vendor').value,
          leadPentesterEmail: $('eng-email').value,
          scopeAssetIds: [$('eng-scope').value]
        });
        $('eng-name').value = '';
        showToast('Pentest engagement created');
        await refreshAll();
      } catch (err) { showToast(err.message, true); }
    });

    $('portal-link-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const engId = $('pl-engagement').value;
        const res = await api('POST', `/api/engagements/${encodeURIComponent(engId)}/portal-link`, {
          pentesterEmail: $('pl-email').value,
          pin: $('pl-pin').value
        });
        $('portal-link-output').textContent = JSON.stringify({
          portalUrl: `${window.location.origin}${res.portalPath}`,
          pin: res.pin,
          jti: res.jti,
          expiresAt: res.expiresAt
        }, null, 2);
        showToast('Zero-leakage Pentester Portal link issued');
        await refreshAll();
      } catch (err) { showToast(err.message, true); }
    });

    $('engagements-tbody').addEventListener('click', async (e) => {
      const btn = e.target.closest('[data-revoke-jti]');
      if (!btn) return;
      try {
        await api('POST', '/api/portal/revoke', { jti: btn.dataset.revokeJti });
        showToast('Portal session revoked immediately');
        await refreshAll();
      } catch (err) { showToast(err.message, true); }
    });

    $('waiver-request-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await api('POST', '/api/waivers', {
          findingId: $('w-finding').value,
          durationDays: Number($('w-days').value),
          requesterEmail: $('w-requester').value,
          justification: $('w-justification').value,
          compensatingControls: $('w-controls').value,
          kevOverrideConfirmed: $('w-kev-override').value === 'true'
        });
        showToast('Risk acceptance waiver requested');
        await refreshAll();
      } catch (err) { showToast(err.message, true); }
    });

    $('waivers-tbody').addEventListener('click', async (e) => {
      const btn = e.target.closest('[data-approve-waiver]');
      if (!btn) return;
      try {
        const res = await api('POST', `/api/waivers/${encodeURIComponent(btn.dataset.approveWaiver)}/decision`, {
          decision: 'approve',
          approverEmail: 'ciso@acme.dev',
          notes: 'Approved via Studio dual-control gate'
        });
        showToast(`Approved waiver! VFRA1 ${res.certificate.fingerprint}`);
        await refreshAll();
      } catch (err) { showToast(err.message, true); }
    });

    $('cert-verify-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const res = await api('POST', '/api/certificates/verify', {
          certificate: $('verify-cert-input').value.trim()
        });
        $('cert-verify-result').textContent = JSON.stringify(res, null, 2);
      } catch (err) {
        $('cert-verify-result').textContent = `INVALID: ${err.message}`;
      }
    });

    $('asset-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await api('POST', '/api/assets', {
          name: $('a-name').value,
          exposure: $('a-exposure').value,
          tier: $('a-tier').value,
          ownerTeam: $('a-team').value
        });
        $('a-name').value = '';
        showToast('Asset registered');
        await refreshAll();
      } catch (err) { showToast(err.message, true); }
    });

    $('vault-store-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await api('POST', '/api/vault', {
          findingId: $('v-finding').value,
          title: $('v-title').value,
          payload: $('v-payload').value
        });
        $('v-payload').value = '';
        showToast('PoC encrypted & stored in AES-256-GCM vault');
        await refreshAll();
      } catch (err) { showToast(err.message, true); }
    });

    $('vault-tbody').addEventListener('click', async (e) => {
      const btn = e.target.closest('[data-decrypt-vault]');
      if (!btn) return;
      try {
        const res = await api('GET', `/api/vault/${encodeURIComponent(btn.dataset.decryptVault)}/decrypt`);
        $('vault-decrypt-output').textContent = JSON.stringify(res.item, null, 2);
        showToast('Vault artifact decrypted & audit logged');
      } catch (err) { showToast(err.message, true); }
    });

    $('btn-rotate-vault').addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/vault/rotate-key', {});
        showToast(`Rotated vault KEK -> ${res.activeVaultKid} (${res.rewrappedCount} blobs re-wrapped)`);
        await refreshAll();
      } catch (err) { showToast(err.message, true); }
    });

    $('webhook-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const res = await api('POST', '/api/webhooks', {
          name: $('wh-name').value,
          url: $('wh-url').value
        });
        showToast(`Webhook added. Secret: ${res.secret.slice(0, 14)}...`);
        await refreshAll();
      } catch (err) { showToast(err.message, true); }
    });

    $('btn-verify-audit').addEventListener('click', async () => {
      try {
        const res = await api('GET', '/api/audit/verify');
        $('audit-verify-box').textContent = JSON.stringify(res, null, 2);
        showToast(res.valid ? `Audit chain VERIFIED (${res.checked} entries)` : 'Audit chain TAMPERED', !res.valid);
      } catch (err) { showToast(err.message, true); }
    });

    $('btn-rotate-signing').addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/keys/rotate-signing', {});
        showToast(`Rotated Ed25519 signing key -> ${res.activeSigningKid}`);
        await refreshAll();
      } catch (err) { showToast(err.message, true); }
    });
  }

  async function init() {
    bindEvents();
    try {
      const boot = await api('GET', '/api/bootstrap-demo');
      state.demoKeys = boot.keys || {};
      state.apiKey = state.demoKeys.admin || '';
      $('api-key-input').value = state.apiKey;
      connectSse();
      await refreshAll();
    } catch (err) {
      showToast('Enter your API key in the sidebar to connect', true);
    }
  }

  init();
})();
