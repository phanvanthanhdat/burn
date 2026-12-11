(() => {
  const state = {
    apiKey: 'envguard-demo-admin-key',
    projects: [],
    selectedProjectId: null,
    selectedEnv: null,
    currentProjectDetail: null,
    lastDiff: null
  };

  const $ = (id) => document.getElementById(id);

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function toast(msg, isError = false) {
    const el = $('toast');
    el.textContent = msg;
    el.className = isError ? 'toast show err' : 'toast show';
    clearTimeout(el._t);
    el._t = setTimeout(() => { el.className = 'toast'; }, 3500);
  }

  async function api(method, url, body = null) {
    const headers = { 'x-api-key': state.apiKey };
    if (body !== null) headers['content-type'] = 'application/json';
    const res = await fetch(url, {
      method,
      headers,
      body: body !== null ? JSON.stringify(body) : undefined
    });
    const text = await res.text();
    let data = {};
    try { data = text ? JSON.parse(text) : {}; } catch { data = { raw: text }; }
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  async function downloadWithAuth(url, filename) {
    const res = await fetch(url, { headers: { 'x-api-key': state.apiKey } });
    if (!res.ok) throw new Error(`Download failed (${res.status})`);
    const blob = await res.blob();
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  }

  function openModal(title, html) {
    $('modalTitle').textContent = title;
    $('modalBody').innerHTML = html;
    $('modalBackdrop').classList.add('open');
  }

  function closeModal() {
    $('modalBackdrop').classList.remove('open');
  }

  // ---- BROWSER ZERO-KNOWLEDGE AES-256-GCM ENCRYPTION (Web Crypto) ----
  function bytesToBase64Url(bytes) {
    let bin = '';
    for (let i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  async function encryptClientZeroKnowledge(plaintext) {
    if (!window.crypto || !window.crypto.subtle) {
      throw new Error('Web Crypto API unavailable in this browser context');
    }
    const rawKey = window.crypto.getRandomValues(new Uint8Array(32));
    const iv = window.crypto.getRandomValues(new Uint8Array(12));
    const cryptoKey = await window.crypto.subtle.importKey('raw', rawKey, { name: 'AES-GCM' }, false, ['encrypt']);
    const encoded = new TextEncoder().encode(plaintext);
    const cipherBuf = await window.crypto.subtle.encrypt({ name: 'AES-GCM', iv }, cryptoKey, encoded);
    const envelope = JSON.stringify({
      zk: 'v1',
      alg: 'AES-256-GCM',
      iv: bytesToBase64Url(iv),
      ct: bytesToBase64Url(new Uint8Array(cipherBuf))
    });
    return {
      envelope,
      fragmentKey: bytesToBase64Url(rawKey)
    };
  }

  // ---- NAVIGATION ----
  function switchView(viewName) {
    document.querySelectorAll('.nav-btn').forEach((b) => b.classList.toggle('active', b.dataset.view === viewName));
    document.querySelectorAll('.view').forEach((v) => v.classList.toggle('active', v.id === `view-${viewName}`));
    if (viewName === 'dashboard') loadDashboard();
    if (viewName === 'vault') loadVault();
    if (viewName === 'diff') loadDiffSelectors();
    if (viewName === 'shares') loadShares();
    if (viewName === 'security') loadSecurityView();
  }

  // ---- DASHBOARD ----
  async function loadDashboard() {
    try {
      const [health, ov] = await Promise.all([
        fetch('/api/health').then((r) => r.json()),
        api('GET', '/api/overview')
      ]);

      $('healthPill').textContent = health.auditChainValid ? `KEK v${health.kekVersion} • Verified` : 'Chain Alert';
      $('healthPill').className = health.auditChainValid ? 'badge badge-ok' : 'badge badge-err';

      const k = ov.kpis;
      $('kpiGrid').innerHTML = [
        { label: 'Projects / Envs', val: `${k.projects} / ${k.environments}`, sub: 'Isolated per-project DEKs' },
        { label: 'Encrypted Secrets', val: k.totalSecrets, sub: 'AES-256-GCM + AAD bound' },
        { label: 'Overdue Rotations', val: k.overdueRotations, sub: `${k.dueSoonRotations} due within 14d`, tone: k.overdueRotations > 0 ? 'var(--danger)' : 'var(--accent)' },
        { label: 'Active Service Tokens', val: k.activeTokens, sub: 'Least-privilege CI/CD' },
        { label: 'Active Secret Drops', val: k.activeShares, sub: `${k.burnedShares} burned permanently` },
        { label: 'Audit Chain', val: k.auditChainValid ? 'VALID' : 'TAMPERED', sub: `${k.auditEntries} SHA-256 entries`, tone: k.auditChainValid ? 'var(--accent)' : 'var(--danger)' }
      ].map((c) => `
        <div class="kpi-card">
          <div class="kpi-label">${esc(c.label)}</div>
          <div class="kpi-value" style="${c.tone ? `color:${c.tone}` : ''}">${esc(c.val)}</div>
          <div class="kpi-sub">${esc(c.sub)}</div>
        </div>
      `).join('');

      $('radarBody').innerHTML = (ov.rotationRadar.items || []).slice(0, 12).map((r) => `
        <tr>
          <td><strong>${esc(r.projectSlug)}</strong><br><small style="color:var(--muted)">${esc(r.env)}</small></td>
          <td><code>${esc(r.key)}</code></td>
          <td>${esc(r.ageDays)}d / ${esc(r.rotationDays)}d</td>
          <td><span class="badge ${r.status === 'OVERDUE' ? 'badge-err' : r.status === 'DUE_SOON' ? 'badge-warn' : 'badge-ok'}">${esc(r.status)}</span></td>
        </tr>
      `).join('') || '<tr><td colspan="4" style="color:var(--muted)">No rotation-tracked secrets yet.</td></tr>';

      $('kekBadge').textContent = `KEK v${ov.keyring.activeKekVersion}`;
      $('keyringInfo').innerHTML = `
        Active Master Key Fingerprint: <code>${esc(ov.keyring.fingerprint)}</code><br>
        Last Rotated: <strong>${esc(new Date(ov.keyring.rotatedAt).toLocaleString())}</strong> (${esc(ov.keyring.historyCount)} rotation(s))<br>
        Audit Head Hash: <code>${esc((ov.auditVerification.headHash || '').slice(0, 24))}…</code>
      `;

      $('driftAlertsList').innerHTML = (ov.driftAlerts || []).length
        ? ov.driftAlerts.map((d) => `
            <div style="padding:8px 10px; background:rgba(245,158,11,0.1); border:1px solid rgba(245,158,11,0.3); border-radius:8px; margin-bottom:8px; font-size:12.5px;">
              <strong>${esc(d.projectName)}</strong> (${esc(d.pair)}):
              <span style="color:#fbbf24">${esc(d.missingInTarget)} missing in prod</span>, ${esc(d.extraInTarget)} extra in prod.
            </div>
          `).join('')
        : '<div style="font-size:12.5px; color:#34d399;">All environments structurally aligned.</div>';

      $('recentAuditList').innerHTML = (ov.recentAudit || []).slice(0, 6).map((e) => `
        <div style="padding:6px 0; border-bottom:1px solid var(--border); display:flex; justify-content:space-between; gap:8px;">
          <span><code>#${esc(e.seq)}</code> <strong>${esc(e.action)}</strong> <span style="color:var(--muted)">${esc(e.resourceId)}</span></span>
          <span style="color:var(--muted)">${esc(e.actor)}</span>
        </div>
      `).join('');
    } catch (err) {
      $('healthPill').textContent = 'Auth Error';
      $('healthPill').className = 'badge badge-err';
      toast(err.message, true);
    }
  }

  // ---- SECRET VAULT ----
  async function refreshProjects() {
    const res = await api('GET', '/api/projects');
    state.projects = res.projects || [];
    if (!state.selectedProjectId && state.projects.length) {
      state.selectedProjectId = state.projects[0].id;
    }
    if (state.selectedProjectId && !state.projects.some((p) => p.id === state.selectedProjectId)) {
      state.selectedProjectId = state.projects[0]?.id || null;
    }
  }

  async function loadVault() {
    try {
      await refreshProjects();
      const sel = $('vaultProjectSelect');
      sel.innerHTML = state.projects.map((p) => `<option value="${esc(p.id)}" ${p.id === state.selectedProjectId ? 'selected' : ''}>${esc(p.name)} (${esc(p.slug)})</option>`).join('');
      if (!state.selectedProjectId) {
        $('secretsBody').innerHTML = '<tr><td colspan="6">Create your first project to get started.</td></tr>';
        return;
      }
      const detail = await api('GET', `/api/projects/${encodeURIComponent(state.selectedProjectId)}`);
      state.currentProjectDetail = detail;
      if (!state.selectedEnv || !detail.environments.includes(state.selectedEnv)) {
        state.selectedEnv = detail.environments[0];
      }

      $('vaultEnvTabs').innerHTML = detail.environments.map((env) => `
        <button class="env-tab ${env === state.selectedEnv ? 'active' : ''}" data-env="${esc(env)}">${esc(env)} (${esc(detail.envCounts[env] || 0)})</button>
      `).join('');
      $('vaultEnvTabs').querySelectorAll('.env-tab').forEach((btn) => {
        btn.onclick = () => {
          state.selectedEnv = btn.dataset.env;
          loadVault();
        };
      });

      const list = await api('GET', `/api/projects/${encodeURIComponent(detail.id)}/envs/${encodeURIComponent(state.selectedEnv)}/secrets`);
      $('secretsBody').innerHTML = (list.secrets || []).map((s) => `
        <tr>
          <td>
            <code><strong>${esc(s.key)}</strong></code>
            ${s.note ? `<br><small style="color:var(--muted)">${esc(s.note)}</small>` : ''}
          </td>
          <td><code id="sec-val-${esc(s.key)}">${esc(s.maskedValue)}</code></td>
          <td><span class="badge badge-info">v${esc(s.version)}</span></td>
          <td><span class="badge ${s.rotation.status === 'OVERDUE' ? 'badge-err' : s.rotation.status === 'DUE_SOON' ? 'badge-warn' : 'badge-muted'}">${esc(s.rotation.status)}</span></td>
          <td style="font-size:12px; color:var(--muted)">${esc(new Date(s.updatedAt).toLocaleDateString())}</td>
          <td>
            <div class="row">
              <button class="btn btn-sm" data-reveal="${esc(s.key)}">Reveal</button>
              <button class="btn btn-sm" data-history="${esc(s.key)}">History (${esc(s.historyCount + 1)})</button>
              <button class="btn btn-sm btn-danger" data-del="${esc(s.key)}">Del</button>
            </div>
          </td>
        </tr>
      `).join('') || '<tr><td colspan="6" style="color:var(--muted)">No secrets in this environment yet.</td></tr>';

      $('secretsBody').querySelectorAll('[data-reveal]').forEach((b) => {
        b.onclick = async () => {
          const key = b.dataset.reveal;
          const res = await api('POST', `/api/projects/${encodeURIComponent(detail.id)}/envs/${encodeURIComponent(state.selectedEnv)}/secrets/${encodeURIComponent(key)}/reveal`, {});
          const cell = document.getElementById(`sec-val-${key}`);
          if (cell) cell.textContent = res.value;
          toast(`Revealed ${key} (audited in SHA-256 ledger)`);
        };
      });

      $('secretsBody').querySelectorAll('[data-history]').forEach((b) => {
        b.onclick = () => showHistoryModal(detail.id, state.selectedEnv, b.dataset.history);
      });

      $('secretsBody').querySelectorAll('[data-del]').forEach((b) => {
        b.onclick = async () => {
          const key = b.dataset.del;
          await api('DELETE', `/api/projects/${encodeURIComponent(detail.id)}/envs/${encodeURIComponent(state.selectedEnv)}/secrets/${encodeURIComponent(key)}`);
          toast(`Deleted ${key}`);
          loadVault();
        };
      });

      $('snapshotsBody').innerHTML = (detail.snapshots || []).slice().reverse().map((sn) => `
        <tr>
          <td><strong>${esc(sn.name)}</strong><br><small style="color:var(--muted)">${esc(sn.note || '')}</small></td>
          <td><span class="badge badge-muted">${esc(sn.env)}</span></td>
          <td>${esc(sn.keyCount)}</td>
          <td><button class="btn btn-sm" data-restore="${esc(sn.id)}">Restore</button></td>
        </tr>
      `).join('') || '<tr><td colspan="4" style="color:var(--muted)">No snapshots created yet.</td></tr>';

      $('snapshotsBody').querySelectorAll('[data-restore]').forEach((b) => {
        b.onclick = async () => {
          const res = await api('POST', `/api/projects/${encodeURIComponent(detail.id)}/snapshots/${encodeURIComponent(b.dataset.restore)}/restore`, {});
          toast(`Restored ${res.restored} keys (${res.removed} removed) in ${res.env}`);
          loadVault();
        };
      });
    } catch (err) {
      toast(err.message, true);
    }
  }

  async function showHistoryModal(projectId, env, key) {
    try {
      const hist = await api('GET', `/api/projects/${encodeURIComponent(projectId)}/envs/${encodeURIComponent(env)}/secrets/${encodeURIComponent(key)}/history`);
      const rows = hist.versions.map((v) => `
        <tr>
          <td><span class="badge ${v.current ? 'badge-ok' : 'badge-muted'}">v${esc(v.version)} ${v.current ? '(current)' : ''}</span></td>
          <td><code>${esc(v.fingerprint)}</code></td>
          <td>${esc(new Date(v.updatedAt).toLocaleString())}</td>
          <td>${esc(v.updatedBy)}</td>
          <td>${v.current ? '' : `<button class="btn btn-sm btn-primary" data-rb="${esc(v.version)}">Rollback</button>`}</td>
        </tr>
      `).join('');
      openModal(`Version History — ${key} (${env})`, `
        <div class="table-wrap"><table>
          <thead><tr><th>Version</th><th>HMAC Hash</th><th>Timestamp</th><th>Actor</th><th>Action</th></tr></thead>
          <tbody>${rows}</tbody>
        </table></div>
      `);
      $('modalBody').querySelectorAll('[data-rb]').forEach((btn) => {
        btn.onclick = async () => {
          await api('POST', `/api/projects/${encodeURIComponent(projectId)}/envs/${encodeURIComponent(env)}/secrets/${encodeURIComponent(key)}/rollback`, { version: Number(btn.dataset.rb) });
          closeModal();
          toast(`Rolled back ${key} to v${btn.dataset.rb}`);
          loadVault();
        };
      });
    } catch (err) {
      toast(err.message, true);
    }
  }

  // ---- DIFF VIEW ----
  async function loadDiffSelectors() {
    await refreshProjects();
    const sel = $('diffProjectSelect');
    sel.innerHTML = state.projects.map((p) => `<option value="${esc(p.id)}">${esc(p.name)}</option>`).join('');
    populateDiffEnvs();
  }

  function populateDiffEnvs() {
    const p = state.projects.find((x) => x.id === $('diffProjectSelect').value) || state.projects[0];
    if (!p) return;
    const opts = p.environments.map((e) => `<option value="${esc(e)}">${esc(e)}</option>`).join('');
    $('diffSourceEnv').innerHTML = opts;
    $('diffTargetEnv').innerHTML = opts;
    if (p.environments.length > 1) {
      $('diffSourceEnv').value = p.environments[0];
      $('diffTargetEnv').value = p.environments[p.environments.length - 1];
    }
  }

  async function runDiff() {
    try {
      const pid = $('diffProjectSelect').value;
      const src = $('diffSourceEnv').value;
      const tgt = $('diffTargetEnv').value;
      const mode = $('diffModeSelect').value;
      const d = await api('GET', `/api/projects/${encodeURIComponent(pid)}/diff?source=${encodeURIComponent(src)}&target=${encodeURIComponent(tgt)}&mode=${encodeURIComponent(mode)}`);
      state.lastDiff = d;
      $('diffSummary').innerHTML = `
        <span class="badge ${d.parityScore === 100 ? 'badge-ok' : 'badge-warn'}">Parity Score: ${esc(d.parityScore)}%</span>
        <span class="badge badge-ok">Identical: ${esc(d.summary.identical)}</span>
        <span class="badge badge-info">Different Values: ${esc(d.summary.different)}</span>
        <span class="badge badge-err">Missing in ${esc(tgt)}: ${esc(d.summary.missingInTarget)}</span>
        <span class="badge badge-warn">Extra in ${esc(tgt)}: ${esc(d.summary.extraInTarget)}</span>
      `;
      $('diffBody').innerHTML = d.rows.map((r) => {
        const cls = r.status === 'IDENTICAL' ? 'badge-ok' : r.status === 'VALUE_DIFFERS' ? 'badge-info' : r.status === 'MISSING_IN_TARGET' ? 'badge-err' : 'badge-warn';
        return `
          <tr>
            <td><code><strong>${esc(r.key)}</strong></code></td>
            <td><span class="badge ${cls}">${esc(r.status)}</span></td>
            <td><code>${esc(r.sourcePreview ?? '—')}</code> ${r.sourceFingerprint ? `<small style="color:var(--muted)">#${esc(r.sourceFingerprint.slice(0, 8))}</small>` : ''}</td>
            <td><code>${esc(r.targetPreview ?? '—')}</code> ${r.targetFingerprint ? `<small style="color:var(--muted)">#${esc(r.targetFingerprint.slice(0, 8))}</small>` : ''}</td>
          </tr>
        `;
      }).join('');
    } catch (err) {
      toast(err.message, true);
    }
  }

  // ---- SHARES VIEW ----
  async function loadShares() {
    try {
      const res = await api('GET', '/api/shares');
      $('sharesBody').innerHTML = (res.shares || []).map((s) => `
        <tr>
          <td><strong>${esc(s.title)}</strong><br><small style="color:var(--muted)"><code>${esc(s.id)}</code></small></td>
          <td>
            ${s.zeroKnowledgeClientKey ? '<span class="badge badge-ok">Zero-Knowledge #zk</span> ' : ''}
            ${s.passphraseProtected ? '<span class="badge badge-info">Passphrase</span>' : '<span class="badge badge-muted">AES-256-GCM</span>'}
          </td>
          <td>${esc(s.views)} / ${esc(s.maxViews)}</td>
          <td style="font-size:12px; color:var(--muted)">${esc(new Date(s.expiresAt).toLocaleString())}</td>
          <td><span class="badge ${s.status === 'ACTIVE' ? 'badge-ok' : 'badge-err'}">${esc(s.status)}</span></td>
          <td>
            <div class="row">
              ${s.status === 'ACTIVE' ? `<a class="btn btn-sm" target="_blank" href="/share/${esc(s.id)}">Open</a>` : ''}
              ${s.status === 'ACTIVE' ? `<button class="btn btn-sm btn-danger" data-burn="${esc(s.id)}">Burn Now</button>` : ''}
            </div>
          </td>
        </tr>
      `).join('') || '<tr><td colspan="6" style="color:var(--muted)">No ephemeral secret drops created yet.</td></tr>';

      $('sharesBody').querySelectorAll('[data-burn]').forEach((b) => {
        b.onclick = async () => {
          await api('DELETE', `/api/shares/${encodeURIComponent(b.dataset.burn)}`);
          toast('Secret drop permanently burned!');
          loadShares();
        };
      });
    } catch (err) {
      toast(err.message, true);
    }
  }

  // ---- SECURITY VIEW ----
  async function loadSecurityView() {
    try {
      await refreshProjects();
      $('tokProject').innerHTML = '<option value="*">All Projects (*)</option>' +
        state.projects.map((p) => `<option value="${esc(p.id)}">${esc(p.name)}</option>`).join('');

      const [toks, whs, aud] = await Promise.all([
        api('GET', '/api/tokens'),
        api('GET', '/api/webhooks'),
        api('GET', '/api/audit?limit=40')
      ]);

      $('tokensBody').innerHTML = (toks.tokens || []).map((t) => `
        <tr>
          <td><strong>${esc(t.name)}</strong></td>
          <td><code>${esc(t.prefix)}…</code></td>
          <td style="font-size:12px;">${esc((t.environments || []).join(','))} • ${esc((t.permissions || []).join(','))}</td>
          <td>${esc(t.useCount)}</td>
          <td>${t.active ? `<button class="btn btn-sm btn-danger" data-revtok="${esc(t.id)}">Revoke</button>` : '<span class="badge badge-err">REVOKED</span>'}</td>
        </tr>
      `).join('');

      $('tokensBody').querySelectorAll('[data-revtok]').forEach((b) => {
        b.onclick = async () => {
          await api('DELETE', `/api/tokens/${encodeURIComponent(b.dataset.revtok)}`);
          toast('Service token revoked');
          loadSecurityView();
        };
      });

      $('webhooksBody').innerHTML = (whs.webhooks || []).map((w) => `
        <tr>
          <td><strong>${esc(w.name)}</strong></td>
          <td><code style="font-size:11px;">${esc(w.url)}</code></td>
          <td>${esc((w.events || []).join(','))}</td>
          <td><button class="btn btn-sm btn-danger" data-delwh="${esc(w.id)}">Delete</button></td>
        </tr>
      `).join('') || '<tr><td colspan="4" style="color:var(--muted)">No webhooks configured.</td></tr>';

      $('webhooksBody').querySelectorAll('[data-delwh]').forEach((b) => {
        b.onclick = async () => {
          await api('DELETE', `/api/webhooks/${encodeURIComponent(b.dataset.delwh)}`);
          toast('Webhook removed');
          loadSecurityView();
        };
      });

      $('auditChainBadge').textContent = aud.verification.valid
        ? `SHA-256 Chain Valid (${aud.verification.checked} entries)`
        : `TAMPER DETECTED at seq #${aud.verification.brokenAtSeq}`;
      $('auditChainBadge').className = aud.verification.valid ? 'badge badge-ok' : 'badge badge-err';

      $('auditBody').innerHTML = (aud.entries || []).map((e) => `
        <tr>
          <td><code>#${esc(e.seq)}</code></td>
          <td style="font-size:12px; color:var(--muted)">${esc(new Date(e.timestamp).toLocaleString())}</td>
          <td>${esc(e.actor)}</td>
          <td><span class="badge badge-info">${esc(e.action)}</span></td>
          <td><code style="font-size:11.5px;">${esc(e.resourceId)}</code></td>
          <td><code style="font-size:11px; color:var(--muted)">${esc(e.hash.slice(0, 18))}…</code></td>
        </tr>
      `).join('');
    } catch (err) {
      toast(err.message, true);
    }
  }

  // ---- WIRE EVENTS ----
  document.querySelectorAll('.nav-btn').forEach((btn) => {
    btn.onclick = () => switchView(btn.dataset.view);
  });

  $('btnConnect').onclick = () => {
    state.apiKey = $('apiKeyInput').value.trim();
    toast('API key updated');
    loadDashboard();
  };

  $('btnCloseModal').onclick = closeModal;
  $('modalBackdrop').onclick = (e) => { if (e.target === $('modalBackdrop')) closeModal(); };

  $('btnRotateKek').onclick = async () => {
    try {
      const res = await api('POST', '/api/keyring/rotate', {});
      toast(`Rotated Master Key to KEK v${res.activeKekVersion} (${res.rewrappedProjects} project DEKs re-wrapped)`);
      loadDashboard();
    } catch (err) { toast(err.message, true); }
  };

  $('btnDownloadReport').onclick = () => downloadWithAuth('/api/reports/compliance.html', 'envguard-compliance-report.html').catch((e) => toast(e.message, true));
  $('btnDownloadRotationCsv').onclick = () => downloadWithAuth('/api/reports/rotation.csv', 'envguard-rotation-compliance.csv').catch((e) => toast(e.message, true));
  $('btnDownloadAuditCsv').onclick = () => downloadWithAuth('/api/reports/audit.csv', 'envguard-audit.csv').catch((e) => toast(e.message, true));
  $('btnDownloadForensic').onclick = () => downloadWithAuth('/api/reports/forensic.json', 'envguard-forensic-bundle.json').catch((e) => toast(e.message, true));

  $('vaultProjectSelect').onchange = () => {
    state.selectedProjectId = $('vaultProjectSelect').value;
    state.selectedEnv = null;
    loadVault();
  };

  $('btnSaveSecret').onclick = async () => {
    try {
      const key = $('newSecretKey').value.trim();
      const value = $('newSecretVal').value;
      const rotationDays = Number($('newSecretRot').value || 0);
      const note = $('newSecretNote').value.trim();
      await api('PUT', `/api/projects/${encodeURIComponent(state.selectedProjectId)}/envs/${encodeURIComponent(state.selectedEnv)}/secrets/${encodeURIComponent(key)}`, {
        value, rotationDays, note
      });
      $('newSecretKey').value = '';
      $('newSecretVal').value = '';
      $('newSecretNote').value = '';
      toast(`Encrypted & saved ${key}`);
      loadVault();
    } catch (err) { toast(err.message, true); }
  };

  $('btnExportEnv').onclick = async () => {
    try {
      const fmt = $('exportFormatSelect').value;
      const res = await api('GET', `/api/projects/${encodeURIComponent(state.selectedProjectId)}/envs/${encodeURIComponent(state.selectedEnv)}/export?format=${encodeURIComponent(fmt)}&resolve=true`);
      $('exportOutput').textContent = res.content;
      toast(`Exported ${res.keyCount} keys as ${fmt}`);
    } catch (err) { toast(err.message, true); }
  };

  $('btnCopyExport').onclick = () => {
    navigator.clipboard?.writeText($('exportOutput').textContent);
    toast('Copied exported content');
  };

  $('btnValidateSchema').onclick = async () => {
    try {
      const res = await api('POST', `/api/projects/${encodeURIComponent(state.selectedProjectId)}/envs/${encodeURIComponent(state.selectedEnv)}/validate`, {});
      const banner = $('schemaBanner');
      banner.style.display = 'block';
      banner.innerHTML = res.valid
        ? `<div class="badge badge-ok" style="padding:6px 12px;">Schema Valid: ${esc(res.passedCount)}/${esc(res.checkedRules)} rules passed</div>`
        : `<div style="background:rgba(239,68,68,0.14); border:1px solid rgba(239,68,68,0.35); border-radius:8px; padding:10px; font-size:12.5px;">
            <strong>Schema Violations (${esc(res.violationCount)}):</strong><br>
            ${res.violations.map((v) => `• <code>${esc(v.key)}</code>: ${esc(v.message)}`).join('<br>')}
          </div>`;
    } catch (err) { toast(err.message, true); }
  };

  $('btnSnapshot').onclick = async () => {
    try {
      const name = `snap-${state.selectedEnv}-${new Date().toISOString().slice(0, 16).replace(/[:T]/g, '-')}`;
      await api('POST', `/api/projects/${encodeURIComponent(state.selectedProjectId)}/snapshots`, { env: state.selectedEnv, name, note: 'Manual vault checkpoint' });
      toast(`Created snapshot ${name}`);
      loadVault();
    } catch (err) { toast(err.message, true); }
  };

  $('btnAddEnv').onclick = () => {
    openModal('Add New Environment', `
      <div class="field" style="margin-bottom:12px;"><label>Environment Name (e.g. qa, preview, dr)</label><input id="mEnvName" placeholder="qa"></div>
      <button class="btn btn-primary" id="mEnvSubmit">Create Environment</button>
    `);
    $('mEnvSubmit').onclick = async () => {
      try {
        await api('POST', `/api/projects/${encodeURIComponent(state.selectedProjectId)}/environments`, { name: $('mEnvName').value });
        closeModal();
        toast('Environment added');
        loadVault();
      } catch (err) { toast(err.message, true); }
    };
  };

  $('btnNewProjectModal').onclick = () => {
    openModal('Create Encrypted Project', `
      <div class="field" style="margin-bottom:10px;"><label>Project Name</label><input id="mProjName" placeholder="Nova Analytics API"></div>
      <div class="field" style="margin-bottom:10px;"><label>Client Name</label><input id="mProjClient" placeholder="Nova Corp"></div>
      <div class="field" style="margin-bottom:12px;"><label>Environments (comma-separated)</label><input id="mProjEnvs" value="development,staging,production"></div>
      <button class="btn btn-primary" id="mProjSubmit">Create Project + Mint 256-bit DEK</button>
    `);
    $('mProjSubmit').onclick = async () => {
      try {
        const created = await api('POST', '/api/projects', {
          name: $('mProjName').value,
          clientName: $('mProjClient').value,
          environments: $('mProjEnvs').value.split(',').map((s) => s.trim()).filter(Boolean)
        });
        state.selectedProjectId = created.id;
        closeModal();
        toast(`Created project ${created.name}`);
        loadVault();
      } catch (err) { toast(err.message, true); }
    };
  };

  $('btnImportModal').onclick = () => {
    openModal(`Bulk Import .env → ${state.selectedEnv}`, `
      <div class="field" style="margin-bottom:10px;">
        <label>Paste .env content (comments, quotes, export supported)</label>
        <textarea id="mImportText" rows="8" placeholder="API_KEY=...\nPORT=3000"></textarea>
      </div>
      <button class="btn btn-primary" id="mImportSubmit">Encrypt & Import</button>
    `);
    $('mImportSubmit').onclick = async () => {
      try {
        const res = await api('POST', `/api/projects/${encodeURIComponent(state.selectedProjectId)}/envs/${encodeURIComponent(state.selectedEnv)}/import`, {
          content: $('mImportText').value,
          overwrite: true
        });
        closeModal();
        toast(`Imported ${res.created} new, ${res.updated} updated (${res.scan.findings.length} hygiene finding(s))`);
        loadVault();
      } catch (err) { toast(err.message, true); }
    };
  };

  $('diffProjectSelect').onchange = populateDiffEnvs;
  $('btnRunDiff').onclick = runDiff;
  $('btnSyncMissing').onclick = async () => {
    try {
      const pid = $('diffProjectSelect').value;
      const source = $('diffSourceEnv').value;
      const target = $('diffTargetEnv').value;
      const res = await api('POST', `/api/projects/${encodeURIComponent(pid)}/diff/sync`, { source, target });
      toast(`Synced ${res.syncedCount} missing key(s) from ${source} → ${target}`);
      runDiff();
    } catch (err) { toast(err.message, true); }
  };

  $('btnRunRawScan').onclick = async () => {
    try {
      const res = await api('POST', '/api/scanner/scan', {
        content: $('scanTextarea').value,
        envName: $('scanEnvContext').value
      });
      $('scanScoreBadge').textContent = `Hygiene Score: ${res.hygieneScore}/100`;
      $('scanScoreBadge').className = res.hygieneScore >= 85 ? 'badge badge-ok' : res.hygieneScore >= 60 ? 'badge badge-warn' : 'badge badge-err';
      $('scanResultsList').innerHTML = (res.findings || []).length
        ? res.findings.map((f) => `
            <div style="padding:10px; border:1px solid var(--border); border-radius:8px; margin-bottom:8px; background:var(--bg);">
              <span class="badge ${f.severity === 'CRITICAL' ? 'badge-err' : f.severity === 'HIGH' ? 'badge-warn' : 'badge-info'}">${esc(f.severity)}</span>
              <code style="margin-left:6px;">${esc(f.key)}</code>
              <div style="margin-top:4px; color:var(--text);">${esc(f.message)}</div>
            </div>
          `).join('')
        : '<div style="color:#34d399; font-weight:600;">No leaks or weak secrets detected!</div>';
    } catch (err) { toast(err.message, true); }
  };

  $('btnCreateShare').onclick = async () => {
    try {
      let payload = $('sharePayload').value;
      if (!payload) return toast('Enter a secret payload first', true);
      const useZk = $('shareZkCheck').checked;
      let fragment = '';

      if (useZk && window.crypto && window.crypto.subtle) {
        const zk = await encryptClientZeroKnowledge(payload);
        payload = zk.envelope;
        fragment = `#zk=${zk.fragmentKey}`;
      }

      const created = await api('POST', '/api/shares', {
        title: $('shareTitle').value || 'One-Time Secret Drop',
        payload,
        passphrase: $('sharePassphrase').value,
        zeroKnowledgeClientKey: Boolean(fragment),
        maxViews: Number($('shareMaxViews').value || 1),
        ttlMinutes: Number($('shareTtl').value || 60)
      });

      const fullUrl = `${window.location.origin}${created.sharePath}${fragment}`;
      $('shareGeneratedUrl').value = fullUrl;
      $('shareOpenLink').href = fullUrl;
      $('shareCreatedBox').style.display = 'block';
      $('sharePayload').value = '';
      $('sharePassphrase').value = '';
      toast('Burn-after-read secret drop created!');
      loadShares();
    } catch (err) { toast(err.message, true); }
  };

  $('btnCopyShareUrl').onclick = () => {
    navigator.clipboard?.writeText($('shareGeneratedUrl').value);
    toast('Copied ephemeral share URL');
  };

  $('btnMintToken').onclick = async () => {
    try {
      const res = await api('POST', '/api/tokens', {
        name: $('tokName').value,
        projectId: $('tokProject').value,
        environments: $('tokEnvs').value.split(',').map((s) => s.trim()).filter(Boolean),
        permissions: $('tokPerms').value.split(',').map((s) => s.trim()).filter(Boolean)
      });
      $('mintedTokenBox').style.display = 'block';
      $('mintedTokenBox').textContent = `Copy now (shown once):\n${res.plainToken}`;
      $('tokName').value = '';
      toast('Scoped service token minted');
      loadSecurityView();
    } catch (err) { toast(err.message, true); }
  };

  $('btnAddWebhook').onclick = async () => {
    try {
      await api('POST', '/api/webhooks', { name: $('whName').value, url: $('whUrl').value, events: ['*'] });
      $('whName').value = '';
      $('whUrl').value = '';
      toast('Webhook registered');
      loadSecurityView();
    } catch (err) { toast(err.message, true); }
  };

  $('btnVerifyChain').onclick = async () => {
    try {
      const v = await api('GET', '/api/audit/verify');
      toast(v.valid ? `Audit chain verified (${v.checked} SHA-256 links intact)` : `Tampering detected at seq ${v.brokenAtSeq}`, !v.valid);
      loadSecurityView();
    } catch (err) { toast(err.message, true); }
  };

  // Boot
  loadDashboard();
})();
