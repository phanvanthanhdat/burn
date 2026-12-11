(() => {
  const state = {
    apiKey: 'fv_dev_master_key_2026',
    activeView: 'overview',
    forms: [],
    sse: null
  };

  const VIEW_TITLES = {
    overview: 'Overview & Conversion Funnel',
    forms: 'Forms, Schema Studio & 1-Line Embeds',
    leads: 'AES-256-GCM Encrypted Lead Vault Inbox',
    spam: 'Zero-CAPTCHA Anti-Spam Shield',
    workflows: 'Zero-Eval Conditional Workflow Router',
    security: 'Vault Keys, Client Portals, RBAC & Webhooks',
    audit: 'Tamper-Evident SHA-256 Audit & Compliance'
  };

  const $ = (id) => document.getElementById(id);

  function esc(s) {
    return String(s ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function toast(msg, type = 'info') {
    const el = document.createElement('div');
    el.className = `toast ${type}`;
    el.textContent = msg;
    $('toastArea').appendChild(el);
    setTimeout(() => el.remove(), 3800);
  }

  async function apiFetch(pathname, { method = 'GET', body = undefined } = {}) {
    const headers = { Authorization: `Bearer ${state.apiKey}` };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const resp = await fetch(pathname, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined
    });
    const data = await resp.json().catch(() => ({}));
    if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
    return data;
  }

  async function downloadFile(pathname, filename) {
    const resp = await fetch(pathname, { headers: { Authorization: `Bearer ${state.apiKey}` } });
    if (!resp.ok) throw new Error(`Export failed (${resp.status})`);
    const blob = await resp.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  }

  async function openHtmlReport(pathname) {
    const resp = await fetch(pathname, { headers: { Authorization: `Bearer ${state.apiKey}` } });
    if (!resp.ok) throw new Error(`Report failed (${resp.status})`);
    const html = await resp.text();
    const win = window.open('', '_blank');
    if (win) {
      win.document.write(html);
      win.document.close();
    }
  }

  function connectSse() {
    if (state.sse) state.sse.close();
    const es = new EventSource(`/api/stream?apiKey=${encodeURIComponent(state.apiKey)}`);
    state.sse = es;
    const appendLog = (evtName, raw) => {
      const pre = $('sseLog');
      const line = `[${new Date().toLocaleTimeString()}] ${evtName}: ${raw}`;
      pre.textContent = pre.textContent.startsWith('Waiting') ? line : `${line}\n${pre.textContent}`.slice(0, 4000);
    };
    es.addEventListener('connected', (e) => appendLog('connected', e.data));
    es.addEventListener('submission.created', (e) => {
      appendLog('submission.created', e.data);
      refreshCurrentView();
    });
    es.addEventListener('submission.spam_quarantined', (e) => {
      appendLog('submission.spam_quarantined', e.data);
      refreshCurrentView();
    });
    es.addEventListener('submission.status_changed', (e) => appendLog('submission.status_changed', e.data));
    es.addEventListener('key.rotated', (e) => appendLog('key.rotated', e.data));
  }

  function populateFormSelects() {
    const opts = state.forms.map((f) => `<option value="${esc(f.id)}">${esc(f.name)} (${esc(f.clientName)})</option>`).join('');
    $('embedFormSelect').innerHTML = opts;
    $('portalFormSelect').innerHTML = opts;
    $('simFormId').innerHTML = `<option value="">Any Form</option>${opts}`;
    $('wfFormId').innerHTML = `<option value="">All Forms</option>${opts}`;
    $('leadFilterForm').innerHTML = `<option value="">All Forms</option>${opts}`;
    $('tokFormPin').innerHTML = `<option value="">All Forms</option>${opts}`;
    updateEmbedSnippet();
  }

  function updateEmbedSnippet() {
    const id = $('embedFormSelect').value;
    const form = state.forms.find((f) => f.id === id);
    if (!form) {
      $('embedSnippet').textContent = 'Create a form first.';
      return;
    }
    const origin = window.location.origin;
    $('embedSnippet').textContent =
      `<!-- 1-Line Drop-In Widget -->\n<div data-formvault-embed="${form.formKey}"></div>\n<script src="${origin}/widget/${form.formKey}.js" defer></script>\n\n<!-- Or Headless Endpoint -->\nPOST ${origin}/f/${form.formKey}`;
  }

  async function loadOverview() {
    const data = await apiFetch('/api/overview');
    const t = data.totals;
    $('overviewKpis').innerHTML = [
      { label: 'Active Forms', val: `${t.activeForms} / ${t.forms}`, sub: `${t.workflowRules} active rules` },
      { label: 'Clean Leads', val: t.cleanLeads, sub: `${t.submissions} total submissions` },
      { label: 'Spam Quarantined', val: t.quarantinedSpam, sub: `${t.spamBlockRatePct}% block rate` },
      { label: 'Vault Key Version', val: `v${t.activeVaultKeyVersion}`, sub: `${t.piiShredded} PII erased` },
      { label: 'Audit Chain', val: data.auditIntegrity.valid ? 'VERIFIED' : 'TAMPERED', sub: `${data.auditIntegrity.checked} SHA-256 entries` }
    ]
      .map(
        (k) => `<div class="card" style="margin:0"><div class="kpi-label">${esc(k.label)}</div><div class="kpi-value">${esc(k.val)}</div><div class="kpi-sub">${esc(k.sub)}</div></div>`
      )
      .join('');

    $('funnelBox').innerHTML = Object.entries(data.funnel || {})
      .map(([k, v]) => `<span class="badge badge-${esc(k)}" style="margin:0 6px 6px 0">${esc(k)}: ${v}</span>`)
      .join('');
    $('utmBox').innerHTML = Object.entries(data.utmSources || {})
      .map(([k, v]) => `<span class="badge badge-tag" style="margin:0 6px 6px 0">${esc(k)}: ${v}</span>`)
      .join('');

    $('perFormBody').innerHTML = (data.perForm || [])
      .map(
        (f) => `<tr><td><strong>${esc(f.name)}</strong></td><td>${esc(f.clientName)}</td><td>${f.clean}</td><td>${f.quarantined}</td><td>${f.won}</td></tr>`
      )
      .join('');
  }

  async function loadForms() {
    const data = await apiFetch('/api/forms');
    state.forms = data.forms || [];
    populateFormSelects();
    $('formsTableBody').innerHTML = state.forms
      .map((f) => {
        const piiCount = (f.fields || []).filter((fld) => fld.pii).length;
        const nextStatus = f.status === 'active' ? 'paused' : 'active';
        return `<tr>
          <td><strong>${esc(f.name)}</strong><div class="brand-sub">${esc(f.id)}</div></td>
          <td>${esc(f.clientName)}</td>
          <td><code>/f/${esc(f.formKey)}</code></td>
          <td>${(f.fields || []).length} fields (${piiCount} AES-256-GCM PII)</td>
          <td><span class="badge badge-${esc(f.status)}">${esc(f.status)}</span></td>
          <td><button class="btn btn-secondary btn-sm btn-toggle-form" data-id="${esc(f.id)}" data-next="${nextStatus}">${nextStatus === 'paused' ? 'Pause' : 'Resume'}</button></td>
        </tr>`;
      })
      .join('');

    document.querySelectorAll('.btn-toggle-form').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          await apiFetch(`/api/forms/${encodeURIComponent(btn.dataset.id)}`, {
            method: 'PUT',
            body: { status: btn.dataset.next }
          });
          toast(`Form status set to ${btn.dataset.next}`, 'success');
          await loadForms();
        } catch (err) {
          toast(err.message, 'error');
        }
      });
    });
  }

  async function loadLeads() {
    const params = new URLSearchParams({ verdict: 'clean', decrypt: 'true' });
    if ($('leadFilterForm').value) params.set('formId', $('leadFilterForm').value);
    if ($('leadFilterStatus').value) params.set('status', $('leadFilterStatus').value);
    if ($('leadFilterSearch').value.trim()) params.set('q', $('leadFilterSearch').value.trim());

    const data = await apiFetch(`/api/submissions?${params.toString()}`);
    $('leadsTableBody').innerHTML = (data.submissions || [])
      .map((s) => {
        const kv = Object.entries(s.data || {})
          .map(([k, v]) => `<div><span class="brand-sub">${esc(k)}:</span> ${esc(v)}</div>`)
          .join('');
        const tags = (s.tags || []).map((t) => `<span class="badge badge-tag">${esc(t)}</span>`).join('');
        const utm = s.utm?.source ? `<div class="brand-sub">UTM: ${esc(s.utm.source)}</div>` : '';
        return `<tr>
          <td><strong>${esc(s.id)}</strong>${s.piiShredded ? ' <span class="badge badge-revoked">PII ERASED</span>' : ''}${kv}</td>
          <td>${esc(s.formName)}</td>
          <td>
            <select class="lead-status-sel" data-id="${esc(s.id)}" style="margin-bottom:6px">
              ${['new', 'contacted', 'qualified', 'won', 'lost', 'archived']
                .map((st) => `<option value="${st}" ${s.status === st ? 'selected' : ''}>${st}</option>`)
                .join('')}
            </select>
            <div class="brand-sub">Owner: ${esc(s.assignee || 'Unassigned')}</div>
          </td>
          <td>${tags}${utm}</td>
          <td class="btn-group">
            <button class="btn btn-secondary btn-sm btn-mark-spam" data-id="${esc(s.id)}">Mark Spam</button>
            <button class="btn btn-danger btn-sm btn-shred-pii" data-id="${esc(s.id)}">Shred PII</button>
          </td>
        </tr>`;
      })
      .join('') || '<tr><td colspan="5">No matching leads.</td></tr>';

    document.querySelectorAll('.lead-status-sel').forEach((sel) => {
      sel.addEventListener('change', async () => {
        try {
          await apiFetch(`/api/submissions/${encodeURIComponent(sel.dataset.id)}`, {
            method: 'PATCH',
            body: { status: sel.value }
          });
          toast(`Updated lead ${sel.dataset.id} to ${sel.value}`, 'success');
        } catch (err) {
          toast(err.message, 'error');
        }
      });
    });

    document.querySelectorAll('.btn-mark-spam').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          await apiFetch(`/api/submissions/${encodeURIComponent(btn.dataset.id)}/reclassify`, {
            method: 'POST',
            body: { verdict: 'quarantined' }
          });
          toast('Moved to Spam Quarantine', 'success');
          await loadLeads();
        } catch (err) {
          toast(err.message, 'error');
        }
      });
    });

    document.querySelectorAll('.btn-shred-pii').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          await apiFetch(`/api/submissions/${encodeURIComponent(btn.dataset.id)}/shred-pii`, {
            method: 'POST',
            body: { reason: 'studio_gdpr_erasure' }
          });
          toast('Encrypted PII permanently shredded', 'success');
          await loadLeads();
        } catch (err) {
          toast(err.message, 'error');
        }
      });
    });
  }

  async function loadSpam() {
    const data = await apiFetch('/api/submissions?verdict=quarantined&decrypt=false');
    $('spamTableBody').innerHTML = (data.submissions || [])
      .map((s) => {
        const reasons = (s.spamReasons || []).map((r) => `<div><code>${esc(r.rule)}</code> (+${r.weight})</div>`).join('');
        return `<tr>
          <td><strong>${esc(s.id)}</strong><div class="brand-sub">${new Date(s.createdAt).toLocaleString()}</div></td>
          <td>${esc(s.formName)}</td>
          <td><span class="badge badge-quarantined">Score ${s.spamScore}/100</span>${reasons}</td>
          <td><code>${esc(JSON.stringify(s.data).slice(0, 120))}</code></td>
          <td><button class="btn btn-success btn-sm btn-rescue-ham" data-id="${esc(s.id)}">Rescue as Clean Lead</button></td>
        </tr>`;
      })
      .join('') || '<tr><td colspan="5">No quarantined spam submissions.</td></tr>';

    document.querySelectorAll('.btn-rescue-ham').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          await apiFetch(`/api/submissions/${encodeURIComponent(btn.dataset.id)}/reclassify`, {
            method: 'POST',
            body: { verdict: 'clean' }
          });
          toast('Submission rescued & workflows triggered!', 'success');
          await loadSpam();
        } catch (err) {
          toast(err.message, 'error');
        }
      });
    });
  }

  async function loadWorkflows() {
    const data = await apiFetch('/api/workflows');
    $('workflowsTableBody').innerHTML = (data.rules || [])
      .map((r) => {
        const conds = (r.conditions || []).map((c) => `<code>${esc(c.field)} ${esc(c.op)} ${esc(c.value)}</code>`).join(' &amp; ');
        const acts = (r.actions || []).map((a) => `<span class="badge badge-tag">${esc(a.type)}:${esc(a.tag || a.assignee || a.webhookId || 'reply')}</span>`).join('');
        return `<tr>
          <td><strong>${esc(r.name)}</strong><div class="brand-sub">${esc(r.formId || 'All Forms')}</div></td>
          <td>${conds || 'Always'}</td>
          <td>${acts}</td>
          <td>${r.hitCount || 0}</td>
          <td><button class="btn btn-danger btn-sm btn-del-wf" data-id="${esc(r.id)}">Delete</button></td>
        </tr>`;
      })
      .join('') || '<tr><td colspan="5">No workflow rules defined.</td></tr>';

    document.querySelectorAll('.btn-del-wf').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          await apiFetch(`/api/workflows/${encodeURIComponent(btn.dataset.id)}`, { method: 'DELETE' });
          toast('Workflow rule deleted', 'success');
          await loadWorkflows();
        } catch (err) {
          toast(err.message, 'error');
        }
      });
    });
  }

  async function loadSecurity() {
    const [keysData, tokData, whData, delData] = await Promise.all([
      apiFetch('/api/keys'),
      apiFetch('/api/tokens').catch(() => ({ tokens: [] })),
      apiFetch('/api/webhooks'),
      apiFetch('/api/webhooks/deliveries')
    ]);

    $('keysTableBody').innerHTML = (keysData.keys || [])
      .map(
        (k) => `<tr><td>v${k.version}</td><td><code>${esc(k.keyId)}</code></td><td><code>${esc(k.fingerprint)}</code></td><td><span class="badge badge-${k.status === 'active' ? 'active' : 'paused'}">${esc(k.status)}</span></td></tr>`
      )
      .join('');

    $('tokensTableBody').innerHTML = (tokData.tokens || [])
      .map(
        (t) => `<tr>
          <td>${esc(t.name)}</td>
          <td><code>${esc(t.role)}</code></td>
          <td><code>${esc(t.prefix)}…</code></td>
          <td><span class="badge badge-${esc(t.status)}">${esc(t.status)}</span></td>
          <td>${t.status === 'active' ? `<button class="btn btn-danger btn-sm btn-rev-tok" data-id="${esc(t.id)}">Revoke</button>` : '-'}</td>
        </tr>`
      )
      .join('') || '<tr><td colspan="5">No scoped tokens issued yet.</td></tr>';

    document.querySelectorAll('.btn-rev-tok').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          await apiFetch(`/api/tokens/${encodeURIComponent(btn.dataset.id)}/revoke`, { method: 'POST', body: {} });
          toast('Token revoked', 'success');
          await loadSecurity();
        } catch (err) {
          toast(err.message, 'error');
        }
      });
    });

    $('webhooksTableBody').innerHTML = (whData.webhooks || [])
      .map(
        (w) => `<tr>
          <td><strong>${esc(w.name)}</strong></td>
          <td><code>${esc(w.format)}</code></td>
          <td><code>${esc(w.url)}</code></td>
          <td class="btn-group">
            <button class="btn btn-secondary btn-sm btn-rot-wh" data-id="${esc(w.id)}">Rotate</button>
            <button class="btn btn-danger btn-sm btn-del-wh" data-id="${esc(w.id)}">Delete</button>
          </td>
        </tr>`
      )
      .join('') || '<tr><td colspan="4">No webhooks configured.</td></tr>';

    document.querySelectorAll('.btn-rot-wh').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          const r = await apiFetch(`/api/webhooks/${encodeURIComponent(btn.dataset.id)}/rotate`, { method: 'POST', body: {} });
          toast(`Secret rotated: ${r.secret.slice(0, 14)}...`, 'success');
          await loadSecurity();
        } catch (err) {
          toast(err.message, 'error');
        }
      });
    });

    document.querySelectorAll('.btn-del-wh').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          await apiFetch(`/api/webhooks/${encodeURIComponent(btn.dataset.id)}`, { method: 'DELETE' });
          toast('Webhook deleted', 'success');
          await loadSecurity();
        } catch (err) {
          toast(err.message, 'error');
        }
      });
    });

    $('deliveriesTableBody').innerHTML = (delData.deliveries || [])
      .slice(0, 20)
      .map(
        (d) => `<tr>
          <td><code>${esc(d.event)}</code></td>
          <td><span class="badge badge-${d.ok ? 'active' : 'revoked'}">${d.ok ? `HTTP ${d.statusCode}` : esc(d.error || 'FAIL')}</span></td>
          <td>${d.durationMs}ms</td>
          <td><button class="btn btn-secondary btn-sm btn-replay-del" data-id="${esc(d.id)}">Replay</button></td>
        </tr>`
      )
      .join('') || '<tr><td colspan="4">No deliveries recorded yet.</td></tr>';

    document.querySelectorAll('.btn-replay-del').forEach((btn) => {
      btn.addEventListener('click', async () => {
        try {
          await apiFetch(`/api/webhooks/deliveries/${encodeURIComponent(btn.dataset.id)}/replay`, { method: 'POST', body: {} });
          toast('Delivery replayed', 'success');
          await loadSecurity();
        } catch (err) {
          toast(err.message, 'error');
        }
      });
    });
  }

  async function loadAudit() {
    const data = await apiFetch('/api/audit?limit=80');
    $('auditTableBody').innerHTML = (data.entries || [])
      .map(
        (e) => `<tr><td>#${e.seq}</td><td>${new Date(e.timestamp).toLocaleString()}</td><td><code>${esc(e.action)}</code></td><td>${esc(e.actor)}</td><td><code>${esc(String(e.hash).slice(0, 18))}…</code></td></tr>`
      )
      .join('');
  }

  async function refreshCurrentView() {
    try {
      if (state.forms.length === 0) await loadForms();
      if (state.activeView === 'overview') await loadOverview();
      else if (state.activeView === 'forms') await loadForms();
      else if (state.activeView === 'leads') await loadLeads();
      else if (state.activeView === 'spam') await loadSpam();
      else if (state.activeView === 'workflows') await loadWorkflows();
      else if (state.activeView === 'security') await loadSecurity();
      else if (state.activeView === 'audit') await loadAudit();
    } catch (err) {
      toast(err.message, 'error');
    }
  }

  // Navigation
  document.querySelectorAll('#navMenu button').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('#navMenu button').forEach((b) => b.classList.remove('active'));
      document.querySelectorAll('.view').forEach((v) => v.classList.remove('active'));
      btn.classList.add('active');
      state.activeView = btn.dataset.view;
      $(`view-${state.activeView}`).classList.add('active');
      $('viewTitle').textContent = VIEW_TITLES[state.activeView] || 'FormVault';
      refreshCurrentView();
    });
  });

  // Event bindings
  $('btnApplyKey').addEventListener('click', () => {
    state.apiKey = $('apiKeyInput').value.trim();
    state.forms = [];
    connectSse();
    refreshCurrentView();
    toast('API key applied', 'success');
  });
  $('btnRefreshAll').addEventListener('click', refreshCurrentView);
  $('embedFormSelect').addEventListener('change', updateEmbedSnippet);

  $('btnRunSweep').addEventListener('click', async () => {
    try {
      const r = await apiFetch('/api/maintenance/sweep', { method: 'POST', body: {} });
      toast(`Retention sweep completed: ${r.shreddedCount} expired records shredded`, 'success');
      await loadOverview();
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  $('createFormForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const fields = JSON.parse($('fFieldsJson').value);
      const allowedOrigins = $('fOrigins').value.split(',').map((s) => s.trim()).filter(Boolean);
      const res = await apiFetch('/api/forms', {
        method: 'POST',
        body: {
          name: $('fName').value.trim(),
          clientName: $('fClient').value.trim() || 'Internal',
          retentionDays: Number($('fRetention').value) || 180,
          allowedOrigins,
          fields
        }
      });
      toast(`Form created: ${res.form.formKey}`, 'success');
      $('fName').value = '';
      await loadForms();
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  $('btnTestSubmit').addEventListener('click', async () => {
    const form = state.forms.find((f) => f.id === $('embedFormSelect').value);
    if (!form) return;
    try {
      const resp = await fetch(`/f/${encodeURIComponent(form.formKey)}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify({
          full_name: 'Studio Test Lead',
          email: `lead.${Date.now()}@acme-prospect.io`,
          company: 'TestCorp',
          budget: 35000,
          website: 'https://testcorp.example',
          service: 'CRO Redesign',
          severity: 'high',
          subject: 'Studio test submission',
          details: 'Testing encrypted vault ingest',
          utm_source: 'studio-demo'
        })
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || 'Submit failed');
      toast(`Submitted clean lead: ${data.submissionId}`, 'success');
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  $('btnTestSpam').addEventListener('click', async () => {
    const form = state.forms.find((f) => f.id === $('embedFormSelect').value);
    if (!form) return;
    try {
      const resp = await fetch(`/f/${encodeURIComponent(form.formKey)}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify({
          full_name: 'Spam Bot',
          email: `bot.${Date.now()}@mailinator.com`,
          company: 'SpamCo',
          budget: 100,
          website: 'https://spam.example',
          service: 'SEO Audit',
          severity: 'low',
          subject: 'Buy cheap viagra',
          details: 'Buy cheap viagra https://a.ex https://b.ex https://c.ex https://d.ex',
          _gotcha: 'bot-trap'
        })
      });
      const data = await resp.json();
      toast(`Simulated bot caught silently (ID: ${data.submissionId || 'blocked'})`, 'success');
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  $('btnFilterLeads').addEventListener('click', loadLeads);
  $('btnExportLeadsCsv').addEventListener('click', () => {
    const formId = $('leadFilterForm').value;
    const qs = formId ? `?formId=${encodeURIComponent(formId)}` : '';
    downloadFile(`/api/exports/submissions.csv${qs}`, 'formvault-submissions.csv').catch((e) => toast(e.message, 'error'));
  });

  $('createWorkflowForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const actions = [];
      if ($('wfTag').value.trim()) actions.push({ type: 'tag', tag: $('wfTag').value.trim() });
      if ($('wfAssignee').value.trim() || $('wfStatus').value) {
        actions.push({ type: 'assign', assignee: $('wfAssignee').value.trim() || undefined, status: $('wfStatus').value || undefined });
      }
      await apiFetch('/api/workflows', {
        method: 'POST',
        body: {
          name: $('wfName').value.trim(),
          formId: $('wfFormId').value || null,
          conditions: [{ field: $('wfField').value.trim(), op: $('wfOp').value, value: $('wfValue').value }],
          actions
        }
      });
      toast('Workflow rule created', 'success');
      $('wfName').value = '';
      await loadWorkflows();
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  $('btnSimulateWf').addEventListener('click', async () => {
    try {
      const payload = JSON.parse($('simPayload').value);
      const res = await apiFetch('/api/workflows/simulate', {
        method: 'POST',
        body: { formId: $('simFormId').value || null, payload }
      });
      $('simOutput').textContent = JSON.stringify(res, null, 2);
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  $('btnRotateKey').addEventListener('click', async () => {
    try {
      const res = await apiFetch('/api/keys/rotate', { method: 'POST', body: {} });
      toast(`Vault rotated to AES-256-GCM key v${res.activeKey.version}`, 'success');
      await loadSecurity();
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  $('btnIssuePortalLink').addEventListener('click', async () => {
    try {
      const res = await apiFetch('/api/portal/link', {
        method: 'POST',
        body: {
          formId: $('portalFormSelect').value,
          clientLabel: $('portalClientLabel').value.trim() || 'Client',
          pin: $('portalPin').value.trim() || undefined
        }
      });
      const fullUrl = `${window.location.origin}${res.portalPath}`;
      $('portalLinkOut').textContent = `Portal URL: ${fullUrl}\nJTI: ${res.jti}\nPIN Required: ${res.requiresPin}\nExpires: ${res.expiresAt}`;
      $('revokeJtiInput').value = res.jti;
      toast('Signed Client Portal link issued', 'success');
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  $('btnRevokePortal').addEventListener('click', async () => {
    try {
      const jti = $('revokeJtiInput').value.trim();
      await apiFetch('/api/portal/revoke', { method: 'POST', body: { jti } });
      toast(`Portal JTI ${jti} revoked immediately`, 'success');
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  $('btnCreateToken').addEventListener('click', async () => {
    try {
      const formPin = $('tokFormPin').value;
      const res = await apiFetch('/api/tokens', {
        method: 'POST',
        body: {
          name: $('tokName').value.trim() || 'Scoped Token',
          role: $('tokRole').value,
          allowedFormIds: formPin ? [formPin] : null
        }
      });
      $('newTokenOut').style.display = 'block';
      $('newTokenOut').textContent = `Copy once (never shown again):\n${res.token}`;
      toast('Scoped API token issued', 'success');
      await loadSecurity();
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  $('btnCreateWebhook').addEventListener('click', async () => {
    try {
      const res = await apiFetch('/api/webhooks', {
        method: 'POST',
        body: {
          name: $('whName').value.trim() || 'Webhook',
          url: $('whUrl').value.trim(),
          format: $('whFormat').value
        }
      });
      toast(`Webhook created (secret: ${res.secret.slice(0, 14)}...)`, 'success');
      $('whName').value = '';
      $('whUrl').value = '';
      await loadSecurity();
    } catch (err) {
      toast(err.message, 'error');
    }
  });

  $('btnVerifyAudit').addEventListener('click', async () => {
    try {
      const res = await apiFetch('/api/audit/verify');
      $('auditVerifyOut').textContent = JSON.stringify(res, null, 2);
      toast(res.valid ? 'SHA-256 audit chain verified!' : 'Audit chain tampering detected!', res.valid ? 'success' : 'error');
    } catch (err) {
      toast(err.message, 'error');
    }
  });
  $('btnExportAuditCsv').addEventListener('click', () => downloadFile('/api/exports/audit.csv', 'formvault-audit.csv'));
  $('btnExportReportHtml').addEventListener('click', () => openHtmlReport('/api/exports/report.html'));
  $('btnExportForensic').addEventListener('click', () => downloadFile('/api/exports/forensic.json', 'formvault-forensic.json'));

  connectSse();
  loadForms().then(loadOverview);
})();
