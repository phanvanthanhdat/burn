(function () {
  const $ = (id) => document.getElementById(id);
  let activeWorkspaceId = null;
  let workspacesCache = [];
  let sseSource = null;

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function showToast(msg) {
    const el = $('toast');
    el.textContent = msg;
    el.classList.add('show');
    clearTimeout(showToast._t);
    showToast._t = setTimeout(() => el.classList.remove('show'), 3200);
  }

  function apiKey() {
    return $('apiKeyInput').value.trim();
  }

  async function apiFetch(path, options = {}) {
    const headers = {
      'X-API-Key': apiKey(),
      ...(options.body ? { 'Content-Type': 'application/json' } : {}),
      ...(options.headers || {})
    };
    const res = await fetch(path, {
      ...options,
      headers,
      body: options.body ? JSON.stringify(options.body) : undefined
    });
    const text = await res.text();
    let json = {};
    try { json = text ? JSON.parse(text) : {}; } catch { json = { raw: text }; }
    if (!res.ok) throw new Error(json.error || `HTTP ${res.status}`);
    return json;
  }

  function wsQuery(prefix = '?') {
    return activeWorkspaceId ? `${prefix}workspaceId=${encodeURIComponent(activeWorkspaceId)}` : '';
  }

  function switchView(name) {
    document.querySelectorAll('.view').forEach((v) => v.classList.remove('active'));
    document.querySelectorAll('#navMenu button').forEach((b) => b.classList.remove('active'));
    const viewEl = $(`view-${name}`);
    if (viewEl) viewEl.classList.add('active');
    const navBtn = document.querySelector(`#navMenu button[data-view="${name}"]`);
    if (navBtn) {
      navBtn.classList.add('active');
      $('pageTitle').textContent = navBtn.textContent.replace(/^\d+\.\s*/, '');
    }
  }

  function connectSse() {
    if (sseSource) sseSource.close();
    const qs = `apiKey=${encodeURIComponent(apiKey())}${activeWorkspaceId ? `&workspaceId=${encodeURIComponent(activeWorkspaceId)}` : ''}`;
    sseSource = new EventSource(`/api/stream?${qs}`);
    sseSource.addEventListener('connected', () => {
      $('sseStatus').textContent = 'Live Telemetry: Connected (SSE Real-Time)';
    });
    ['booking.created', 'booking.rescheduled', 'booking.cancelled', 'routing.submitted'].forEach((ev) => {
      sseSource.addEventListener(ev, () => {
        showToast(`Live event: ${ev}`);
        refreshAll();
      });
    });
    sseSource.onerror = () => {
      $('sseStatus').textContent = 'Live Telemetry: Reconnecting...';
    };
  }

  async function loadWorkspaces() {
    const data = await apiFetch('/api/workspaces');
    workspacesCache = data.workspaces || [];
    const sel = $('workspaceSelect');
    sel.innerHTML = workspacesCache
      .map((w) => `<option value="${esc(w.id)}">${esc(w.name)} (${esc(w.slug)})</option>`)
      .join('');
    if (!activeWorkspaceId && workspacesCache[0]) activeWorkspaceId = workspacesCache[0].id;
    if (activeWorkspaceId) sel.value = activeWorkspaceId;
    const activeWs = workspacesCache.find((w) => w.id === activeWorkspaceId) || workspacesCache[0];
    if (activeWs) {
      $('openPortalLink').href = `/portal?workspace=${encodeURIComponent(activeWs.slug)}`;
      $('widgetSnippetBox').textContent = `<script src="${window.location.origin}/widget/${activeWs.widgetKey}.js" defer></script>`;
    }
  }

  async function loadDashboard() {
    const { analytics } = await apiFetch(`/api/analytics${wsQuery()}`);
    const s = analytics.summary;
    const f = analytics.funnel;
    $('dashboardKpis').innerHTML = [
      ['Active Bookings', s.activeBookings],
      ['RR Fairness Index', s.roundRobinFairnessIndex],
      ['Qualified Leads', `${f.qualifiedLeads} / ${f.routingSubmissions}`],
      ['No-Show Rate', `${s.noShowRatePct}%`],
      ['Booked Minutes', `${s.totalBookedMinutes}m`],
      ['Gross Revenue', `$${(s.grossRevenueCents / 100).toFixed(2)}`]
    ]
      .map(([lbl, val]) => `<div class="kpi"><div class="label">${esc(lbl)}</div><div class="value">${esc(val)}</div></div>`)
      .join('');

    $('utilizationTableBody').innerHTML = (analytics.hosts || [])
      .map(
        (h) => `<tr>
          <td><strong>${esc(h.name)}</strong><div class="muted">${esc(h.email)}</div></td>
          <td>${esc(h.timeZone)}</td>
          <td>${esc(h.weight)}x</td>
          <td>${esc(h.activeBookings)}</td>
          <td>${esc(h.completed)} / ${esc(h.noShow)}</td>
          <td>${esc(h.minutesBooked)}m</td>
          <td>${esc(h.targetSharePct)}% target vs ${esc(h.actualSharePct)}% actual</td>
        </tr>`
      )
      .join('') || '<tr><td colspan="7" class="muted">No hosts found</td></tr>';

    $('eventPerfTableBody').innerHTML = (analytics.eventTypes || [])
      .map(
        (et) => `<tr>
          <td><strong>${esc(et.title)}</strong><div class="muted">${esc(et.slug)}</div></td>
          <td><span class="badge badge-mode">${esc(et.assignmentMode)}</span></td>
          <td>${esc(et.durationMinutes)}m</td>
          <td>${esc(et.activeBookings)} / ${esc(et.totalBookings)}</td>
          <td>$${(et.revenueCents / 100).toFixed(2)}</td>
        </tr>`
      )
      .join('') || '<tr><td colspan="5" class="muted">No event types found</td></tr>';
  }

  async function loadBookings() {
    const st = $('bookingStatusFilter').value;
    const qs = `${wsQuery()}${st ? `${activeWorkspaceId ? '&' : '?'}status=${encodeURIComponent(st)}` : ''}`;
    const { bookings } = await apiFetch(`/api/bookings${qs}`);
    $('bookingsTableBody').innerHTML = (bookings || [])
      .map(
        (b) => `<tr>
          <td><code>${esc(b.id)}</code><div class="muted">${esc(b.eventTypeId)}</div></td>
          <td><strong>${esc(b.inviteeName)}</strong><div class="muted">${esc(b.inviteeEmail)}</div></td>
          <td>${esc(b.startAt)}</td>
          <td>${esc((b.hostIds || [b.hostId]).join(', '))}</td>
          <td>
            <span class="badge badge-${esc(b.status)}">${esc(b.status)}</span>
            <span class="badge badge-${esc(b.attendanceStatus)}">${esc(b.attendanceStatus)}</span>
          </td>
          <td class="row">
            ${b.status === 'pending' ? `<button class="btn btn-ok btn-sm" data-act="confirm" data-id="${esc(b.id)}">Confirm</button>` : ''}
            ${b.status === 'pending' ? `<button class="btn btn-danger btn-sm" data-act="decline" data-id="${esc(b.id)}">Decline</button>` : ''}
            ${b.status === 'confirmed' ? `<button class="btn btn-ghost btn-sm" data-act="complete" data-id="${esc(b.id)}">Done</button>` : ''}
            ${b.status === 'confirmed' ? `<button class="btn btn-ghost btn-sm" data-act="noshow" data-id="${esc(b.id)}">No-Show</button>` : ''}
            ${b.status !== 'cancelled' && b.status !== 'declined' ? `<button class="btn btn-danger btn-sm" data-act="cancel" data-id="${esc(b.id)}">Cancel</button>` : ''}
            <button class="btn btn-ghost btn-sm" data-act="ics" data-id="${esc(b.id)}">.ics</button>
          </td>
        </tr>`
      )
      .join('') || '<tr><td colspan="6" class="muted">No bookings found</td></tr>';
  }

  async function loadEventTypes() {
    const { eventTypes } = await apiFetch(`/api/event-types${wsQuery()}`);
    const ws = workspacesCache.find((w) => w.id === activeWorkspaceId) || workspacesCache[0];
    $('eventTypesTableBody').innerHTML = (eventTypes || [])
      .map(
        (et) => `<tr>
          <td><strong>${esc(et.title)}</strong><div class="muted">${esc(et.slug)}</div></td>
          <td><span class="badge badge-mode">${esc(et.assignmentMode)}</span><div class="muted">${esc(et.roundRobinStrategy)}</div></td>
          <td>${esc(et.durationMinutes)}m (buf -${esc(et.bufferBeforeMinutes)}/+${esc(et.bufferAfterMinutes)}m)</td>
          <td><a href="/book/${encodeURIComponent(ws?.slug || 'acme-rev')}/${encodeURIComponent(et.slug)}" target="_blank" style="color:#a5b4fc">Open Booking Link</a></td>
        </tr>`
      )
      .join('') || '<tr><td colspan="4" class="muted">No event types</td></tr>';
  }

  async function loadHostsAndSchedules() {
    const [{ hosts }, { schedules }] = await Promise.all([
      apiFetch(`/api/hosts${wsQuery()}`),
      apiFetch(`/api/schedules${wsQuery()}`)
    ]);
    const ws = workspacesCache.find((w) => w.id === activeWorkspaceId) || workspacesCache[0];
    $('hostsTableBody').innerHTML = (hosts || [])
      .map(
        (h) => `<tr>
          <td><strong>${esc(h.name)}</strong><div class="muted">${esc(h.email)} • ${esc(h.id)}</div></td>
          <td>${esc(h.timeZone)}</td>
          <td>${esc(h.weight)}x</td>
          <td><a href="/feeds/${encodeURIComponent(ws?.slug || 'acme-rev')}/${encodeURIComponent(h.slug)}.ics" target="_blank" style="color:#a5b4fc">Subscribe .ics</a></td>
        </tr>`
      )
      .join('') || '<tr><td colspan="4" class="muted">No hosts</td></tr>';

    $('busyHostSelect').innerHTML = (hosts || [])
      .map((h) => `<option value="${esc(h.id)}">${esc(h.name)} (${esc(h.timeZone)})</option>`)
      .join('');

    $('schedulesList').innerHTML = (schedules || [])
      .map((s) => `<div style="margin-bottom:8px"><strong>${esc(s.name)}</strong> (${esc(s.timeZone)}) ${s.isDefault ? '<span class="badge badge-mode">Default</span>' : ''}</div>`)
      .join('') || 'No schedules';
  }

  async function loadRouting() {
    const { routingForms } = await apiFetch(`/api/routing-forms${wsQuery()}`);
    const ws = workspacesCache.find((w) => w.id === activeWorkspaceId) || workspacesCache[0];
    $('routingFormsList').innerHTML = (routingForms || [])
      .map(
        (rf) => `<div style="padding:10px;border:1px solid var(--border);border-radius:8px;margin-bottom:8px">
          <div class="row" style="justify-content:space-between">
            <strong>${esc(rf.name)}</strong>
            <a href="/portal?workspace=${encodeURIComponent(ws?.slug || 'acme-rev')}&route=${encodeURIComponent(rf.slug)}" target="_blank" style="color:#a5b4fc;font-size:12px">Open Public Form</a>
          </div>
          <div class="muted">${esc(rf.description || '')} • ${esc((rf.rules || []).length)} routing rules</div>
        </div>`
      )
      .join('') || '<div class="muted">No routing forms</div>';

    $('simFormSelect').innerHTML = (routingForms || [])
      .map((rf) => `<option value="${esc(rf.id)}">${esc(rf.name)}</option>`)
      .join('');
  }

  async function loadWebhooks() {
    const [{ webhooks }, { deliveries }] = await Promise.all([
      apiFetch(`/api/webhooks${wsQuery()}`),
      apiFetch(`/api/webhook-deliveries${wsQuery()}`)
    ]);
    $('webhooksList').innerHTML = (webhooks || [])
      .map(
        (w) => `<div class="row" style="justify-content:space-between;padding:8px 0;border-bottom:1px solid var(--border)">
          <div><strong>${esc(w.name)}</strong> <span class="badge badge-mode">${esc(w.format)}</span><div class="muted">${esc(w.url)}</div></div>
          <div class="row">
            <button class="btn btn-ghost btn-sm" data-wh-rot="${esc(w.id)}">Rotate Secret</button>
            <button class="btn btn-danger btn-sm" data-wh-del="${esc(w.id)}">Delete</button>
          </div>
        </div>`
      )
      .join('') || '<div class="muted">No webhooks registered</div>';

    $('deliveriesTableBody').innerHTML = (deliveries || [])
      .slice(0, 20)
      .map(
        (d) => `<tr>
          <td><code>${esc(d.event)}</code></td>
          <td><span class="badge badge-${esc(d.status)}">${esc(d.status)}</span></td>
          <td>${esc(d.statusCode || 0)}</td>
          <td class="muted">${esc(d.createdAt)}</td>
          <td><button class="btn btn-ghost btn-sm" data-wh-replay="${esc(d.id)}">Replay</button></td>
        </tr>`
      )
      .join('') || '<tr><td colspan="5" class="muted">No deliveries yet</td></tr>';
  }

  async function loadSecurityAndAudit() {
    const [{ apiKeys }, { entries }] = await Promise.all([
      apiFetch('/api/api-keys'),
      apiFetch(`/api/audit${wsQuery()}`)
    ]);
    $('apiKeysTableBody').innerHTML = (apiKeys || [])
      .map(
        (k) => `<tr>
          <td>${esc(k.name)}</td>
          <td><span class="badge badge-mode">${esc(k.role)}</span></td>
          <td><code>${esc(k.prefix)}...</code></td>
          <td>${k.revoked ? '<span class="badge badge-cancelled">Revoked</span>' : '<span class="badge badge-confirmed">Active</span>'}</td>
          <td>${!k.revoked ? `<button class="btn btn-danger btn-sm" data-key-revoke="${esc(k.id)}">Revoke</button>` : ''}</td>
        </tr>`
      )
      .join('');

    $('auditTableBody').innerHTML = (entries || [])
      .slice(0, 40)
      .map(
        (a) => `<tr>
          <td>${esc(a.seq)}</td>
          <td class="muted">${esc(a.timestamp)}</td>
          <td>${esc(a.actor)}</td>
          <td><code>${esc(a.action)}</code></td>
          <td class="muted">${esc(a.entityType)} ${esc(a.entityId || '')}</td>
          <td><code>${esc(String(a.hash || '').slice(0, 14))}...</code></td>
        </tr>`
      )
      .join('');
  }

  async function refreshAll() {
    try {
      await loadWorkspaces();
      await Promise.all([
        loadDashboard(),
        loadBookings(),
        loadEventTypes(),
        loadHostsAndSchedules(),
        loadRouting(),
        loadWebhooks(),
        loadSecurityAndAudit()
      ]);
    } catch (err) {
      showToast(`Error: ${err.message}`);
    }
  }

  // Navigation
  $('navMenu').addEventListener('click', (e) => {
    const btn = e.target.closest('button[data-view]');
    if (btn) switchView(btn.dataset.view);
  });

  $('workspaceSelect').addEventListener('change', (e) => {
    activeWorkspaceId = e.target.value;
    connectSse();
    refreshAll();
  });

  $('bookingStatusFilter').addEventListener('change', loadBookings);
  $('btnRefreshAll').addEventListener('click', refreshAll);

  $('btnRunTick').addEventListener('click', async () => {
    try {
      const r = await apiFetch('/api/system/tick', { method: 'POST', body: {} });
      showToast(`Tick complete: ${r.expiredHolds} holds expired, ${r.remindersDispatched} reminders sent`);
      refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  // Booking actions
  $('bookingsTableBody').addEventListener('click', async (e) => {
    const btn = e.target.closest('button[data-act]');
    if (!btn) return;
    const id = btn.dataset.id;
    const act = btn.dataset.act;
    try {
      if (act === 'confirm') await apiFetch(`/api/bookings/${encodeURIComponent(id)}/confirm`, { method: 'POST', body: {} });
      else if (act === 'decline') await apiFetch(`/api/bookings/${encodeURIComponent(id)}/decline`, { method: 'POST', body: { reason: 'Declined in studio' } });
      else if (act === 'cancel') await apiFetch(`/api/bookings/${encodeURIComponent(id)}/cancel`, { method: 'POST', body: { reason: 'Cancelled in studio' } });
      else if (act === 'complete') await apiFetch(`/api/bookings/${encodeURIComponent(id)}/attendance`, { method: 'PATCH', body: { attendanceStatus: 'completed' } });
      else if (act === 'noshow') await apiFetch(`/api/bookings/${encodeURIComponent(id)}/attendance`, { method: 'PATCH', body: { attendanceStatus: 'no_show' } });
      else if (act === 'ics') {
        window.open(`/api/bookings/${encodeURIComponent(id)}/ics?apiKey=${encodeURIComponent(apiKey())}`, '_blank');
        return;
      }
      showToast(`Booking ${act} succeeded`);
      refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  $('btnCreateEventType').addEventListener('click', async () => {
    try {
      const rawHosts = $('etHostIds').value.trim();
      const hostIds = rawHosts ? rawHosts.split(',').map((s) => s.trim()).filter(Boolean) : undefined;
      await apiFetch('/api/event-types', {
        method: 'POST',
        body: {
          workspaceId: activeWorkspaceId,
          title: $('etTitle').value.trim(),
          durationMinutes: Number($('etDuration').value || 30),
          assignmentMode: $('etMode').value,
          bufferBeforeMinutes: Number($('etBufBefore').value || 0),
          bufferAfterMinutes: Number($('etBufAfter').value || 0),
          priceCents: Number($('etPriceCents').value || 0),
          hostIds
        }
      });
      $('etTitle').value = '';
      showToast('Event type created');
      refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  $('btnCreateHost').addEventListener('click', async () => {
    try {
      await apiFetch('/api/hosts', {
        method: 'POST',
        body: {
          workspaceId: activeWorkspaceId,
          name: $('hostName').value.trim(),
          email: $('hostEmail').value.trim(),
          timeZone: $('hostTz').value.trim(),
          weight: Number($('hostWeight').value || 1)
        }
      });
      $('hostName').value = '';
      $('hostEmail').value = '';
      showToast('Host added');
      refreshAll();
    } catch (err) {
      showToast(err.message);
    }
  });

  $('btnImportIcs').addEventListener('click', async () => {
    try {
      const hostId = $('busyHostSelect').value;
      const r = await apiFetch(`/api/hosts/${encodeURIComponent(hostId)}/import-ics`, {
        method: 'POST',
        body: { ics: $('icsImportInput').value }
      });
      showToast(`Imported ${r.imported} busy block(s) from .ics`);
      $('icsImportInput').value = '';
    } catch (err) {
      showToast(err.message);
    }
  });

  $('btnRunSim').addEventListener('click', async () => {
    try {
      const formId = $('simFormSelect').value;
      const answers = JSON.parse($('simAnswersJson').value);
      const r = await apiFetch(`/api/routing-forms/${encodeURIComponent(formId)}/simulate`, {
        method: 'POST',
        body: { answers }
      });
      $('simResultBox').textContent = JSON.stringify(r, null, 2);
    } catch (err) {
      $('simResultBox').textContent = `Simulation Error: ${err.message}`;
    }
  });

  $('btnCreateWebhook').addEventListener('click', async () => {
    try {
      await apiFetch('/api/webhooks', {
        method: 'POST',
        body: {
          workspaceId: activeWorkspaceId,
          name: $('whName').value.trim(),
          url: $('whUrl').value.trim(),
          format: $('whFormat').value
        }
      });
      $('whName').value = '';
      $('whUrl').value = '';
      showToast('Webhook registered');
      loadWebhooks();
    } catch (err) {
      showToast(err.message);
    }
  });

  $('webhooksList').addEventListener('click', async (e) => {
    const rot = e.target.closest('button[data-wh-rot]');
    const del = e.target.closest('button[data-wh-del]');
    try {
      if (rot) {
        const r = await apiFetch(`/api/webhooks/${encodeURIComponent(rot.dataset.whRot)}/rotate-secret`, { method: 'POST', body: {} });
        showToast(`Secret rotated: ${r.secret.slice(0, 14)}...`);
        loadWebhooks();
      } else if (del) {
        await apiFetch(`/api/webhooks/${encodeURIComponent(del.dataset.whDel)}`, { method: 'DELETE' });
        showToast('Webhook deleted');
        loadWebhooks();
      }
    } catch (err) {
      showToast(err.message);
    }
  });

  $('deliveriesTableBody').addEventListener('click', async (e) => {
    const btn = e.target.closest('button[data-wh-replay]');
    if (!btn) return;
    try {
      await apiFetch(`/api/webhook-deliveries/${encodeURIComponent(btn.dataset.whReplay)}/replay`, { method: 'POST', body: {} });
      showToast('Webhook replayed');
      loadWebhooks();
    } catch (err) {
      showToast(err.message);
    }
  });

  function openExport(path) {
    const sep = path.includes('?') ? '&' : '?';
    window.open(`${path}${sep}apiKey=${encodeURIComponent(apiKey())}`, '_blank');
  }
  $('btnExportBookingsCsv').addEventListener('click', () => openExport(`/api/exports/bookings.csv${wsQuery()}`));
  $('btnExportUtilCsv').addEventListener('click', () => openExport(`/api/exports/utilization.csv${wsQuery()}`));
  $('btnExportHtml').addEventListener('click', () => openExport(`/api/exports/report.html${wsQuery()}`));
  $('btnExportForensic').addEventListener('click', () => openExport(`/api/exports/forensic.json${wsQuery()}`));

  $('btnCreateKey').addEventListener('click', async () => {
    try {
      const r = await apiFetch('/api/api-keys', {
        method: 'POST',
        body: { name: $('keyName').value.trim(), role: $('keyRole').value, workspaceId: activeWorkspaceId }
      });
      $('newKeyBanner').style.display = 'block';
      $('newKeyBanner').textContent = `New Secret Key (copy now): ${r.secretKey}`;
      $('keyName').value = '';
      loadSecurityAndAudit();
    } catch (err) {
      showToast(err.message);
    }
  });

  $('apiKeysTableBody').addEventListener('click', async (e) => {
    const btn = e.target.closest('button[data-key-revoke]');
    if (!btn) return;
    try {
      await apiFetch(`/api/api-keys/${encodeURIComponent(btn.dataset.keyRevoke)}/revoke`, { method: 'POST', body: {} });
      showToast('API key revoked');
      loadSecurityAndAudit();
    } catch (err) {
      showToast(err.message);
    }
  });

  $('btnSavePin').addEventListener('click', async () => {
    try {
      await apiFetch(`/api/workspaces/${encodeURIComponent(activeWorkspaceId)}`, {
        method: 'PATCH',
        body: { portalPin: $('portalPinInput').value.trim() || null }
      });
      showToast('Workspace portal PIN updated');
    } catch (err) {
      showToast(err.message);
    }
  });

  $('btnMintPortalToken').addEventListener('click', async () => {
    try {
      const r = await apiFetch('/api/portal-tokens', {
        method: 'POST',
        body: { workspaceId: activeWorkspaceId }
      });
      $('portalLinkBox').style.display = 'block';
      $('portalLinkBox').textContent = `${window.location.origin}${r.portalUrl} (JTI: ${r.jti})`;
    } catch (err) {
      showToast(err.message);
    }
  });

  $('btnVerifyAudit').addEventListener('click', async () => {
    try {
      const { verification } = await apiFetch('/api/audit/verify');
      $('auditVerifyBanner').textContent = verification.valid
        ? `VERIFIED OK — ${verification.checked} entries intact (Head ${String(verification.headHash).slice(0, 16)}...)`
        : `TAMPER DETECTED: ${verification.reason}`;
      showToast(verification.valid ? 'Audit chain valid' : 'Audit tamper detected!');
    } catch (err) {
      showToast(err.message);
    }
  });

  connectSse();
  refreshAll();
})();
