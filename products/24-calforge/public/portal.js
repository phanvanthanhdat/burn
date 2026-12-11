(function () {
  const $ = (id) => document.getElementById(id);
  const params = new URLSearchParams(window.location.search);
  const pathMatch = window.location.pathname.match(/^\/book\/([^/]+)\/([^/]+)$/);

  let workspaceSlug = pathMatch ? decodeURIComponent(pathMatch[1]) : (params.get('workspace') || 'acme-rev');
  let selectedEventSlug = pathMatch ? decodeURIComponent(pathMatch[2]) : (params.get('event') || null);
  let selectedRouteSlug = params.get('route') || null;
  let preferredHostId = params.get('hostId') || null;
  let routingSubmissionId = null;
  const manageToken = params.get('manageToken') || null;
  const portalToken = params.get('portalToken') || null;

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

  function todayYmd(offsetDays = 1) {
    const d = new Date(Date.now() + offsetDays * 86400000);
    return d.toISOString().slice(0, 10);
  }

  async function pubFetch(path, options = {}) {
    const res = await fetch(path, {
      ...options,
      headers: {
        ...(options.body ? { 'Content-Type': 'application/json' } : {}),
        ...(options.headers || {})
      },
      body: options.body ? JSON.stringify(options.body) : undefined
    });
    const json = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(json.error || `HTTP ${res.status}`);
    return json;
  }

  async function renderManageView() {
    const root = $('portalRoot');
    try {
      const { workspace, booking } = await pubFetch(`/api/public/manage/${encodeURIComponent(manageToken)}`);
      if (workspace?.name) $('portalBrandName').textContent = workspace.name;
      $('portalSubtitle').textContent = 'Self-Service Booking Management';

      root.innerHTML = `<div class="card">
        <h2>${esc(booking.eventTypeTitle)} <span class="badge badge-${esc(booking.status)}">${esc(booking.status)}</span></h2>
        <p class="muted">Booking ID: <code>${esc(booking.id)}</code> • Invitee: ${esc(booking.inviteeName)} (${esc(booking.inviteeEmail)})</p>
        <p><strong>Scheduled Time (UTC):</strong> ${esc(booking.startAt)} → ${esc(booking.endAt)}</p>
        <p><strong>Location:</strong> ${esc(booking.locationValue || 'Video Call')}</p>
        <div class="row" style="margin-top:14px">
          <a class="btn btn-ok" href="/api/public/manage/${encodeURIComponent(manageToken)}/ics">Download .ics Calendar Invite</a>
          <button class="btn btn-danger" id="btnCancelBooking">Cancel Booking</button>
        </div>
        <div style="margin-top:18px;border-top:1px solid var(--border);padding-top:14px">
          <h3>Reschedule to Another Slot</h3>
          <div class="row">
            <div class="field"><label>New Start ISO (UTC)</label><input id="reschedStartAt" placeholder="2026-12-10T15:00:00.000Z" /></div>
            <button class="btn" id="btnRescheduleBooking" style="margin-top:14px">Reschedule</button>
          </div>
        </div>
      </div>`;

      $('btnCancelBooking').addEventListener('click', async () => {
        try {
          await pubFetch(`/api/public/manage/${encodeURIComponent(manageToken)}/cancel`, {
            method: 'POST',
            body: { reason: 'Cancelled via self-service portal' }
          });
          showToast('Booking cancelled');
          renderManageView();
        } catch (err) {
          showToast(err.message);
        }
      });

      $('btnRescheduleBooking').addEventListener('click', async () => {
        try {
          await pubFetch(`/api/public/manage/${encodeURIComponent(manageToken)}/reschedule`, {
            method: 'POST',
            body: { startAt: $('reschedStartAt').value.trim(), inviteeTimeZone: $('tzSelect').value }
          });
          showToast('Booking rescheduled');
          renderManageView();
        } catch (err) {
          showToast(err.message);
        }
      });
    } catch (err) {
      root.innerHTML = `<div class="card"><h2>Unable to open booking</h2><p class="muted">${esc(err.message)}</p></div>`;
    }
  }

  async function renderClientSchedulePortal(pin = null) {
    const root = $('portalRoot');
    try {
      const data = await pubFetch('/api/portal/session', {
        method: 'POST',
        body: { token: portalToken, pin }
      });
      $('portalBrandName').textContent = data.workspace.name;
      $('portalSubtitle').textContent = 'Zero-Leakage Client Schedule Overview';
      root.innerHTML = `<div class="kpi-grid">
        <div class="kpi"><div class="label">Active Bookings</div><div class="value">${esc(data.summary.activeBookings)}</div></div>
        <div class="kpi"><div class="label">Completed</div><div class="value">${esc(data.summary.completed)}</div></div>
        <div class="kpi"><div class="label">Fairness Index</div><div class="value">${esc(data.summary.roundRobinFairnessIndex)}</div></div>
      </div>
      <div class="card">
        <h2>Scheduled Sessions</h2>
        <table>
          <thead><tr><th>Event</th><th>Invitee</th><th>Start (UTC)</th><th>Status</th></tr></thead>
          <tbody>${(data.bookings || []).map((b) => `<tr>
            <td>${esc(b.eventTypeTitle)}</td>
            <td>${esc(b.inviteeName)} <span class="muted">(${esc(b.inviteeEmailMasked)})</span></td>
            <td>${esc(b.startAt)}</td>
            <td><span class="badge badge-${esc(b.status)}">${esc(b.status)}</span></td>
          </tr>`).join('') || '<tr><td colspan="4" class="muted">No bookings</td></tr>'}</tbody>
        </table>
      </div>`;
    } catch (err) {
      if (String(err.message).toLowerCase().includes('pin')) {
        root.innerHTML = `<div class="card">
          <h2>Workspace Portal PIN Required</h2>
          <div class="row">
            <div class="field"><label>Enter PIN</label><input id="clientPinInput" type="password" /></div>
            <button class="btn" id="btnUnlockPortal" style="margin-top:14px">Unlock Portal</button>
          </div>
        </div>`;
        $('btnUnlockPortal').addEventListener('click', () => renderClientSchedulePortal($('clientPinInput').value.trim()));
      } else {
        root.innerHTML = `<div class="card"><h2>Portal Access Denied</h2><p class="muted">${esc(err.message)}</p></div>`;
      }
    }
  }

  async function renderBookingWorkspace() {
    const root = $('portalRoot');
    const data = await pubFetch(`/api/public/workspaces/${encodeURIComponent(workspaceSlug)}`);
    $('portalBrandName').textContent = data.workspace.name;

    if (selectedRouteSlug) {
      const form = (data.routingForms || []).find((rf) => rf.slug === selectedRouteSlug || rf.id === selectedRouteSlug);
      if (form) {
        root.innerHTML = `<div class="card">
          <h2>${esc(form.name)}</h2>
          <p class="muted">${esc(form.description)}</p>
          <div id="routeFields">${(form.fields || []).map((f) => `<div class="field">
            <label>${esc(f.label)} ${f.required ? '*' : ''}</label>
            ${f.type === 'select'
              ? `<select data-rf="${esc(f.key)}">${(f.options || []).map((o) => `<option value="${esc(o)}">${esc(o)}</option>`).join('')}</select>`
              : `<input data-rf="${esc(f.key)}" type="${esc(f.type === 'number' ? 'number' : f.type === 'email' ? 'email' : 'text')}" />`}
          </div>`).join('')}</div>
          <button class="btn" id="btnSubmitRoute">Continue to Scheduling</button>
          <div id="routeOutcomeBox" style="margin-top:12px"></div>
        </div>`;

        $('btnSubmitRoute').addEventListener('click', async () => {
          const answers = {};
          root.querySelectorAll('[data-rf]').forEach((el) => {
            answers[el.dataset.rf] = el.type === 'number' && el.value !== '' ? Number(el.value) : el.value;
          });
          try {
            const res = await pubFetch(`/api/public/routing-forms/${encodeURIComponent(form.slug)}/submit`, {
              method: 'POST',
              body: { answers }
            });
            routingSubmissionId = res.submissionId;
            if (res.outcome.qualified && res.outcome.eventTypeSlug) {
              selectedRouteSlug = null;
              selectedEventSlug = res.outcome.eventTypeSlug;
              preferredHostId = res.outcome.preferredHostId || null;
              showToast(`Matched rule: ${res.outcome.matchedRuleName}`);
              renderBookingWorkspace();
            } else {
              $('routeOutcomeBox').innerHTML = `<div class="code-box">${esc(res.outcome.message || res.outcome.redirectUrl || 'Completed')}</div>`;
            }
          } catch (err) {
            showToast(err.message);
          }
        });
        return;
      }
    }

    const et = (data.eventTypes || []).find((e) => e.slug === selectedEventSlug) || data.eventTypes[0];
    if (!et) {
      root.innerHTML = '<div class="card"><h2>No Active Event Types</h2></div>';
      return;
    }
    selectedEventSlug = et.slug;

    const startDef = todayYmd(1);
    const endDef = todayYmd(7);
    let chosenSlot = null;

    root.innerHTML = `<div class="card">
      <div class="row" style="justify-content:space-between">
        <div>
          <h2>${esc(et.title)}</h2>
          <div class="muted">${esc(et.description)} • ${esc(et.durationMinutes)} min • ${esc(et.assignmentMode)}</div>
        </div>
        <select id="eventSwitcher" style="width:auto">
          ${(data.eventTypes || []).map((e) => `<option value="${esc(e.slug)}" ${e.slug === et.slug ? 'selected' : ''}>${esc(e.title)}</option>`).join('')}
        </select>
      </div>
      <div class="row" style="margin-top:14px">
        <div class="field"><label>From Date</label><input id="slotStartDate" type="date" value="${esc(startDef)}" /></div>
        <div class="field"><label>To Date</label><input id="slotEndDate" type="date" value="${esc(endDef)}" /></div>
        <button class="btn btn-ghost" id="btnLoadSlots" style="margin-top:14px">Find Available Slots</button>
      </div>
      <div id="slotsContainer" class="slot-grid"></div>
    </div>

    <div class="card" id="bookingFormCard" style="display:none">
      <h2>Confirm Your Booking</h2>
      <div class="muted" id="selectedSlotBanner" style="margin-bottom:10px"></div>
      <div class="row">
        <div class="field"><label>Your Name *</label><input id="bkName" placeholder="Alex Rivera" /></div>
        <div class="field"><label>Work Email *</label><input id="bkEmail" type="email" placeholder="alex@company.com" /></div>
      </div>
      ${(et.customQuestions || []).map((q) => `<div class="field">
        <label>${esc(q.label)} ${q.required ? '*' : ''}</label>
        <input data-cq="${esc(q.key)}" />
      </div>`).join('')}
      <div class="field"><label>Notes</label><textarea id="bkNotes" rows="2"></textarea></div>
      <button class="btn" id="btnConfirmBooking">Confirm Booking</button>
    </div>
    <div id="bookingConfirmation"></div>`;

    $('eventSwitcher').addEventListener('change', (e) => {
      selectedEventSlug = e.target.value;
      renderBookingWorkspace();
    });

    async function loadSlots() {
      const tz = $('tzSelect').value;
      const qs = new URLSearchParams({
        workspaceSlug,
        eventSlug: selectedEventSlug,
        startDate: $('slotStartDate').value,
        endDate: $('slotEndDate').value,
        timeZone: tz
      });
      if (preferredHostId) qs.set('preferredHostId', preferredHostId);
      const res = await pubFetch(`/api/public/slots?${qs.toString()}`);
      const box = $('slotsContainer');
      box.innerHTML = (res.slots || [])
        .slice(0, 36)
        .map((s) => `<button class="slot-btn" data-start="${esc(s.startAt)}">${esc(s.date)} ${esc(s.localStart)}</button>`)
        .join('') || '<div class="muted">No open slots in this date window.</div>';
    }

    $('btnLoadSlots').addEventListener('click', loadSlots);
    $('tzSelect').addEventListener('change', loadSlots);

    $('slotsContainer').addEventListener('click', (e) => {
      const btn = e.target.closest('button[data-start]');
      if (!btn) return;
      $('slotsContainer').querySelectorAll('.slot-btn').forEach((b) => b.classList.remove('selected'));
      btn.classList.add('selected');
      chosenSlot = btn.dataset.start;
      $('bookingFormCard').style.display = 'block';
      $('selectedSlotBanner').textContent = `Selected Slot: ${btn.textContent} (${$('tzSelect').value})`;
    });

    $('btnConfirmBooking').addEventListener('click', async () => {
      if (!chosenSlot) return;
      const customAnswers = {};
      root.querySelectorAll('[data-cq]').forEach((el) => { customAnswers[el.dataset.cq] = el.value; });
      try {
        const res = await pubFetch('/api/public/bookings', {
          method: 'POST',
          body: {
            workspaceSlug,
            eventSlug: selectedEventSlug,
            startAt: chosenSlot,
            inviteeName: $('bkName').value.trim(),
            inviteeEmail: $('bkEmail').value.trim(),
            inviteeTimeZone: $('tzSelect').value,
            notes: $('bkNotes').value.trim(),
            customAnswers,
            preferredHostId,
            routingSubmissionId
          }
        });
        $('bookingFormCard').style.display = 'none';
        $('bookingConfirmation').innerHTML = `<div class="card">
          <h2>Booking ${esc(res.booking.status.toUpperCase())}!</h2>
          <p>Booking ID: <code>${esc(res.booking.id)}</code> • Start (UTC): ${esc(res.booking.startAt)}</p>
          <div class="row">
            <a class="btn btn-ok" href="${esc(res.icsUrl)}">Download .ics Invite</a>
            <a class="btn btn-ghost" href="${esc(res.manageUrl)}">Manage / Reschedule / Cancel</a>
          </div>
        </div>`;
        showToast('Booking confirmed!');
      } catch (err) {
        showToast(err.message);
      }
    });

    loadSlots();
  }

  if (manageToken) renderManageView();
  else if (portalToken) renderClientSchedulePortal();
  else renderBookingWorkspace();
})();
