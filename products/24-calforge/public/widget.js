(function () {
  const cfg = window.__CALFORGE_WIDGET_BOOT__ || {};
  if (!cfg.origin || !cfg.workspaceSlug) return;
  if (document.getElementById('calforge-widget-host')) return;

  const host = document.createElement('div');
  host.id = 'calforge-widget-host';
  document.body.appendChild(host);

  const shadow = host.attachShadow({ mode: 'open' });
  const brand = cfg.brandColor || '#4f46e5';

  shadow.innerHTML = `<style>
    .cf-fab {
      position: fixed; right: 22px; bottom: 22px; z-index: 999999;
      background: ${brand}; color: #fff; border: none; border-radius: 999px;
      padding: 12px 18px; font: 600 14px/1 -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      box-shadow: 0 10px 28px rgba(0,0,0,0.28); cursor: pointer;
    }
    .cf-overlay {
      display: none; position: fixed; inset: 0; background: rgba(15, 23, 42, 0.72);
      z-index: 1000000; align-items: center; justify-content: center; padding: 16px;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    }
    .cf-overlay.open { display: flex; }
    .cf-modal {
      background: #0f172a; color: #f8fafc; border: 1px solid rgba(148,163,184,0.25);
      border-radius: 14px; width: 100%; max-width: 460px; padding: 18px;
      box-shadow: 0 20px 50px rgba(0,0,0,0.45);
    }
    .cf-head { display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px; }
    .cf-close { background: transparent; color: #94a3b8; border: none; font-size: 20px; cursor: pointer; }
    .cf-slots { display: grid; grid-template-columns: repeat(2, 1fr); gap: 8px; margin: 10px 0; max-height: 170px; overflow: auto; }
    .cf-slot { background: #1e293b; color: #f8fafc; border: 1px solid rgba(148,163,184,0.25); border-radius: 8px; padding: 8px; cursor: pointer; font-size: 12px; }
    .cf-slot.sel { background: ${brand}; border-color: ${brand}; }
    input, select { width: 100%; box-sizing: border-box; background: #1e293b; color: #f8fafc; border: 1px solid rgba(148,163,184,0.25); border-radius: 8px; padding: 8px; margin-bottom: 8px; font-size: 13px; }
    .cf-submit { width: 100%; background: ${brand}; color: #fff; border: none; border-radius: 8px; padding: 10px; font-weight: 600; cursor: pointer; }
    .cf-msg { font-size: 12px; color: #cbd5e1; margin-top: 8px; }
  </style>
  <button class="cf-fab" id="cfOpenBtn">Book a Call</button>
  <div class="cf-overlay" id="cfOverlay">
    <div class="cf-modal">
      <div class="cf-head">
        <strong>${String(cfg.workspaceName || 'CalForge').replace(/</g, '&lt;')}</strong>
        <button class="cf-close" id="cfCloseBtn">&times;</button>
      </div>
      <select id="cfEventSel"></select>
      <div class="cf-slots" id="cfSlots">Loading slots...</div>
      <input id="cfName" placeholder="Your Name" />
      <input id="cfEmail" type="email" placeholder="Work Email" />
      <button class="cf-submit" id="cfBookBtn">Confirm Booking</button>
      <div class="cf-msg" id="cfMsg"></div>
    </div>
  </div>`;

  const sel = shadow.getElementById('cfEventSel');
  (cfg.eventTypes || []).forEach((et) => {
    const opt = document.createElement('option');
    opt.value = et.slug;
    opt.textContent = `${et.title} (${et.durationMinutes}m)`;
    sel.appendChild(opt);
  });

  let selectedStartAt = null;
  const tz = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';

  async function loadWidgetSlots() {
    const startDate = new Date(Date.now() + 86400000).toISOString().slice(0, 10);
    const endDate = new Date(Date.now() + 7 * 86400000).toISOString().slice(0, 10);
    const slug = sel.value || cfg.defaultEventSlug;
    const qs = new URLSearchParams({
      workspaceSlug: cfg.workspaceSlug,
      eventSlug: slug,
      startDate,
      endDate,
      timeZone: tz
    });
    const res = await fetch(`${cfg.origin}/api/public/slots?${qs.toString()}`);
    const data = await res.json();
    const box = shadow.getElementById('cfSlots');
    box.innerHTML = '';
    (data.slots || []).slice(0, 12).forEach((s) => {
      const btn = document.createElement('button');
      btn.className = 'cf-slot';
      btn.textContent = `${s.date} ${s.localStart}`;
      btn.addEventListener('click', () => {
        box.querySelectorAll('.cf-slot').forEach((x) => x.classList.remove('sel'));
        btn.classList.add('sel');
        selectedStartAt = s.startAt;
      });
      box.appendChild(btn);
    });
  }

  shadow.getElementById('cfOpenBtn').addEventListener('click', () => {
    shadow.getElementById('cfOverlay').classList.add('open');
    loadWidgetSlots();
  });
  shadow.getElementById('cfCloseBtn').addEventListener('click', () => {
    shadow.getElementById('cfOverlay').classList.remove('open');
  });
  sel.addEventListener('change', loadWidgetSlots);

  shadow.getElementById('cfBookBtn').addEventListener('click', async () => {
    const msg = shadow.getElementById('cfMsg');
    if (!selectedStartAt) { msg.textContent = 'Please pick a time slot first.'; return; }
    try {
      const res = await fetch(`${cfg.origin}/api/public/bookings`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          workspaceSlug: cfg.workspaceSlug,
          eventSlug: sel.value || cfg.defaultEventSlug,
          startAt: selectedStartAt,
          inviteeName: shadow.getElementById('cfName').value.trim(),
          inviteeEmail: shadow.getElementById('cfEmail').value.trim(),
          inviteeTimeZone: tz
        })
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Booking failed');
      msg.textContent = `Confirmed! Booking ${data.booking.id}`;
      window.dispatchEvent(new CustomEvent('calforge:booked', { detail: data.booking }));
    } catch (err) {
      msg.textContent = err.message;
    }
  });
})();
