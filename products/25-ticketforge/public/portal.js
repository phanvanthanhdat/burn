'use strict';

(function () {
  const params = new URLSearchParams(location.search);
  const token = params.get('token') || '';
  let pin = '';
  let sessionData = null;
  let activeTicketId = null;

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function showError(msg) {
    const el = document.getElementById('portal-error');
    el.textContent = msg;
    el.classList.remove('hidden');
  }

  async function portalApi(path, options = {}) {
    const headers = Object.assign({ 'Content-Type': 'application/json', 'X-Portal-Token': token }, options.headers || {});
    if (pin) headers['X-Portal-Pin'] = pin;
    const res = await fetch(path, {
      method: options.method || 'GET',
      headers,
      body: options.body ? JSON.stringify(options.body) : undefined
    });
    const json = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(json.error || `HTTP ${res.status}`);
    return json;
  }

  function renderThread(ticket) {
    activeTicketId = ticket.id;
    const card = document.getElementById('portal-thread-card');
    card.classList.remove('hidden');
    let selectedStars = ticket.csat?.rating || 5;

    card.innerHTML = `
      <div class="row-between">
        <div>
          <span class="badge badge-indigo">${esc(ticket.number)}</span>
          <span class="badge badge-slate">${esc(ticket.status)}</span>
        </div>
        <span class="muted">Updated ${new Date(ticket.updatedAt).toLocaleString()}</span>
      </div>
      <h2 style="margin:8px 0">${esc(ticket.subject)}</h2>

      <div class="msg-list">
        ${(ticket.messages || [])
          .map(
            (m) => `
          <div class="msg-bubble ${esc(m.authorType)} public">
            <div class="msg-meta"><strong>${esc(m.authorName)}</strong><span>${new Date(m.createdAt).toLocaleString()}</span></div>
            <div style="white-space:pre-wrap;font-size:13px">${esc(m.body)}</div>
          </div>`
          )
          .join('')}
      </div>

      ${
        ticket.status !== 'closed'
          ? `<form id="form-portal-reply" class="form-stack">
              <textarea name="body" rows="3" required placeholder="Write a reply..."></textarea>
              <button class="btn btn-primary" type="submit">Send Reply</button>
            </form>`
          : '<div class="muted">This ticket is closed.</div>'
      }

      <hr />
      <div>
        <strong>Rate Your Support Experience (CSAT):</strong>
        <div class="csat-stars" id="csat-stars">
          ${[1, 2, 3, 4, 5]
            .map((n) => `<button type="button" class="star-btn ${n === selectedStars ? 'active' : ''}" data-star="${n}">${n}★</button>`)
            .join('')}
        </div>
        <div class="row-inline">
          <input id="csat-comment" placeholder="Optional feedback comment..." value="${esc(ticket.csat?.comment || '')}" />
          <button class="btn btn-sm btn-primary" id="btn-submit-csat">Submit Rating</button>
        </div>
      </div>
    `;

    card.querySelectorAll('[data-star]').forEach((btn) => {
      btn.onclick = () => {
        selectedStars = Number(btn.dataset.star);
        card.querySelectorAll('[data-star]').forEach((b) => b.classList.toggle('active', b === btn));
      };
    });

    const replyForm = document.getElementById('form-portal-reply');
    if (replyForm) {
      replyForm.onsubmit = async (ev) => {
        ev.preventDefault();
        const fd = new FormData(ev.target);
        const res = await portalApi(`/api/portal/tickets/${encodeURIComponent(ticket.id)}/reply`, {
          method: 'POST',
          body: { body: fd.get('body') }
        });
        renderThread(res.ticket);
        await loadSession();
      };
    }

    document.getElementById('btn-submit-csat').onclick = async () => {
      const comment = document.getElementById('csat-comment').value;
      const res = await portalApi(`/api/portal/tickets/${encodeURIComponent(ticket.id)}/csat`, {
        method: 'POST',
        body: { rating: selectedStars, comment }
      });
      renderThread(res.ticket);
    };
  }

  async function loadSession() {
    if (!token) {
      showError('Missing signed portal token (?token=...). Ask your support team for a secure Help Portal link.');
      return;
    }
    try {
      const data = await portalApi('/api/portal/session');
      sessionData = data;
      document.getElementById('portal-error').classList.add('hidden');
      document.getElementById('portal-title').textContent = data.workspace?.portalTitle || 'Customer Help Portal';

      if (data.pinRequired && !data.unlocked) {
        document.getElementById('portal-pin-card').classList.remove('hidden');
        document.getElementById('portal-content').classList.add('hidden');
        return;
      }

      document.getElementById('portal-pin-card').classList.add('hidden');
      document.getElementById('portal-content').classList.remove('hidden');
      document.getElementById('portal-subtitle').textContent = `Signed in as ${data.customerEmail || 'Customer'} • Zero-Leakage Customer View`;

      const ticketsEl = document.getElementById('portal-tickets');
      if (!data.tickets || data.tickets.length === 0) {
        ticketsEl.innerHTML = '<div class="muted">No tickets yet.</div>';
      } else {
        ticketsEl.innerHTML = data.tickets
          .map(
            (t) => `
          <div class="list-item" style="cursor:pointer" data-open-tkt="${esc(t.id)}">
            <div class="row-between"><strong>${esc(t.number)}</strong><span class="badge badge-indigo">${esc(t.status)}</span></div>
            <div>${esc(t.subject)}</div>
          </div>`
          )
          .join('');
        ticketsEl.querySelectorAll('[data-open-tkt]').forEach((node) => {
          node.onclick = () => {
            const found = sessionData.tickets.find((x) => x.id === node.dataset.openTkt);
            if (found) renderThread(found);
          };
        });
        const initial = data.tickets.find((x) => x.id === activeTicketId) || data.tickets[0];
        if (initial) renderThread(initial);
      }

      document.getElementById('portal-kb').innerHTML = (data.kbArticles || [])
        .map(
          (a) => `
        <div class="list-item">
          <strong>${esc(a.title)}</strong> <span class="badge badge-slate">${esc(a.category)}</span>
          <div class="muted" style="margin-top:4px">${esc(a.body)}</div>
        </div>`
        )
        .join('');
    } catch (err) {
      showError(err.message);
    }
  }

  document.getElementById('form-portal-pin').onsubmit = async (ev) => {
    ev.preventDefault();
    pin = document.getElementById('input-portal-pin').value.trim();
    await loadSession();
  };

  document.getElementById('form-portal-new').onsubmit = async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    const res = await portalApi('/api/portal/tickets', {
      method: 'POST',
      body: Object.fromEntries(fd.entries())
    });
    ev.target.reset();
    activeTicketId = res.ticket.id;
    await loadSession();
  };

  loadSession();
})();
