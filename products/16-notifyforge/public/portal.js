(() => {
  const params = new URLSearchParams(window.location.search);
  const token = params.get('token') || '';
  const $ = (id) => document.getElementById(id);

  let profile = null;

  function esc(val) {
    return String(val ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function toast(msg) {
    const el = $('toast');
    el.textContent = msg;
    el.classList.add('show');
    clearTimeout(toast._t);
    toast._t = setTimeout(() => el.classList.remove('show'), 3000);
  }

  async function portalApi(method, path, body = null) {
    const sep = path.includes('?') ? '&' : '?';
    const url = `${path}${sep}token=${encodeURIComponent(token)}`;
    const init = { method, headers: {} };
    if (body !== null) {
      init.headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(body);
    }
    const res = await fetch(url, init);
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || data.reason || `HTTP ${res.status}`);
    return data;
  }

  function renderProfile(p) {
    profile = p;
    $('portalSubscriberInfo').textContent = `${p.name} (${p.email || p.subscriberId}) • ${p.timezone}`;
    const prefs = p.preferences || {};
    $('prefGlobalMute').checked = Boolean(prefs.globalMute);
    $('prefTimezone').value = p.timezone || 'UTC';

    const channels = ['in_app', 'email', 'slack', 'discord', 'webhook', 'sms'];
    const chPrefs = prefs.channels || {};
    $('channelToggles').innerHTML = channels.map((ch) => `
      <div class="toggle-row">
        <div><strong>${esc(ch.toUpperCase())}</strong></div>
        <input type="checkbox" data-ch="${esc(ch)}" ${chPrefs[ch] !== false ? 'checked' : ''} />
      </div>
    `).join('');

    const topicPrefs = prefs.topics || {};
    $('topicToggles').innerHTML = (p.availableTopics || []).map((t) => {
      const muted = Boolean(topicPrefs[t.key] && topicPrefs[t.key].muted);
      return `
        <div class="toggle-row">
          <div>
            <strong>${esc(t.name)}</strong> ${t.critical ? '<span class="pill pill-rose" style="margin-left:6px;">CRITICAL — ALWAYS DELIVERED</span>' : ''}
            <div class="muted" style="font-size:12px;">${esc(t.description)}</div>
          </div>
          <input type="checkbox" data-topic="${esc(t.key)}" ${t.critical ? 'checked disabled' : (!muted ? 'checked' : '')} />
        </div>
      `;
    }).join('');

    const qh = prefs.quietHours || {};
    $('qhEnabled').checked = Boolean(qh.enabled);
    $('qhStart').value = qh.start || '22:00';
    $('qhEnd').value = qh.end || '07:00';
    $('qhMode').value = qh.mode === 'drop' ? 'drop' : 'defer';
  }

  async function loadInbox() {
    const data = await portalApi('GET', '/api/portal/inbox');
    $('unreadBadge').textContent = `${data.unreadCount} unread`;
    $('inboxList').innerHTML = (data.items || []).length
      ? data.items.map((m) => `
          <div class="inbox-item ${m.read ? '' : 'unread'}">
            <div>
              <div><strong>${esc(m.title)}</strong> <span class="pill pill-indigo" style="margin-left:4px;">${esc(m.category)}</span></div>
              <div class="muted" style="font-size:13px;margin-top:3px;">${esc(m.body)}</div>
              <div class="muted mono" style="font-size:11px;margin-top:4px;">${esc(m.createdAt)}</div>
            </div>
            <div>
              ${m.read ? '<span class="pill pill-slate">Read</span>' : `<button class="btn btn-sm" data-read-msg="${esc(m.id)}">Mark Read</button>`}
            </div>
          </div>`).join('')
      : '<div class="muted">Your inbox is all caught up.</div>';
  }

  function connectLiveInbox() {
    const es = new EventSource(`/api/inbox/stream?token=${encodeURIComponent(token)}`);
    es.addEventListener('connected', () => { $('portalSseStatus').textContent = 'Live Inbox Connected'; });
    es.addEventListener('notification', () => { loadInbox(); toast('New notification received'); });
    es.addEventListener('read', () => loadInbox());
    es.addEventListener('read_all', () => loadInbox());
    es.onerror = () => { $('portalSseStatus').textContent = 'Reconnecting...'; };
  }

  async function init() {
    if (!token) {
      $('portalError').style.display = 'block';
      $('portalError').textContent = 'Missing signed portal token (?token=...). Request a fresh link from your workspace admin.';
      return;
    }
    try {
      const p = await portalApi('GET', '/api/portal/me');
      $('portalContent').style.display = 'block';
      renderProfile(p);
      await loadInbox();
      connectLiveInbox();
    } catch (err) {
      $('portalError').style.display = 'block';
      $('portalError').textContent = `Access Denied: ${err.message}`;
    }
  }

  $('btnSavePrefs').addEventListener('click', async () => {
    try {
      const channels = {};
      document.querySelectorAll('[data-ch]').forEach((el) => { channels[el.dataset.ch] = el.checked; });
      const topics = {};
      document.querySelectorAll('[data-topic]').forEach((el) => {
        if (!el.disabled) topics[el.dataset.topic] = { muted: !el.checked };
      });
      const updated = await portalApi('PATCH', '/api/portal/preferences', {
        globalMute: $('prefGlobalMute').checked,
        timezone: $('prefTimezone').value.trim() || 'UTC',
        channels,
        topics,
        quietHours: {
          enabled: $('qhEnabled').checked,
          start: $('qhStart').value.trim() || '22:00',
          end: $('qhEnd').value.trim() || '07:00',
          mode: $('qhMode').value,
          days: [0, 1, 2, 3, 4, 5, 6]
        }
      });
      renderProfile(updated);
      toast('Preferences saved');
    } catch (err) { toast(err.message); }
  });

  $('btnMarkAllRead').addEventListener('click', async () => {
    try {
      await portalApi('POST', '/api/portal/inbox/read-all', {});
      await loadInbox();
      toast('All notifications marked read');
    } catch (err) { toast(err.message); }
  });

  $('inboxList').addEventListener('click', async (e) => {
    const btn = e.target.closest('[data-read-msg]');
    if (!btn) return;
    try {
      await portalApi('POST', `/api/portal/inbox/${encodeURIComponent(btn.dataset.readMsg)}/read`, {});
      await loadInbox();
    } catch (err) { toast(err.message); }
  });

  init();
})();
