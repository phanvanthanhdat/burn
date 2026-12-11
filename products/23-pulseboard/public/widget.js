/* PulseBoard 1-Line Embeddable Changelog & Feature Voting Widget */
(function () {
  if (window.__PULSEBOARD_WIDGET_LOADED__) return;
  window.__PULSEBOARD_WIDGET_LOADED__ = true;

  const defaults = window.__PULSEBOARD_WIDGET_DEFAULTS__ || {};
  const userCfg = window.PulseBoardConfig || {};
  const currentScript = document.currentScript;
  const baseUrl = String(userCfg.baseUrl || defaults.baseUrl || location.origin).replace(/\/+$/, '');
  const workspaceKey = userCfg.workspaceKey || defaults.workspaceKey || (currentScript && currentScript.getAttribute('data-workspace')) || '';
  const position = (currentScript && currentScript.getAttribute('data-position')) || userCfg.position || 'bottom-right';
  const primaryColor = userCfg.primaryColor || defaults.primaryColor || '#6366f1';
  const ssoToken = userCfg.ssoToken || '';

  const voterKey = localStorage.getItem('pb_widget_voter') || ('w_' + Math.random().toString(36).slice(2, 10));
  localStorage.setItem('pb_widget_voter', voterKey);

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  const host = document.createElement('div');
  host.id = 'pulseboard-widget-root';
  document.body.appendChild(host);
  const shadow = host.attachShadow ? host.attachShadow({ mode: 'open' }) : host;

  const style = document.createElement('style');
  style.textContent = `
    .pb-launcher {
      position: fixed; ${position === 'bottom-left' ? 'left:20px' : 'right:20px'}; bottom: 20px; z-index: 2147483000;
      background: ${primaryColor}; color: #fff; border: none; border-radius: 999px;
      padding: 10px 16px; font: 600 13px/1.2 -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      cursor: pointer; box-shadow: 0 10px 28px rgba(0,0,0,0.35); display: flex; align-items: center; gap: 8px;
    }
    .pb-badge { background: #ef4444; color: #fff; border-radius: 999px; padding: 2px 6px; font-size: 11px; font-weight: 700; display: none; }
    .pb-drawer {
      position: fixed; ${position === 'bottom-left' ? 'left:20px' : 'right:20px'}; bottom: 72px; z-index: 2147483000;
      width: 370px; max-width: calc(100vw - 32px); max-height: 540px;
      background: #0f172a; color: #f1f5f9; border: 1px solid rgba(148,163,184,0.22);
      border-radius: 14px; box-shadow: 0 20px 50px rgba(2,6,23,0.6); display: none; flex-direction: column; overflow: hidden;
      font: 13px/1.45 -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
    }
    .pb-drawer.open { display: flex; }
    .pb-head { padding: 14px 16px; background: #1e293b; display: flex; justify-content: space-between; align-items: center; }
    .pb-tabs { display: flex; background: #111827; border-bottom: 1px solid rgba(148,163,184,0.16); }
    .pb-tab { flex: 1; padding: 9px; background: transparent; border: none; color: #94a3b8; cursor: pointer; font-weight: 600; font-size: 12px; }
    .pb-tab.active { color: #fff; border-bottom: 2px solid ${primaryColor}; }
    .pb-body { padding: 12px 14px; overflow-y: auto; flex: 1; }
    .pb-card { background: #182234; border: 1px solid rgba(148,163,184,0.16); border-radius: 10px; padding: 10px 12px; margin-bottom: 10px; }
    .pb-btn { background: ${primaryColor}; color: #fff; border: none; border-radius: 7px; padding: 7px 12px; cursor: pointer; font-weight: 600; font-size: 12px; }
    .pb-input { width: 100%; box-sizing: border-box; background: #0b1220; border: 1px solid rgba(148,163,184,0.2); color: #f1f5f9; border-radius: 7px; padding: 7px 9px; margin-bottom: 8px; font: inherit; }
  `;
  shadow.appendChild(style);

  const container = document.createElement('div');
  container.innerHTML = `
    <button class="pb-launcher" id="pbLaunch"><span>✨ What's New &amp; Feedback</span><span class="pb-badge" id="pbUnread">0</span></button>
    <div class="pb-drawer" id="pbDrawer">
      <div class="pb-head"><strong id="pbTitle">${esc(defaults.brandName || 'PulseBoard')}</strong><button id="pbClose" style="background:none;border:none;color:#94a3b8;cursor:pointer;font-size:16px">&times;</button></div>
      <div class="pb-tabs">
        <button class="pb-tab active" data-t="news">What's New</button>
        <button class="pb-tab" data-t="vote">Top Ideas</button>
        <button class="pb-tab" data-t="submit">Submit Idea</button>
      </div>
      <div class="pb-body" id="pbBody">Loading...</div>
    </div>
  `;
  shadow.appendChild(container);

  let activeTab = 'news';
  let payload = null;

  async function wApi(endpoint, opts = {}) {
    const headers = { 'Content-Type': 'application/json' };
    if (ssoToken) headers['X-Customer-SSO'] = ssoToken;
    const resp = await fetch(baseUrl + endpoint, {
      method: opts.method || 'GET',
      headers,
      body: opts.body ? JSON.stringify(opts.body) : undefined
    });
    return resp.json();
  }

  async function refresh() {
    const since = localStorage.getItem('pb_widget_seen') || '';
    const q = new URLSearchParams({ workspace: workspaceKey, voterKey });
    if (since) q.set('since', since);
    payload = await wApi('/api/portal/bootstrap?' + q.toString());
    const unread = payload.unreadChangelogs || 0;
    const badge = shadow.getElementById('pbUnread');
    badge.textContent = String(unread);
    badge.style.display = unread > 0 ? 'inline-block' : 'none';
    renderTab();
  }

  function renderTab() {
    const body = shadow.getElementById('pbBody');
    if (!payload || payload.error) {
      body.innerHTML = '<div class="pb-card">Unable to load widget data.</div>';
      return;
    }
    if (activeTab === 'news') {
      const list = payload.changelogs || [];
      body.innerHTML = list.length === 0
        ? '<div class="pb-card">No releases published yet.</div>'
        : list.map((c) => `
          <div class="pb-card">
            <div style="font-weight:700">${c.version ? '[' + esc(c.version) + '] ' : ''}${esc(c.title)}</div>
            <div style="color:#94a3b8;font-size:12px;margin:4px 0 8px">${esc(c.summary)}</div>
            <button class="pb-btn" data-rx="${esc(c.id)}">🚀 ${c.reactions?.rocket || 0}</button>
          </div>
        `).join('');
      body.querySelectorAll('[data-rx]').forEach((btn) => {
        btn.addEventListener('click', async () => {
          await wApi('/api/portal/changelogs/' + encodeURIComponent(btn.dataset.rx) + '/react', {
            method: 'POST',
            body: { workspace: workspaceKey, emoji: 'rocket', voterKey }
          });
          await refresh();
        });
      });
    } else if (activeTab === 'vote') {
      const list = (payload.posts || []).slice(0, 12);
      body.innerHTML = list.map((p) => `
        <div class="pb-card" style="display:flex;justify-content:space-between;align-items:center;gap:10px">
          <div>
            <div style="font-weight:600">${esc(p.title)}</div>
            <div style="font-size:11px;color:#94a3b8">${esc(p.status.replace(/_/g, ' '))}</div>
          </div>
          <button class="pb-btn" data-vote="${esc(p.id)}">▲ ${p.voteCount ?? ''}</button>
        </div>
      `).join('');
      body.querySelectorAll('[data-vote]').forEach((btn) => {
        btn.addEventListener('click', async () => {
          await wApi('/api/portal/posts/' + encodeURIComponent(btn.dataset.vote) + '/vote', {
            method: 'POST',
            body: { workspace: workspaceKey, voterKey }
          });
          await refresh();
        });
      });
    } else {
      body.innerHTML = `
        <form id="pbSubForm">
          <input class="pb-input" id="pbIdeaTitle" required placeholder="Feature title..." />
          <textarea class="pb-input" id="pbIdeaDesc" rows="3" placeholder="Why is this important to your team?"></textarea>
          <button class="pb-btn" type="submit">Submit Feedback</button>
        </form>
      `;
      shadow.getElementById('pbSubForm').addEventListener('submit', async (e) => {
        e.preventDefault();
        await wApi('/api/portal/posts', {
          method: 'POST',
          body: {
            workspace: workspaceKey,
            title: shadow.getElementById('pbIdeaTitle').value.trim(),
            description: shadow.getElementById('pbIdeaDesc').value.trim(),
            voterKey
          }
        });
        activeTab = 'vote';
        await refresh();
      });
    }
  }

  shadow.getElementById('pbLaunch').addEventListener('click', () => {
    const drawer = shadow.getElementById('pbDrawer');
    const willOpen = !drawer.classList.contains('open');
    drawer.classList.toggle('open', willOpen);
    if (willOpen) {
      localStorage.setItem('pb_widget_seen', new Date().toISOString());
      shadow.getElementById('pbUnread').style.display = 'none';
      refresh();
    }
  });
  shadow.getElementById('pbClose').addEventListener('click', () => {
    shadow.getElementById('pbDrawer').classList.remove('open');
  });
  shadow.querySelectorAll('.pb-tab').forEach((btn) => {
    btn.addEventListener('click', () => {
      activeTab = btn.dataset.t;
      shadow.querySelectorAll('.pb-tab').forEach((b) => b.classList.toggle('active', b === btn));
      renderTab();
    });
  });

  refresh().catch(() => {});
})();
