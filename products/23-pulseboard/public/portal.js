const params = new URLSearchParams(location.search);
const portalState = {
  workspaceParam: params.get('workspace') || '',
  portalToken: params.get('token') || '',
  ssoToken: params.get('sso') || '',
  voterKey: localStorage.getItem('pb_voter_key') || `anon_${Math.random().toString(36).slice(2, 10)}`,
  data: null
};
localStorage.setItem('pb_voter_key', portalState.voterKey);

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function toast(msg) {
  const stack = document.getElementById('toastStack');
  const el = document.createElement('div');
  el.className = 'toast';
  el.textContent = msg;
  stack.appendChild(el);
  setTimeout(() => el.remove(), 3500);
}

function getVoterEmail() {
  return document.getElementById('voterEmailInput')?.value?.trim() || '';
}

function portalHeaders() {
  const h = { 'Content-Type': 'application/json' };
  if (portalState.portalToken) h['X-Portal-Token'] = portalState.portalToken;
  if (portalState.ssoToken) h['X-Customer-SSO'] = portalState.ssoToken;
  return h;
}

async function portalApi(path, options = {}) {
  const resp = await fetch(path, {
    method: options.method || 'GET',
    headers: { ...portalHeaders(), ...(options.headers || {}) },
    body: options.body ? JSON.stringify(options.body) : undefined
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) {
    const err = new Error(data.error || `HTTP ${resp.status}`);
    err.code = data.code;
    err.status = resp.status;
    throw err;
  }
  return data;
}

async function loadPortal() {
  const q = new URLSearchParams();
  if (portalState.workspaceParam) q.set('workspace', portalState.workspaceParam);
  if (portalState.portalToken) q.set('token', portalState.portalToken);
  if (portalState.ssoToken) q.set('sso', portalState.ssoToken);
  if (getVoterEmail()) q.set('email', getVoterEmail());
  else q.set('voterKey', portalState.voterKey);
  const lastSeen = localStorage.getItem('pb_changelog_last_seen');
  if (lastSeen) q.set('since', lastSeen);

  try {
    const data = await portalApi(`/api/portal/bootstrap?${q.toString()}`);
    portalState.data = data;
    document.getElementById('pinGateCard').style.display = 'none';
    document.getElementById('portalBody').style.display = 'block';
    renderPortal(data);
  } catch (err) {
    if (err.code === 'PIN_REQUIRED') {
      document.getElementById('pinGateCard').style.display = 'block';
      document.getElementById('portalBody').style.display = 'none';
      return;
    }
    toast(err.message);
  }
}

function renderPortal(data) {
  const ws = data.workspace;
  document.getElementById('portalBrandName').textContent = `${ws.brandName} Feedback`;
  document.getElementById('portalBrandMark').textContent = ws.brandName.slice(0, 2).toUpperCase();
  if (ws.primaryColor) {
    document.documentElement.style.setProperty('--primary', ws.primaryColor);
  }
  document.getElementById('portalRssLink').href = `/feeds/${encodeURIComponent(ws.slug)}/changelog.xml`;

  const badge = document.getElementById('unreadBadge');
  if (data.unreadChangelogs > 0) {
    badge.textContent = `${data.unreadChangelogs} new`;
    badge.style.display = 'inline-flex';
  } else {
    badge.style.display = 'none';
  }

  document.getElementById('portalBoardSelect').innerHTML = data.boards
    .map((b) => `<option value="${escapeHtml(b.id)}">${escapeHtml(b.name)}</option>`)
    .join('');

  // Render Posts
  document.getElementById('portalPostsList').innerHTML =
    data.posts.length === 0
      ? '<div class="card"><p style="color:var(--muted)">No feature requests yet. Be the first to submit one!</p></div>'
      : data.posts
          .map(
            (p) => `
        <div class="post-item">
          <button class="vote-chip ${p.viewerVoted ? 'voted' : ''}" data-upvote-id="${escapeHtml(p.id)}">
            <span>▲</span>
            <span>${p.voteCount === null ? 'Vote' : p.voteCount}</span>
          </button>
          <div class="post-item-body">
            <strong>${escapeHtml(p.title)}</strong>
            <p style="color:var(--muted);margin:4px 0 6px">${escapeHtml(p.description)}</p>
            <div class="post-meta">
              <span class="badge badge-${escapeHtml(p.status)}">${escapeHtml(p.status.replace(/_/g, ' '))}</span>
              ${p.boardName ? `<span>${escapeHtml(p.boardName)}</span>` : ''}
              ${p.eta ? `<span>ETA: ${escapeHtml(p.eta)}</span>` : ''}
              <span>💬 ${p.commentCount} comments</span>
            </div>
            ${
              (p.comments || []).length > 0
                ? `<div style="margin-top:8px">${p.comments
                    .map(
                      (c) => `<div class="${c.isOfficial ? 'official-comment' : 'public-comment'}" style="font-size:12px">
                        <strong>${escapeHtml(c.authorName)}</strong> ${c.isOfficial ? '<span class="badge badge-planned">Team</span>' : ''}: ${escapeHtml(c.body)}
                      </div>`
                    )
                    .join('')}</div>`
                : ''
            }
            <form class="portal-comment-form" data-post-id="${escapeHtml(p.id)}" style="display:flex;gap:6px;margin-top:8px">
              <input placeholder="Add a public comment..." required />
              <button class="btn btn-secondary btn-sm" type="submit">Comment</button>
            </form>
          </div>
        </div>`
          )
          .join('');

  document.querySelectorAll('[data-upvote-id]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      await portalApi(`/api/portal/posts/${encodeURIComponent(btn.dataset.upvoteId)}/vote`, {
        method: 'POST',
        body: {
          workspace: portalState.workspaceParam || ws.slug,
          voterEmail: getVoterEmail() || undefined,
          voterKey: portalState.voterKey
        }
      });
      await loadPortal();
    });
  });

  document.querySelectorAll('.portal-comment-form').forEach((form) => {
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const input = form.querySelector('input');
      await portalApi(`/api/portal/posts/${encodeURIComponent(form.dataset.postId)}/comments`, {
        method: 'POST',
        body: {
          workspace: portalState.workspaceParam || ws.slug,
          authorName: document.getElementById('portalAuthorName').value.trim() || getVoterEmail() || 'Customer',
          body: input.value.trim()
        }
      });
      input.value = '';
      toast('Comment added');
      await loadPortal();
    });
  });

  // Render Public Roadmap
  const lanes = [
    ['planned', 'Planned'],
    ['in_progress', 'In Progress'],
    ['shipped', 'Shipped']
  ];
  document.getElementById('portalRoadmapKanban').innerHTML = lanes
    .map(
      ([k, title]) => `
    <div class="kanban-lane">
      <div class="kanban-header"><strong>${title}</strong><span class="badge">${(data.roadmap[k] || []).length}</span></div>
      ${(data.roadmap[k] || [])
        .map(
          (p) => `
        <div class="kanban-card">
          <strong>${escapeHtml(p.title)}</strong>
          <div class="post-meta">
            <span>▲ ${p.voteCount ?? '—'}</span>
            ${p.eta ? `<span>${escapeHtml(p.eta)}</span>` : ''}
          </div>
        </div>`
        )
        .join('')}
    </div>`
    )
    .join('');

  // Render Changelogs
  const emojiMap = { rocket: '🚀', heart: '❤️', thumbsup: '👍', eyes: '👀' };
  document.getElementById('portalChangelogsList').innerHTML =
    data.changelogs.length === 0
      ? '<div class="card"><p style="color:var(--muted)">No published releases yet.</p></div>'
      : data.changelogs
          .map(
            (c) => `
        <div class="card">
          <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px">
            <h3 style="margin:0">${c.version ? `[${escapeHtml(c.version)}] ` : ''}${escapeHtml(c.title)}</h3>
            <small style="color:var(--muted)">${escapeHtml((c.publishedAt || '').slice(0, 10))}</small>
          </div>
          <div class="post-meta" style="margin-bottom:10px">
            ${(c.labels || []).map((l) => `<span class="badge badge-${escapeHtml(l)}">${escapeHtml(l)}</span>`).join('')}
          </div>
          <div style="margin-bottom:12px">${c.bodyHtml}</div>
          <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:10px">
            ${Object.entries(emojiMap)
              .map(
                ([key, icon]) => `<button class="btn btn-secondary btn-sm" data-react-chg="${escapeHtml(c.id)}" data-emoji="${key}">${icon} ${c.reactions?.[key] || 0}</button>`
              )
              .join('')}
          </div>
          <form class="portal-release-fb" data-chg-id="${escapeHtml(c.id)}" style="display:flex;gap:6px">
            <select style="width:120px"><option value="positive">Loved it</option><option value="neutral">Neutral</option><option value="negative">Needs work</option></select>
            <input placeholder="Send quick release feedback to the team..." required />
            <button class="btn btn-sm" type="submit">Send</button>
          </form>
        </div>`
          )
          .join('');

  document.querySelectorAll('[data-react-chg]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      await portalApi(`/api/portal/changelogs/${encodeURIComponent(btn.dataset.reactChg)}/react`, {
        method: 'POST',
        body: {
          workspace: portalState.workspaceParam || ws.slug,
          emoji: btn.dataset.emoji,
          voterKey: portalState.voterKey
        }
      });
      await loadPortal();
    });
  });

  document.querySelectorAll('.portal-release-fb').forEach((form) => {
    form.addEventListener('submit', async (e) => {
      e.preventDefault();
      const sel = form.querySelector('select');
      const input = form.querySelector('input');
      await portalApi(`/api/portal/changelogs/${encodeURIComponent(form.dataset.chgId)}/feedback`, {
        method: 'POST',
        body: {
          workspace: portalState.workspaceParam || ws.slug,
          sentiment: sel.value,
          message: input.value.trim(),
          authorName: document.getElementById('portalAuthorName').value.trim() || getVoterEmail() || 'Customer'
        }
      });
      input.value = '';
      toast('Release feedback sent — thank you!');
      await loadPortal();
    });
  });
}

// Tabs
document.querySelectorAll('.tab-btn').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.tab-btn').forEach((b) => b.classList.toggle('active', b === btn));
    document.querySelectorAll('#portalBody .view-section').forEach((s) => s.classList.remove('active'));
    document.getElementById(`tab-${btn.dataset.tab}`)?.classList.add('active');
    if (btn.dataset.tab === 'changelog') {
      localStorage.setItem('pb_changelog_last_seen', new Date().toISOString());
      document.getElementById('unreadBadge').style.display = 'none';
    }
  });
});

// PIN unlock
document.getElementById('pinUnlockForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const res = await portalApi('/api/portal/unlock', {
      method: 'POST',
      body: {
        workspace: portalState.workspaceParam,
        pin: document.getElementById('portalPinInput').value
      }
    });
    portalState.portalToken = res.token;
    toast('Portal unlocked');
    await loadPortal();
  } catch (err) {
    toast(err.message);
  }
});

// Duplicate suggestions on portal
let portalDupTimer = null;
document.getElementById('portalPostTitle').addEventListener('input', (e) => {
  clearTimeout(portalDupTimer);
  const title = e.target.value.trim();
  const box = document.getElementById('portalDuplicateBox');
  if (title.length < 4) { box.innerHTML = ''; return; }
  portalDupTimer = setTimeout(async () => {
    try {
      const { suggestions } = await portalApi('/api/portal/posts/suggest-duplicates', {
        method: 'POST',
        body: { workspace: portalState.workspaceParam || portalState.data?.workspace?.slug, title }
      });
      box.innerHTML = suggestions.length > 0
        ? `<div class="internal-note"><strong>Similar ideas already exist:</strong> ${suggestions.map((s) => escapeHtml(s.title)).join(' • ')}</div>`
        : '';
    } catch {
      box.innerHTML = '';
    }
  }, 250);
});

document.getElementById('portalSubmitForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const res = await portalApi('/api/portal/posts', {
    method: 'POST',
    body: {
      workspace: portalState.workspaceParam || portalState.data?.workspace?.slug,
      boardId: document.getElementById('portalBoardSelect').value,
      authorName: document.getElementById('portalAuthorName').value.trim() || 'Customer',
      voterEmail: getVoterEmail() || undefined,
      voterKey: portalState.voterKey,
      title: document.getElementById('portalPostTitle').value.trim(),
      description: document.getElementById('portalPostDesc').value.trim()
    }
  });
  e.target.reset();
  document.getElementById('portalDuplicateBox').innerHTML = '';
  toast(res.pendingModeration ? 'Idea submitted for moderator review!' : 'Idea published!');
  await loadPortal();
});

loadPortal();
