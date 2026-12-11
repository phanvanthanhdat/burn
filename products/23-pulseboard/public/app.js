const state = {
  workspaces: [],
  activeWorkspaceId: null,
  boards: [],
  customers: [],
  posts: [],
  changelogs: [],
  webhooks: [],
  tokens: [],
  selectedPostId: null,
  sse: null
};

function getApiKey() {
  return document.getElementById('apiKeyInput')?.value?.trim() || 'pb-admin-dev-key';
}

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function fmtUsd(cents) {
  return '$' + Math.round((Number(cents || 0) / 100)).toLocaleString('en-US');
}

function toast(msg) {
  const stack = document.getElementById('toastStack');
  const el = document.createElement('div');
  el.className = 'toast';
  el.textContent = msg;
  stack.appendChild(el);
  setTimeout(() => el.remove(), 3500);
}

async function api(path, options = {}) {
  const headers = { Authorization: `Bearer ${getApiKey()}`, ...(options.headers || {}) };
  if (options.body && typeof options.body !== 'string') {
    headers['Content-Type'] = 'application/json';
  }
  const resp = await fetch(path, {
    method: options.method || 'GET',
    headers,
    body: options.body ? (typeof options.body === 'string' ? options.body : JSON.stringify(options.body)) : undefined
  });
  const data = await resp.json().catch(() => ({}));
  if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
  return data;
}

function activeWs() {
  return state.workspaces.find((w) => w.id === state.activeWorkspaceId) || state.workspaces[0] || null;
}

async function loadWorkspaces() {
  const { workspaces } = await api('/api/workspaces');
  state.workspaces = workspaces;
  if (!state.activeWorkspaceId || !workspaces.some((w) => w.id === state.activeWorkspaceId)) {
    state.activeWorkspaceId = workspaces[0]?.id || null;
  }
  const sel = document.getElementById('workspaceSelect');
  sel.innerHTML = workspaces
    .map((w) => `<option value="${escapeHtml(w.id)}" ${w.id === state.activeWorkspaceId ? 'selected' : ''}>${escapeHtml(w.name)}</option>`)
    .join('');

  const ws = activeWs();
  if (ws) {
    document.getElementById('openPortalLink').href = `/portal?workspace=${encodeURIComponent(ws.slug)}`;
    document.getElementById('rssFeedLink').href = `/feeds/${encodeURIComponent(ws.slug)}/changelog.xml`;
    document.getElementById('wsModeration').value = ws.moderationMode || 'open';
    document.getElementById('widgetSnippet').textContent =
      `<script src="${location.origin}/widget/${ws.workspaceKey}.js" data-position="bottom-right" async></script>`;
  }
}

async function loadOverview() {
  const wsId = state.activeWorkspaceId;
  const data = await api(`/api/overview?workspaceId=${encodeURIComponent(wsId || '')}`);
  const a = data.analytics;
  document.getElementById('overviewKpis').innerHTML = `
    <div class="kpi-card"><div class="kpi-label">Pipeline Influenced ARR</div><div class="kpi-value">${fmtUsd(a.totalPipelineArrCents)}</div><div class="kpi-sub">${a.activePosts} active requests</div></div>
    <div class="kpi-card"><div class="kpi-label">Shipped ARR Impact</div><div class="kpi-value">${fmtUsd(a.shippedArrCents)}</div><div class="kpi-sub">${a.statusCounts.shipped || 0} shipped features</div></div>
    <div class="kpi-card"><div class="kpi-label">Customer Demand</div><div class="kpi-value">${a.totalVotes} votes</div><div class="kpi-sub">${a.uniqueVotingAccounts} unique accounts</div></div>
    <div class="kpi-card"><div class="kpi-label">Changelog Engagement</div><div class="kpi-value">${a.publishedChangelogs} releases</div><div class="kpi-sub">${a.totalReactions} reactions • ${a.totalReleaseFeedback} notes</div></div>
  `;

  document.getElementById('overviewTopArr').innerHTML =
    data.topByArr.length === 0
      ? '<p style="color:var(--muted)">No unshipped requests yet.</p>'
      : data.topByArr
          .map(
            (p) => `
        <div class="post-item">
          <div class="vote-chip"><span>▲</span><span>${p.metrics.voteCount}</span></div>
          <div class="post-item-body">
            <strong>${escapeHtml(p.title)}</strong>
            <div class="post-meta">
              <span class="badge badge-${escapeHtml(p.status)}">${escapeHtml(p.status.replace(/_/g, ' '))}</span>
              <span class="arr-pill">${fmtUsd(p.metrics.combinedRevenueArrCents)} ARR</span>
              <span>${p.metrics.uniqueAccountsCount} accts</span>
              ${p.metrics.riceScore !== null ? `<span>RICE: ${p.metrics.riceScore}</span>` : ''}
            </div>
          </div>
        </div>`
          )
          .join('');

  document.getElementById('overviewTransitions').innerHTML =
    data.recentTransitions.length === 0
      ? '<p style="color:var(--muted)">No status transitions recorded yet. Move a post on the Roadmap to close the customer loop.</p>'
      : data.recentTransitions
          .map(
            (t) => `
        <div class="public-comment">
          <strong>${escapeHtml(t.postTitle)}</strong><br/>
          <span class="badge badge-${escapeHtml(t.fromStatus)}">${escapeHtml(t.fromStatus)}</span> &rarr;
          <span class="badge badge-${escapeHtml(t.toStatus)}">${escapeHtml(t.toStatus)}</span>
          <span style="color:var(--muted);font-size:12px"> • ${t.notifiedSubscribers} subscribers notified</span>
        </div>`
          )
          .join('');
}

async function loadBoardsAndCustomers() {
  const wsId = state.activeWorkspaceId || '';
  const [{ boards }, { customers }] = await Promise.all([
    api(`/api/boards?workspaceId=${encodeURIComponent(wsId)}`),
    api(`/api/customers?workspaceId=${encodeURIComponent(wsId)}`)
  ]);
  state.boards = boards;
  state.customers = customers;

  const boardOpts = boards.map((b) => `<option value="${escapeHtml(b.id)}">${escapeHtml(b.name)}</option>`).join('');
  document.getElementById('filterBoard').innerHTML = `<option value="">All Boards</option>${boardOpts}`;
  document.getElementById('newPostBoard').innerHTML = boardOpts;

  document.getElementById('newPostCustomer').innerHTML =
    `<option value="">— None —</option>` +
    customers.map((c) => `<option value="${escapeHtml(c.id)}">${escapeHtml(c.name)} (${escapeHtml(c.company)} • ${fmtUsd(c.arrCents)} ARR)</option>`).join('');

  document.getElementById('customersTableBody').innerHTML = customers
    .map(
      (c) => `
    <tr>
      <td><strong>${escapeHtml(c.name)}</strong><br/><small style="color:var(--muted)">${escapeHtml(c.email || '')}</small></td>
      <td>${escapeHtml(c.company || '')}<br/><small style="color:var(--muted)">${escapeHtml(c.accountId || '')}</small></td>
      <td><span class="badge badge-${escapeHtml(c.plan)}">${escapeHtml(c.plan)}</span></td>
      <td><strong>${fmtUsd(c.arrCents)}</strong></td>
      <td>${c.votesCast}</td>
    </tr>`
    )
    .join('');
}

async function loadPosts() {
  const params = new URLSearchParams({
    workspaceId: state.activeWorkspaceId || '',
    boardId: document.getElementById('filterBoard').value,
    status: document.getElementById('filterStatus').value,
    sortBy: document.getElementById('filterSort').value,
    q: document.getElementById('filterQuery').value.trim()
  });
  if (document.getElementById('filterStatus').value === 'merged') params.set('includeMerged', '1');
  const { posts } = await api(`/api/posts?${params.toString()}`);
  state.posts = posts;

  document.getElementById('chgLinkedPost').innerHTML =
    `<option value="">— Optional linked post —</option>` +
    posts.map((p) => `<option value="${escapeHtml(p.id)}">${escapeHtml(p.title)} (${escapeHtml(p.status)})</option>`).join('');

  const listEl = document.getElementById('postsListContainer');
  listEl.innerHTML =
    posts.length === 0
      ? '<div class="card"><p style="color:var(--muted)">No matching feature posts.</p></div>'
      : posts
          .map(
            (p) => `
        <div class="post-item" data-post-id="${escapeHtml(p.id)}" style="cursor:pointer">
          <div class="vote-chip"><span>▲</span><span>${p.metrics.voteCount}</span></div>
          <div class="post-item-body">
            <strong>${escapeHtml(p.title)}</strong>
            <div style="color:var(--muted);font-size:12px;margin-top:2px">${escapeHtml((p.description || '').slice(0, 140))}</div>
            <div class="post-meta">
              <span class="badge badge-${escapeHtml(p.status)}">${escapeHtml(p.status.replace(/_/g, ' '))}</span>
              <span class="arr-pill">${fmtUsd(p.metrics.combinedRevenueArrCents)} ARR</span>
              <span>${p.metrics.uniqueAccountsCount} accts</span>
              ${p.metrics.blockerCount > 0 ? `<span class="badge badge-security">${p.metrics.blockerCount} blocker</span>` : ''}
              <span>💬 ${p.publicCommentCount} pub / ${p.internalNoteCount} int</span>
            </div>
          </div>
        </div>`
          )
          .join('');

  listEl.querySelectorAll('[data-post-id]').forEach((el) => {
    el.addEventListener('click', () => inspectPost(el.dataset.postId));
  });

  if (state.selectedPostId && posts.some((p) => p.id === state.selectedPostId)) {
    await inspectPost(state.selectedPostId);
  }
}

async function inspectPost(postId) {
  state.selectedPostId = postId;
  const { post, votes, comments, duplicates } = await api(`/api/posts/${encodeURIComponent(postId)}`);
  const otherPosts = state.posts.filter((p) => p.id !== post.id && p.status !== 'merged');

  document.getElementById('postInspector').innerHTML = `
    <div style="display:flex;justify-content:space-between;gap:8px;align-items:flex-start">
      <div>
        <h4 style="margin:0 0 4px;font-size:16px">${escapeHtml(post.title)}</h4>
        <div class="post-meta">
          <span class="badge badge-${escapeHtml(post.status)}">${escapeHtml(post.status.replace(/_/g, ' '))}</span>
          <span class="arr-pill">${fmtUsd(post.metrics.combinedRevenueArrCents)} Combined ARR</span>
          <span>Base ARR: ${fmtUsd(post.metrics.totalArrCents)}</span>
          <span>Opp ARR: ${fmtUsd(post.metrics.opportunityArrCents)}</span>
        </div>
      </div>
    </div>
    <p style="color:var(--muted);margin:10px 0">${escapeHtml(post.description)}</p>

    <form id="inspectorUpdateForm" class="card" style="padding:12px;background:#0b1220">
      <div class="form-row">
        <div>
          <label class="field-label">Status</label>
          <select id="inspStatus">
            ${['pending_moderation', 'under_review', 'planned', 'in_progress', 'shipped', 'declined']
              .map((s) => `<option value="${s}" ${post.status === s ? 'selected' : ''}>${s.replace(/_/g, ' ')}</option>`)
              .join('')}
          </select>
        </div>
        <div>
          <label class="field-label">Target ETA</label>
          <input id="inspEta" value="${escapeHtml(post.eta || '')}" placeholder="Q2 2026" />
        </div>
      </div>
      <div class="form-row">
        <div><label class="field-label">Reach</label><input id="inspReach" type="number" value="${post.rice?.reach || 50}" /></div>
        <div><label class="field-label">Impact</label><input id="inspImpact" type="number" step="0.5" value="${post.rice?.impact || 2}" /></div>
        <div><label class="field-label">Conf %</label><input id="inspConf" type="number" value="${post.rice?.confidence || 80}" /></div>
        <div><label class="field-label">Effort</label><input id="inspEffort" type="number" step="0.5" value="${post.rice?.effort || 2}" /></div>
      </div>
      <button class="btn btn-sm" type="submit">Update Status &amp; RICE</button>
    </form>

    <form id="inspectorVoteForm" class="card" style="padding:12px;background:#0b1220">
      <label class="field-label">Vote on Behalf of Customer (CS / Sales)</label>
      <div class="form-row">
        <select id="inspVoteCustomer">${state.customers
          .map((c) => `<option value="${escapeHtml(c.id)}">${escapeHtml(c.name)} — ${escapeHtml(c.company)} (${fmtUsd(c.arrCents)})</option>`)
          .join('')}</select>
        <select id="inspVoteUrgency">
          <option value="blocker">Blocker</option>
          <option value="important" selected>Important</option>
          <option value="nice_to_have">Nice to have</option>
        </select>
        <input id="inspVoteOpp" type="number" min="0" placeholder="Deal Opp USD" value="0" />
      </div>
      <button class="btn btn-secondary btn-sm" type="submit">+ Log Customer Vote</button>
    </form>

    ${
      post.status !== 'merged' && otherPosts.length > 0
        ? `<div class="card" style="padding:12px;background:#0b1220">
            <label class="field-label">Atomic Duplicate Merge (Transfers unique votes &amp; comments)</label>
            <div style="display:flex;gap:8px">
              <select id="inspMergeTarget">${otherPosts.map((p) => `<option value="${escapeHtml(p.id)}">${escapeHtml(p.title)}</option>`).join('')}</select>
              <button class="btn btn-danger btn-sm" id="btnMergePost" type="button">Merge Into Target</button>
            </div>
            ${duplicates.length > 0 ? `<small style="color:var(--muted)">Top match: ${escapeHtml(duplicates[0].title)} (${Math.round(duplicates[0].similarity * 100)}%)</small>` : ''}
          </div>`
        : ''
    }

    <h4 style="margin:12px 0 6px">Comments (${comments.length})</h4>
    <div>
      ${comments
        .map(
          (c) => `
        <div class="${c.isInternal ? 'internal-note' : c.isOfficial ? 'official-comment' : 'public-comment'}">
          <div style="font-size:12px;font-weight:600">
            ${escapeHtml(c.authorName)}
            ${c.isInternal ? '<span class="badge badge-in_progress">INTERNAL ONLY</span>' : ''}
            ${c.isOfficial ? '<span class="badge badge-planned">OFFICIAL</span>' : ''}
          </div>
          <div>${escapeHtml(c.body)}</div>
        </div>`
        )
        .join('')}
    </div>
    <form id="inspectorCommentForm" style="margin-top:8px">
      <textarea id="inspCommentBody" rows="2" required placeholder="Write official response or internal PM/Sales note..."></textarea>
      <div style="display:flex;gap:10px;align-items:center;margin-top:6px">
        <label style="font-size:12px"><input type="checkbox" id="inspCommentInternal" style="width:auto" /> Internal Note (hidden from portal)</label>
        <label style="font-size:12px"><input type="checkbox" id="inspCommentOfficial" checked style="width:auto" /> Official Response</label>
        <button class="btn btn-sm" type="submit">Post Comment</button>
      </div>
    </form>
  `;

  document.getElementById('inspectorUpdateForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    await api(`/api/posts/${encodeURIComponent(post.id)}`, {
      method: 'PATCH',
      body: {
        status: document.getElementById('inspStatus').value,
        eta: document.getElementById('inspEta').value.trim() || null,
        rice: {
          reach: Number(document.getElementById('inspReach').value),
          impact: Number(document.getElementById('inspImpact').value),
          confidence: Number(document.getElementById('inspConf').value),
          effort: Number(document.getElementById('inspEffort').value)
        }
      }
    });
    toast('Feature status & RICE updated');
    await refreshAll();
  });

  document.getElementById('inspectorVoteForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    await api(`/api/posts/${encodeURIComponent(post.id)}/vote`, {
      method: 'POST',
      body: {
        customerId: document.getElementById('inspVoteCustomer').value,
        urgency: document.getElementById('inspVoteUrgency').value,
        opportunityArrCents: Math.round(Number(document.getElementById('inspVoteOpp').value || 0) * 100),
        onBehalfBy: 'Studio PM'
      }
    });
    toast('Customer vote logged');
    await refreshAll();
  });

  document.getElementById('btnMergePost')?.addEventListener('click', async () => {
    const targetPostId = document.getElementById('inspMergeTarget').value;
    const res = await api(`/api/posts/${encodeURIComponent(post.id)}/merge`, {
      method: 'POST',
      body: { targetPostId }
    });
    toast(`Merged! Transferred ${res.transferredVotes} votes (${res.deduplicatedVotes} deduplicated).`);
    state.selectedPostId = targetPostId;
    await refreshAll();
  });

  document.getElementById('inspectorCommentForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    await api(`/api/posts/${encodeURIComponent(post.id)}/comments`, {
      method: 'POST',
      body: {
        body: document.getElementById('inspCommentBody').value,
        isInternal: document.getElementById('inspCommentInternal').checked,
        isOfficial: document.getElementById('inspCommentOfficial').checked,
        authorName: 'Product Team'
      }
    });
    toast('Comment posted');
    await inspectPost(post.id);
  });
}

async function loadMatrix() {
  const params = new URLSearchParams({
    workspaceId: state.activeWorkspaceId || '',
    plan: document.getElementById('matrixPlanFilter').value,
    sortBy: document.getElementById('matrixSort').value
  });
  const { posts } = await api(`/api/posts?${params.toString()}`);
  document.getElementById('matrixTableBody').innerHTML = posts
    .map(
      (p) => `
    <tr>
      <td><strong>${escapeHtml(p.title)}</strong><br/><small style="color:var(--muted)">${escapeHtml(p.boardName || '')}</small></td>
      <td><span class="badge badge-${escapeHtml(p.status)}">${escapeHtml(p.status.replace(/_/g, ' '))}</span></td>
      <td>${p.metrics.voteCount} (${p.metrics.uniqueAccountsCount} accts)</td>
      <td>${fmtUsd(p.metrics.totalArrCents)}</td>
      <td>${fmtUsd(p.metrics.opportunityArrCents)}</td>
      <td>${p.metrics.riceScore !== null ? p.metrics.riceScore : '—'}</td>
      <td><strong>${p.metrics.compositeScore}</strong></td>
      <td><button class="btn btn-secondary btn-sm" data-jump-post="${escapeHtml(p.id)}">Inspect</button></td>
    </tr>`
    )
    .join('');

  document.querySelectorAll('[data-jump-post]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      switchView('feedback');
      await inspectPost(btn.dataset.jumpPost);
    });
  });
}

async function loadRoadmap() {
  const { lanes, laneArrCents } = await api(`/api/roadmap?workspaceId=${encodeURIComponent(state.activeWorkspaceId || '')}`);
  const order = [
    ['under_review', 'Under Review', 'planned'],
    ['planned', 'Planned', 'in_progress'],
    ['in_progress', 'In Progress', 'shipped'],
    ['shipped', 'Shipped', null]
  ];
  document.getElementById('roadmapKanban').innerHTML = order
    .map(
      ([key, label, nextStatus]) => `
    <div class="kanban-lane">
      <div class="kanban-header">
        <strong>${label} (${lanes[key].length})</strong>
        <span class="arr-pill">${fmtUsd(laneArrCents[key])}</span>
      </div>
      ${lanes[key]
        .map(
          (p) => `
        <div class="kanban-card">
          <strong>${escapeHtml(p.title)}</strong>
          <div class="post-meta">
            <span>▲ ${p.metrics.voteCount}</span>
            <span class="arr-pill">${fmtUsd(p.metrics.combinedRevenueArrCents)}</span>
            ${p.eta ? `<span>${escapeHtml(p.eta)}</span>` : ''}
          </div>
          ${
            nextStatus
              ? `<button class="btn btn-secondary btn-sm" data-move-post="${escapeHtml(p.id)}" data-next-status="${nextStatus}">Move to ${nextStatus.replace(/_/g, ' ')} &rarr;</button>`
              : ''
          }
        </div>`
        )
        .join('')}
    </div>`
    )
    .join('');

  document.querySelectorAll('[data-move-post]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      await api(`/api/posts/${encodeURIComponent(btn.dataset.movePost)}`, {
        method: 'PATCH',
        body: { status: btn.dataset.nextStatus }
      });
      toast(`Moved to ${btn.dataset.nextStatus.replace(/_/g, ' ')}`);
      await refreshAll();
    });
  });
}

async function loadChangelogs() {
  const { changelogs } = await api(`/api/changelogs?workspaceId=${encodeURIComponent(state.activeWorkspaceId || '')}`);
  state.changelogs = changelogs;
  document.getElementById('changelogsList').innerHTML =
    changelogs.length === 0
      ? '<p style="color:var(--muted)">No releases yet.</p>'
      : changelogs
          .map(
            (c) => `
        <div class="post-item" style="flex-direction:column;gap:8px">
          <div style="display:flex;justify-content:space-between;width:100%;align-items:center">
            <div>
              <strong>${c.version ? `[${escapeHtml(c.version)}] ` : ''}${escapeHtml(c.title)}</strong>
              <span class="badge badge-${c.status === 'published' ? 'shipped' : 'planned'}">${escapeHtml(c.status)}</span>
            </div>
            ${
              c.status !== 'published'
                ? `<button class="btn btn-success btn-sm" data-publish-chg="${escapeHtml(c.id)}">Publish Now</button>`
                : `<small style="color:var(--muted)">${escapeHtml((c.publishedAt || '').slice(0, 10))}</small>`
            }
          </div>
          <div style="color:var(--muted);font-size:13px">${escapeHtml(c.summary)}</div>
          <div class="post-meta">
            ${(c.labels || []).map((l) => `<span class="badge badge-${escapeHtml(l)}">${escapeHtml(l)}</span>`).join('')}
            <span>🚀 ${c.reactions?.rocket || 0}</span>
            <span>❤️ ${c.reactions?.heart || 0}</span>
            <span>👍 ${c.reactions?.thumbsup || 0}</span>
            <span>💬 ${(c.feedback || []).length} feedback</span>
          </div>
        </div>`
          )
          .join('');

  document.querySelectorAll('[data-publish-chg]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      await api(`/api/changelogs/${encodeURIComponent(btn.dataset.publishChg)}/publish`, { method: 'POST', body: {} });
      toast('Release published & linked posts shipped!');
      await refreshAll();
    });
  });
}

async function loadGovernance() {
  const wsId = state.activeWorkspaceId || '';
  const [{ webhooks }, { deliveries }, { tokens }, { auditLog, verification }] = await Promise.all([
    api(`/api/webhooks?workspaceId=${encodeURIComponent(wsId)}`),
    api(`/api/webhooks/deliveries?workspaceId=${encodeURIComponent(wsId)}`),
    api('/api/tokens'),
    api(`/api/audit?workspaceId=${encodeURIComponent(wsId)}`)
  ]);
  state.webhooks = webhooks;
  state.tokens = tokens;

  document.getElementById('webhooksList').innerHTML =
    webhooks.length === 0
      ? '<p style="color:var(--muted)">No webhooks configured.</p>'
      : webhooks
          .map(
            (h) => `
        <div class="public-comment" style="display:flex;justify-content:space-between;align-items:center">
          <div><strong>${escapeHtml(h.name)}</strong> (${escapeHtml(h.format)})<br/><small style="color:var(--muted)">${escapeHtml(h.url)}</small></div>
          <button class="btn btn-secondary btn-sm" data-rotate-wh="${escapeHtml(h.id)}">Rotate Secret</button>
        </div>`
          )
          .join('') +
        (deliveries.length > 0
          ? `<h4 style="margin:10px 0 6px;font-size:13px">Recent Deliveries (${deliveries.length})</h4>` +
            deliveries
              .slice(0, 5)
              .map(
                (d) => `<div style="font-size:12px;display:flex;justify-content:space-between;padding:4px 0">
                  <span>${escapeHtml(d.event)} — <strong>${escapeHtml(d.status)}</strong> (${d.httpStatus || d.error || ''})</span>
                  <button class="btn btn-secondary btn-sm" data-replay-dlv="${escapeHtml(d.id)}">Replay</button>
                </div>`
              )
              .join('')
          : '');

  document.querySelectorAll('[data-rotate-wh]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const res = await api(`/api/webhooks/${encodeURIComponent(btn.dataset.rotateWh)}/rotate-secret`, { method: 'POST', body: {} });
      toast(`Rotated! New secret: ${res.secret.slice(0, 14)}...`);
      await loadGovernance();
    });
  });

  document.querySelectorAll('[data-replay-dlv]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      await api(`/api/webhooks/deliveries/${encodeURIComponent(btn.dataset.replayDlv)}/replay`, { method: 'POST', body: {} });
      toast('Delivery replayed');
      await loadGovernance();
    });
  });

  document.getElementById('tokensList').innerHTML = tokens
    .map(
      (t) => `
    <div class="public-comment" style="display:flex;justify-content:space-between;align-items:center">
      <div><strong>${escapeHtml(t.name)}</strong> <span class="badge">${escapeHtml(t.role)}</span> <code>${escapeHtml(t.prefix)}...</code></div>
      ${t.revoked ? '<span class="badge badge-declined">Revoked</span>' : `<button class="btn btn-danger btn-sm" data-revoke-tok="${escapeHtml(t.id)}">Revoke</button>`}
    </div>`
    )
    .join('');

  document.querySelectorAll('[data-revoke-tok]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      await api(`/api/tokens/${encodeURIComponent(btn.dataset.revokeTok)}/revoke`, { method: 'POST', body: {} });
      toast('API token revoked');
      await loadGovernance();
    });
  });

  document.getElementById('auditStatusBanner').innerHTML = `<span class="badge ${verification.valid ? 'badge-shipped' : 'badge-declined'}">Chain ${verification.valid ? 'VERIFIED' : 'TAMPERED'}</span> • ${verification.checked} events • Head: <code>${escapeHtml(String(verification.headHash || '').slice(0, 18))}</code>`;
  document.getElementById('auditLogList').innerHTML = auditLog
    .slice(0, 30)
    .map((a) => `<div style="font-size:12px;padding:4px 0;border-bottom:1px solid var(--border)">#${a.seq} <strong>${escapeHtml(a.action)}</strong> by ${escapeHtml(a.actor)} <span style="color:var(--muted)">${escapeHtml(a.ts)}</span></div>`)
    .join('');
}

function connectSse() {
  if (state.sse) state.sse.close();
  const es = new EventSource(`/api/stream?token=${encodeURIComponent(getApiKey())}`);
  es.addEventListener('connected', () => {
    document.getElementById('sseStatus').textContent = 'Live SSE Connected';
  });
  for (const ev of ['post.created', 'post.voted', 'post.updated', 'post.merged', 'changelog.published', 'changelog.reacted']) {
    es.addEventListener(ev, () => refreshAll());
  }
  es.onerror = () => {
    document.getElementById('sseStatus').textContent = 'SSE Reconnecting...';
  };
  state.sse = es;
}

function switchView(viewName) {
  document.querySelectorAll('.view-section').forEach((s) => s.classList.remove('active'));
  document.getElementById(`view-${viewName}`)?.classList.add('active');
  document.querySelectorAll('#mainNav button').forEach((b) => b.classList.toggle('active', b.dataset.view === viewName));
}

async function refreshAll() {
  try {
    await loadWorkspaces();
    await loadBoardsAndCustomers();
    await Promise.all([loadOverview(), loadPosts(), loadMatrix(), loadRoadmap(), loadChangelogs(), loadGovernance()]);
  } catch (err) {
    toast(`Error: ${err.message}`);
  }
}

async function downloadFile(endpoint, filename) {
  const resp = await fetch(endpoint, { headers: { Authorization: `Bearer ${getApiKey()}` } });
  const blob = await resp.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

// Event Wiring
document.querySelectorAll('#mainNav button').forEach((btn) => {
  btn.addEventListener('click', () => switchView(btn.dataset.view));
});

document.getElementById('workspaceSelect').addEventListener('change', (e) => {
  state.activeWorkspaceId = e.target.value;
  state.selectedPostId = null;
  refreshAll();
});

document.getElementById('apiKeyInput').addEventListener('change', () => {
  connectSse();
  refreshAll();
});

document.getElementById('btnRefreshAll').addEventListener('click', refreshAll);
document.getElementById('btnRefreshRoadmap').addEventListener('click', loadRoadmap);
document.getElementById('btnExportPostsCsv').addEventListener('click', () =>
  downloadFile(`/api/exports/posts.csv?workspaceId=${encodeURIComponent(state.activeWorkspaceId || '')}`, 'pulseboard-posts.csv')
);
document.getElementById('btnExportCustomersCsv').addEventListener('click', () =>
  downloadFile(`/api/exports/customers.csv?workspaceId=${encodeURIComponent(state.activeWorkspaceId || '')}`, 'pulseboard-customers.csv')
);
document.getElementById('btnExportChangelogCsv').addEventListener('click', () =>
  downloadFile(`/api/exports/changelog.csv?workspaceId=${encodeURIComponent(state.activeWorkspaceId || '')}`, 'pulseboard-changelog.csv')
);
document.getElementById('btnOpenRoadmapReport').addEventListener('click', () => {
  window.open(`/api/reports/roadmap.html?workspaceId=${encodeURIComponent(state.activeWorkspaceId || '')}&token=${encodeURIComponent(getApiKey())}`, '_blank');
});

for (const id of ['filterBoard', 'filterStatus', 'filterSort', 'filterQuery']) {
  document.getElementById(id).addEventListener('input', loadPosts);
}
for (const id of ['matrixPlanFilter', 'matrixSort']) {
  document.getElementById(id).addEventListener('change', loadMatrix);
}

// Live duplicate detection while typing new post title
let dupTimer = null;
document.getElementById('newPostTitle').addEventListener('input', (e) => {
  clearTimeout(dupTimer);
  const title = e.target.value.trim();
  const box = document.getElementById('duplicateSuggestionsBox');
  if (title.length < 4) {
    box.innerHTML = '';
    return;
  }
  dupTimer = setTimeout(async () => {
    try {
      const { suggestions } = await api('/api/posts/suggest-duplicates', {
        method: 'POST',
        body: { workspaceId: state.activeWorkspaceId, title }
      });
      if (suggestions.length > 0) {
        box.innerHTML = `<div class="internal-note"><strong>Possible duplicates:</strong> ${suggestions
          .map((s) => `${escapeHtml(s.title)} (${Math.round(s.similarity * 100)}%)`)
          .join(' • ')}</div>`;
      } else {
        box.innerHTML = '';
      }
    } catch {
      box.innerHTML = '';
    }
  }, 250);
});

document.getElementById('createPostForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  await api('/api/posts', {
    method: 'POST',
    body: {
      boardId: document.getElementById('newPostBoard').value,
      status: document.getElementById('newPostStatus').value,
      title: document.getElementById('newPostTitle').value,
      description: document.getElementById('newPostDesc').value,
      customerId: document.getElementById('newPostCustomer').value || undefined,
      opportunityArrCents: Math.round(Number(document.getElementById('newPostOppArr').value || 0) * 100)
    }
  });
  e.target.reset();
  document.getElementById('duplicateSuggestionsBox').innerHTML = '';
  toast('Feature post created');
  await refreshAll();
});

document.getElementById('createChangelogForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const linked = document.getElementById('chgLinkedPost').value;
  await api('/api/changelogs', {
    method: 'POST',
    body: {
      workspaceId: state.activeWorkspaceId,
      version: document.getElementById('chgVersion').value.trim(),
      status: document.getElementById('chgStatus').value,
      title: document.getElementById('chgTitle').value.trim(),
      summary: document.getElementById('chgSummary').value.trim(),
      bodyMarkdown: document.getElementById('chgBody').value,
      labels: document.getElementById('chgLabels').value.split(',').map((s) => s.trim()).filter(Boolean),
      linkedPostIds: linked ? [linked] : []
    }
  });
  e.target.reset();
  toast('Changelog entry saved');
  await refreshAll();
});

document.getElementById('btnRunChangelogTick').addEventListener('click', async () => {
  const res = await api('/api/changelogs/tick', { method: 'POST', body: {} });
  toast(`Scheduled tick completed (${res.publishedCount} published)`);
  await refreshAll();
});

document.getElementById('upsertCustomerForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  await api('/api/customers', {
    method: 'POST',
    body: {
      workspaceId: state.activeWorkspaceId,
      name: document.getElementById('cusName').value.trim(),
      email: document.getElementById('cusEmail').value.trim(),
      company: document.getElementById('cusCompany').value.trim(),
      accountId: document.getElementById('cusAccountId').value.trim() || undefined,
      plan: document.getElementById('cusPlan').value,
      mrrDollars: Number(document.getElementById('cusMrrDollars').value || 0)
    }
  });
  e.target.reset();
  toast('Customer account saved');
  await refreshAll();
});

document.getElementById('wsSettingsForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  await api(`/api/workspaces/${encodeURIComponent(state.activeWorkspaceId)}`, {
    method: 'PATCH',
    body: {
      moderationMode: document.getElementById('wsModeration').value,
      portalPin: document.getElementById('wsPin').value.trim() || null
    }
  });
  toast('Workspace governance policy updated');
  await refreshAll();
});

document.getElementById('createBoardForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  await api('/api/boards', {
    method: 'POST',
    body: {
      workspaceId: state.activeWorkspaceId,
      name: document.getElementById('newBoardName').value.trim(),
      visibility: document.getElementById('newBoardVisibility').value
    }
  });
  e.target.reset();
  toast('Board created');
  await refreshAll();
});

document.getElementById('btnMintPortalLink').addEventListener('click', async () => {
  const res = await api(`/api/workspaces/${encodeURIComponent(state.activeWorkspaceId)}/portal-link`, {
    method: 'POST',
    body: { ttlHours: 168 }
  });
  document.getElementById('portalLinkOutput').innerHTML = `<div class="code-block">Portal Link: ${escapeHtml(res.portalUrl)}<br/>JTI: ${escapeHtml(res.jti)}</div>`;
  toast('Signed portal link minted');
});

document.getElementById('btnRevealSsoSecret').addEventListener('click', async () => {
  const res = await api(`/api/workspaces/${encodeURIComponent(state.activeWorkspaceId)}/sso-secret`);
  document.getElementById('portalLinkOutput').innerHTML = `<div class="code-block">SSO Secret: ${escapeHtml(res.ssoSecret)}</div>`;
  toast('SSO secret revealed (audited)');
});

document.getElementById('createWebhookForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const res = await api('/api/webhooks', {
    method: 'POST',
    body: {
      workspaceId: state.activeWorkspaceId,
      name: document.getElementById('whName').value.trim(),
      format: document.getElementById('whFormat').value,
      url: document.getElementById('whUrl').value.trim()
    }
  });
  e.target.reset();
  toast(`Webhook registered! Signing secret: ${res.secret.slice(0, 14)}...`);
  await loadGovernance();
});

document.getElementById('createTokenForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  const res = await api('/api/tokens', {
    method: 'POST',
    body: {
      name: document.getElementById('tokName').value.trim(),
      role: document.getElementById('tokRole').value,
      workspaceIds: [state.activeWorkspaceId]
    }
  });
  e.target.reset();
  document.getElementById('newTokenBanner').innerHTML = `<div class="code-block" style="margin-bottom:8px">Copy API key now: ${escapeHtml(res.token)}</div>`;
  toast('Scoped API key created');
  await loadGovernance();
});

document.getElementById('btnVerifyAudit').addEventListener('click', async () => {
  const res = await api('/api/audit/verify');
  toast(res.valid ? `Audit chain VERIFIED (${res.checked} events)` : `Audit chain FAILED: ${res.error}`);
});

document.getElementById('btnDownloadForensics').addEventListener('click', () =>
  downloadFile('/api/forensics/export', 'pulseboard-forensics.json')
);

connectSse();
refreshAll();
