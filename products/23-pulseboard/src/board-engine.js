import crypto from 'node:crypto';
import {
  generateId,
  slugify,
  hashSecret,
  isValidHexColor,
  sanitizePlainObject,
  appendAudit
} from './security.js';
import {
  PLAN_TIERS,
  URGENCY_WEIGHTS,
  computePostMetrics,
  rankPosts,
  findSimilarPosts
} from './prioritization-engine.js';

export const POST_STATUSES = [
  'pending_moderation',
  'under_review',
  'planned',
  'in_progress',
  'shipped',
  'declined',
  'merged'
];

export const ROADMAP_STATUSES = ['planned', 'in_progress', 'shipped'];

export function createWorkspace(state, input, actor = 'admin', nowIso = new Date().toISOString()) {
  const clean = sanitizePlainObject(input || {});
  const name = String(clean.name || '').trim();
  if (!name) throw Object.assign(new Error('Workspace name is required'), { statusCode: 400 });

  const slug = slugify(clean.slug || name, 48);
  if (state.workspaces.some((w) => w.slug === slug)) {
    throw Object.assign(new Error(`Workspace slug "${slug}" already exists`), { statusCode: 409 });
  }

  const primaryColor = isValidHexColor(clean.primaryColor) ? clean.primaryColor.trim() : '#6366f1';
  const moderationMode = clean.moderationMode === 'require_approval' ? 'require_approval' : 'open';
  const portalPinHash = clean.portalPin ? hashSecret(String(clean.portalPin)) : null;

  const workspace = {
    id: generateId('ws', 6),
    name: name.slice(0, 100),
    slug,
    workspaceKey: `pb_ws_${crypto.randomBytes(12).toString('hex')}`,
    brandName: String(clean.brandName || name).trim().slice(0, 100),
    primaryColor,
    customDomain: clean.customDomain ? String(clean.customDomain).trim().toLowerCase().slice(0, 120) : null,
    publicAccess: clean.publicAccess !== false,
    moderationMode,
    showPublicVoteCounts: clean.showPublicVoteCounts !== false,
    portalPinHash,
    ssoSecret: `pb_sso_${crypto.randomBytes(24).toString('hex')}`,
    createdAt: nowIso,
    updatedAt: nowIso
  };

  state.workspaces.push(workspace);
  appendAudit(state.auditLog, {
    actor,
    action: 'workspace.created',
    workspaceId: workspace.id,
    targetId: workspace.id,
    details: { name: workspace.name, slug: workspace.slug, moderationMode }
  });
  return workspace;
}

export function updateWorkspace(state, workspaceId, patch, actor = 'admin', nowIso = new Date().toISOString()) {
  const ws = state.workspaces.find((w) => w.id === workspaceId);
  if (!ws) throw Object.assign(new Error('Workspace not found'), { statusCode: 404 });

  const clean = sanitizePlainObject(patch || {});
  if (clean.name !== undefined) {
    const trimmed = String(clean.name).trim();
    if (!trimmed) throw Object.assign(new Error('Workspace name cannot be empty'), { statusCode: 400 });
    ws.name = trimmed.slice(0, 100);
  }
  if (clean.brandName !== undefined) ws.brandName = String(clean.brandName).trim().slice(0, 100) || ws.name;
  if (clean.primaryColor !== undefined) {
    if (!isValidHexColor(clean.primaryColor)) {
      throw Object.assign(new Error('primaryColor must be a 6-digit hex color like #6366f1'), { statusCode: 400 });
    }
    ws.primaryColor = clean.primaryColor.trim();
  }
  if (clean.customDomain !== undefined) {
    ws.customDomain = clean.customDomain ? String(clean.customDomain).trim().toLowerCase().slice(0, 120) : null;
  }
  if (clean.publicAccess !== undefined) ws.publicAccess = Boolean(clean.publicAccess);
  if (clean.showPublicVoteCounts !== undefined) ws.showPublicVoteCounts = Boolean(clean.showPublicVoteCounts);
  if (clean.moderationMode !== undefined) {
    ws.moderationMode = clean.moderationMode === 'require_approval' ? 'require_approval' : 'open';
  }
  if (clean.portalPin !== undefined) {
    ws.portalPinHash = clean.portalPin ? hashSecret(String(clean.portalPin)) : null;
  }
  if (clean.rotateSsoSecret === true) {
    ws.ssoSecret = `pb_sso_${crypto.randomBytes(24).toString('hex')}`;
  }
  ws.updatedAt = nowIso;

  appendAudit(state.auditLog, {
    actor,
    action: 'workspace.updated',
    workspaceId: ws.id,
    targetId: ws.id,
    details: { moderationMode: ws.moderationMode, publicAccess: ws.publicAccess, rotatedSso: Boolean(clean.rotateSsoSecret) }
  });
  return ws;
}

export function sanitizeWorkspaceAdmin(ws) {
  return {
    id: ws.id,
    name: ws.name,
    slug: ws.slug,
    workspaceKey: ws.workspaceKey,
    brandName: ws.brandName,
    primaryColor: ws.primaryColor,
    customDomain: ws.customDomain,
    publicAccess: ws.publicAccess,
    moderationMode: ws.moderationMode,
    showPublicVoteCounts: ws.showPublicVoteCounts,
    pinProtected: Boolean(ws.portalPinHash),
    ssoSecretPrefix: ws.ssoSecret ? `${ws.ssoSecret.slice(0, 12)}...` : null,
    createdAt: ws.createdAt,
    updatedAt: ws.updatedAt
  };
}

export function sanitizeWorkspacePublic(ws) {
  return {
    id: ws.id,
    slug: ws.slug,
    workspaceKey: ws.workspaceKey,
    brandName: ws.brandName,
    primaryColor: ws.primaryColor,
    publicAccess: ws.publicAccess,
    showPublicVoteCounts: ws.showPublicVoteCounts,
    pinProtected: Boolean(ws.portalPinHash)
  };
}

export function createBoard(state, input, actor = 'admin', nowIso = new Date().toISOString()) {
  const clean = sanitizePlainObject(input || {});
  const ws = state.workspaces.find((w) => w.id === clean.workspaceId);
  if (!ws) throw Object.assign(new Error('Workspace not found'), { statusCode: 404 });

  const name = String(clean.name || '').trim();
  if (!name) throw Object.assign(new Error('Board name is required'), { statusCode: 400 });

  const slug = slugify(clean.slug || name, 48);
  if (state.boards.some((b) => b.workspaceId === ws.id && b.slug === slug)) {
    throw Object.assign(new Error(`Board slug "${slug}" already exists in workspace`), { statusCode: 409 });
  }

  const board = {
    id: generateId('brd', 6),
    workspaceId: ws.id,
    name: name.slice(0, 80),
    slug,
    description: String(clean.description || '').trim().slice(0, 400),
    visibility: clean.visibility === 'private' ? 'private' : 'public',
    allowPublicSubmissions: clean.allowPublicSubmissions !== false,
    categories: Array.isArray(clean.categories)
      ? [...new Set(clean.categories.map((c) => String(c).trim().slice(0, 40)).filter(Boolean))]
      : ['Feature', 'Improvement', 'Integration', 'UX'],
    createdAt: nowIso
  };

  state.boards.push(board);
  appendAudit(state.auditLog, {
    actor,
    action: 'board.created',
    workspaceId: ws.id,
    targetId: board.id,
    details: { name: board.name, slug: board.slug, visibility: board.visibility }
  });
  return board;
}

export function upsertCustomer(state, input, actor = 'admin', nowIso = new Date().toISOString()) {
  const clean = sanitizePlainObject(input || {});
  const ws = state.workspaces.find((w) => w.id === clean.workspaceId);
  if (!ws) throw Object.assign(new Error('Workspace not found'), { statusCode: 404 });

  const email = clean.email ? String(clean.email).trim().toLowerCase() : null;
  const externalId = clean.externalId ? String(clean.externalId).trim() : null;
  const name = String(clean.name || email || externalId || '').trim();
  if (!name) throw Object.assign(new Error('Customer name, email, or externalId is required'), { statusCode: 400 });

  const plan = PLAN_TIERS.includes(String(clean.plan || '').toLowerCase())
    ? String(clean.plan).toLowerCase()
    : 'starter';

  let mrrCents = 0;
  if (Number.isInteger(clean.mrrCents) && clean.mrrCents >= 0) {
    mrrCents = clean.mrrCents;
  } else if (Number.isFinite(Number(clean.mrrDollars)) && Number(clean.mrrDollars) >= 0) {
    mrrCents = Math.round(Number(clean.mrrDollars) * 100);
  }

  let existing = state.customers.find(
    (c) =>
      c.workspaceId === ws.id &&
      ((externalId && c.externalId === externalId) || (email && c.email === email))
  );

  if (existing) {
    existing.name = name.slice(0, 120);
    if (email) existing.email = email;
    if (externalId) existing.externalId = externalId;
    if (clean.company !== undefined) existing.company = String(clean.company || '').trim().slice(0, 120);
    if (clean.accountId !== undefined) existing.accountId = clean.accountId ? String(clean.accountId).trim() : existing.accountId;
    if (clean.domain !== undefined) existing.domain = clean.domain ? String(clean.domain).trim().toLowerCase() : existing.domain;
    if (clean.plan !== undefined) existing.plan = plan;
    if (clean.mrrCents !== undefined || clean.mrrDollars !== undefined) {
      existing.mrrCents = mrrCents;
      existing.arrCents = mrrCents * 12;
    }
    if (Number.isInteger(clean.seats) && clean.seats >= 1) existing.seats = clean.seats;
    if (Array.isArray(clean.tags)) existing.tags = [...new Set(clean.tags.map((t) => String(t).trim()).filter(Boolean))];
    existing.updatedAt = nowIso;
    return existing;
  }

  const domain = clean.domain
    ? String(clean.domain).trim().toLowerCase()
    : email && email.includes('@')
      ? email.split('@')[1]
      : null;

  const customer = {
    id: generateId('cus', 6),
    workspaceId: ws.id,
    externalId,
    email,
    name: name.slice(0, 120),
    company: String(clean.company || (domain ? domain.split('.')[0] : name)).trim().slice(0, 120),
    accountId: clean.accountId ? String(clean.accountId).trim() : domain || generateId('acct', 5),
    domain,
    plan,
    mrrCents,
    arrCents: mrrCents * 12,
    seats: Number.isInteger(clean.seats) && clean.seats >= 1 ? clean.seats : 1,
    tags: Array.isArray(clean.tags) ? [...new Set(clean.tags.map((t) => String(t).trim()).filter(Boolean))] : [],
    createdAt: nowIso,
    updatedAt: nowIso
  };

  state.customers.push(customer);
  appendAudit(state.auditLog, {
    actor,
    action: 'customer.upserted',
    workspaceId: ws.id,
    targetId: customer.id,
    details: { company: customer.company, plan: customer.plan, arrCents: customer.arrCents }
  });
  return customer;
}

export function buildCustomerMap(state, workspaceId = null) {
  const map = new Map();
  for (const c of state.customers) {
    if (!workspaceId || c.workspaceId === workspaceId) {
      map.set(c.id, c);
    }
  }
  return map;
}

export function createPost(state, input, options = {}) {
  const actor = options.actor || 'admin';
  const nowIso = options.nowIso || new Date().toISOString();
  const isPublicSubmission = Boolean(options.isPublicSubmission);
  const clean = sanitizePlainObject(input || {});

  const board = state.boards.find((b) => b.id === clean.boardId);
  if (!board) throw Object.assign(new Error('Board not found'), { statusCode: 404 });
  const ws = state.workspaces.find((w) => w.id === board.workspaceId);
  if (!ws) throw Object.assign(new Error('Workspace not found'), { statusCode: 404 });

  if (isPublicSubmission && (board.visibility === 'private' || !board.allowPublicSubmissions)) {
    throw Object.assign(new Error('Public submissions are disabled on this board'), { statusCode: 403 });
  }

  const title = String(clean.title || '').trim();
  if (title.length < 3) {
    throw Object.assign(new Error('Post title must be at least 3 characters'), { statusCode: 400 });
  }
  const description = String(clean.description || '').trim().slice(0, 5000);

  const defaultStatus = isPublicSubmission && ws.moderationMode === 'require_approval' ? 'pending_moderation' : 'under_review';
  const requestedStatus = !isPublicSubmission && POST_STATUSES.includes(clean.status) ? clean.status : defaultStatus;

  const post = {
    id: generateId('pst', 6),
    workspaceId: ws.id,
    boardId: board.id,
    slug: slugify(title, 56),
    title: title.slice(0, 180),
    description,
    category: String(clean.category || board.categories[0] || 'Feature').trim().slice(0, 48),
    tags: Array.isArray(clean.tags) ? [...new Set(clean.tags.map((t) => String(t).trim().slice(0, 32)).filter(Boolean))] : [],
    status: requestedStatus,
    eta: !isPublicSubmission && clean.eta ? String(clean.eta).trim().slice(0, 32) : null,
    authorCustomerId: clean.customerId || null,
    authorName: String(clean.authorName || clean.voterName || actor || 'Customer').trim().slice(0, 100),
    rice: !isPublicSubmission && clean.rice && typeof clean.rice === 'object'
      ? {
          reach: Number(clean.rice.reach) || 0,
          impact: Number(clean.rice.impact) || 0,
          confidence: Number(clean.rice.confidence) || 0,
          effort: Number(clean.rice.effort) || 0
        }
      : null,
    mergedIntoId: null,
    mergedFromIds: [],
    linkedChangelogId: null,
    subscriberKeys: [],
    createdAt: nowIso,
    updatedAt: nowIso
  };

  state.posts.push(post);

  // Auto-upvote by author if customerId or voterEmail/voterKey provided
  if (clean.customerId || clean.voterEmail || clean.voterKey) {
    addVote(
      state,
      post.id,
      {
        customerId: clean.customerId || null,
        voterEmail: clean.voterEmail || null,
        voterName: post.authorName,
        voterKey: clean.voterKey || null,
        urgency: clean.urgency || 'important',
        opportunityArrCents: !isPublicSubmission ? clean.opportunityArrCents : 0,
        note: clean.voteNote || ''
      },
      { actor, nowIso, skipAudit: true }
    );
  }

  appendAudit(state.auditLog, {
    actor,
    action: 'post.created',
    workspaceId: ws.id,
    targetId: post.id,
    details: { boardId: board.id, title: post.title, status: post.status, public: isPublicSubmission }
  });

  return post;
}

export function updatePost(state, postId, patch, actor = 'admin', nowIso = new Date().toISOString()) {
  const post = state.posts.find((p) => p.id === postId);
  if (!post) throw Object.assign(new Error('Post not found'), { statusCode: 404 });

  const clean = sanitizePlainObject(patch || {});
  const prevStatus = post.status;

  if (clean.title !== undefined) {
    const t = String(clean.title).trim();
    if (t.length < 3) throw Object.assign(new Error('Post title must be at least 3 characters'), { statusCode: 400 });
    post.title = t.slice(0, 180);
  }
  if (clean.description !== undefined) post.description = String(clean.description).trim().slice(0, 5000);
  if (clean.category !== undefined) post.category = String(clean.category).trim().slice(0, 48);
  if (Array.isArray(clean.tags)) {
    post.tags = [...new Set(clean.tags.map((t) => String(t).trim().slice(0, 32)).filter(Boolean))];
  }
  if (clean.eta !== undefined) post.eta = clean.eta ? String(clean.eta).trim().slice(0, 32) : null;
  if (clean.status !== undefined) {
    if (!POST_STATUSES.includes(clean.status) || clean.status === 'merged') {
      throw Object.assign(new Error(`Invalid status "${clean.status}"`), { statusCode: 400 });
    }
    post.status = clean.status;
  }
  if (clean.rice !== undefined) {
    if (clean.rice === null) {
      post.rice = null;
    } else if (typeof clean.rice === 'object') {
      post.rice = {
        reach: Number(clean.rice.reach) || 0,
        impact: Number(clean.rice.impact) || 0,
        confidence: Number(clean.rice.confidence) || 0,
        effort: Number(clean.rice.effort) || 0
      };
    }
  }
  post.updatedAt = nowIso;

  let statusTransition = null;
  if (prevStatus !== post.status) {
    statusTransition = {
      id: generateId('evt', 6),
      workspaceId: post.workspaceId,
      postId: post.id,
      postTitle: post.title,
      fromStatus: prevStatus,
      toStatus: post.status,
      notifiedSubscribers: post.subscriberKeys.length,
      actor,
      ts: nowIso
    };
    state.statusNotifications.push(statusTransition);
  }

  appendAudit(state.auditLog, {
    actor,
    action: statusTransition ? 'post.status_changed' : 'post.updated',
    workspaceId: post.workspaceId,
    targetId: post.id,
    details: statusTransition
      ? { fromStatus: prevStatus, toStatus: post.status, notifiedSubscribers: post.subscriberKeys.length }
      : { title: post.title, eta: post.eta, hasRice: Boolean(post.rice) }
  });

  return { post, statusTransition };
}

export function addVote(state, postId, input, options = {}) {
  const actor = options.actor || 'voter';
  const nowIso = options.nowIso || new Date().toISOString();
  const clean = sanitizePlainObject(input || {});

  let post = state.posts.find((p) => p.id === postId);
  if (!post) throw Object.assign(new Error('Post not found'), { statusCode: 404 });
  if (post.status === 'merged' && post.mergedIntoId) {
    const target = state.posts.find((p) => p.id === post.mergedIntoId);
    if (target) post = target;
  }

  let customer = null;
  if (clean.customerId) {
    customer = state.customers.find((c) => c.id === clean.customerId && c.workspaceId === post.workspaceId);
    if (!customer) throw Object.assign(new Error('Customer not found in workspace'), { statusCode: 404 });
  } else if (clean.voterEmail) {
    const normEmail = String(clean.voterEmail).trim().toLowerCase();
    customer = state.customers.find((c) => c.workspaceId === post.workspaceId && c.email === normEmail) || null;
  }

  const voterKey = customer
    ? `cus:${customer.id}`
    : clean.voterEmail
      ? `email:${String(clean.voterEmail).trim().toLowerCase()}`
      : clean.voterKey
        ? `key:${String(clean.voterKey).trim().slice(0, 80)}`
        : null;

  if (!voterKey) {
    throw Object.assign(new Error('customerId, voterEmail, or voterKey is required to vote'), { statusCode: 400 });
  }

  const existing = state.votes.find((v) => v.postId === post.id && v.voterKey === voterKey);
  if (existing) {
    return { vote: existing, created: false, post };
  }

  const urgency = URGENCY_WEIGHTS[clean.urgency] ? clean.urgency : 'important';
  const opportunityArrCents =
    Number.isInteger(clean.opportunityArrCents) && clean.opportunityArrCents >= 0 ? clean.opportunityArrCents : 0;

  const vote = {
    id: generateId('vot', 6),
    workspaceId: post.workspaceId,
    postId: post.id,
    customerId: customer ? customer.id : null,
    accountKey: customer ? customer.accountId || customer.domain || customer.id : voterKey,
    voterKey,
    voterName: String(customer?.name || clean.voterName || 'Anonymous Customer').trim().slice(0, 100),
    voterEmail: customer?.email || (clean.voterEmail ? String(clean.voterEmail).trim().toLowerCase() : null),
    plan: customer?.plan || (PLAN_TIERS.includes(clean.plan) ? clean.plan : 'free'),
    mrrCents: customer ? customer.mrrCents : 0,
    opportunityArrCents,
    urgency,
    note: String(clean.note || '').trim().slice(0, 500),
    onBehalfBy: clean.onBehalfBy ? String(clean.onBehalfBy).trim().slice(0, 80) : null,
    createdAt: nowIso
  };

  state.votes.push(vote);
  if (!post.subscriberKeys.includes(voterKey)) {
    post.subscriberKeys.push(voterKey);
  }
  post.updatedAt = nowIso;

  if (!options.skipAudit) {
    appendAudit(state.auditLog, {
      actor,
      action: vote.onBehalfBy ? 'post.voted_on_behalf' : 'post.voted',
      workspaceId: post.workspaceId,
      targetId: post.id,
      details: { voteId: vote.id, urgency: vote.urgency, opportunityArrCents: vote.opportunityArrCents }
    });
  }

  return { vote, created: true, post };
}

export function removeVote(state, postId, voterLookup, actor = 'voter') {
  const post = state.posts.find((p) => p.id === postId);
  if (!post) throw Object.assign(new Error('Post not found'), { statusCode: 404 });

  const voterKey = voterLookup.customerId
    ? `cus:${voterLookup.customerId}`
    : voterLookup.voterEmail
      ? `email:${String(voterLookup.voterEmail).trim().toLowerCase()}`
      : voterLookup.voterKey
        ? `key:${String(voterLookup.voterKey).trim()}`
        : null;

  if (!voterKey) throw Object.assign(new Error('Voter identifier required to unvote'), { statusCode: 400 });

  const idx = state.votes.findIndex((v) => v.postId === post.id && v.voterKey === voterKey);
  if (idx === -1) return { removed: false };
  const [removed] = state.votes.splice(idx, 1);

  appendAudit(state.auditLog, {
    actor,
    action: 'post.unvoted',
    workspaceId: post.workspaceId,
    targetId: post.id,
    details: { voteId: removed.id }
  });
  return { removed: true, vote: removed };
}

/**
 * Atomically merges a duplicate sourcePost into canonical targetPost.
 * - Transfers unique votes (deduplicates voters who voted on both so ARR is never double-counted)
 * - Transfers comments & subscribers
 * - Marks sourcePost as status: 'merged' with mergedIntoId = targetPost.id
 */
export function mergePost(state, sourcePostId, targetPostId, actor = 'admin', nowIso = new Date().toISOString()) {
  if (sourcePostId === targetPostId) {
    throw Object.assign(new Error('Cannot merge a post into itself'), { statusCode: 400 });
  }
  const source = state.posts.find((p) => p.id === sourcePostId);
  const target = state.posts.find((p) => p.id === targetPostId);
  if (!source || !target) throw Object.assign(new Error('Source or target post not found'), { statusCode: 404 });
  if (source.workspaceId !== target.workspaceId) {
    throw Object.assign(new Error('Cannot merge posts across different workspaces'), { statusCode: 400 });
  }
  if (source.status === 'merged') {
    throw Object.assign(new Error('Source post is already merged'), { statusCode: 409 });
  }
  if (target.status === 'merged') {
    throw Object.assign(new Error('Target post is already merged into another post'), { statusCode: 409 });
  }

  const targetVoterKeys = new Set(state.votes.filter((v) => v.postId === target.id).map((v) => v.voterKey));
  let transferredVotes = 0;
  let deduplicatedVotes = 0;

  const remainingVotes = [];
  for (const v of state.votes) {
    if (v.postId !== source.id) {
      remainingVotes.push(v);
      continue;
    }
    if (targetVoterKeys.has(v.voterKey)) {
      deduplicatedVotes += 1;
      // Preserve opportunity ARR if source had higher deal value
      const existingTargetVote = state.votes.find((tv) => tv.postId === target.id && tv.voterKey === v.voterKey);
      if (existingTargetVote && (v.opportunityArrCents || 0) > (existingTargetVote.opportunityArrCents || 0)) {
        existingTargetVote.opportunityArrCents = v.opportunityArrCents;
      }
    } else {
      v.postId = target.id;
      v.mergedFromPostId = source.id;
      targetVoterKeys.add(v.voterKey);
      remainingVotes.push(v);
      transferredVotes += 1;
    }
  }
  state.votes = remainingVotes;

  let transferredComments = 0;
  for (const c of state.comments) {
    if (c.postId === source.id) {
      c.postId = target.id;
      c.mergedFromPostId = source.id;
      transferredComments += 1;
    }
  }

  for (const sub of source.subscriberKeys || []) {
    if (!target.subscriberKeys.includes(sub)) target.subscriberKeys.push(sub);
  }

  source.status = 'merged';
  source.mergedIntoId = target.id;
  source.updatedAt = nowIso;

  if (!Array.isArray(target.mergedFromIds)) target.mergedFromIds = [];
  if (!target.mergedFromIds.includes(source.id)) target.mergedFromIds.push(source.id);
  target.updatedAt = nowIso;

  appendAudit(state.auditLog, {
    actor,
    action: 'post.merged',
    workspaceId: target.workspaceId,
    targetId: target.id,
    details: {
      sourcePostId: source.id,
      targetPostId: target.id,
      transferredVotes,
      deduplicatedVotes,
      transferredComments
    }
  });

  return {
    source,
    target,
    transferredVotes,
    deduplicatedVotes,
    transferredComments
  };
}

export function addComment(state, postId, input, options = {}) {
  const actor = options.actor || 'customer';
  const nowIso = options.nowIso || new Date().toISOString();
  const isPublicSubmission = Boolean(options.isPublicSubmission);
  const clean = sanitizePlainObject(input || {});

  const post = state.posts.find((p) => p.id === postId);
  if (!post) throw Object.assign(new Error('Post not found'), { statusCode: 404 });

  const body = String(clean.body || '').trim();
  if (!body) throw Object.assign(new Error('Comment body is required'), { statusCode: 400 });

  const isInternal = isPublicSubmission ? false : Boolean(clean.isInternal);
  const isOfficial = isPublicSubmission ? false : Boolean(clean.isOfficial);

  const comment = {
    id: generateId('cmt', 6),
    workspaceId: post.workspaceId,
    postId: post.id,
    authorName: String(clean.authorName || actor).trim().slice(0, 100),
    authorRole: isPublicSubmission ? 'customer' : String(clean.authorRole || 'team').trim().slice(0, 40),
    customerId: clean.customerId || null,
    body: body.slice(0, 3000),
    isInternal,
    isOfficial,
    createdAt: nowIso
  };

  state.comments.push(comment);
  post.updatedAt = nowIso;

  appendAudit(state.auditLog, {
    actor,
    action: isInternal ? 'post.internal_note_added' : 'post.comment_added',
    workspaceId: post.workspaceId,
    targetId: post.id,
    details: { commentId: comment.id, isInternal, isOfficial }
  });

  return comment;
}

export function enrichPostAdmin(state, post, customersById = null) {
  const map = customersById || buildCustomerMap(state, post.workspaceId);
  const metrics = computePostMetrics(post, state.votes, map);
  const comments = state.comments.filter((c) => c.postId === post.id);
  const board = state.boards.find((b) => b.id === post.boardId);
  return {
    ...post,
    boardName: board?.name || null,
    boardSlug: board?.slug || null,
    metrics,
    commentCount: comments.length,
    publicCommentCount: comments.filter((c) => !c.isInternal).length,
    internalNoteCount: comments.filter((c) => c.isInternal).length
  };
}

/**
 * Zero-Leakage Public Post sanitizer.
 * NEVER exposes ARR/MRR revenue numbers, customer emails, RICE internal effort,
 * subscriberKeys, internal notes, or vote-on-behalf CRM deal notes.
 */
export function sanitizePostPublic(state, post, options = {}) {
  const ws = state.workspaces.find((w) => w.id === post.workspaceId);
  const board = state.boards.find((b) => b.id === post.boardId);
  const postVotes = state.votes.filter((v) => v.postId === post.id);
  const publicComments = state.comments
    .filter((c) => c.postId === post.id && !c.isInternal)
    .map((c) => ({
      id: c.id,
      authorName: c.authorName,
      authorRole: c.authorRole,
      body: c.body,
      isOfficial: c.isOfficial,
      createdAt: c.createdAt
    }));

  const viewerVoted = options.viewerKey
    ? postVotes.some((v) => v.voterKey === options.viewerKey)
    : false;

  return {
    id: post.id,
    boardId: post.boardId,
    boardName: board?.name || null,
    boardSlug: board?.slug || null,
    slug: post.slug,
    title: post.title,
    description: post.description,
    category: post.category,
    tags: post.tags,
    status: post.status,
    eta: post.eta,
    authorName: post.authorName,
    mergedIntoId: post.mergedIntoId,
    linkedChangelogId: post.linkedChangelogId,
    voteCount: ws?.showPublicVoteCounts === false ? null : postVotes.length,
    viewerVoted,
    commentCount: publicComments.length,
    comments: options.includeComments ? publicComments : undefined,
    createdAt: post.createdAt,
    updatedAt: post.updatedAt
  };
}

export function listPostsAdmin(state, filters = {}) {
  const customersById = buildCustomerMap(state, filters.workspaceId || null);
  let posts = state.posts.filter((p) => {
    if (filters.workspaceId && p.workspaceId !== filters.workspaceId) return false;
    if (filters.allowedWorkspaceIds?.length && !filters.allowedWorkspaceIds.includes(p.workspaceId)) return false;
    if (filters.boardId && p.boardId !== filters.boardId) return false;
    if (filters.status && p.status !== filters.status) return false;
    if (!filters.includeMerged && !filters.status && p.status === 'merged') return false;
    if (filters.category && p.category.toLowerCase() !== String(filters.category).toLowerCase()) return false;
    if (filters.q) {
      const q = String(filters.q).toLowerCase();
      if (!p.title.toLowerCase().includes(q) && !p.description.toLowerCase().includes(q)) return false;
    }
    return true;
  });

  let enriched = posts.map((p) => enrichPostAdmin(state, p, customersById));
  if (filters.plan) {
    const plan = String(filters.plan).toLowerCase();
    enriched = enriched.filter((p) => (p.metrics.planCounts[plan] || 0) > 0);
  }
  return rankPosts(enriched, filters.sortBy || 'arr');
}

export function suggestDuplicates(state, workspaceId, title, description = '', excludePostId = null) {
  const existing = state.posts.filter((p) => p.workspaceId === workspaceId && p.status !== 'pending_moderation');
  return findSimilarPosts(title, description, existing, { excludePostId, limit: 5 });
}
