import {
  generateId,
  slugify,
  escapeHtml,
  escapeXml,
  sanitizePlainObject,
  appendAudit
} from './security.js';
import { updatePost } from './board-engine.js';

export const CHANGELOG_LABELS = ['new', 'improved', 'fixed', 'breaking', 'security'];
export const ALLOWED_REACTIONS = ['rocket', 'heart', 'thumbsup', 'eyes'];

/**
 * Zero-eval, XSS-safe Markdown-to-HTML renderer.
 * Always escapes raw HTML first, then parses headings, bold, italic,
 * inline code, unordered bullets, and strictly http(s) links.
 */
export function renderSafeMarkdown(markdown) {
  const escaped = escapeHtml(String(markdown || ''));
  const lines = escaped.split(/\r?\n/);
  const out = [];
  let inList = false;

  const formatInline = (text) =>
    text
      .replace(/`([^`]+)`/g, '<code>$1</code>')
      .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
      .replace(/\*([^*]+)\*/g, '<em>$1</em>')
      .replace(/\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g, '<a href="$2" target="_blank" rel="noopener noreferrer">$1</a>');

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) {
      if (inList) {
        out.push('</ul>');
        inList = false;
      }
      continue;
    }
    if (line.startsWith('### ')) {
      if (inList) { out.push('</ul>'); inList = false; }
      out.push(`<h4>${formatInline(line.slice(4))}</h4>`);
    } else if (line.startsWith('## ')) {
      if (inList) { out.push('</ul>'); inList = false; }
      out.push(`<h3>${formatInline(line.slice(3))}</h3>`);
    } else if (line.startsWith('# ')) {
      if (inList) { out.push('</ul>'); inList = false; }
      out.push(`<h2>${formatInline(line.slice(2))}</h2>`);
    } else if (line.startsWith('- ') || line.startsWith('* ')) {
      if (!inList) {
        out.push('<ul>');
        inList = true;
      }
      out.push(`<li>${formatInline(line.slice(2))}</li>`);
    } else {
      if (inList) { out.push('</ul>'); inList = false; }
      out.push(`<p>${formatInline(line)}</p>`);
    }
  }
  if (inList) out.push('</ul>');
  return out.join('\n');
}

export function createChangelog(state, input, actor = 'admin', nowIso = new Date().toISOString()) {
  const clean = sanitizePlainObject(input || {});
  const ws = state.workspaces.find((w) => w.id === clean.workspaceId);
  if (!ws) throw Object.assign(new Error('Workspace not found'), { statusCode: 404 });

  const title = String(clean.title || '').trim();
  if (title.length < 3) throw Object.assign(new Error('Changelog title must be at least 3 characters'), { statusCode: 400 });

  const version = String(clean.version || '').trim().slice(0, 32) || null;
  const slug = slugify(clean.slug || `${version || ''}-${title}`, 60);

  const labels = Array.isArray(clean.labels)
    ? [...new Set(clean.labels.map((l) => String(l).toLowerCase()).filter((l) => CHANGELOG_LABELS.includes(l)))]
    : ['new'];

  const linkedPostIds = Array.isArray(clean.linkedPostIds)
    ? [...new Set(clean.linkedPostIds.filter((pid) => state.posts.some((p) => p.id === pid && p.workspaceId === ws.id)))]
    : [];

  const status = ['draft', 'scheduled', 'published'].includes(clean.status) ? clean.status : 'draft';
  const scheduledFor = status === 'scheduled' && clean.scheduledFor ? new Date(clean.scheduledFor).toISOString() : null;
  const publishedAt = status === 'published' ? (clean.publishedAt || nowIso) : null;
  const bodyMarkdown = String(clean.bodyMarkdown || clean.summary || '').trim().slice(0, 15000);

  const entry = {
    id: generateId('chg', 6),
    workspaceId: ws.id,
    version,
    slug,
    title: title.slice(0, 160),
    summary: String(clean.summary || title).trim().slice(0, 360),
    bodyMarkdown,
    bodyHtml: renderSafeMarkdown(bodyMarkdown),
    labels: labels.length > 0 ? labels : ['new'],
    linkedPostIds,
    status,
    scheduledFor,
    publishedAt,
    reactions: { rocket: 0, heart: 0, thumbsup: 0, eyes: 0 },
    reactedKeys: {},
    feedback: [],
    createdBy: actor,
    createdAt: nowIso,
    updatedAt: nowIso
  };

  state.changelogs.push(entry);

  // If published immediately and autoShipLinkedPosts !== false, ship linked posts & link them
  const shippedTransitions = [];
  if (status === 'published' && clean.autoShipLinkedPosts !== false) {
    for (const pid of linkedPostIds) {
      const post = state.posts.find((p) => p.id === pid);
      if (post) {
        post.linkedChangelogId = entry.id;
        if (post.status !== 'shipped' && post.status !== 'merged') {
          const { statusTransition } = updatePost(state, pid, { status: 'shipped' }, actor, nowIso);
          if (statusTransition) shippedTransitions.push(statusTransition);
        }
      }
    }
  }

  appendAudit(state.auditLog, {
    actor,
    action: status === 'published' ? 'changelog.published' : 'changelog.created',
    workspaceId: ws.id,
    targetId: entry.id,
    details: { version: entry.version, title: entry.title, status: entry.status, linkedPosts: linkedPostIds.length }
  });

  return { entry, shippedTransitions };
}

export function publishChangelog(state, changelogId, actor = 'admin', nowIso = new Date().toISOString()) {
  const entry = state.changelogs.find((c) => c.id === changelogId);
  if (!entry) throw Object.assign(new Error('Changelog entry not found'), { statusCode: 404 });

  entry.status = 'published';
  entry.publishedAt = nowIso;
  entry.scheduledFor = null;
  entry.bodyHtml = renderSafeMarkdown(entry.bodyMarkdown);
  entry.updatedAt = nowIso;

  const shippedTransitions = [];
  for (const pid of entry.linkedPostIds || []) {
    const post = state.posts.find((p) => p.id === pid);
    if (post) {
      post.linkedChangelogId = entry.id;
      if (post.status !== 'shipped' && post.status !== 'merged') {
        const { statusTransition } = updatePost(state, pid, { status: 'shipped' }, actor, nowIso);
        if (statusTransition) shippedTransitions.push(statusTransition);
      }
    }
  }

  appendAudit(state.auditLog, {
    actor,
    action: 'changelog.published',
    workspaceId: entry.workspaceId,
    targetId: entry.id,
    details: { version: entry.version, title: entry.title, linkedPosts: entry.linkedPostIds.length }
  });

  return { entry, shippedTransitions };
}

export function runScheduledChangelogTick(state, nowMs = Date.now()) {
  const nowIso = new Date(nowMs).toISOString();
  const published = [];
  for (const entry of state.changelogs) {
    if (entry.status === 'scheduled' && entry.scheduledFor && Date.parse(entry.scheduledFor) <= nowMs) {
      const res = publishChangelog(state, entry.id, 'scheduler', nowIso);
      published.push(res);
    }
  }
  return published;
}

export function toggleChangelogReaction(state, changelogId, emoji, actorKey) {
  const entry = state.changelogs.find((c) => c.id === changelogId);
  if (!entry) throw Object.assign(new Error('Changelog entry not found'), { statusCode: 404 });
  if (entry.status !== 'published') {
    throw Object.assign(new Error('Can only react to published changelog entries'), { statusCode: 400 });
  }
  if (!ALLOWED_REACTIONS.includes(emoji)) {
    throw Object.assign(new Error(`Unsupported reaction "${emoji}" (use: ${ALLOWED_REACTIONS.join(', ')})`), { statusCode: 400 });
  }
  const key = `${emoji}:${String(actorKey || 'anon').slice(0, 80)}`;
  if (!entry.reactedKeys || typeof entry.reactedKeys !== 'object') entry.reactedKeys = {};

  let active;
  if (entry.reactedKeys[key]) {
    delete entry.reactedKeys[key];
    entry.reactions[emoji] = Math.max(0, (entry.reactions[emoji] || 0) - 1);
    active = false;
  } else {
    entry.reactedKeys[key] = true;
    entry.reactions[emoji] = (entry.reactions[emoji] || 0) + 1;
    active = true;
  }
  return { entry, emoji, active, count: entry.reactions[emoji] };
}

export function addChangelogFeedback(state, changelogId, input, nowIso = new Date().toISOString()) {
  const entry = state.changelogs.find((c) => c.id === changelogId);
  if (!entry) throw Object.assign(new Error('Changelog entry not found'), { statusCode: 404 });
  if (entry.status !== 'published') {
    throw Object.assign(new Error('Can only leave feedback on published changelog entries'), { statusCode: 400 });
  }
  const clean = sanitizePlainObject(input || {});
  const message = String(clean.message || '').trim();
  if (message.length < 2) throw Object.assign(new Error('Feedback message is required'), { statusCode: 400 });

  const sentiment = ['positive', 'neutral', 'negative'].includes(clean.sentiment) ? clean.sentiment : 'positive';
  const item = {
    id: generateId('rfb', 6),
    sentiment,
    message: message.slice(0, 1200),
    authorName: String(clean.authorName || 'Customer').trim().slice(0, 80),
    customerId: clean.customerId || null,
    createdAt: nowIso
  };
  entry.feedback.push(item);

  appendAudit(state.auditLog, {
    actor: item.authorName,
    action: 'changelog.feedback_submitted',
    workspaceId: entry.workspaceId,
    targetId: entry.id,
    details: { feedbackId: item.id, sentiment }
  });

  return { entry, feedback: item };
}

export function sanitizeChangelogPublic(entry, state) {
  const linkedPosts = (entry.linkedPostIds || [])
    .map((pid) => state.posts.find((p) => p.id === pid))
    .filter(Boolean)
    .map((p) => ({ id: p.id, title: p.title, status: p.status }));

  return {
    id: entry.id,
    version: entry.version,
    slug: entry.slug,
    title: entry.title,
    summary: entry.summary,
    bodyHtml: entry.bodyHtml || renderSafeMarkdown(entry.bodyMarkdown),
    labels: entry.labels,
    linkedPosts,
    publishedAt: entry.publishedAt,
    reactions: entry.reactions,
    feedbackCount: Array.isArray(entry.feedback) ? entry.feedback.length : 0
  };
}

export function countUnreadChangelogs(state, workspaceId, sinceIso) {
  const sinceMs = sinceIso ? Date.parse(sinceIso) : 0;
  return state.changelogs.filter(
    (c) =>
      c.workspaceId === workspaceId &&
      c.status === 'published' &&
      (!sinceMs || (c.publishedAt && Date.parse(c.publishedAt) > sinceMs))
  ).length;
}

/**
 * Generates an RFC-compliant RSS 2.0 XML changelog feed.
 */
export function buildChangelogRssXml(workspace, changelogs, baseUrl = 'http://localhost:3023') {
  const published = changelogs
    .filter((c) => c.workspaceId === workspace.id && c.status === 'published')
    .sort((a, b) => String(b.publishedAt || '').localeCompare(String(a.publishedAt || '')))
    .slice(0, 50);

  const channelLink = `${baseUrl.replace(/\/$/, '')}/portal?workspace=${encodeURIComponent(workspace.slug)}#changelog`;
  const itemsXml = published
    .map((entry) => {
      const link = `${channelLink}&release=${encodeURIComponent(entry.slug)}`;
      const pubDate = entry.publishedAt ? new Date(entry.publishedAt).toUTCString() : new Date().toUTCString();
      const cats = (entry.labels || []).map((l) => `<category>${escapeXml(l)}</category>`).join('');
      return [
        '    <item>',
        `      <title>${escapeXml(entry.version ? `[${entry.version}] ${entry.title}` : entry.title)}</title>`,
        `      <link>${escapeXml(link)}</link>`,
        `      <guid isPermaLink="false">${escapeXml(entry.id)}</guid>`,
        `      <pubDate>${escapeXml(pubDate)}</pubDate>`,
        cats ? `      ${cats}` : '',
        `      <description>${escapeXml(entry.summary || entry.bodyMarkdown)}</description>`,
        '    </item>'
      ]
        .filter(Boolean)
        .join('\n');
    })
    .join('\n');

  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<rss version="2.0">',
    '  <channel>',
    `    <title>${escapeXml(workspace.brandName)} — Product Changelog</title>`,
    `    <link>${escapeXml(channelLink)}</link>`,
    `    <description>${escapeXml(`Latest product releases and updates from ${workspace.brandName}`)}</description>`,
    `    <lastBuildDate>${escapeXml(new Date().toUTCString())}</lastBuildDate>`,
    itemsXml,
    '  </channel>',
    '</rss>'
  ].join('\n');
}
