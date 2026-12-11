/**
 * PulseBoard Prioritization & Duplicate Detection Engine
 * - Exact integer-cent MRR/ARR weighting with per-account deduplication
 *   (prevents 5 employees from the same Enterprise customer inflating ARR 5x)
 * - RICE Scoring: (Reach * Impact * Confidence%) / Effort
 * - Recency-decayed Trending Velocity
 * - Configurable Composite Revenue-Priority Score
 * - Zero-dependency Unicode-aware BM25 + Jaccard duplicate post suggestion engine
 */

export const PLAN_TIERS = ['free', 'starter', 'growth', 'enterprise'];

export const URGENCY_WEIGHTS = {
  nice_to_have: 1,
  important: 2,
  blocker: 4
};

const STOPWORDS = new Set([
  'a', 'an', 'and', 'are', 'as', 'at', 'be', 'by', 'for', 'from', 'has', 'have',
  'in', 'is', 'it', 'of', 'on', 'or', 'that', 'the', 'this', 'to', 'we', 'with',
  'add', 'allow', 'support', 'feature', 'request', 'please', 'ability', 'make'
]);

export function tokenizeText(text) {
  return String(text || '')
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter((tok) => tok.length >= 2 && !STOPWORDS.has(tok));
}

/**
 * Computes RICE score: (reach * impact * (confidence / 100)) / effort.
 * Returns null if effort <= 0 or RICE is not configured.
 */
export function computeRiceScore(rice) {
  if (!rice || typeof rice !== 'object') return null;
  const reach = Number(rice.reach);
  const impact = Number(rice.impact);
  const confidence = Number(rice.confidence);
  const effort = Number(rice.effort);
  if (!Number.isFinite(reach) || !Number.isFinite(impact) || !Number.isFinite(confidence) || !Number.isFinite(effort)) {
    return null;
  }
  if (reach <= 0 || impact <= 0 || confidence <= 0 || effort <= 0) return null;
  const clampedConfidence = Math.min(100, Math.max(1, confidence));
  const raw = (reach * impact * (clampedConfidence / 100)) / effort;
  return Math.round(raw * 100) / 100;
}

/**
 * Computes revenue-weighted metrics for a single feature post.
 * Deduplicates accounts by accountId (or customerId if standalone) so multiple
 * users at the same company only contribute that company's MRR/ARR once.
 */
export function computePostMetrics(post, votes, customersById, options = {}) {
  const nowMs = options.nowMs ?? Date.now();
  const postVotes = votes.filter((v) => v.postId === post.id);

  const seenAccounts = new Map();
  let opportunityArrCents = 0;
  let enterpriseVotes = 0;
  let blockerCount = 0;
  let urgencyPoints = 0;
  let trendingScore = 0;
  const planCounts = { free: 0, starter: 0, growth: 0, enterprise: 0, unknown: 0 };
  const planArrCents = { free: 0, starter: 0, growth: 0, enterprise: 0 };

  const halfLifeMs = 14 * 24 * 3600 * 1000; // 14-day recency half-life

  for (const vote of postVotes) {
    const customer = vote.customerId ? customersById.get(vote.customerId) : null;
    const plan = customer?.plan || vote.plan || 'unknown';
    if (planCounts[plan] !== undefined) planCounts[plan] += 1;
    else planCounts.unknown += 1;

    if (plan === 'enterprise') enterpriseVotes += 1;

    const urgency = vote.urgency || 'important';
    if (urgency === 'blocker') blockerCount += 1;
    urgencyPoints += URGENCY_WEIGHTS[urgency] || 1;

    if (Number.isInteger(vote.opportunityArrCents) && vote.opportunityArrCents > 0) {
      opportunityArrCents += vote.opportunityArrCents;
    }

    const votedAtMs = Date.parse(vote.createdAt || '') || nowMs;
    const ageMs = Math.max(0, nowMs - votedAtMs);
    trendingScore += Math.pow(0.5, ageMs / halfLifeMs) * (URGENCY_WEIGHTS[urgency] || 1);

    const accountKey = customer?.accountId || customer?.domain || customer?.id || vote.accountKey || null;
    if (accountKey && !seenAccounts.has(accountKey)) {
      const mrrCents = Number.isInteger(customer?.mrrCents)
        ? customer.mrrCents
        : Number.isInteger(vote.mrrCents)
          ? vote.mrrCents
          : 0;
      const arrCents = mrrCents * 12;
      seenAccounts.set(accountKey, {
        accountKey,
        accountName: customer?.company || customer?.name || vote.voterName || accountKey,
        plan,
        mrrCents,
        arrCents
      });
      if (planArrCents[plan] !== undefined) {
        planArrCents[plan] += arrCents;
      }
    }
  }

  let totalMrrCents = 0;
  let totalArrCents = 0;
  for (const acct of seenAccounts.values()) {
    totalMrrCents += acct.mrrCents;
    totalArrCents += acct.arrCents;
  }

  const combinedRevenueArrCents = totalArrCents + opportunityArrCents;
  const riceScore = computeRiceScore(post.rice);

  const weights = {
    arrWeight: options.arrWeight ?? 0.45,
    voteWeight: options.voteWeight ?? 0.25,
    riceWeight: options.riceWeight ?? 0.2,
    urgencyWeight: options.urgencyWeight ?? 0.1
  };

  // Normalized 0..100 composite score using log scaling for ARR & votes
  const arrComponent = Math.min(100, Math.log10(1 + combinedRevenueArrCents / 100) * 16.5);
  const voteComponent = Math.min(100, Math.log10(1 + postVotes.length) * 45);
  const riceComponent = riceScore !== null ? Math.min(100, Math.log10(1 + riceScore) * 35) : 0;
  const urgencyComponent = Math.min(100, (urgencyPoints / Math.max(1, postVotes.length)) * 25);

  const compositeScore =
    Math.round(
      (arrComponent * weights.arrWeight +
        voteComponent * weights.voteWeight +
        riceComponent * weights.riceWeight +
        urgencyComponent * weights.urgencyWeight) *
        100
    ) / 100;

  return {
    voteCount: postVotes.length,
    uniqueAccountsCount: seenAccounts.size,
    totalMrrCents,
    totalArrCents,
    opportunityArrCents,
    combinedRevenueArrCents,
    enterpriseVotes,
    blockerCount,
    riceScore,
    trendingScore: Math.round(trendingScore * 100) / 100,
    compositeScore,
    planCounts,
    planArrCents
  };
}

/**
 * Ranks posts by selected strategy: 'arr' | 'votes' | 'rice' | 'trending' | 'composite' | 'newest'.
 */
export function rankPosts(enrichedPosts, sortBy = 'arr') {
  const list = [...enrichedPosts];
  list.sort((a, b) => {
    const ma = a.metrics || {};
    const mb = b.metrics || {};
    switch (sortBy) {
      case 'votes':
        return (mb.voteCount || 0) - (ma.voteCount || 0) || (mb.combinedRevenueArrCents || 0) - (ma.combinedRevenueArrCents || 0);
      case 'rice':
        return (mb.riceScore ?? -1) - (ma.riceScore ?? -1) || (mb.combinedRevenueArrCents || 0) - (ma.combinedRevenueArrCents || 0);
      case 'trending':
        return (mb.trendingScore || 0) - (ma.trendingScore || 0) || (mb.voteCount || 0) - (ma.voteCount || 0);
      case 'composite':
        return (mb.compositeScore || 0) - (ma.compositeScore || 0) || (mb.combinedRevenueArrCents || 0) - (ma.combinedRevenueArrCents || 0);
      case 'newest':
        return String(b.createdAt || '').localeCompare(String(a.createdAt || ''));
      case 'arr':
      default:
        return (
          (mb.combinedRevenueArrCents || 0) - (ma.combinedRevenueArrCents || 0) ||
          (mb.voteCount || 0) - (ma.voteCount || 0)
        );
    }
  });
  return list;
}

/**
 * Duplicate suggestion engine using IDF-weighted token overlap + Jaccard similarity.
 * Helps customers upvote existing requests instead of creating fragmented duplicates.
 */
export function findSimilarPosts(queryTitle, queryDescription, existingPosts, options = {}) {
  const limit = options.limit ?? 5;
  const minScore = options.minScore ?? 0.16;
  const queryTokens = tokenizeText(`${queryTitle || ''} ${queryDescription || ''}`);
  if (queryTokens.length === 0) return [];
  const querySet = new Set(queryTokens);

  const activePosts = existingPosts.filter(
    (p) => p.status !== 'merged' && p.status !== 'declined' && (!options.excludePostId || p.id !== options.excludePostId)
  );
  if (activePosts.length === 0) return [];

  const docTokenSets = activePosts.map((p) => {
    const titleTokens = tokenizeText(p.title);
    const bodyTokens = tokenizeText(p.description);
    return {
      post: p,
      titleSet: new Set(titleTokens),
      allSet: new Set([...titleTokens, ...bodyTokens])
    };
  });

  // Document frequency for IDF weighting
  const df = new Map();
  for (const item of docTokenSets) {
    for (const tok of item.allSet) {
      df.set(tok, (df.get(tok) || 0) + 1);
    }
  }
  const N = activePosts.length;

  const scored = [];
  for (const item of docTokenSets) {
    let weightedOverlap = 0;
    let totalQueryWeight = 0;
    let titleMatches = 0;
    let intersection = 0;

    for (const tok of querySet) {
      const idf = Math.log(1 + (N + 1) / ((df.get(tok) || 0) + 1));
      totalQueryWeight += idf;
      if (item.allSet.has(tok)) {
        intersection += 1;
        weightedOverlap += idf * (item.titleSet.has(tok) ? 1.5 : 1.0);
        if (item.titleSet.has(tok)) titleMatches += 1;
      }
    }

    if (intersection === 0) continue;
    const unionSize = querySet.size + item.allSet.size - intersection;
    const jaccard = unionSize > 0 ? intersection / unionSize : 0;
    const weightedRecall = totalQueryWeight > 0 ? Math.min(1, weightedOverlap / totalQueryWeight) : 0;
    const score = Math.round((weightedRecall * 0.65 + jaccard * 0.35 + (titleMatches > 0 ? 0.05 : 0)) * 1000) / 1000;

    if (score >= minScore) {
      scored.push({
        postId: item.post.id,
        title: item.post.title,
        status: item.post.status,
        boardId: item.post.boardId,
        similarity: Math.min(1, score),
        matchedTokens: intersection
      });
    }
  }

  scored.sort((a, b) => b.similarity - a.similarity || b.matchedTokens - a.matchedTokens);
  return scored.slice(0, limit);
}

/**
 * Computes workspace-level segment & roadmap analytics summary.
 */
export function buildWorkspaceAnalytics(workspacePosts, allVotes, customersById, changelogs = []) {
  const statusCounts = {
    pending_moderation: 0,
    under_review: 0,
    planned: 0,
    in_progress: 0,
    shipped: 0,
    declined: 0,
    merged: 0
  };

  let totalVotes = 0;
  let totalPipelineArrCents = 0;
  let shippedArrCents = 0;
  const activePostIds = new Set();

  for (const post of workspacePosts) {
    if (statusCounts[post.status] !== undefined) statusCounts[post.status] += 1;
    if (post.status !== 'merged') activePostIds.add(post.id);
    const m = post.metrics || computePostMetrics(post, allVotes, customersById);
    totalVotes += m.voteCount;
    if (post.status === 'planned' || post.status === 'in_progress' || post.status === 'under_review') {
      totalPipelineArrCents += m.combinedRevenueArrCents;
    }
    if (post.status === 'shipped') {
      shippedArrCents += m.combinedRevenueArrCents;
    }
  }

  // Unique customer accounts across workspace votes
  const uniqueAccounts = new Set();
  for (const v of allVotes) {
    if (!activePostIds.has(v.postId)) continue;
    const cust = v.customerId ? customersById.get(v.customerId) : null;
    const key = cust?.accountId || cust?.domain || cust?.id || v.accountKey || v.voterKey;
    if (key) uniqueAccounts.add(key);
  }

  const publishedChangelogs = changelogs.filter((c) => c.status === 'published');
  let totalReactions = 0;
  let totalReleaseFeedback = 0;
  for (const cl of publishedChangelogs) {
    for (const count of Object.values(cl.reactions || {})) {
      totalReactions += Number(count) || 0;
    }
    totalReleaseFeedback += Array.isArray(cl.feedback) ? cl.feedback.length : 0;
  }

  return {
    totalPosts: workspacePosts.length,
    activePosts: workspacePosts.filter((p) => p.status !== 'merged' && p.status !== 'declined').length,
    statusCounts,
    totalVotes,
    uniqueVotingAccounts: uniqueAccounts.size,
    totalPipelineArrCents,
    shippedArrCents,
    publishedChangelogs: publishedChangelogs.length,
    totalReactions,
    totalReleaseFeedback
  };
}
