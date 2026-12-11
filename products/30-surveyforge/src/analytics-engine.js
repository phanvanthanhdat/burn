'use strict';

const { sha256Hex, signAttestationCertificate } = require('./security');
const { BUILTIN_THEMES } = require('./sentiment-engine');

function computeNpsMetrics(responses) {
  const npsResponses = responses.filter((r) => r.surveyType === 'nps' && typeof r.primaryScore === 'number');
  const total = npsResponses.length;
  if (total === 0) {
    return {
      totalResponses: 0,
      promoters: 0,
      passives: 0,
      detractors: 0,
      npsScore: null,
      arrWeightedNps: null,
      uniqueAccountsWeighted: 0,
      totalWeightedArrCents: 0,
      atRiskArrCents: 0
    };
  }

  let promoters = 0;
  let passives = 0;
  let detractors = 0;
  for (const r of npsResponses) {
    if (r.scoreBucket === 'promoter') promoters++;
    else if (r.scoreBucket === 'passive') passives++;
    else if (r.scoreBucket === 'detractor') detractors++;
  }

  const npsScore = Math.round(((promoters - detractors) / total) * 100);

  // ARR-Weighted NPS with strict Per-Account Deduplication:
  // Multiple respondents from the same account do NOT multiply that account's ARR weight.
  // Instead, we average the account's NPS scores to classify the account's net stance
  // and weight by the account's max reported integer arrCents.
  const accountMap = new Map();
  for (const r of npsResponses) {
    const arr = Number(r.account?.arrCents || 0);
    if (arr <= 0) continue;
    const acctKey = r.account?.id || r.account?.name || r.respondent?.hashedId || r.id;
    if (!accountMap.has(acctKey)) {
      accountMap.set(acctKey, {
        accountId: acctKey,
        accountName: r.account?.name || acctKey,
        arrCents: arr,
        scores: []
      });
    }
    const entry = accountMap.get(acctKey);
    if (arr > entry.arrCents) entry.arrCents = arr;
    entry.scores.push(r.primaryScore);
  }

  let totalWeightedArrCents = 0;
  let promoterArrCents = 0;
  let detractorArrCents = 0;

  for (const acct of accountMap.values()) {
    const avgScore = acct.scores.reduce((a, b) => a + b, 0) / acct.scores.length;
    totalWeightedArrCents += acct.arrCents;
    if (avgScore >= 9) promoterArrCents += acct.arrCents;
    else if (avgScore <= 6) detractorArrCents += acct.arrCents;
  }

  const arrWeightedNps = totalWeightedArrCents > 0
    ? Math.round(((promoterArrCents - detractorArrCents) / totalWeightedArrCents) * 100)
    : null;

  return {
    totalResponses: total,
    promoters,
    passives,
    detractors,
    promoterPct: Number(((promoters / total) * 100).toFixed(1)),
    passivePct: Number(((passives / total) * 100).toFixed(1)),
    detractorPct: Number(((detractors / total) * 100).toFixed(1)),
    npsScore,
    arrWeightedNps,
    uniqueAccountsWeighted: accountMap.size,
    totalWeightedArrCents,
    atRiskArrCents: detractorArrCents
  };
}

function computeCsatMetrics(responses) {
  const csat = responses.filter((r) => r.surveyType === 'csat' && typeof r.primaryScore === 'number');
  if (csat.length === 0) {
    return { totalResponses: 0, satisfiedCount: 0, csatPct: null, avgScore: null };
  }
  const satisfiedCount = csat.filter((r) => r.primaryScore >= 4).length;
  const avgScore = Number((csat.reduce((s, r) => s + r.primaryScore, 0) / csat.length).toFixed(2));
  const csatPct = Number(((satisfiedCount / csat.length) * 100).toFixed(1));
  return { totalResponses: csat.length, satisfiedCount, csatPct, avgScore };
}

function computeCesMetrics(responses) {
  const ces = responses.filter((r) => r.surveyType === 'ces' && typeof r.primaryScore === 'number');
  if (ces.length === 0) {
    return { totalResponses: 0, lowEffortCount: 0, lowEffortPct: null, avgScore: null };
  }
  const lowEffortCount = ces.filter((r) => r.primaryScore >= 5).length;
  const avgScore = Number((ces.reduce((s, r) => s + r.primaryScore, 0) / ces.length).toFixed(2));
  const lowEffortPct = Number(((lowEffortCount / ces.length) * 100).toFixed(1));
  return { totalResponses: ces.length, lowEffortCount, lowEffortPct, avgScore };
}

function computePmfMetrics(responses) {
  const pmf = responses.filter((r) => r.surveyType === 'pmf');
  if (pmf.length === 0) {
    return { totalResponses: 0, veryDisappointedPct: null, benchmarkMet: false };
  }
  const very = pmf.filter((r) => r.scoreBucket === 'very_disappointed').length;
  const pct = Number(((very / pmf.length) * 100).toFixed(1));
  return { totalResponses: pmf.length, veryDisappointedCount: very, veryDisappointedPct: pct, benchmarkMet: pct >= 40 };
}

function computeChurnExitMetrics(responses) {
  const exits = responses.filter((r) => r.surveyType === 'churn_exit');
  const reasonCounts = {};
  let offeredCount = 0;
  let acceptedCount = 0;
  let savedArrCents = 0;
  let totalExitingArrCents = 0;

  for (const r of exits) {
    const reason = r.answers?.exit_reason || r.scoreBucket || 'other';
    reasonCounts[reason] = (reasonCounts[reason] || 0) + 1;
    const arr = Number(r.account?.arrCents || 0);
    totalExitingArrCents += arr;
    if (r.saveOffer?.offered) {
      offeredCount++;
      if (r.saveOffer.accepted) {
        acceptedCount++;
        savedArrCents += arr;
      }
    }
  }

  return {
    totalResponses: exits.length,
    reasonBreakdown: reasonCounts,
    saveOffersShown: offeredCount,
    saveOffersAccepted: acceptedCount,
    saveRatePct: offeredCount > 0 ? Number(((acceptedCount / offeredCount) * 100).toFixed(1)) : 0,
    totalExitingArrCents,
    savedArrCents
  };
}

function computeThemeDriverMatrix(responses, customThemes = []) {
  const labelMap = new Map();
  for (const t of [...BUILTIN_THEMES, ...(customThemes || [])]) {
    if (t && t.id) labelMap.set(t.id, t.label || t.id);
  }

  const stats = new Map();
  for (const r of responses) {
    const themes = r.sentiment?.themes || [];
    for (const themeId of themes) {
      if (!stats.has(themeId)) {
        stats.set(themeId, {
          themeId,
          label: labelMap.get(themeId) || themeId,
          mentions: 0,
          negativeMentions: 0,
          positiveMentions: 0,
          sentimentSum: 0,
          atRiskAccounts: new Map()
        });
      }
      const entry = stats.get(themeId);
      entry.mentions++;
      const sScore = Number(r.sentiment?.score || 0);
      entry.sentimentSum += sScore;
      if (r.sentiment?.label === 'negative' || r.scoreBucket === 'detractor' || r.scoreBucket === 'unsatisfied' || r.surveyType === 'churn_exit') {
        entry.negativeMentions++;
        const acctKey = r.account?.id || r.account?.name || r.id;
        const arr = Number(r.account?.arrCents || 0);
        if (arr > (entry.atRiskAccounts.get(acctKey) || 0)) {
          entry.atRiskAccounts.set(acctKey, arr);
        }
      } else if (r.sentiment?.label === 'positive' || r.scoreBucket === 'promoter' || r.scoreBucket === 'satisfied') {
        entry.positiveMentions++;
      }
    }
  }

  return Array.from(stats.values())
    .map((e) => {
      let atRiskArrCents = 0;
      for (const arr of e.atRiskAccounts.values()) atRiskArrCents += arr;
      return {
        themeId: e.themeId,
        label: e.label,
        mentions: e.mentions,
        negativeMentions: e.negativeMentions,
        positiveMentions: e.positiveMentions,
        avgSentiment: Number((e.sentimentSum / e.mentions).toFixed(3)),
        atRiskArrCents
      };
    })
    .sort((a, b) => (b.atRiskArrCents - a.atRiskArrCents) || (b.mentions - a.mentions));
}

function computeSegmentBreakdown(responses, dimension = 'plan') {
  const groups = new Map();
  for (const r of responses) {
    let key = 'unknown';
    if (dimension === 'plan') key = r.account?.plan || 'unknown';
    else if (dimension === 'country') key = r.respondent?.country || 'unknown';
    else if (dimension === 'role') key = r.respondent?.role || 'unknown';
    else if (dimension === 'channel') key = r.channel || 'unknown';

    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(r);
  }

  const out = [];
  for (const [segment, list] of groups.entries()) {
    const nps = computeNpsMetrics(list);
    const csat = computeCsatMetrics(list);
    const avgSentiment = list.length > 0
      ? Number((list.reduce((s, x) => s + Number(x.sentiment?.score || 0), 0) / list.length).toFixed(3))
      : 0;
    out.push({
      segment,
      responses: list.length,
      npsScore: nps.npsScore,
      arrWeightedNps: nps.arrWeightedNps,
      csatPct: csat.csatPct,
      avgSentiment
    });
  }
  return out.sort((a, b) => b.responses - a.responses);
}

function computeFunnelMetrics(state, surveyId = null) {
  const log = (state.fatigueLog || []).filter((e) => !surveyId || e.surveyId === surveyId);
  const impressions = log.filter((e) => e.type === 'impression').length;
  const dismissed = log.filter((e) => e.type === 'dismissed').length;
  const completed = log.filter((e) => e.type === 'completed').length;
  const fatigueBlocked = log.filter((e) => e.type === 'fatigue_blocked').length;
  const denom = Math.max(impressions, completed + dismissed);
  return {
    impressions,
    dismissed,
    completed,
    fatigueBlocked,
    completionRatePct: denom > 0 ? Number(((completed / denom) * 100).toFixed(1)) : 0,
    dismissRatePct: denom > 0 ? Number(((dismissed / denom) * 100).toFixed(1)) : 0
  };
}

function computeVocAnalytics(state, filters = {}) {
  let responses = Array.isArray(state.responses) ? state.responses : [];
  if (filters.surveyId) {
    responses = responses.filter((r) => r.surveyId === filters.surveyId || r.surveySlug === filters.surveyId);
  }
  if (filters.plan) {
    responses = responses.filter((r) => String(r.account?.plan || '').toLowerCase() === String(filters.plan).toLowerCase());
  }
  if (filters.from) {
    const fromMs = Date.parse(filters.from);
    if (!Number.isNaN(fromMs)) responses = responses.filter((r) => Date.parse(r.submittedAt) >= fromMs);
  }
  if (filters.to) {
    const toMs = Date.parse(filters.to);
    if (!Number.isNaN(toMs)) responses = responses.filter((r) => Date.parse(r.submittedAt) <= toMs);
  }

  const nps = computeNpsMetrics(responses);
  const csat = computeCsatMetrics(responses);
  const ces = computeCesMetrics(responses);
  const pmf = computePmfMetrics(responses);
  const churnExit = computeChurnExitMetrics(responses);
  const themeDrivers = computeThemeDriverMatrix(responses, state.customThemes);
  const byPlan = computeSegmentBreakdown(responses, 'plan');
  const byCountry = computeSegmentBreakdown(responses, 'country');
  const funnel = computeFunnelMetrics(state, filters.surveyId || null);

  const followUps = Array.isArray(state.followUps) ? state.followUps : [];
  const openCases = followUps.filter((f) => f.status === 'open' || f.status === 'in_progress');
  const breachedCases = openCases.filter((f) => f.slaBreached);
  const savedCases = followUps.filter((f) => f.status === 'saved');
  const closedLoopSavedArrCents = savedCases.reduce((s, f) => s + Number(f.savedArrCents || 0), 0);

  // At-risk account leaderboard (deduplicated by account)
  const riskByAcct = new Map();
  for (const r of responses) {
    if ((r.churnRisk?.score ?? 0) < 55) continue;
    const key = r.account?.id || r.account?.name || r.respondent?.hashedId;
    const existing = riskByAcct.get(key);
    if (!existing || r.churnRisk.score > existing.churnRiskScore) {
      riskByAcct.set(key, {
        accountId: r.account?.id || key,
        accountName: r.account?.name || 'Unnamed Account',
        plan: r.account?.plan || 'unknown',
        arrCents: Number(r.account?.arrCents || 0),
        churnRiskScore: r.churnRisk.score,
        churnRiskBand: r.churnRisk.band,
        latestBucket: r.scoreBucket,
        themes: r.sentiment?.themes || [],
        submittedAt: r.submittedAt
      });
    }
  }
  const atRiskAccounts = Array.from(riskByAcct.values())
    .sort((a, b) => (b.arrCents - a.arrCents) || (b.churnRiskScore - a.churnRiskScore))
    .slice(0, 15);

  const sentimentDist = { positive: 0, neutral: 0, negative: 0 };
  let sentimentSum = 0;
  for (const r of responses) {
    const lbl = r.sentiment?.label || 'neutral';
    if (sentimentDist[lbl] !== undefined) sentimentDist[lbl]++;
    sentimentSum += Number(r.sentiment?.score || 0);
  }

  return {
    generatedAt: new Date().toISOString(),
    totalSurveys: (state.surveys || []).length,
    activeSurveys: (state.surveys || []).filter((s) => s.status === 'active').length,
    totalResponses: responses.length,
    nps,
    csat,
    ces,
    pmf,
    churnExit,
    sentiment: {
      avgScore: responses.length > 0 ? Number((sentimentSum / responses.length).toFixed(3)) : 0,
      distribution: sentimentDist
    },
    themeDrivers,
    segments: { byPlan, byCountry },
    funnel,
    closeTheLoop: {
      totalCases: followUps.length,
      openCases: openCases.length,
      slaBreachedCases: breachedCases.length,
      savedCases: savedCases.length,
      savedArrCents: closedLoopSavedArrCents
    },
    atRiskAccounts
  };
}

function toPortalSafeAnalytics(analytics) {
  // Strictly strip ARR dollars, at-risk customer account names, and internal close-the-loop counts
  return {
    generatedAt: analytics.generatedAt,
    totalResponses: analytics.totalResponses,
    nps: {
      totalResponses: analytics.nps.totalResponses,
      promoters: analytics.nps.promoters,
      passives: analytics.nps.passives,
      detractors: analytics.nps.detractors,
      npsScore: analytics.nps.npsScore
    },
    csat: analytics.csat,
    ces: analytics.ces,
    pmf: analytics.pmf,
    sentiment: analytics.sentiment,
    themeDrivers: analytics.themeDrivers.map((t) => ({
      themeId: t.themeId,
      label: t.label,
      mentions: t.mentions,
      positiveMentions: t.positiveMentions,
      negativeMentions: t.negativeMentions,
      avgSentiment: t.avgSentiment
    }))
  };
}

function issueAttestationCertificate(state, options = {}) {
  const analytics = computeVocAnalytics(state, options.filters || {});
  const activeKey = (state.signingKeys || []).find((k) => k.status === 'active');
  if (!activeKey) {
    const err = new Error('No active Ed25519 signing key available');
    err.statusCode = 500;
    err.code = 'SIGNING_KEY_MISSING';
    throw err;
  }

  const responseIds = (state.responses || []).map((r) => r.id).sort();
  const responsesDigest = sha256Hex(JSON.stringify(responseIds));
  const auditHead = (state.auditLog && state.auditLog.length > 0)
    ? state.auditLog[state.auditLog.length - 1].hash
    : 'GENESIS';

  const claims = {
    iss: state.workspace?.name || 'SurveyForge',
    certId: `sfg_cert_${Date.now().toString(36)}`,
    periodLabel: String(options.periodLabel || 'Current Period').slice(0, 80),
    issuedAt: new Date().toISOString(),
    totalResponses: analytics.totalResponses,
    npsScore: analytics.nps.npsScore,
    arrWeightedNps: analytics.nps.arrWeightedNps,
    csatPct: analytics.csat.csatPct,
    cesAvg: analytics.ces.avgScore,
    responsesDigest,
    auditHeadHash: auditHead
  };

  const signed = signAttestationCertificate(claims, activeKey);
  const record = {
    certId: claims.certId,
    periodLabel: claims.periodLabel,
    kid: signed.kid,
    issuedAt: claims.issuedAt,
    claims,
    token: signed.token
  };
  if (!Array.isArray(state.attestations)) state.attestations = [];
  state.attestations.push(record);
  return record;
}

module.exports = {
  computeNpsMetrics,
  computeCsatMetrics,
  computeCesMetrics,
  computePmfMetrics,
  computeChurnExitMetrics,
  computeThemeDriverMatrix,
  computeVocAnalytics,
  toPortalSafeAnalytics,
  issueAttestationCertificate
};
