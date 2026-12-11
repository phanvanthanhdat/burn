'use strict';

const POSITIVE_WORDS = new Map([
  ['love', 0.9], ['amazing', 0.9], ['excellent', 0.9], ['outstanding', 0.95], ['awesome', 0.85],
  ['great', 0.75], ['fantastic', 0.85], ['superb', 0.9], ['fast', 0.65], ['quick', 0.6],
  ['helpful', 0.75], ['responsive', 0.7], ['intuitive', 0.75], ['smooth', 0.7], ['reliable', 0.8],
  ['easy', 0.65], ['effortless', 0.8], ['clean', 0.55], ['solid', 0.6], ['seamless', 0.8],
  ['saved', 0.65], ['recommend', 0.75], ['happy', 0.7], ['impressed', 0.8], ['best', 0.85],
  ['clear', 0.55], ['transparent', 0.65], ['stable', 0.7], ['value', 0.55], ['worth', 0.6]
]);

const NEGATIVE_WORDS = new Map([
  ['terrible', -0.95], ['horrible', -0.95], ['awful', -0.9], ['broken', -0.85], ['crash', -0.85],
  ['crashes', -0.85], ['bug', -0.7], ['bugs', -0.75], ['buggy', -0.8], ['slow', -0.7],
  ['sluggish', -0.75], ['expensive', -0.75], ['overpriced', -0.85], ['costly', -0.7],
  ['confusing', -0.7], ['clunky', -0.7], ['frustrating', -0.85], ['unusable', -0.95],
  ['outage', -0.9], ['downtime', -0.9], ['unreliable', -0.85], ['bad', -0.7], ['worst', -0.95],
  ['poor', -0.75], ['hate', -0.9], ['cancel', -0.75], ['canceling', -0.75], ['cancelling', -0.75],
  ['churn', -0.8], ['switching', -0.65], ['missing', -0.6], ['lacks', -0.65], ['delay', -0.65],
  ['delayed', -0.65], ['unresponsive', -0.85], ['rude', -0.85], ['painful', -0.8],
  ['hard', -0.55], ['difficult', -0.65], ['error', -0.7], ['errors', -0.7], ['fail', -0.75],
  ['failed', -0.75], ['failing', -0.8], ['freeze', -0.75], ['timeout', -0.75], ['billing', -0.2]
]);

const NEGATORS = new Set([
  'not', "don't", 'dont', "doesn't", 'doesnt', "didn't", 'didnt', "can't", 'cant',
  'cannot', 'never', 'hardly', 'barely', 'no', 'without', "isn't", 'isnt', "wasn't", 'wasnt', "aren't", 'arent'
]);

const INTENSIFIERS = new Map([
  ['very', 1.3], ['extremely', 1.5], ['really', 1.25], ['totally', 1.35],
  ['completely', 1.4], ['super', 1.3], ['utterly', 1.45], ['slightly', 0.65], ['somewhat', 0.7]
]);

const CONTRAST_WORDS = new Set(['but', 'however', 'although', 'though', 'yet', 'except']);

const BUILTIN_THEMES = [
  {
    id: 'pricing_billing',
    label: 'Pricing & Billing',
    keywords: ['price', 'pricing', 'expensive', 'overpriced', 'cost', 'billing', 'invoice', 'seat', 'budget', 'cheap', 'plan', 'discount', 'renewal', 'tier']
  },
  {
    id: 'reliability_bugs',
    label: 'Reliability & Bugs',
    keywords: ['bug', 'bugs', 'buggy', 'crash', 'crashes', 'outage', 'downtime', 'error', 'errors', 'broken', 'fail', 'failed', 'timeout', 'reliable', 'stable', 'uptime']
  },
  {
    id: 'performance_speed',
    label: 'Performance & Speed',
    keywords: ['slow', 'fast', 'speed', 'sluggish', 'latency', 'loading', 'lag', 'instant', 'quick', 'freeze', 'performance']
  },
  {
    id: 'support_cs',
    label: 'Support & Customer Success',
    keywords: ['support', 'csm', 'ticket', 'reply', 'responsive', 'unresponsive', 'agent', 'team', 'helpdesk', 'helpful', 'rude', 'sla']
  },
  {
    id: 'ux_onboarding',
    label: 'UX & Onboarding',
    keywords: ['onboarding', 'setup', 'ui', 'ux', 'intuitive', 'confusing', 'clunky', 'interface', 'dashboard', 'easy', 'effortless', 'difficult', 'workflow']
  },
  {
    id: 'integrations_api',
    label: 'Integrations & API',
    keywords: ['api', 'webhook', 'webhooks', 'slack', 'salesforce', 'hubspot', 'zapier', 'sdk', 'integration', 'integrations', 'sso', 'scim', 'export']
  },
  {
    id: 'missing_features',
    label: 'Feature Gaps & Roadmap',
    keywords: ['feature', 'features', 'missing', 'roadmap', 'need', 'wish', 'lacks', 'reporting', 'analytics', 'custom', 'filter']
  },
  {
    id: 'security_compliance',
    label: 'Security & Compliance',
    keywords: ['security', 'soc2', 'gdpr', 'hipaa', 'iso', 'audit', 'compliance', 'encryption', 'rbac', 'permissions', 'privacy', 'self-hosted']
  }
];

function tokenize(text) {
  return String(text || '')
    .toLowerCase()
    .replace(/[^a-z0-9'\s-]/g, ' ')
    .split(/\s+/)
    .filter(Boolean);
}

function analyzeSentiment(text, customThemes = []) {
  const raw = String(text || '').trim();
  if (!raw) {
    return {
      score: 0,
      label: 'neutral',
      confidence: 0,
      themes: [],
      matchedSignals: []
    };
  }

  const tokens = tokenize(raw);
  let totalScore = 0;
  let signalCount = 0;
  let clauseWeight = 1.0;
  const matchedSignals = [];

  for (let i = 0; i < tokens.length; i++) {
    const word = tokens[i];
    if (CONTRAST_WORDS.has(word)) {
      clauseWeight = 1.5;
      continue;
    }

    let base = null;
    if (POSITIVE_WORDS.has(word)) base = POSITIVE_WORDS.get(word);
    else if (NEGATIVE_WORDS.has(word)) base = NEGATIVE_WORDS.get(word);

    if (base === null) continue;

    // Look back up to 3 tokens for negator or intensifier
    let negated = false;
    let multiplier = 1.0;
    for (let look = Math.max(0, i - 3); look < i; look++) {
      const prev = tokens[look];
      if (CONTRAST_WORDS.has(prev)) break;
      if (NEGATORS.has(prev)) negated = true;
      if (INTENSIFIERS.has(prev)) multiplier *= INTENSIFIERS.get(prev);
    }

    let delta = base * multiplier * clauseWeight;
    if (negated) {
      delta = -delta * 0.85;
    }
    totalScore += delta;
    signalCount += 1;
    matchedSignals.push({ word, delta: Number(delta.toFixed(3)), negated });
  }

  // Normalize smoothly to [-1, +1] via tanh scaling
  const normalized = signalCount === 0 ? 0 : Number(Math.tanh(totalScore / Math.max(1.5, Math.sqrt(signalCount) * 1.15)).toFixed(3));
  let label = 'neutral';
  if (normalized >= 0.18) label = 'positive';
  else if (normalized <= -0.18) label = 'negative';

  const confidence = signalCount === 0 ? 0 : Number(Math.min(0.98, 0.45 + signalCount * 0.12).toFixed(2));

  // Theme extraction (built-in + custom workspace themes)
  const tokenSet = new Set(tokens);
  const lowerRaw = raw.toLowerCase();
  const allThemes = [...BUILTIN_THEMES, ...(Array.isArray(customThemes) ? customThemes : [])];
  const matchedThemes = [];

  for (const theme of allThemes) {
    if (!theme || !theme.id || !Array.isArray(theme.keywords)) continue;
    const hit = theme.keywords.some((kw) => {
      const k = String(kw || '').toLowerCase().trim();
      if (!k) return false;
      return k.includes(' ') ? lowerRaw.includes(k) : tokenSet.has(k);
    });
    if (hit && !matchedThemes.includes(theme.id)) {
      matchedThemes.push(theme.id);
    }
  }

  return {
    score: normalized,
    label,
    confidence,
    themes: matchedThemes,
    matchedSignals
  };
}

function computeChurnRiskScore({ surveyType, primaryScore, scoreBucket, sentiment, arrCents = 0, saveOfferAccepted = false }) {
  let risk = 15;

  // Base risk from survey type & score bucket
  if (surveyType === 'churn_exit') {
    risk = saveOfferAccepted ? 42 : 82;
  } else if (scoreBucket === 'detractor' || scoreBucket === 'unsatisfied' || scoreBucket === 'high_effort' || scoreBucket === 'not_disappointed') {
    risk = 62;
  } else if (scoreBucket === 'passive' || scoreBucket === 'neutral' || scoreBucket === 'somewhat_disappointed') {
    risk = 32;
  } else if (scoreBucket === 'promoter' || scoreBucket === 'satisfied' || scoreBucket === 'low_effort' || scoreBucket === 'very_disappointed') {
    risk = 8;
  }

  // Extreme numeric score penalty
  if (surveyType === 'nps' && typeof primaryScore === 'number' && primaryScore <= 3) risk += 12;
  if (surveyType === 'csat' && typeof primaryScore === 'number' && primaryScore === 1) risk += 12;
  if (surveyType === 'ces' && typeof primaryScore === 'number' && primaryScore <= 2) risk += 12;

  // Sentiment adjustment
  if (sentiment && typeof sentiment.score === 'number') {
    if (sentiment.score <= -0.45) risk += 14;
    else if (sentiment.score <= -0.18) risk += 8;
    else if (sentiment.score >= 0.45) risk -= 8;
  }

  // High-risk themes
  const themes = (sentiment && Array.isArray(sentiment.themes)) ? sentiment.themes : [];
  if (themes.includes('pricing_billing')) risk += 6;
  if (themes.includes('reliability_bugs')) risk += 7;
  if (themes.includes('support_cs') && sentiment && sentiment.score < 0) risk += 5;

  // ARR exposure multiplier bump (enterprise urgency)
  const arr = Number(arrCents || 0);
  if (arr >= 5000000 && risk >= 45) risk += 8; // >= $50k ARR
  else if (arr >= 1200000 && risk >= 45) risk += 4; // >= $12k ARR

  risk = Math.max(0, Math.min(100, Math.round(risk)));

  let band = 'low';
  if (risk >= 75) band = 'critical';
  else if (risk >= 55) band = 'high';
  else if (risk >= 35) band = 'moderate';

  return { score: risk, band };
}

module.exports = {
  BUILTIN_THEMES,
  analyzeSentiment,
  computeChurnRiskScore
};
