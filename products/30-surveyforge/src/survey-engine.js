'use strict';

const { randomId, hashPin, verifyPin, sanitizeObject, maskEmail, hashRespondentId } = require('./security');
const { evaluateCondition } = require('./targeting-engine');
const { analyzeSentiment, computeChurnRiskScore } = require('./sentiment-engine');

const VALID_SURVEY_TYPES = new Set(['nps', 'csat', 'ces', 'churn_exit', 'pmf', 'custom']);
const VALID_QUESTION_TYPES = new Set(['nps_scale', 'rating_5', 'rating_7', 'single_choice', 'multi_choice', 'text', 'boolean', 'email']);
const VALID_STATUSES = new Set(['draft', 'active', 'paused', 'archived']);

function slugify(str) {
  return String(str || 'survey')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 64) || `survey-${randomId('s').slice(-6)}`;
}

function normalizeQuestion(q, index) {
  const type = VALID_QUESTION_TYPES.has(q.type) ? q.type : 'text';
  const id = String(q.id || `q_${index + 1}`).replace(/[^a-zA-Z0-9_-]/g, '_');
  const options = Array.isArray(q.options)
    ? q.options.map((opt) => (typeof opt === 'string'
      ? { value: opt, label: opt }
      : { value: String(opt.value ?? opt.label ?? ''), label: String(opt.label ?? opt.value ?? '') }))
      .filter((o) => o.value)
    : [];

  return {
    id,
    type,
    prompt: String(q.prompt || `Question ${index + 1}`).slice(0, 300),
    placeholder: q.placeholder ? String(q.placeholder).slice(0, 180) : '',
    required: Boolean(q.required),
    minLabel: q.minLabel ? String(q.minLabel).slice(0, 60) : '',
    maxLabel: q.maxLabel ? String(q.maxLabel).slice(0, 60) : '',
    options,
    showIf: q.showIf && typeof q.showIf === 'object' ? sanitizeObject(q.showIf) : null
  };
}

function buildDefaultQuestions(type) {
  if (type === 'nps') {
    return [
      {
        id: 'nps_score',
        type: 'nps_scale',
        prompt: 'How likely are you to recommend our platform to a colleague?',
        required: true,
        minLabel: 'Not at all likely',
        maxLabel: 'Extremely likely',
        options: [],
        showIf: null
      },
      {
        id: 'detractor_reason',
        type: 'text',
        prompt: 'We are sorry to hear that. What is the main issue we should fix immediately?',
        placeholder: 'Tell us what went wrong...',
        required: false,
        options: [],
        showIf: { field: 'nps_score', op: 'lte', value: 6 }
      },
      {
        id: 'passive_improvement',
        type: 'text',
        prompt: 'What is one improvement that would turn your experience into a 10?',
        placeholder: 'Share one concrete suggestion...',
        required: false,
        options: [],
        showIf: { field: 'nps_score', op: 'in', value: [7, 8] }
      },
      {
        id: 'promoter_highlight',
        type: 'text',
        prompt: 'Awesome! What do you love most about working with us?',
        placeholder: 'What has delivered the biggest win?',
        required: false,
        options: [],
        showIf: { field: 'nps_score', op: 'gte', value: 9 }
      }
    ];
  }
  if (type === 'csat') {
    return [
      {
        id: 'csat_score',
        type: 'rating_5',
        prompt: 'How satisfied were you with the support you received today?',
        required: true,
        minLabel: 'Very unsatisfied',
        maxLabel: 'Very satisfied',
        options: [],
        showIf: null
      },
      {
        id: 'comment',
        type: 'text',
        prompt: 'Any additional details for our team?',
        placeholder: 'Optional feedback...',
        required: false,
        options: [],
        showIf: null
      }
    ];
  }
  if (type === 'ces') {
    return [
      {
        id: 'ces_score',
        type: 'rating_7',
        prompt: 'How easy was it to complete your workflow today?',
        required: true,
        minLabel: 'Very difficult',
        maxLabel: 'Very easy',
        options: [],
        showIf: null
      },
      {
        id: 'friction_note',
        type: 'text',
        prompt: 'Where did you encounter friction?',
        placeholder: 'Tell us what slowed you down...',
        required: false,
        options: [],
        showIf: { field: 'ces_score', op: 'lte', value: 4 }
      }
    ];
  }
  if (type === 'churn_exit') {
    return [
      {
        id: 'exit_reason',
        type: 'single_choice',
        prompt: 'What is the primary reason you are canceling?',
        required: true,
        options: [
          { value: 'too_expensive', label: 'Too expensive / budget cuts' },
          { value: 'missing_features', label: 'Missing critical features' },
          { value: 'switched_competitor', label: 'Switched to a competitor' },
          { value: 'reliability_issues', label: 'Bugs or reliability issues' },
          { value: 'project_ended', label: 'No longer need the tool' }
        ],
        showIf: null
      },
      {
        id: 'comment',
        type: 'text',
        prompt: 'Anything we could have done differently to keep your business?',
        placeholder: 'Your honest feedback helps us improve...',
        required: false,
        options: [],
        showIf: null
      }
    ];
  }
  if (type === 'pmf') {
    return [
      {
        id: 'pmf_disappointment',
        type: 'single_choice',
        prompt: 'How would you feel if you could no longer use our product?',
        required: true,
        options: [
          { value: 'very_disappointed', label: 'Very disappointed' },
          { value: 'somewhat_disappointed', label: 'Somewhat disappointed' },
          { value: 'not_disappointed', label: 'Not disappointed' }
        ],
        showIf: null
      },
      {
        id: 'comment',
        type: 'text',
        prompt: 'What is the primary benefit you get from our product?',
        placeholder: 'Describe your core use case...',
        required: false,
        options: [],
        showIf: null
      }
    ];
  }
  return [
    {
      id: 'comment',
      type: 'text',
      prompt: 'Share your feedback with our team:',
      required: true,
      options: [],
      showIf: null
    }
  ];
}

function createSurvey(state, input = {}) {
  const type = VALID_SURVEY_TYPES.has(input.type) ? input.type : 'nps';
  const title = String(input.title || `${type.toUpperCase()} Survey`).trim().slice(0, 140);
  if (!title) {
    const err = new Error('Survey title is required');
    err.statusCode = 400;
    err.code = 'TITLE_REQUIRED';
    throw err;
  }

  let baseSlug = slugify(input.slug || title);
  let slug = baseSlug;
  let suffix = 2;
  while ((state.surveys || []).some((s) => s.slug === slug)) {
    slug = `${baseSlug}-${suffix++}`;
  }

  const rawQuestions = Array.isArray(input.questions) && input.questions.length > 0
    ? input.questions
    : buildDefaultQuestions(type);
  const questions = rawQuestions.map(normalizeQuestion);

  const status = VALID_STATUSES.has(input.status) ? input.status : 'active';
  const now = new Date().toISOString();

  const saveOffers = Array.isArray(input.saveOffers)
    ? input.saveOffers.map((o) => ({
      id: o.id || randomId('off'),
      triggerAnswer: String(o.triggerAnswer || 'too_expensive'),
      headline: String(o.headline || 'Stay with 30% off for 3 months'),
      description: String(o.description || 'Apply an instant retention credit to your subscription.'),
      ctaLabel: String(o.ctaLabel || 'Accept 30% Retention Offer'),
      discountPercent: Math.max(0, Math.min(100, Number(o.discountPercent ?? 30)))
    }))
    : [];

  const survey = {
    id: input.id || randomId('srv'),
    slug,
    title,
    description: String(input.description || '').slice(0, 500),
    type,
    status,
    version: 1,
    questions,
    saveOffers,
    targeting: {
      logic: String(input.targeting?.logic || 'AND').toUpperCase() === 'OR' ? 'OR' : 'AND',
      rules: Array.isArray(input.targeting?.rules) ? sanitizeObject(input.targeting.rules) : [],
      sampleRateBps: Math.max(0, Math.min(10000, Math.round(Number(input.targeting?.sampleRateBps ?? 10000)))),
      priority: Math.max(1, Math.min(100, Math.round(Number(input.targeting?.priority ?? 50)))),
      cooldownDays: Math.max(0, Math.round(Number(input.targeting?.cooldownDays ?? 90))),
      dismissCooldownDays: Math.max(0, Math.round(Number(input.targeting?.dismissCooldownDays ?? 14))),
      allowMultiple: Boolean(input.targeting?.allowMultiple),
      bypassGlobalCooldown: Boolean(input.targeting?.bypassGlobalCooldown),
      startsAt: input.targeting?.startsAt || null,
      endsAt: input.targeting?.endsAt || null
    },
    branding: {
      accentColor: String(input.branding?.accentColor || '#6366f1').slice(0, 32),
      position: ['bottom-right', 'bottom-left', 'center'].includes(input.branding?.position)
        ? input.branding.position
        : 'bottom-right',
      thankYouMessage: String(input.branding?.thankYouMessage || 'Thank you! Your feedback directly shapes our product roadmap.').slice(0, 280)
    },
    accessPinHash: input.accessPin ? hashPin(input.accessPin) : null,
    requirePin: Boolean(input.accessPin),
    createdAt: now,
    updatedAt: now
  };

  state.surveys.push(survey);
  return survey;
}

function updateSurvey(state, surveyId, patch = {}) {
  const survey = (state.surveys || []).find((s) => s.id === surveyId || s.slug === surveyId);
  if (!survey) {
    const err = new Error('Survey not found');
    err.statusCode = 404;
    err.code = 'SURVEY_NOT_FOUND';
    throw err;
  }

  let bumpedVersion = false;
  if (patch.title !== undefined) survey.title = String(patch.title).trim().slice(0, 140) || survey.title;
  if (patch.description !== undefined) survey.description = String(patch.description).slice(0, 500);
  if (patch.status !== undefined && VALID_STATUSES.has(patch.status)) survey.status = patch.status;
  if (Array.isArray(patch.questions) && patch.questions.length > 0) {
    survey.questions = patch.questions.map(normalizeQuestion);
    bumpedVersion = true;
  }
  if (Array.isArray(patch.saveOffers)) {
    survey.saveOffers = patch.saveOffers.map((o) => ({
      id: o.id || randomId('off'),
      triggerAnswer: String(o.triggerAnswer || 'too_expensive'),
      headline: String(o.headline || 'Retention Offer'),
      description: String(o.description || ''),
      ctaLabel: String(o.ctaLabel || 'Accept Offer'),
      discountPercent: Math.max(0, Math.min(100, Number(o.discountPercent ?? 25)))
    }));
  }
  if (patch.targeting && typeof patch.targeting === 'object') {
    survey.targeting = {
      ...survey.targeting,
      ...sanitizeObject(patch.targeting),
      sampleRateBps: Math.max(0, Math.min(10000, Math.round(Number(patch.targeting.sampleRateBps ?? survey.targeting.sampleRateBps))))
    };
  }
  if (patch.branding && typeof patch.branding === 'object') {
    survey.branding = {
      ...survey.branding,
      ...sanitizeObject(patch.branding)
    };
  }
  if (patch.accessPin === '') {
    survey.accessPinHash = null;
    survey.requirePin = false;
  } else if (typeof patch.accessPin === 'string' && patch.accessPin.length >= 4) {
    survey.accessPinHash = hashPin(patch.accessPin);
    survey.requirePin = true;
  }

  if (bumpedVersion) survey.version = (survey.version || 1) + 1;
  survey.updatedAt = new Date().toISOString();
  return survey;
}

function cloneSurvey(state, surveyId, overrides = {}) {
  const source = (state.surveys || []).find((s) => s.id === surveyId || s.slug === surveyId);
  if (!source) {
    const err = new Error('Survey not found');
    err.statusCode = 404;
    err.code = 'SURVEY_NOT_FOUND';
    throw err;
  }
  return createSurvey(state, {
    title: overrides.title || `${source.title} (Copy)`,
    slug: overrides.slug || `${source.slug}-copy`,
    description: source.description,
    type: source.type,
    status: overrides.status || 'draft',
    questions: JSON.parse(JSON.stringify(source.questions)),
    saveOffers: JSON.parse(JSON.stringify(source.saveOffers || [])),
    targeting: JSON.parse(JSON.stringify(source.targeting)),
    branding: JSON.parse(JSON.stringify(source.branding))
  });
}

function verifySurveyPin(survey, pin) {
  if (!survey.requirePin || !survey.accessPinHash) return true;
  return verifyPin(pin, survey.accessPinHash);
}

function classifyPrimaryScore(survey, answers) {
  if (survey.type === 'nps') {
    const q = survey.questions.find((x) => x.type === 'nps_scale') || survey.questions[0];
    const raw = q ? answers[q.id] : undefined;
    if (raw === undefined || raw === null) return { primaryScore: null, scoreBucket: 'unscored' };
    const n = Number(raw);
    if (n >= 9) return { primaryScore: n, scoreBucket: 'promoter' };
    if (n >= 7) return { primaryScore: n, scoreBucket: 'passive' };
    return { primaryScore: n, scoreBucket: 'detractor' };
  }
  if (survey.type === 'csat') {
    const q = survey.questions.find((x) => x.type === 'rating_5') || survey.questions[0];
    const raw = q ? answers[q.id] : undefined;
    if (raw === undefined || raw === null) return { primaryScore: null, scoreBucket: 'unscored' };
    const n = Number(raw);
    if (n >= 4) return { primaryScore: n, scoreBucket: 'satisfied' };
    if (n === 3) return { primaryScore: n, scoreBucket: 'neutral' };
    return { primaryScore: n, scoreBucket: 'unsatisfied' };
  }
  if (survey.type === 'ces') {
    const q = survey.questions.find((x) => x.type === 'rating_7') || survey.questions[0];
    const raw = q ? answers[q.id] : undefined;
    if (raw === undefined || raw === null) return { primaryScore: null, scoreBucket: 'unscored' };
    const n = Number(raw);
    if (n >= 5) return { primaryScore: n, scoreBucket: 'low_effort' };
    if (n === 4) return { primaryScore: n, scoreBucket: 'neutral' };
    return { primaryScore: n, scoreBucket: 'high_effort' };
  }
  if (survey.type === 'pmf') {
    const q = survey.questions.find((x) => x.type === 'single_choice') || survey.questions[0];
    const raw = q ? String(answers[q.id] || '') : '';
    if (raw === 'very_disappointed') return { primaryScore: 3, scoreBucket: 'very_disappointed' };
    if (raw === 'somewhat_disappointed') return { primaryScore: 2, scoreBucket: 'somewhat_disappointed' };
    if (raw === 'not_disappointed') return { primaryScore: 1, scoreBucket: 'not_disappointed' };
    return { primaryScore: null, scoreBucket: 'unscored' };
  }
  if (survey.type === 'churn_exit') {
    const q = survey.questions.find((x) => x.type === 'single_choice') || survey.questions[0];
    const raw = q ? String(answers[q.id] || '') : '';
    return { primaryScore: null, scoreBucket: raw || 'churn_exit' };
  }
  return { primaryScore: null, scoreBucket: 'custom' };
}

function validateAndSubmitResponse(state, survey, payload = {}, options = {}) {
  if (!survey) {
    const err = new Error('Survey not found');
    err.statusCode = 404;
    err.code = 'SURVEY_NOT_FOUND';
    throw err;
  }
  if (survey.status !== 'active' && !options.allowInactive) {
    const err = new Error(`Survey ${survey.slug} is not active (status: ${survey.status})`);
    err.statusCode = 409;
    err.code = 'SURVEY_NOT_ACTIVE';
    throw err;
  }

  // Idempotency dedup
  const idempotencyKey = payload.idempotencyKey ? String(payload.idempotencyKey).trim().slice(0, 128) : null;
  if (idempotencyKey) {
    const existing = (state.responses || []).find((r) => r.idempotencyKey === idempotencyKey && r.surveyId === survey.id);
    if (existing) {
      return { response: existing, duplicate: true, matchedSaveOffer: null };
    }
  }

  const rawAnswers = (payload.answers && typeof payload.answers === 'object') ? sanitizeObject(payload.answers) : {};
  const validatedAnswers = {};
  const textFragments = [];

  for (const q of survey.questions) {
    // Conditional visibility check
    if (q.showIf && !evaluateCondition(q.showIf, validatedAnswers)) {
      continue;
    }

    const val = rawAnswers[q.id];
    const isMissing = val === undefined || val === null || val === '' || (Array.isArray(val) && val.length === 0);

    if (isMissing) {
      if (q.required) {
        const err = new Error(`Question '${q.id}' is required`);
        err.statusCode = 400;
        err.code = 'REQUIRED_QUESTION_MISSING';
        throw err;
      }
      continue;
    }

    if (q.type === 'nps_scale') {
      const n = Number(val);
      if (!Number.isInteger(n) || n < 0 || n > 10) {
        const err = new Error(`Question '${q.id}' must be an integer between 0 and 10`);
        err.statusCode = 400;
        err.code = 'INVALID_NPS_SCORE';
        throw err;
      }
      validatedAnswers[q.id] = n;
    } else if (q.type === 'rating_5') {
      const n = Number(val);
      if (!Number.isInteger(n) || n < 1 || n > 5) {
        const err = new Error(`Question '${q.id}' must be an integer between 1 and 5`);
        err.statusCode = 400;
        err.code = 'INVALID_RATING_SCORE';
        throw err;
      }
      validatedAnswers[q.id] = n;
    } else if (q.type === 'rating_7') {
      const n = Number(val);
      if (!Number.isInteger(n) || n < 1 || n > 7) {
        const err = new Error(`Question '${q.id}' must be an integer between 1 and 7`);
        err.statusCode = 400;
        err.code = 'INVALID_CES_SCORE';
        throw err;
      }
      validatedAnswers[q.id] = n;
    } else if (q.type === 'single_choice') {
      const s = String(val);
      if (q.options.length > 0 && !q.options.some((o) => o.value === s)) {
        const err = new Error(`Invalid choice '${s}' for question '${q.id}'`);
        err.statusCode = 400;
        err.code = 'INVALID_CHOICE';
        throw err;
      }
      validatedAnswers[q.id] = s;
    } else if (q.type === 'multi_choice') {
      const arr = Array.isArray(val) ? val.map(String) : [String(val)];
      if (q.options.length > 0) {
        for (const item of arr) {
          if (!q.options.some((o) => o.value === item)) {
            const err = new Error(`Invalid multi-choice option '${item}' for question '${q.id}'`);
            err.statusCode = 400;
            err.code = 'INVALID_CHOICE';
            throw err;
          }
        }
      }
      validatedAnswers[q.id] = Array.from(new Set(arr));
    } else if (q.type === 'boolean') {
      validatedAnswers[q.id] = Boolean(val);
    } else if (q.type === 'email') {
      const email = String(val).trim();
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        const err = new Error(`Invalid email for question '${q.id}'`);
        err.statusCode = 400;
        err.code = 'INVALID_EMAIL';
        throw err;
      }
      validatedAnswers[q.id] = email;
    } else {
      const txt = String(val).trim().slice(0, 4000);
      validatedAnswers[q.id] = txt;
      if (txt) textFragments.push(txt);
    }
  }

  const respondentInput = sanitizeObject(payload.respondent || {});
  const accountInput = sanitizeObject(payload.account || {});
  const rawEmail = respondentInput.email ? String(respondentInput.email).trim().toLowerCase() : null;
  const respondentKey = String(
    respondentInput.respondentKey || respondentInput.userId || rawEmail || payload.respondentKey || ''
  ).trim().toLowerCase() || randomId('anon');

  const accountId = accountInput.id ? String(accountInput.id).trim() : (respondentInput.accountId || null);
  const accountName = accountInput.name ? String(accountInput.name).trim() : (respondentInput.accountName || null);
  const arrCents = Math.max(0, Math.round(Number(accountInput.arrCents ?? respondentInput.arrCents ?? 0)));
  const plan = String(accountInput.plan || respondentInput.plan || payload.traits?.plan || 'unknown').trim();
  const country = String(respondentInput.country || payload.traits?.country || 'US').trim().toUpperCase();
  const role = String(respondentInput.role || payload.traits?.role || 'user').trim();
  const channel = String(payload.channel || 'in_app').trim();

  const { primaryScore, scoreBucket } = classifyPrimaryScore(survey, validatedAnswers);
  const combinedComment = textFragments.join(' ').trim();
  const sentiment = analyzeSentiment(combinedComment, state.customThemes || []);

  // Match dynamic retention save offer for churn_exit surveys
  let matchedSaveOffer = null;
  if (survey.type === 'churn_exit' && Array.isArray(survey.saveOffers) && survey.saveOffers.length > 0) {
    const exitReason = validatedAnswers.exit_reason || scoreBucket;
    matchedSaveOffer = survey.saveOffers.find((o) => o.triggerAnswer === exitReason || o.triggerAnswer === '*') || null;
  }

  const saveOfferAccepted = Boolean(payload.saveOfferAccepted && matchedSaveOffer);
  const churnRisk = computeChurnRiskScore({
    surveyType: survey.type,
    primaryScore,
    scoreBucket,
    sentiment,
    arrCents,
    saveOfferAccepted
  });

  const nowIso = options.nowIso || new Date().toISOString();
  const response = {
    id: randomId('resp'),
    surveyId: survey.id,
    surveySlug: survey.slug,
    surveyType: survey.type,
    surveyVersion: survey.version || 1,
    idempotencyKey,
    inviteJti: options.inviteJti || null,
    channel,
    respondent: {
      respondentKey,
      hashedId: hashRespondentId(respondentKey, state.workspace?.privacySalt),
      name: respondentInput.name ? String(respondentInput.name).trim().slice(0, 120) : null,
      email: rawEmail,
      role,
      country
    },
    account: {
      id: accountId,
      name: accountName,
      plan,
      arrCents
    },
    answers: validatedAnswers,
    comment: combinedComment,
    primaryScore,
    scoreBucket,
    sentiment,
    churnRisk,
    saveOffer: matchedSaveOffer ? {
      offerId: matchedSaveOffer.id,
      headline: matchedSaveOffer.headline,
      discountPercent: matchedSaveOffer.discountPercent,
      offered: true,
      accepted: saveOfferAccepted,
      acceptedAt: saveOfferAccepted ? nowIso : null
    } : null,
    piiShredded: false,
    publicTestimonialApproved: Boolean(payload.publicTestimonialApproved),
    submittedAt: nowIso
  };

  state.responses.push(response);
  return { response, duplicate: false, matchedSaveOffer };
}

function shredResponsePii(state, responseId, actor = 'admin') {
  const resp = (state.responses || []).find((r) => r.id === responseId);
  if (!resp) {
    const err = new Error('Response not found');
    err.statusCode = 404;
    err.code = 'RESPONSE_NOT_FOUND';
    throw err;
  }
  resp.respondent.name = '[REDACTED]';
  resp.respondent.email = null;
  resp.respondent.respondentKey = resp.respondent.hashedId;
  for (const [k, v] of Object.entries(resp.answers || {})) {
    if (typeof v === 'string' && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v)) {
      resp.answers[k] = '[REDACTED_EMAIL]';
    }
  }
  resp.piiShredded = true;
  resp.piiShreddedAt = new Date().toISOString();
  resp.piiShreddedBy = actor;
  return resp;
}

function toPublicSurveySchema(survey) {
  return {
    id: survey.id,
    slug: survey.slug,
    title: survey.title,
    description: survey.description,
    type: survey.type,
    status: survey.status,
    version: survey.version,
    requirePin: Boolean(survey.requirePin),
    questions: survey.questions,
    saveOffers: survey.saveOffers || [],
    branding: survey.branding
  };
}

function toObserverMaskedResponse(resp) {
  return {
    id: resp.id,
    surveyId: resp.surveyId,
    surveySlug: resp.surveySlug,
    surveyType: resp.surveyType,
    channel: resp.channel,
    respondent: {
      hashedId: resp.respondent.hashedId,
      emailMasked: maskEmail(resp.respondent.email),
      role: resp.respondent.role,
      country: resp.respondent.country
    },
    account: {
      id: resp.account.id,
      name: resp.account.name,
      plan: resp.account.plan,
      arrCents: resp.account.arrCents
    },
    primaryScore: resp.primaryScore,
    scoreBucket: resp.scoreBucket,
    comment: resp.comment,
    sentiment: resp.sentiment,
    churnRisk: resp.churnRisk,
    saveOffer: resp.saveOffer,
    piiShredded: resp.piiShredded,
    publicTestimonialApproved: resp.publicTestimonialApproved,
    submittedAt: resp.submittedAt
  };
}

function toPortalSafeTestimonial(resp) {
  return {
    id: resp.id,
    surveyType: resp.surveyType,
    primaryScore: resp.primaryScore,
    scoreBucket: resp.scoreBucket,
    comment: resp.comment,
    role: resp.respondent.role,
    plan: resp.account.plan,
    themes: resp.sentiment?.themes || [],
    submittedAt: resp.submittedAt
  };
}

module.exports = {
  VALID_SURVEY_TYPES,
  VALID_QUESTION_TYPES,
  VALID_STATUSES,
  createSurvey,
  updateSurvey,
  cloneSurvey,
  verifySurveyPin,
  classifyPrimaryScore,
  validateAndSubmitResponse,
  shredResponsePii,
  toPublicSurveySchema,
  toObserverMaskedResponse,
  toPortalSafeTestimonial
};
