'use strict';

const { randomId, sha256Hex, signToken, verifyToken, normalizeEmail } = require('./security');
const { evaluateFraudRisk } = require('./fraud-engine');

const BOT_UA_REGEX = /(bot|crawler|spider|slurp|mediapartners|facebookexternalhit|twitterbot|discordbot|linkedinbot|whatsapp|telegrambot|ahrefs|semrush|mj12bot|dotbot|petalbot|bytespider|headlesschrome|phantomjs|python-requests|go-http-client|wget|scrapy)/i;

function isBotUserAgent(ua) {
  if (!ua || typeof ua !== 'string') return false;
  return BOT_UA_REGEX.test(ua);
}

function findPartnerByCodeOrSlug(state, { code, slug, couponCode, programId }) {
  if (couponCode) {
    const normCoupon = String(couponCode).trim().toUpperCase();
    const match = state.partners.find(
      (p) =>
        (!programId || p.programId === programId) &&
        Array.isArray(p.promoCodes) &&
        p.promoCodes.some((c) => String(c).toUpperCase() === normCoupon)
    );
    if (match) return { partner: match, attributionSource: 'coupon', matchedValue: normCoupon };
  }
  const target = String(code || slug || '').trim().toLowerCase();
  if (!target) return null;
  const match = state.partners.find(
    (p) =>
      (!programId || p.programId === programId) &&
      (String(p.code || '').toLowerCase() === target ||
        (Array.isArray(p.customSlugs) && p.customSlugs.some((s) => String(s).toLowerCase() === target)))
  );
  if (match) return { partner: match, attributionSource: 'link', matchedValue: target };
  return null;
}

function recordClick(state, input, signingSecret) {
  const {
    code,
    slug,
    programId,
    subId = null,
    landingUrl = null,
    referrerUrl = null,
    userAgent = '',
    ip = null,
    fingerprint = null,
    utmSource = null,
    utmMedium = null,
    utmCampaign = null,
    nowIso = null
  } = input || {};

  const resolved = findPartnerByCodeOrSlug(state, { code, slug, programId });
  if (!resolved) {
    throw Object.assign(new Error('Referral partner code not found'), { statusCode: 404, code: 'PARTNER_CODE_NOT_FOUND' });
  }
  const { partner } = resolved;
  const program = state.programs.find((pr) => pr.id === partner.programId);
  if (!program || program.status !== 'active') {
    throw Object.assign(new Error('Affiliate program is not active'), { statusCode: 400, code: 'PROGRAM_INACTIVE' });
  }
  if (partner.status !== 'active') {
    throw Object.assign(new Error('Partner account is not active'), { statusCode: 403, code: 'PARTNER_NOT_ACTIVE' });
  }

  const isBot = isBotUserAgent(userAgent);
  const createdAt = nowIso || new Date().toISOString();
  const ipHash = ip ? sha256Hex(String(ip).trim()) : null;

  const click = {
    id: randomId('clk'),
    programId: program.id,
    partnerId: partner.id,
    partnerCode: partner.code,
    subId: subId ? String(subId).slice(0, 80) : null,
    landingUrl: landingUrl ? String(landingUrl).slice(0, 512) : program.landingUrl,
    referrerUrl: referrerUrl ? String(referrerUrl).slice(0, 512) : null,
    userAgent: String(userAgent || '').slice(0, 256),
    ipHash,
    fingerprint: fingerprint ? String(fingerprint).slice(0, 128) : null,
    utmSource: utmSource ? String(utmSource).slice(0, 80) : null,
    utmMedium: utmMedium ? String(utmMedium).slice(0, 80) : null,
    utmCampaign: utmCampaign ? String(utmCampaign).slice(0, 80) : null,
    isBot,
    createdAt
  };
  state.clicks.push(click);

  const cookieWindowDays = Math.max(1, Number(program.cookieWindowDays || 60));
  const ttlSeconds = cookieWindowDays * 86400;
  const signed = signToken(
    {
      scope: 'referral_cookie',
      clickId: click.id,
      programId: program.id,
      partnerId: partner.id,
      partnerCode: partner.code,
      subId: click.subId
    },
    signingSecret,
    ttlSeconds
  );

  return {
    click,
    program,
    partner,
    referralToken: signed.token,
    cookieMaxAgeSec: ttlSeconds,
    redirectUrl: click.landingUrl || program.landingUrl
  };
}

function attributeLead(state, input, signingSecret) {
  const {
    programId = null,
    referralToken = null,
    partnerCode = null,
    couponCode = null,
    clickId = null,
    customerExternalId = null,
    customerEmail = null,
    customerName = null,
    ip = null,
    fingerprint = null,
    subId = null,
    nowIso = null
  } = input || {};

  if (!customerExternalId && !customerEmail) {
    throw Object.assign(new Error('customerExternalId or customerEmail is required'), {
      statusCode: 400,
      code: 'CUSTOMER_IDENTIFIER_REQUIRED'
    });
  }

  const normEmail = customerEmail ? normalizeEmail(customerEmail) : null;
  let partner = null;
  let program = null;
  let click = null;
  let attributionSource = 'direct_code';
  let resolvedSubId = subId || null;

  // 1. Resolve via signed referral cookie token
  if (referralToken) {
    const check = verifyToken(referralToken, signingSecret, state.revokedJtis);
    if (!check.valid || check.payload.scope !== 'referral_cookie') {
      throw Object.assign(new Error(`Invalid referral token: ${check.error || 'wrong scope'}`), {
        statusCode: 400,
        code: check.code || 'REFERRAL_TOKEN_INVALID'
      });
    }
    partner = state.partners.find((p) => p.id === check.payload.partnerId);
    program = state.programs.find((pr) => pr.id === check.payload.programId);
    click = state.clicks.find((c) => c.id === check.payload.clickId) || null;
    attributionSource = 'signed_cookie';
    resolvedSubId = resolvedSubId || check.payload.subId || (click && click.subId) || null;
  }

  // 2. Fallback to coupon code (cookieless attribution)
  if (!partner && couponCode) {
    const res = findPartnerByCodeOrSlug(state, { couponCode, programId });
    if (res) {
      partner = res.partner;
      program = state.programs.find((pr) => pr.id === partner.programId);
      attributionSource = 'coupon';
    }
  }

  // 3. Fallback to partnerCode or clickId
  if (!partner && clickId) {
    click = state.clicks.find((c) => c.id === clickId) || null;
    if (click) {
      partner = state.partners.find((p) => p.id === click.partnerId);
      program = state.programs.find((pr) => pr.id === click.programId);
      attributionSource = 'click_id';
      resolvedSubId = resolvedSubId || click.subId || null;
    }
  }

  if (!partner && partnerCode) {
    const res = findPartnerByCodeOrSlug(state, { code: partnerCode, programId });
    if (res) {
      partner = res.partner;
      program = state.programs.find((pr) => pr.id === partner.programId);
      attributionSource = 'partner_code';
    }
  }

  if (!partner || !program) {
    throw Object.assign(new Error('Could not resolve affiliate attribution from token, coupon, or partner code'), {
      statusCode: 404,
      code: 'ATTRIBUTION_NOT_FOUND'
    });
  }

  if (programId && program.id !== programId) {
    throw Object.assign(new Error('Referral does not belong to specified program'), {
      statusCode: 400,
      code: 'PROGRAM_MISMATCH'
    });
  }

  if (partner.status !== 'active') {
    throw Object.assign(new Error('Partner is not active'), { statusCode: 403, code: 'PARTNER_NOT_ACTIVE' });
  }

  // Enforce cookie window expiry if click exists
  const nowMs = new Date(nowIso || Date.now()).getTime();
  if (click) {
    const maxAgeMs = Math.max(1, Number(program.cookieWindowDays || 60)) * 86400 * 1000;
    const clickMs = new Date(click.createdAt).getTime();
    if (nowMs - clickMs > maxAgeMs) {
      throw Object.assign(new Error('Referral click exceeded program cookie window'), {
        statusCode: 400,
        code: 'COOKIE_WINDOW_EXPIRED'
      });
    }
  }

  // Check existing customer referral lock-in (first_touch vs last_touch)
  const existing = state.referrals.find(
    (r) =>
      r.programId === program.id &&
      ((customerExternalId && r.customerExternalId === customerExternalId) ||
        (normEmail && r.customerEmailNormalized && r.customerEmailNormalized === normEmail))
  );

  const fraud = evaluateFraudRisk({
    state,
    program,
    partner,
    customerEmail,
    ip,
    fingerprint,
    click,
    nowIso: nowIso || new Date().toISOString()
  });

  if (existing) {
    const model = program.attributionModel || 'first_touch';
    if (model === 'first_touch' || existing.status === 'converted') {
      // Customer already locked to original partner (never re-attribute a converted customer)
      if (customerExternalId && !existing.customerExternalId) existing.customerExternalId = customerExternalId;
      if (customerEmail && !existing.customerEmail) {
        existing.customerEmail = customerEmail;
        existing.customerEmailNormalized = normEmail;
      }
      return { referral: existing, partner: state.partners.find((p) => p.id === existing.partnerId), program, fraud, reattributed: false, locked: true };
    }
    // last_touch override before conversion
    existing.partnerId = partner.id;
    existing.partnerCode = partner.code;
    existing.clickId = click ? click.id : existing.clickId;
    existing.attributionSource = attributionSource;
    existing.subId = resolvedSubId || existing.subId;
    existing.couponCode = couponCode ? String(couponCode).toUpperCase() : existing.couponCode;
    existing.fraudScore = fraud.riskScore;
    existing.fraudDecision = fraud.decision;
    existing.updatedAt = nowIso || new Date().toISOString();
    return { referral: existing, partner, program, fraud, reattributed: true, locked: false };
  }

  const ts = nowIso || new Date().toISOString();
  const referral = {
    id: randomId('ref'),
    programId: program.id,
    partnerId: partner.id,
    partnerCode: partner.code,
    clickId: click ? click.id : null,
    attributionSource,
    couponCode: couponCode ? String(couponCode).toUpperCase() : null,
    subId: resolvedSubId,
    customerExternalId: customerExternalId ? String(customerExternalId) : null,
    customerEmail: customerEmail ? String(customerEmail).trim() : null,
    customerEmailNormalized: normEmail,
    customerName: customerName ? String(customerName).trim() : null,
    ipHash: ip ? sha256Hex(String(ip).trim()) : (click ? click.ipHash : null),
    fingerprint: fingerprint || (click ? click.fingerprint : null),
    status: 'lead', // lead | converted | disqualified
    fraudScore: fraud.riskScore,
    fraudDecision: fraud.decision,
    conversionCount: 0,
    createdAt: ts,
    updatedAt: ts
  };
  state.referrals.push(referral);

  return { referral, partner, program, fraud, reattributed: false, locked: false };
}

module.exports = {
  isBotUserAgent,
  findPartnerByCodeOrSlug,
  recordClick,
  attributeLead
};
