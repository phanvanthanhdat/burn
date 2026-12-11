import crypto from 'node:crypto';
import { validateRedirectUrl } from './security.js';

const SOCIAL_BOT_PATTERNS = [
  /facebookexternalhit/i,
  /facebot/i,
  /twitterbot/i,
  /linkedinbot/i,
  /slackbot/i,
  /discordbot/i,
  /whatsapp/i,
  /telegrambot/i,
  /pinterest/i,
  /embedly/i,
  /zalo/i
];

const GENERAL_BOT_PATTERNS = [
  /googlebot/i,
  /bingbot/i,
  /duckduckbot/i,
  /baiduspider/i,
  /yandexbot/i,
  /ahrefsbot/i,
  /semrushbot/i,
  /mj12bot/i,
  /headlesschrome/i,
  /playwright/i,
  /puppeteer/i,
  /phantomjs/i,
  /python-requests/i,
  /curl\//i,
  /wget\//i,
  /go-http-client/i,
  /scrapy/i,
  /uptime/i,
  /pingdom/i,
  /bot\b/i,
  /crawler/i,
  /spider/i
];

export function detectBot(userAgent = '', headers = {}) {
  const ua = String(userAgent || '').trim();
  if (!ua) return { isBot: true, isSocialPreview: false, botType: 'empty_ua' };
  for (const re of SOCIAL_BOT_PATTERNS) {
    if (re.test(ua)) return { isBot: true, isSocialPreview: true, botType: 'social_preview' };
  }
  for (const re of GENERAL_BOT_PATTERNS) {
    if (re.test(ua)) return { isBot: true, isSocialPreview: false, botType: 'crawler_or_script' };
  }
  const purpose = String(headers['purpose'] || headers['sec-purpose'] || '').toLowerCase();
  if (purpose.includes('prefetch') || purpose.includes('preview')) {
    return { isBot: true, isSocialPreview: false, botType: 'prefetch' };
  }
  return { isBot: false, isSocialPreview: false, botType: null };
}

export function parseRequestContext(headers = {}, overrides = {}) {
  const normalized = {};
  for (const [k, v] of Object.entries(headers || {})) {
    normalized[k.toLowerCase()] = Array.isArray(v) ? v[0] : String(v ?? '');
  }

  const ua = String(overrides.userAgent ?? normalized['user-agent'] ?? '');
  const botInfo = detectBot(ua, normalized);

  let os = String(overrides.os || '').toLowerCase();
  if (!os) {
    if (/iphone|ipad|ipod|ios/i.test(ua)) os = 'ios';
    else if (/android/i.test(ua)) os = 'android';
    else if (/windows nt|win64|wow64/i.test(ua)) os = 'windows';
    else if (/mac os x|macintosh/i.test(ua)) os = 'macos';
    else if (/linux/i.test(ua)) os = 'linux';
    else os = 'other';
  }

  let device = String(overrides.device || '').toLowerCase();
  if (!device) {
    if (botInfo.isBot) device = 'bot';
    else if (/ipad|tablet|playbook|silk/i.test(ua) || (/android/i.test(ua) && !/mobile/i.test(ua))) device = 'tablet';
    else if (/mobile|iphone|ipod|android|blackberry|iemobile/i.test(ua)) device = 'mobile';
    else device = 'desktop';
  }

  let browser = String(overrides.browser || '').toLowerCase();
  if (!browser) {
    if (/edg\//i.test(ua)) browser = 'edge';
    else if (/firefox\//i.test(ua)) browser = 'firefox';
    else if (/chrome\//i.test(ua) && !/edg\//i.test(ua)) browser = 'chrome';
    else if (/safari\//i.test(ua) && !/chrome\//i.test(ua)) browser = 'safari';
    else browser = 'other';
  }

  const rawCountry =
    overrides.country ||
    normalized['x-linkforge-country'] ||
    normalized['cf-ipcountry'] ||
    normalized['x-vercel-ip-country'] ||
    normalized['cloudfront-viewer-country'] ||
    '';
  let country = String(rawCountry).trim().toUpperCase().slice(0, 2);
  if (!/^[A-Z]{2}$/.test(country)) {
    const langHeader = String(overrides.language || normalized['accept-language'] || '');
    const regionMatch = langHeader.match(/[a-z]{2}-([A-Z]{2})/);
    country = regionMatch ? regionMatch[1] : 'UN';
  }

  const rawLang = String(overrides.language || normalized['accept-language'] || 'en').split(',')[0].trim().toLowerCase();
  const language = rawLang.slice(0, 2) || 'en';

  const rawReferrer = String(overrides.referrer ?? normalized['referer'] ?? normalized['referrer'] ?? '').trim();
  let referrerDomain = 'direct';
  if (rawReferrer) {
    try {
      const refUrl = rawReferrer.includes('://') ? new URL(rawReferrer) : new URL(`https://${rawReferrer}`);
      referrerDomain = refUrl.hostname.toLowerCase().replace(/^www\./, '') || 'direct';
    } catch {
      referrerDomain = 'direct';
    }
  }

  return {
    userAgent: ua,
    device,
    os,
    browser,
    country,
    language,
    referrer: rawReferrer,
    referrerDomain,
    isBot: botInfo.isBot,
    isSocialPreview: botInfo.isSocialPreview,
    botType: botInfo.botType
  };
}

/**
 * Deterministic sticky weighted A/B split selection using SHA-256 hash.
 */
export function selectAbVariant(variants, stickyKey) {
  if (!Array.isArray(variants) || variants.length === 0) return null;
  const active = variants.filter((v) => v && v.url && Number(v.weight) > 0);
  if (active.length === 0) return null;
  const totalWeight = active.reduce((sum, v) => sum + Number(v.weight), 0);
  if (totalWeight <= 0) return null;

  const digest = crypto.createHash('sha256').update(String(stickyKey)).digest();
  const bucket = digest.readUInt32BE(0) % totalWeight;
  let cursor = 0;
  for (const variant of active) {
    cursor += Number(variant.weight);
    if (bucket < cursor) return variant;
  }
  return active[active.length - 1];
}

function ruleMatches(rule, ctx, nowDate) {
  if (!rule || rule.enabled === false) return false;
  let hasCondition = false;

  if (Array.isArray(rule.countries) && rule.countries.length > 0) {
    hasCondition = true;
    const set = rule.countries.map((c) => String(c).toUpperCase());
    if (!set.includes(ctx.country)) return false;
  }
  if (Array.isArray(rule.devices) && rule.devices.length > 0) {
    hasCondition = true;
    const set = rule.devices.map((d) => String(d).toLowerCase());
    if (!set.includes(ctx.device)) return false;
  }
  if (Array.isArray(rule.oses) && rule.oses.length > 0) {
    hasCondition = true;
    const set = rule.oses.map((o) => String(o).toLowerCase());
    if (!set.includes(ctx.os)) return false;
  }
  if (Array.isArray(rule.languages) && rule.languages.length > 0) {
    hasCondition = true;
    const set = rule.languages.map((l) => String(l).toLowerCase().slice(0, 2));
    if (!set.includes(ctx.language)) return false;
  }
  if (Array.isArray(rule.referrerDomains) && rule.referrerDomains.length > 0) {
    hasCondition = true;
    const matched = rule.referrerDomains.some((dom) => {
      const target = String(dom).toLowerCase().replace(/^www\./, '');
      return ctx.referrerDomain === target || ctx.referrerDomain.endsWith(`.${target}`);
    });
    if (!matched) return false;
  }
  if (rule.utcHours && typeof rule.utcHours === 'object') {
    const start = Number(rule.utcHours.start);
    const end = Number(rule.utcHours.end);
    if (Number.isInteger(start) && Number.isInteger(end)) {
      hasCondition = true;
      const hour = nowDate.getUTCHours();
      const inRange = start <= end ? hour >= start && hour < end : hour >= start || hour < end;
      if (!inRange) return false;
    }
  }
  return hasCondition;
}

/**
 * Merges link UTM defaults & optional incoming query parameters safely onto the target URL.
 */
export function buildFinalDestinationUrl(rawTargetUrl, link, incomingSearchParams = null) {
  const checked = validateRedirectUrl(rawTargetUrl);
  if (!checked.valid) {
    throw new Error(`Invalid redirect target: ${checked.error}`);
  }
  const url = checked.parsed;

  const utm = link.utm || {};
  const utmKeys = ['utm_source', 'utm_medium', 'utm_campaign', 'utm_term', 'utm_content'];
  for (const key of utmKeys) {
    if (utm[key] && !url.searchParams.has(key)) {
      url.searchParams.set(key, String(utm[key]));
    }
  }

  if (link.forwardParams !== false && incomingSearchParams) {
    const entries =
      incomingSearchParams instanceof URLSearchParams
        ? incomingSearchParams.entries()
        : Object.entries(incomingSearchParams);
    for (const [k, v] of entries) {
      if (k === 'qr' || k === 'lf_unlock') continue;
      if (!url.searchParams.has(k) && v !== undefined && v !== null && String(v) !== '') {
        url.searchParams.set(k, String(v));
      }
    }
  }

  return url.toString();
}

/**
 * Evaluates lifecycle, password gate, social OG preview, smart routing rules, and A/B split.
 */
export function evaluateRoute(link, ctx, options = {}) {
  const nowMs = options.nowMs ?? Date.now();
  const nowDate = new Date(nowMs);
  const incomingQuery = options.incomingQuery || null;
  const visitorKey = options.visitorKey || 'anonymous';
  const passwordUnlocked = Boolean(options.passwordUnlocked);

  if (link.status === 'archived') {
    return { action: 'gone', statusCode: 410, reason: 'LINK_ARCHIVED' };
  }
  if (link.status === 'paused') {
    if (link.expiredUrl) {
      return {
        action: 'redirect',
        statusCode: 302,
        destinationUrl: buildFinalDestinationUrl(link.expiredUrl, link, incomingQuery),
        reason: 'LINK_PAUSED_FALLBACK',
        variantId: null,
        ruleId: null
      };
    }
    return { action: 'paused', statusCode: 410, reason: 'LINK_PAUSED' };
  }

  if (link.startsAt && nowMs < Date.parse(link.startsAt)) {
    return { action: 'not_active', statusCode: 404, reason: 'LINK_NOT_YET_ACTIVE' };
  }

  if (link.expiresAt && nowMs > Date.parse(link.expiresAt)) {
    if (link.expiredUrl) {
      return {
        action: 'redirect',
        statusCode: 302,
        destinationUrl: buildFinalDestinationUrl(link.expiredUrl, link, incomingQuery),
        reason: 'LINK_EXPIRED_FALLBACK',
        variantId: null,
        ruleId: null
      };
    }
    return { action: 'expired', statusCode: 410, reason: 'LINK_EXPIRED' };
  }

  if (Number.isInteger(link.maxClicks) && link.maxClicks > 0 && (link.stats?.humanClicks || 0) >= link.maxClicks) {
    if (link.expiredUrl) {
      return {
        action: 'redirect',
        statusCode: 302,
        destinationUrl: buildFinalDestinationUrl(link.expiredUrl, link, incomingQuery),
        reason: 'MAX_CLICKS_FALLBACK',
        variantId: null,
        ruleId: null
      };
    }
    return { action: 'expired', statusCode: 410, reason: 'MAX_CLICKS_REACHED' };
  }

  // Social crawler OpenGraph card rendering (only when OG metadata is configured & not password-gated)
  if (ctx.isSocialPreview && link.socialPreview && (link.socialPreview.title || link.socialPreview.description) && !link.passwordHash) {
    return {
      action: 'social_preview',
      statusCode: 200,
      destinationUrl: buildFinalDestinationUrl(link.destinationUrl, link, incomingQuery),
      reason: 'SOCIAL_OG_PREVIEW',
      variantId: null,
      ruleId: null
    };
  }

  if (link.passwordHash && !passwordUnlocked) {
    return { action: 'password_gate', statusCode: 401, reason: 'PASSWORD_REQUIRED' };
  }

  // 1. Ordered Smart Routing Rules
  if (Array.isArray(link.routingRules)) {
    for (const rule of link.routingRules) {
      if (ruleMatches(rule, ctx, nowDate)) {
        return {
          action: 'redirect',
          statusCode: link.redirectCode || 302,
          destinationUrl: buildFinalDestinationUrl(rule.destinationUrl, link, incomingQuery),
          reason: `RULE:${rule.name || rule.id}`,
          ruleId: rule.id || null,
          variantId: null
        };
      }
    }
  }

  // 2. Deterministic Sticky Weighted A/B Split Routing
  if (Array.isArray(link.abVariants) && link.abVariants.length > 0) {
    const chosen = selectAbVariant(link.abVariants, `${link.id}:${visitorKey}`);
    if (chosen) {
      return {
        action: 'redirect',
        statusCode: 302, // A/B tests must never be browser-cached with 301
        destinationUrl: buildFinalDestinationUrl(chosen.url, link, incomingQuery),
        reason: `AB_VARIANT:${chosen.id}`,
        ruleId: null,
        variantId: chosen.id
      };
    }
  }

  // 3. Default Destination
  return {
    action: 'redirect',
    statusCode: link.redirectCode || 302,
    destinationUrl: buildFinalDestinationUrl(link.destinationUrl, link, incomingQuery),
    reason: 'DEFAULT',
    ruleId: null,
    variantId: null
  };
}
