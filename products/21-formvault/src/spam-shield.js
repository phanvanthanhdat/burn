import { sha256Hex, verifyRenderToken } from './security.js';

export const DISPOSABLE_DOMAINS = Object.freeze(
  new Set([
    'mailinator.com',
    'guerrillamail.com',
    'guerrillamail.net',
    '10minutemail.com',
    'yopmail.com',
    'yopmail.fr',
    'tempmail.com',
    'temp-mail.org',
    'trashmail.com',
    'sharklasers.com',
    'throwaway.email',
    'getnada.com',
    'dispostable.com',
    'maildrop.cc',
    'fakeinbox.com',
    'mintemail.com',
    'mohmal.com',
    'burnermail.io',
    'getairmail.com',
    'harakirimail.com'
  ])
);

const SPAM_PHRASES = [
  'buy cheap viagra',
  'crypto guaranteed profit',
  'double your bitcoin',
  'seo backlinks package',
  'click here to claim prize',
  'casino bonus free spins',
  'whatsapp investment group',
  'make $5000 daily from home',
  'urgent wire transfer',
  'nigerian prince'
];

export function defaultSpamConfig() {
  return {
    honeypotField: '_gotcha',
    minSubmitMs: 1200,
    maxTokenAgeMs: 24 * 60 * 60 * 1000,
    requireRenderToken: false,
    blockDisposableEmails: true,
    blockedDomains: [],
    allowedDomains: [],
    maxLinks: 3,
    quarantineThreshold: 40,
    blockThreshold: 80,
    rateLimitPerMinute: 15,
    dedupWindowSec: 300,
    silentHoneypot: true
  };
}

function countUrls(text) {
  const lower = String(text || '').toLowerCase();
  let count = 0;
  let pos = 0;
  while (pos < lower.length) {
    const httpIdx = lower.indexOf('http://', pos);
    const httpsIdx = lower.indexOf('https://', pos);
    const wwwIdx = lower.indexOf('www.', pos);
    const candidates = [httpIdx, httpsIdx, wwwIdx].filter((n) => n !== -1);
    if (candidates.length === 0) break;
    const next = Math.min(...candidates);
    count += 1;
    pos = next + 4;
  }
  return count;
}

function computeUppercaseRatio(text) {
  let letters = 0;
  let upper = 0;
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code >= 65 && code <= 90) {
      letters += 1;
      upper += 1;
    } else if (code >= 97 && code <= 122) {
      letters += 1;
    }
  }
  if (letters < 20) return 0;
  return upper / letters;
}

export function evaluateSpamShield({
  rawPayload,
  normalizedData,
  form,
  ip,
  masterSecret,
  rateTracker,
  recentHashes,
  nowMs = Date.now()
}) {
  const cfg = { ...defaultSpamConfig(), ...(form.spamConfig || {}) };
  const reasons = [];
  let score = 0;
  let honeypotTripped = false;
  let rateLimited = false;
  let duplicateDetected = false;

  // 1. Per-IP + Per-Form sliding window rate limiter
  const ipKey = `${form.id}:${sha256Hex(ip || 'unknown').slice(0, 16)}`;
  if (rateTracker && cfg.rateLimitPerMinute > 0) {
    const windowStart = nowMs - 60_000;
    const hits = (rateTracker.get(ipKey) || []).filter((ts) => ts >= windowStart);
    if (hits.length >= cfg.rateLimitPerMinute) {
      rateLimited = true;
      score += 90;
      reasons.push({ rule: 'rate_limit_exceeded', weight: 90, detail: `Exceeded ${cfg.rateLimitPerMinute} req/min per IP` });
    } else {
      hits.push(nowMs);
      rateTracker.set(ipKey, hits);
    }
  }

  // 2. Honeypot trap
  const hpField = cfg.honeypotField || '_gotcha';
  const hpVal = rawPayload && rawPayload[hpField];
  if (hpVal !== undefined && hpVal !== null && String(hpVal).trim() !== '') {
    honeypotTripped = true;
    score += 100;
    reasons.push({ rule: 'honeypot_filled', weight: 100, detail: `Hidden trap field "${hpField}" was populated` });
  }

  // 3. Timing trap (_fv_ts HMAC-signed render token)
  const renderToken = rawPayload && rawPayload._fv_ts;
  if (renderToken) {
    const verified = verifyRenderToken(renderToken, form.formKey, masterSecret);
    if (!verified.valid) {
      score += 45;
      reasons.push({ rule: 'invalid_render_token', weight: 45, detail: verified.reason });
    } else {
      const elapsed = nowMs - verified.issuedAtMs;
      if (elapsed < cfg.minSubmitMs) {
        score += 55;
        reasons.push({
          rule: 'submitted_too_fast',
          weight: 55,
          detail: `Submitted in ${elapsed}ms (< ${cfg.minSubmitMs}ms minimum)`
        });
      } else if (elapsed > cfg.maxTokenAgeMs) {
        score += 30;
        reasons.push({ rule: 'stale_render_token', weight: 30, detail: 'Form render token expired' });
      }
    }
  } else if (cfg.requireRenderToken) {
    score += 50;
    reasons.push({ rule: 'missing_render_token', weight: 50, detail: 'Required _fv_ts timing token missing' });
  }

  // 4. Disposable & blocked email domain check
  const emailCandidates = [];
  for (const field of form.fields || []) {
    if (field.type === 'email' && normalizedData[field.name]) {
      emailCandidates.push(String(normalizedData[field.name]).toLowerCase());
    }
  }
  if (emailCandidates.length === 0 && typeof normalizedData.email === 'string') {
    emailCandidates.push(normalizedData.email.toLowerCase());
  }
  const blockedCustom = new Set((cfg.blockedDomains || []).map((d) => String(d).toLowerCase().trim()));
  const allowedCustom = new Set((cfg.allowedDomains || []).map((d) => String(d).toLowerCase().trim()));

  for (const email of emailCandidates) {
    const at = email.lastIndexOf('@');
    if (at === -1) continue;
    const domain = email.slice(at + 1).trim();
    if (allowedCustom.size > 0 && allowedCustom.has(domain)) continue;
    if (blockedCustom.has(domain)) {
      score += 85;
      reasons.push({ rule: 'blocked_email_domain', weight: 85, detail: `Domain "${domain}" is on form blocklist` });
    } else if (cfg.blockDisposableEmails && DISPOSABLE_DOMAINS.has(domain)) {
      score += 50;
      reasons.push({ rule: 'disposable_email_domain', weight: 50, detail: `Disposable email domain "${domain}" detected` });
    }
  }

  // 5. Linear Content Heuristics (Links, Spam Phrases, Shouting Ratio)
  const textBlob = Object.values(normalizedData || {})
    .filter((v) => typeof v === 'string')
    .join(' ');
  const lowerBlob = textBlob.toLowerCase();

  const urlCount = countUrls(textBlob);
  if (urlCount > cfg.maxLinks) {
    const weight = Math.min(50, 20 + (urlCount - cfg.maxLinks) * 10);
    score += weight;
    reasons.push({ rule: 'excessive_links', weight, detail: `Contains ${urlCount} links (limit ${cfg.maxLinks})` });
  }

  let matchedPhrase = null;
  for (const phrase of SPAM_PHRASES) {
    if (lowerBlob.includes(phrase)) {
      matchedPhrase = phrase;
      break;
    }
  }
  if (matchedPhrase) {
    score += 55;
    reasons.push({ rule: 'spam_phrase_match', weight: 55, detail: `Matched known spam pattern "${matchedPhrase}"` });
  }

  const upperRatio = computeUppercaseRatio(textBlob);
  if (upperRatio > 0.72) {
    score += 20;
    reasons.push({ rule: 'excessive_uppercase', weight: 20, detail: `${Math.round(upperRatio * 100)}% uppercase ratio` });
  }

  // 6. Duplicate payload fingerprint check
  const payloadFingerprint = sha256Hex(`${form.id}:${JSON.stringify(normalizedData)}`).slice(0, 24);
  if (recentHashes && cfg.dedupWindowSec > 0) {
    const prevTs = recentHashes.get(payloadFingerprint);
    if (prevTs && nowMs - prevTs <= cfg.dedupWindowSec * 1000) {
      duplicateDetected = true;
      score += 45;
      reasons.push({ rule: 'duplicate_submission', weight: 45, detail: `Identical payload received within ${cfg.dedupWindowSec}s` });
    } else {
      recentHashes.set(payloadFingerprint, nowMs);
    }
  }

  const boundedScore = Math.min(100, score);
  let verdict = 'clean';
  if (rateLimited) {
    verdict = 'blocked';
  } else if (boundedScore >= cfg.blockThreshold) {
    verdict = honeypotTripped && cfg.silentHoneypot ? 'quarantined' : 'blocked';
  } else if (boundedScore >= cfg.quarantineThreshold) {
    verdict = 'quarantined';
  }

  return {
    score: boundedScore,
    verdict,
    honeypotTripped,
    rateLimited,
    duplicateDetected,
    payloadFingerprint,
    reasons
  };
}
