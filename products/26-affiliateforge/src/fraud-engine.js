'use strict';

const { randomId, normalizeEmail, extractEmailDomain, sha256Hex } = require('./security');

const PUBLIC_FREEMAIL_DOMAINS = new Set([
  'gmail.com',
  'googlemail.com',
  'outlook.com',
  'hotmail.com',
  'live.com',
  'yahoo.com',
  'icloud.com',
  'me.com',
  'proton.me',
  'protonmail.com',
  'aol.com',
  'fastmail.com',
  'hey.com'
]);

const DISPOSABLE_DOMAINS = new Set([
  'mailinator.com',
  'guerrillamail.com',
  '10minutemail.com',
  'tempmail.com',
  'yopmail.com',
  'trashmail.com',
  'sharklasers.com',
  'throwaway.email',
  'dispostable.com',
  'getnada.com'
]);

/**
 * Evaluate anti-self-referral & affiliate abuse signals.
 * Returns { riskScore, decision: 'allow'|'review'|'quarantine', signals: [] }
 */
function evaluateFraudRisk({ state, program, partner, customerEmail, ip, fingerprint, click, nowIso }) {
  const settings = (program && program.fraudSettings) || {};
  const blockSelfReferral = settings.blockSelfReferral !== false;
  const blockSameCorporateDomain = settings.blockSameCorporateDomain !== false;
  const blockSameIp = settings.blockSameIp !== false;
  const blockDisposableEmail = settings.blockDisposableEmail !== false;
  const minClickToConvertSec = Number(settings.minClickToConvertSec ?? 2);
  const maxIpVelocityPerHour = Number(settings.maxIpVelocityPerHour ?? 15);
  const quarantineThreshold = Number(settings.quarantineThreshold ?? 60);
  const reviewThreshold = Number(settings.reviewThreshold ?? 30);

  const signals = [];
  let score = 0;

  const partnerNorm = normalizeEmail(partner && partner.email);
  const customerNorm = normalizeEmail(customerEmail);
  const partnerDomain = extractEmailDomain(partner && partner.email);
  const customerDomain = extractEmailDomain(customerEmail);

  // 1. Exact or alias-normalized email match (e.g. alice+promo@acme.com === alice@acme.com)
  if (blockSelfReferral && partnerNorm && customerNorm && partnerNorm === customerNorm) {
    score += 90;
    signals.push({
      code: 'SELF_REFERRAL_EMAIL',
      severity: 'critical',
      weight: 90,
      message: `Customer email matches partner email after alias normalization (${customerNorm})`
    });
  }

  // 2. Corporate domain collision (same company buying through own employee affiliate link)
  if (
    blockSameCorporateDomain &&
    partnerDomain &&
    customerDomain &&
    partnerDomain === customerDomain &&
    !PUBLIC_FREEMAIL_DOMAINS.has(customerDomain) &&
    partnerNorm !== customerNorm
  ) {
    score += 65;
    signals.push({
      code: 'SELF_REFERRAL_DOMAIN',
      severity: 'high',
      weight: 65,
      message: `Customer and partner share corporate email domain (@${customerDomain})`
    });
  }

  // 3. Disposable / throwaway email domain
  if (blockDisposableEmail && customerDomain && DISPOSABLE_DOMAINS.has(customerDomain)) {
    score += 45;
    signals.push({
      code: 'DISPOSABLE_EMAIL_DOMAIN',
      severity: 'medium',
      weight: 45,
      message: `Disposable email domain detected (@${customerDomain})`
    });
  }

  // 4. Same IP address hash between partner signup/known IPs and customer conversion/click
  const candidateIpHash = ip ? sha256Hex(String(ip).trim()) : (click && click.ipHash ? click.ipHash : null);
  const partnerIpHashes = new Set(
    [partner && partner.signupIpHash, ...(Array.isArray(partner && partner.knownIpHashes) ? partner.knownIpHashes : [])].filter(Boolean)
  );
  if (blockSameIp && candidateIpHash && partnerIpHashes.has(candidateIpHash)) {
    score += 70;
    signals.push({
      code: 'SAME_IP_CLUSTER',
      severity: 'high',
      weight: 70,
      message: 'Customer IP hash matches partner signup/portal IP hash'
    });
  }

  // 5. Same browser fingerprint between partner and customer
  const candidateFp = fingerprint || (click && click.fingerprint) || null;
  if (candidateFp && partner && partner.knownFingerprints && partner.knownFingerprints.includes(candidateFp)) {
    score += 75;
    signals.push({
      code: 'SAME_FINGERPRINT',
      severity: 'critical',
      weight: 75,
      message: 'Customer device fingerprint matches partner device fingerprint'
    });
  }

  // 6. Abnormally fast click-to-conversion timing (cookie stuffing / script injection)
  if (click && click.createdAt && minClickToConvertSec > 0) {
    const nowMs = new Date(nowIso || Date.now()).getTime();
    const clickMs = new Date(click.createdAt).getTime();
    const deltaSec = (nowMs - clickMs) / 1000;
    if (deltaSec >= 0 && deltaSec < minClickToConvertSec) {
      score += 35;
      signals.push({
        code: 'RAPID_CLICK_TO_CONVERT',
        severity: 'medium',
        weight: 35,
        message: `Conversion occurred ${deltaSec.toFixed(2)}s after click (< ${minClickToConvertSec}s threshold)`
      });
    }
  }

  // 7. Click velocity burst from same IP in last 60 minutes
  if (candidateIpHash && state && Array.isArray(state.clicks)) {
    const nowMs = new Date(nowIso || Date.now()).getTime();
    const oneHourAgo = nowMs - 3600 * 1000;
    let recentSameIp = 0;
    for (const c of state.clicks) {
      if (c.partnerId === partner.id && c.ipHash === candidateIpHash && new Date(c.createdAt).getTime() >= oneHourAgo) {
        recentSameIp += 1;
      }
    }
    if (recentSameIp > maxIpVelocityPerHour) {
      score += 40;
      signals.push({
        code: 'CLICK_VELOCITY_ANOMALY',
        severity: 'medium',
        weight: 40,
        message: `${recentSameIp} clicks from same IP hash in the past hour (limit ${maxIpVelocityPerHour})`
      });
    }
  }

  const riskScore = Math.min(100, score);
  let decision = 'allow';
  if (riskScore >= quarantineThreshold) {
    decision = 'quarantine';
  } else if (riskScore >= reviewThreshold) {
    decision = 'review';
  }

  return {
    riskScore,
    decision,
    signals
  };
}

function createFraudAlert(state, { programId, partnerId, referralId, conversionId, commissionId, riskScore, decision, signals, amountCents, currency }) {
  const alert = {
    id: randomId('frd'),
    programId,
    partnerId,
    referralId: referralId || null,
    conversionId: conversionId || null,
    commissionId: commissionId || null,
    riskScore,
    decision,
    status: 'open', // open | approved_override | confirmed_fraud
    signals,
    protectedCommissionCents: Number(amountCents || 0),
    currency: currency || 'USD',
    resolutionNote: null,
    resolvedBy: null,
    resolvedAt: null,
    createdAt: new Date().toISOString()
  };
  state.fraudAlerts.push(alert);
  return alert;
}

module.exports = {
  PUBLIC_FREEMAIL_DOMAINS,
  DISPOSABLE_DOMAINS,
  evaluateFraudRisk,
  createFraudAlert
};
