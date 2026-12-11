import { canonicalJson, generateId, sha256Hex } from './security.js';

export const JURISDICTIONS = Object.freeze({
  GDPR: {
    code: 'GDPR',
    name: 'EU / UK GDPR & ePrivacy',
    model: 'opt_in',
    honorGpc: true,
    requireEqualRejectButton: true,
    allowPreTicked: false,
    dsarSlaHours: 30 * 24, // 30 days
    dsarExtensionMaxHours: 60 * 24,
    withdrawalSlaHours: 72,
    countries: ['AT', 'BE', 'BG', 'HR', 'CY', 'CZ', 'DK', 'EE', 'FI', 'FR', 'DE', 'GR', 'HU', 'IE', 'IT', 'LV', 'LT', 'LU', 'MT', 'NL', 'PL', 'PT', 'RO', 'SK', 'SI', 'ES', 'SE', 'IS', 'LI', 'NO', 'GB', 'CH']
  },
  CCPA_CPRA: {
    code: 'CCPA_CPRA',
    name: 'California CCPA / CPRA',
    model: 'opt_out',
    honorGpc: true,
    requireEqualRejectButton: false,
    allowPreTicked: false,
    showDoNotSellLink: true,
    dsarSlaHours: 45 * 24, // 45 days
    dsarExtensionMaxHours: 45 * 24,
    withdrawalSlaHours: 15 * 24,
    countries: ['US']
  },
  VN_PDPD: {
    code: 'VN_PDPD',
    name: 'Vietnam Decree 13/2023/ND-CP (PDPD)',
    model: 'opt_in',
    honorGpc: true,
    requireEqualRejectButton: true,
    allowPreTicked: false, // Silence or non-response is strictly NOT consent under Art. 11 Decree 13
    requireExplicitAffirmativeAction: true,
    dsarSlaHours: 72, // Mandatory 72-hour fulfillment SLA under Decree 13
    dsarExtensionMaxHours: 0,
    withdrawalSlaHours: 72,
    countries: ['VN']
  },
  PDPA_SG: {
    code: 'PDPA_SG',
    name: 'Singapore PDPA',
    model: 'opt_in',
    honorGpc: true,
    requireEqualRejectButton: false,
    allowPreTicked: false,
    dsarSlaHours: 30 * 24,
    dsarExtensionMaxHours: 0,
    withdrawalSlaHours: 10 * 24,
    countries: ['SG']
  },
  GLOBAL_DEFAULT: {
    code: 'GLOBAL_DEFAULT',
    name: 'Global Privacy Baseline',
    model: 'opt_in',
    honorGpc: true,
    requireEqualRejectButton: true,
    allowPreTicked: false,
    dsarSlaHours: 30 * 24,
    dsarExtensionMaxHours: 0,
    withdrawalSlaHours: 72,
    countries: []
  }
});

export const DEFAULT_CATEGORIES = Object.freeze([
  {
    key: 'necessary',
    name: 'Strictly Necessary',
    description: 'Essential for authentication, security, CSRF protection, and core site functionality.',
    required: true,
    defaultEnabled: true,
    lawfulBasis: 'contract'
  },
  {
    key: 'functional',
    name: 'Functional & Preferences',
    description: 'Remembers language, timezone, and workspace UI customization.',
    required: false,
    defaultEnabled: false,
    lawfulBasis: 'consent'
  },
  {
    key: 'analytics',
    name: 'Analytics & Telemetry',
    description: 'Aggregated product usage and performance telemetry.',
    required: false,
    defaultEnabled: false,
    lawfulBasis: 'consent'
  },
  {
    key: 'marketing',
    name: 'Marketing & Advertising',
    description: 'Conversion attribution, retargeting pixels, and ad measurement.',
    required: false,
    defaultEnabled: false,
    lawfulBasis: 'consent'
  },
  {
    key: 'ai_training',
    name: 'AI Model Improvement',
    description: 'Optional opt-in for anonymized telemetry to improve AI assistants.',
    required: false,
    defaultEnabled: false,
    lawfulBasis: 'consent'
  }
]);

export function resolveJurisdiction({ country = '', region = '', fallback = 'GDPR' } = {}) {
  const cc = String(country || '').trim().toUpperCase();
  const rg = String(region || '').trim().toUpperCase();
  if (cc === 'VN') return JURISDICTIONS.VN_PDPD;
  if (cc === 'SG') return JURISDICTIONS.PDPA_SG;
  if (cc === 'US') {
    if (!rg || ['CA', 'VA', 'CO', 'CT', 'UT', 'TX', 'OR', 'MT'].includes(rg)) {
      return JURISDICTIONS.CCPA_CPRA;
    }
    return JURISDICTIONS.CCPA_CPRA;
  }
  if (JURISDICTIONS.GDPR.countries.includes(cc)) {
    return JURISDICTIONS.GDPR;
  }
  return JURISDICTIONS[fallback] || JURISDICTIONS.GLOBAL_DEFAULT;
}

export function getActivePolicy(site) {
  const policies = Array.isArray(site?.policies) ? site.policies : [];
  if (!policies.length) return null;
  const published = policies.filter((p) => p.status === 'published');
  if (published.length) {
    return published.sort((a, b) => Number(b.version) - Number(a.version))[0];
  }
  return policies[policies.length - 1];
}

export function computePolicyHash(policy) {
  return sha256Hex(
    canonicalJson({
      version: policy.version,
      title: policy.title,
      summary: policy.summary,
      privacyPolicyUrl: policy.privacyPolicyUrl,
      categories: (policy.categories || []).map((c) => ({
        key: c.key,
        required: Boolean(c.required),
        lawfulBasis: c.lawfulBasis || 'consent'
      })),
      vendors: (policy.vendors || []).map((v) => ({
        id: v.id,
        name: v.name,
        category: v.category,
        scriptPattern: v.scriptPattern
      }))
    })
  );
}

export function normalizeCategoryDecisions(site, rawCategories = {}, { jurisdictionCode = 'GDPR', gpcActive = false } = {}) {
  const policy = getActivePolicy(site);
  const defs = policy?.categories || DEFAULT_CATEGORIES;
  const rule = JURISDICTIONS[jurisdictionCode] || JURISDICTIONS.GLOBAL_DEFAULT;
  const out = {};

  for (const cat of defs) {
    if (cat.required || cat.key === 'necessary') {
      out[cat.key] = true;
      continue;
    }
    // Under GPC signal, automatically deny marketing/advertising & AI training (Do Not Sell/Share)
    if (gpcActive && rule.honorGpc && (cat.key === 'marketing' || cat.key === 'ai_training')) {
      out[cat.key] = false;
      continue;
    }
    if (Object.prototype.hasOwnProperty.call(rawCategories, cat.key)) {
      out[cat.key] = Boolean(rawCategories[cat.key]);
    } else {
      // Never pre-tick optional boxes under GDPR / VN_PDPD
      out[cat.key] = rule.model === 'opt_out' && !gpcActive ? true : false;
    }
  }
  return out;
}

export function toGoogleConsentModeV2(categories = {}) {
  const marketing = Boolean(categories.marketing);
  const analytics = Boolean(categories.analytics);
  const functional = Boolean(categories.functional);
  return {
    ad_storage: marketing ? 'granted' : 'denied',
    ad_user_data: marketing ? 'granted' : 'denied',
    ad_personalization: marketing ? 'granted' : 'denied',
    analytics_storage: analytics ? 'granted' : 'denied',
    functionality_storage: functional ? 'granted' : 'denied',
    personalization_storage: functional ? 'granted' : 'denied',
    security_storage: 'granted'
  };
}

export function publishNewPolicyVersion(site, input = {}) {
  if (!Array.isArray(site.policies)) site.policies = [];
  const current = getActivePolicy(site);
  const nextVersion = current ? Number(current.version) + 1 : 1;
  const categories = Array.isArray(input.categories) && input.categories.length
    ? input.categories.map((c) => ({
        key: String(c.key).trim(),
        name: String(c.name || c.key).trim(),
        description: String(c.description || '').trim(),
        required: Boolean(c.required || c.key === 'necessary'),
        defaultEnabled: Boolean(c.required || c.key === 'necessary'),
        lawfulBasis: String(c.lawfulBasis || (c.required ? 'contract' : 'consent'))
      }))
    : (current?.categories || DEFAULT_CATEGORIES);

  const vendors = Array.isArray(input.vendors) ? input.vendors : (current?.vendors || []);

  const policy = {
    id: generateId('pol'),
    version: nextVersion,
    status: 'published',
    title: String(input.title || current?.title || `${site.name} Privacy & Cookie Notice`),
    summary: String(input.summary || current?.summary || 'Manage your privacy preferences and cookie categories.'),
    privacyPolicyUrl: String(input.privacyPolicyUrl || current?.privacyPolicyUrl || `https://${site.domain}/privacy`),
    requireReconsent: Boolean(input.requireReconsent),
    changeNotes: String(input.changeNotes || `Published policy v${nextVersion}`),
    categories,
    vendors,
    publishedAt: new Date().toISOString()
  };
  policy.policyTextHash = computePolicyHash(policy);
  site.policies.push(policy);
  site.updatedAt = policy.publishedAt;
  return policy;
}

export function evaluateBannerDecision(site, latestReceipt = null, { country = '', region = '', gpcHeader = false } = {}) {
  const policy = getActivePolicy(site);
  const jurisdiction = resolveJurisdiction({
    country,
    region,
    fallback: site.defaultJurisdiction || 'GDPR'
  });

  if (!policy) {
    return {
      shouldPrompt: true,
      reason: 'NO_ACTIVE_POLICY',
      jurisdiction,
      gpcDetected: Boolean(gpcHeader),
      effectiveCategories: { necessary: true },
      googleConsentModeV2: toGoogleConsentModeV2({ necessary: true })
    };
  }

  let shouldPrompt = false;
  let reason = 'VALID_CONSENT_ON_FILE';

  if (!latestReceipt) {
    shouldPrompt = true;
    reason = 'NO_CONSENT_RECORDED';
  } else {
    // Check if any policy version published AFTER the receipt required re-consent
    const newerReconsent = (site.policies || []).some(
      (p) => p.status === 'published' && Number(p.version) > Number(latestReceipt.policyVersion) && p.requireReconsent
    );
    if (newerReconsent) {
      shouldPrompt = true;
      reason = 'POLICY_RECONSENT_REQUIRED';
    }
    if (latestReceipt.expiresAt && Date.now() > Date.parse(latestReceipt.expiresAt)) {
      shouldPrompt = true;
      reason = 'CONSENT_EXPIRED';
    }
  }

  const effectiveCategories = latestReceipt
    ? normalizeCategoryDecisions(site, latestReceipt.categories, {
        jurisdictionCode: jurisdiction.code,
        gpcActive: Boolean(gpcHeader)
      })
    : normalizeCategoryDecisions(site, {}, {
        jurisdictionCode: jurisdiction.code,
        gpcActive: Boolean(gpcHeader)
      });

  // If GPC signal overrides a previously granted marketing/ai_training preference, flag it
  const gpcOverrideApplied = Boolean(
    gpcHeader &&
    jurisdiction.honorGpc &&
    latestReceipt &&
    (latestReceipt.categories?.marketing || latestReceipt.categories?.ai_training)
  );

  return {
    shouldPrompt,
    reason,
    jurisdiction,
    gpcDetected: Boolean(gpcHeader),
    gpcOverrideApplied,
    activePolicyVersion: policy.version,
    activePolicyHash: policy.policyTextHash,
    effectiveCategories,
    googleConsentModeV2: toGoogleConsentModeV2(effectiveCategories),
    allowedVendors: (policy.vendors || [])
      .filter((v) => Boolean(effectiveCategories[v.category]))
      .map((v) => v.id),
    blockedVendors: (policy.vendors || [])
      .filter((v) => !effectiveCategories[v.category])
      .map((v) => v.id)
  };
}
