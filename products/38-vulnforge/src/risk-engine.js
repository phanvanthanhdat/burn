'use strict';

const { sha256Hex } = require('./security');

const DEFAULT_SLA_POLICY = {
  criticalDays: 7,
  kevCriticalDays: 3,
  highDays: 30,
  mediumDays: 90,
  lowDays: 180,
  infoDays: 365,
  maxWaiverDays: {
    critical: 30,
    high: 90,
    medium: 180,
    low: 365,
    info: 365
  },
  staleRetestDays: 5
};

const CVSS_WEIGHTS = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  PR_U: { N: 0.85, L: 0.62, H: 0.27 },
  PR_C: { N: 0.85, L: 0.68, H: 0.5 },
  UI: { N: 0.85, R: 0.62 },
  CIA: { N: 0.0, L: 0.22, H: 0.56 }
};

const EXPOSURE_BONUS = {
  internet_facing: 12,
  internal_prod: 5,
  staging: -6,
  dev: -12
};

const TIER_BONUS = {
  tier_0_crown_jewel: 10,
  tier_1_critical: 6,
  tier_2_standard: 0,
  tier_3_low: -6
};

const SEVERITY_ORDER = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1
};

function cvssRoundup(input) {
  const intInput = Math.round(input * 100000);
  if (intInput % 10000 === 0) {
    return intInput / 100000;
  }
  return (Math.floor(intInput / 10000) + 1) / 10;
}

function severityFromCvssScore(score) {
  const n = Number(score);
  if (!Number.isFinite(n) || n <= 0) return 'info';
  if (n >= 9.0) return 'critical';
  if (n >= 7.0) return 'high';
  if (n >= 4.0) return 'medium';
  return 'low';
}

function calculateCvss31(vectorString) {
  if (!vectorString || typeof vectorString !== 'string') {
    return { valid: false, error: 'Missing CVSS v3.1 vector string' };
  }
  const trimmed = vectorString.trim();
  if (!trimmed.startsWith('CVSS:3.1/') && !trimmed.startsWith('CVSS:3.0/')) {
    return { valid: false, error: 'Vector must start with CVSS:3.1/ or CVSS:3.0/' };
  }
  const parts = trimmed.split('/').slice(1);
  const metrics = {};
  for (const part of parts) {
    const [k, v] = part.split(':');
    if (!k || !v) {
      return { valid: false, error: `Malformed CVSS metric segment: ${part}` };
    }
    metrics[k] = v;
  }
  const required = ['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A'];
  for (const key of required) {
    if (!metrics[key]) {
      return { valid: false, error: `Missing required CVSS metric: ${key}` };
    }
  }
  if (metrics.S !== 'U' && metrics.S !== 'C') {
    return { valid: false, error: `Invalid Scope metric S:${metrics.S}` };
  }
  const av = CVSS_WEIGHTS.AV[metrics.AV];
  const ac = CVSS_WEIGHTS.AC[metrics.AC];
  const pr = (metrics.S === 'C' ? CVSS_WEIGHTS.PR_C : CVSS_WEIGHTS.PR_U)[metrics.PR];
  const ui = CVSS_WEIGHTS.UI[metrics.UI];
  const c = CVSS_WEIGHTS.CIA[metrics.C];
  const i = CVSS_WEIGHTS.CIA[metrics.I];
  const a = CVSS_WEIGHTS.CIA[metrics.A];

  if ([av, ac, pr, ui, c, i, a].some((v) => v === undefined)) {
    return { valid: false, error: 'One or more CVSS metric values are invalid' };
  }

  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  let impact;
  if (metrics.S === 'U') {
    impact = 6.42 * iss;
  } else {
    impact = 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  }
  const exploitability = 8.22 * av * ac * pr * ui;
  let baseScore = 0;
  if (impact > 0) {
    baseScore = metrics.S === 'U'
      ? cvssRoundup(Math.min(impact + exploitability, 10))
      : cvssRoundup(Math.min(1.08 * (impact + exploitability), 10));
  }
  return {
    valid: true,
    vector: trimmed,
    metrics,
    baseScore: Number(baseScore.toFixed(1)),
    severity: severityFromCvssScore(baseScore),
    impactSubScore: Number(Math.max(0, impact).toFixed(2)),
    exploitabilitySubScore: Number(exploitability.toFixed(2))
  };
}

function defaultCvssForSeverity(severity) {
  const s = String(severity || 'medium').toLowerCase();
  if (s === 'critical') return 9.5;
  if (s === 'high') return 7.8;
  if (s === 'medium') return 5.3;
  if (s === 'low') return 2.6;
  return 0.0;
}

function evaluateRiskPriority(finding, asset = null) {
  let cvssScore = Number(finding.cvssScore);
  let cvssDerived = null;
  if (finding.cvssVector) {
    const parsed = calculateCvss31(finding.cvssVector);
    if (parsed.valid) {
      cvssScore = parsed.baseScore;
      cvssDerived = parsed;
    }
  }
  if (!Number.isFinite(cvssScore) || cvssScore < 0) {
    cvssScore = defaultCvssForSeverity(finding.severity);
  }
  cvssScore = Math.max(0, Math.min(10, Number(cvssScore.toFixed(1))));

  const epssScore = Number.isFinite(Number(finding.epssScore))
    ? Math.max(0, Math.min(1, Number(finding.epssScore)))
    : 0.05;
  const isKev = Boolean(finding.isKev);

  const exposure = (asset && asset.exposure) || finding.exposure || 'internal_prod';
  const tier = (asset && asset.tier) || 'tier_2_standard';

  const factors = [];
  let composite = cvssScore * 6.5; // up to 65
  factors.push(`CVSS(${cvssScore.toFixed(1)})`);

  const epssContribution = Math.round(epssScore * 20); // up to 20
  composite += epssContribution;
  if (epssScore >= 0.5) factors.push(`HIGH_EPSS(${Math.round(epssScore * 100)}%)`);

  if (isKev) {
    composite += 22;
    factors.push('CISA_KEV_ACTIVE_EXPLOIT');
  }

  const expBonus = EXPOSURE_BONUS[exposure] ?? 0;
  composite += expBonus;
  if (expBonus > 0) factors.push(`EXPOSURE_${exposure.toUpperCase()}`);

  const tierBonus = TIER_BONUS[tier] ?? 0;
  composite += tierBonus;
  if (tierBonus > 0) factors.push(`ASSET_${tier.toUpperCase()}`);

  const compositeRiskScore = Math.max(1, Math.min(100, Math.round(composite)));

  let baseSeverity = finding.severity ? String(finding.severity).toLowerCase() : severityFromCvssScore(cvssScore);
  if (!SEVERITY_ORDER[baseSeverity]) {
    baseSeverity = severityFromCvssScore(cvssScore);
  }
  // CISA KEV on internet-facing or crown-jewel assets escalates at least to critical
  let effectiveSeverity = baseSeverity;
  if (isKev && (exposure === 'internet_facing' || tier === 'tier_0_crown_jewel' || cvssScore >= 7.0)) {
    effectiveSeverity = 'critical';
  } else if (epssScore >= 0.75 && exposure === 'internet_facing' && baseSeverity === 'medium') {
    effectiveSeverity = 'high';
    factors.push('ESCALATED_BY_EPSS_AND_EXPOSURE');
  }

  let priorityBucket = 'P3_BACKLOG';
  if (isKev || compositeRiskScore >= 85 || effectiveSeverity === 'critical') {
    priorityBucket = 'P0_IMMEDIATE';
  } else if (compositeRiskScore >= 65 || effectiveSeverity === 'high') {
    priorityBucket = 'P1_URGENT';
  } else if (compositeRiskScore >= 40 || effectiveSeverity === 'medium') {
    priorityBucket = 'P2_SCHEDULED';
  }

  return {
    cvssScore,
    cvssDerived,
    epssScore: Number(epssScore.toFixed(4)),
    isKev,
    severity: baseSeverity,
    effectiveSeverity,
    compositeRiskScore,
    priorityBucket,
    factors
  };
}

function resolveSlaDays(finding, slaPolicy = DEFAULT_SLA_POLICY) {
  const policy = { ...DEFAULT_SLA_POLICY, ...(slaPolicy || {}) };
  const sev = String(finding.effectiveSeverity || finding.severity || 'medium').toLowerCase();
  if (finding.isKev && sev === 'critical') {
    return Number(policy.kevCriticalDays) || 3;
  }
  if (sev === 'critical') return Number(policy.criticalDays) || 7;
  if (sev === 'high') return Number(policy.highDays) || 30;
  if (sev === 'medium') return Number(policy.mediumDays) || 90;
  if (sev === 'low') return Number(policy.lowDays) || 180;
  return Number(policy.infoDays) || 365;
}

function computeSlaStatus(finding, slaPolicy = DEFAULT_SLA_POLICY, nowIso = new Date().toISOString()) {
  const nowMs = Date.parse(nowIso);
  const discoveredMs = Date.parse(finding.discoveredAt || finding.createdAt || nowIso);
  const slaDays = resolveSlaDays(finding, slaPolicy);
  const dueMs = finding.slaDueAt ? Date.parse(finding.slaDueAt) : discoveredMs + slaDays * 86400000;
  const dueAt = new Date(dueMs).toISOString();

  const closedStatuses = new Set(['verified_fixed', 'false_positive', 'duplicate']);
  if (closedStatuses.has(finding.status)) {
    const resolvedMs = Date.parse(finding.verifiedAt || finding.closedAt || finding.updatedAt || nowIso);
    const mttrHours = Number(Math.max(0, (resolvedMs - discoveredMs) / 3600000).toFixed(2));
    const met = resolvedMs <= dueMs;
    return {
      slaDays,
      dueAt,
      elapsedDays: Number(Math.max(0, (resolvedMs - discoveredMs) / 86400000).toFixed(2)),
      remainingHours: Number(((dueMs - resolvedMs) / 3600000).toFixed(2)),
      mttrHours,
      slaMet: met,
      slaState: met ? 'MET' : 'MET_LATE'
    };
  }

  if (finding.status === 'risk_accepted') {
    const waiverExpMs = finding.waiverExpiresAt ? Date.parse(finding.waiverExpiresAt) : null;
    const expired = waiverExpMs !== null && nowMs > waiverExpMs;
    return {
      slaDays,
      dueAt,
      elapsedDays: Number(Math.max(0, (nowMs - discoveredMs) / 86400000).toFixed(2)),
      remainingHours: Number(((dueMs - nowMs) / 3600000).toFixed(2)),
      mttrHours: null,
      slaMet: null,
      slaState: expired ? 'WAIVER_EXPIRED' : 'PAUSED_WAIVED'
    };
  }

  const remainingMs = dueMs - nowMs;
  const remainingHours = Number((remainingMs / 3600000).toFixed(2));
  const totalWindowMs = Math.max(3600000, dueMs - discoveredMs);
  const elapsedDays = Number(Math.max(0, (nowMs - discoveredMs) / 86400000).toFixed(2));

  let slaState = 'ON_TRACK';
  if (remainingMs < 0) {
    slaState = 'BREACHED';
  } else if (remainingHours <= 48 || remainingMs / totalWindowMs <= 0.25) {
    slaState = 'AT_RISK';
  }

  return {
    slaDays,
    dueAt,
    elapsedDays,
    remainingHours,
    mttrHours: null,
    slaMet: null,
    slaState
  };
}

function computeFindingFingerprint(input = {}) {
  const canonical = [
    String(input.assetId || '').trim().toLowerCase(),
    String(input.ruleId || input.cveId || input.cweId || '').trim().toLowerCase(),
    String(input.filePath || input.endpoint || '').trim().toLowerCase(),
    String(input.startLine || '').trim(),
    String(input.title || '').trim().toLowerCase().replace(/\s+/g, ' ').slice(0, 120)
  ].join('|');
  return sha256Hex(canonical).slice(0, 24);
}

module.exports = {
  DEFAULT_SLA_POLICY,
  SEVERITY_ORDER,
  cvssRoundup,
  severityFromCvssScore,
  calculateCvss31,
  defaultCvssForSeverity,
  evaluateRiskPriority,
  resolveSlaDays,
  computeSlaStatus,
  computeFindingFingerprint
};
