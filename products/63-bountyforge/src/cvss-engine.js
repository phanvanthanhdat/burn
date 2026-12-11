'use strict';

const net = require('node:net');

// Exact FIRST.org CVSS v3.1 specification weights
const V31_WEIGHTS = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.20 },
  AC: { L: 0.77, H: 0.44 },
  PR_U: { N: 0.85, L: 0.62, H: 0.27 },
  PR_C: { N: 0.85, L: 0.68, H: 0.50 },
  UI: { N: 0.85, R: 0.62 },
  C: { H: 0.56, L: 0.22, N: 0.00 },
  I: { H: 0.56, L: 0.22, N: 0.00 },
  A: { H: 0.56, L: 0.22, N: 0.00 }
};

// FIRST.org CVSS v3.1 Appendix A integer-safe Roundup (avoids IEEE-754 float drift)
function cvssRoundUp(input) {
  const intInput = Math.round(input * 100000);
  if ((intInput % 10000) === 0) {
    return intInput / 100000;
  }
  return (Math.floor(intInput / 10000) + 1) / 10;
}

function scoreToSeverity(score) {
  const s = Number(score);
  if (s <= 0) return 'none';
  if (s < 4.0) return 'low';
  if (s < 7.0) return 'medium';
  if (s < 9.0) return 'high';
  return 'critical';
}

function calculateCvss31(vector) {
  const raw = String(vector || '').trim();
  if (!raw.startsWith('CVSS:3.1/') && !raw.startsWith('CVSS:3.0/')) {
    throw Object.assign(new Error('CVSS v3.1 vector must start with CVSS:3.1/'), {
      statusCode: 400,
      code: 'INVALID_CVSS_VECTOR'
    });
  }
  const parts = raw.split('/').slice(1);
  const metrics = {};
  for (const part of parts) {
    const [k, v] = part.split(':');
    if (k && v) metrics[k] = v;
  }
  const required = ['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A'];
  for (const key of required) {
    if (!metrics[key]) {
      throw Object.assign(new Error(`Missing CVSS v3.1 base metric: ${key}`), {
        statusCode: 400,
        code: 'INVALID_CVSS_VECTOR'
      });
    }
  }
  if (metrics.S !== 'U' && metrics.S !== 'C') {
    throw Object.assign(new Error(`Invalid CVSS v3.1 Scope value: ${metrics.S}`), {
      statusCode: 400,
      code: 'INVALID_CVSS_VECTOR'
    });
  }

  const av = V31_WEIGHTS.AV[metrics.AV];
  const ac = V31_WEIGHTS.AC[metrics.AC];
  const pr = (metrics.S === 'C' ? V31_WEIGHTS.PR_C : V31_WEIGHTS.PR_U)[metrics.PR];
  const ui = V31_WEIGHTS.UI[metrics.UI];
  const c = V31_WEIGHTS.C[metrics.C];
  const i = V31_WEIGHTS.I[metrics.I];
  const a = V31_WEIGHTS.A[metrics.A];

  if ([av, ac, pr, ui, c, i, a].some((x) => x === undefined)) {
    throw Object.assign(new Error('Invalid CVSS v3.1 metric value in vector'), {
      statusCode: 400,
      code: 'INVALID_CVSS_VECTOR'
    });
  }

  const iss = 1 - ((1 - c) * (1 - i) * (1 - a));
  const impact = metrics.S === 'U'
    ? 6.42 * iss
    : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  const exploitability = 8.22 * av * ac * pr * ui;

  let baseScore = 0;
  if (impact > 0) {
    baseScore = metrics.S === 'U'
      ? cvssRoundUp(Math.min(impact + exploitability, 10))
      : cvssRoundUp(Math.min(1.08 * (impact + exploitability), 10));
  }

  return {
    version: raw.startsWith('CVSS:3.0/') ? '3.0' : '3.1',
    vector: raw,
    metrics,
    impactSubScore: Number(Math.max(0, impact).toFixed(2)),
    exploitabilitySubScore: Number(exploitability.toFixed(2)),
    baseScore: Number(baseScore.toFixed(1)),
    severity: scoreToSeverity(baseScore)
  };
}

// Deterministic CVSS v4.0 Base Vector Scorer (EQ1-EQ6 MacroVector approximation aligned with FIRST.org v4.0 severity bands)
const V40_ALLOWED = {
  AV: { N: 0, A: 1, L: 2, P: 3 },
  AC: { L: 0, H: 1 },
  AT: { N: 0, P: 1 },
  PR: { N: 0, L: 1, H: 2 },
  UI: { N: 0, P: 1, A: 2 },
  VC: { H: 1.0, L: 0.45, N: 0.0 },
  VI: { H: 1.0, L: 0.45, N: 0.0 },
  VA: { H: 1.0, L: 0.45, N: 0.0 },
  SC: { H: 0.9, L: 0.4, N: 0.0 },
  SI: { H: 0.9, L: 0.4, N: 0.0 },
  SA: { H: 0.9, L: 0.4, N: 0.0 }
};

function calculateCvss40(vector) {
  const raw = String(vector || '').trim();
  if (!raw.startsWith('CVSS:4.0/')) {
    throw Object.assign(new Error('CVSS v4.0 vector must start with CVSS:4.0/'), {
      statusCode: 400,
      code: 'INVALID_CVSS_VECTOR'
    });
  }
  const parts = raw.split('/').slice(1);
  const metrics = {};
  for (const part of parts) {
    const [k, v] = part.split(':');
    if (k && v) metrics[k] = v;
  }
  const required = ['AV', 'AC', 'AT', 'PR', 'UI', 'VC', 'VI', 'VA', 'SC', 'SI', 'SA'];
  for (const key of required) {
    if (!metrics[key] || V40_ALLOWED[key][metrics[key]] === undefined) {
      throw Object.assign(new Error(`Missing or invalid CVSS v4.0 base metric: ${key}`), {
        statusCode: 400,
        code: 'INVALID_CVSS_VECTOR'
      });
    }
  }

  const vulnImpact = Math.max(V40_ALLOWED.VC[metrics.VC], V40_ALLOWED.VI[metrics.VI], V40_ALLOWED.VA[metrics.VA]);
  const subImpact = Math.max(V40_ALLOWED.SC[metrics.SC], V40_ALLOWED.SI[metrics.SI], V40_ALLOWED.SA[metrics.SA]);

  if (vulnImpact === 0 && subImpact === 0) {
    return {
      version: '4.0',
      vector: raw,
      metrics,
      macroVector: 'NONE',
      baseScore: 0.0,
      severity: 'none'
    };
  }

  // EQ1-EQ5 MacroVector computation
  const eq1 = metrics.AV === 'N' && metrics.PR === 'N' && metrics.UI === 'N' ? 0
    : (metrics.AV === 'P' ? 2 : 1);
  const eq2 = metrics.AC === 'L' && metrics.AT === 'N' ? 0 : 1;
  const eq3 = (metrics.VC === 'H' && metrics.VI === 'H') ? 0
    : (metrics.VC === 'H' || metrics.VI === 'H' || metrics.VA === 'H' ? 1 : 2);
  const eq4 = (metrics.SC === 'H' || metrics.SI === 'H' || metrics.SA === 'H') ? 1 : 2;
  const macroVector = `${eq1}${eq2}${eq3}${eq4}00`;

  const sumVuln = V40_ALLOWED.VC[metrics.VC] + V40_ALLOWED.VI[metrics.VI] + V40_ALLOWED.VA[metrics.VA];
  const sumSub = V40_ALLOWED.SC[metrics.SC] + V40_ALLOWED.SI[metrics.SI] + V40_ALLOWED.SA[metrics.SA];

  const exploitPenalty =
    (V40_ALLOWED.AV[metrics.AV] * 0.72) +
    (V40_ALLOWED.AC[metrics.AC] * 0.65) +
    (V40_ALLOWED.AT[metrics.AT] * 0.55) +
    (V40_ALLOWED.PR[metrics.PR] * 0.62) +
    (V40_ALLOWED.UI[metrics.UI] * 0.58);

  const impactRaw = Math.min(10.0, 4.4 + (sumVuln * 1.65) + (sumSub * 0.85));
  const rawScore = Math.max(0.1, Math.min(10.0, impactRaw - exploitPenalty));
  const baseScore = Number(Math.round(rawScore * 10) / 10);

  return {
    version: '4.0',
    vector: raw,
    metrics,
    macroVector,
    baseScore: Number(baseScore.toFixed(1)),
    severity: scoreToSeverity(baseScore)
  };
}

function calculateCvss(vector) {
  const raw = String(vector || '').trim();
  if (raw.startsWith('CVSS:4.0/')) return calculateCvss40(raw);
  if (raw.startsWith('CVSS:3.1/') || raw.startsWith('CVSS:3.0/')) return calculateCvss31(raw);
  throw Object.assign(new Error('Unsupported CVSS vector format; expected CVSS:3.1/... or CVSS:4.0/...'), {
    statusCode: 400,
    code: 'INVALID_CVSS_VECTOR'
  });
}

function ipv4ToInt(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return (((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3]) >>> 0;
}

function matchCidr(targetIp, cidrPattern) {
  if (net.isIP(targetIp) !== 4) return false;
  const [netIp, prefixStr] = String(cidrPattern || '').split('/');
  const prefix = Number(prefixStr);
  if (net.isIP(netIp) !== 4 || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false;
  const targetNum = ipv4ToInt(targetIp);
  const netNum = ipv4ToInt(netIp);
  if (targetNum === null || netNum === null) return false;
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return ((targetNum & mask) >>> 0) === ((netNum & mask) >>> 0);
}

function extractHost(target) {
  const raw = String(target || '').trim().toLowerCase();
  if (!raw) return '';
  if (raw.startsWith('http://') || raw.startsWith('https://')) {
    try {
      return new URL(raw).hostname.toLowerCase();
    } catch {
      return raw;
    }
  }
  return raw.split('/')[0].split(':')[0];
}

function assetMatchesTarget(asset, target) {
  const pattern = String(asset.identifier || '').trim().toLowerCase();
  const rawTarget = String(target || '').trim().toLowerCase();
  if (!pattern || !rawTarget) return false;
  const targetHost = extractHost(rawTarget);

  if (asset.assetType === 'cidr' || pattern.includes('/')) {
    if (pattern.includes('/') && net.isIP(pattern.split('/')[0]) === 4) {
      return matchCidr(targetHost, pattern);
    }
  }

  if (pattern.startsWith('*.')) {
    const suffix = pattern.slice(2);
    return targetHost === suffix || targetHost.endsWith(`.${suffix}`);
  }

  if (pattern.startsWith('https://') || pattern.startsWith('http://')) {
    return rawTarget.startsWith(pattern) || targetHost === extractHost(pattern);
  }

  return targetHost === pattern || rawTarget === pattern || rawTarget.startsWith(`${pattern}/`);
}

function evaluateScope(program, targetAsset) {
  const assets = Array.isArray(program && program.scopeAssets) ? program.scopeAssets : [];
  const outAssets = assets.filter((a) => !a.inScope);
  const inAssets = assets.filter((a) => a.inScope);

  // Explicit out-of-scope always takes precedence over wildcard in-scope
  for (const outAsset of outAssets) {
    if (assetMatchesTarget(outAsset, targetAsset)) {
      return {
        inScope: false,
        eligibleForBounty: false,
        safeHarborApplies: false,
        matchedAsset: outAsset,
        reason: `Explicitly excluded by out-of-scope rule "${outAsset.identifier}"`
      };
    }
  }

  for (const inAsset of inAssets) {
    if (assetMatchesTarget(inAsset, targetAsset)) {
      return {
        inScope: true,
        eligibleForBounty: Boolean(inAsset.bountyEligible !== false),
        safeHarborApplies: Boolean(program.safeHarbor && program.safeHarbor.enabled),
        matchedAsset: inAsset,
        reason: `Matched in-scope asset "${inAsset.identifier}" (${inAsset.criticality || 'tier1'})`
      };
    }
  }

  return {
    inScope: false,
    eligibleForBounty: false,
    safeHarborApplies: false,
    matchedAsset: null,
    reason: 'Target asset does not match any declared in-scope asset'
  };
}

function tokenize(text) {
  return new Set(
    String(text || '')
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, ' ')
      .split(' ')
      .filter((t) => t.length >= 3)
  );
}

function findPotentialDuplicates(reports, candidate, limit = 5) {
  const candTokens = tokenize(`${candidate.title || ''} ${candidate.targetAsset || ''} ${candidate.cweId || ''} ${candidate.endpoint || ''}`);
  if (candTokens.size === 0) return [];
  const results = [];
  for (const rep of reports || []) {
    if (candidate.id && rep.id === candidate.id) continue;
    if (candidate.programId && rep.programId !== candidate.programId) continue;
    const repTokens = tokenize(`${rep.title || ''} ${rep.targetAsset || ''} ${rep.cweId || ''} ${rep.endpoint || ''}`);
    if (repTokens.size === 0) continue;
    let intersection = 0;
    for (const tok of candTokens) {
      if (repTokens.has(tok)) intersection++;
    }
    const union = candTokens.size + repTokens.size - intersection;
    let score = union > 0 ? intersection / union : 0;
    if (candidate.cweId && rep.cweId && candidate.cweId.toUpperCase() === rep.cweId.toUpperCase()) {
      score = Math.min(1, score + 0.15);
    }
    if (score >= 0.35) {
      results.push({
        reportId: rep.id,
        title: rep.title,
        status: rep.status,
        severity: rep.severity,
        similarityScore: Number(score.toFixed(2))
      });
    }
  }
  results.sort((a, b) => b.similarityScore - a.similarityScore);
  return results.slice(0, limit);
}

module.exports = {
  cvssRoundUp,
  scoreToSeverity,
  calculateCvss31,
  calculateCvss40,
  calculateCvss,
  matchCidr,
  evaluateScope,
  findPotentialDuplicates
};
