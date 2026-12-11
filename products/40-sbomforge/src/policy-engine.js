'use strict';

const LICENSE_CATALOG = {
  // Permissive
  'MIT': 'permissive',
  'Apache-2.0': 'permissive',
  'BSD-2-Clause': 'permissive',
  'BSD-3-Clause': 'permissive',
  'ISC': 'permissive',
  '0BSD': 'permissive',
  'Unlicense': 'permissive',
  'CC0-1.0': 'permissive',
  'Zlib': 'permissive',
  'Python-2.0': 'permissive',
  'BSL-1.0': 'permissive',
  'BlueOak-1.0.0': 'permissive',
  'WTFPL': 'permissive',
  'Artistic-2.0': 'permissive',
  'PSF-2.0': 'permissive',
  'CC-BY-4.0': 'permissive',

  // Weak Copyleft
  'LGPL-2.1-only': 'weak_copyleft',
  'LGPL-2.1-or-later': 'weak_copyleft',
  'LGPL-3.0-only': 'weak_copyleft',
  'LGPL-3.0-or-later': 'weak_copyleft',
  'MPL-2.0': 'weak_copyleft',
  'EPL-1.0': 'weak_copyleft',
  'EPL-2.0': 'weak_copyleft',
  'CDDL-1.0': 'weak_copyleft',
  'CDDL-1.1': 'weak_copyleft',

  // Strong Copyleft
  'GPL-2.0-only': 'strong_copyleft',
  'GPL-2.0-or-later': 'strong_copyleft',
  'GPL-3.0-only': 'strong_copyleft',
  'GPL-3.0-or-later': 'strong_copyleft',
  'AGPL-3.0-only': 'network_copyleft',
  'AGPL-3.0-or-later': 'network_copyleft',
  'SSPL-1.0': 'network_copyleft',
  'EUPL-1.2': 'strong_copyleft',

  // Proprietary / Source-Available
  'BUSL-1.1': 'source_available',
  'Commercial': 'proprietary',
  'Proprietary': 'proprietary'
};

const VALID_VEX_STATUSES = new Set([
  'under_investigation',
  'affected',
  'not_affected',
  'fixed'
]);

const VALID_VEX_JUSTIFICATIONS = new Set([
  'component_not_present',
  'vulnerable_code_not_present',
  'vulnerable_code_not_in_execute_path',
  'vulnerable_code_cannot_be_controlled_by_adversary',
  'inline_mitigations_already_exist'
]);

const DEFAULT_LICENSE_POLICY = {
  blockUnknownLicenses: true,
  requireAttributionNotice: true,
  rulesByDistribution: {
    saas_hosted: {
      permissive: 'ALLOW',
      weak_copyleft: 'ALLOW_WITH_NOTICE',
      strong_copyleft: 'WARN',
      network_copyleft: 'DENY',
      source_available: 'WARN',
      proprietary: 'DENY',
      unknown: 'DENY'
    },
    on_prem_binary: {
      permissive: 'ALLOW',
      weak_copyleft: 'ALLOW_WITH_NOTICE',
      strong_copyleft: 'DENY',
      network_copyleft: 'DENY',
      source_available: 'DENY',
      proprietary: 'DENY',
      unknown: 'DENY'
    },
    sdk_library: {
      permissive: 'ALLOW',
      weak_copyleft: 'WARN',
      strong_copyleft: 'DENY',
      network_copyleft: 'DENY',
      source_available: 'DENY',
      proprietary: 'DENY',
      unknown: 'DENY'
    },
    embedded_device: {
      permissive: 'ALLOW',
      weak_copyleft: 'ALLOW_WITH_NOTICE',
      strong_copyleft: 'DENY',
      network_copyleft: 'DENY',
      source_available: 'DENY',
      proprietary: 'DENY',
      unknown: 'DENY'
    }
  },
  explicitDenyLicenses: [],
  explicitAllowLicenses: []
};

const ACTION_SEVERITY = {
  ALLOW: 0,
  ALLOW_WITH_NOTICE: 1,
  WARN: 2,
  DENY: 3
};

function classifySingleLicense(licenseId, exceptionId = null) {
  const clean = String(licenseId || '').trim();
  if (!clean || clean.toUpperCase() === 'NOASSERTION' || clean.toUpperCase() === 'NONE') {
    return { id: clean || 'NOASSERTION', category: 'unknown' };
  }
  const exactKey = Object.keys(LICENSE_CATALOG).find((k) => k.toLowerCase() === clean.toLowerCase());
  let category = exactKey ? LICENSE_CATALOG[exactKey] : 'unknown';
  const normalizedId = exactKey || clean;

  // Handle standard SPDX linking/classpath exceptions that downgrade strong copyleft to weak copyleft
  if (exceptionId && category === 'strong_copyleft') {
    const exLower = String(exceptionId).toLowerCase();
    if (exLower.includes('classpath') || exLower.includes('gcc') || exLower.includes('autoconf') || exLower.includes('font') || exLower.includes('linking')) {
      category = 'weak_copyleft';
    }
  }
  return { id: exceptionId ? `${normalizedId} WITH ${exceptionId}` : normalizedId, baseId: normalizedId, category };
}

function tokenizeSpdx(expr) {
  const tokens = [];
  const src = String(expr || '').trim();
  let i = 0;
  while (i < src.length) {
    if (/\s/.test(src[i])) {
      i += 1;
      continue;
    }
    if (src[i] === '(' || src[i] === ')') {
      tokens.push({ type: src[i], value: src[i] });
      i += 1;
      continue;
    }
    let j = i;
    while (j < src.length && !/[\s()]/.test(src[j])) j += 1;
    const word = src.slice(i, j);
    const upper = word.toUpperCase();
    if (upper === 'AND' || upper === 'OR' || upper === 'WITH') {
      tokens.push({ type: upper, value: upper });
    } else {
      tokens.push({ type: 'ID', value: word });
    }
    i = j;
  }
  return tokens;
}

function parseSpdxExpression(expr) {
  const tokens = tokenizeSpdx(expr);
  if (tokens.length === 0) {
    return { type: 'LICENSE', id: 'NOASSERTION', exception: null };
  }
  let pos = 0;

  function parseOr() {
    let left = parseAnd();
    while (pos < tokens.length && tokens[pos].type === 'OR') {
      pos += 1;
      const right = parseAnd();
      left = { type: 'OR', left, right };
    }
    return left;
  }

  function parseAnd() {
    let left = parseAtom();
    while (pos < tokens.length && tokens[pos].type === 'AND') {
      pos += 1;
      const right = parseAtom();
      left = { type: 'AND', left, right };
    }
    return left;
  }

  function parseAtom() {
    if (pos >= tokens.length) {
      return { type: 'LICENSE', id: 'NOASSERTION', exception: null };
    }
    if (tokens[pos].type === '(') {
      pos += 1;
      const inner = parseOr();
      if (pos < tokens.length && tokens[pos].type === ')') pos += 1;
      return inner;
    }
    if (tokens[pos].type === 'ID') {
      const id = tokens[pos].value;
      pos += 1;
      let exception = null;
      if (pos + 1 < tokens.length && tokens[pos].type === 'WITH' && tokens[pos + 1].type === 'ID') {
        exception = tokens[pos + 1].value;
        pos += 2;
      }
      return { type: 'LICENSE', id, exception };
    }
    // Unexpected token fallback
    const val = tokens[pos].value;
    pos += 1;
    return { type: 'LICENSE', id: val, exception: null };
  }

  return parseOr();
}

function evaluateSingleLicenseAction(licenseId, exceptionId, distributionModel, policy) {
  const effectivePolicy = policy || DEFAULT_LICENSE_POLICY;
  const info = classifySingleLicense(licenseId, exceptionId);
  const explicitAllow = new Set((effectivePolicy.explicitAllowLicenses || []).map((s) => String(s).toLowerCase()));
  const explicitDeny = new Set((effectivePolicy.explicitDenyLicenses || []).map((s) => String(s).toLowerCase()));

  if (explicitDeny.has(info.id.toLowerCase()) || (info.baseId && explicitDeny.has(info.baseId.toLowerCase()))) {
    return { action: 'DENY', category: info.category, selectedLicense: info.id, reason: `Explicitly denied license: ${info.id}` };
  }
  if (explicitAllow.has(info.id.toLowerCase()) || (info.baseId && explicitAllow.has(info.baseId.toLowerCase()))) {
    return { action: 'ALLOW', category: info.category, selectedLicense: info.id, reason: `Explicitly allowed license: ${info.id}` };
  }

  const distRules = (effectivePolicy.rulesByDistribution && effectivePolicy.rulesByDistribution[distributionModel])
    || DEFAULT_LICENSE_POLICY.rulesByDistribution.saas_hosted;

  let action = distRules[info.category] || 'DENY';
  if (info.category === 'unknown' && effectivePolicy.blockUnknownLicenses === false && action === 'DENY') {
    action = 'WARN';
  }
  return {
    action,
    category: info.category,
    selectedLicense: info.id,
    reason: action === 'ALLOW'
      ? `Permissive license (${info.id})`
      : `${info.category} license (${info.id}) under ${distributionModel} policy -> ${action}`
  };
}

function evaluateAst(node, distributionModel, policy) {
  if (node.type === 'LICENSE') {
    return evaluateSingleLicenseAction(node.id, node.exception, distributionModel, policy);
  }
  if (node.type === 'OR') {
    const left = evaluateAst(node.left, distributionModel, policy);
    const right = evaluateAst(node.right, distributionModel, policy);
    // For dual-licensed OR expressions, pick the least restrictive branch
    return ACTION_SEVERITY[left.action] <= ACTION_SEVERITY[right.action] ? left : right;
  }
  if (node.type === 'AND') {
    const left = evaluateAst(node.left, distributionModel, policy);
    const right = evaluateAst(node.right, distributionModel, policy);
    // For conjunctive AND expressions, must satisfy both -> strictest action wins
    const worst = ACTION_SEVERITY[left.action] >= ACTION_SEVERITY[right.action] ? left : right;
    return {
      action: worst.action,
      category: worst.category,
      selectedLicense: `${left.selectedLicense} AND ${right.selectedLicense}`,
      reason: worst.reason
    };
  }
  return { action: 'DENY', category: 'unknown', selectedLicense: 'NOASSERTION', reason: 'Unparseable license expression' };
}

function findActiveWaiver(waivers, productId, component, evaluatedLicense, nowMs = Date.now()) {
  for (const w of (waivers || [])) {
    if (w.status !== 'APPROVED') continue;
    if (w.productId && w.productId !== '*' && w.productId !== productId) continue;
    const compMatch = (w.purl && w.purl === component.purl)
      || (w.componentName && w.componentName.toLowerCase() === String(component.name || '').toLowerCase());
    if (!compMatch) continue;
    if (w.licenseId && w.licenseId !== '*') {
      const target = String(w.licenseId).toLowerCase();
      const exprLower = String(component.licenseExpression || '').toLowerCase();
      const selLower = String(evaluatedLicense || '').toLowerCase();
      if (!exprLower.includes(target) && !selLower.includes(target)) continue;
    }
    const expiresAtMs = w.expiresAt ? Date.parse(w.expiresAt) : Infinity;
    if (Number.isFinite(expiresAtMs) && expiresAtMs <= nowMs) {
      return { waiver: w, expired: true };
    }
    return { waiver: w, expired: false };
  }
  return null;
}

function evaluateSbomLicenses(sbom, product, policy, waivers = [], nowMs = Date.now()) {
  const distributionModel = (product && product.distributionModel) || 'saas_hosted';
  const findings = [];
  const expiredWaiversReferenced = [];
  const licenseCounts = {};
  let allowedCount = 0;
  let noticeRequiredCount = 0;
  let warnCount = 0;
  let deniedCount = 0;
  let waivedCount = 0;

  for (const comp of (sbom.components || [])) {
    const expr = comp.licenseExpression || 'NOASSERTION';
    const ast = parseSpdxExpression(expr);
    const evalRes = evaluateAst(ast, distributionModel, policy);
    licenseCounts[evalRes.selectedLicense] = (licenseCounts[evalRes.selectedLicense] || 0) + 1;

    if (evalRes.action === 'ALLOW') {
      allowedCount += 1;
      continue;
    }
    if (evalRes.action === 'ALLOW_WITH_NOTICE') {
      noticeRequiredCount += 1;
      findings.push({
        purl: comp.purl,
        componentName: comp.name,
        componentVersion: comp.version,
        licenseExpression: expr,
        selectedLicense: evalRes.selectedLicense,
        category: evalRes.category,
        action: 'ALLOW_WITH_NOTICE',
        waived: false,
        reason: evalRes.reason
      });
      continue;
    }

    const waiverMatch = findActiveWaiver(waivers, product.id, comp, evalRes.selectedLicense, nowMs);
    if (waiverMatch && !waiverMatch.expired) {
      waivedCount += 1;
      findings.push({
        purl: comp.purl,
        componentName: comp.name,
        componentVersion: comp.version,
        licenseExpression: expr,
        selectedLicense: evalRes.selectedLicense,
        category: evalRes.category,
        action: evalRes.action,
        effectiveAction: 'WAIVED',
        waived: true,
        waiverId: waiverMatch.waiver.id,
        waiverExpiresAt: waiverMatch.waiver.expiresAt,
        reason: `Waived by Legal (${waiverMatch.waiver.id}) until ${waiverMatch.waiver.expiresAt}`
      });
      continue;
    }
    if (waiverMatch && waiverMatch.expired) {
      expiredWaiversReferenced.push({
        waiverId: waiverMatch.waiver.id,
        purl: comp.purl,
        componentName: comp.name,
        expiredAt: waiverMatch.waiver.expiresAt
      });
    }

    if (evalRes.action === 'DENY') deniedCount += 1;
    else warnCount += 1;

    findings.push({
      purl: comp.purl,
      componentName: comp.name,
      componentVersion: comp.version,
      licenseExpression: expr,
      selectedLicense: evalRes.selectedLicense,
      category: evalRes.category,
      action: evalRes.action,
      effectiveAction: evalRes.action,
      waived: false,
      reason: waiverMatch && waiverMatch.expired
        ? `${evalRes.reason} (Prior waiver ${waiverMatch.waiver.id} EXPIRED at ${waiverMatch.waiver.expiresAt})`
        : evalRes.reason
    });
  }

  return {
    distributionModel,
    totalComponents: (sbom.components || []).length,
    allowedCount,
    noticeRequiredCount,
    warnCount,
    deniedCount,
    waivedCount,
    expiredWaiversReferenced,
    licenseCounts,
    findings,
    compliant: deniedCount === 0
  };
}

function evaluateVulnerabilityForSbom(sbom, vulnerabilities, vexStatements, nowMs = Date.now()) {
  const compPurls = new Set((sbom.components || []).map((c) => c.purl));
  const compNameMap = new Map();
  for (const c of (sbom.components || [])) {
    compNameMap.set(`${c.ecosystem}:${c.name}@${c.version}`, c);
  }

  const matched = [];
  for (const v of (vulnerabilities || [])) {
    const affectedList = Array.isArray(v.affectedPurls) ? v.affectedPurls : (v.affectedPurl ? [v.affectedPurl] : []);
    const hits = affectedList.filter((p) => compPurls.has(p));
    if (hits.length === 0 && v.productId !== sbom.productId) continue;

    const targetPurl = hits[0] || v.affectedPurl || '';
    // Look up latest sealed or active VEX statement for this CVE + product/purl
    const relevantVex = (vexStatements || [])
      .filter((st) => st.cveId === v.cveId && (st.productId === sbom.productId || !st.productId) && (!targetPurl || !st.affectedPurl || st.affectedPurl === targetPurl))
      .sort((a, b) => Date.parse(b.updatedAt || b.createdAt) - Date.parse(a.updatedAt || a.createdAt));

    const sealedVex = relevantVex.find((st) => st.sealed === true);
    const latestVex = sealedVex || relevantVex[0] || null;
    const effectiveStatus = sealedVex ? sealedVex.status : (v.status || 'affected');

    // EU CRA 24-hour Early Warning SLA for actively exploited (CISA KEV) vulnerabilities
    let craEarlyWarningDueAt = null;
    let craHoursRemaining = null;
    let craSlaBreached = false;
    if (v.cisaKev && (effectiveStatus === 'affected' || effectiveStatus === 'under_investigation')) {
      const detectedMs = Date.parse(v.detectedAt || v.createdAt || new Date(nowMs).toISOString());
      const dueMs = detectedMs + (24 * 3600 * 1000);
      craEarlyWarningDueAt = new Date(dueMs).toISOString();
      craHoursRemaining = Math.round(((dueMs - nowMs) / 3600000) * 10) / 10;
      craSlaBreached = nowMs > dueMs && !v.enisaNotifiedAt;
    }

    matched.push({
      vulnId: v.id,
      cveId: v.cveId,
      severity: String(v.severity || 'medium').toLowerCase(),
      cvssScore: Number(v.cvssScore) || 0,
      epssScore: Number(v.epssScore) || 0,
      cisaKev: Boolean(v.cisaKev),
      affectedPurl: targetPurl,
      fixedVersion: v.fixedVersion || null,
      effectiveStatus,
      vexId: latestVex ? latestVex.id : null,
      vexSealed: Boolean(sealedVex),
      vexJustification: sealedVex ? sealedVex.justification : null,
      enisaNotifiedAt: v.enisaNotifiedAt || null,
      craEarlyWarningDueAt,
      craHoursRemaining,
      craSlaBreached
    });
  }

  const unresolvedCritical = matched.filter((m) => m.severity === 'critical' && (m.effectiveStatus === 'affected' || m.effectiveStatus === 'under_investigation'));
  const unresolvedKev = matched.filter((m) => m.cisaKev && (m.effectiveStatus === 'affected' || m.effectiveStatus === 'under_investigation'));
  const unresolvedHigh = matched.filter((m) => m.severity === 'high' && (m.effectiveStatus === 'affected' || m.effectiveStatus === 'under_investigation'));
  const mitigatedByVex = matched.filter((m) => m.vexSealed && (m.effectiveStatus === 'not_affected' || m.effectiveStatus === 'fixed'));

  return {
    totalMatched: matched.length,
    unresolvedCriticalCount: unresolvedCritical.length,
    unresolvedKevCount: unresolvedKev.length,
    unresolvedHighCount: unresolvedHigh.length,
    mitigatedByVexCount: mitigatedByVex.length,
    craSlaBreachCount: matched.filter((m) => m.craSlaBreached).length,
    items: matched
  };
}

function evaluateReleaseGate(sbom, product, state, nowMs = Date.now()) {
  const gateCfg = (product && product.gatePolicy) || {
    minNtiaScore: 80,
    blockOnLicenseDeny: true,
    blockOnCriticalVuln: true,
    blockOnCisaKev: true,
    requireAttestation: false
  };

  const licenseEval = evaluateSbomLicenses(sbom, product, state.licensePolicy, state.licenseWaivers, nowMs);
  const vulnEval = evaluateVulnerabilityForSbom(sbom, state.vulnerabilities, state.vexStatements, nowMs);

  const blockers = [];
  const warnings = [];

  if (gateCfg.blockOnLicenseDeny !== false && licenseEval.deniedCount > 0) {
    blockers.push({
      code: 'LICENSE_POLICY_DENY',
      severity: 'CRITICAL',
      count: licenseEval.deniedCount,
      message: `${licenseEval.deniedCount} component(s) violate ${product.distributionModel} license policy without an active legal waiver.`
    });
  }
  if (licenseEval.expiredWaiversReferenced.length > 0) {
    blockers.push({
      code: 'EXPIRED_LICENSE_WAIVER',
      severity: 'HIGH',
      count: licenseEval.expiredWaiversReferenced.length,
      message: `${licenseEval.expiredWaiversReferenced.length} referenced legal license waiver(s) have expired.`
    });
  }
  if (gateCfg.blockOnCisaKev !== false && vulnEval.unresolvedKevCount > 0) {
    blockers.push({
      code: 'UNRESOLVED_CISA_KEV',
      severity: 'CRITICAL',
      count: vulnEval.unresolvedKevCount,
      message: `${vulnEval.unresolvedKevCount} actively exploited CISA KEV vulnerability(ies) remain unresolved (EU CRA 24h early-warning scope).`
    });
  }
  if (gateCfg.blockOnCriticalVuln !== false && vulnEval.unresolvedCriticalCount > 0) {
    blockers.push({
      code: 'UNRESOLVED_CRITICAL_CVE',
      severity: 'CRITICAL',
      count: vulnEval.unresolvedCriticalCount,
      message: `${vulnEval.unresolvedCriticalCount} critical CVE(s) remain unpatched without a sealed SBVX1 not_affected VEX justification.`
    });
  }
  const ntiaScore = (sbom.ntia && sbom.ntia.score) || 0;
  const minNtia = Number(gateCfg.minNtiaScore ?? 80);
  if (ntiaScore < minNtia) {
    blockers.push({
      code: 'NTIA_SCORE_BELOW_THRESHOLD',
      severity: 'HIGH',
      score: ntiaScore,
      threshold: minNtia,
      message: `NTIA EO 14028 quality score (${ntiaScore}/100) is below required gate threshold (${minNtia}/100).`
    });
  }
  if (gateCfg.requireAttestation && !sbom.attestation) {
    blockers.push({
      code: 'ATTESTATION_REQUIRED',
      severity: 'HIGH',
      message: 'Dual-control Ed25519 SBAT1 release attestation is required before deployment.'
    });
  }

  if (licenseEval.warnCount > 0) {
    warnings.push({ code: 'LICENSE_WARNINGS', count: licenseEval.warnCount, message: `${licenseEval.warnCount} license warning(s) require legal review.` });
  }
  if (vulnEval.unresolvedHighCount > 0) {
    warnings.push({ code: 'UNRESOLVED_HIGH_CVE', count: vulnEval.unresolvedHighCount, message: `${vulnEval.unresolvedHighCount} high-severity CVE(s) open.` });
  }
  if (licenseEval.noticeRequiredCount > 0) {
    warnings.push({ code: 'ATTRIBUTION_NOTICE_REQUIRED', count: licenseEval.noticeRequiredCount, message: `${licenseEval.noticeRequiredCount} weak-copyleft component(s) require NOTICE.txt attribution.` });
  }

  const allowed = blockers.length === 0;
  return {
    productId: product.id,
    productName: product.name,
    sbomId: sbom.id,
    releaseVersion: sbom.releaseVersion,
    allowed,
    status: allowed ? 'PASS' : 'BLOCKED',
    ntiaScore,
    attested: Boolean(sbom.attestation),
    blockers,
    warnings,
    licenseSummary: {
      total: licenseEval.totalComponents,
      allowed: licenseEval.allowedCount,
      noticeRequired: licenseEval.noticeRequiredCount,
      warn: licenseEval.warnCount,
      denied: licenseEval.deniedCount,
      waived: licenseEval.waivedCount
    },
    vulnSummary: {
      totalMatched: vulnEval.totalMatched,
      unresolvedKev: vulnEval.unresolvedKevCount,
      unresolvedCritical: vulnEval.unresolvedCriticalCount,
      unresolvedHigh: vulnEval.unresolvedHighCount,
      mitigatedByVex: vulnEval.mitigatedByVexCount,
      craSlaBreachCount: vulnEval.craSlaBreachCount
    },
    evaluatedAt: new Date(nowMs).toISOString()
  };
}

module.exports = {
  LICENSE_CATALOG,
  VALID_VEX_STATUSES,
  VALID_VEX_JUSTIFICATIONS,
  DEFAULT_LICENSE_POLICY,
  classifySingleLicense,
  parseSpdxExpression,
  evaluateSbomLicenses,
  evaluateVulnerabilityForSbom,
  evaluateReleaseGate
};
