'use strict';

const { signEd25519Certificate, appendAudit, verifyAuditChain } = require('./security');
const { evaluateSbomLicenses, evaluateVulnerabilityForSbom, evaluateReleaseGate } = require('./policy-engine');
const { getLatestSbomForProduct, getActiveSigningKey } = require('./vault-engine');

function computeCompliancePosture(state, nowMs = Date.now()) {
  const products = state.products || [];
  let totalProducts = products.length;
  let productsWithSbom = 0;
  let attestedLatestCount = 0;
  let ntiaCompliantCount = 0;
  let ntiaScoreSum = 0;
  let totalComponents = 0;
  let totalLicenseViolations = 0;
  let totalUnresolvedKev = 0;
  let totalUnresolvedCritical = 0;
  let totalCraSlaBreaches = 0;
  let passingGates = 0;

  const productMatrix = [];

  for (const product of products) {
    const latest = getLatestSbomForProduct(state, product.id);
    if (!latest) {
      productMatrix.push({
        productId: product.id,
        slug: product.slug,
        name: product.name,
        distributionModel: product.distributionModel,
        hasSbom: false,
        latestSbomId: null,
        releaseVersion: null,
        ntiaScore: 0,
        attested: false,
        licenseDenied: 0,
        unresolvedKev: 0,
        unresolvedCritical: 0,
        gateStatus: 'NO_SBOM'
      });
      continue;
    }
    productsWithSbom += 1;
    totalComponents += (latest.components || []).length;
    ntiaScoreSum += (latest.ntia && latest.ntia.score) || 0;
    if (latest.ntia && latest.ntia.ntiaCompliant) ntiaCompliantCount += 1;
    if (latest.attestation) attestedLatestCount += 1;

    const licEval = evaluateSbomLicenses(latest, product, state.licensePolicy, state.licenseWaivers, nowMs);
    const vulnEval = evaluateVulnerabilityForSbom(latest, state.vulnerabilities, state.vexStatements, nowMs);
    const gate = evaluateReleaseGate(latest, product, state, nowMs);

    totalLicenseViolations += licEval.deniedCount;
    totalUnresolvedKev += vulnEval.unresolvedKevCount;
    totalUnresolvedCritical += vulnEval.unresolvedCriticalCount;
    totalCraSlaBreaches += vulnEval.craSlaBreachCount;
    if (gate.allowed) passingGates += 1;

    productMatrix.push({
      productId: product.id,
      slug: product.slug,
      name: product.name,
      distributionModel: product.distributionModel,
      hasSbom: true,
      latestSbomId: latest.id,
      releaseVersion: latest.releaseVersion,
      ntiaScore: latest.ntia.score,
      ntiaCompliant: latest.ntia.ntiaCompliant,
      attested: Boolean(latest.attestation),
      componentCount: latest.components.length,
      licenseDenied: licEval.deniedCount,
      licenseWarnings: licEval.warnCount,
      unresolvedKev: vulnEval.unresolvedKevCount,
      unresolvedCritical: vulnEval.unresolvedCriticalCount,
      craSlaBreaches: vulnEval.craSlaBreachCount,
      gateStatus: gate.status
    });
  }

  const avgNtiaScore = productsWithSbom > 0 ? Math.round(ntiaScoreSum / productsWithSbom) : 0;
  const sbomCoveragePct = totalProducts > 0 ? Math.round((productsWithSbom / totalProducts) * 100) : 0;
  const attestationCoveragePct = productsWithSbom > 0 ? Math.round((attestedLatestCount / productsWithSbom) * 100) : 0;
  const sealedVexCount = (state.vexStatements || []).filter((v) => v.sealed).length;
  const auditCheck = verifyAuditChain(state.auditLog);

  // 4 Regulatory Frameworks (0–100 each)
  const euCraScore = Math.max(0, Math.min(100, Math.round(
    (sbomCoveragePct * 0.30) +
    (attestationCoveragePct * 0.25) +
    (avgNtiaScore * 0.20) +
    (totalUnresolvedKev === 0 ? 15 : Math.max(0, 15 - totalUnresolvedKev * 8)) +
    (totalCraSlaBreaches === 0 ? 10 : 0)
  )));

  const eo14028Score = Math.max(0, Math.min(100, Math.round(
    (avgNtiaScore * 0.55) +
    (sbomCoveragePct * 0.25) +
    (attestationCoveragePct * 0.20)
  )));

  const openChainScore = Math.max(0, Math.min(100, Math.round(
    (totalLicenseViolations === 0 ? 50 : Math.max(10, 50 - totalLicenseViolations * 15)) +
    (state.licensePolicy && state.licensePolicy.requireAttributionNotice ? 25 : 10) +
    (sbomCoveragePct * 0.25)
  )));

  const soc2Score = Math.max(0, Math.min(100, Math.round(
    (auditCheck.valid ? 30 : 0) +
    (attestationCoveragePct * 0.30) +
    (totalUnresolvedCritical === 0 ? 25 : Math.max(0, 25 - totalUnresolvedCritical * 10)) +
    (sealedVexCount > 0 || totalUnresolvedCritical === 0 ? 15 : 5)
  )));

  const overallScore = Math.round((euCraScore + eo14028Score + openChainScore + soc2Score) / 4);
  const grade = overallScore >= 90 ? 'A' : overallScore >= 80 ? 'B' : overallScore >= 70 ? 'C' : overallScore >= 55 ? 'D' : 'F';

  return {
    orgName: state.org.name,
    orgSlug: state.org.slug,
    overallScore,
    grade,
    frameworks: {
      euCra: { name: 'EU Cyber Resilience Act (CRA)', score: euCraScore, status: euCraScore >= 80 ? 'READY' : 'ACTION_REQUIRED' },
      eo14028: { name: 'US EO 14028 / NTIA Minimum Elements', score: eo14028Score, status: eo14028Score >= 80 ? 'READY' : 'ACTION_REQUIRED' },
      openChain: { name: 'ISO/IEC 5230 (OpenChain OSS)', score: openChainScore, status: openChainScore >= 80 ? 'READY' : 'ACTION_REQUIRED' },
      soc2Cc81: { name: 'SOC 2 CC8.1 / CC7.1 Supply Chain', score: soc2Score, status: soc2Score >= 80 ? 'READY' : 'ACTION_REQUIRED' }
    },
    kpis: {
      totalProducts,
      productsWithSbom,
      totalSboms: (state.sboms || []).length,
      totalComponents,
      avgNtiaScore,
      ntiaCompliantProducts: ntiaCompliantCount,
      attestedProducts: attestedLatestCount,
      passingGates,
      openLicenseViolations: totalLicenseViolations,
      unresolvedKev: totalUnresolvedKev,
      unresolvedCritical: totalUnresolvedCritical,
      craSlaBreaches: totalCraSlaBreaches,
      sealedVexCount,
      activeWaivers: (state.licenseWaivers || []).filter((w) => w.status === 'APPROVED' && Date.parse(w.expiresAt) > nowMs).length,
      auditChainValid: auditCheck.valid
    },
    productMatrix,
    computedAt: new Date(nowMs).toISOString()
  };
}

function issuePostureCertificate(state, actor) {
  const posture = computeCompliancePosture(state);
  const keypair = getActiveSigningKey(state);
  const issuedAt = new Date().toISOString();
  const payload = {
    iss: state.org.name,
    orgSlug: state.org.slug,
    overallScore: posture.overallScore,
    grade: posture.grade,
    euCraScore: posture.frameworks.euCra.score,
    eo14028Score: posture.frameworks.eo14028.score,
    openChainScore: posture.frameworks.openChain.score,
    soc2Score: posture.frameworks.soc2Cc81.score,
    avgNtiaScore: posture.kpis.avgNtiaScore,
    totalProducts: posture.kpis.totalProducts,
    attestedProducts: posture.kpis.attestedProducts,
    openLicenseViolations: posture.kpis.openLicenseViolations,
    unresolvedKev: posture.kpis.unresolvedKev,
    issuedBy: actor,
    issuedAt
  };
  const signed = signEd25519Certificate(payload, keypair, 'SBCP1');
  state.lastPostureCertificate = {
    typ: 'SBCP1',
    kid: signed.kid,
    fingerprint: signed.fingerprint,
    certificate: signed.certificate,
    issuedBy: actor,
    issuedAt
  };
  appendAudit(state, 'compliance.posture_certified', actor, 'organization', state.org.slug, {
    overallScore: posture.overallScore,
    grade: posture.grade,
    fingerprint: signed.fingerprint
  });
  return state.lastPostureCertificate;
}

async function runGovernanceSweep(state, webhookEngine, actor, options = {}) {
  const nowMs = options.nowMs || Date.now();
  const cooldownMs = 24 * 3600 * 1000;
  if (!state.sweepCooldowns) state.sweepCooldowns = {};
  const alerts = [];

  const maybeAlert = async (alertKey, eventType, severity, title, details) => {
    const lastFired = state.sweepCooldowns[alertKey] ? Date.parse(state.sweepCooldowns[alertKey]) : 0;
    if (!options.force && lastFired && (nowMs - lastFired) < cooldownMs) {
      return false;
    }
    state.sweepCooldowns[alertKey] = new Date(nowMs).toISOString();
    const alert = { key: alertKey, eventType, severity, title, details, firedAt: new Date(nowMs).toISOString() };
    alerts.push(alert);
    if (webhookEngine) {
      await webhookEngine.dispatch(state, eventType, alert);
    }
    return true;
  };

  // 1. Check expired / expiring license waivers (<= 14 days)
  for (const w of (state.licenseWaivers || [])) {
    if (w.status !== 'APPROVED') continue;
    const expMs = Date.parse(w.expiresAt);
    if (expMs <= nowMs) {
      await maybeAlert(`waiver_expired:${w.id}`, 'waiver.expired', 'CRITICAL', `License waiver ${w.id} expired`, {
        waiverId: w.id,
        productId: w.productId,
        licenseId: w.licenseId,
        expiredAt: w.expiresAt
      });
    } else if (expMs - nowMs <= 14 * 86400 * 1000) {
      await maybeAlert(`waiver_expiring:${w.id}`, 'waiver.expiring', 'WARNING', `License waiver ${w.id} expiring within 14 days`, {
        waiverId: w.id,
        productId: w.productId,
        licenseId: w.licenseId,
        expiresAt: w.expiresAt
      });
    }
  }

  // 2. Check EU CRA 24h KEV SLA breaches & stale/unattested SBOMs
  for (const p of (state.products || [])) {
    const latest = getLatestSbomForProduct(state, p.id);
    if (!latest) continue;
    const vulnEval = evaluateVulnerabilityForSbom(latest, state.vulnerabilities, state.vexStatements, nowMs);
    for (const item of vulnEval.items) {
      if (item.craSlaBreached) {
        await maybeAlert(`kev_breach:${item.vulnId}`, 'kev.sla_breach', 'CRITICAL', `EU CRA 24h early-warning SLA breached for ${item.cveId}`, {
          productId: p.id,
          cveId: item.cveId,
          dueAt: item.craEarlyWarningDueAt
        });
      }
    }
    const ageDays = (nowMs - Date.parse(latest.createdAt)) / (86400 * 1000);
    if (ageDays > 30) {
      await maybeAlert(`sbom_stale:${latest.id}`, 'sbom.stale', 'WARNING', `SBOM ${latest.id} for ${p.name} is ${Math.floor(ageDays)} days old`, {
        productId: p.id,
        sbomId: latest.id,
        ageDays: Math.floor(ageDays)
      });
    }
    if (!latest.attestation) {
      await maybeAlert(`sbom_unattested:${latest.id}`, 'sbom.unattested', 'INFO', `Latest SBOM ${latest.id} (${p.name}@${latest.releaseVersion}) lacks SBAT1 attestation`, {
        productId: p.id,
        sbomId: latest.id
      });
    }
  }

  appendAudit(state, 'governance.sweep_executed', actor, 'organization', state.org.slug, {
    alertsFired: alerts.length
  });

  return {
    sweptAt: new Date(nowMs).toISOString(),
    alertsFired: alerts.length,
    alerts
  };
}

module.exports = {
  computeCompliancePosture,
  issuePostureCertificate,
  runGovernanceSweep
};
