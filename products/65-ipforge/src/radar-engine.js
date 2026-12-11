'use strict';

const { genId, nowIso, sha256Hex, canonicalJson, signCertificate, appendAudit } = require('./security');
const { computeCoverageSummary } = require('./assignment-engine');
const { listConflictFindings } = require('./conflict-engine');
const { listEvaluatedAssets } = require('./asset-engine');
const { evaluateDiligenceGate } = require('./governance-engine');

const COOLDOWN_MS = 24 * 3600 * 1000;

function runRadarSweep(state, actor, options = {}) {
  const now = Date.now();
  const force = Boolean(options.force);
  const findings = [];

  const coverage = computeCoverageSummary(state);
  for (const g of coverage.gaps) {
    findings.push({
      dedupKey: `piia:${g.contributorId}:${g.code}`,
      category: 'piia_coverage',
      severity: g.severity,
      title: `${g.code}: ${g.fullName}`,
      message: g.message
    });
  }

  for (const cf of listConflictFindings(state)) {
    findings.push({
      dedupKey: `prior_inv:${cf.inventionId}:${cf.code}`,
      category: 'prior_invention_conflict',
      severity: cf.severity,
      title: `${cf.code}: ${cf.title}`,
      message: `Prior invention overlap score ${cf.overlapScore}/100 (${cf.status}).`
    });
  }

  for (const ai of state.aiProvenance || []) {
    if (ai.remediated) continue;
    for (const pf of ai.policyFlags || []) {
      findings.push({
        dedupKey: `ai:${ai.id}:${pf.code}`,
        category: 'ai_provenance',
        severity: pf.severity,
        title: `${pf.code}: ${ai.repoName}`,
        message: pf.message
      });
    }
  }

  for (const oss of state.ossFindings || []) {
    if (oss.status !== 'open') continue;
    if (oss.severity === 'critical' || oss.severity === 'high') {
      findings.push({
        dedupKey: `oss:${oss.id}:${oss.spdxLicense}`,
        category: 'oss_copyleft',
        severity: oss.severity,
        title: `${oss.spdxLicense} in ${oss.repoName}`,
        message: `${oss.packageName}@${oss.version} (${oss.linkageMode}): ${oss.reason}`
      });
    }
  }

  for (const asset of listEvaluatedAssets(state)) {
    for (const iss of asset.issues) {
      findings.push({
        dedupKey: `asset:${asset.id}:${iss.code}`,
        category: 'ip_asset_lifecycle',
        severity: iss.severity,
        title: `${iss.code}: ${asset.title}`,
        message: iss.message
      });
    }
  }

  const emitted = [];
  let suppressedByCooldown = 0;

  for (const f of findings) {
    const recent = (state.radarAlerts || []).find(
      (a) => a.dedupKey === f.dedupKey && !force && (now - Date.parse(a.createdAt)) < COOLDOWN_MS
    );
    if (recent) {
      suppressedByCooldown += 1;
      continue;
    }
    const alert = {
      id: genId('rad'),
      dedupKey: f.dedupKey,
      category: f.category,
      severity: f.severity,
      title: f.title,
      message: f.message,
      createdAt: nowIso()
    };
    state.radarAlerts.push(alert);
    emitted.push(alert);
  }

  const gate = evaluateDiligenceGate(state);
  const posturePayload = {
    legalEntityName: state.workspace.legalEntityName,
    contributorCoverageBps: coverage.contributorCoverageBps,
    commitCoverageBps: coverage.commitCoverageBps,
    gateDecision: gate.decision,
    blockerCount: gate.blockerCount,
    openAlertCount: findings.length,
    postureSha256: sha256Hex(canonicalJson(findings.map((f) => f.dedupKey).sort()))
  };
  const postureCert = signCertificate(state, 'IPPS1', posturePayload);
  state.certificates.push(postureCert);

  appendAudit(state, {
    action: 'radar.sweep_executed',
    actor,
    resourceType: 'radar',
    resourceId: postureCert.certId,
    details: {
      totalFindings: findings.length,
      emittedCount: emitted.length,
      suppressedByCooldown,
      gateDecision: gate.decision
    }
  });

  return {
    sweptAt: nowIso(),
    totalFindings: findings.length,
    emittedCount: emitted.length,
    suppressedByCooldown,
    emitted,
    postureCertificate: postureCert
  };
}

module.exports = { runRadarSweep };
