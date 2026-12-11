'use strict';

const { randomId, signEd25519Certificate } = require('./security');
const { computeSlaStatus, DEFAULT_SLA_POLICY } = require('./risk-engine');
const { getActiveSigningKey, evaluateAssetSecurityGate } = require('./finding-engine');

function computeJainFairnessIndex(values) {
  const nums = (values || []).map(Number).filter((n) => Number.isFinite(n) && n >= 0);
  if (nums.length === 0) return 1.0;
  const sum = nums.reduce((a, b) => a + b, 0);
  if (sum === 0) return 1.0;
  const sumSq = nums.reduce((a, b) => a + b * b, 0);
  return Number(((sum * sum) / (nums.length * sumSq)).toFixed(4));
}

function evaluateOrgPosture(state, nowIso = new Date().toISOString()) {
  const findings = state.findings || [];
  const assets = state.assets || [];
  const waivers = state.waivers || [];
  const retests = state.retests || [];
  const activeStatuses = new Set(['open', 'triaged', 'in_progress', 'ready_for_retest', 'retest_failed']);

  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const byStatus = {};
  const agingBuckets = { '0_7d': 0, '8_30d': 0, '31_90d': 0, '90d_plus': 0 };
  const mttrBuckets = { critical: [], high: [], medium: [], low: [] };
  const teamOpenCounts = {};

  let openTotal = 0;
  let kevOpenCount = 0;
  let slaBreachedCount = 0;
  let slaAtRiskCount = 0;
  let slaOnTrackCount = 0;
  let slaMetClosedCount = 0;
  let slaLateClosedCount = 0;
  let readyForRetestCount = 0;
  let regressionTotal = 0;

  for (const f of findings) {
    byStatus[f.status] = (byStatus[f.status] || 0) + 1;
    regressionTotal += Number(f.regressionCount) || 0;
    const sla = computeSlaStatus(f, state.slaPolicy, nowIso);
    const sev = f.effectiveSeverity || f.severity || 'medium';

    if (activeStatuses.has(f.status)) {
      openTotal += 1;
      bySeverity[sev] = (bySeverity[sev] || 0) + 1;
      if (f.isKev) kevOpenCount += 1;
      if (f.status === 'ready_for_retest') readyForRetestCount += 1;

      if (sla.slaState === 'BREACHED') slaBreachedCount += 1;
      else if (sla.slaState === 'AT_RISK') slaAtRiskCount += 1;
      else slaOnTrackCount += 1;

      if (sla.elapsedDays <= 7) agingBuckets['0_7d'] += 1;
      else if (sla.elapsedDays <= 30) agingBuckets['8_30d'] += 1;
      else if (sla.elapsedDays <= 90) agingBuckets['31_90d'] += 1;
      else agingBuckets['90d_plus'] += 1;

      const team = f.ownerTeam || 'unassigned';
      teamOpenCounts[team] = (teamOpenCounts[team] || 0) + 1;
    } else if (f.status === 'verified_fixed') {
      if (sla.slaMet) slaMetClosedCount += 1;
      else slaLateClosedCount += 1;
      if (sla.mttrHours !== null && mttrBuckets[sev]) {
        mttrBuckets[sev].push(sla.mttrHours);
      }
    }
  }

  const avg = (arr) => (arr.length === 0 ? null : Number((arr.reduce((a, b) => a + b, 0) / arr.length).toFixed(2)));
  const mttrBySeverityHours = {
    critical: avg(mttrBuckets.critical),
    high: avg(mttrBuckets.high),
    medium: avg(mttrBuckets.medium),
    low: avg(mttrBuckets.low)
  };

  const evaluatedSlaCount = openTotal + slaMetClosedCount + slaLateClosedCount;
  const slaCompliantCount = slaOnTrackCount + slaAtRiskCount + slaMetClosedCount;
  const slaCompliancePct = evaluatedSlaCount === 0
    ? 100
    : Number(((slaCompliantCount / evaluatedSlaCount) * 100).toFixed(1));

  const assetGates = assets.map((a) => evaluateAssetSecurityGate(state, a.id, {}, nowIso));
  const avgAssetScore = assetGates.length === 0
    ? 100
    : Math.round(assetGates.reduce((acc, g) => acc + g.score, 0) / assetGates.length);

  const passedRetests = retests.filter((r) => r.outcome === 'pass').length;
  const activeWaivers = waivers.filter((w) => w.status === 'approved' && (!w.expiresAt || Date.parse(w.expiresAt) > Date.parse(nowIso)));
  const expiredWaivers = waivers.filter((w) => w.status === 'approved' && w.expiresAt && Date.parse(w.expiresAt) <= Date.parse(nowIso));

  const posturePenalty =
    bySeverity.critical * 14 +
    bySeverity.high * 6 +
    kevOpenCount * 15 +
    slaBreachedCount * 10 +
    expiredWaivers.length * 8;
  const postureScore = Math.max(0, Math.min(100, Math.round(avgAssetScore * 0.5 + Math.max(0, 100 - posturePenalty) * 0.5)));

  const frameworkControls = [
    {
      framework: 'SOC2 CC7.1',
      control: 'Vulnerability Detection & Timely Remediation SLA',
      status: slaBreachedCount === 0 && kevOpenCount === 0 ? 'PASS' : (kevOpenCount > 0 ? 'FAIL' : 'WARN'),
      detail: `${slaCompliancePct}% SLA compliant, ${slaBreachedCount} breached, ${kevOpenCount} open CISA KEV`
    },
    {
      framework: 'ISO 27001 A.8.8',
      control: 'Management of Technical Vulnerabilities & Independent Verification',
      status: passedRetests > 0 && expiredWaivers.length === 0 ? 'PASS' : 'WARN',
      detail: `${passedRetests} dual-control VFRR1 retest certificates issued, ${activeWaivers.length} active waivers`
    },
    {
      framework: 'PCI-DSS 4.0 Req 6.3 / 11.3',
      control: 'Risk-Ranked Patching & External Pentest Retest Proof',
      status: bySeverity.critical === 0 && slaBreachedCount === 0 ? 'PASS' : 'WARN',
      detail: `${bySeverity.critical} open Critical, ${(state.engagements || []).length} pentest engagements tracked`
    },
    {
      framework: 'FedRAMP RA-5',
      control: 'Vulnerability Monitoring, KEV Prioritization & Evidence Vault',
      status: kevOpenCount === 0 ? 'PASS' : 'FAIL',
      detail: `${(state.pocVault || []).length} AES-256-GCM encrypted PoC artifacts, ${regressionTotal} regressions tracked`
    }
  ];

  return {
    evaluatedAt: nowIso,
    postureScore,
    slaCompliancePct,
    totalFindings: findings.length,
    openTotal,
    bySeverity,
    byStatus,
    kevOpenCount,
    slaBreachedCount,
    slaAtRiskCount,
    slaOnTrackCount,
    readyForRetestCount,
    passedRetestsCount: passedRetests,
    activeWaiversCount: activeWaivers.length,
    expiredWaiversCount: expiredWaivers.length,
    regressionTotal,
    agingBuckets,
    mttrBySeverityHours,
    teamOpenCounts,
    teamLoadFairnessJain: computeJainFairnessIndex(Object.values(teamOpenCounts)),
    assetGates,
    frameworkControls
  };
}

function runGovernanceSweep(state, { force = false, nowIso = new Date().toISOString() } = {}) {
  const nowMs = Date.parse(nowIso);
  const cooldownMs = 24 * 3600000;
  if (!state.sweepCooldowns || typeof state.sweepCooldowns !== 'object') {
    state.sweepCooldowns = {};
  }

  const alerts = [];
  const expiredWaiverReopened = [];
  const policy = { ...DEFAULT_SLA_POLICY, ...(state.slaPolicy || {}) };

  function emitIfAllowed(alertKey, eventType, payload) {
    const lastTs = state.sweepCooldowns[alertKey];
    if (!force && lastTs && nowMs - Date.parse(lastTs) < cooldownMs) {
      return false;
    }
    state.sweepCooldowns[alertKey] = nowIso;
    alerts.push({ alertKey, eventType, payload, ts: nowIso });
    return true;
  }

  // 1. Auto-expire risk acceptance waivers whose expiresAt <= now
  for (const w of state.waivers || []) {
    if (w.status === 'approved' && w.expiresAt && Date.parse(w.expiresAt) <= nowMs) {
      w.status = 'expired';
      w.updatedAt = nowIso;
      const finding = (state.findings || []).find((f) => f.id === w.findingId);
      if (finding && finding.status === 'risk_accepted') {
        finding.status = 'open';
        finding.activeWaiverId = null;
        finding.waiverExpiresAt = null;
        finding.updatedAt = nowIso;
        finding.timeline = finding.timeline || [];
        finding.timeline.push({
          ts: nowIso,
          event: 'WAIVER_EXPIRED_REOPENED',
          actor: 'governance-sweep',
          note: `Risk acceptance ${w.id} expired on ${w.expiresAt}; finding returned to open`
        });
        expiredWaiverReopened.push(finding.id);
      }
      emitIfAllowed(`waiver_expired:${w.id}`, 'waiver.expired', {
        waiverId: w.id,
        findingId: w.findingId,
        refCode: w.refCode,
        expiredAt: w.expiresAt
      });
    }
  }

  // 2. Scan active findings for SLA breach, SLA at-risk, KEV open, and stale retests
  const activeStatuses = new Set(['open', 'triaged', 'in_progress', 'ready_for_retest', 'retest_failed']);
  for (const f of state.findings || []) {
    if (!activeStatuses.has(f.status)) continue;
    const sla = computeSlaStatus(f, policy, nowIso);
    if (sla.slaState === 'BREACHED') {
      emitIfAllowed(`sla_breach:${f.id}`, 'finding.sla_breached', {
        findingId: f.id,
        refCode: f.refCode,
        assetId: f.assetId,
        severity: f.effectiveSeverity || f.severity,
        dueAt: sla.dueAt,
        overdueHours: Math.abs(sla.remainingHours)
      });
    } else if (sla.slaState === 'AT_RISK') {
      emitIfAllowed(`sla_at_risk:${f.id}`, 'finding.sla_at_risk', {
        findingId: f.id,
        refCode: f.refCode,
        assetId: f.assetId,
        severity: f.effectiveSeverity || f.severity,
        dueAt: sla.dueAt,
        remainingHours: sla.remainingHours
      });
    }
    if (f.isKev) {
      emitIfAllowed(`kev_open:${f.id}`, 'finding.kev_active', {
        findingId: f.id,
        refCode: f.refCode,
        cveId: f.cveId,
        assetId: f.assetId,
        dueAt: sla.dueAt
      });
    }
    if (f.status === 'ready_for_retest' && f.fixedAt) {
      const waitDays = (nowMs - Date.parse(f.fixedAt)) / 86400000;
      if (waitDays >= (Number(policy.staleRetestDays) || 5)) {
        emitIfAllowed(`stale_retest:${f.id}`, 'finding.retest_overdue', {
          findingId: f.id,
          refCode: f.refCode,
          fixedAt: f.fixedAt,
          waitingDays: Number(waitDays.toFixed(1))
        });
      }
    }
  }

  return {
    sweptAt: nowIso,
    force: Boolean(force),
    alertsEmitted: alerts.length,
    expiredWaiversReopenedCount: expiredWaiverReopened.length,
    expiredWaiverReopened,
    alerts
  };
}

function issuePostureCertificate(state, actor, nowIso = new Date().toISOString()) {
  const posture = evaluateOrgPosture(state, nowIso);
  const signingKey = getActiveSigningKey(state);
  const payload = {
    certId: randomId('vfps'),
    orgName: state.org.name,
    issuedAt: nowIso,
    issuedBy: actor,
    postureScore: posture.postureScore,
    slaCompliancePct: posture.slaCompliancePct,
    openTotal: posture.openTotal,
    criticalOpen: posture.bySeverity.critical,
    highOpen: posture.bySeverity.high,
    kevOpenCount: posture.kevOpenCount,
    slaBreachedCount: posture.slaBreachedCount,
    passedRetestsCount: posture.passedRetestsCount,
    activeWaiversCount: posture.activeWaiversCount,
    frameworkSummary: posture.frameworkControls.map((c) => ({ framework: c.framework, status: c.status })),
    auditHeadHash: state.auditLog && state.auditLog.length > 0
      ? state.auditLog[state.auditLog.length - 1].hash
      : 'GENESIS'
  };
  const signed = signEd25519Certificate(payload, signingKey, 'VFPS1');
  const record = {
    id: payload.certId,
    issuedAt: nowIso,
    issuedBy: actor,
    postureScore: posture.postureScore,
    slaCompliancePct: posture.slaCompliancePct,
    ...signed
  };
  state.postureCertificates.unshift(record);
  if (state.postureCertificates.length > 50) state.postureCertificates.length = 50;
  return { record, payload };
}

module.exports = {
  computeJainFairnessIndex,
  evaluateOrgPosture,
  runGovernanceSweep,
  issuePostureCertificate
};
