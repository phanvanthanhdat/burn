'use strict';

const { randomId, signCertificate, appendAudit } = require('./security');
const { evaluateAllEntitiesFiftyPercentRule } = require('./ownership-engine');
const { evaluateComplianceGate } = require('./governance-engine');

const COOLDOWN_MS = 24 * 60 * 60 * 1000;

function runComplianceRadarSweep(state, actor, opts = {}) {
  const nowMs = opts.nowMs || Date.now();
  const force = Boolean(opts.force);
  const findings = [];

  // 1. Stale or Unscreened accounts (>90 days or older watchlist version)
  for (const acc of state.accounts) {
    if (!acc.lastScreenedAt) {
      findings.push({
        dedupKey: `unscreened:${acc.id}`,
        severity: 'high',
        category: 'STALE_SCREENING',
        resourceId: acc.id,
        message: `Account "${acc.legalName}" has never been screened against sanctions watchlists.`,
      });
    } else {
      const ageDays = Math.floor((nowMs - new Date(acc.lastScreenedAt).getTime()) / (86400 * 1000));
      if (ageDays > 90) {
        findings.push({
          dedupKey: `stale_90d:${acc.id}`,
          severity: 'medium',
          category: 'STALE_SCREENING',
          resourceId: acc.id,
          message: `Account "${acc.legalName}" screening is ${ageDays} days old (>90d policy).`,
        });
      }
      if (
        state.watchlistMeta &&
        acc.lastListVersionSha256 &&
        acc.lastListVersionSha256 !== state.watchlistMeta.listVersionSha256
      ) {
        findings.push({
          dedupKey: `list_drift:${acc.id}:${state.watchlistMeta.listVersionSha256.slice(0, 12)}`,
          severity: 'medium',
          category: 'WATCHLIST_DELTA_DRIFT',
          resourceId: acc.id,
          message: `Account "${acc.legalName}" requires delta rescreening against updated watchlist.`,
        });
      }
    }
  }

  // 2. Open / Pending Screening Hits
  for (const hit of state.hits) {
    if (hit.status === 'OPEN' || hit.status === 'PENDING_APPROVAL') {
      findings.push({
        dedupKey: `open_hit:${hit.id}`,
        severity: hit.score >= 85 ? 'critical' : 'high',
        category: 'UNRESOLVED_HIT',
        resourceId: hit.id,
        message: `Screening hit ${hit.id} (${hit.subjectName} -> ${hit.watchlistPrimaryName}, score ${hit.score}) awaits triage.`,
      });
    }
  }

  // 3. OFAC 50% Rule & 25%-49.99% UBO High-Risk Warnings
  const uboEvals = evaluateAllEntitiesFiftyPercentRule(state);
  for (const u of uboEvals) {
    if (u.isBlockedBy50PercentRule) {
      findings.push({
        dedupKey: `ubo_50pct:${u.entityId}`,
        severity: 'critical',
        category: 'OFAC_50_PERCENT_RULE',
        resourceId: u.entityId,
        message: `Entity "${u.name}" is blocked under OFAC 50% Rule (${u.effectiveBlockedPct}% aggregate sanctioned ownership).`,
      });
    } else if (u.highRiskWarning) {
      findings.push({
        dedupKey: `ubo_25pct:${u.entityId}`,
        severity: 'medium',
        category: 'UBO_ENHANCED_DD',
        resourceId: u.entityId,
        message: `Entity "${u.name}" has ${u.effectiveBlockedPct}% sanctioned ownership (Enhanced Due Diligence required).`,
      });
    }
  }

  // 4. Expiring Specific Licenses / Waivers (<14 days)
  for (const w of state.waivers) {
    if (w.status === 'APPROVED' && w.expiresAt) {
      const daysLeft = Math.floor((new Date(w.expiresAt).getTime() - nowMs) / (86400 * 1000));
      if (daysLeft <= 14) {
        findings.push({
          dedupKey: `waiver_expiring:${w.id}`,
          severity: daysLeft <= 0 ? 'high' : 'medium',
          category: 'LICENSE_EXPIRY',
          resourceId: w.id,
          message: `Compliance waiver/license ${w.id} expires in ${daysLeft} day(s).`,
        });
      }
    }
  }

  // 5. BIS Annual Self-Classification Reminder (5D992 / 5D002 ENC)
  const bisReportableCount = state.exportProducts.filter((p) => p.bisSelfClassificationRequired).length;
  if (bisReportableCount > 0) {
    findings.push({
      dedupKey: `bis_annual_report:${bisReportableCount}`,
      severity: 'info',
      category: 'BIS_ANNUAL_SELF_CLASSIFICATION',
      resourceId: 'bis_report',
      message: `${bisReportableCount} encryption software product(s) require Annual BIS Self-Classification CSV filing by Feb 1.`,
    });
  }

  // 24-hour Cooldown Deduplication
  if (!state.radarCooldowns) state.radarCooldowns = {};
  const newlyAlerted = [];
  const suppressedByCooldown = [];

  for (const f of findings) {
    const lastAlertMs = state.radarCooldowns[f.dedupKey] || 0;
    if (!force && nowMs - lastAlertMs < COOLDOWN_MS) {
      suppressedByCooldown.push(f);
    } else {
      state.radarCooldowns[f.dedupKey] = nowMs;
      newlyAlerted.push({ id: randomId('alr', 4), ...f, alertedAt: new Date(nowMs).toISOString() });
    }
  }

  const gate = evaluateComplianceGate(state, {}, actor);
  const posturePayload = {
    organizationName: state.workspace.organizationName,
    listVersionSha256: state.watchlistMeta ? state.watchlistMeta.listVersionSha256 : null,
    totalAccounts: state.accounts.length,
    clearedAccounts: state.accounts.filter((a) => a.screeningStatus === 'CLEAR').length,
    blockedAccounts: state.accounts.filter((a) => a.screeningStatus && a.screeningStatus.startsWith('BLOCKED')).length,
    openHits: state.hits.filter((h) => h.status === 'OPEN' || h.status === 'PENDING_APPROVAL').length,
    classifiedProducts: state.exportProducts.length,
    gateDecision: gate.decision,
    blockerCount: gate.blockers.length,
    totalFindings: findings.length,
  };

  const postureCert = signCertificate(state, 'SFPS1', posturePayload);
  state.certificates[postureCert.certId] = postureCert;
  state.latestPostureCertId = postureCert.certId;
  state.lastRadarSweep = {
    sweptAt: new Date(nowMs).toISOString(),
    totalFindings: findings.length,
    newlyAlertedCount: newlyAlerted.length,
    suppressedCount: suppressedByCooldown.length,
    postureCertId: postureCert.certId,
    findings,
  };

  appendAudit(state, {
    actor,
    action: 'COMPLIANCE_RADAR_SWEEP_COMPLETED',
    resourceType: 'radar',
    resourceId: postureCert.certId,
    details: {
      totalFindings: findings.length,
      newlyAlertedCount: newlyAlerted.length,
      suppressedCount: suppressedByCooldown.length,
      gateDecision: gate.decision,
    },
  });

  return {
    sweptAt: state.lastRadarSweep.sweptAt,
    totalFindings: findings.length,
    newlyAlerted,
    suppressedByCooldown,
    postureCertificate: postureCert,
    gateDecision: gate.decision,
  };
}

module.exports = {
  COOLDOWN_MS,
  runComplianceRadarSweep,
};
