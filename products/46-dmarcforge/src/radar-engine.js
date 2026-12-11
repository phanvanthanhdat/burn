'use strict';

const { formatUtcDate, signEd25519Certificate } = require('./security');
const { evaluateDomainPosture } = require('./policy-engine');

const COOLDOWN_MS = 24 * 60 * 60 * 1000;

/**
 * Computes Portfolio-wide Deliverability & Anti-Spoofing Executive Summary across all managed domains.
 */
async function buildPortfolioSummary(store, { asOfDate = null } = {}) {
  const today = asOfDate || formatUtcDate(Date.now());
  const postures = [];
  for (const dom of store.state.domains) {
    postures.push(await evaluateDomainPosture(store, dom, { asOfDate: today }));
  }

  const totalDomains = postures.length;
  const enforcedRejectCount = postures.filter((p) => p.dmarc.policy === 'reject' && p.dmarc.pct === 100).length;
  const enforcedQuarantineCount = postures.filter((p) => p.dmarc.policy === 'quarantine').length;
  const monitoringOnlyCount = postures.filter((p) => p.dmarc.policy === 'none' || p.dmarc.policy === 'missing').length;
  const spfPermErrorCount = postures.filter((p) => p.spf.permError).length;
  const bulkSenderCompliantCount = postures.filter((p) => p.googleYahooBulkSender.compliant).length;
  const weakOrStaleDkimCount = postures.filter((p) => p.dkim.hasWeakDkim || p.dkim.hasStaleDkim).length;

  const totalMessages = postures.reduce((acc, p) => acc + p.telemetry.totalMessages, 0);
  const totalAligned = postures.reduce((acc, p) => acc + p.telemetry.alignedPassMessages, 0);
  const totalShadowIt = postures.reduce((acc, p) => acc + p.telemetry.shadowItMessages, 0);
  const totalSpoofing = postures.reduce((acc, p) => acc + p.telemetry.spoofingMessages, 0);

  const averageScore = totalDomains > 0
    ? Math.round(postures.reduce((acc, p) => acc + p.score, 0) / totalDomains)
    : 0;
  const portfolioGrade =
    averageScore >= 95 ? 'A+' : averageScore >= 88 ? 'A' : averageScore >= 78 ? 'B' : averageScore >= 65 ? 'C' : averageScore >= 50 ? 'D' : 'F';

  const portfolioAlignedPct = totalMessages > 0
    ? Number(((totalAligned / totalMessages) * 100).toFixed(2))
    : 100;

  return {
    workspaceName: store.state.workspace.name,
    asOfDate: today,
    totalDomains,
    enforcedRejectCount,
    enforcedQuarantineCount,
    monitoringOnlyCount,
    spfPermErrorCount,
    bulkSenderCompliantCount,
    weakOrStaleDkimCount,
    averageScore,
    portfolioGrade,
    totalRuaReports: store.state.ruaReports.length,
    totalRufSamples: store.state.rufSamples.length,
    totalMessages,
    totalAligned,
    totalShadowIt,
    totalSpoofing,
    portfolioAlignedPct,
    activePortals: store.state.portals.filter((p) => !p.revoked).length,
    vaultDocumentCount: store.state.vaultDocuments.length,
    certificatesIssued: store.state.certificates.length,
    domains: postures
  };
}

/**
 * Issues an Ed25519-signed DMPS1 Portfolio Email Security Posture Certificate.
 */
async function issuePortfolioPostureCertificate(store, actorEmail = 'system') {
  const summary = await buildPortfolioSummary(store);
  const signingKey = store.getActiveSigningKey();
  const cert = signEd25519Certificate('DMPS1', {
    workspaceId: store.state.workspace.id,
    workspaceName: store.state.workspace.name,
    asOfDate: summary.asOfDate,
    totalDomains: summary.totalDomains,
    enforcedRejectCount: summary.enforcedRejectCount,
    spfPermErrorCount: summary.spfPermErrorCount,
    bulkSenderCompliantCount: summary.bulkSenderCompliantCount,
    averageScore: summary.averageScore,
    portfolioGrade: summary.portfolioGrade,
    portfolioAlignedPct: summary.portfolioAlignedPct,
    issuedBy: actorEmail
  }, signingKey);

  store.state.certificates.push({
    id: cert.certId,
    certType: 'DMPS1',
    domain: '*portfolio*',
    kid: cert.kid,
    token: cert.token,
    payload: cert.payload,
    issuedAt: cert.issuedAt
  });

  store.appendAudit({
    action: 'posture.certificate.issued',
    actor: actorEmail,
    resourceType: 'certificate',
    resourceId: cert.certId,
    details: { averageScore: summary.averageScore, portfolioGrade: summary.portfolioGrade }
  });
  store.save();
  return { summary, certificate: cert };
}

/**
 * 24-Hour Idempotent Cooldown Governance Sweep:
 * Scans all domains for SPF PermErrors, spoofing surges, Shadow-IT senders, weak/stale DKIM keys,
 * and emits deduplicated alerts (suppressing re-alerts inside the 24h cooldown window).
 */
async function runDeliverabilitySweep(store, { asOfDate = null, force = false, actorEmail = 'system' } = {}) {
  const nowMs = Date.now();
  const summary = await buildPortfolioSummary(store, { asOfDate });
  const cooldowns = store.state.sweepState.cooldowns || {};
  const spoofingThreshold = Number(store.state.workspace.spoofingAlertThresholdPct || 5);

  const triggeredAlerts = [];
  const suppressedAlerts = [];

  function considerAlert(alertKey, alertObj) {
    const lastFiredMs = cooldowns[alertKey] ? Number(cooldowns[alertKey]) : 0;
    if (!force && lastFiredMs > 0 && (nowMs - lastFiredMs) < COOLDOWN_MS) {
      suppressedAlerts.push({ ...alertObj, alertKey, suppressedUntil: new Date(lastFiredMs + COOLDOWN_MS).toISOString() });
      return;
    }
    cooldowns[alertKey] = nowMs;
    triggeredAlerts.push({ ...alertObj, alertKey, firedAt: new Date(nowMs).toISOString() });
  }

  for (const p of summary.domains) {
    if (p.spf.permError) {
      considerAlert(`spf_permerror:${p.domain}`, {
        eventType: 'spf.permerror.detected',
        severity: 'CRITICAL',
        domain: p.domain,
        message: `${p.domain} SPF exceeds RFC 7208 10-lookup limit (${p.spf.dnsLookups}/10 lookups)`
      });
    }
    if (p.telemetry.spoofingRatePct >= spoofingThreshold && p.telemetry.spoofingMessages > 0) {
      considerAlert(`spoofing_surge:${p.domain}`, {
        eventType: 'dmarc.spoofing.detected',
        severity: 'CRITICAL',
        domain: p.domain,
        message: `${p.domain} experiencing ${p.telemetry.spoofingRatePct}% spoofing volume (${p.telemetry.spoofingMessages} spoofed msgs)`
      });
    }
    if (p.telemetry.shadowItSenderCount > 0) {
      considerAlert(`shadow_it:${p.domain}`, {
        eventType: 'dmarc.shadow_it.detected',
        severity: 'HIGH',
        domain: p.domain,
        message: `${p.domain} has ${p.telemetry.shadowItSenderCount} unaligned Shadow-IT sender(s) (${p.telemetry.shadowItMessages} msgs)`
      });
    }
    if (p.dkim.hasWeakDkim) {
      considerAlert(`dkim_weak:${p.domain}`, {
        eventType: 'dkim.weak_key.detected',
        severity: 'HIGH',
        domain: p.domain,
        message: `${p.domain} has active RSA DKIM key below 2048-bit minimum`
      });
    }
    if (p.dkim.hasStaleDkim) {
      considerAlert(`dkim_stale:${p.domain}`, {
        eventType: 'dkim.rotation.overdue',
        severity: 'MEDIUM',
        domain: p.domain,
        message: `${p.domain} has DKIM selector exceeding ${store.state.workspace.dkimMaxAgeDays}d rotation SLA`
      });
    }
  }

  store.state.sweepState = {
    lastSweepAt: new Date(nowMs).toISOString(),
    cooldowns
  };
  store.appendAudit({
    action: 'deliverability.sweep.executed',
    actor: actorEmail,
    resourceType: 'workspace',
    resourceId: store.state.workspace.id,
    details: {
      force,
      domainsScanned: summary.totalDomains,
      triggeredCount: triggeredAlerts.length,
      suppressedCount: suppressedAlerts.length
    }
  });
  store.save();

  return {
    sweptAt: store.state.sweepState.lastSweepAt,
    domainsScanned: summary.totalDomains,
    triggeredAlerts,
    suppressedAlerts
  };
}

module.exports = {
  COOLDOWN_MS,
  buildPortfolioSummary,
  issuePortfolioPostureCertificate,
  runDeliverabilitySweep
};
