'use strict';

const { evaluateCertPolicy } = require('./x509-engine');
const { computeBlastRadius, computePriorityQueue } = require('./blast-radius-engine');
const { getActiveWaiver } = require('./rotation-engine');
const { signEd25519Certificate, appendAudit, verifyAuditChain } = require('./security');

function computeCompliancePosture(state, nowMs = Date.now()) {
  const certs = (state.certificates || []).filter((c) => c.status !== 'RETIRED');
  const evaluations = certs.map((c) => ({
    cert: c,
    eval: evaluateCertPolicy(c, c, state.policy || {}, nowMs),
    waiver: getActiveWaiver(state, c.id, nowMs)
  }));

  const counts = {
    total: certs.length,
    expired: 0,
    critical7d: 0,
    urgent14d: 0,
    warning30d: 0,
    upcoming60d: 0,
    healthy: 0,
    weakCrypto: 0,
    excessiveValidity: 0,
    unmappedBlastRadius: 0
  };

  for (const item of evaluations) {
    const tier = item.eval.expiryTier;
    if (tier === 'EXPIRED') counts.expired += 1;
    else if (tier === 'CRITICAL_7D') counts.critical7d += 1;
    else if (tier === 'URGENT_14D') counts.urgent14d += 1;
    else if (tier === 'WARNING_30D') counts.warning30d += 1;
    else if (tier === 'UPCOMING_60D') counts.upcoming60d += 1;
    else counts.healthy += 1;

    if (item.eval.hasCriticalCrypto && !item.waiver) counts.weakCrypto += 1;
    if (item.eval.findings.some((f) => f.code === 'EXCESSIVE_VALIDITY_PERIOD') && !item.waiver) {
      counts.excessiveValidity += 1;
    }
    const br = computeBlastRadius(state, item.cert.id);
    if (!br || br.totalAffectedServices === 0) counts.unmappedBlastRadius += 1;
  }

  const completedRotations = (state.rotations || []).filter((r) => r.status === 'COMPLETED');
  const dualControlRotations = completedRotations.filter(
    (r) => r.approvedBy && r.approvedBy !== r.initiatedBy && r.rotationCertificate
  );
  const auditStatus = verifyAuditChain(state.auditLog || []);
  const hasEncryptedVault = (state.vaultArtifacts || []).length > 0;
  const activeServices = (state.services || []).length;

  const controls = [
    {
      id: 'SOC2-CC6.7-EXPIRY',
      framework: 'SOC2 CC6.7',
      title: 'Zero Expired Production Certificates',
      weight: 20,
      status: counts.expired === 0 ? 'PASS' : 'FAIL',
      detail: counts.expired === 0 ? 'No expired certificates in active inventory' : `${counts.expired} expired certificate(s) active`
    },
    {
      id: 'PCI-4.2.1-CRYPTO',
      framework: 'PCI-DSS 4.0 Req 4.2.1',
      title: 'Strong Cryptography (No Unwaived SHA-1 or RSA < 2048)',
      weight: 18,
      status: counts.weakCrypto === 0 ? 'PASS' : 'FAIL',
      detail: counts.weakCrypto === 0 ? 'All active certificates meet SHA-256+/RSA-2048+/ECDSA/Ed25519' : `${counts.weakCrypto} unwaived weak-crypto certificate(s)`
    },
    {
      id: 'CAB-VALIDITY-398D',
      framework: 'CA/B Forum Baseline',
      title: 'Certificate Lifespan Within Policy Limits',
      weight: 10,
      status: counts.excessiveValidity === 0 ? 'PASS' : 'WARN',
      detail: counts.excessiveValidity === 0 ? 'All leaf validity periods compliant' : `${counts.excessiveValidity} certificate(s) exceed policy lifespan`
    },
    {
      id: 'SRE-7D-EMERGENCY',
      framework: 'ISO 27001 A.8.24',
      title: 'Zero Unrotated <=7-Day Emergency Certificates',
      weight: 12,
      status: counts.critical7d === 0 ? 'PASS' : 'WARN',
      detail: counts.critical7d === 0 ? 'No certificates in <=7d emergency window' : `${counts.critical7d} certificate(s) expiring within 7 days`
    },
    {
      id: 'SOC2-CC8.1-SOD',
      framework: 'SOC2 CC8.1',
      title: 'Dual-Control Rotation Attestation (Ed25519 CFRC1)',
      weight: 12,
      status: completedRotations.length === 0 || dualControlRotations.length === completedRotations.length ? 'PASS' : 'FAIL',
      detail: `${dualControlRotations.length}/${completedRotations.length} completed rotations signed with dual-control CFRC1`
    },
    {
      id: 'SRE-BLAST-MAP',
      framework: 'DORA / Resilience',
      title: 'Blast-Radius Service Dependency Coverage',
      weight: 10,
      status: activeServices > 0 && counts.unmappedBlastRadius === 0 ? 'PASS' : 'WARN',
      detail: `${certs.length - counts.unmappedBlastRadius}/${certs.length} certificates mapped to downstream service graph`
    },
    {
      id: 'NIST-VAULT-ENC',
      framework: 'NIST SP 800-57',
      title: 'AES-256-GCM AAD-Bound CSR & Chain Vault',
      weight: 8,
      status: hasEncryptedVault ? 'PASS' : 'WARN',
      detail: `${(state.vaultArtifacts || []).length} encrypted CSR/chain artifact(s) under KEK ${(state.vaultKeys[0] || {}).kid || 'none'}`
    },
    {
      id: 'SOC2-CC7.2-AUDIT',
      framework: 'SOC2 CC7.2',
      title: 'SHA-256 Tamper-Evident PKI Audit Ledger',
      weight: 10,
      status: auditStatus.valid ? 'PASS' : 'FAIL',
      detail: auditStatus.valid ? `${auditStatus.checked} audit entries verified (head ${String(auditStatus.headHash).slice(0, 12)})` : `BROKEN at seq ${auditStatus.brokenAtSeq}`
    }
  ];

  let earned = 0;
  let maxScore = 0;
  for (const c of controls) {
    maxScore += c.weight;
    if (c.status === 'PASS') earned += c.weight;
    else if (c.status === 'WARN') earned += Math.round(c.weight * 0.5);
  }
  const readinessScore = maxScore > 0 ? Math.round((earned / maxScore) * 100) : 100;
  let grade = 'F';
  if (readinessScore >= 90) grade = 'A';
  else if (readinessScore >= 80) grade = 'B';
  else if (readinessScore >= 68) grade = 'C';
  else if (readinessScore >= 55) grade = 'D';

  const priorityQueue = computePriorityQueue(state, nowMs);

  return {
    readinessScore,
    grade,
    counts,
    controls,
    priorityQueue,
    auditIntegrity: auditStatus,
    evaluatedAt: new Date(nowMs).toISOString()
  };
}

function evaluateCertGate(state, { certId = null, serviceId = null, minDaysRemaining = 14 } = {}, nowMs = Date.now()) {
  const minDays = Math.max(1, Number(minDaysRemaining) || 14);
  let targetCerts = [];

  if (certId) {
    const found = (state.certificates || []).find((c) => c.id === certId);
    if (!found) {
      return {
        decision: 'BLOCK',
        reason: 'CERT_NOT_FOUND',
        blockingReasons: [`Certificate "${certId}" does not exist in CertForge inventory`],
        checkedCerts: []
      };
    }
    targetCerts = [found];
  } else if (serviceId) {
    const svc = (state.services || []).find((s) => s.id === serviceId);
    if (!svc) {
      return {
        decision: 'BLOCK',
        reason: 'SERVICE_NOT_FOUND',
        blockingReasons: [`Service "${serviceId}" does not exist in CertForge blast-radius map`],
        checkedCerts: []
      };
    }
    targetCerts = (state.certificates || []).filter(
      (c) => c.status !== 'RETIRED' && ((c.serviceIds || []).includes(serviceId) || (svc.certificateIds || []).includes(c.id))
    );
  } else {
    targetCerts = (state.certificates || []).filter((c) => c.status !== 'RETIRED');
  }

  const blockingReasons = [];
  const checkedCerts = [];

  for (const cert of targetCerts) {
    const ev = evaluateCertPolicy(cert, cert, state.policy || {}, nowMs);
    const waiver = getActiveWaiver(state, cert.id, nowMs);
    const certBlocks = [];

    if (ev.daysRemaining <= 0) {
      certBlocks.push(`${cert.id} (${cert.commonName}): EXPIRED (${ev.daysRemaining}d)`);
    } else if (ev.daysRemaining < minDays) {
      certBlocks.push(`${cert.id} (${cert.commonName}): expires in ${ev.daysRemaining}d (< ${minDays}d gate threshold)`);
    }
    if (ev.hasCriticalCrypto && !waiver) {
      certBlocks.push(`${cert.id} (${cert.commonName}): critical cryptographic weakness (${cert.signatureAlgorithm} / ${cert.publicKeyAlgorithm} ${cert.publicKeyBits || ''}b)`);
    }

    blockingReasons.push(...certBlocks);
    checkedCerts.push({
      certId: cert.id,
      commonName: cert.commonName,
      daysRemaining: ev.daysRemaining,
      expiryTier: ev.expiryTier,
      hasCriticalCrypto: ev.hasCriticalCrypto,
      waiverActive: Boolean(waiver),
      passed: certBlocks.length === 0
    });
  }

  return {
    decision: blockingReasons.length === 0 ? 'ALLOW' : 'BLOCK',
    minDaysRemaining: minDays,
    blockingReasons,
    checkedCount: checkedCerts.length,
    checkedCerts,
    evaluatedAt: new Date(nowMs).toISOString()
  };
}

function runRadarSweep(state, { force = false, nowMs = Date.now(), actor = 'radar-sweep' } = {}) {
  const COOLDOWN_MS = 24 * 3600 * 1000;
  if (!state.alertCooldowns) state.alertCooldowns = {};

  const alerts = [];
  const suppressed = [];

  for (const cert of (state.certificates || [])) {
    if (cert.status === 'RETIRED') continue;
    const ev = evaluateCertPolicy(cert, cert, state.policy || {}, nowMs);
    const blast = computeBlastRadius(state, cert.id);
    const needsAlert = ['EXPIRED', 'CRITICAL_7D', 'URGENT_14D', 'WARNING_30D', 'UPCOMING_60D'].includes(ev.expiryTier) || ev.hasCriticalCrypto;
    if (!needsAlert) continue;

    const cooldownKey = `${cert.id}:${ev.expiryTier}:${ev.hasCriticalCrypto ? 'WEAK' : 'OK'}`;
    const lastSentMs = Number(state.alertCooldowns[cooldownKey] || 0);
    if (!force && lastSentMs > 0 && (nowMs - lastSentMs) < COOLDOWN_MS) {
      suppressed.push({ certId: cert.id, commonName: cert.commonName, expiryTier: ev.expiryTier, reason: 'COOLDOWN_24H' });
      continue;
    }

    state.alertCooldowns[cooldownKey] = nowMs;
    alerts.push({
      certId: cert.id,
      commonName: cert.commonName,
      category: cert.category,
      expiryTier: ev.expiryTier,
      daysRemaining: ev.daysRemaining,
      hasCriticalCrypto: ev.hasCriticalCrypto,
      blastRadiusScore: blast.blastRadiusScore,
      totalHourlyImpactUsd: blast.totalHourlyImpactUsd,
      ownerEmail: cert.ownerEmail
    });
  }

  // Also check expiring waivers within 7 days
  const expiringWaivers = [];
  for (const w of (state.waivers || [])) {
    if (w.status !== 'APPROVED') continue;
    const remDays = Math.floor((Date.parse(w.expiresAt) - nowMs) / 86400000);
    if (remDays <= 7) {
      expiringWaivers.push({ waiverId: w.id, certId: w.certId, commonName: w.commonName, daysRemaining: remDays });
    }
  }

  state.lastSweepAt = new Date(nowMs).toISOString();
  appendAudit(state, 'radar.sweep', actor, 'workspace', state.workspace.id, {
    alertsTriggered: alerts.length,
    suppressedCount: suppressed.length,
    expiringWaivers: expiringWaivers.length,
    force
  });

  return {
    sweptAt: state.lastSweepAt,
    alertsTriggered: alerts.length,
    suppressedCount: suppressed.length,
    alerts,
    suppressed,
    expiringWaivers
  };
}

function issuePostureSnapshot(state, actor) {
  const posture = computeCompliancePosture(state);
  const activeKey = state.ed25519Keys[0];
  const payload = {
    certType: 'CFPS1',
    workspaceId: state.workspace.id,
    workspaceName: state.workspace.name,
    readinessScore: posture.readinessScore,
    grade: posture.grade,
    counts: posture.counts,
    auditHeadHash: posture.auditIntegrity.headHash,
    issuedBy: actor || 'admin',
    issuedAt: new Date().toISOString()
  };
  const signed = signEd25519Certificate(payload, activeKey, 'CFPS1');
  if (!Array.isArray(state.postureSnapshots)) state.postureSnapshots = [];
  const snap = {
    id: `snap_${signed.fingerprint.slice(0, 12)}`,
    ...payload,
    certificate: signed.certificate,
    fingerprint: signed.fingerprint,
    kid: signed.kid
  };
  state.postureSnapshots.unshift(snap);
  appendAudit(state, 'compliance.snapshot_issued', actor || 'admin', 'snapshot', snap.id, {
    readinessScore: posture.readinessScore,
    grade: posture.grade,
    fingerprint: signed.fingerprint
  });
  return snap;
}

module.exports = {
  computeCompliancePosture,
  evaluateCertGate,
  runRadarSweep,
  issuePostureSnapshot
};
