'use strict';

const {
  randomId,
  signCertificate,
  actorLabel,
} = require('./security');
const { evaluateContinuityGate } = require('./waiver-engine');

const COOLDOWN_MS = 24 * 60 * 60 * 1000;

function emitAlertWithCooldown(store, dedupKey, severity, title, details, nowMs) {
  const recent = store.state.alerts.find(
    (a) => a.dedupKey === dedupKey && (nowMs - new Date(a.createdAt).getTime()) < COOLDOWN_MS
  );
  if (recent) return null;
  const alert = {
    id: randomId('alrt', 6),
    dedupKey,
    severity,
    title,
    details,
    createdAt: new Date(nowMs).toISOString(),
  };
  store.state.alerts.push(alert);
  if (store.state.alerts.length > 500) {
    store.state.alerts = store.state.alerts.slice(-500);
  }
  return alert;
}

function runContinuityRadarSweep(store, { nowIso = null, actor = 'system' } = {}) {
  const nowMs = nowIso ? new Date(nowIso).getTime() : Date.now();
  const createdAlerts = [];

  for (const agr of store.state.agreements) {
    if (agr.status !== 'active') continue;
    const deposits = store.state.deposits
      .filter((d) => d.agreementId === agr.id)
      .sort((a, b) => new Date(b.depositedAt).getTime() - new Date(a.depositedAt).getTime());
    const latest = deposits[0];

    if (!latest) {
      const a = emitAlertWithCooldown(
        store,
        `no_deposit:${agr.id}`,
        'CRITICAL',
        `Agreement '${agr.name}' has no escrow deposit`,
        { agreementId: agr.id },
        nowMs
      );
      if (a) createdAlerts.push(a);
      continue;
    }

    const ageDays = Math.floor((nowMs - new Date(latest.depositedAt).getTime()) / 86400000);
    if (ageDays > agr.depositCadenceDays) {
      const a = emitAlertWithCooldown(
        store,
        `cadence_overdue:${agr.id}`,
        'HIGH',
        `Deposit overdue for '${agr.name}' (${ageDays}d > ${agr.depositCadenceDays}d SLA)`,
        { agreementId: agr.id, latestDepositId: latest.id, ageDays, cadenceDays: agr.depositCadenceDays },
        nowMs
      );
      if (a) createdAlerts.push(a);
    } else if (ageDays >= Math.max(1, agr.depositCadenceDays - 10)) {
      const a = emitAlertWithCooldown(
        store,
        `cadence_soon:${agr.id}`,
        'MEDIUM',
        `Upcoming deposit deadline for '${agr.name}' (${agr.depositCadenceDays - ageDays}d remaining)`,
        { agreementId: agr.id, latestDepositId: latest.id, daysRemaining: agr.depositCadenceDays - ageDays },
        nowMs
      );
      if (a) createdAlerts.push(a);
    }

    if (latest.verificationStatus === 'PENDING_VERIFICATION' && ageDays >= 7) {
      const a = emitAlertWithCooldown(
        store,
        `unverified_stale:${latest.id}`,
        'HIGH',
        `Deposit ${latest.depositNumber} awaiting independent verification for ${ageDays}d`,
        { agreementId: agr.id, depositId: latest.id },
        nowMs
      );
      if (a) createdAlerts.push(a);
    }
  }

  for (const rel of store.state.releaseRequests) {
    if (rel.status === 'PENDING_NOTICE' && nowMs >= new Date(rel.noticeDeadlineAt).getTime()) {
      const a = emitAlertWithCooldown(
        store,
        `release_window_elapsed:${rel.id}`,
        'CRITICAL',
        `Statutory dispute window elapsed for ${rel.releaseNumber} — ready for release determination`,
        { releaseId: rel.id, agreementId: rel.agreementId, beneficiaryId: rel.beneficiaryId },
        nowMs
      );
      if (a) createdAlerts.push(a);
    }
  }

  for (const wav of store.state.waivers) {
    if (wav.status === 'APPROVED' && wav.expiresAt) {
      const remainingDays = Math.ceil((new Date(wav.expiresAt).getTime() - nowMs) / 86400000);
      if (remainingDays <= 0) {
        wav.status = 'EXPIRED';
        const a = emitAlertWithCooldown(
          store,
          `waiver_expired:${wav.id}`,
          'HIGH',
          `Escrow waiver ${wav.id} (${wav.waiverType}) expired`,
          { waiverId: wav.id, agreementId: wav.agreementId },
          nowMs
        );
        if (a) createdAlerts.push(a);
      } else if (remainingDays <= 7) {
        const a = emitAlertWithCooldown(
          store,
          `waiver_expiring:${wav.id}`,
          'MEDIUM',
          `Escrow waiver ${wav.id} expires in ${remainingDays}d`,
          { waiverId: wav.id, agreementId: wav.agreementId, remainingDays },
          nowMs
        );
        if (a) createdAlerts.push(a);
      }
    }
  }

  const gate = evaluateContinuityGate(store, { nowIso: new Date(nowMs).toISOString() });
  const verifiedDeposits = store.state.deposits.filter((d) => d.verificationStatus === 'VERIFIED').length;
  const splitCustodyDeposits = store.state.deposits.filter((d) => d.splitCustody && d.splitCustody.enabled).length;
  const totalArrCoveredCents = store.state.beneficiaries
    .filter((b) => b.status === 'active')
    .reduce((sum, b) => sum + (Number(b.arrCoveredCents) || 0), 0);

  const postureCert = signCertificate(
    'ESPS1',
    {
      workspaceName: store.state.workspaceName,
      readinessScore: gate.score,
      verdict: gate.verdict,
      activeAgreements: store.state.agreements.filter((a) => a.status === 'active').length,
      activeBeneficiaries: store.state.beneficiaries.filter((b) => b.status === 'active').length,
      totalDeposits: store.state.deposits.length,
      verifiedDeposits,
      splitCustodyDeposits,
      totalArrCoveredCents,
      openReleaseRequests: store.state.releaseRequests.filter((r) => ['PENDING_NOTICE', 'DISPUTED', 'ARBITRATION_GRANTED'].includes(r.status)).length,
      sweptAt: new Date(nowMs).toISOString(),
      sweptBy: actorLabel(actor),
    },
    store.state.signingKeys.active
  );

  store.state.postureCerts.push(postureCert);
  if (store.state.postureCerts.length > 50) {
    store.state.postureCerts = store.state.postureCerts.slice(-50);
  }

  store.appendAudit({
    action: 'radar.sweep_completed',
    actor,
    resourceType: 'workspace',
    resourceId: 'radar',
    details: {
      readinessScore: gate.score,
      verdict: gate.verdict,
      newAlerts: createdAlerts.length,
      postureCertId: postureCert.certId,
    },
  });
  store.save();

  return {
    sweptAt: new Date(nowMs).toISOString(),
    readinessScore: gate.score,
    verdict: gate.verdict,
    newAlertsCount: createdAlerts.length,
    newAlerts: createdAlerts,
    gate,
    postureCertificate: postureCert,
  };
}

module.exports = {
  runContinuityRadarSweep,
};
