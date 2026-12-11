'use strict';

const { randomId, signCertificate, actorLabel } = require('./security');
const { parseIsoDate, getActive409a, getOptionPoolSummary } = require('./equity-engine');

function runRadarSweep(store, { nowIso = null, actor = 'system' } = {}) {
  const now = parseIsoDate(nowIso || new Date().toISOString());
  const nowMs = now.getTime();
  const alerts = [];

  // 1. 409A Valuation freshness check
  const v409 = getActive409a(store, now.toISOString());
  if (!v409.valid) {
    alerts.push({
      id: randomId('alrt', 5),
      severity: 'critical',
      code: `VALUATION_${v409.reason}`,
      title: '409A Safe-Harbor Valuation Required',
      detail: `Active 409A status is invalid (${v409.reason}). New ISO/NSO option grants are blocked under IRC §409A.`,
      resourceType: 'valuation_409a',
      resourceId: v409.valuation ? v409.valuation.id : '',
    });
  } else if (v409.daysRemaining <= 30) {
    alerts.push({
      id: randomId('alrt', 5),
      severity: 'high',
      code: 'VALUATION_409A_EXPIRING',
      title: `409A Valuation Expiring in ${v409.daysRemaining} Days`,
      detail: `Valuation ${v409.valuation.id} ($${(v409.valuation.fmvPerShareCents / 100).toFixed(2)}/sh) expires on ${v409.valuation.expiresAt.slice(0, 10)}.`,
      resourceType: 'valuation_409a',
      resourceId: v409.valuation.id,
    });
  }

  // 2. Statutory 30-day IRC §83(b) election clock
  for (const h of store.state.holdings) {
    if (h.status !== 'active' || !h.section83bRequired || h.section83bFiled || !h.section83bDeadline) continue;
    const dlMs = parseIsoDate(h.section83bDeadline).getTime();
    const daysLeft = Math.floor((dlMs - nowMs) / (24 * 3600 * 1000));
    if (daysLeft < 0) {
      alerts.push({
        id: randomId('alrt', 5),
        severity: 'high',
        code: 'SECTION_83B_MISSED',
        title: `Missed 83(b) Filing Window (${h.certificateNumber})`,
        detail: `Certificate ${h.certificateNumber} missed its 30-day IRS 83(b) deadline (${h.section83bDeadline.slice(0, 10)}).`,
        resourceType: 'holding',
        resourceId: h.id,
      });
    } else if (daysLeft <= 10) {
      alerts.push({
        id: randomId('alrt', 5),
        severity: 'medium',
        code: 'SECTION_83B_URGENT',
        title: `83(b) Election Due in ${daysLeft} Days (${h.certificateNumber})`,
        detail: `File IRS Section 83(b) election before ${h.section83bDeadline.slice(0, 10)}.`,
        resourceType: 'holding',
        resourceId: h.id,
      });
    }
  }

  // 3. Option pool utilization headroom
  const pool = getOptionPoolSummary(store);
  if (pool.utilizationBps >= 9000) {
    alerts.push({
      id: randomId('alrt', 5),
      severity: 'high',
      code: 'OPTION_POOL_CRITICAL',
      title: `Option Pool ${(pool.utilizationBps / 100).toFixed(1)}% Utilized`,
      detail: `Only ${pool.availableShares.toLocaleString('en-US')} unallocated option shares remain under ${pool.planName}.`,
      resourceType: 'option_pool',
      resourceId: pool.shareClassId || '',
    });
  } else if (pool.utilizationBps >= 8000) {
    alerts.push({
      id: randomId('alrt', 5),
      severity: 'medium',
      code: 'OPTION_POOL_WARNING',
      title: `Option Pool ${(pool.utilizationBps / 100).toFixed(1)}% Utilized`,
      detail: `Plan a board consent & charter expansion before pool exhaustion.`,
      resourceType: 'option_pool',
      resourceId: pool.shareClassId || '',
    });
  }

  // 4. Convertible Note maturity countdown
  for (const c of store.state.convertibles) {
    if (c.status !== 'outstanding' || c.instrumentType !== 'convertible_note' || !c.maturityDate) continue;
    const matMs = parseIsoDate(c.maturityDate).getTime();
    const daysToMat = Math.floor((matMs - nowMs) / (24 * 3600 * 1000));
    if (daysToMat <= 0) {
      alerts.push({
        id: randomId('alrt', 5),
        severity: 'critical',
        code: 'CONVERTIBLE_NOTE_MATURED',
        title: `Convertible Note Matured (${c.name})`,
        detail: `Principal $${(c.principalCents / 100).toLocaleString('en-US')} reached maturity on ${c.maturityDate.slice(0, 10)}.`,
        resourceType: 'convertible',
        resourceId: c.id,
      });
    } else if (daysToMat <= 60) {
      alerts.push({
        id: randomId('alrt', 5),
        severity: 'medium',
        code: 'CONVERTIBLE_NOTE_MATURING_SOON',
        title: `Convertible Note Maturing in ${daysToMat} Days (${c.name})`,
        detail: `Maturity date ${c.maturityDate.slice(0, 10)} approaching.`,
        resourceType: 'convertible',
        resourceId: c.id,
      });
    }
  }

  // 5. Departed employee PTEP expiration radar
  for (const g of store.state.optionGrants) {
    if (!g.terminatedAt || !g.ptepExpiresAt || g.status === 'terminated_closed') continue;
    const expMs = parseIsoDate(g.ptepExpiresAt).getTime();
    const daysLeft = Math.floor((expMs - nowMs) / (24 * 3600 * 1000));
    if (daysLeft >= 0 && daysLeft <= 30) {
      alerts.push({
        id: randomId('alrt', 5),
        severity: 'medium',
        code: 'PTEP_EXPIRING_SOON',
        title: `Option PTEP Window Expiring in ${daysLeft} Days (${g.grantNumber})`,
        detail: `Former holder exercise window closes on ${g.ptepExpiresAt.slice(0, 10)}.`,
        resourceType: 'option_grant',
        resourceId: g.id,
      });
    }
  }

  // 6. Pending Board Consents
  const pendingConsents = store.state.boardConsents.filter((c) => c.status === 'pending');
  if (pendingConsents.length > 0) {
    alerts.push({
      id: randomId('alrt', 5),
      severity: 'low',
      code: 'PENDING_BOARD_CONSENTS',
      title: `${pendingConsents.length} Pending Board Consent Resolution(s)`,
      detail: `Collect remaining director signatures to adopt pending resolutions.`,
      resourceType: 'board_consent',
      resourceId: pendingConsents[0].id,
    });
  }

  // Compute Weighted Cap Table Health Score (0–100)
  let score = 100;
  for (const a of alerts) {
    if (a.severity === 'critical') score -= 25;
    else if (a.severity === 'high') score -= 12;
    else if (a.severity === 'medium') score -= 6;
    else score -= 2;
  }
  const chain = store.verifyAuditChain();
  if (!chain.valid) score -= 40;
  score = Math.max(0, Math.min(100, score));

  const postureCert = signCertificate(
    'CFPS1',
    {
      companyName: store.state.companyName,
      sweptAt: now.toISOString(),
      healthScore: score,
      alertCount: alerts.length,
      criticalCount: alerts.filter((a) => a.severity === 'critical').length,
      auditChainValid: chain.valid,
      auditEntries: chain.totalEntries,
      active409aValid: v409.valid,
      optionPoolUtilizationBps: pool.utilizationBps,
    },
    store.state.signingKeys.active
  );

  store.state.alerts = alerts;
  store.state.postureCerts.push(postureCert);
  if (store.state.postureCerts.length > 50) {
    store.state.postureCerts = store.state.postureCerts.slice(-50);
  }

  store.appendAudit({
    action: 'radar.sweep_completed',
    actor,
    resourceType: 'radar',
    resourceId: postureCert.certId,
    details: { healthScore: score, alertCount: alerts.length, sweptAt: now.toISOString() },
  });
  store.save();

  return {
    sweptAt: now.toISOString(),
    healthScore: score,
    alerts,
    postureCertificate: postureCert,
    auditChainValid: chain.valid,
    sweptBy: actorLabel(actor),
  };
}

module.exports = { runRadarSweep };
