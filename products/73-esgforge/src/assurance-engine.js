'use strict';

const crypto = require('node:crypto');
const {
  appendAudit,
  signCertificate,
  sha256Hex,
  actorLabel,
  hashPin,
  verifyPin,
  issuePortalToken,
} = require('./security');
const { getEntity, summarizeInventory } = require('./carbon-ledger-engine');
const { evaluateSbtiTrajectory, summarizeSuppliers } = require('./target-engine');
const { listVaultArtifacts } = require('./vault-engine');

function ensureAssuranceState(state) {
  if (!Array.isArray(state.periodLocks)) state.periodLocks = [];
  if (!Array.isArray(state.disclosures)) state.disclosures = [];
  if (!Array.isArray(state.waivers)) state.waivers = [];
  if (!Array.isArray(state.radarSweeps)) state.radarSweeps = [];
  if (!Array.isArray(state.rfpQuestions)) state.rfpQuestions = [];
  if (!Array.isArray(state.portalInvites)) state.portalInvites = [];
  if (!Array.isArray(state.buyerQuestions)) state.buyerQuestions = [];
  return state;
}

/**
 * Evaluates CSRD (ESRS E1) & ISSB IFRS S2 Disclosure Readiness Matrix.
 */
function evaluateCsrdReadiness(state, entityId, period = 'FY2026') {
  ensureAssuranceState(state);
  const entity = getEntity(state, entityId);
  const inv = summarizeInventory(state, { entityId, period });
  const traj = evaluateSbtiTrajectory(state, entityId, period);
  const sup = summarizeSuppliers(state, entityId);
  const vaultArts = listVaultArtifacts(state, { entityId, period }).filter((a) => !a.shredded);
  const lock = state.periodLocks.find((l) => l.entityId === entityId && l.period === period);
  const activeWaivers = state.waivers.filter(
    (w) =>
      w.entityId === entityId &&
      w.status === 'APPROVED' &&
      (!w.expiresAt || Date.parse(w.expiresAt) > Date.now())
  );

  const checks = [
    {
      code: 'ESRS_E1_6_DUAL_SCOPE2',
      framework: 'CSRD ESRS E1-6 / GHG Protocol',
      title: 'Scope 1, 2 (Location + Market Dual-Reporting) & Scope 3 Complete',
      passed: inv.scope1Grams >= 0 && inv.scope2LocationGrams > 0 && inv.scope3Grams > 0,
      blocking: true,
      detail: `S1=${inv.scope1Tonnes}t, S2-Loc=${inv.scope2LocationTonnes}t, S2-Mkt=${inv.scope2MarketTonnes}t, S3=${inv.scope3Tonnes}t`,
    },
    {
      code: 'ESRS_E1_5_REC_TRACEABILITY',
      framework: 'CSRD ESRS E1-5 / GHG Scope 2 Guidance',
      title: 'Market-Boundary Matched REC/GO Retirement Traceability',
      passed: inv.scope2KwhTotal === 0 || inv.recCoverageBps >= 2500,
      blocking: false,
      detail: `REC coverage ${(inv.recCoverageBps / 100).toFixed(1)}% (${inv.scope2MatchedRecKwh}/${inv.scope2KwhTotal} kWh)`,
    },
    {
      code: 'ISSB_S2_DATA_QUALITY',
      framework: 'ISSB IFRS S2 / PCAF',
      title: 'Weighted Data Quality Score (DQS <= 3.50)',
      passed:
        (inv.activityCount > 0 && inv.weightedDqsX100 <= 350) ||
        activeWaivers.some((w) => w.waiverType === 'DQS_METHODOLOGY'),
      blocking: true,
      detail: `Weighted DQS=${inv.weightedDqs.toFixed(2)} (threshold <= 3.50)`,
    },
    {
      code: 'CSRD_EVIDENCE_VAULT',
      framework: 'CSRD Limited Assurance (ISAE 3000)',
      title: 'Encrypted Primary Utility/Cloud/REC Evidence Artifacts Retained',
      passed: vaultArts.length > 0 && inv.evidenceCoverageBps >= 4000,
      blocking: true,
      detail: `${vaultArts.length} active vault artifacts, ${(inv.evidenceCoverageBps / 100).toFixed(1)}% activity coverage`,
    },
    {
      code: 'ESRS_E1_4_SBTI_TRAJECTORY',
      framework: 'CSRD ESRS E1-4 / SBTi 1.5C',
      title: 'GHG Reduction Trajectory On-Track or Approved Mitigation Plan',
      passed:
        traj.status !== 'OFF_TRACK' ||
        traj.plannedAbatementGrams >= Math.max(0, traj.varianceGrams) ||
        activeWaivers.some((w) => w.waiverType === 'TARGET_VARIANCE'),
      blocking: false,
      detail: `Status=${traj.status}, variance=${traj.varianceTonnes}t, planned abatement=${traj.plannedAbatementTonnes}t`,
    },
    {
      code: 'GHG_CH5_BASE_YEAR_INTEGRITY',
      framework: 'GHG Protocol Ch. 5',
      title: 'No Unresolved >=5% Base-Year Recalculation Trigger',
      passed: !traj.baseYearRecalcRequired,
      blocking: true,
      detail: `Structural impact ${(traj.structuralImpactBps / 100).toFixed(2)}% (materiality threshold 5.00%)`,
    },
    {
      code: 'ISSB_S2_SUPPLIER_ENGAGEMENT',
      framework: 'ISSB IFRS S2 / EcoVadis',
      title: 'Scope 3 Supplier Primary-Data Engagement (>= 30% Spend)',
      passed: sup.supplierCount === 0 || sup.primarySpendCoverageBps >= 3000,
      blocking: false,
      detail: `${(sup.primarySpendCoverageBps / 100).toFixed(1)}% spend with primary verified data`,
    },
    {
      code: 'ISAE3000_PERIOD_ASSURANCE',
      framework: 'ISAE 3000 / ISO 14064-3',
      title: 'Dual-Control Period Inventory Assurance Lock (ESGG1)',
      passed: Boolean(lock && lock.status === 'LOCKED'),
      blocking: false,
      detail: lock ? `Period lock status: ${lock.status}` : 'Period not yet locked for assurance',
    },
  ];

  const passedCount = checks.filter((c) => c.passed).length;
  const readinessScoreBps = Math.round((passedCount * 10000) / checks.length);
  const blockingFailures = checks.filter((c) => c.blocking && !c.passed);
  const warnings = checks.filter((c) => !c.blocking && !c.passed);

  let status = 'READY';
  if (blockingFailures.length > 0) status = 'BLOCKED';
  else if (warnings.length > 0) status = 'WARNING';

  return {
    entityId,
    entityName: entity.name,
    period,
    status,
    readinessScoreBps,
    passedCount,
    totalChecks: checks.length,
    blockingFailures: blockingFailures.map((c) => c.code),
    warnings: warnings.map((c) => c.code),
    checks,
    inventory: inv,
    trajectory: traj,
    supplierSummary: {
      supplierCount: sup.supplierCount,
      primarySpendCoverageBps: sup.primarySpendCoverageBps,
      sbtiSpendCoverageBps: sup.sbtiSpendCoverageBps,
    },
  };
}

/**
 * Dual-Control Strict SoD GHG Period Close & Assurance Lock (ESGG1)
 */
function initiatePeriodLock(state, input, actor = 'system') {
  ensureAssuranceState(state);
  const entity = getEntity(state, String(input.entityId || '').trim());
  const period = String(input.period || 'FY2026').trim();
  const existing = state.periodLocks.find((l) => l.entityId === entity.id && l.period === period);
  if (existing && existing.status === 'LOCKED') {
    const err = new Error(`Period ${period} for ${entity.id} is already locked and assured`);
    err.status = 409;
    err.code = 'PERIOD_ALREADY_LOCKED';
    throw err;
  }
  const inv = summarizeInventory(state, { entityId: entity.id, period });
  if (inv.activityCount === 0) {
    const err = new Error(`Cannot initiate assurance lock on empty period ${period}`);
    err.status = 422;
    err.code = 'EMPTY_PERIOD_INVENTORY';
    throw err;
  }
  const digest = sha256Hex({
    entityId: entity.id,
    period,
    scope1Grams: inv.scope1Grams,
    scope2LocationGrams: inv.scope2LocationGrams,
    scope2MarketGrams: inv.scope2MarketGrams,
    scope3Grams: inv.scope3Grams,
    activityCount: inv.activityCount,
  });

  if (existing) {
    existing.status = 'PENDING_ASSURANCE';
    existing.inventoryDigest = digest;
    existing.preparedBy = actorLabel(actor);
    existing.preparedAt = new Date().toISOString();
    existing.snapshot = inv;
    appendAudit(state, {
      action: 'period_lock.initiated',
      actor,
      entityId: entity.id,
      targetId: existing.id,
      details: { period, inventoryDigest: digest },
    });
    return existing;
  }

  const lock = {
    id: `plk_${crypto.randomBytes(5).toString('hex')}`,
    entityId: entity.id,
    period,
    status: 'PENDING_ASSURANCE',
    assuranceStandard: String(input.assuranceStandard || 'ISO_14064_3_LIMITED').toUpperCase(),
    inventoryDigest: digest,
    snapshot: inv,
    preparedBy: actorLabel(actor),
    preparedAt: new Date().toISOString(),
    assuredBy: null,
    assuredAt: null,
    certificate: null,
  };
  state.periodLocks.push(lock);
  appendAudit(state, {
    action: 'period_lock.initiated',
    actor,
    entityId: entity.id,
    targetId: lock.id,
    details: { period, inventoryDigest: digest },
  });
  return lock;
}

function approvePeriodLock(state, lockId, input = {}, actor = 'system') {
  ensureAssuranceState(state);
  const lock = state.periodLocks.find((l) => l.id === lockId);
  if (!lock) {
    const err = new Error(`Period lock not found: ${lockId}`);
    err.status = 404;
    err.code = 'PERIOD_LOCK_NOT_FOUND';
    throw err;
  }
  if (lock.status === 'LOCKED') {
    const err = new Error('Period lock is already finalized');
    err.status = 409;
    err.code = 'PERIOD_ALREADY_LOCKED';
    throw err;
  }
  const reviewer = actorLabel(actor);
  if (reviewer === lock.preparedBy) {
    const err = new Error('Strict Separation of Duties violation: preparer cannot self-assure GHG inventory lock');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const inv = summarizeInventory(state, { entityId: lock.entityId, period: lock.period });
  const cert = signCertificate(state, 'ESGG1', {
    lockId: lock.id,
    entityId: lock.entityId,
    period: lock.period,
    assuranceStandard: lock.assuranceStandard,
    preparedBy: lock.preparedBy,
    assuredBy: reviewer,
    inventoryDigest: lock.inventoryDigest,
    scope1Grams: inv.scope1Grams,
    scope2LocationGrams: inv.scope2LocationGrams,
    scope2MarketGrams: inv.scope2MarketGrams,
    scope3Grams: inv.scope3Grams,
    totalMarketGrams: inv.totalMarketGrams,
    recCoverageBps: inv.recCoverageBps,
    weightedDqsX100: inv.weightedDqsX100,
    notes: String(input.notes || 'Limited assurance verified per ISO 14064-3 / GHG Protocol'),
  });

  lock.status = 'LOCKED';
  lock.assuredBy = reviewer;
  lock.assuredAt = new Date().toISOString();
  lock.certificate = cert;

  appendAudit(state, {
    action: 'period_lock.assured',
    actor,
    entityId: lock.entityId,
    targetId: lock.id,
    details: { period: lock.period, kid: cert.kid, payloadSha256: cert.payloadSha256 },
  });
  return lock;
}

/**
 * Dual-Control Strict SoD CSRD / ISSB S2 External Disclosure Certification (ESGC1)
 */
function requestDisclosureCertification(state, input, actor = 'system') {
  ensureAssuranceState(state);
  const entity = getEntity(state, String(input.entityId || '').trim());
  const period = String(input.period || 'FY2026').trim();
  const framework = String(input.framework || 'CSRD_ESRS_E1_ISSB_S2').toUpperCase();
  const readiness = evaluateCsrdReadiness(state, entity.id, period);
  if (readiness.status === 'BLOCKED') {
    const err = new Error(`Cannot certify disclosure while blocking readiness checks fail: ${readiness.blockingFailures.join(', ')}`);
    err.status = 422;
    err.code = 'DISCLOSURE_BLOCKED_BY_READINESS';
    throw err;
  }

  const disc = {
    id: `dsc_${crypto.randomBytes(5).toString('hex')}`,
    entityId: entity.id,
    period,
    framework,
    status: 'PENDING_SIGNOFF',
    readinessScoreBps: readiness.readinessScoreBps,
    requestedBy: actorLabel(actor),
    requestedAt: new Date().toISOString(),
    certifiedBy: null,
    certifiedAt: null,
    certificate: null,
  };
  state.disclosures.push(disc);
  appendAudit(state, {
    action: 'disclosure.requested',
    actor,
    entityId: entity.id,
    targetId: disc.id,
    details: { period, framework, readinessScoreBps: disc.readinessScoreBps },
  });
  return disc;
}

function certifyDisclosure(state, disclosureId, input = {}, actor = 'system') {
  ensureAssuranceState(state);
  const disc = state.disclosures.find((d) => d.id === disclosureId);
  if (!disc) {
    const err = new Error(`Disclosure request not found: ${disclosureId}`);
    err.status = 404;
    err.code = 'DISCLOSURE_NOT_FOUND';
    throw err;
  }
  if (disc.status === 'CERTIFIED') {
    const err = new Error('Disclosure is already certified');
    err.status = 409;
    err.code = 'DISCLOSURE_ALREADY_CERTIFIED';
    throw err;
  }
  const certifier = actorLabel(actor);
  if (certifier === disc.requestedBy) {
    const err = new Error('Strict Separation of Duties violation: requester cannot self-certify CSRD/ISSB disclosure');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const readiness = evaluateCsrdReadiness(state, disc.entityId, disc.period);
  const cert = signCertificate(state, 'ESGC1', {
    disclosureId: disc.id,
    entityId: disc.entityId,
    period: disc.period,
    framework: disc.framework,
    readinessScoreBps: readiness.readinessScoreBps,
    requestedBy: disc.requestedBy,
    certifiedBy: certifier,
    totalLocationGrams: readiness.inventory.totalLocationGrams,
    totalMarketGrams: readiness.inventory.totalMarketGrams,
    recCoverageBps: readiness.inventory.recCoverageBps,
    sbtiStatus: readiness.trajectory.status,
    assuranceStatement: String(input.assuranceStatement || 'Certified for Enterprise RFP, CSRD ESRS E1 & ISSB IFRS S2'),
  });

  disc.status = 'CERTIFIED';
  disc.certifiedBy = certifier;
  disc.certifiedAt = new Date().toISOString();
  disc.certificate = cert;

  appendAudit(state, {
    action: 'disclosure.certified',
    actor,
    entityId: disc.entityId,
    targetId: disc.id,
    details: { framework: disc.framework, kid: cert.kid, payloadSha256: cert.payloadSha256 },
  });
  return disc;
}

/**
 * Dual-Control Policy / Methodology Exclusion Waiver (ESGW1)
 */
function requestWaiver(state, input, actor = 'system') {
  ensureAssuranceState(state);
  const entity = getEntity(state, String(input.entityId || '').trim());
  const waiverType = String(input.waiverType || 'DQS_METHODOLOGY').toUpperCase();
  const reason = String(input.reason || '').trim();
  if (!reason) {
    const err = new Error('Waiver justification reason is required');
    err.status = 400;
    err.code = 'MISSING_WAIVER_REASON';
    throw err;
  }
  const ttlDays = Math.min(365, Math.max(1, Number(input.ttlDays || 90)));
  const waiver = {
    id: `wav_${crypto.randomBytes(5).toString('hex')}`,
    entityId: entity.id,
    waiverType, // DQS_METHODOLOGY | TARGET_VARIANCE | SCOPE3_EXCLUSION
    reason,
    ttlDays,
    status: 'PENDING_APPROVAL',
    requestedBy: actorLabel(actor),
    requestedAt: new Date().toISOString(),
    approvedBy: null,
    approvedAt: null,
    expiresAt: null,
    certificate: null,
  };
  state.waivers.push(waiver);
  appendAudit(state, {
    action: 'waiver.requested',
    actor,
    entityId: entity.id,
    targetId: waiver.id,
    details: { waiverType, ttlDays },
  });
  return waiver;
}

function approveWaiver(state, waiverId, actor = 'system') {
  ensureAssuranceState(state);
  const waiver = state.waivers.find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error(`Waiver not found: ${waiverId}`);
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  if (waiver.status === 'APPROVED') {
    const err = new Error('Waiver is already approved');
    err.status = 409;
    err.code = 'WAIVER_ALREADY_APPROVED';
    throw err;
  }
  const approver = actorLabel(actor);
  if (approver === waiver.requestedBy) {
    const err = new Error('Strict Separation of Duties violation: requester cannot self-approve waiver');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }
  const expiresAt = new Date(Date.now() + waiver.ttlDays * 86400 * 1000).toISOString();
  const cert = signCertificate(state, 'ESGW1', {
    waiverId: waiver.id,
    entityId: waiver.entityId,
    waiverType: waiver.waiverType,
    reason: waiver.reason,
    requestedBy: waiver.requestedBy,
    approvedBy: approver,
    expiresAt,
  });

  waiver.status = 'APPROVED';
  waiver.approvedBy = approver;
  waiver.approvedAt = new Date().toISOString();
  waiver.expiresAt = expiresAt;
  waiver.certificate = cert;

  appendAudit(state, {
    action: 'waiver.approved',
    actor,
    entityId: waiver.entityId,
    targetId: waiver.id,
    details: { waiverType: waiver.waiverType, expiresAt, kid: cert.kid },
  });
  return waiver;
}

/**
 * 24-Hour Cooldown Carbon & Compliance Radar Sweep (ESGP1)
 */
function runRadarSweep(state, input = {}, actor = 'system', isSuperAdmin = false) {
  ensureAssuranceState(state);
  const entityId = String(input.entityId || 'ent_us_hq').trim();
  const entity = getEntity(state, entityId);
  const period = String(input.period || 'FY2026').trim();
  const force = Boolean(input.force);

  const lastSweep = state.radarSweeps
    .filter((s) => s.entityId === entity.id)
    .sort((a, b) => Date.parse(b.ts) - Date.parse(a.ts))[0];

  const cooldownMs = 24 * 3600 * 1000;
  if (lastSweep && Date.now() - Date.parse(lastSweep.ts) < cooldownMs && !(force && isSuperAdmin)) {
    const err = new Error('Radar sweep is in 24-hour cooldown window (use Super Admin force override if urgent)');
    err.status = 429;
    err.code = 'RADAR_COOLDOWN_ACTIVE';
    throw err;
  }

  const readiness = evaluateCsrdReadiness(state, entity.id, period);
  const alerts = [];
  if (readiness.trajectory.status === 'OFF_TRACK') {
    alerts.push({ severity: 'HIGH', code: 'SBTI_OFF_TRACK', message: `Emissions exceed SBTi budget by ${readiness.trajectory.varianceTonnes} tCO2e` });
  }
  if (readiness.trajectory.baseYearRecalcRequired) {
    alerts.push({ severity: 'HIGH', code: 'BASE_YEAR_RECALC_TRIGGERED', message: 'Structural change >= 5% materiality threshold requires base-year restatement' });
  }
  if (readiness.inventory.weightedDqsX100 > 350) {
    alerts.push({ severity: 'MEDIUM', code: 'LOW_DATA_QUALITY', message: `Weighted DQS ${readiness.inventory.weightedDqs} exceeds 3.50 threshold` });
  }
  if (readiness.inventory.evidenceCoverageBps < 5000) {
    alerts.push({ severity: 'MEDIUM', code: 'EVIDENCE_GAP', message: 'Less than 50% of activities have linked vault evidence' });
  }

  const cert = signCertificate(state, 'ESGP1', {
    entityId: entity.id,
    period,
    status: readiness.status,
    readinessScoreBps: readiness.readinessScoreBps,
    totalMarketGrams: readiness.inventory.totalMarketGrams,
    recCoverageBps: readiness.inventory.recCoverageBps,
    weightedDqsX100: readiness.inventory.weightedDqsX100,
    alertCount: alerts.length,
    sweptBy: actorLabel(actor),
  });

  const sweep = {
    id: `swp_${crypto.randomBytes(5).toString('hex')}`,
    entityId: entity.id,
    period,
    status: readiness.status,
    readinessScoreBps: readiness.readinessScoreBps,
    alerts,
    forced: force && isSuperAdmin,
    sweptBy: actorLabel(actor),
    ts: new Date().toISOString(),
    certificate: cert,
  };
  state.radarSweeps.push(sweep);
  appendAudit(state, {
    action: 'radar.sweep_executed',
    actor,
    entityId: entity.id,
    targetId: sweep.id,
    details: { status: sweep.status, alertCount: alerts.length, kid: cert.kid },
  });
  return sweep;
}

/**
 * Dynamic Enterprise RFP / EcoVadis Questionnaire Auto-Responder
 */
function hydrateRfpAnswers(state, entityId, period = 'FY2026') {
  ensureAssuranceState(state);
  const readiness = evaluateCsrdReadiness(state, entityId, period);
  const inv = readiness.inventory;
  const traj = readiness.trajectory;
  const latestCert =
    state.disclosures
      .filter((d) => d.entityId === entityId && d.status === 'CERTIFIED')
      .slice(-1)[0] ||
    state.periodLocks
      .filter((l) => l.entityId === entityId && l.status === 'LOCKED')
      .slice(-1)[0] ||
    null;

  const vars = {
    entityName: readiness.entityName,
    period,
    scope1Tonnes: inv.scope1Tonnes,
    scope2LocationTonnes: inv.scope2LocationTonnes,
    scope2MarketTonnes: inv.scope2MarketTonnes,
    scope3Tonnes: inv.scope3Tonnes,
    totalMarketTonnes: inv.totalMarketTonnes,
    recCoveragePct: (inv.recCoverageBps / 100).toFixed(1),
    weightedDqs: inv.weightedDqs.toFixed(2),
    sbtiStatus: traj.status,
    baseYear: traj.baseYear,
    readinessPct: (readiness.readinessScoreBps / 100).toFixed(1),
    assuranceStatus: latestCert ? 'CRYPTOGRAPHICALLY_ASSURED' : 'IN_PREPARATION',
  };

  return state.rfpQuestions.map((q) => {
    const hydratedAnswer = String(q.templateAnswer || '').replace(/\{\{([a-zA-Z0-9_]+)\}\}/g, (_, k) =>
      Object.prototype.hasOwnProperty.call(vars, k) ? String(vars[k]) : ''
    );
    return {
      id: q.id,
      framework: q.framework,
      category: q.category,
      question: q.question,
      answer: hydratedAnswer,
      verified: Boolean(latestCert),
    };
  });
}

/**
 * Zero-Leakage External Enterprise Buyer RFP Portal Invites & Authentication
 */
function createPortalInvite(state, input, actor = 'system') {
  ensureAssuranceState(state);
  const entity = getEntity(state, String(input.entityId || '').trim());
  const buyerCompany = String(input.buyerCompany || '').trim();
  const buyerEmail = String(input.buyerEmail || '').trim();
  const pin = String(input.pin || '').trim();
  if (!buyerCompany || !buyerEmail || pin.length < 6) {
    const err = new Error('buyerCompany, buyerEmail, and PIN (min 6 chars) are required');
    err.status = 400;
    err.code = 'INVALID_PORTAL_INVITE';
    throw err;
  }
  const invite = {
    id: input.id || `inv_${crypto.randomBytes(5).toString('hex')}`,
    entityId: entity.id,
    period: String(input.period || 'FY2026').trim(),
    buyerCompany,
    buyerEmail,
    rfpReference: String(input.rfpReference || 'ENTERPRISE-RFP').trim(),
    pinHash: hashPin(pin),
    revoked: false,
    issuedJtis: [],
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };
  state.portalInvites.push(invite);
  appendAudit(state, {
    action: 'portal.invite_created',
    actor,
    entityId: entity.id,
    targetId: invite.id,
    details: { buyerCompany, buyerEmail, period: invite.period, rfpReference: invite.rfpReference },
  });
  return {
    id: invite.id,
    entityId: invite.entityId,
    period: invite.period,
    buyerCompany: invite.buyerCompany,
    buyerEmail: invite.buyerEmail,
    rfpReference: invite.rfpReference,
    revoked: invite.revoked,
    createdAt: invite.createdAt,
  };
}

function authenticatePortalInvite(state, inviteId, pin) {
  ensureAssuranceState(state);
  const invite = state.portalInvites.find((i) => i.id === inviteId);
  if (!invite || invite.revoked) {
    const err = new Error('Portal invite not found or revoked');
    err.status = 401;
    err.code = 'PORTAL_AUTH_FAILED';
    throw err;
  }
  if (!verifyPin(pin, invite.pinHash)) {
    const err = new Error('Invalid portal access PIN');
    err.status = 401;
    err.code = 'PORTAL_AUTH_FAILED';
    throw err;
  }
  const issued = issuePortalToken(state, {
    inviteId: invite.id,
    entityId: invite.entityId,
    period: invite.period,
    buyerCompany: invite.buyerCompany,
    buyerEmail: invite.buyerEmail,
  });
  invite.issuedJtis.push(issued.jti);
  appendAudit(state, {
    action: 'portal.buyer_authenticated',
    actor: invite.buyerEmail,
    entityId: invite.entityId,
    targetId: invite.id,
    details: { buyerCompany: invite.buyerCompany, jti: issued.jti },
  });
  return {
    token: issued.token,
    jti: issued.jti,
    expiresAt: issued.expiresAt,
    invite: {
      id: invite.id,
      entityId: invite.entityId,
      period: invite.period,
      buyerCompany: invite.buyerCompany,
      rfpReference: invite.rfpReference,
    },
  };
}

function revokePortalAccess(state, input, actor = 'system') {
  ensureAssuranceState(state);
  const revokedJtis = [];
  if (input.jti) {
    if (!state.security.revokedPortalJtis.includes(input.jti)) {
      state.security.revokedPortalJtis.push(input.jti);
    }
    revokedJtis.push(input.jti);
  }
  if (input.inviteId) {
    const invite = state.portalInvites.find((i) => i.id === input.inviteId);
    if (invite) {
      invite.revoked = true;
      for (const jti of invite.issuedJtis || []) {
        if (!state.security.revokedPortalJtis.includes(jti)) {
          state.security.revokedPortalJtis.push(jti);
        }
        revokedJtis.push(jti);
      }
    }
  }
  appendAudit(state, {
    action: 'portal.access_revoked',
    actor,
    targetId: input.inviteId || input.jti || 'unknown',
    details: { revokedJtis },
  });
  return { revoked: true, revokedJtis };
}

/**
 * Zero-Leakage Buyer Dossier — strictly strips internal spend, raw bills, internal waivers,
 * internal carbon prices, and other entities.
 */
function buildBuyerPortalDossier(state, claims) {
  ensureAssuranceState(state);
  const readiness = evaluateCsrdReadiness(state, claims.entityId, claims.period);
  const inv = readiness.inventory;
  const traj = readiness.trajectory;
  const lock = state.periodLocks.find(
    (l) => l.entityId === claims.entityId && l.period === claims.period && l.status === 'LOCKED'
  );
  const disc = state.disclosures
    .filter((d) => d.entityId === claims.entityId && d.period === claims.period && d.status === 'CERTIFIED')
    .slice(-1)[0];

  const rfpAnswers = hydrateRfpAnswers(state, claims.entityId, claims.period);
  const questions = state.buyerQuestions.filter((q) => q.inviteId === claims.inviteId);

  return {
    buyerCompany: claims.buyerCompany,
    entityId: claims.entityId,
    entityName: readiness.entityName,
    period: claims.period,
    csrdReadinessStatus: readiness.status,
    readinessScoreBps: readiness.readinessScoreBps,
    ghgSummary: {
      scope1Tonnes: inv.scope1Tonnes,
      scope2LocationTonnes: inv.scope2LocationTonnes,
      scope2MarketTonnes: inv.scope2MarketTonnes,
      scope3Tonnes: inv.scope3Tonnes,
      totalLocationTonnes: inv.totalLocationTonnes,
      totalMarketTonnes: inv.totalMarketTonnes,
      recCoverageBps: inv.recCoverageBps,
      weightedDqs: inv.weightedDqs,
      tonnesPerMillionUsdArr: inv.intensity.tonnesPerMillionUsdArr,
      tonnesPerFte: inv.intensity.tonnesPerFte,
    },
    sbtiTrajectory: {
      pathway: traj.pathway,
      baseYear: traj.baseYear,
      status: traj.status,
      annualReductionBps: traj.annualReductionBps,
    },
    certificates: {
      inventoryAssuranceCert: lock && lock.certificate ? lock.certificate.token : null,
      csrdDisclosureCert: disc && disc.certificate ? disc.certificate.token : null,
    },
    rfpAnswers,
    buyerQuestions: questions,
  };
}

function submitBuyerQuestion(state, claims, text) {
  ensureAssuranceState(state);
  const msg = String(text || '').trim();
  if (!msg) {
    const err = new Error('Question text cannot be empty');
    err.status = 400;
    err.code = 'EMPTY_QUESTION';
    throw err;
  }
  const q = {
    id: `bq_${crypto.randomBytes(5).toString('hex')}`,
    inviteId: claims.inviteId,
    entityId: claims.entityId,
    buyerCompany: claims.buyerCompany,
    buyerEmail: claims.buyerEmail,
    question: msg,
    status: 'OPEN',
    createdAt: new Date().toISOString(),
  };
  state.buyerQuestions.push(q);
  appendAudit(state, {
    action: 'portal.buyer_question_submitted',
    actor: claims.buyerEmail,
    entityId: claims.entityId,
    targetId: q.id,
    details: { buyerCompany: claims.buyerCompany },
  });
  return q;
}

/**
 * Procurement / Enterprise RFP Sustainability Gate
 */
function evaluateRfpGate(state, entityId, period = 'FY2026', options = {}) {
  const minReadinessBps = Number(options.minReadinessBps ?? 7500);
  const requireAssuredLock = Boolean(options.requireAssuredLock);
  const readiness = evaluateCsrdReadiness(state, entityId, period);
  const lock = state.periodLocks.find(
    (l) => l.entityId === entityId && l.period === period && l.status === 'LOCKED'
  );

  const reasons = [];
  if (readiness.status === 'BLOCKED') {
    reasons.push(`BLOCKING_CHECKS_FAILED:${readiness.blockingFailures.join(',')}`);
  }
  if (readiness.readinessScoreBps < minReadinessBps) {
    reasons.push(`READINESS_BELOW_THRESHOLD:${readiness.readinessScoreBps}<${minReadinessBps}`);
  }
  if (requireAssuredLock && !lock) {
    reasons.push('ASSURED_PERIOD_LOCK_REQUIRED');
  }

  return {
    allowed: reasons.length === 0,
    entityId,
    period,
    status: readiness.status,
    readinessScoreBps: readiness.readinessScoreBps,
    minReadinessBps,
    assuredLocked: Boolean(lock),
    reasons,
  };
}

module.exports = {
  ensureAssuranceState,
  evaluateCsrdReadiness,
  initiatePeriodLock,
  approvePeriodLock,
  requestDisclosureCertification,
  certifyDisclosure,
  requestWaiver,
  approveWaiver,
  runRadarSweep,
  hydrateRfpAnswers,
  createPortalInvite,
  authenticatePortalInvite,
  revokePortalAccess,
  buildBuyerPortalDossier,
  submitBuyerQuestion,
  evaluateRfpGate,
};
