'use strict';

const crypto = require('node:crypto');
const {
  appendAudit,
  signCertificate,
  hashPin,
  verifyPin,
  issuePortalToken,
  verifyPortalToken,
  ensureSigningKeys,
  actorLabel,
} = require('./security');

function computePortfolioSummary(state, importerId = null, allowedImporterIds = null) {
  const scopeFilter = (recImporterId) => {
    if (importerId && recImporterId !== importerId) return false;
    if (Array.isArray(allowedImporterIds) && allowedImporterIds.length > 0 && !allowedImporterIds.includes(recImporterId)) {
      return false;
    }
    return true;
  };

  const importers = (state.importers || []).filter((i) => scopeFilter(i.id));
  const skus = (state.skus || []).filter((s) => scopeFilter(s.importerId));
  const certs = (state.originCertificates || []).filter((c) => scopeFilter(c.importerId));
  const shipments = (state.shipments || []).filter((s) => scopeFilter(s.importerId));
  const waivers = (state.waivers || []).filter((w) => scopeFilter(w.importerId));
  const queries = (state.brokerQueries || []).filter((q) => scopeFilter(q.importerId));
  const vaultArtifacts = ((state.vault && state.vault.artifacts) || []).filter(
    (a) => !a.shredded && scopeFilter(a.importerId)
  );

  const approvedSkus = skus.filter((s) => s.status === 'APPROVED').length;
  const pendingSkus = skus.filter((s) => s.status !== 'APPROVED').length;
  const certifiedOriginCerts = certs.filter((c) => c.status === 'CERTIFIED').length;
  const circumventionAlerts = certs.filter((c) => c.evaluation && c.evaluation.circumventionFlag).length;

  const nowMs = Date.now();
  const expiringOriginCerts30d = certs.filter((c) => {
    if (c.status !== 'CERTIFIED') return false;
    const expMs = new Date(c.validUntil).getTime();
    return expMs >= nowMs && expMs <= nowMs + 30 * 86400 * 1000;
  }).length;

  let totalDutyExposureCents = 0;
  let totalFtaSavingsCents = 0;
  let totalCbamLiabilityCents = 0;
  let totalLandedVolumeCents = 0;
  let certifiedShipments = 0;

  for (const s of shipments) {
    if (s.status === 'CERTIFIED') certifiedShipments++;
    const b = s.simulation && s.simulation.breakdownCents;
    if (b) {
      totalDutyExposureCents += Number(b.totalDutyCents || 0);
      totalFtaSavingsCents += Number(b.ftaDutySavingsCents || 0);
      totalCbamLiabilityCents += Number(b.cbamCents || 0);
      totalLandedVolumeCents += Number(b.totalLandedCostCents || 0);
    }
  }

  const activeWaivers = waivers.filter(
    (w) => w.status === 'APPROVED' && new Date(w.expiresAt).getTime() > nowMs
  ).length;
  const openBrokerQueries = queries.filter((q) => q.status === 'OPEN').length;

  const readinessScore = Math.max(
    0,
    Math.min(
      100,
      100 -
        pendingSkus * 12 -
        circumventionAlerts * 25 -
        expiringOriginCerts30d * 8 -
        openBrokerQueries * 5 -
        ((state.governance && state.governance.auditFreezeActive) ? 20 : 0)
    )
  );

  return {
    importerCount: importers.length,
    totalSkus: skus.length,
    approvedSkus,
    pendingSkus,
    totalOriginCerts: certs.length,
    certifiedOriginCerts,
    expiringOriginCerts30d,
    circumventionAlerts,
    totalShipments: shipments.length,
    certifiedShipments,
    totalDutyExposureCents,
    totalFtaSavingsCents,
    totalCbamLiabilityCents,
    totalLandedVolumeCents,
    activeWaivers,
    openBrokerQueries,
    vaultRecordsCount: vaultArtifacts.length,
    auditFreezeActive: Boolean(state.governance && state.governance.auditFreezeActive),
    readinessScore,
  };
}

function evaluateCustomsGate(state, input = {}) {
  const reasons = [];
  const warnings = [];
  const nowMs = Date.now();

  if (state.governance && state.governance.auditFreezeActive) {
    reasons.push({
      code: 'GLOBAL_AUDIT_FREEZE_ACTIVE',
      message: `Customs Audit Freeze active: ${state.governance.auditFreezeReason || 'CBP Focused Assessment'}`,
    });
  }

  let shipment = null;
  let sku = null;
  let importerId = input.importerId || null;

  if (input.shipmentId) {
    shipment = (state.shipments || []).find((s) => s.id === input.shipmentId || s.entryNumber === input.shipmentId);
    if (!shipment) {
      reasons.push({ code: 'SHIPMENT_NOT_FOUND', message: `Shipment ${input.shipmentId} not found` });
    } else {
      importerId = shipment.importerId;
      sku = (state.skus || []).find((k) => k.id === shipment.skuId || k.skuCode === shipment.skuCode);
    }
  } else if (input.skuId) {
    sku = (state.skus || []).find((k) => k.id === input.skuId || k.skuCode === input.skuId);
    if (!sku) {
      reasons.push({ code: 'SKU_NOT_FOUND', message: `SKU ${input.skuId} not found` });
    } else {
      importerId = sku.importerId;
    }
  }

  // Check active approved waiver for importer/sku/shipment
  const activeWaiver = (state.waivers || []).find(
    (w) =>
      w.status === 'APPROVED' &&
      new Date(w.expiresAt).getTime() > nowMs &&
      (!importerId || w.importerId === importerId) &&
      (!w.targetId || (shipment && w.targetId === shipment.id) || (sku && w.targetId === sku.id))
  );

  if (sku) {
    if (sku.status !== 'APPROVED') {
      reasons.push({ code: 'SKU_NOT_APPROVED', message: `SKU ${sku.skuCode} HS classification is ${sku.status}` });
    }
    const missingPgas = (sku.pgaFlags || []).filter((flag) => !(sku.pgaClearances || []).includes(flag));
    if (missingPgas.length > 0) {
      reasons.push({
        code: 'PGA_CLEARANCE_MISSING',
        message: `SKU ${sku.skuCode} missing required PGA clearance(s): ${missingPgas.join(', ')}`,
      });
    }
    // Check unresolved circumvention alert on SKU
    const circumventionHit = (state.originCertificates || []).find(
      (c) => c.skuId === sku.id && c.evaluation && c.evaluation.circumventionFlag
    );
    if (circumventionHit && (!shipment || shipment.destCountry === 'US')) {
      reasons.push({
        code: 'CIRCUMVENTION_RISK_UNRESOLVED',
        message: `SKU ${sku.skuCode} flagged for Section 301 CN BOM circumvention (${circumventionHit.evaluation.cnShareOfBomBps} bps CN content)`,
      });
    }
  }

  if (shipment) {
    if (input.requireEntryCert && shipment.status !== 'CERTIFIED') {
      reasons.push({
        code: 'ENTRY_CERT_REQUIRED',
        message: `Shipment ${shipment.entryNumber} requires signed TFLC1 certification prior to release`,
      });
    }
    if (shipment.simulation && shipment.simulation.ftaApplied && shipment.simulation.originCertId) {
      const originCert = (state.originCertificates || []).find((c) => c.id === shipment.simulation.originCertId);
      if (!originCert || originCert.status !== 'CERTIFIED' || new Date(originCert.validUntil).getTime() < nowMs) {
        reasons.push({
          code: 'INVALID_FTA_PREFERENCE_CLAIM',
          message: `FTA certificate ${shipment.simulation.originCertId} is invalid or expired`,
        });
      }
    }
  } else if (importerId && !sku) {
    // Importer-level gate check
    const impSkus = (state.skus || []).filter((s) => s.importerId === importerId);
    const unapproved = impSkus.filter((s) => s.status !== 'APPROVED');
    if (unapproved.length > 0) {
      reasons.push({
        code: 'IMPORTER_UNAPPROVED_SKUS',
        message: `Importer ${importerId} has ${unapproved.length} unapproved HS classification(s)`,
      });
    }
    const circ = (state.originCertificates || []).filter(
      (c) => c.importerId === importerId && c.evaluation && c.evaluation.circumventionFlag
    );
    if (circ.length > 0) {
      reasons.push({
        code: 'CIRCUMVENTION_RISK_UNRESOLVED',
        message: `Importer ${importerId} has ${circ.length} unresolved Section 301 circumvention flag(s)`,
      });
    }
  }

  // Waiver override (never overrides Global Audit Freeze)
  const freezeBlocking = reasons.some((r) => r.code === 'GLOBAL_AUDIT_FREEZE_ACTIVE');
  let waived = false;
  if (reasons.length > 0 && !freezeBlocking && activeWaiver) {
    waived = true;
    warnings.push({
      code: 'WAIVER_APPLIED',
      message: `Dual-control trade waiver ${activeWaiver.id} (${activeWaiver.certificate?.kid || 'TFWA1'}) overrides non-freeze blockers until ${activeWaiver.expiresAt}`,
    });
  }

  const decision = reasons.length === 0 || waived ? 'ALLOW' : 'BLOCK';
  return {
    decision,
    waived,
    waiverId: waived ? activeWaiver.id : null,
    importerId,
    shipmentId: shipment ? shipment.id : null,
    skuId: sku ? sku.id : null,
    evaluatedAt: new Date().toISOString(),
    blockers: waived ? [] : reasons,
    overriddenBlockers: waived ? reasons : [],
    warnings,
  };
}

function createWaiver(state, input, actor = 'system') {
  const importerId = String(input.importerId || '').trim();
  if (!importerId) {
    const err = new Error('importerId is required for trade waiver');
    err.status = 400;
    err.code = 'MISSING_IMPORTER_ID';
    throw err;
  }
  const justification = String(input.justification || '').trim();
  if (justification.length < 10) {
    const err = new Error('Waiver justification must be at least 10 characters');
    err.status = 400;
    err.code = 'WEAK_JUSTIFICATION';
    throw err;
  }
  if (!Array.isArray(state.waivers)) state.waivers = [];
  const ttlHours = Math.max(1, Math.min(720, Number(input.ttlHours || 72)));
  const waiver = {
    id: `tfw_${crypto.randomBytes(5).toString('hex')}`,
    importerId,
    targetId: input.targetId || null,
    reasonCode: String(input.reasonCode || 'PROVISIONAL_CUSTOMS_RELEASE').toUpperCase(),
    justification,
    ttlHours,
    expiresAt: new Date(Date.now() + ttlHours * 3600 * 1000).toISOString(),
    status: 'PENDING_APPROVAL',
    requestedBy: actorLabel(actor),
    approvedBy: null,
    approvedAt: null,
    certificate: null,
    createdAt: new Date().toISOString(),
  };
  state.waivers.push(waiver);
  appendAudit(state, {
    action: 'waiver.requested',
    actor,
    importerId,
    targetId: waiver.id,
    details: { reasonCode: waiver.reasonCode, ttlHours },
  });
  return waiver;
}

function approveWaiver(state, waiverId, actor = 'system') {
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error(`Waiver not found: ${waiverId}`);
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  const approver = actorLabel(actor);
  if (approver.toLowerCase() === String(waiver.requestedBy || '').toLowerCase()) {
    const err = new Error('Dual-control SoD violation: requester cannot self-approve trade waiver');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }
  const cert = signCertificate(state, 'TFWA1', {
    waiverId: waiver.id,
    importerId: waiver.importerId,
    targetId: waiver.targetId,
    reasonCode: waiver.reasonCode,
    justification: waiver.justification,
    expiresAt: waiver.expiresAt,
    requestedBy: waiver.requestedBy,
    approvedBy: approver,
  });
  waiver.status = 'APPROVED';
  waiver.approvedBy = approver;
  waiver.approvedAt = new Date().toISOString();
  waiver.certificate = cert;

  appendAudit(state, {
    action: 'waiver.approved',
    actor,
    importerId: waiver.importerId,
    targetId: waiver.id,
    details: { approvedBy: approver, certKid: cert.kid },
  });
  return waiver;
}

function toggleAuditFreeze(state, active, reason = '', actor = 'system') {
  if (!state.governance) state.governance = {};
  state.governance.auditFreezeActive = Boolean(active);
  state.governance.auditFreezeReason = active ? String(reason || 'CBP Focused Assessment Freeze').trim() : null;
  state.governance.auditFreezeUpdatedAt = new Date().toISOString();
  state.governance.auditFreezeUpdatedBy = actorLabel(actor);

  appendAudit(state, {
    action: active ? 'governance.audit_freeze_enabled' : 'governance.audit_freeze_disabled',
    actor,
    targetId: 'global_audit_freeze',
    details: { active: state.governance.auditFreezeActive, reason: state.governance.auditFreezeReason },
  });
  return {
    auditFreezeActive: state.governance.auditFreezeActive,
    auditFreezeReason: state.governance.auditFreezeReason,
    updatedAt: state.governance.auditFreezeUpdatedAt,
    updatedBy: state.governance.auditFreezeUpdatedBy,
  };
}

function runPostureRadar(state, input = {}, actor = 'system') {
  if (!state.governance) state.governance = {};
  const cooldownMs = 24 * 3600 * 1000;
  const lastRunMs = state.governance.lastRadarRunAt ? new Date(state.governance.lastRadarRunAt).getTime() : 0;
  if (!input.force && lastRunMs > 0 && Date.now() - lastRunMs < cooldownMs) {
    const err = new Error('Posture Radar 24-hour cooldown is active; pass force=true as ADMIN to override');
    err.status = 429;
    err.code = 'RADAR_COOLDOWN_ACTIVE';
    throw err;
  }

  const summary = computePortfolioSummary(state);
  const alerts = [];
  if (summary.pendingSkus > 0) {
    alerts.push({ severity: 'HIGH', code: 'UNAPPROVED_SKUS', count: summary.pendingSkus });
  }
  if (summary.circumventionAlerts > 0) {
    alerts.push({ severity: 'CRITICAL', code: 'SECTION_301_CIRCUMVENTION_ALERT', count: summary.circumventionAlerts });
  }
  if (summary.expiringOriginCerts30d > 0) {
    alerts.push({ severity: 'MEDIUM', code: 'FTA_CERTS_EXPIRING_30D', count: summary.expiringOriginCerts30d });
  }
  if (summary.totalCbamLiabilityCents > 0) {
    alerts.push({ severity: 'INFO', code: 'EU_CBAM_REPORTING_EXPOSURE', cents: summary.totalCbamLiabilityCents });
  }

  const cert = signCertificate(state, 'TFPS1', {
    snapshotAt: new Date().toISOString(),
    readinessScore: summary.readinessScore,
    approvedSkus: summary.approvedSkus,
    pendingSkus: summary.pendingSkus,
    certifiedOriginCerts: summary.certifiedOriginCerts,
    totalDutyExposureCents: summary.totalDutyExposureCents,
    totalFtaSavingsCents: summary.totalFtaSavingsCents,
    totalCbamLiabilityCents: summary.totalCbamLiabilityCents,
    alertCount: alerts.length,
    triggeredBy: actorLabel(actor),
  });

  const snapshot = {
    id: `rad_${crypto.randomBytes(5).toString('hex')}`,
    runAt: new Date().toISOString(),
    triggeredBy: actorLabel(actor),
    summary,
    alerts,
    certificate: cert,
  };

  if (!Array.isArray(state.radarSnapshots)) state.radarSnapshots = [];
  state.radarSnapshots.unshift(snapshot);
  if (state.radarSnapshots.length > 50) state.radarSnapshots = state.radarSnapshots.slice(0, 50);
  state.governance.lastRadarRunAt = snapshot.runAt;

  appendAudit(state, {
    action: 'radar.executed',
    actor,
    targetId: snapshot.id,
    details: { readinessScore: summary.readinessScore, alertCount: alerts.length, certKid: cert.kid },
  });
  return snapshot;
}

// --- Zero-Leakage PIN-Gated Customs Broker Portal ---

function createBrokerInvite(state, input, actor = 'system') {
  const brokerFirm = String(input.brokerFirm || '').trim();
  const brokerEmail = String(input.brokerEmail || '').trim();
  const pin = String(input.pin || '').trim();
  const importerIds = Array.isArray(input.importerIds) ? input.importerIds.filter(Boolean) : [];
  if (!brokerFirm || !brokerEmail || pin.length < 6 || importerIds.length === 0) {
    const err = new Error('brokerFirm, brokerEmail, 6+ digit pin, and non-empty importerIds are required');
    err.status = 400;
    err.code = 'INVALID_BROKER_INVITE';
    throw err;
  }
  if (!Array.isArray(state.brokerInvites)) state.brokerInvites = [];
  const invite = {
    id: input.id || `brkinv_${crypto.randomBytes(5).toString('hex')}`,
    brokerFirm,
    brokerEmail,
    importerIds,
    pinHash: hashPin(pin),
    active: true,
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };
  state.brokerInvites.push(invite);
  appendAudit(state, {
    action: 'broker_portal.invite_created',
    actor,
    targetId: invite.id,
    details: { brokerFirm, brokerEmail, importerIds },
  });
  return {
    id: invite.id,
    brokerFirm: invite.brokerFirm,
    brokerEmail: invite.brokerEmail,
    importerIds: invite.importerIds,
    active: invite.active,
    createdAt: invite.createdAt,
  };
}

function authenticateBrokerInvite(state, inviteId, pin) {
  const invite = (state.brokerInvites || []).find((i) => i.id === inviteId && i.active);
  if (!invite || !verifyPin(pin, invite.pinHash)) {
    const err = new Error('Invalid customs broker invite ID or PIN');
    err.status = 401;
    err.code = 'INVALID_BROKER_CREDENTIALS';
    throw err;
  }
  const issued = issuePortalToken(state, {
    inviteId: invite.id,
    brokerFirm: invite.brokerFirm,
    brokerEmail: invite.brokerEmail,
    importerIds: invite.importerIds,
  });
  appendAudit(state, {
    action: 'broker_portal.authenticated',
    actor: invite.brokerEmail,
    targetId: invite.id,
    details: { brokerFirm: invite.brokerFirm, jti: issued.jti, importerIds: invite.importerIds },
  });
  return {
    ...issued,
    brokerFirm: invite.brokerFirm,
    brokerEmail: invite.brokerEmail,
    importerIds: invite.importerIds,
  };
}

function revokeBrokerSession(state, jti, actor = 'system') {
  const sec = ensureSigningKeys(state);
  if (!jti || typeof jti !== 'string') {
    const err = new Error('jti is required to revoke broker session');
    err.status = 400;
    err.code = 'MISSING_JTI';
    throw err;
  }
  if (!sec.revokedPortalJtis.includes(jti)) {
    sec.revokedPortalJtis.push(jti);
  }
  appendAudit(state, {
    action: 'broker_portal.session_revoked',
    actor,
    targetId: jti,
    details: { jti },
  });
  return { revoked: true, jti };
}

function getBrokerPortalView(state, token) {
  const check = verifyPortalToken(state, token);
  if (!check.valid) {
    const err = new Error(`Broker portal auth failed: ${check.code}`);
    err.status = 401;
    err.code = check.code;
    throw err;
  }
  const allowed = check.payload.importerIds || [];
  const importers = (state.importers || []).filter((i) => allowed.includes(i.id));
  const skus = (state.skus || [])
    .filter((s) => allowed.includes(s.importerId) && s.status === 'APPROVED')
    .map((s) => ({
      id: s.id,
      importerId: s.importerId,
      skuCode: s.skuCode,
      productName: s.productName,
      hsCode: s.hsCode,
      originCountry: s.originCountry,
      mfnDutyBps: s.mfnDutyBps,
      usSection301Bps: s.usSection301Bps,
      usSection232Bps: s.usSection232Bps,
      cbamScope: s.cbamScope,
      pgaFlags: s.pgaFlags,
      pgaClearances: s.pgaClearances,
      bindingRulingRef: s.bindingRulingRef,
    }));

  const originCertificates = (state.originCertificates || [])
    .filter((c) => allowed.includes(c.importerId) && c.status === 'CERTIFIED')
    .map((c) => ({
      id: c.id,
      importerId: c.importerId,
      skuCode: c.skuCode,
      hsCode: c.hsCode,
      ftaCode: c.ftaCode,
      exportCountry: c.exportCountry,
      importCountry: c.importCountry,
      validFrom: c.validFrom,
      validUntil: c.validUntil,
      selectedRvcBps: c.evaluation.selectedRvcBps,
      token: c.certificate ? c.certificate.token : null,
      kid: c.certificate ? c.certificate.kid : null,
    }));

  const shipments = (state.shipments || [])
    .filter((s) => allowed.includes(s.importerId))
    .map((s) => ({
      id: s.id,
      entryNumber: s.entryNumber,
      importerId: s.importerId,
      skuCode: s.skuCode,
      hsCode: s.hsCode,
      originCountry: s.originCountry,
      destCountry: s.destCountry,
      portOfEntry: s.portOfEntry,
      status: s.status,
      totalDutyCents: s.simulation.breakdownCents.totalDutyCents,
      totalLandedCostCents: s.simulation.breakdownCents.totalLandedCostCents,
      token: s.certificate ? s.certificate.token : null,
      kid: s.certificate ? s.certificate.kid : null,
    }));

  const queries = (state.brokerQueries || []).filter((q) => allowed.includes(q.importerId));
  const summary = computePortfolioSummary(state, null, allowed);

  return {
    session: {
      inviteId: check.payload.inviteId,
      brokerFirm: check.payload.brokerFirm,
      brokerEmail: check.payload.brokerEmail,
      importerIds: allowed,
      jti: check.payload.jti,
    },
    summary,
    importers,
    skus,
    originCertificates,
    shipments,
    queries,
  };
}

function submitBrokerQuery(state, token, input = {}) {
  const check = verifyPortalToken(state, token);
  if (!check.valid) {
    const err = new Error(`Broker portal auth failed: ${check.code}`);
    err.status = 401;
    err.code = check.code;
    throw err;
  }
  const allowed = check.payload.importerIds || [];
  const importerId = input.importerId || allowed[0];
  if (!allowed.includes(importerId)) {
    const err = new Error('Cross-importer inquiry forbidden for this broker session');
    err.status = 403;
    err.code = 'BROKER_IMPORTER_SCOPE_DENIED';
    throw err;
  }
  if (!Array.isArray(state.brokerQueries)) state.brokerQueries = [];
  const query = {
    id: `bq_${crypto.randomBytes(5).toString('hex')}`,
    importerId,
    entryNumber: String(input.entryNumber || 'GENERAL').trim(),
    subject: String(input.subject || '').trim(),
    question: String(input.question || '').trim(),
    brokerFirm: check.payload.brokerFirm,
    brokerEmail: check.payload.brokerEmail,
    status: 'OPEN',
    response: null,
    answeredBy: null,
    answeredAt: null,
    createdAt: new Date().toISOString(),
  };
  if (!query.subject || !query.question) {
    const err = new Error('subject and question are required');
    err.status = 400;
    err.code = 'INVALID_BROKER_QUERY';
    throw err;
  }
  state.brokerQueries.push(query);
  appendAudit(state, {
    action: 'broker_portal.query_submitted',
    actor: check.payload.brokerEmail,
    importerId,
    targetId: query.id,
    details: { entryNumber: query.entryNumber, subject: query.subject },
  });
  return query;
}

function answerBrokerQuery(state, queryId, responseText, actor = 'system') {
  const query = (state.brokerQueries || []).find((q) => q.id === queryId);
  if (!query) {
    const err = new Error(`Broker query not found: ${queryId}`);
    err.status = 404;
    err.code = 'BROKER_QUERY_NOT_FOUND';
    throw err;
  }
  query.response = String(responseText || '').trim();
  if (!query.response) {
    const err = new Error('Response text is required');
    err.status = 400;
    err.code = 'EMPTY_RESPONSE';
    throw err;
  }
  query.status = 'ANSWERED';
  query.answeredBy = actorLabel(actor);
  query.answeredAt = new Date().toISOString();
  appendAudit(state, {
    action: 'broker_portal.query_answered',
    actor,
    importerId: query.importerId,
    targetId: query.id,
    details: { entryNumber: query.entryNumber, answeredBy: query.answeredBy },
  });
  return query;
}

module.exports = {
  computePortfolioSummary,
  evaluateCustomsGate,
  createWaiver,
  approveWaiver,
  toggleAuditFreeze,
  runPostureRadar,
  createBrokerInvite,
  authenticateBrokerInvite,
  revokeBrokerSession,
  getBrokerPortalView,
  submitBrokerQuery,
  answerBrokerQuery,
};
