'use strict';

const {
  randomId,
  actorLabel,
  appendAudit,
  toBigIntInt,
  divRoundHalfUp,
} = require('./security');

const VERIFIABLE_NOTICE_CHANNELS = new Set([
  'CERTIFIED_MAIL_AND_PHONE',
  'PORTAL_ACK_SIGNED',
  'COURIER_SIGNATURE_AND_EMAIL',
]);

function registerLot(state, actor, input = {}) {
  if (!Array.isArray(state.lots)) state.lots = [];
  const recall = (state.recalls || []).find((r) => r.id === input.recallId);
  if (!recall) {
    const err = new Error('Recall not found');
    err.status = 404;
    err.code = 'RECALL_NOT_FOUND';
    throw err;
  }
  if (recall.status === 'TERMINATED_CLOSED') {
    const err = new Error('Cannot add lots to a closed recall');
    err.status = 423;
    err.code = 'RECALL_CLOSED';
    throw err;
  }

  const lotNumber = String(input.lotNumber || '').trim().toUpperCase();
  if (!lotNumber) {
    const err = new Error('lotNumber is required');
    err.status = 400;
    err.code = 'LOT_NUMBER_REQUIRED';
    throw err;
  }
  if (state.lots.some((l) => l.recallId === recall.id && l.lotNumber === lotNumber)) {
    const err = new Error(`Lot already registered for this recall: ${lotNumber}`);
    err.status = 409;
    err.code = 'DUPLICATE_LOT';
    throw err;
  }

  const manufacturedUnits = toBigIntInt(input.manufacturedUnits, 'manufacturedUnits');
  const quarantinedInPlantUnits = toBigIntInt(input.quarantinedInPlantUnits ?? 0, 'quarantinedInPlantUnits');
  const shippedUnits = toBigIntInt(input.shippedUnits ?? 0, 'shippedUnits');
  const unitCostCents = toBigIntInt(input.unitCostCents ?? 0, 'unitCostCents');

  if (manufacturedUnits === 0n) {
    const err = new Error('manufacturedUnits must be greater than zero');
    err.status = 400;
    err.code = 'INVALID_MANUFACTURED_UNITS';
    throw err;
  }
  if (quarantinedInPlantUnits + shippedUnits > manufacturedUnits) {
    const err = new Error('quarantinedInPlantUnits + shippedUnits cannot exceed manufacturedUnits');
    err.status = 422;
    err.code = 'LOT_UNITS_EXCEED_MANUFACTURED';
    throw err;
  }

  const lot = {
    id: input.id || randomId('lot'),
    recallId: recall.id,
    sku: recall.sku,
    region: recall.region,
    lotNumber,
    manufacturingPlant: String(input.manufacturingPlant || 'Plant-01').trim(),
    manufacturedDate: String(input.manufacturedDate || new Date().toISOString()),
    manufacturedUnits: manufacturedUnits.toString(),
    quarantinedInPlantUnits: quarantinedInPlantUnits.toString(),
    shippedUnits: shippedUnits.toString(),
    unitCostCents: unitCostCents.toString(),
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };

  state.lots.push(lot);
  appendAudit(state, {
    action: 'lot.registered',
    actor,
    region: recall.region,
    targetId: lot.id,
    details: {
      recallId: recall.id,
      lotNumber: lot.lotNumber,
      manufacturedUnits: lot.manufacturedUnits,
      quarantinedInPlantUnits: lot.quarantinedInPlantUnits,
      shippedUnits: lot.shippedUnits,
    },
  });
  return lot;
}

function registerShipment(state, actor, input = {}) {
  if (!Array.isArray(state.shipments)) state.shipments = [];
  const recall = (state.recalls || []).find((r) => r.id === input.recallId);
  if (!recall) {
    const err = new Error('Recall not found');
    err.status = 404;
    err.code = 'RECALL_NOT_FOUND';
    throw err;
  }
  if (recall.status === 'TERMINATED_CLOSED') {
    const err = new Error('Cannot register shipments on a closed recall');
    err.status = 423;
    err.code = 'RECALL_CLOSED';
    throw err;
  }

  const lotNumber = String(input.lotNumber || '').trim().toUpperCase();
  const lot = (state.lots || []).find((l) => l.recallId === recall.id && l.lotNumber === lotNumber);
  if (!lot) {
    const err = new Error(`Lot not found in recall: ${lotNumber}`);
    err.status = 404;
    err.code = 'LOT_NOT_FOUND';
    throw err;
  }

  const distributorId = String(input.distributorId || '').trim();
  const distributorName = String(input.distributorName || '').trim();
  if (!distributorId || !distributorName) {
    const err = new Error('distributorId and distributorName are required');
    err.status = 400;
    err.code = 'DISTRIBUTOR_REQUIRED';
    throw err;
  }

  const shippedUnits = toBigIntInt(input.shippedUnits, 'shippedUnits');
  if (shippedUnits === 0n) {
    const err = new Error('shippedUnits must be greater than zero');
    err.status = 400;
    err.code = 'INVALID_SHIPPED_UNITS';
    throw err;
  }

  const existingAllocated = state.shipments
    .filter((s) => s.recallId === recall.id && s.lotNumber === lotNumber)
    .reduce((acc, s) => acc + BigInt(s.shippedUnits), 0n);

  if (existingAllocated + shippedUnits > BigInt(lot.shippedUnits)) {
    const err = new Error(
      `Shipment allocation (${existingAllocated + shippedUnits}) exceeds lot shippedUnits (${lot.shippedUnits})`
    );
    err.status = 409;
    err.code = 'OVER_SHIPPED_LOT';
    throw err;
  }

  const shipment = {
    id: input.id || randomId('shp'),
    recallId: recall.id,
    lotId: lot.id,
    lotNumber,
    sku: recall.sku,
    region: String(input.region || recall.region).trim().toUpperCase(),
    distributorId,
    distributorName,
    distributorEmail: String(input.distributorEmail || '').trim(),
    consigneeType: String(input.consigneeType || 'DISTRIBUTOR').toUpperCase(),
    shippedUnits: shippedUnits.toString(),
    noticeStatus: 'PENDING_DISPATCH',
    noticeChannel: null,
    noticeDispatchedAt: null,
    followUpAttempts: [],
    responseStatus: 'PENDING_RESPONSE',
    respondedAt: null,
    respondedBy: null,
    returnedUnits: '0',
    destroyedUnits: '0',
    correctedUnits: '0',
    verifiedZeroStockUnits: '0',
    soldToEndUserUnits: '0',
    subRecallSent: false,
    destructionProofRef: null,
    notes: '',
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };

  state.shipments.push(shipment);
  appendAudit(state, {
    action: 'shipment.registered',
    actor,
    region: shipment.region,
    targetId: shipment.id,
    details: {
      recallId: recall.id,
      lotNumber,
      distributorId,
      distributorName,
      shippedUnits: shipment.shippedUnits,
    },
  });
  return shipment;
}

function dispatchRecallNotices(state, actor, recallId, input = {}) {
  const recall = (state.recalls || []).find((r) => r.id === recallId);
  if (!recall) {
    const err = new Error('Recall not found');
    err.status = 404;
    err.code = 'RECALL_NOT_FOUND';
    throw err;
  }
  if (recall.status !== 'ACTIVE_RECALL') {
    const err = new Error('Recall must be approved and ACTIVE_RECALL before dispatching statutory notices');
    err.status = 409;
    err.code = 'RECALL_NOT_ACTIVE';
    throw err;
  }

  const channel = String(input.channel || 'CERTIFIED_MAIL_AND_PHONE').trim().toUpperCase();
  if (recall.effectivenessLevel === 'LEVEL_A' && !VERIFIABLE_NOTICE_CHANNELS.has(channel)) {
    const err = new Error(
      `LEVEL_A (Class I) effectiveness check requires a verifiable notice channel (${Array.from(
        VERIFIABLE_NOTICE_CHANNELS
      ).join(', ')}); got ${channel}`
    );
    err.status = 422;
    err.code = 'VERIFIABLE_NOTICE_REQUIRED';
    throw err;
  }

  const targets = (state.shipments || []).filter((s) => s.recallId === recall.id);
  const nowIso = new Date().toISOString();
  let dispatchedCount = 0;
  for (const shp of targets) {
    if (shp.noticeStatus === 'PENDING_DISPATCH' || input.reDispatch) {
      shp.noticeStatus = 'DISPATCHED';
      shp.noticeChannel = channel;
      shp.noticeDispatchedAt = nowIso;
      dispatchedCount += 1;
    }
  }

  appendAudit(state, {
    action: 'notices.dispatched',
    actor,
    region: recall.region,
    targetId: recall.id,
    details: { channel, dispatchedCount, totalShipments: targets.length },
  });
  return { recallId: recall.id, channel, dispatchedCount, totalShipments: targets.length, dispatchedAt: nowIso };
}

function recordEffectivenessResponse(state, actor, shipmentId, input = {}) {
  const shp = (state.shipments || []).find((s) => s.id === shipmentId);
  if (!shp) {
    const err = new Error('Shipment not found');
    err.status = 404;
    err.code = 'SHIPMENT_NOT_FOUND';
    throw err;
  }
  const recall = (state.recalls || []).find((r) => r.id === shp.recallId);
  if (!recall) {
    const err = new Error('Parent recall not found');
    err.status = 404;
    err.code = 'RECALL_NOT_FOUND';
    throw err;
  }
  if (recall.status === 'TERMINATED_CLOSED') {
    const err = new Error('Recall is closed and immutable');
    err.status = 423;
    err.code = 'RECALL_CLOSED';
    throw err;
  }

  const returnedUnits = toBigIntInt(input.returnedUnits ?? 0, 'returnedUnits');
  const destroyedUnits = toBigIntInt(input.destroyedUnits ?? 0, 'destroyedUnits');
  const correctedUnits = toBigIntInt(input.correctedUnits ?? 0, 'correctedUnits');
  const verifiedZeroStockUnits = toBigIntInt(input.verifiedZeroStockUnits ?? 0, 'verifiedZeroStockUnits');
  const soldToEndUserUnits = toBigIntInt(input.soldToEndUserUnits ?? 0, 'soldToEndUserUnits');
  const subRecallSent = Boolean(input.subRecallSent);

  const shipped = BigInt(shp.shippedUnits);
  const totalDisposition =
    returnedUnits + destroyedUnits + correctedUnits + verifiedZeroStockUnits + soldToEndUserUnits;

  if (totalDisposition > shipped) {
    const err = new Error(
      `Reported disposition (${totalDisposition}) exceeds shipped units (${shipped}) — over-disposition blocked`
    );
    err.status = 422;
    err.code = 'DISPOSITION_EXCEEDS_SHIPPED';
    throw err;
  }

  if (destroyedUnits > 0n && !String(input.destructionProofRef || '').trim()) {
    const err = new Error('destructionProofRef is required when reporting destroyedUnits > 0');
    err.status = 422;
    err.code = 'DESTRUCTION_PROOF_REQUIRED';
    throw err;
  }

  if (soldToEndUserUnits > 0n && recall.subRecallInstructions && !subRecallSent) {
    const err = new Error(
      'Distributor reported downstream soldToEndUserUnits > 0 without confirming sub-recall cascade (subRecallSent=true)'
    );
    err.status = 422;
    err.code = 'SUB_RECALL_CONFIRMATION_REQUIRED';
    throw err;
  }

  shp.returnedUnits = returnedUnits.toString();
  shp.destroyedUnits = destroyedUnits.toString();
  shp.correctedUnits = correctedUnits.toString();
  shp.verifiedZeroStockUnits = verifiedZeroStockUnits.toString();
  shp.soldToEndUserUnits = soldToEndUserUnits.toString();
  shp.subRecallSent = subRecallSent;
  shp.destructionProofRef = input.destructionProofRef ? String(input.destructionProofRef).trim() : null;
  shp.notes = String(input.notes || '').trim();
  shp.responseStatus = 'RESPONDED_VERIFIED';
  shp.respondedAt = new Date().toISOString();
  shp.respondedBy = actorLabel(actor);

  appendAudit(state, {
    action: 'effectiveness.response_recorded',
    actor,
    region: shp.region,
    targetId: shp.id,
    details: {
      recallId: shp.recallId,
      distributorId: shp.distributorId,
      returnedUnits: shp.returnedUnits,
      destroyedUnits: shp.destroyedUnits,
      correctedUnits: shp.correctedUnits,
      soldToEndUserUnits: shp.soldToEndUserUnits,
      subRecallSent: shp.subRecallSent,
    },
  });
  return shp;
}

function recordFollowUpAttempt(state, actor, shipmentId, input = {}) {
  const shp = (state.shipments || []).find((s) => s.id === shipmentId);
  if (!shp) {
    const err = new Error('Shipment not found');
    err.status = 404;
    err.code = 'SHIPMENT_NOT_FOUND';
    throw err;
  }
  if (!Array.isArray(shp.followUpAttempts)) shp.followUpAttempts = [];
  const attempt = {
    attemptNumber: shp.followUpAttempts.length + 1,
    channel: String(input.channel || 'PHONE_ESCALATION').toUpperCase(),
    outcome: String(input.outcome || 'NO_ANSWER').toUpperCase(),
    notes: String(input.notes || '').trim(),
    recordedBy: actorLabel(actor),
    recordedAt: new Date().toISOString(),
  };
  shp.followUpAttempts.push(attempt);
  if (shp.responseStatus === 'PENDING_RESPONSE' && shp.followUpAttempts.length >= 3) {
    shp.responseStatus = 'NON_RESPONSIVE_ESCALATED';
  }
  appendAudit(state, {
    action: 'effectiveness.followup_recorded',
    actor,
    region: shp.region,
    targetId: shp.id,
    details: {
      attemptNumber: attempt.attemptNumber,
      channel: attempt.channel,
      outcome: attempt.outcome,
      responseStatus: shp.responseStatus,
    },
  });
  return shp;
}

function computeMassBalance(state, recallId) {
  const recall = (state.recalls || []).find((r) => r.id === recallId);
  if (!recall) {
    const err = new Error('Recall not found');
    err.status = 404;
    err.code = 'RECALL_NOT_FOUND';
    throw err;
  }

  const lots = (state.lots || []).filter((l) => l.recallId === recallId);
  const shipments = (state.shipments || []).filter((s) => s.recallId === recallId);

  let totalManufacturedUnits = 0n;
  let quarantinedInPlantUnits = 0n;
  let totalLotShippedUnits = 0n;
  let totalRecallCostCents = 0n;
  const lotCostByNumber = new Map();

  for (const l of lots) {
    const mfg = BigInt(l.manufacturedUnits);
    const quar = BigInt(l.quarantinedInPlantUnits);
    const shp = BigInt(l.shippedUnits);
    const unitCost = BigInt(l.unitCostCents || '0');
    totalManufacturedUnits += mfg;
    quarantinedInPlantUnits += quar;
    totalLotShippedUnits += shp;
    totalRecallCostCents += mfg * unitCost;
    lotCostByNumber.set(l.lotNumber, unitCost);
  }

  let trackedShippedUnits = 0n;
  let returnedUnits = 0n;
  let destroyedUnits = 0n;
  let correctedUnits = 0n;
  let verifiedZeroStockUnits = 0n;
  let soldToEndUserUnits = 0n;
  let respondedCount = 0;
  let nonResponsiveCount = 0;
  let pendingCount = 0;

  for (const s of shipments) {
    trackedShippedUnits += BigInt(s.shippedUnits);
    returnedUnits += BigInt(s.returnedUnits || '0');
    destroyedUnits += BigInt(s.destroyedUnits || '0');
    correctedUnits += BigInt(s.correctedUnits || '0');
    verifiedZeroStockUnits += BigInt(s.verifiedZeroStockUnits || '0');
    soldToEndUserUnits += BigInt(s.soldToEndUserUnits || '0');
    if (s.responseStatus === 'RESPONDED_VERIFIED') respondedCount += 1;
    else if (s.responseStatus === 'NON_RESPONSIVE_ESCALATED') nonResponsiveCount += 1;
    else pendingCount += 1;
  }

  const accountedShippedUnits =
    returnedUnits + destroyedUnits + correctedUnits + verifiedZeroStockUnits + soldToEndUserUnits;
  const accountedTotalUnits = quarantinedInPlantUnits + accountedShippedUnits;
  const unaccountedUnits =
    totalManufacturedUnits > accountedTotalUnits ? totalManufacturedUnits - accountedTotalUnits : 0n;

  const massBalanceBps =
    totalManufacturedUnits > 0n
      ? Number(divRoundHalfUp(accountedTotalUnits * 10000n, totalManufacturedUnits))
      : 0;
  const effectivenessResponseBps =
    shipments.length > 0 ? Number(divRoundHalfUp(BigInt(respondedCount) * 10000n, BigInt(shipments.length))) : 0;
  const effectivenessUnitCoverageBps =
    trackedShippedUnits > 0n
      ? Number(divRoundHalfUp(accountedShippedUnits * 10000n, trackedShippedUnits))
      : 0;

  return {
    recallId: recall.id,
    recallCode: recall.recallCode,
    recallClass: recall.recallClass,
    effectivenessLevel: recall.effectivenessLevel,
    minEffectivenessBps: recall.minEffectivenessBps,
    minMassBalanceBps: recall.minMassBalanceBps,
    lotCount: lots.length,
    shipmentCount: shipments.length,
    respondedCount,
    nonResponsiveCount,
    pendingCount,
    totalManufacturedUnits: totalManufacturedUnits.toString(),
    quarantinedInPlantUnits: quarantinedInPlantUnits.toString(),
    totalLotShippedUnits: totalLotShippedUnits.toString(),
    trackedShippedUnits: trackedShippedUnits.toString(),
    returnedUnits: returnedUnits.toString(),
    destroyedUnits: destroyedUnits.toString(),
    correctedUnits: correctedUnits.toString(),
    verifiedZeroStockUnits: verifiedZeroStockUnits.toString(),
    soldToEndUserUnits: soldToEndUserUnits.toString(),
    accountedTotalUnits: accountedTotalUnits.toString(),
    unaccountedUnits: unaccountedUnits.toString(),
    massBalanceBps,
    effectivenessResponseBps,
    effectivenessUnitCoverageBps,
    meetsEffectivenessThreshold: shipments.length > 0 && effectivenessResponseBps >= recall.minEffectivenessBps,
    meetsMassBalanceThreshold: totalManufacturedUnits > 0n && massBalanceBps >= recall.minMassBalanceBps,
    estimatedProductLiabilityCents: totalRecallCostCents.toString(),
  };
}

module.exports = {
  VERIFIABLE_NOTICE_CHANNELS,
  registerLot,
  registerShipment,
  dispatchRecallNotices,
  recordEffectivenessResponse,
  recordFollowUpAttempt,
  computeMassBalance,
};
