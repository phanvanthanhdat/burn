'use strict';

const {
  randomId,
  toBigIntCents,
  divRoundHalfUp,
  sha256Hex,
  actorLabel,
  actorIdentity,
  signCertificate,
  appendAudit,
  resolveRegionForCountry,
} = require('./security');
const { evaluateEntitlement, derivePeriodKey, daysBetween } = require('./policy-engine');

const OPEN_CLAIM_STATUSES = new Set(['SUBMITTED', 'FRAUD_HOLD', 'IN_TRIAGE', 'INSPECTED', 'APPROVED_PENDING_CERT']);
const VALID_DISPOSITIONS = new Set(['REPAIR', 'REPLACE', 'CREDIT', 'NTF_RETURN', 'DENY']);
const VALID_ROOT_CAUSES = new Set([
  'SUPPLIER_COMPONENT_DEFECT',
  'MANUFACTURING_ASSEMBLY',
  'FIRMWARE_DEFECT',
  'NO_TROUBLE_FOUND',
  'CUSTOMER_MISUSE_CID',
  'SHIPPING_DAMAGE',
]);

function assertNotFrozen(state) {
  if (state.governance && state.governance.globalFreeze && state.governance.globalFreeze.active) {
    const err = new Error(`Global Quality/Audit Freeze active: ${state.governance.globalFreeze.reason}`);
    err.status = 423;
    err.code = 'GLOBAL_FREEZE_ACTIVE';
    throw err;
  }
}

function assertPeriodNotLocked(state, periodKey) {
  const locked = (state.reservePeriods || []).find((p) => p.periodKey === periodKey && p.locked);
  if (locked) {
    const err = new Error(`Accounting period ${periodKey} is closed and locked under certificate ${locked.certificate?.prefix || 'WFRS1'}`);
    err.status = 423;
    err.code = 'PERIOD_LOCKED';
    throw err;
  }
}

function hasActiveWaiver(state, { serialNumber, claimId, policyId, waiverType }) {
  const now = Date.now();
  return (state.waivers || []).find((w) => {
    if (w.status !== 'APPROVED') return false;
    if (w.expiresAt && Date.parse(w.expiresAt) < now) return false;
    if (waiverType && w.waiverType !== waiverType && w.waiverType !== 'ANY') return false;
    if (claimId && w.claimId && w.claimId === claimId) return true;
    if (serialNumber && w.serialNumber && w.serialNumber === serialNumber) return true;
    if (policyId && w.policyId && w.policyId === policyId) return true;
    return false;
  });
}

function evaluateClaimFraud(state, input, entitlement) {
  const sn = String(input.serialNumber || '').trim().toUpperCase();
  const signals = [];
  let score = 0;

  // 1. Duplicate open RMA on same serial
  const duplicateOpen = (state.claims || []).find(
    (c) => c.serialNumber === sn && OPEN_CLAIM_STATUSES.has(c.status) && c.id !== input.id
  );
  if (duplicateOpen) {
    signals.push({ code: 'DUPLICATE_ACTIVE_RMA', points: 55, detail: `Open RMA ${duplicateOpen.id} already active for serial ${sn}` });
    score += 55;
  }

  // 2. Backdated claim before shipment or unregistered serial
  if (!entitlement.found) {
    signals.push({ code: 'UNREGISTERED_SERIAL_CLAIM', points: 60, detail: `Serial ${sn} does not exist in factory registry` });
    score += 60;
  } else if (entitlement.reasons.includes('BACKDATED_CLAIM_BEFORE_SHIPMENT')) {
    signals.push({ code: 'BACKDATED_CLAIM_BEFORE_SHIPMENT', points: 65, detail: 'Claim date precedes factory shipment date' });
    score += 65;
  } else if (entitlement.reasons.includes('SERIAL_BLACKLISTED_STOLEN')) {
    signals.push({ code: 'STOLEN_SERIAL_CLAIM', points: 85, detail: 'Serial is flagged STOLEN in registry' });
    score += 85;
  }

  // 3. Proof-of-purchase invoice hash reuse across different serials or accounts
  const invoiceNumber = String(input.invoiceNumber || '').trim().toUpperCase();
  const invoiceHash = invoiceNumber ? sha256Hex(`inv:${invoiceNumber}`) : null;
  if (invoiceHash) {
    const reused = (state.claims || []).find(
      (c) => c.invoiceHash === invoiceHash && (c.serialNumber !== sn || c.customerId !== input.customerId) && c.id !== input.id
    );
    if (reused) {
      signals.push({
        code: 'INVOICE_HASH_REUSE',
        points: 45,
        detail: `Invoice proof reused across claim ${reused.id} (serial ${reused.serialNumber})`,
      });
      score += 45;
    }
  }

  // 4. Repeat serial burst (>=2 claims in 90 days)
  const claimTs = Date.parse(input.claimDate || new Date().toISOString());
  const recentSameSerial = (state.claims || []).filter((c) => {
    if (c.serialNumber !== sn || c.id === input.id) return false;
    const diffDays = Math.abs(claimTs - Date.parse(c.claimDate || c.createdAt)) / (24 * 60 * 60 * 1000);
    return diffDays <= 90;
  });
  if (recentSameSerial.length >= 2) {
    signals.push({ code: 'REPEAT_SERIAL_CLAIM_BURST', points: 35, detail: `${recentSameSerial.length} prior claims on same serial within 90 days` });
    score += 35;
  }

  // 5. Grey-market cross-region mismatch
  if (entitlement.found && entitlement.reasons.includes('GREY_MARKET_REGION_MISMATCH')) {
    signals.push({
      code: 'GREY_MARKET_MISMATCH',
      points: 30,
      detail: `Claim region ${entitlement.claimRegion} diverges from authorized region ${entitlement.authorizedRegion}`,
    });
    score += 30;
  }

  // 6. End-of-warranty cliff spike (within last 14 days on high-value hardware)
  const estCost = Number(input.estimatedCostCents || 0);
  if (entitlement.found && entitlement.daysRemaining !== undefined && entitlement.daysRemaining >= 0 && entitlement.daysRemaining <= 14 && estCost >= 50000) {
    signals.push({
      code: 'END_OF_WARRANTY_SPIKE',
      points: 20,
      detail: `High-value claim filed ${entitlement.daysRemaining}d before warranty expiration`,
    });
    score += 20;
  }

  // 7. Shipping address velocity across distinct customer accounts in 30 days
  const addrNormalized = String(input.shippingAddress || '').trim().toLowerCase().replace(/\s+/g, ' ');
  const shippingAddressHash = addrNormalized ? sha256Hex(`addr:${addrNormalized}`) : null;
  if (shippingAddressHash) {
    const distinctAccounts = new Set();
    for (const c of state.claims || []) {
      if (c.id === input.id || c.shippingAddressHash !== shippingAddressHash) continue;
      const diffDays = Math.abs(claimTs - Date.parse(c.claimDate || c.createdAt)) / (24 * 60 * 60 * 1000);
      if (diffDays <= 30) distinctAccounts.add(c.customerId);
    }
    if (distinctAccounts.size >= 2 && !distinctAccounts.has(input.customerId)) {
      signals.push({
        code: 'ADDRESS_VELOCITY_ANOMALY',
        points: 30,
        detail: `Shipping address shared across ${distinctAccounts.size + 1} distinct accounts within 30 days`,
      });
      score += 30;
    }
  }

  const cappedScore = Math.min(100, score);
  const riskTier = cappedScore >= 80 ? 'CRITICAL' : (cappedScore >= 60 ? 'HIGH' : (cappedScore >= 30 ? 'MEDIUM' : 'LOW'));
  return {
    score: cappedScore,
    riskTier,
    duplicateOpenClaimId: duplicateOpen ? duplicateOpen.id : null,
    invoiceHash,
    shippingAddressHash,
    signals,
  };
}

function submitClaim(state, actor, input, options = {}) {
  if (!Array.isArray(state.claims)) state.claims = [];
  const sn = String(input.serialNumber || '').trim().toUpperCase();
  if (!sn) {
    const err = new Error('serialNumber is required');
    err.status = 400;
    err.code = 'INVALID_CLAIM_INPUT';
    throw err;
  }

  const unit = (state.serials || []).find((s) => s.serialNumber === sn);
  const customerId = input.customerId || (unit ? unit.customerId : null);
  if (!customerId) {
    const err = new Error('customerId is required when serial is unregistered');
    err.status = 400;
    err.code = 'INVALID_CLAIM_INPUT';
    throw err;
  }

  const claimDate = input.claimDate || new Date().toISOString();
  const periodKey = String(input.periodKey || derivePeriodKey(claimDate));
  assertPeriodNotLocked(state, periodKey);

  const claimCountry = String(input.claimCountry || (unit ? unit.country : 'US')).toUpperCase();
  const claimRegion = String(input.claimRegion || resolveRegionForCountry(claimCountry)).toUpperCase();
  const estimatedCostCents = Number(toBigIntCents(input.estimatedCostCents ?? 25000, 'estimatedCostCents'));
  if (estimatedCostCents < 0) {
    const err = new Error('estimatedCostCents must be non-negative');
    err.status = 400;
    err.code = 'INVALID_INTEGER_CENTS';
    throw err;
  }

  const entitlement = evaluateEntitlement(state, sn, { claimDate, claimCountry, claimRegion });
  const fraud = evaluateClaimFraud(state, { ...input, serialNumber: sn, customerId, claimDate, estimatedCostCents }, entitlement);

  // Hard block duplicate active RMA unless explicit forceQuarantine or active waiver
  if (fraud.duplicateOpenClaimId && !options.allowDuplicateQuarantine) {
    const err = new Error(`Serial ${sn} already has an active open RMA (${fraud.duplicateOpenClaimId})`);
    err.status = 409;
    err.code = 'DUPLICATE_ACTIVE_RMA';
    err.details = { existingClaimId: fraud.duplicateOpenClaimId, fraud };
    throw err;
  }

  const status = fraud.riskTier === 'CRITICAL' ? 'FRAUD_HOLD' : 'SUBMITTED';
  const claim = {
    id: input.id || randomId('rma'),
    rmaNumber: input.rmaNumber || `RMA-${new Date(claimDate).getUTCFullYear()}-${String((state.claims.length || 0) + 1001)}`,
    serialNumber: sn,
    sku: unit ? unit.sku : String(input.sku || 'UNKNOWN-SKU').toUpperCase(),
    lotCode: unit ? unit.lotCode : null,
    supplierId: unit ? unit.supplierId : null,
    customerId,
    policyId: entitlement.policyId || null,
    accountingType: entitlement.accountingType || 'STANDARD_ASSURANCE',
    periodKey,
    claimDate,
    claimCountry,
    claimRegion,
    failureCode: String(input.failureCode || 'POWER_FAILURE').trim().toUpperCase(),
    symptomDescription: String(input.symptomDescription || 'Unit failed during normal operation').trim(),
    invoiceNumber: input.invoiceNumber ? String(input.invoiceNumber).trim().toUpperCase() : null,
    invoiceHash: fraud.invoiceHash,
    shippingAddressHash: fraud.shippingAddressHash,
    estimatedCostCents,
    approvedCostCents: 0,
    customerDeductibleCents: entitlement.deductibleCents || 0,
    netPayoutCents: 0,
    entitlement,
    fraud: {
      score: fraud.score,
      riskTier: fraud.riskTier,
      signals: fraud.signals,
      clearedBy: null,
      clearedAt: null,
    },
    inspection: null,
    disposition: null,
    status,
    submittedChannel: options.channel || 'STUDIO',
    submittedBy: actorLabel(actor),
    submittedById: actorIdentity(actor),
    createdAt: input.createdAt || new Date().toISOString(),
    certificate: null,
    vendorRecoveryId: null,
  };

  state.claims.push(claim);
  appendAudit(state, {
    action: 'claim.submitted',
    actor,
    customerId,
    targetId: claim.id,
    details: {
      rmaNumber: claim.rmaNumber,
      serialNumber: sn,
      status: claim.status,
      eligible: entitlement.eligible,
      fraudScore: fraud.score,
      fraudTier: fraud.riskTier,
    },
  });
  return claim;
}

function inspectClaim(state, actor, claimId, input) {
  const claim = (state.claims || []).find((c) => c.id === claimId);
  if (!claim) {
    const err = new Error('RMA claim not found');
    err.status = 404;
    err.code = 'CLAIM_NOT_FOUND';
    throw err;
  }
  assertPeriodNotLocked(state, claim.periodKey);
  if (claim.status === 'CERTIFIED' || claim.status === 'DENIED') {
    const err = new Error(`Claim ${claim.id} is already finalized (${claim.status})`);
    err.status = 409;
    err.code = 'CLAIM_ALREADY_FINALIZED';
    throw err;
  }

  const rootCause = String(input.rootCause || 'MANUFACTURING_ASSEMBLY').toUpperCase();
  if (!VALID_ROOT_CAUSES.has(rootCause)) {
    const err = new Error(`Invalid rootCause: ${rootCause}`);
    err.status = 400;
    err.code = 'INVALID_ROOT_CAUSE';
    throw err;
  }
  const ntfFound = Boolean(input.ntfFound) || rootCause === 'NO_TROUBLE_FOUND';
  const partsCostCents = Number(toBigIntCents(input.partsCostCents ?? 0, 'partsCostCents'));
  const laborCostCents = Number(toBigIntCents(input.laborCostCents ?? 0, 'laborCostCents'));
  const shippingCostCents = Number(toBigIntCents(input.shippingCostCents ?? 0, 'shippingCostCents'));
  if (partsCostCents < 0 || laborCostCents < 0 || shippingCostCents < 0) {
    const err = new Error('Inspection cost components must be non-negative integers');
    err.status = 400;
    err.code = 'INVALID_INTEGER_CENTS';
    throw err;
  }

  const grossRepairCents = BigInt(partsCostCents) + BigInt(laborCostCents) + BigInt(shippingCostCents);
  const coverageBps = BigInt(claim.entitlement?.coverageBps || 0);
  const coveredGrossCents = ntfFound ? 0n : divRoundHalfUp(grossRepairCents * coverageBps, 10000n);
  const deductible = BigInt(claim.customerDeductibleCents || 0);
  const netPayout = coveredGrossCents > deductible ? coveredGrossCents - deductible : 0n;

  const disposition = String(input.disposition || (ntfFound ? 'NTF_RETURN' : 'REPAIR')).toUpperCase();
  if (!VALID_DISPOSITIONS.has(disposition)) {
    const err = new Error(`Invalid disposition: ${disposition}`);
    err.status = 400;
    err.code = 'INVALID_DISPOSITION';
    throw err;
  }

  claim.inspection = {
    ntfFound,
    rootCause,
    defectiveComponentSku: input.defectiveComponentSku ? String(input.defectiveComponentSku).trim().toUpperCase() : null,
    diagnosticNotes: String(input.diagnosticNotes || '').trim(),
    partsCostCents,
    laborCostCents,
    shippingCostCents,
    grossCostCents: Number(grossRepairCents),
    inspectedBy: actorLabel(actor),
    inspectedById: actorIdentity(actor),
    inspectedAt: new Date().toISOString(),
  };

  claim.disposition = disposition;
  claim.approvedCostCents = Number(grossRepairCents);
  claim.netPayoutCents = Number(netPayout);

  if (disposition === 'DENY') {
    claim.status = 'DENIED';
    claim.deniedReason = String(input.diagnosticNotes || 'Denied following bench inspection');
    claim.netPayoutCents = 0;
  } else if (claim.status !== 'FRAUD_HOLD') {
    claim.status = 'INSPECTED';
  }

  appendAudit(state, {
    action: 'claim.inspected',
    actor,
    customerId: claim.customerId,
    targetId: claim.id,
    details: {
      ntfFound,
      rootCause,
      disposition,
      grossCostCents: claim.approvedCostCents,
      netPayoutCents: claim.netPayoutCents,
      status: claim.status,
    },
  });
  return claim;
}

function clearFraudHold(state, actor, claimId, notes = '') {
  const claim = (state.claims || []).find((c) => c.id === claimId);
  if (!claim) {
    const err = new Error('RMA claim not found');
    err.status = 404;
    err.code = 'CLAIM_NOT_FOUND';
    throw err;
  }
  if (claim.status !== 'FRAUD_HOLD') {
    const err = new Error('Claim is not in FRAUD_HOLD status');
    err.status = 409;
    err.code = 'CLAIM_NOT_ON_FRAUD_HOLD';
    throw err;
  }
  if (actorIdentity(actor) === claim.submittedById) {
    const err = new Error('Dual-Control SoD: fraud hold cannot be cleared by the same actor who submitted the claim');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }
  claim.fraud.clearedBy = actorLabel(actor);
  claim.fraud.clearedById = actorIdentity(actor);
  claim.fraud.clearedAt = new Date().toISOString();
  claim.fraud.clearNotes = String(notes || 'Verified invoice and hardware provenance').trim();
  claim.status = claim.inspection ? 'INSPECTED' : 'IN_TRIAGE';
  appendAudit(state, {
    action: 'claim.fraud_hold_cleared',
    actor,
    customerId: claim.customerId,
    targetId: claim.id,
    details: { fraudScore: claim.fraud.score, notes: claim.fraud.clearNotes },
  });
  return claim;
}

function certifyClaim(state, actor, claimId, input = {}) {
  assertNotFrozen(state);
  const claim = (state.claims || []).find((c) => c.id === claimId);
  if (!claim) {
    const err = new Error('RMA claim not found');
    err.status = 404;
    err.code = 'CLAIM_NOT_FOUND';
    throw err;
  }
  assertPeriodNotLocked(state, claim.periodKey);
  if (claim.status === 'CERTIFIED') {
    const err = new Error('Claim is already certified');
    err.status = 409;
    err.code = 'CLAIM_ALREADY_CERTIFIED';
    throw err;
  }
  if (claim.status === 'DENIED') {
    const err = new Error('Cannot certify a denied claim');
    err.status = 409;
    err.code = 'CLAIM_DENIED';
    throw err;
  }
  if (claim.status === 'FRAUD_HOLD') {
    const err = new Error('Claim is quarantined under FRAUD_HOLD — clear fraud hold or deny claim first');
    err.status = 409;
    err.code = 'FRAUD_HOLD_BLOCKED';
    throw err;
  }
  if (!claim.inspection) {
    const err = new Error('Technical bench inspection is required prior to claim certification');
    err.status = 409;
    err.code = 'INSPECTION_REQUIRED';
    throw err;
  }

  // Entitlement guard: out-of-warranty claims require an approved GOODWILL_OUT_OF_WARRANTY waiver
  const goodwillWaiver = hasActiveWaiver(state, {
    serialNumber: claim.serialNumber,
    claimId: claim.id,
    waiverType: 'GOODWILL_OUT_OF_WARRANTY',
  });
  if (!claim.entitlement?.eligible && !claim.inspection.ntfFound && !goodwillWaiver) {
    const err = new Error(`Serial ${claim.serialNumber} is not warranty-eligible (${(claim.entitlement?.reasons || []).join(', ')}); approved WFWA1 goodwill waiver required`);
    err.status = 409;
    err.code = 'ENTITLEMENT_DENIED';
    throw err;
  }

  // If goodwill waiver covers an out-of-warranty claim, calculate payout at 100% minus deductible if netPayoutCents was 0
  if (!claim.entitlement?.eligible && goodwillWaiver && !claim.inspection.ntfFound) {
    const gross = BigInt(claim.inspection.grossCostCents || 0);
    const ded = BigInt(claim.customerDeductibleCents || 0);
    claim.netPayoutCents = Number(gross > ded ? gross - ded : 0n);
    claim.waiverId = goodwillWaiver.id;
  }

  const policy = (state.policies || []).find((p) => p.id === claim.policyId);
  const highValueThreshold = policy ? Number(policy.highValueThresholdCents || 50000) : 50000;
  const requiresDualControl =
    claim.netPayoutCents >= highValueThreshold ||
    claim.approvedCostCents >= highValueThreshold ||
    (claim.fraud && claim.fraud.score >= 50) ||
    Boolean(goodwillWaiver);

  const certifierId = actorIdentity(actor);
  if (requiresDualControl && (certifierId === claim.inspection.inspectedById || certifierId === claim.submittedById)) {
    const err = new Error('Dual-Control SoD: high-value, fraud-flagged, or goodwill-waived RMA claims cannot be certified by the submitter or bench inspector');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const cert = signCertificate(state, 'WFCL1', {
    claimId: claim.id,
    rmaNumber: claim.rmaNumber,
    serialNumber: claim.serialNumber,
    sku: claim.sku,
    lotCode: claim.lotCode,
    customerId: claim.customerId,
    periodKey: claim.periodKey,
    accountingType: claim.accountingType,
    disposition: claim.disposition,
    ntfFound: Boolean(claim.inspection.ntfFound),
    rootCause: claim.inspection.rootCause,
    grossCostCents: claim.approvedCostCents,
    deductibleCents: claim.customerDeductibleCents,
    netPayoutCents: claim.netPayoutCents,
    fraudScore: claim.fraud.score,
    goodwillWaiverId: claim.waiverId || null,
    certifiedBy: actorLabel(actor),
    notes: String(input.notes || 'Certified for warranty settlement').trim(),
  });

  claim.status = 'CERTIFIED';
  claim.certifiedBy = actorLabel(actor);
  claim.certifiedById = certifierId;
  claim.certifiedAt = cert.issuedAt;
  claim.certificate = cert;

  appendAudit(state, {
    action: 'claim.certified',
    actor,
    customerId: claim.customerId,
    targetId: claim.id,
    details: {
      rmaNumber: claim.rmaNumber,
      netPayoutCents: claim.netPayoutCents,
      disposition: claim.disposition,
      kid: cert.kid,
      dualControl: requiresDualControl,
    },
  });
  return claim;
}

function createVendorRecovery(state, actor, input) {
  if (!Array.isArray(state.vendorRecoveries)) state.vendorRecoveries = [];
  const claimIds = Array.isArray(input.claimIds) ? input.claimIds : (input.claimId ? [input.claimId] : []);
  if (claimIds.length === 0) {
    const err = new Error('At least one claimId is required for supplier vendor recovery');
    err.status = 400;
    err.code = 'INVALID_RECOVERY_INPUT';
    throw err;
  }

  const matchedClaims = [];
  let totalGrossCents = 0n;
  let totalRecoveryCents = 0n;
  let supplierId = input.supplierId || null;
  let supplierName = input.supplierName || null;
  let lotCode = input.lotCode || null;
  let periodKey = input.periodKey || null;

  for (const cid of claimIds) {
    const claim = (state.claims || []).find((c) => c.id === cid);
    if (!claim) {
      const err = new Error(`Claim ${cid} not found`);
      err.status = 404;
      err.code = 'CLAIM_NOT_FOUND';
      throw err;
    }
    if (claim.status !== 'CERTIFIED') {
      const err = new Error(`Claim ${cid} must be CERTIFIED before vendor recovery chargeback`);
      err.status = 409;
      err.code = 'CLAIM_NOT_CERTIFIED';
      throw err;
    }
    if (claim.inspection?.ntfFound) {
      const err = new Error(`Claim ${cid} is No-Trouble-Found (NTF) and cannot be charged back to a component supplier`);
      err.status = 422;
      err.code = 'NTF_NON_RECOVERABLE';
      throw err;
    }
    if (claim.inspection?.rootCause !== 'SUPPLIER_COMPONENT_DEFECT') {
      const err = new Error(`Claim ${cid} rootCause (${claim.inspection?.rootCause}) is not SUPPLIER_COMPONENT_DEFECT`);
      err.status = 422;
      err.code = 'NON_SUPPLIER_ROOT_CAUSE';
      throw err;
    }
    if (claim.vendorRecoveryId) {
      const err = new Error(`Claim ${cid} is already linked to vendor recovery ${claim.vendorRecoveryId}`);
      err.status = 409;
      err.code = 'DUPLICATE_VENDOR_RECOVERY';
      throw err;
    }

    const unit = (state.serials || []).find((s) => s.serialNumber === claim.serialNumber);
    const pol = (state.policies || []).find((p) => p.id === claim.policyId);
    const recoveryBps = input.recoveryBps !== undefined
      ? Number(input.recoveryBps)
      : (pol ? Number(pol.supplierRecoveryBps || 0) : 0);

    if (!Number.isInteger(recoveryBps) || recoveryBps <= 0 || recoveryBps > 10000) {
      const err = new Error('Supplier recovery rate (bps) must be an integer between 1 and 10000');
      err.status = 422;
      err.code = 'INVALID_RECOVERY_BPS';
      throw err;
    }

    const baseCents = BigInt(claim.netPayoutCents > 0 ? claim.netPayoutCents : claim.approvedCostCents);
    const recCents = divRoundHalfUp(baseCents * BigInt(recoveryBps), 10000n);
    totalGrossCents += baseCents;
    totalRecoveryCents += recCents;
    if (!supplierId && unit) supplierId = unit.supplierId;
    if (!supplierName && unit) supplierName = unit.supplierName;
    if (!lotCode && unit) lotCode = unit.lotCode;
    if (!periodKey) periodKey = claim.periodKey;

    matchedClaims.push({
      claimId: claim.id,
      rmaNumber: claim.rmaNumber,
      serialNumber: claim.serialNumber,
      defectiveComponentSku: claim.inspection.defectiveComponentSku,
      baseCostCents: Number(baseCents),
      recoveryBps,
      recoveryCents: Number(recCents),
    });
  }

  const memo = {
    id: input.id || randomId('vrec'),
    debitMemoNumber: input.debitMemoNumber || `VRM-${new Date().getUTCFullYear()}-${String(state.vendorRecoveries.length + 501)}`,
    supplierId: supplierId || 'sup_default',
    supplierName: supplierName || 'Component Supplier',
    lotCode: lotCode || 'MULTI-LOT',
    periodKey: periodKey || derivePeriodKey(),
    claimIds: matchedClaims.map((m) => m.claimId),
    lineItems: matchedClaims,
    totalBaseCostCents: Number(totalGrossCents),
    totalRecoveryCents: Number(totalRecoveryCents),
    status: 'DRAFT',
    createdBy: actorLabel(actor),
    createdById: actorIdentity(actor),
    createdAt: new Date().toISOString(),
    certificate: null,
  };

  for (const cid of memo.claimIds) {
    const c = state.claims.find((x) => x.id === cid);
    if (c) c.vendorRecoveryId = memo.id;
  }

  state.vendorRecoveries.push(memo);
  appendAudit(state, {
    action: 'vendor_recovery.created',
    actor,
    targetId: memo.id,
    details: { supplierId: memo.supplierId, claimCount: memo.claimIds.length, totalRecoveryCents: memo.totalRecoveryCents },
  });
  return memo;
}

function certifyVendorRecovery(state, actor, recoveryId) {
  assertNotFrozen(state);
  const memo = (state.vendorRecoveries || []).find((m) => m.id === recoveryId);
  if (!memo) {
    const err = new Error('Vendor recovery debit memo not found');
    err.status = 404;
    err.code = 'RECOVERY_NOT_FOUND';
    throw err;
  }
  if (memo.status === 'ISSUED' || memo.status === 'SETTLED') {
    const err = new Error(`Vendor recovery ${memo.id} is already ${memo.status}`);
    err.status = 409;
    err.code = 'RECOVERY_ALREADY_CERTIFIED';
    throw err;
  }
  if (actorIdentity(actor) === memo.createdById) {
    const err = new Error('Dual-Control SoD: vendor recovery debit memo cannot be certified by its creator');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const cert = signCertificate(state, 'WFVR1', {
    recoveryId: memo.id,
    debitMemoNumber: memo.debitMemoNumber,
    supplierId: memo.supplierId,
    supplierName: memo.supplierName,
    lotCode: memo.lotCode,
    periodKey: memo.periodKey,
    claimIds: memo.claimIds,
    totalBaseCostCents: memo.totalBaseCostCents,
    totalRecoveryCents: memo.totalRecoveryCents,
    certifiedBy: actorLabel(actor),
  });

  memo.status = 'ISSUED';
  memo.certifiedBy = actorLabel(actor);
  memo.certifiedById = actorIdentity(actor);
  memo.certifiedAt = cert.issuedAt;
  memo.certificate = cert;

  appendAudit(state, {
    action: 'vendor_recovery.certified',
    actor,
    targetId: memo.id,
    details: { debitMemoNumber: memo.debitMemoNumber, totalRecoveryCents: memo.totalRecoveryCents, kid: cert.kid },
  });
  return memo;
}

function computeRmaMetrics(state) {
  const claims = state.claims || [];
  let openCount = 0;
  let fraudHoldCount = 0;
  let certifiedCount = 0;
  let deniedCount = 0;
  let inspectedCount = 0;
  let ntfCount = 0;
  let staleOpenCount = 0;
  let totalCertifiedPayoutCents = 0n;
  const nowIso = new Date().toISOString();

  for (const c of claims) {
    if (OPEN_CLAIM_STATUSES.has(c.status)) {
      openCount++;
      const age = daysBetween(c.claimDate || c.createdAt, nowIso);
      if (age !== null && age > 14) staleOpenCount++;
    }
    if (c.status === 'FRAUD_HOLD') fraudHoldCount++;
    if (c.status === 'CERTIFIED') {
      certifiedCount++;
      totalCertifiedPayoutCents += BigInt(c.netPayoutCents || 0);
    }
    if (c.status === 'DENIED') deniedCount++;
    if (c.inspection) {
      inspectedCount++;
      if (c.inspection.ntfFound) ntfCount++;
    }
  }

  const ntfRateBps = inspectedCount > 0 ? Number(divRoundHalfUp(BigInt(ntfCount) * 10000n, BigInt(inspectedCount))) : 0;
  let totalVendorRecoveryCents = 0n;
  for (const m of state.vendorRecoveries || []) {
    if (m.status === 'ISSUED' || m.status === 'SETTLED') {
      totalVendorRecoveryCents += BigInt(m.totalRecoveryCents || 0);
    }
  }

  return {
    totalClaims: claims.length,
    openCount,
    fraudHoldCount,
    certifiedCount,
    deniedCount,
    inspectedCount,
    ntfCount,
    ntfRateBps,
    staleOpenCount,
    totalCertifiedPayoutCents: Number(totalCertifiedPayoutCents),
    totalVendorRecoveryCents: Number(totalVendorRecoveryCents),
  };
}

module.exports = {
  OPEN_CLAIM_STATUSES,
  VALID_DISPOSITIONS,
  VALID_ROOT_CAUSES,
  assertNotFrozen,
  assertPeriodNotLocked,
  hasActiveWaiver,
  evaluateClaimFraud,
  submitClaim,
  inspectClaim,
  clearFraudHold,
  certifyClaim,
  createVendorRecovery,
  certifyVendorRecovery,
  computeRmaMetrics,
};
