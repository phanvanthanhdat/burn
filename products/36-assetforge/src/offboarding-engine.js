'use strict';

const { randomId, appendAudit } = require('./security');
const { computeDepreciation, addCustodyEvent } = require('./asset-engine');
const { evaluateAssetCompliance, getCompliancePolicy } = require('./compliance-engine');

function startOffboarding(state, input, actor = 'hr_ops') {
  const employee = (state.employees || []).find(
    (e) => e.id === input.employeeId || (input.employeeEmail && e.email.toLowerCase() === String(input.employeeEmail).toLowerCase())
  );
  if (!employee) {
    throw Object.assign(new Error('Employee not found'), { statusCode: 404, code: 'EMPLOYEE_NOT_FOUND' });
  }
  const existingOpen = (state.offboardingCases || []).find(
    (c) => c.employeeId === employee.id && c.status !== 'CLOSED_VERIFIED'
  );
  if (existingOpen) {
    throw Object.assign(
      new Error(`Employee already has an active offboarding case (${existingOpen.id})`),
      { statusCode: 409, code: 'OFFBOARDING_ALREADY_ACTIVE' }
    );
  }

  const nowMs = Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const returnSlaDays = Math.min(90, Math.max(1, Number(input.returnSlaDays || 14)));
  const terminationDate = input.terminationDate || nowIso.slice(0, 10);
  const returnDueAt = input.returnDueAt || new Date(nowMs + returnSlaDays * 86400000).toISOString();

  const heldAssets = (state.assets || []).filter(
    (a) => a.assignedToEmployeeId === employee.id && ['ASSIGNED', 'PENDING_HANDOVER', 'RETURN_REQUESTED', 'IN_TRANSIT'].includes(a.status)
  );

  const caseId = randomId('off');
  let atRiskBookValueCents = 0;
  const items = heldAssets.map((a) => {
    const dep = computeDepreciation(a, nowMs);
    atRiskBookValueCents += dep.bookValueCents;
    a.status = 'RETURN_REQUESTED';
    a.offboardingCaseId = caseId;
    a.updatedAt = nowIso;
    addCustodyEvent(a, 'OFFBOARDING_RETURN_REQUESTED', actor, {
      offboardingCaseId: caseId,
      returnDueAt,
      bookValueCents: dep.bookValueCents
    });
    return {
      assetId: a.id,
      assetTag: a.assetTag,
      serialNumber: a.serialNumber,
      model: `${a.manufacturer} ${a.model}`,
      bookValueCents: dep.bookValueCents,
      returnStatus: 'RETURN_REQUESTED',
      carrier: null,
      trackingNumber: null,
      shippedAt: null,
      receivedAt: null,
      receivedCondition: null,
      damageFeeCents: 0,
      wipeCertificateId: null,
      buyoutApprovedCents: null
    };
  });

  employee.status = 'OFFBOARDING';
  employee.terminationDate = terminationDate;
  employee.updatedAt = nowIso;

  const offCase = {
    id: caseId,
    employeeId: employee.id,
    employeeName: employee.name,
    employeeEmail: employee.email,
    department: employee.department,
    terminationDate,
    returnSlaDays,
    returnDueAt,
    shippingAddress: String(input.shippingAddress || 'HQ IT Vault, 548 Market St, San Francisco, CA').trim(),
    returnBoxSent: Boolean(input.returnBoxSent ?? true),
    notes: String(input.notes || '').trim(),
    status: items.length === 0 ? 'CLOSED_VERIFIED' : 'OPEN',
    atRiskBookValueCents,
    items,
    createdBy: actor,
    createdAt: nowIso,
    closedAt: items.length === 0 ? nowIso : null
  };

  state.offboardingCases.unshift(offCase);
  appendAudit(state, 'offboarding.started', actor, 'offboarding_case', caseId, {
    employeeId: employee.id,
    employeeEmail: employee.email,
    assetCount: items.length,
    atRiskBookValueCents
  });
  return offCase;
}

function recalculateCaseStatus(state, offCase) {
  const nowIso = new Date().toISOString();
  let atRisk = 0;
  let allDone = true;
  let anyInTransit = false;
  let anyPendingWipe = false;

  for (const item of offCase.items || []) {
    const asset = (state.assets || []).find((a) => a.id === item.assetId);
    if (asset && asset.lastWipeCertificateId && item.returnStatus === 'RECEIVED_PENDING_WIPE') {
      item.returnStatus = 'RETURNED_WIPED';
      item.wipeCertificateId = asset.lastWipeCertificateId;
    }
    if (['RETURNED_WIPED', 'BUYOUT_APPROVED', 'LOST_DOCUMENTED'].includes(item.returnStatus)) {
      continue;
    }
    allDone = false;
    if (item.returnStatus === 'IN_TRANSIT') anyInTransit = true;
    if (item.returnStatus === 'RECEIVED_PENDING_WIPE') anyPendingWipe = true;
    if (asset) {
      atRisk += computeDepreciation(asset).bookValueCents;
    }
  }

  offCase.atRiskBookValueCents = atRisk;
  if (allDone) {
    offCase.status = 'CLOSED_VERIFIED';
    offCase.closedAt = offCase.closedAt || nowIso;
    const emp = (state.employees || []).find((e) => e.id === offCase.employeeId);
    if (emp) {
      emp.status = 'OFFBOARDED';
      emp.updatedAt = nowIso;
    }
  } else if (anyPendingWipe) {
    offCase.status = 'RETURNED_AWAITING_WIPE';
  } else if (anyInTransit) {
    offCase.status = 'IN_TRANSIT';
  } else {
    offCase.status = 'OPEN';
  }
  return offCase;
}

function recordReturnShipment(state, caseId, assetId, input, actor) {
  const offCase = (state.offboardingCases || []).find((c) => c.id === caseId);
  if (!offCase) {
    throw Object.assign(new Error('Offboarding case not found'), { statusCode: 404, code: 'OFFBOARDING_NOT_FOUND' });
  }
  const item = (offCase.items || []).find((i) => i.assetId === assetId);
  if (!item) {
    throw Object.assign(new Error('Asset is not part of this offboarding case'), { statusCode: 404, code: 'CASE_ITEM_NOT_FOUND' });
  }
  const carrier = String(input.carrier || 'FEDEX').trim().toUpperCase();
  const trackingNumber = String(input.trackingNumber || '').trim();
  if (!trackingNumber || trackingNumber.length < 4) {
    throw Object.assign(new Error('trackingNumber is required (min 4 chars)'), { statusCode: 400, code: 'INVALID_TRACKING' });
  }

  const nowIso = new Date().toISOString();
  item.carrier = carrier;
  item.trackingNumber = trackingNumber;
  item.shippedAt = nowIso;
  item.returnStatus = 'IN_TRANSIT';

  const asset = (state.assets || []).find((a) => a.id === assetId);
  if (asset) {
    asset.status = 'IN_TRANSIT';
    asset.updatedAt = nowIso;
    addCustodyEvent(asset, 'RETURN_SHIPPED', actor, {
      offboardingCaseId: caseId,
      carrier,
      trackingNumber
    });
  }

  recalculateCaseStatus(state, offCase);
  appendAudit(state, 'offboarding.shipment_recorded', actor, 'offboarding_case', caseId, {
    assetId,
    assetTag: item.assetTag,
    carrier,
    trackingNumber
  });
  return offCase;
}

function receiveReturnedAsset(state, caseId, assetId, input, actor = 'it_ops') {
  const offCase = (state.offboardingCases || []).find((c) => c.id === caseId);
  if (!offCase) {
    throw Object.assign(new Error('Offboarding case not found'), { statusCode: 404, code: 'OFFBOARDING_NOT_FOUND' });
  }
  const item = (offCase.items || []).find((i) => i.assetId === assetId);
  if (!item) {
    throw Object.assign(new Error('Asset is not part of this offboarding case'), { statusCode: 404, code: 'CASE_ITEM_NOT_FOUND' });
  }
  const nowIso = new Date().toISOString();
  const receivedCondition = String(input.conditionGrade || 'GOOD').toUpperCase();
  const damageFeeCents = Math.max(0, Math.round(Number(input.damageFeeCents || 0)));

  item.receivedAt = nowIso;
  item.receivedCondition = receivedCondition;
  item.damageFeeCents = damageFeeCents;
  item.returnStatus = 'RECEIVED_PENDING_WIPE';

  const asset = (state.assets || []).find((a) => a.id === assetId);
  if (asset) {
    asset.status = 'RETURNED_PENDING_WIPE';
    asset.conditionGrade = receivedCondition;
    asset.location = String(input.location || 'HQ IT Intake Bench').trim();
    asset.updatedAt = nowIso;
    addCustodyEvent(asset, 'RETURN_RECEIVED_PENDING_WIPE', actor, {
      offboardingCaseId: caseId,
      receivedCondition,
      damageFeeCents,
      notes: String(input.notes || '').trim()
    });
  }

  recalculateCaseStatus(state, offCase);
  appendAudit(state, 'offboarding.asset_received', actor, 'offboarding_case', caseId, {
    assetId,
    assetTag: item.assetTag,
    receivedCondition,
    damageFeeCents
  });
  return offCase;
}

function approveEmployeeBuyout(state, caseId, assetId, input, actor = 'admin') {
  const offCase = (state.offboardingCases || []).find((c) => c.id === caseId);
  if (!offCase) {
    throw Object.assign(new Error('Offboarding case not found'), { statusCode: 404, code: 'OFFBOARDING_NOT_FOUND' });
  }
  const item = (offCase.items || []).find((i) => i.assetId === assetId);
  if (!item) {
    throw Object.assign(new Error('Asset is not part of this offboarding case'), { statusCode: 404, code: 'CASE_ITEM_NOT_FOUND' });
  }
  const asset = (state.assets || []).find((a) => a.id === assetId);
  if (!asset) {
    throw Object.assign(new Error('Asset not found'), { statusCode: 404, code: 'ASSET_NOT_FOUND' });
  }
  const dep = computeDepreciation(asset);
  const buyoutPriceCents = input.buyoutPriceCents !== undefined
    ? Math.max(0, Math.round(Number(input.buyoutPriceCents)))
    : dep.bookValueCents;

  if (!input.mdmUnenrolledConfirmed) {
    throw Object.assign(
      new Error('MDM unenrollment & corporate data removal must be confirmed before approving employee hardware buyout'),
      { statusCode: 409, code: 'MDM_UNENROLL_REQUIRED' }
    );
  }

  const nowIso = new Date().toISOString();
  item.returnStatus = 'BUYOUT_APPROVED';
  item.buyoutApprovedCents = buyoutPriceCents;
  asset.status = 'RETIRED';
  asset.internalNotes = `${asset.internalNotes ? `${asset.internalNotes} | ` : ''}Employee buyout approved for ${buyoutPriceCents} cents by ${actor}`;
  asset.updatedAt = nowIso;

  addCustodyEvent(asset, 'EMPLOYEE_BUYOUT_RETIRED', actor, {
    offboardingCaseId: caseId,
    buyoutPriceCents,
    bookValueCents: dep.bookValueCents
  });

  recalculateCaseStatus(state, offCase);
  appendAudit(state, 'offboarding.buyout_approved', actor, 'offboarding_case', caseId, {
    assetId,
    assetTag: asset.assetTag,
    buyoutPriceCents
  });
  return offCase;
}

function syncWipeToOffboardingCases(state, assetId, wipeCertId) {
  for (const offCase of state.offboardingCases || []) {
    if (offCase.status === 'CLOSED_VERIFIED') continue;
    const item = (offCase.items || []).find((i) => i.assetId === assetId);
    if (item && item.returnStatus === 'RECEIVED_PENDING_WIPE') {
      item.returnStatus = 'RETURNED_WIPED';
      item.wipeCertificateId = wipeCertId;
      recalculateCaseStatus(state, offCase);
    }
  }
}

function runGovernanceSweep(state, actor = 'system', nowMs = Date.now()) {
  if (!state.sweepCooldowns) state.sweepCooldowns = {};
  const cooldownMs = 24 * 60 * 60 * 1000;
  const alerts = [];
  const suppressed = [];
  const policy = getCompliancePolicy(state);

  const emitIfCooled = (dedupKey, alertObj) => {
    const lastFired = state.sweepCooldowns[dedupKey];
    if (lastFired && (nowMs - Date.parse(lastFired)) < cooldownMs) {
      suppressed.push(dedupKey);
      return;
    }
    state.sweepCooldowns[dedupKey] = new Date(nowMs).toISOString();
    alerts.push({ id: randomId('alr'), dedupKey, ts: new Date(nowMs).toISOString(), ...alertObj });
  };

  for (const offCase of state.offboardingCases || []) {
    if (offCase.status === 'CLOSED_VERIFIED') continue;
    if (offCase.returnDueAt && Date.parse(offCase.returnDueAt) < nowMs) {
      const overdueDays = Math.max(1, Math.floor((nowMs - Date.parse(offCase.returnDueAt)) / 86400000));
      emitIfCooled(`offboarding_overdue:${offCase.id}`, {
        type: 'OFFBOARDING_RETURN_OVERDUE',
        severity: 'CRITICAL',
        targetId: offCase.id,
        message: `Offboarding hardware return for ${offCase.employeeName} (${offCase.employeeEmail}) is ${overdueDays}d overdue ($${(offCase.atRiskBookValueCents / 100).toFixed(2)} book value at risk)`
      });
    }
  }

  for (const asset of state.assets || []) {
    if (asset.complianceException && asset.complianceException.status === 'ACTIVE' && asset.complianceException.expiresAt) {
      if (Date.parse(asset.complianceException.expiresAt) <= nowMs) {
        asset.complianceException.status = 'EXPIRED';
        emitIfCooled(`exception_expired:${asset.id}:${asset.complianceException.id}`, {
          type: 'COMPLIANCE_EXCEPTION_EXPIRED',
          severity: 'HIGH',
          targetId: asset.id,
          message: `Compliance exception expired for ${asset.assetTag} (${asset.manufacturer} ${asset.model})`
        });
      }
    }

    const comp = evaluateAssetCompliance(asset, policy, nowMs);
    if (comp.applicable && comp.status === 'NON_COMPLIANT') {
      const codes = comp.violations.map((v) => v.code).join(',');
      emitIfCooled(`endpoint_non_compliant:${asset.id}`, {
        type: 'ENDPOINT_NON_COMPLIANT',
        severity: 'HIGH',
        targetId: asset.id,
        message: `Endpoint ${asset.assetTag} (${asset.assignedToEmail || 'Unassigned'}) failed compliance: ${codes}`
      });
    }

    if (asset.status === 'PENDING_HANDOVER' && asset.assignedAt) {
      const pendingDays = Math.floor((nowMs - Date.parse(asset.assignedAt)) / 86400000);
      if (pendingDays >= 7) {
        emitIfCooled(`handover_overdue:${asset.id}`, {
          type: 'HANDOVER_SIGNATURE_OVERDUE',
          severity: 'MEDIUM',
          targetId: asset.id,
          message: `Employee ${asset.assignedToName} has not signed handover receipt for ${asset.assetTag} (${pendingDays}d pending)`
        });
      }
    }

    const dep = computeDepreciation(asset, nowMs);
    if (asset.status !== 'RETIRED' && dep.warrantyStatus === 'EXPIRING_SOON') {
      emitIfCooled(`warranty_expiring:${asset.id}`, {
        type: 'WARRANTY_EXPIRING_SOON',
        severity: 'LOW',
        targetId: asset.id,
        message: `Warranty for ${asset.assetTag} expires in ${dep.warrantyDaysRemaining} days`
      });
    }
  }

  const sweepSummary = {
    sweptAt: new Date(nowMs).toISOString(),
    actor,
    alertsEmitted: alerts.length,
    alertsSuppressedByCooldown: suppressed.length,
    alerts
  };
  state.lastSweepAt = sweepSummary.sweptAt;
  appendAudit(state, 'governance.sweep_completed', actor, 'workspace', state.workspace?.id || 'ws', {
    alertsEmitted: alerts.length,
    alertsSuppressedByCooldown: suppressed.length
  });
  return sweepSummary;
}

module.exports = {
  startOffboarding,
  recalculateCaseStatus,
  recordReturnShipment,
  receiveReturnedAsset,
  approveEmployeeBuyout,
  syncWipeToOffboardingCases,
  runGovernanceSweep
};
