'use strict';

const {
  randomId,
  signCertificate,
  verifyActorEsigReauth,
  canAccessRegion,
} = require('./security');
const {
  validateGtin14,
  validateGln13,
  validateFdaFfrn,
  validateDunsNumber,
  validateTlc,
  classifyFoodProduct,
  validateCteKdeEvent,
  traceLotGenealogy,
  evaluateHaccpCcp,
  evaluateRecallClock,
  computeRecallExposure,
  scanFoodTextForPii,
  scanLabelForUndeclaredAllergens,
} = require('./fsma-engine');

const DEFAULT_FSMA_CONTROLS = [
  { code: 'FSMA-204-01', framework: 'FDA_FSMA_204', section: '21 CFR §1.1315', title: 'Written Food Traceability Plan & FTL Commodity Map', mandatory: true },
  { code: 'FSMA-204-02', framework: 'FDA_FSMA_204', section: '21 CFR §1.1320', title: 'Traceability Lot Code (TLC) Assignment & Source GLN Integrity', mandatory: true },
  { code: 'FSMA-204-03', framework: 'FDA_FSMA_204', section: '21 CFR §1.1325-1350', title: 'Critical Tracking Events (CTE) & Mandatory KDE Capture', mandatory: true },
  { code: 'FSMA-204-04', framework: 'FDA_FSMA_204', section: '21 CFR §1.1455(c)(3)', title: '24-Hour FDA Electronic Sortable Spreadsheet Generation', mandatory: true },
  { code: 'FSMA-204-05', framework: 'FDA_FSMA_204', section: '21 CFR §1.1455(c)(1)', title: '24-Month Tamper-Evident Traceability Record Vault', mandatory: true },
  { code: 'HACCP-117-01', framework: 'FDA_21CFR117', section: '21 CFR §117.130', title: 'Written Hazard Analysis & Preventive Controls Plan (PCQI Signed)', mandatory: true },
  { code: 'HACCP-117-02', framework: 'FDA_21CFR117', section: '21 CFR §117.145', title: 'Thermal Kill-Step & Cold-Chain CCP Monitoring & Corrective Actions', mandatory: true },
  { code: 'ALLERGEN-403-01', framework: 'FALCPA_FASTER', section: 'FD&C Act §403(w)', title: 'Big-9 Allergen Declaration (incl. Sesame) & Line Changeover Swabs', mandatory: true },
  { code: 'FSVP-1500-01', framework: 'FDA_FSVP', section: '21 CFR §1.500-1.509', title: 'Foreign Supplier Verification Program (FSVP) & DUNS Qualification', mandatory: true },
  { code: 'RECALL-417-01', framework: 'FDA_RFR', section: 'FD&C Act §417', title: '24-Hour Reportable Food Registry (RFR) & Mock Recall Drill <=4h', mandatory: true },
  { code: 'EU-178-01', framework: 'EU_REG_178_2002', section: 'Article 18', title: 'EU General Food Law One-Step-Back / One-Step-Forward Genealogy', mandatory: true },
  { code: 'EU-RASFF-01', framework: 'EU_REG_178_2002', section: 'Article 19', title: 'EU Withdrawal Procedure & 24-Hour RASFF Alert Readiness', mandatory: true },
];

function makeError(status, code, message, details) {
  const err = new Error(message);
  err.status = status;
  err.code = code;
  if (details) err.details = details;
  return err;
}

function assertNotFrozen(state, region) {
  const freezes = state.regionFreezes || {};
  const key = String(region || 'US_FDA').toUpperCase();
  if (freezes[key] && freezes[key].active) {
    throw makeError(
      423,
      'INSPECTION_FREEZE_ACTIVE',
      `Region "${key}" is under active FDA / EU Food Safety Inspection Freeze (${freezes[key].reason})`,
      { freeze: freezes[key] }
    );
  }
}

function getActiveWaiversForProduct(state, productId) {
  const now = Date.now();
  return (state.waivers || []).filter(
    (w) =>
      w.productId === productId &&
      w.status === 'APPROVED' &&
      (!w.expiresAt || new Date(w.expiresAt).getTime() > now)
  );
}

function registerFoodProduct(state, input, actor) {
  const region = String(input.region || 'US_FDA').toUpperCase();
  if (!canAccessRegion(actor, region)) {
    throw makeError(403, 'REGION_SCOPE_DENIED', `Actor is not authorized for region "${region}"`);
  }
  assertNotFrozen(state, region);

  const piiCheck = scanFoodTextForPii(`${input.name || ''} ${input.facilityName || ''} ${input.description || ''}`);
  if (!piiCheck.clean) {
    throw makeError(400, 'CONSUMER_PII_DETECTED', 'Raw consumer PII detected in product/facility metadata', {
      findings: piiCheck.findings,
    });
  }

  const gtinCheck = validateGtin14(input.gtin14);
  if (!gtinCheck.valid) {
    throw makeError(400, 'INVALID_GTIN14', gtinCheck.reason, { gtinCheck });
  }
  const glnCheck = validateGln13(input.facilityGln);
  if (!glnCheck.valid) {
    throw makeError(400, 'INVALID_GLN13', glnCheck.reason, { glnCheck });
  }
  const ffrnCheck = validateFdaFfrn(input.fdaFfrn);
  if (!ffrnCheck.valid) {
    throw makeError(400, 'INVALID_FDA_FFRN', ffrnCheck.reason, { ffrnCheck });
  }
  if (input.importerDuns) {
    const dunsCheck = validateDunsNumber(input.importerDuns);
    if (!dunsCheck.valid) {
      throw makeError(400, 'INVALID_DUNS', dunsCheck.reason, { dunsCheck });
    }
  }

  const allergenScan = scanLabelForUndeclaredAllergens(
    input.ingredientStatement || '',
    input.declaredAllergens || []
  );

  const classification = classifyFoodProduct(input);
  const now = new Date().toISOString();
  const productId = input.id || randomId('prod');
  const product = {
    id: productId,
    name: String(input.name || 'Untitled FTL Food Product').trim(),
    sku: String(input.sku || `SKU-${productId.slice(-6).toUpperCase()}`).trim(),
    region,
    facilityName: String(input.facilityName || 'Primary Cold-Chain Processing Facility').trim(),
    facilityGln: glnCheck.value,
    gtin14: gtinCheck.value,
    fdaFfrn: ffrnCheck.value,
    importerDuns: input.importerDuns ? validateDunsNumber(input.importerDuns).formatted : null,
    pcqiName: String(input.pcqiName || (actor && actor.name) || 'Assigned PCQI Lead').trim(),
    ingredientStatement: String(input.ingredientStatement || '').trim(),
    declaredAllergens: Array.isArray(input.declaredAllergens)
      ? input.declaredAllergens.map((a) => String(a).trim().toUpperCase())
      : [],
    allergenCheck: allergenScan,
    classification,
    planCertified: false,
    planCert: null,
    createdBy: actor ? actor.id : 'system',
    createdAt: now,
    updatedAt: now,
  };

  if (!Array.isArray(state.products)) state.products = [];
  state.products.push(product);

  if (!Array.isArray(state.controls)) state.controls = [];
  for (const tpl of DEFAULT_FSMA_CONTROLS) {
    state.controls.push({
      id: randomId('ctl'),
      productId,
      region,
      code: tpl.code,
      framework: tpl.framework,
      section: tpl.section,
      title: tpl.title,
      mandatory: tpl.mandatory,
      status: 'IN_PROGRESS',
      evidenceRef: 'Pending PCQI verification',
      updatedBy: actor ? actor.id : 'system',
      updatedAt: now,
    });
  }

  return product;
}

function updateControlStatus(state, controlId, input, actor) {
  const ctl = (state.controls || []).find((c) => c.id === controlId);
  if (!ctl) throw makeError(404, 'CONTROL_NOT_FOUND', `Control "${controlId}" not found`);
  if (!canAccessRegion(actor, ctl.region)) {
    throw makeError(403, 'REGION_SCOPE_DENIED', `Actor cannot modify controls in region "${ctl.region}"`);
  }
  assertNotFrozen(state, ctl.region);

  const nextStatus = String(input.status || '').trim().toUpperCase();
  if (!['PASS', 'FAIL', 'IN_PROGRESS', 'NOT_APPLICABLE'].includes(nextStatus)) {
    throw makeError(400, 'INVALID_CONTROL_STATUS', `Unsupported control status "${nextStatus}"`);
  }
  ctl.status = nextStatus;
  if (input.evidenceRef !== undefined) ctl.evidenceRef = String(input.evidenceRef).trim();
  ctl.updatedBy = actor ? actor.id : 'system';
  ctl.updatedAt = new Date().toISOString();
  return ctl;
}

function recordCteEvent(state, input, actor) {
  const product = (state.products || []).find((p) => p.id === input.productId);
  if (!product) throw makeError(404, 'PRODUCT_NOT_FOUND', `Food product "${input.productId}" not found`);
  if (!canAccessRegion(actor, product.region)) {
    throw makeError(403, 'REGION_SCOPE_DENIED', `Actor cannot log CTE events for region "${product.region}"`);
  }
  assertNotFrozen(state, product.region);

  const piiCheck = scanFoodTextForPii(`${input.productDescription || ''} ${input.notes || ''}`);
  if (!piiCheck.clean) {
    throw makeError(400, 'CONSUMER_PII_DETECTED', 'Consumer PII blocked from CTE/KDE ledger', {
      findings: piiCheck.findings,
    });
  }

  const enriched = {
    ...input,
    maxAllowedTempC:
      input.maxAllowedTempC !== undefined ? input.maxAllowedTempC : product.classification.coldChainMaxC,
  };
  const validation = validateCteKdeEvent(enriched);
  if (!validation.valid) {
    throw makeError(400, 'INVALID_CTE_KDE_EVENT', validation.errors.join('; '), { validation });
  }

  const normalizedTlc = input.tlc ? validateTlc(input.tlc).value : null;
  const now = new Date().toISOString();
  const ev = {
    id: randomId('cte'),
    productId: product.id,
    region: product.region,
    ftlCategory: product.classification.ftlCategory,
    cteType: validation.cteType,
    tlc: normalizedTlc,
    tlcSourceGln: input.tlcSourceGln || product.facilityGln,
    locationGln: input.locationGln || input.shipFromGln || input.receivedAtGln || product.facilityGln,
    recipientLocationGln: input.recipientLocationGln || null,
    shipFromGln: input.shipFromGln || null,
    shipToGln: input.shipToGln || null,
    receivedFromGln: input.receivedFromGln || null,
    receivedAtGln: input.receivedAtGln || null,
    eventDate: String(input.eventDate),
    commodity: input.commodity || product.name,
    productDescription: input.productDescription || product.name,
    quantity: Number(input.quantity),
    unit: String(input.unit || 'KG').trim().toUpperCase(),
    farmOrFieldId: input.farmOrFieldId || null,
    coolingMethod: input.coolingMethod || null,
    sourceHarvestRef: input.sourceHarvestRef || null,
    vesselName: input.vesselName || null,
    harvestDateRange: input.harvestDateRange || null,
    referenceDocType: input.referenceDocType ? String(input.referenceDocType).trim().toUpperCase() : null,
    referenceDocNumber: input.referenceDocNumber ? String(input.referenceDocNumber).trim() : null,
    sscc18: input.sscc18 ? String(input.sscc18).trim() : null,
    inputTlcs: Array.isArray(input.inputTlcs)
      ? input.inputTlcs.map((x) => ({
          tlc: String(x.tlc).trim().toUpperCase(),
          quantity: Number(x.quantity),
          unit: String(x.unit || input.unit || 'KG').trim().toUpperCase(),
        }))
      : [],
    killStepApplied: Boolean(input.killStepApplied),
    recordedTempC:
      input.recordedTempC !== undefined && input.recordedTempC !== null && input.recordedTempC !== ''
        ? Number(input.recordedTempC)
        : null,
    maxAllowedTempC: Number(enriched.maxAllowedTempC),
    coldChainExcursion: validation.coldChainExcursion,
    warnings: validation.warnings,
    lotReleaseCert: null,
    createdBy: actor ? actor.id : 'system',
    createdAt: now,
  };

  if (!Array.isArray(state.cteEvents)) state.cteEvents = [];
  state.cteEvents.push(ev);
  return ev;
}

function recordHaccpCcpCheck(state, input, actor) {
  const product = (state.products || []).find((p) => p.id === input.productId);
  if (!product) throw makeError(404, 'PRODUCT_NOT_FOUND', `Food product "${input.productId}" not found`);
  if (!canAccessRegion(actor, product.region)) {
    throw makeError(403, 'REGION_SCOPE_DENIED', `Actor cannot record HACCP CCP checks in region "${product.region}"`);
  }
  assertNotFrozen(state, product.region);

  const evaluation = evaluateHaccpCcp(input);
  const now = new Date().toISOString();
  const ccp = {
    id: randomId('ccp'),
    productId: product.id,
    region: product.region,
    tlc: input.tlc ? validateTlc(input.tlc).value : null,
    ccpCode: String(input.ccpCode || 'CCP-1').trim().toUpperCase(),
    ccpName: String(input.ccpName || evaluation.ccpType).trim(),
    ccpType: evaluation.ccpType,
    measuredValue: evaluation.measuredValue,
    unit: String(input.unit || (evaluation.ccpType.includes('PH') ? 'pH' : evaluation.ccpType.includes('AW') ? 'Aw' : 'C')),
    criticalLimitText: evaluation.criticalLimitText,
    evaluation,
    status: evaluation.blocksLotRelease ? 'QUARANTINED_OPEN' : 'IN_SPEC',
    dispositionAction: null,
    capaSummary: null,
    cert: null,
    createdBy: actor ? actor.id : 'system',
    createdAt: now,
    updatedAt: now,
  };

  if (!Array.isArray(state.ccpChecks)) state.ccpChecks = [];
  state.ccpChecks.unshift(ccp);
  return ccp;
}

function dispositionCcpDeviation(state, ccpId, input, actor) {
  const ccp = (state.ccpChecks || []).find((c) => c.id === ccpId);
  if (!ccp) throw makeError(404, 'CCP_NOT_FOUND', `HACCP CCP record "${ccpId}" not found`);
  if (!canAccessRegion(actor, ccp.region)) {
    throw makeError(403, 'REGION_SCOPE_DENIED', `Actor cannot disposition CCPs in region "${ccp.region}"`);
  }
  assertNotFrozen(state, ccp.region);

  if (actor && ccp.createdBy === actor.id) {
    throw makeError(
      409,
      'SOD_VIOLATION',
      'Dual-Control Separation of Duties: creator of a HACCP CCP deviation cannot self-disposition it'
    );
  }

  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning || 'CCP_DEVIATION_DISPOSITIONED', [
    'CCP_DEVIATION_DISPOSITIONED',
    'PCQI_LOT_RELEASED',
  ]);

  const action = String(input.dispositionAction || '').trim().toUpperCase();
  if (!['REWORK_KILL_STEP', 'DESTROY_LOT', 'VERIFIED_SAFE_HOLD_RELEASE', 'RELABEL_ALLERGEN'].includes(action)) {
    throw makeError(400, 'INVALID_DISPOSITION', `Unsupported CCP dispositionAction "${action}"`);
  }
  if (!input.capaSummary || String(input.capaSummary).trim().length < 8) {
    throw makeError(400, 'CAPA_REQUIRED', 'Written preventive CAPA root-cause summary (>= 8 chars) is required under 21 CFR §117.150');
  }

  ccp.status = 'DISPOSITIONED';
  ccp.dispositionAction = action;
  ccp.capaSummary = String(input.capaSummary).trim();
  ccp.dispositionedBy = actor.id;
  ccp.dispositionedAt = esig.signedAt;
  ccp.updatedAt = esig.signedAt;
  ccp.cert = signCertificate(state, 'FSCP1', {
    ccpId: ccp.id,
    productId: ccp.productId,
    tlc: ccp.tlc,
    ccpCode: ccp.ccpCode,
    dispositionAction: action,
    capaSummary: ccp.capaSummary,
    esig,
  });
  return ccp;
}

function registerFsvpSupplier(state, input, actor) {
  const product = (state.products || []).find((p) => p.id === input.productId);
  if (!product) throw makeError(404, 'PRODUCT_NOT_FOUND', `Food product "${input.productId}" not found`);
  if (!canAccessRegion(actor, product.region)) {
    throw makeError(403, 'REGION_SCOPE_DENIED', `Actor cannot manage FSVP suppliers in region "${product.region}"`);
  }
  assertNotFrozen(state, product.region);

  const duns = validateDunsNumber(input.dunsNumber);
  if (!duns.valid) throw makeError(400, 'INVALID_DUNS', duns.reason, { duns });
  const ffrn = validateFdaFfrn(input.fdaFfrn);
  if (!ffrn.valid) throw makeError(400, 'INVALID_FDA_FFRN', ffrn.reason, { ffrn });
  const gln = validateGln13(input.supplierGln);
  if (!gln.valid) throw makeError(400, 'INVALID_GLN13', gln.reason, { gln });

  const now = new Date().toISOString();
  const sup = {
    id: randomId('fsvp'),
    productId: product.id,
    region: product.region,
    supplierName: String(input.supplierName || 'Foreign Food Supplier').trim(),
    countryCode: String(input.countryCode || 'NO').trim().toUpperCase(),
    dunsNumber: duns.formatted,
    fdaFfrn: ffrn.value,
    supplierGln: gln.value,
    gfsiScheme: String(input.gfsiScheme || 'BRCGS_FOOD_V9').trim().toUpperCase(),
    lastOnsiteAuditDate: input.lastOnsiteAuditDate || now.slice(0, 10),
    nextAuditDueAt:
      input.nextAuditDueAt || new Date(Date.now() + 365 * 24 * 3600 * 1000).toISOString().slice(0, 10),
    sahcodhaHazard: Boolean(input.sahcodhaHazard), // Serious Adverse Health Consequences or Death to Humans or Animals (requires annual onsite audit under §1.506(d)(2))
    status: 'PENDING_VERIFICATION',
    cert: null,
    createdBy: actor ? actor.id : 'system',
    createdAt: now,
    updatedAt: now,
  };

  if (!Array.isArray(state.fsvpSuppliers)) state.fsvpSuppliers = [];
  state.fsvpSuppliers.unshift(sup);
  return sup;
}

function approveFsvpSupplier(state, supplierId, input, actor) {
  const sup = (state.fsvpSuppliers || []).find((s) => s.id === supplierId);
  if (!sup) throw makeError(404, 'FSVP_NOT_FOUND', `FSVP foreign supplier "${supplierId}" not found`);
  if (!canAccessRegion(actor, sup.region)) {
    throw makeError(403, 'REGION_SCOPE_DENIED', `Actor cannot approve FSVP suppliers in region "${sup.region}"`);
  }
  assertNotFrozen(state, sup.region);

  if (actor && sup.createdBy === actor.id) {
    throw makeError(
      409,
      'SOD_VIOLATION',
      'Dual-Control Separation of Duties: FSVP supplier creator cannot self-approve qualification'
    );
  }

  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning || 'FSVP_SUPPLIER_APPROVED', [
    'FSVP_SUPPLIER_APPROVED',
  ]);

  sup.status = 'VERIFIED_APPROVED';
  sup.approvedBy = actor.id;
  sup.approvedAt = esig.signedAt;
  sup.updatedAt = esig.signedAt;
  sup.cert = signCertificate(state, 'FSFV1', {
    supplierId: sup.id,
    productId: sup.productId,
    supplierName: sup.supplierName,
    dunsNumber: sup.dunsNumber,
    fdaFfrn: sup.fdaFfrn,
    gfsiScheme: sup.gfsiScheme,
    sahcodhaHazard: sup.sahcodhaHazard,
    esig,
  });
  return sup;
}

function createRecallIncident(state, input, actor) {
  const product = (state.products || []).find((p) => p.id === input.productId);
  if (!product) throw makeError(404, 'PRODUCT_NOT_FOUND', `Food product "${input.productId}" not found`);
  if (!canAccessRegion(actor, product.region)) {
    throw makeError(403, 'REGION_SCOPE_DENIED', `Actor cannot log recalls in region "${product.region}"`);
  }
  assertNotFrozen(state, product.region);

  const piiCheck = scanFoodTextForPii(`${input.summary || ''} ${input.hazardDescription || ''}`);
  if (!piiCheck.clean) {
    throw makeError(400, 'CONSUMER_PII_DETECTED', 'Consumer PII blocked from recall incident description', {
      findings: piiCheck.findings,
    });
  }

  const affectedTlc = input.affectedTlc ? validateTlc(input.affectedTlc).value : null;
  const genealogy = affectedTlc ? traceLotGenealogy(state.cteEvents || [], affectedTlc) : null;
  const clock = evaluateRecallClock({
    recallClass: input.recallClass || 'CLASS_I',
    detectedAt: input.detectedAt || new Date().toISOString(),
    fdaRequestedAt: input.fdaRequestedAt || input.detectedAt || new Date().toISOString(),
    euExportAffected: Boolean(input.euExportAffected || product.region === 'EU_UK'),
    rfrSubmittedAt: input.rfrSubmittedAt || null,
    sortableSpreadsheetSubmittedAt: input.sortableSpreadsheetSubmittedAt || null,
    euRasffSubmittedAt: input.euRasffSubmittedAt || null,
  });

  const now = new Date().toISOString();
  const recall = {
    id: randomId('rcl'),
    productId: product.id,
    region: product.region,
    affectedTlc,
    recallClass: clock.recallClass,
    hazardCategory: String(input.hazardCategory || 'PATHOGEN_OR_ALLERGEN').trim().toUpperCase(),
    summary: String(input.summary || 'Food Safety Recall Investigation').trim(),
    affectedUnits: Number(input.affectedUnits || (genealogy ? genealogy.totalShippedQuantity : 0)),
    euExportAffected: Boolean(input.euExportAffected || product.region === 'EU_UK'),
    detectedAt: input.detectedAt || now,
    fdaRequestedAt: input.fdaRequestedAt || now,
    rfrSubmittedAt: input.rfrSubmittedAt || null,
    sortableSpreadsheetSubmittedAt: input.sortableSpreadsheetSubmittedAt || null,
    euRasffSubmittedAt: input.euRasffSubmittedAt || null,
    blastRadius: genealogy
      ? {
          totalRelatedTlcs: genealogy.totalRelatedTlcs,
          affectedCustomerGlns: genealogy.affectedCustomerGlns,
          affectedReferenceDocs: genealogy.affectedReferenceDocs,
        }
      : null,
    clock,
    status: 'OPEN',
    effectivenessPct: 0,
    cert: null,
    createdBy: actor ? actor.id : 'system',
    createdAt: now,
    updatedAt: now,
  };

  if (!Array.isArray(state.recalls)) state.recalls = [];
  state.recalls.unshift(recall);
  return recall;
}

function closeRecallIncident(state, recallId, input, actor) {
  const recall = (state.recalls || []).find((r) => r.id === recallId);
  if (!recall) throw makeError(404, 'RECALL_NOT_FOUND', `Recall "${recallId}" not found`);
  if (!canAccessRegion(actor, recall.region)) {
    throw makeError(403, 'REGION_SCOPE_DENIED', `Actor cannot close recalls in region "${recall.region}"`);
  }
  assertNotFrozen(state, recall.region);

  if (actor && recall.createdBy === actor.id) {
    throw makeError(
      409,
      'SOD_VIOLATION',
      'Dual-Control Separation of Duties: recall initiator cannot self-close the recall'
    );
  }

  const eff = Number(input.effectivenessPct);
  if (!Number.isFinite(eff) || eff < 95 || eff > 100) {
    throw makeError(
      400,
      'RECALL_EFFECTIVENESS_BELOW_THRESHOLD',
      'Recall closure requires >= 95% downstream customer reconciliation effectiveness check (21 CFR §7.42)'
    );
  }

  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning || 'RECALL_CLOSED', [
    'RECALL_CLOSED',
  ]);

  const now = esig.signedAt;
  recall.rfrSubmittedAt = input.rfrSubmittedAt || recall.rfrSubmittedAt || now;
  recall.sortableSpreadsheetSubmittedAt =
    input.sortableSpreadsheetSubmittedAt || recall.sortableSpreadsheetSubmittedAt || now;
  if (recall.euExportAffected) {
    recall.euRasffSubmittedAt = input.euRasffSubmittedAt || recall.euRasffSubmittedAt || now;
  }
  recall.effectivenessPct = eff;
  recall.rootCause = String(input.rootCause || 'Verified root cause & preventive CAPA closed').trim();
  recall.clock = evaluateRecallClock(recall);
  recall.status = 'CLOSED';
  recall.closedBy = actor.id;
  recall.closedAt = now;
  recall.updatedAt = now;
  recall.cert = signCertificate(state, 'FSRC1', {
    recallId: recall.id,
    productId: recall.productId,
    affectedTlc: recall.affectedTlc,
    recallClass: recall.recallClass,
    effectivenessPct: eff,
    rootCause: recall.rootCause,
    esig,
  });
  return recall;
}

function recordMockRecallDrill(state, input, actor) {
  const product = (state.products || []).find((p) => p.id === input.productId);
  if (!product) throw makeError(404, 'PRODUCT_NOT_FOUND', `Food product "${input.productId}" not found`);
  if (!canAccessRegion(actor, product.region)) {
    throw makeError(403, 'REGION_SCOPE_DENIED', `Actor cannot log mock recall drills in region "${product.region}"`);
  }
  assertNotFrozen(state, product.region);

  const tlc = validateTlc(input.targetTlc);
  if (!tlc.valid) throw makeError(400, 'INVALID_TLC', tlc.reason);

  const genealogy = traceLotGenealogy(state.cteEvents || [], tlc.value);
  const elapsedMinutes = Number(input.elapsedMinutes);
  const recoveryPct = Number(input.massBalanceRecoveryPct);
  if (!Number.isFinite(elapsedMinutes) || elapsedMinutes <= 0) {
    throw makeError(400, 'INVALID_ELAPSED_MINUTES', 'elapsedMinutes must be a positive number');
  }
  if (!Number.isFinite(recoveryPct) || recoveryPct < 0 || recoveryPct > 105) {
    throw makeError(400, 'INVALID_RECOVERY_PCT', 'massBalanceRecoveryPct must be between 0 and 105');
  }

  const meetsFda24h = elapsedMinutes <= 1440;
  const meetsGfsi4h = elapsedMinutes <= 240;
  const meetsMassBalance = recoveryPct >= 98 && recoveryPct <= 102;
  const passed = meetsFda24h && meetsMassBalance && genealogy.fda24hTraceReady;

  const now = new Date().toISOString();
  const drill = {
    id: randomId('drl'),
    productId: product.id,
    region: product.region,
    targetTlc: tlc.value,
    elapsedMinutes,
    massBalanceRecoveryPct: recoveryPct,
    meetsFda24h,
    meetsGfsi4h,
    meetsMassBalance,
    genealogySummary: {
      totalRelatedTlcs: genealogy.totalRelatedTlcs,
      totalRelatedEvents: genealogy.totalRelatedEvents,
      affectedCustomerGlns: genealogy.affectedCustomerGlns,
      fda24hTraceReady: genealogy.fda24hTraceReady,
    },
    status: passed ? 'READY_FOR_CERTIFICATION' : 'FAILED',
    cert: null,
    createdBy: actor ? actor.id : 'system',
    createdAt: now,
  };

  if (!Array.isArray(state.mockDrills)) state.mockDrills = [];
  state.mockDrills.unshift(drill);
  return drill;
}

function certifyMockRecallDrill(state, drillId, input, actor) {
  const drill = (state.mockDrills || []).find((d) => d.id === drillId);
  if (!drill) throw makeError(404, 'DRILL_NOT_FOUND', `Mock recall drill "${drillId}" not found`);
  if (!canAccessRegion(actor, drill.region)) {
    throw makeError(403, 'REGION_SCOPE_DENIED', `Actor cannot certify drills in region "${drill.region}"`);
  }
  assertNotFrozen(state, drill.region);

  if (actor && drill.createdBy === actor.id) {
    throw makeError(409, 'SOD_VIOLATION', 'Dual-Control SoD: drill coordinator cannot self-certify mock recall drill');
  }
  if (drill.status === 'FAILED') {
    throw makeError(422, 'DRILL_FAILED_CRITERIA', 'Cannot certify a mock recall drill that failed 24h / 98%-102% mass-balance criteria');
  }

  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning || 'MOCK_RECALL_CERTIFIED', [
    'MOCK_RECALL_CERTIFIED',
  ]);
  drill.status = 'CERTIFIED_PASS';
  drill.certifiedBy = actor.id;
  drill.certifiedAt = esig.signedAt;
  drill.cert = signCertificate(state, 'FSMR1', {
    drillId: drill.id,
    productId: drill.productId,
    targetTlc: drill.targetTlc,
    elapsedMinutes: drill.elapsedMinutes,
    massBalanceRecoveryPct: drill.massBalanceRecoveryPct,
    meetsGfsi4h: drill.meetsGfsi4h,
    esig,
  });
  return drill;
}

function createWaiver(state, input, actor) {
  const product = (state.products || []).find((p) => p.id === input.productId);
  if (!product) throw makeError(404, 'PRODUCT_NOT_FOUND', `Food product "${input.productId}" not found`);
  if (!canAccessRegion(actor, product.region)) {
    throw makeError(403, 'REGION_SCOPE_DENIED', `Actor cannot request waivers in region "${product.region}"`);
  }
  assertNotFrozen(state, product.region);

  const now = new Date().toISOString();
  const waiver = {
    id: randomId('wvr'),
    productId: product.id,
    region: product.region,
    controlCode: String(input.controlCode || 'FSVP-1500-01').trim().toUpperCase(),
    justification: String(input.justification || 'Time-bound interim mitigation waiver').trim(),
    compensatingControl: String(input.compensatingControl || '100% incoming COA lot testing').trim(),
    expiresAt: input.expiresAt || new Date(Date.now() + 30 * 24 * 3600 * 1000).toISOString(),
    status: 'PENDING',
    cert: null,
    createdBy: actor ? actor.id : 'system',
    createdAt: now,
  };
  if (!Array.isArray(state.waivers)) state.waivers = [];
  state.waivers.unshift(waiver);
  return waiver;
}

function approveWaiver(state, waiverId, input, actor) {
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) throw makeError(404, 'WAIVER_NOT_FOUND', `Waiver "${waiverId}" not found`);
  if (!canAccessRegion(actor, waiver.region)) {
    throw makeError(403, 'REGION_SCOPE_DENIED', `Actor cannot approve waivers in region "${waiver.region}"`);
  }
  assertNotFrozen(state, waiver.region);

  if (actor && waiver.createdBy === actor.id) {
    throw makeError(409, 'SOD_VIOLATION', 'Dual-Control SoD: waiver requestor cannot self-approve waiver');
  }

  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning || 'WAIVER_APPROVED', [
    'WAIVER_APPROVED',
  ]);
  waiver.status = 'APPROVED';
  waiver.approvedBy = actor.id;
  waiver.approvedAt = esig.signedAt;
  waiver.cert = signCertificate(state, 'FSWA1', {
    waiverId: waiver.id,
    productId: waiver.productId,
    controlCode: waiver.controlCode,
    expiresAt: waiver.expiresAt,
    esig,
  });
  return waiver;
}

function evaluateProductReleaseGate(state, productId, actor) {
  const product = (state.products || []).find((p) => p.id === productId);
  if (!product) throw makeError(404, 'PRODUCT_NOT_FOUND', `Food product "${productId}" not found`);
  if (actor && !canAccessRegion(actor, product.region)) {
    throw makeError(403, 'REGION_SCOPE_DENIED', `Actor cannot view release gate for region "${product.region}"`);
  }

  const freeze = (state.regionFreezes || {})[product.region];
  const freezeActive = Boolean(freeze && freeze.active);

  const controls = (state.controls || []).filter((c) => c.productId === productId);
  const activeWaivers = getActiveWaiversForProduct(state, productId);
  const waivedCodes = new Set(activeWaivers.map((w) => w.controlCode));

  const missingMandatoryControls = controls.filter(
    (c) => c.mandatory && c.status !== 'PASS' && c.status !== 'NOT_APPLICABLE' && !waivedCodes.has(c.code)
  );
  const passedCount = controls.filter(
    (c) => c.status === 'PASS' || c.status === 'NOT_APPLICABLE' || waivedCodes.has(c.code)
  ).length;
  const readinessPct = controls.length > 0 ? Math.round((passedCount / controls.length) * 100) : 0;

  const cteEvents = (state.cteEvents || []).filter((e) => e.productId === productId);
  const ccpChecks = (state.ccpChecks || []).filter((c) => c.productId === productId);
  const openCcpDeviations = ccpChecks.filter((c) => c.status === 'QUARANTINED_OPEN');

  const fsvpSuppliers = (state.fsvpSuppliers || []).filter((s) => s.productId === productId);
  const unverifiedFsvp = product.classification.fsvpRequired
    ? fsvpSuppliers.filter((s) => s.status !== 'VERIFIED_APPROVED')
    : [];
  const missingFsvpRecord = product.classification.fsvpRequired && fsvpSuppliers.length === 0;

  const recalls = (state.recalls || []).filter((r) => r.productId === productId);
  const openRecalls = recalls.filter((r) => r.status !== 'CLOSED');
  const overdueRecalls = openRecalls.filter((r) => evaluateRecallClock(r).overdueAny);

  const certifiedDrills = (state.mockDrills || []).filter(
    (d) => d.productId === productId && d.status === 'CERTIFIED_PASS'
  );

  const blockers = [];
  if (freezeActive) blockers.push(`Region "${product.region}" is under active FDA / EU Inspection Freeze`);
  if (missingMandatoryControls.length > 0) {
    blockers.push(
      `${missingMandatoryControls.length} mandatory FSMA 204 / HACCP / EU 178 control(s) not PASS: ${missingMandatoryControls.map((c) => c.code).join(', ')}`
    );
  }
  if (product.allergenCheck && !product.allergenCheck.clean) {
    blockers.push(
      `Undeclared Big-9 allergen(s) detected on label: ${product.allergenCheck.undeclared.map((u) => u.allergen).join(', ')}`
    );
  }
  if (product.classification.fsma204Mandatory && cteEvents.length === 0) {
    blockers.push('No FSMA 204 Critical Tracking Events (CTE/KDE) recorded for FTL product');
  }
  if (openCcpDeviations.length > 0) {
    blockers.push(`${openCcpDeviations.length} open HACCP CCP critical deviation(s) keeping lot(s) in quarantine`);
  }
  if (missingFsvpRecord) {
    blockers.push('Imported FTL food requires at least one verified FSVP Foreign Supplier (21 CFR §1.500)');
  }
  if (unverifiedFsvp.length > 0) {
    blockers.push(`${unverifiedFsvp.length} FSVP foreign supplier(s) pending qualification approval`);
  }
  if (openRecalls.length > 0) {
    blockers.push(`${openRecalls.length} active food safety recall / RFR investigation(s) open`);
  }
  if (product.classification.fsma204Mandatory && certifiedDrills.length === 0) {
    blockers.push('No certified 24-hour Mock Recall Drill on file for FTL product');
  }

  const totalAffectedUnits = openRecalls.reduce((acc, r) => acc + Number(r.affectedUnits || 0), 0);
  const exposure = computeRecallExposure({
    openCcpDeviations: openCcpDeviations.length,
    unverifiedFsvpSuppliers: unverifiedFsvp.length + (missingFsvpRecord ? 1 : 0),
    overdue24hClocks: overdueRecalls.length,
    missingMandatoryControls: missingMandatoryControls.length,
    affectedUnits: totalAffectedUnits,
    coldChainHoldDays: openCcpDeviations.length > 0 ? 2 : 0,
    isClassI: openRecalls.some((r) => r.recallClass === 'CLASS_I'),
  });

  let decision = 'PASS';
  if (freezeActive) {
    decision = 'FROZEN';
  } else if (blockers.length > 0) {
    decision = 'BLOCKED';
  } else if (!product.planCertified) {
    decision = 'PENDING_PCQI_CERTIFICATION';
  }

  return {
    productId: product.id,
    productName: product.name,
    sku: product.sku,
    region: product.region,
    ftlCategory: product.classification.ftlCategory,
    fsma204Scope: product.classification.fsma204Scope,
    decision,
    freezeActive,
    planCertified: Boolean(product.planCertified),
    readinessPct,
    controlsTotal: controls.length,
    controlsPassed: passedCount,
    cteEventsCount: cteEvents.length,
    openCcpDeviations: openCcpDeviations.length,
    unverifiedFsvpCount: unverifiedFsvp.length + (missingFsvpRecord ? 1 : 0),
    openRecallsCount: openRecalls.length,
    certifiedMockDrills: certifiedDrills.length,
    activeWaiversCount: activeWaivers.length,
    blockers,
    exposure,
    evaluatedAt: new Date().toISOString(),
  };
}

function certifyTraceabilityPlan(state, productId, input, actor) {
  const product = (state.products || []).find((p) => p.id === productId);
  if (!product) throw makeError(404, 'PRODUCT_NOT_FOUND', `Food product "${productId}" not found`);
  if (!canAccessRegion(actor, product.region)) {
    throw makeError(403, 'REGION_SCOPE_DENIED', `Actor cannot certify products in region "${product.region}"`);
  }
  assertNotFrozen(state, product.region);

  if (actor && product.createdBy === actor.id) {
    throw makeError(
      409,
      'SOD_VIOLATION',
      'Dual-Control Separation of Duties: product/plan creator cannot self-certify FSMA 204 Traceability Plan'
    );
  }

  const gate = evaluateProductReleaseGate(state, productId, actor);
  if (gate.blockers.length > 0) {
    throw makeError(422, 'GATE_BLOCKED', `Cannot certify traceability plan while blockers remain: ${gate.blockers.join(' | ')}`, {
      gate,
    });
  }

  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning || 'TRACEABILITY_PLAN_CERTIFIED', [
    'TRACEABILITY_PLAN_CERTIFIED',
    'PCQI_LOT_RELEASED',
  ]);

  product.planCertified = true;
  product.updatedAt = esig.signedAt;
  product.planCert = signCertificate(state, 'FSTP1', {
    productId: product.id,
    sku: product.sku,
    gtin14: product.gtin14,
    facilityGln: product.facilityGln,
    fdaFfrn: product.fdaFfrn,
    ftlCategory: product.classification.ftlCategory,
    readinessPct: gate.readinessPct,
    esig,
  });

  return { product, cert: product.planCert };
}

function certifyLotRelease(state, tlcRaw, input, actor) {
  const tlcCheck = validateTlc(tlcRaw);
  if (!tlcCheck.valid) throw makeError(400, 'INVALID_TLC', tlcCheck.reason);
  const tlc = tlcCheck.value;

  const events = (state.cteEvents || []).filter((e) => e.tlc === tlc);
  if (events.length === 0) {
    throw makeError(404, 'TLC_NOT_FOUND', `No CTE/KDE events found for Traceability Lot Code "${tlc}"`);
  }
  const latest = events[events.length - 1];
  const product = (state.products || []).find((p) => p.id === latest.productId);
  if (!product) throw makeError(404, 'PRODUCT_NOT_FOUND', `Product "${latest.productId}" not found`);
  if (!canAccessRegion(actor, product.region)) {
    throw makeError(403, 'REGION_SCOPE_DENIED', `Actor cannot certify lots in region "${product.region}"`);
  }
  assertNotFrozen(state, product.region);

  if (actor && latest.createdBy === actor.id) {
    throw makeError(409, 'SOD_VIOLATION', 'Dual-Control SoD: operator who logged latest CTE event cannot self-release lot');
  }

  const genealogy = traceLotGenealogy(state.cteEvents || [], tlc);
  if (!genealogy.fda24hTraceReady) {
    throw makeError(422, 'LOT_GENEALOGY_INCOMPLETE', 'Lot cannot be released: missing origin facility or cyclic genealogy detected', {
      genealogy,
    });
  }

  const openLotCcp = (state.ccpChecks || []).filter(
    (c) => c.tlc === tlc && c.status === 'QUARANTINED_OPEN'
  );
  if (openLotCcp.length > 0) {
    throw makeError(422, 'LOT_QUARANTINED_CCP', `Lot "${tlc}" is under active HACCP CCP quarantine`);
  }

  const openLotRecall = (state.recalls || []).filter(
    (r) => r.affectedTlc === tlc && r.status !== 'CLOSED'
  );
  if (openLotRecall.length > 0) {
    throw makeError(422, 'LOT_UNDER_RECALL', `Lot "${tlc}" is subject to an active recall investigation`);
  }

  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning || 'PCQI_LOT_RELEASED', [
    'PCQI_LOT_RELEASED',
  ]);

  const cert = signCertificate(state, 'FSLT1', {
    tlc,
    productId: product.id,
    gtin14: product.gtin14,
    originFacilities: genealogy.originFacilities,
    totalRelatedEvents: genealogy.totalRelatedEvents,
    upstreamCount: genealogy.upstreamTlcs.length,
    downstreamCount: genealogy.downstreamTlcs.length,
    esig,
  });

  latest.lotReleaseCert = cert;
  return { tlc, productId: product.id, genealogy, cert };
}

function compileFdaSortableSpreadsheet(state, options = {}, actor = null) {
  let events = (state.cteEvents || []).filter((e) => !actor || canAccessRegion(actor, e.region));
  let scopeLabel = 'ALL_FACILITY_FTL_LOTS';

  if (options.tlc) {
    const tlc = String(options.tlc).trim().toUpperCase();
    const genealogy = traceLotGenealogy(events, tlc);
    const idSet = new Set(genealogy.timeline.map((e) => e.id));
    events = events.filter((e) => idSet.has(e.id));
    scopeLabel = `TLC_GENEALOGY:${tlc}`;
  } else if (options.productId) {
    events = events.filter((e) => e.productId === options.productId);
    scopeLabel = `PRODUCT:${options.productId}`;
  }

  const productsById = new Map((state.products || []).map((p) => [p.id, p]));
  const rows = events
    .slice()
    .sort((a, b) => String(a.eventDate || '').localeCompare(String(b.eventDate || '')))
    .map((ev) => {
      const prod = productsById.get(ev.productId);
      return {
        traceabilityLotCode: ev.tlc || 'PRE_LOT_HARVEST',
        cteType: ev.cteType,
        eventDate: ev.eventDate,
        productDescription: ev.productDescription,
        gtin14: prod ? prod.gtin14 : '',
        ftlCategory: ev.ftlCategory,
        quantity: ev.quantity,
        unit: ev.unit,
        locationGln: ev.locationGln || '',
        tlcSourceGln: ev.tlcSourceGln || '',
        counterpartyGln: ev.shipToGln || ev.receivedFromGln || ev.recipientLocationGln || '',
        referenceDocType: ev.referenceDocType || '',
        referenceDocNumber: ev.referenceDocNumber || ev.sourceHarvestRef || '',
        sscc18: ev.sscc18 || '',
        inputTlcs: (ev.inputTlcs || []).map((x) => `${x.tlc}(${x.quantity}${x.unit})`).join('; '),
        killStepApplied: ev.killStepApplied ? 'YES' : 'NO',
        recordedTempC: ev.recordedTempC !== null && ev.recordedTempC !== undefined ? ev.recordedTempC : '',
        complianceStatus: ev.coldChainExcursion ? 'EXCURSION_FLAGGED' : 'KDE_VERIFIED',
      };
    });

  return {
    standard: 'FDA FSMA Section 204 — 21 CFR §1.1455(c)(3) Electronic Sortable Spreadsheet',
    scope: scopeLabel,
    generatedAt: new Date().toISOString(),
    slaWindowHours: 24,
    rowCount: rows.length,
    columns: [
      'Traceability_Lot_Code',
      'CTE_Type',
      'Event_Date',
      'Product_Description',
      'GTIN_14',
      'FTL_Category',
      'Quantity',
      'Unit',
      'Location_GLN',
      'TLC_Source_GLN',
      'Counterparty_GLN',
      'Reference_Doc_Type',
      'Reference_Doc_Number',
      'SSCC_18',
      'Input_TLCs',
      'Kill_Step_Applied',
      'Recorded_Temp_C',
      'Compliance_Status',
    ],
    rows,
  };
}

function compileEu178Dossier(state, productId, actor) {
  const product = (state.products || []).find((p) => p.id === productId);
  if (!product) throw makeError(404, 'PRODUCT_NOT_FOUND', `Food product "${productId}" not found`);
  if (actor && !canAccessRegion(actor, product.region)) {
    throw makeError(403, 'REGION_SCOPE_DENIED', `Actor cannot access EU dossier for region "${product.region}"`);
  }

  const gate = evaluateProductReleaseGate(state, productId, actor);
  const events = (state.cteEvents || []).filter((e) => e.productId === productId);
  const upstreamSuppliers = [...new Set(events.map((e) => e.receivedFromGln || e.tlcSourceGln).filter(Boolean))];
  const downstreamRecipients = [...new Set(events.map((e) => e.shipToGln).filter(Boolean))];
  const recalls = (state.recalls || []).filter((r) => r.productId === productId);

  return {
    standard: 'EU Regulation (EC) No 178/2002 (General Food Law) — Art. 18 & Art. 19 RASFF Dossier',
    generatedAt: new Date().toISOString(),
    operator: {
      facilityName: product.facilityName,
      facilityGln: product.facilityGln,
      pcqiOrFoodSafetyLead: product.pcqiName,
    },
    product: {
      id: product.id,
      name: product.name,
      sku: product.sku,
      gtin14: product.gtin14,
      declaredAllergens: product.declaredAllergens,
      allergenClean: product.allergenCheck ? product.allergenCheck.clean : true,
    },
    oneStepBackGlns: upstreamSuppliers,
    oneStepForwardGlns: downstreamRecipients,
    cteEventsCount: events.length,
    rasffReadiness: {
      gateDecision: gate.decision,
      readinessPct: gate.readinessPct,
      openRecalls: recalls.filter((r) => r.status !== 'CLOSED').length,
      retentionMonths: product.classification.retentionMonths,
    },
  };
}

function runPostureRadar(state, actor, options = {}) {
  const nowMs = Date.now();
  const minCooldownMs = 60 * 1000;
  if (
    !options.force &&
    state.lastRadarRunAt &&
    nowMs - new Date(state.lastRadarRunAt).getTime() < minCooldownMs
  ) {
    throw makeError(
      429,
      'RADAR_RATE_LIMITED',
      '24-Hour Food Traceability Posture Radar is rate-limited to 1 run per 60 seconds'
    );
  }

  const products = (state.products || []).filter((p) => canAccessRegion(actor, p.region));
  const gates = products.map((p) => evaluateProductReleaseGate(state, p.id, actor));
  const alerts = [];

  for (const g of gates) {
    if (g.decision !== 'PASS') {
      alerts.push({
        severity: g.openRecallsCount > 0 || g.openCcpDeviations > 0 ? 'CRITICAL' : 'HIGH',
        productId: g.productId,
        region: g.region,
        message: `${g.productName} release gate is ${g.decision} (${g.blockers.length} blocker(s))`,
      });
    }
  }

  const nowIso = new Date(nowMs).toISOString();
  state.lastRadarRunAt = nowIso;
  const cert = signCertificate(state, 'FSPS1', {
    runAt: nowIso,
    actorId: actor ? actor.id : 'system',
    productsScanned: gates.length,
    passingProducts: gates.filter((g) => g.decision === 'PASS').length,
    blockedProducts: gates.filter((g) => g.decision !== 'PASS').length,
    alertCount: alerts.length,
  });

  const snapshot = {
    id: randomId('rad'),
    runAt: nowIso,
    actorId: actor ? actor.id : 'system',
    productsScanned: gates.length,
    passingProducts: gates.filter((g) => g.decision === 'PASS').length,
    blockedProducts: gates.filter((g) => g.decision !== 'PASS').length,
    alerts,
    gates,
    cert,
  };
  if (!Array.isArray(state.radarHistory)) state.radarHistory = [];
  state.radarHistory.unshift(snapshot);
  state.radarHistory = state.radarHistory.slice(0, 50);
  return snapshot;
}

module.exports = {
  DEFAULT_FSMA_CONTROLS,
  makeError,
  assertNotFrozen,
  registerFoodProduct,
  updateControlStatus,
  recordCteEvent,
  recordHaccpCcpCheck,
  dispositionCcpDeviation,
  registerFsvpSupplier,
  approveFsvpSupplier,
  createRecallIncident,
  closeRecallIncident,
  recordMockRecallDrill,
  certifyMockRecallDrill,
  createWaiver,
  approveWaiver,
  evaluateProductReleaseGate,
  certifyTraceabilityPlan,
  certifyLotRelease,
  compileFdaSortableSpreadsheet,
  compileEu178Dossier,
  runPostureRadar,
};
