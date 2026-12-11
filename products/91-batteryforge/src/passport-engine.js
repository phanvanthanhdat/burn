'use strict';

const {
  randomId,
  actorLabel,
  actorIdentity,
  signCertificate,
  appendAudit,
  toBigIntInt,
  divRoundHalfUp,
} = require('./security');
const {
  BATTERY_CATEGORIES,
  VALID_CHEMISTRIES,
  buildGs1DigitalLink,
  generateGs1QrSvg,
  validateCategoryAndCapacity,
  evaluateHazardousSubstances,
  evaluateCarbonFootprint,
  evaluateRecycledContent,
  evaluateRecyclingReport,
} = require('./battery-engine');

const NON_WAIVABLE_CODES = new Set([
  'HAZARDOUS_HG_LIMIT_EXCEEDED',
  'HAZARDOUS_CD_LIMIT_EXCEEDED',
  'HAZARDOUS_PB_LIMIT_EXCEEDED',
  'CARBON_THRESHOLD_EXCEEDED',
]);

const RADAR_COOLDOWN_MS = 24 * 60 * 60 * 1000;

function isRegionFrozen(state, regionCode) {
  const freezes = state.governance?.regionFreezes || {};
  const globalFreeze = freezes.GLOBAL?.frozen;
  const regFreeze = regionCode ? freezes[String(regionCode).toUpperCase()]?.frozen : false;
  return Boolean(globalFreeze || regFreeze);
}

function assertNotFrozen(state, regionCode) {
  if (isRegionFrozen(state, regionCode)) {
    const err = new Error(`Market Surveillance Governance Freeze is active for ${regionCode || 'GLOBAL'}`);
    err.status = 423;
    err.code = 'MARKET_SURVEILLANCE_FREEZE_ACTIVE';
    throw err;
  }
}

function registerPartner(state, actor, input) {
  if (!Array.isArray(state.partners)) state.partners = [];
  const name = String(input.name || '').trim();
  const partnerType = String(input.partnerType || 'CELL_SUPPLIER').trim().toUpperCase();
  const regionCode = String(input.regionCode || 'DACH').trim().toUpperCase();
  if (!name) {
    const err = new Error('Partner name is required');
    err.status = 400;
    err.code = 'MISSING_PARTNER_NAME';
    throw err;
  }
  if (!['CELL_SUPPLIER', 'AUTHORIZED_RECYCLER', 'NOTIFIED_BODY'].includes(partnerType)) {
    const err = new Error('partnerType must be CELL_SUPPLIER, AUTHORIZED_RECYCLER, or NOTIFIED_BODY');
    err.status = 400;
    err.code = 'INVALID_PARTNER_TYPE';
    throw err;
  }
  const partner = {
    id: input.id || randomId('prt'),
    name,
    partnerType,
    countryCode: String(input.countryCode || 'DE').trim().toUpperCase(),
    regionCode,
    eoriOrPermit: String(input.eoriOrPermit || '').trim() || `EU-PERMIT-${randomId('p')}`,
    contactEmail: String(input.contactEmail || '').trim(),
    status: String(input.status || 'VERIFIED').toUpperCase(),
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };
  state.partners.push(partner);
  appendAudit(state, {
    action: 'partner.registered',
    actor,
    regionCode,
    targetId: partner.id,
    details: { name: partner.name, partnerType, countryCode: partner.countryCode },
  });
  return partner;
}

function registerBattery(state, actor, input) {
  if (!Array.isArray(state.batteries)) state.batteries = [];
  const regionCode = String(input.regionCode || 'DACH').trim().toUpperCase();
  assertNotFrozen(state, regionCode);

  const catCheck = validateCategoryAndCapacity(input.category, input.ratedCapacityWh);
  if (!catCheck.valid) {
    const err = new Error(catCheck.reason);
    err.status = 400;
    err.code = catCheck.code;
    throw err;
  }

  const chemistry = String(input.chemistry || 'NMC811').trim().toUpperCase();
  if (!VALID_CHEMISTRIES.has(chemistry)) {
    const err = new Error(`Unsupported battery chemistry: ${chemistry}`);
    err.status = 400;
    err.code = 'INVALID_CHEMISTRY';
    throw err;
  }

  const gs1 = buildGs1DigitalLink({
    gtin14: input.gtin14,
    serialNumber: input.serialNumber,
    batchNumber: input.batchNumber,
  });

  const ubi = String(input.ubi || `BPP-${input.reportingYear || 2026}-${gs1.serialNumber || gs1.batchNumber}`).trim();
  if (state.batteries.some((b) => b.ubi === ubi)) {
    const err = new Error(`Battery passport UBI already exists: ${ubi}`);
    err.status = 409;
    err.code = 'DUPLICATE_UBI';
    throw err;
  }

  const hazardous = evaluateHazardousSubstances({
    category: catCheck.category,
    mercuryPpm: input.mercuryPpm ?? 0,
    cadmiumPpm: input.cadmiumPpm ?? 0,
    leadPpm: input.leadPpm ?? 0,
  });

  const nominalVoltageMv = Number(toBigIntInt(input.nominalVoltageMv ?? 400000, 'nominalVoltageMv'));
  const massGrams = toBigIntInt(input.massGrams ?? 420000, 'massGrams').toString();
  const expectedLifetimeCycles = Number(toBigIntInt(input.expectedLifetimeCycles ?? 1500, 'expectedLifetimeCycles'));
  const initialSohBps = Number(toBigIntInt(input.initialSohBps ?? 10000, 'initialSohBps'));
  const roundTripEfficiencyBps = Number(toBigIntInt(input.roundTripEfficiencyBps ?? 9200, 'roundTripEfficiencyBps'));
  const internalResistanceMicroOhm = Number(toBigIntInt(input.internalResistanceMicroOhm ?? 24000, 'internalResistanceMicroOhm'));

  const battery = {
    id: input.id || randomId('bat'),
    ubi,
    modelName: String(input.modelName || 'EU Battery Pack').trim(),
    manufacturerName: String(input.manufacturerName || 'Voltaic Mobility GmbH').trim(),
    manufacturerEori: String(input.manufacturerEori || 'DE8492017462910').trim(),
    manufacturingPlant: String(input.manufacturingPlant || 'Salzgitter Gigafactory 1, DE').trim(),
    manufacturingDate: String(input.manufacturingDate || '2026-04-15').trim(),
    reportingYear: Number(input.reportingYear || 2026),
    regionCode,
    supplierId: input.supplierId || null,
    category: catCheck.category,
    chemistry,
    passportMandatory: catCheck.passportMandatory,
    ratedCapacityWh: catCheck.ratedCapacityWh,
    ratedCapacityKwh: catCheck.ratedCapacityKwh,
    nominalVoltageMv,
    massGrams,
    gtin14: gs1.gtin14,
    serialNumber: gs1.serialNumber,
    batchNumber: gs1.batchNumber,
    gs1DigitalLink: gs1.digitalLinkUri,
    hazardous,
    dueDiligence: {
      oecdPolicyAdopted: input.oecdPolicyAdopted !== false,
      notifiedBodyVerified: Boolean(input.notifiedBodyVerified),
      notifiedBodyId: String(input.notifiedBodyId || 'NB-0123-TUV').trim(),
      regulatedMineralsCovered: Array.isArray(input.regulatedMineralsCovered)
        ? input.regulatedMineralsCovered
        : ['COBALT', 'NATURAL_GRAPHITE', 'LITHIUM', 'NICKEL'],
      smelterChainVerified: Boolean(input.smelterChainVerified),
    },
    dismantling: {
      manualRef: String(input.dismantlingManualRef || `DISM-${ubi}-REV1`).trim(),
      extinguishingAgent: String(input.extinguishingAgent || 'Water mist / F-500 EA encapsulator (Class D prohibited)').trim(),
      highVoltageDisconnectSteps: String(input.highVoltageDisconnectSteps || 'Open MSD service plug, verify <60V DC across HV+ / HV- terminals, wait 10 min capacitor discharge').trim(),
      cellCount: Number(input.cellCount || 192),
    },
    bmsTelemetry: {
      status: String(input.lifecycleStatus || 'ORIGINAL').toUpperCase(),
      ratedCapacityWh: catCheck.ratedCapacityWh,
      remainingCapacityWh: divRoundHalfUp(BigInt(catCheck.ratedCapacityWh) * BigInt(initialSohBps), 10000n).toString(),
      sohBps: initialSohBps,
      roundTripEfficiencyBps,
      internalResistanceMicroOhm,
      fullCycleCount: Number(input.fullCycleCount || 0),
      expectedLifetimeCycles,
      thermalRunawayEvents: Number(input.thermalRunawayEvents || 0),
      secondLifeEligible: false,
      eolRecyclingRequired: false,
      updatedAt: new Date().toISOString(),
    },
    createdBy: actorLabel(actor),
    createdById: actorIdentity(actor),
    createdAt: new Date().toISOString(),
  };

  recomputeBmsFlags(battery);
  state.batteries.push(battery);

  appendAudit(state, {
    action: 'battery.registered',
    actor,
    regionCode,
    targetId: battery.id,
    details: {
      ubi: battery.ubi,
      category: battery.category,
      chemistry: battery.chemistry,
      ratedCapacityWh: battery.ratedCapacityWh,
      hazardousCompliant: hazardous.compliant,
    },
  });

  return battery;
}

function recomputeBmsFlags(battery) {
  const t = battery.bmsTelemetry;
  const catSpec = BATTERY_CATEGORIES[battery.category] || BATTERY_CATEGORIES.EV;
  const rteBelowMin = catSpec.minRoundTripEfficiencyBps > 0 && t.roundTripEfficiencyBps < catSpec.minRoundTripEfficiencyBps;
  const eol = t.sohBps < 6000 || t.thermalRunawayEvents > 0 || t.status === 'WASTE';
  const secondLife = !eol && t.sohBps >= 7000 && t.sohBps < 8000;
  t.rteBelowMinimum = rteBelowMin;
  t.minRoundTripEfficiencyBps = catSpec.minRoundTripEfficiencyBps;
  t.secondLifeEligible = secondLife;
  t.eolRecyclingRequired = eol;
}

function recordBmsTelemetry(state, actor, batteryId, input) {
  const battery = (state.batteries || []).find((b) => b.id === batteryId || b.ubi === batteryId);
  if (!battery) {
    const err = new Error('Battery not found');
    err.status = 404;
    err.code = 'BATTERY_NOT_FOUND';
    throw err;
  }
  assertNotFrozen(state, battery.regionCode);

  const rated = BigInt(battery.ratedCapacityWh);
  let remaining;
  if (input.remainingCapacityWh !== undefined) {
    remaining = toBigIntInt(input.remainingCapacityWh, 'remainingCapacityWh');
    if (remaining > rated) {
      const err = new Error('remainingCapacityWh cannot exceed ratedCapacityWh');
      err.status = 422;
      err.code = 'REMAINING_EXCEEDS_RATED';
      throw err;
    }
  } else {
    remaining = BigInt(battery.bmsTelemetry.remainingCapacityWh);
  }

  const sohBps = Number(divRoundHalfUp(remaining * 10000n, rated));
  const nextStatus = input.status ? String(input.status).toUpperCase() : battery.bmsTelemetry.status;
  if (!['ORIGINAL', 'REPURPOSED', 'REMANUFACTURED', 'WASTE'].includes(nextStatus)) {
    const err = new Error('Invalid lifecycle status');
    err.status = 400;
    err.code = 'INVALID_LIFECYCLE_STATUS';
    throw err;
  }

  battery.bmsTelemetry = {
    ...battery.bmsTelemetry,
    status: nextStatus,
    remainingCapacityWh: remaining.toString(),
    sohBps,
    roundTripEfficiencyBps:
      input.roundTripEfficiencyBps !== undefined
        ? Number(toBigIntInt(input.roundTripEfficiencyBps, 'roundTripEfficiencyBps'))
        : battery.bmsTelemetry.roundTripEfficiencyBps,
    internalResistanceMicroOhm:
      input.internalResistanceMicroOhm !== undefined
        ? Number(toBigIntInt(input.internalResistanceMicroOhm, 'internalResistanceMicroOhm'))
        : battery.bmsTelemetry.internalResistanceMicroOhm,
    fullCycleCount:
      input.fullCycleCount !== undefined
        ? Number(toBigIntInt(input.fullCycleCount, 'fullCycleCount'))
        : battery.bmsTelemetry.fullCycleCount,
    thermalRunawayEvents:
      input.thermalRunawayEvents !== undefined
        ? Number(toBigIntInt(input.thermalRunawayEvents, 'thermalRunawayEvents'))
        : battery.bmsTelemetry.thermalRunawayEvents,
    updatedBy: actorLabel(actor),
    updatedAt: new Date().toISOString(),
  };

  recomputeBmsFlags(battery);

  appendAudit(state, {
    action: 'bms.telemetry_updated',
    actor,
    regionCode: battery.regionCode,
    targetId: battery.id,
    details: {
      ubi: battery.ubi,
      sohBps: battery.bmsTelemetry.sohBps,
      status: battery.bmsTelemetry.status,
      secondLifeEligible: battery.bmsTelemetry.secondLifeEligible,
      eolRecyclingRequired: battery.bmsTelemetry.eolRecyclingRequired,
    },
  });

  return battery.bmsTelemetry;
}

function submitCarbonDeclaration(state, actor, input) {
  if (!Array.isArray(state.carbonDeclarations)) state.carbonDeclarations = [];
  const battery = (state.batteries || []).find((b) => b.id === input.batteryId || b.ubi === input.batteryId);
  if (!battery) {
    const err = new Error('Battery not found');
    err.status = 404;
    err.code = 'BATTERY_NOT_FOUND';
    throw err;
  }
  assertNotFrozen(state, battery.regionCode);

  const evalRes = evaluateCarbonFootprint({
    category: battery.category,
    ratedCapacityWh: battery.ratedCapacityWh,
    rawMaterialGrams: input.rawMaterialGrams,
    manufacturingGrams: input.manufacturingGrams,
    distributionGrams: input.distributionGrams,
    endOfLifeGrams: input.endOfLifeGrams,
  });

  const decl = {
    id: input.id || randomId('cfd'),
    batteryId: battery.id,
    ubi: battery.ubi,
    regionCode: battery.regionCode,
    methodology: String(input.methodology || 'EU 2023/1542 Annex II PEFCR').trim(),
    notifiedBodyRef: String(input.notifiedBodyRef || battery.dueDiligence.notifiedBodyId).trim(),
    ...evalRes,
    status: 'SUBMITTED',
    submittedBy: actorLabel(actor),
    submittedById: actorIdentity(actor),
    submittedAt: new Date().toISOString(),
    certifiedBy: null,
    certifiedAt: null,
    certificate: null,
  };

  state.carbonDeclarations.push(decl);
  appendAudit(state, {
    action: 'carbon.declaration_submitted',
    actor,
    regionCode: battery.regionCode,
    targetId: decl.id,
    details: {
      batteryId: battery.id,
      intensityGramsPerKwh: decl.intensityGramsPerKwh,
      performanceClass: decl.performanceClass,
      compliant: decl.compliant,
    },
  });
  return decl;
}

function certifyCarbonDeclaration(state, actor, declId) {
  const decl = (state.carbonDeclarations || []).find((d) => d.id === declId);
  if (!decl) {
    const err = new Error('Carbon declaration not found');
    err.status = 404;
    err.code = 'CARBON_DECL_NOT_FOUND';
    throw err;
  }
  assertNotFrozen(state, decl.regionCode);
  if (decl.submittedById === actorIdentity(actor)) {
    const err = new Error('Dual-Control SoD violation: submitter cannot self-certify Carbon Footprint Declaration');
    err.status = 409;
    err.code = 'SELF_CERTIFICATION_FORBIDDEN';
    throw err;
  }
  if (!decl.compliant) {
    const err = new Error('Cannot certify Carbon Footprint Declaration exceeding EU Art. 7(3) maximum threshold');
    err.status = 409;
    err.code = 'CARBON_THRESHOLD_EXCEEDED';
    throw err;
  }

  const cert = signCertificate(state, 'BPCF1', {
    declarationId: decl.id,
    batteryId: decl.batteryId,
    ubi: decl.ubi,
    intensityGramsPerKwh: decl.intensityGramsPerKwh,
    performanceClass: decl.performanceClass,
    methodology: decl.methodology,
    certifiedBy: actorLabel(actor),
  });

  decl.status = 'CERTIFIED';
  decl.certifiedBy = actorLabel(actor);
  decl.certifiedById = actorIdentity(actor);
  decl.certifiedAt = cert.issuedAt;
  decl.certificate = cert;

  appendAudit(state, {
    action: 'carbon.declaration_certified',
    actor,
    regionCode: decl.regionCode,
    targetId: decl.id,
    details: { batteryId: decl.batteryId, kid: cert.kid, performanceClass: decl.performanceClass },
  });
  return decl;
}

function submitRecycledDeclaration(state, actor, input) {
  if (!Array.isArray(state.recycledDeclarations)) state.recycledDeclarations = [];
  const battery = (state.batteries || []).find((b) => b.id === input.batteryId || b.ubi === input.batteryId);
  if (!battery) {
    const err = new Error('Battery not found');
    err.status = 404;
    err.code = 'BATTERY_NOT_FOUND';
    throw err;
  }
  assertNotFrozen(state, battery.regionCode);

  const evalRes = evaluateRecycledContent({
    phase: input.phase || 'PHASE_1_2031',
    cobaltTotalGrams: input.cobaltTotalGrams ?? 0,
    cobaltRecycledGrams: input.cobaltRecycledGrams ?? 0,
    leadTotalGrams: input.leadTotalGrams ?? 0,
    leadRecycledGrams: input.leadRecycledGrams ?? 0,
    lithiumTotalGrams: input.lithiumTotalGrams ?? 0,
    lithiumRecycledGrams: input.lithiumRecycledGrams ?? 0,
    nickelTotalGrams: input.nickelTotalGrams ?? 0,
    nickelRecycledGrams: input.nickelRecycledGrams ?? 0,
  });

  const decl = {
    id: input.id || randomId('rcd'),
    batteryId: battery.id,
    ubi: battery.ubi,
    regionCode: battery.regionCode,
    supplierId: input.supplierId || battery.supplierId || null,
    ...evalRes,
    status: 'SUBMITTED',
    submittedBy: actorLabel(actor),
    submittedById: actorIdentity(actor),
    submittedAt: new Date().toISOString(),
    certifiedBy: null,
    certifiedAt: null,
    certificate: null,
  };

  state.recycledDeclarations.push(decl);
  appendAudit(state, {
    action: 'recycled.declaration_submitted',
    actor,
    regionCode: battery.regionCode,
    targetId: decl.id,
    details: { batteryId: battery.id, phase: decl.phase, compliant: decl.compliant },
  });
  return decl;
}

function certifyRecycledDeclaration(state, actor, declId) {
  const decl = (state.recycledDeclarations || []).find((d) => d.id === declId);
  if (!decl) {
    const err = new Error('Recycled content declaration not found');
    err.status = 404;
    err.code = 'RECYCLED_DECL_NOT_FOUND';
    throw err;
  }
  assertNotFrozen(state, decl.regionCode);
  if (decl.submittedById === actorIdentity(actor)) {
    const err = new Error('Dual-Control SoD violation: submitter cannot self-certify Recycled Content Declaration');
    err.status = 409;
    err.code = 'SELF_CERTIFICATION_FORBIDDEN';
    throw err;
  }
  if (!decl.compliant) {
    const err = new Error('Cannot certify Recycled Content Declaration below EU Art. 8 statutory minimums');
    err.status = 409;
    err.code = 'RECYCLED_CONTENT_NON_COMPLIANT';
    throw err;
  }

  const cert = signCertificate(state, 'BPRC1', {
    declarationId: decl.id,
    batteryId: decl.batteryId,
    ubi: decl.ubi,
    phase: decl.phase,
    metals: Object.fromEntries(
      Object.entries(decl.metals).map(([k, v]) => [k, { present: v.present, shareBps: v.shareBps, status: v.status }])
    ),
    certifiedBy: actorLabel(actor),
  });

  decl.status = 'CERTIFIED';
  decl.certifiedBy = actorLabel(actor);
  decl.certifiedById = actorIdentity(actor);
  decl.certifiedAt = cert.issuedAt;
  decl.certificate = cert;

  appendAudit(state, {
    action: 'recycled.declaration_certified',
    actor,
    regionCode: decl.regionCode,
    targetId: decl.id,
    details: { batteryId: decl.batteryId, kid: cert.kid, phase: decl.phase },
  });
  return decl;
}

function submitRecyclingReport(state, actor, input) {
  if (!Array.isArray(state.recyclingReports)) state.recyclingReports = [];
  const battery = input.batteryId
    ? (state.batteries || []).find((b) => b.id === input.batteryId || b.ubi === input.batteryId)
    : null;
  const partner = input.partnerId
    ? (state.partners || []).find((p) => p.id === input.partnerId)
    : null;
  const regionCode = String(input.regionCode || battery?.regionCode || partner?.regionCode || 'BENELUX').toUpperCase();

  const evalRes = evaluateRecyclingReport({
    wasteChemistry: input.wasteChemistry || 'LI_ION',
    targetYear: input.targetYear || 2027,
    inputMassGrams: input.inputMassGrams,
    recoveredOutputMassGrams: input.recoveredOutputMassGrams,
    materialRecoveryBps: input.materialRecoveryBps || {},
  });

  const report = {
    id: input.id || randomId('rec'),
    batteryId: battery?.id || null,
    ubi: battery?.ubi || null,
    partnerId: partner?.id || input.partnerId || null,
    regionCode,
    facilityPermit: String(input.facilityPermit || partner?.eoriOrPermit || 'EU-REC-PERMIT').trim(),
    ...evalRes,
    submittedBy: actorLabel(actor),
    submittedAt: new Date().toISOString(),
  };

  state.recyclingReports.push(report);
  appendAudit(state, {
    action: 'recycling.report_submitted',
    actor,
    regionCode,
    targetId: report.id,
    details: {
      wasteChemistry: report.wasteChemistry,
      efficiencyBps: report.efficiencyBps,
      compliant: report.compliant,
    },
  });
  return report;
}

function getLatestForBattery(list, batteryId) {
  const items = (list || []).filter((x) => x.batteryId === batteryId);
  return items.length > 0 ? items[items.length - 1] : null;
}

function getActiveWaiverForBlocker(state, batteryId, blockerCode) {
  const now = Date.now();
  return (state.waivers || []).find(
    (w) =>
      w.status === 'APPROVED' &&
      !w.revokedAt &&
      w.batteryId === batteryId &&
      w.blockerCode === blockerCode &&
      (!w.expiresAt || Date.parse(w.expiresAt) > now)
  );
}

function compileDigitalPassport(state, actor, input) {
  if (!Array.isArray(state.passports)) state.passports = [];
  const battery = (state.batteries || []).find((b) => b.id === input.batteryId || b.ubi === input.batteryId);
  if (!battery) {
    const err = new Error('Battery not found');
    err.status = 404;
    err.code = 'BATTERY_NOT_FOUND';
    throw err;
  }
  assertNotFrozen(state, battery.regionCode);

  const carbon = getLatestForBattery(state.carbonDeclarations, battery.id);
  const recycled = getLatestForBattery(state.recycledDeclarations, battery.id);

  if (!battery.hazardous?.compliant) {
    const err = new Error('Cannot compile Digital Battery Passport: Art. 6 hazardous substance violation');
    err.status = 409;
    err.code = battery.hazardous.violations[0]?.code || 'HAZARDOUS_VIOLATION';
    throw err;
  }
  if (!carbon || !carbon.compliant || carbon.status !== 'CERTIFIED') {
    const err = new Error('Cannot compile Digital Battery Passport: Certified Art. 7 Carbon Footprint (BPCF1) is required');
    err.status = 409;
    err.code = carbon && !carbon.compliant ? 'CARBON_THRESHOLD_EXCEEDED' : 'CARBON_CERTIFICATION_REQUIRED';
    throw err;
  }
  if (!recycled || !recycled.compliant || recycled.status !== 'CERTIFIED') {
    const err = new Error('Cannot compile Digital Battery Passport: Certified Art. 8 Recycled Content (BPRC1) is required');
    err.status = 409;
    err.code = recycled && !recycled.compliant ? 'RECYCLED_CONTENT_NON_COMPLIANT' : 'RECYCLED_CERTIFICATION_REQUIRED';
    throw err;
  }
  if (!battery.dueDiligence?.notifiedBodyVerified && !getActiveWaiverForBlocker(state, battery.id, 'DUE_DILIGENCE_UNVERIFIED')) {
    const err = new Error('Cannot compile Digital Battery Passport: Art. 48 Notified-Body Due Diligence audit is required');
    err.status = 409;
    err.code = 'DUE_DILIGENCE_UNVERIFIED';
    throw err;
  }

  const qrSvg = generateGs1QrSvg(battery.gs1DigitalLink, {
    pixelSize: 6,
    title: `BatteryForge Passport ${battery.ubi}`,
  });

  const passport = {
    id: input.id || randomId('bpp'),
    batteryId: battery.id,
    ubi: battery.ubi,
    regionCode: battery.regionCode,
    reportingYear: battery.reportingYear,
    schemaVersion: 'EU-2023-1542-ANNEX-XIII-v1.0',
    gs1DigitalLink: battery.gs1DigitalLink,
    carbonDeclarationId: carbon.id,
    recycledDeclarationId: recycled.id,
    euDocReference: `EU-DOC-${battery.ubi}`,
    qrSvg,
    status: 'COMPILED',
    compiledBy: actorLabel(actor),
    compiledById: actorIdentity(actor),
    compiledAt: new Date().toISOString(),
    certifiedBy: null,
    certifiedAt: null,
    certificate: null,
  };

  state.passports.push(passport);
  appendAudit(state, {
    action: 'passport.compiled',
    actor,
    regionCode: battery.regionCode,
    targetId: passport.id,
    details: { batteryId: battery.id, ubi: battery.ubi, gs1DigitalLink: passport.gs1DigitalLink },
  });
  return passport;
}

function certifyDigitalPassport(state, actor, passportId) {
  const passport = (state.passports || []).find((p) => p.id === passportId || p.ubi === passportId);
  if (!passport) {
    const err = new Error('Digital Battery Passport not found');
    err.status = 404;
    err.code = 'PASSPORT_NOT_FOUND';
    throw err;
  }
  assertNotFrozen(state, passport.regionCode);
  if (passport.compiledById === actorIdentity(actor)) {
    const err = new Error('Dual-Control SoD violation: compiler cannot self-certify Digital Battery Passport');
    err.status = 409;
    err.code = 'SELF_CERTIFICATION_FORBIDDEN';
    throw err;
  }

  const battery = (state.batteries || []).find((b) => b.id === passport.batteryId);
  const carbon = (state.carbonDeclarations || []).find((d) => d.id === passport.carbonDeclarationId);
  const recycled = (state.recycledDeclarations || []).find((d) => d.id === passport.recycledDeclarationId);

  const cert = signCertificate(state, 'BPDP1', {
    passportId: passport.id,
    batteryId: passport.batteryId,
    ubi: passport.ubi,
    gs1DigitalLink: passport.gs1DigitalLink,
    euDocReference: passport.euDocReference,
    category: battery?.category,
    chemistry: battery?.chemistry,
    carbonClass: carbon?.performanceClass,
    intensityGramsPerKwh: carbon?.intensityGramsPerKwh,
    recycledPhase: recycled?.phase,
    certifiedBy: actorLabel(actor),
  });

  passport.status = 'CERTIFIED';
  passport.certifiedBy = actorLabel(actor);
  passport.certifiedById = actorIdentity(actor);
  passport.certifiedAt = cert.issuedAt;
  passport.certificate = cert;

  appendAudit(state, {
    action: 'passport.certified',
    actor,
    regionCode: passport.regionCode,
    targetId: passport.id,
    details: { ubi: passport.ubi, kid: cert.kid, euDocReference: passport.euDocReference },
  });
  return passport;
}

function requestWaiver(state, actor, input) {
  if (!Array.isArray(state.waivers)) state.waivers = [];
  const battery = (state.batteries || []).find((b) => b.id === input.batteryId || b.ubi === input.batteryId);
  if (!battery) {
    const err = new Error('Battery not found');
    err.status = 404;
    err.code = 'BATTERY_NOT_FOUND';
    throw err;
  }
  assertNotFrozen(state, battery.regionCode);

  const blockerCode = String(input.blockerCode || '').trim().toUpperCase();
  if (!blockerCode) {
    const err = new Error('blockerCode is required');
    err.status = 400;
    err.code = 'MISSING_BLOCKER_CODE';
    throw err;
  }
  if (NON_WAIVABLE_CODES.has(blockerCode)) {
    const err = new Error(
      `EU 2023/1542 strictly prohibits administrative waivers for statutory safety/climate hard limits (${blockerCode})`
    );
    err.status = 409;
    err.code = 'NON_WAIVABLE_STATUTORY_VIOLATION';
    throw err;
  }

  const waiver = {
    id: randomId('waiv'),
    batteryId: battery.id,
    ubi: battery.ubi,
    regionCode: battery.regionCode,
    blockerCode,
    justification: String(input.justification || '').trim() || 'Transitional conformity period exception',
    expiresAt: input.expiresAt || new Date(Date.now() + 90 * 24 * 60 * 60 * 1000).toISOString(),
    status: 'PENDING',
    requestedBy: actorLabel(actor),
    requestedById: actorIdentity(actor),
    requestedAt: new Date().toISOString(),
    approvedBy: null,
    approvedAt: null,
    revokedAt: null,
    certificate: null,
  };

  state.waivers.push(waiver);
  appendAudit(state, {
    action: 'waiver.requested',
    actor,
    regionCode: battery.regionCode,
    targetId: waiver.id,
    details: { batteryId: battery.id, blockerCode },
  });
  return waiver;
}

function approveWaiver(state, actor, waiverId) {
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error('Waiver not found');
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  assertNotFrozen(state, waiver.regionCode);
  if (waiver.requestedById === actorIdentity(actor)) {
    const err = new Error('Dual-Control SoD violation: requester cannot self-approve waiver');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }
  if (NON_WAIVABLE_CODES.has(waiver.blockerCode)) {
    const err = new Error(`Waiver for ${waiver.blockerCode} is forbidden`);
    err.status = 409;
    err.code = 'NON_WAIVABLE_STATUTORY_VIOLATION';
    throw err;
  }

  const cert = signCertificate(state, 'BPWA1', {
    waiverId: waiver.id,
    batteryId: waiver.batteryId,
    ubi: waiver.ubi,
    blockerCode: waiver.blockerCode,
    expiresAt: waiver.expiresAt,
    approvedBy: actorLabel(actor),
  });

  waiver.status = 'APPROVED';
  waiver.approvedBy = actorLabel(actor);
  waiver.approvedById = actorIdentity(actor);
  waiver.approvedAt = cert.issuedAt;
  waiver.certificate = cert;

  appendAudit(state, {
    action: 'waiver.approved',
    actor,
    regionCode: waiver.regionCode,
    targetId: waiver.id,
    details: { batteryId: waiver.batteryId, blockerCode: waiver.blockerCode, kid: cert.kid },
  });
  return waiver;
}

function revokeWaiver(state, actor, waiverId, reason = 'Revoked by compliance officer') {
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error('Waiver not found');
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  waiver.status = 'REVOKED';
  waiver.revokedBy = actorLabel(actor);
  waiver.revokedAt = new Date().toISOString();
  waiver.revocationReason = String(reason);
  appendAudit(state, {
    action: 'waiver.revoked',
    actor,
    regionCode: waiver.regionCode,
    targetId: waiver.id,
    details: { batteryId: waiver.batteryId, reason: waiver.revocationReason },
  });
  return waiver;
}

function setRegionFreeze(state, actor, regionCode, frozen, reason = '') {
  if (!state.governance) state.governance = { regionFreezes: {} };
  if (!state.governance.regionFreezes) state.governance.regionFreezes = {};
  const key = String(regionCode || 'GLOBAL').trim().toUpperCase();
  state.governance.regionFreezes[key] = {
    regionCode: key,
    frozen: Boolean(frozen),
    reason: String(reason || (frozen ? 'EU Market Surveillance Authority Hold' : 'Freeze lifted')),
    updatedBy: actorLabel(actor),
    updatedAt: new Date().toISOString(),
  };
  appendAudit(state, {
    action: frozen ? 'governance.region_frozen' : 'governance.region_unfrozen',
    actor,
    regionCode: key === 'GLOBAL' ? null : key,
    targetId: key,
    details: { frozen: Boolean(frozen), reason: state.governance.regionFreezes[key].reason },
  });
  return state.governance.regionFreezes[key];
}

function evaluateMarketGate(state, batteryOrId) {
  const battery =
    typeof batteryOrId === 'string'
      ? (state.batteries || []).find((b) => b.id === batteryOrId || b.ubi === batteryOrId)
      : batteryOrId;
  if (!battery) {
    const err = new Error('Battery not found');
    err.status = 404;
    err.code = 'BATTERY_NOT_FOUND';
    throw err;
  }

  const blockers = [];
  const warnings = [];

  if (isRegionFrozen(state, battery.regionCode)) {
    blockers.push({ code: 'MARKET_SURVEILLANCE_FREEZE_ACTIVE', message: `Region ${battery.regionCode} is frozen` });
  }

  // 1. Art. 6 Hazardous Substances
  if (!battery.hazardous?.compliant) {
    for (const v of battery.hazardous?.violations || []) {
      blockers.push({ code: v.code, message: `${v.substance} ${v.measuredPpm} ppm exceeds ${v.limitPpm} ppm` });
    }
  }

  // 2. Art. 7 Carbon Footprint
  const carbon = getLatestForBattery(state.carbonDeclarations, battery.id);
  if (!carbon) {
    blockers.push({ code: 'CARBON_DECLARATION_MISSING', message: 'Art. 7 Carbon Footprint declaration missing' });
  } else {
    if (!carbon.compliant) {
      blockers.push({
        code: 'CARBON_THRESHOLD_EXCEEDED',
        message: `${carbon.intensityKgPerKwh} kgCO2e/kWh exceeds max threshold`,
      });
    } else if (carbon.status !== 'CERTIFIED') {
      blockers.push({ code: 'CARBON_CERTIFICATION_PENDING', message: 'Art. 7 Carbon Footprint requires Dual-Control BPCF1 certification' });
    }
  }

  // 3. Art. 8 Recycled Content
  const recycled = getLatestForBattery(state.recycledDeclarations, battery.id);
  if (!recycled) {
    blockers.push({ code: 'RECYCLED_DECLARATION_MISSING', message: 'Art. 8 Recycled Content declaration missing' });
  } else {
    if (!recycled.compliant) {
      for (const v of recycled.violations) {
        if (!getActiveWaiverForBlocker(state, battery.id, v.code)) {
          blockers.push({ code: v.code, message: `${v.metal} recycled share ${v.measuredBps} bps < ${v.targetBps} bps` });
        }
      }
    } else if (recycled.status !== 'CERTIFIED') {
      blockers.push({ code: 'RECYCLED_CERTIFICATION_PENDING', message: 'Art. 8 Recycled Content requires Dual-Control BPRC1 certification' });
    }
  }

  // 4. Art. 48 Supply-Chain Due Diligence
  if (!battery.dueDiligence?.notifiedBodyVerified) {
    if (!getActiveWaiverForBlocker(state, battery.id, 'DUE_DILIGENCE_UNVERIFIED')) {
      blockers.push({ code: 'DUE_DILIGENCE_UNVERIFIED', message: 'Art. 48 third-party notified-body audit not verified' });
    }
  }

  // 5. Art. 10 / 14 BMS Durability & Efficiency
  if (battery.bmsTelemetry?.rteBelowMinimum) {
    if (!getActiveWaiverForBlocker(state, battery.id, 'BMS_EFFICIENCY_BELOW_MIN')) {
      blockers.push({
        code: 'BMS_EFFICIENCY_BELOW_MIN',
        message: `Round-trip efficiency ${battery.bmsTelemetry.roundTripEfficiencyBps} bps below statutory minimum`,
      });
    }
  }
  if (battery.bmsTelemetry?.eolRecyclingRequired) {
    blockers.push({
      code: 'BATTERY_EOL_RECYCLING_REQUIRED',
      message: 'Battery reached end-of-life or suffered thermal runaway; prohibited from market placement',
    });
  } else if (battery.bmsTelemetry?.secondLifeEligible) {
    warnings.push({ code: 'SECOND_LIFE_REPURPOSING_CANDIDATE', message: 'SoH between 70%–80%; eligible for stationary second-life repurposing' });
  }

  // 6. Art. 77 Digital Battery Passport (mandatory for EV, INDUSTRIAL_GT_2KWH, LMT)
  const passport = getLatestForBattery(state.passports, battery.id);
  if (battery.passportMandatory) {
    if (!passport || passport.status !== 'CERTIFIED') {
      blockers.push({
        code: 'DIGITAL_PASSPORT_CERTIFICATION_REQUIRED',
        message: 'Art. 77 certified Digital Battery Passport (BPDP1) required for EU market placement',
      });
    }
  }

  const gateStatus = blockers.length === 0 ? 'PASS' : 'BLOCKED';
  return {
    batteryId: battery.id,
    ubi: battery.ubi,
    modelName: battery.modelName,
    category: battery.category,
    chemistry: battery.chemistry,
    regionCode: battery.regionCode,
    reportingYear: battery.reportingYear,
    gateStatus,
    carbonClass: carbon?.performanceClass || null,
    intensityKgPerKwh: carbon?.intensityKgPerKwh || null,
    passportId: passport?.id || null,
    passportStatus: passport?.status || 'NONE',
    blockers,
    warnings,
    evaluatedAt: new Date().toISOString(),
  };
}

/**
 * EU 2023/1542 Annex XIII 3-Tier Access Projection
 * - PUBLIC: General specs, Carbon Class, Recycled % shares, EU Conformity Seal (ZERO supplier PII, ZERO BMS internals, ZERO dismantling keys)
 * - LEGITIMATE_INTEREST (Authorized Recyclers / Repairers): Adds dismantling manual, extinguishing agent, BMS SoH/cycles/resistance, metal masses
 * - NOTIFIED_BODY (Internal / Market Surveillance / Auditors): Full view including supplier IDs, notified-body refs, vault refs
 */
function projectPassportForTier(state, ubiOrId, tier = 'PUBLIC') {
  const battery = (state.batteries || []).find((b) => b.ubi === ubiOrId || b.id === ubiOrId);
  if (!battery) {
    const err = new Error('Battery passport not found');
    err.status = 404;
    err.code = 'PASSPORT_NOT_FOUND';
    throw err;
  }
  const carbon = getLatestForBattery(state.carbonDeclarations, battery.id);
  const recycled = getLatestForBattery(state.recycledDeclarations, battery.id);
  const passport = getLatestForBattery(state.passports, battery.id);
  const gate = evaluateMarketGate(state, battery);

  const publicView = {
    accessTier: 'PUBLIC',
    regulation: 'EU 2023/1542 Annex XIII',
    ubi: battery.ubi,
    gs1DigitalLink: battery.gs1DigitalLink,
    gtin14: battery.gtin14,
    modelName: battery.modelName,
    manufacturerName: battery.manufacturerName,
    manufacturingDate: battery.manufacturingDate,
    category: battery.category,
    chemistry: battery.chemistry,
    ratedCapacityKwh: battery.ratedCapacityKwh,
    nominalVoltageV: (battery.nominalVoltageMv / 1000).toFixed(1),
    hazardousSymbols: battery.hazardous.mandatoryChemicalSymbols,
    carbonFootprint: carbon
      ? {
          performanceClass: carbon.performanceClass,
          intensityKgPerKwh: carbon.intensityKgPerKwh,
          stageSharesBps: carbon.stageSharesBps,
          certified: carbon.status === 'CERTIFIED',
        }
      : null,
    recycledContentSharesPct: recycled
      ? Object.fromEntries(
          Object.entries(recycled.metals)
            .filter(([, v]) => v.present)
            .map(([k, v]) => [k, v.sharePct])
        )
      : null,
    marketGateStatus: gate.gateStatus,
    passportStatus: passport?.status || 'NOT_COMPILED',
    euDocReference: passport?.euDocReference || null,
    passportCertificateToken: passport?.certificate?.token || null,
  };

  if (tier === 'PUBLIC') return publicView;

  const legitimateInterestView = {
    ...publicView,
    accessTier: 'LEGITIMATE_INTEREST',
    dismantling: battery.dismantling,
    bmsDiagnostics: {
      status: battery.bmsTelemetry.status,
      sohBps: battery.bmsTelemetry.sohBps,
      remainingCapacityWh: battery.bmsTelemetry.remainingCapacityWh,
      roundTripEfficiencyBps: battery.bmsTelemetry.roundTripEfficiencyBps,
      internalResistanceMicroOhm: battery.bmsTelemetry.internalResistanceMicroOhm,
      fullCycleCount: battery.bmsTelemetry.fullCycleCount,
      thermalRunawayEvents: battery.bmsTelemetry.thermalRunawayEvents,
      secondLifeEligible: battery.bmsTelemetry.secondLifeEligible,
      eolRecyclingRequired: battery.bmsTelemetry.eolRecyclingRequired,
    },
    activeMaterialMassesGrams: recycled
      ? Object.fromEntries(Object.entries(recycled.metals).map(([k, v]) => [k, v.totalGrams]))
      : null,
  };

  if (tier === 'LEGITIMATE_INTEREST') return legitimateInterestView;

  return {
    ...legitimateInterestView,
    accessTier: 'NOTIFIED_BODY',
    supplierId: battery.supplierId,
    manufacturerEori: battery.manufacturerEori,
    manufacturingPlant: battery.manufacturingPlant,
    dueDiligence: battery.dueDiligence,
    gateDetails: gate,
  };
}

function runPostureRadar(state, actor, { reportingYear = 2026, force = false } = {}) {
  if (!Array.isArray(state.radarSweeps)) state.radarSweeps = [];
  const last = state.radarSweeps[state.radarSweeps.length - 1];
  if (!force && last && Date.now() - Date.parse(last.createdAt) < RADAR_COOLDOWN_MS) {
    const err = new Error('Posture Radar 24-hour cooldown is active');
    err.status = 429;
    err.code = 'RADAR_COOLDOWN_ACTIVE';
    throw err;
  }

  const yr = Number(reportingYear || 2026);
  const batteries = (state.batteries || []).filter((b) => !yr || b.reportingYear === yr);
  const gates = batteries.map((b) => evaluateMarketGate(state, b));
  const passedCount = gates.filter((g) => g.gateStatus === 'PASS').length;
  const blockedCount = gates.length - passedCount;

  const cert = signCertificate(state, 'BPPS1', {
    reportingYear: yr,
    totalBatteries: gates.length,
    passedCount,
    blockedCount,
    complianceRateBps: gates.length > 0 ? Math.round((passedCount * 10000) / gates.length) : 10000,
    runBy: actorLabel(actor),
  });

  const sweep = {
    id: randomId('rad'),
    reportingYear: yr,
    totalBatteries: gates.length,
    passedCount,
    blockedCount,
    gates,
    certificate: cert,
    createdBy: actorLabel(actor),
    createdAt: cert.issuedAt,
  };
  state.radarSweeps.push(sweep);
  appendAudit(state, {
    action: 'radar.sweep_executed',
    actor,
    targetId: sweep.id,
    details: { reportingYear: yr, passedCount, blockedCount, kid: cert.kid },
  });
  return sweep;
}

function computeOverview(state, actor, reportingYear = 2026, canAccessRegionFn = () => true) {
  const yr = Number(reportingYear || 2026);
  const visibleBatteries = (state.batteries || []).filter(
    (b) => (!yr || b.reportingYear === yr) && canAccessRegionFn(actor, b.regionCode)
  );
  const gates = visibleBatteries.map((b) => evaluateMarketGate(state, b));
  const passed = gates.filter((g) => g.gateStatus === 'PASS').length;
  const blocked = gates.length - passed;

  const classDistribution = { A: 0, B: 0, C: 0, D: 0, E: 0 };
  for (const g of gates) {
    if (g.carbonClass && classDistribution[g.carbonClass] !== undefined) {
      classDistribution[g.carbonClass] += 1;
    }
  }

  const certifiedPassports = (state.passports || []).filter(
    (p) => p.status === 'CERTIFIED' && canAccessRegionFn(actor, p.regionCode)
  ).length;
  const recyclingReports = (state.recyclingReports || []).filter((r) => canAccessRegionFn(actor, r.regionCode));
  const compliantRecycling = recyclingReports.filter((r) => r.compliant).length;

  return {
    reportingYear: yr,
    kpis: {
      totalBatteries: visibleBatteries.length,
      marketGatePassed: passed,
      marketGateBlocked: blocked,
      complianceRatePct: visibleBatteries.length > 0 ? Number(((passed * 100) / visibleBatteries.length).toFixed(1)) : 100,
      certifiedPassports,
      totalPartners: (state.partners || []).filter((p) => canAccessRegionFn(actor, p.regionCode)).length,
      recyclingReportsCompliant: compliantRecycling,
      recyclingReportsTotal: recyclingReports.length,
      activeFreezes: Object.values(state.governance?.regionFreezes || {}).filter((f) => f.frozen).length,
    },
    classDistribution,
    gates,
    regionFreezes: state.governance?.regionFreezes || {},
  };
}

module.exports = {
  NON_WAIVABLE_CODES,
  RADAR_COOLDOWN_MS,
  isRegionFrozen,
  assertNotFrozen,
  registerPartner,
  registerBattery,
  recordBmsTelemetry,
  submitCarbonDeclaration,
  certifyCarbonDeclaration,
  submitRecycledDeclaration,
  certifyRecycledDeclaration,
  submitRecyclingReport,
  compileDigitalPassport,
  certifyDigitalPassport,
  requestWaiver,
  approveWaiver,
  revokeWaiver,
  setRegionFreeze,
  evaluateMarketGate,
  projectPassportForTier,
  runPostureRadar,
  computeOverview,
};
