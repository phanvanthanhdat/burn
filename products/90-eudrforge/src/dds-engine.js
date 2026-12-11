'use strict';

const crypto = require('node:crypto');
const {
  randomId,
  sha256Hex,
  canonicalJson,
  actorLabel,
  actorIdentity,
  signCertificate,
  appendAudit,
} = require('./security');
const { validateEoriNumber, compileTracesGeoJson } = require('./geo-engine');
const { evaluateShipmentRisk } = require('./risk-engine');

const RADAR_COOLDOWN_MS = 24 * 60 * 60 * 1000;

// Statutory EUDR violations that CANNOT be waived by administrative exception waivers
const NON_WAIVABLE_CODES = new Set([
  'DEFORESTATION_DETECTED_POST_2020',
  'FOREST_DEGRADATION_WOOD_VIOLATION',
  'POLYGON_SELF_INTERSECTION',
  'PROTECTED_FOREST_OVERLAP',
  'YIELD_FRAUD_EXCEEDS_PLOT_CAPACITY',
]);

function formatGramsAsKg(gramsStr) {
  const g = BigInt(gramsStr || '0');
  const kg = g / 1000n;
  const rem = (g % 1000n).toString().padStart(3, '0');
  return `${kg}.${rem}`;
}

function generateTracesRefNumber(year, shipmentRef) {
  const yy = String(year || 2026).slice(-2);
  const digest = sha256Hex(`${yy}:${shipmentRef}:${crypto.randomBytes(4).toString('hex')}`).toUpperCase();
  return `${yy}EU${digest.slice(0, 10)}`;
}

function generateVerificationNumber(refNum) {
  return sha256Hex(`verify:${refNum}:${crypto.randomBytes(4).toString('hex')}`).toUpperCase().slice(0, 8);
}

function isRegionFrozen(state, regionCode) {
  const freezes = state.regionFreezes || {};
  const rc = String(regionCode || '').toUpperCase();
  return Boolean(freezes.GLOBAL?.active || (rc && freezes[rc]?.active));
}

function getActiveWaiversForShipment(state, shipmentId) {
  const now = Date.now();
  return (state.waivers || []).filter(
    (w) =>
      w.status === 'APPROVED' &&
      !w.revokedAt &&
      (!w.expiresAt || Date.parse(w.expiresAt) > now) &&
      (w.shipmentId === shipmentId || w.shipmentId === '*')
  );
}

function buildAnnex2TracesPayload(state, shipment, riskEval, operatorInfo) {
  const plotIds = new Set((shipment.plotAllocations || []).map((a) => a.plotId));
  const plots = (state.plots || []).filter((p) => plotIds.has(p.id));
  const geoJson = compileTracesGeoJson(plots);

  return {
    schemaVersion: 'TRACES-NT-EUDR-DDS-v1.2',
    regulation: 'Regulation (EU) 2023/1115 Annex II',
    activityType: operatorInfo.activityType || 'IMPORT',
    operator: {
      name: operatorInfo.operatorName,
      eoriNumber: operatorInfo.eoriNumber,
      address: operatorInfo.operatorAddress || 'Hamburg Port Logistics Center, Germany',
      countryCode: operatorInfo.eoriNumber.slice(0, 2),
    },
    commodity: {
      eudrCommodity: shipment.commodity,
      hsCode: shipment.hsCode,
      description: shipment.description,
      scientificName: shipment.scientificName || null,
      netMassKg: formatGramsAsKg(shipment.netMassGrams),
      netMassGrams: String(shipment.netMassGrams),
      shipmentRef: shipment.shipmentRef,
      reportingYear: shipment.reportingYear,
    },
    dueDiligencePath: riskEval.simplifiedDdEligible ? 'ART13_SIMPLIFIED_LOW_RISK' : 'ART8_STANDARD_FULL_DD',
    riskConclusion: riskEval.riskConclusion,
    deforestationFreeDeclaration: true,
    legalityComplianceDeclaration: true,
    upstreamDdsReferences: shipment.upstreamDdsRefs || [],
    productionPlacesCount: plots.length,
    geoJsonFeatureCollection: geoJson,
    geoJsonSha256: sha256Hex(canonicalJson(geoJson)),
  };
}

function compileDdsStatement(state, actor, input) {
  if (!Array.isArray(state.ddsStatements)) state.ddsStatements = [];
  const shipment = (state.shipments || []).find((s) => s.id === input.shipmentId || s.shipmentRef === input.shipmentRef);
  if (!shipment) {
    const err = new Error('Shipment not found');
    err.status = 404;
    err.code = 'SHIPMENT_NOT_FOUND';
    throw err;
  }

  if (isRegionFrozen(state, shipment.regionCode)) {
    const err = new Error(`Region ${shipment.regionCode} is under active EUDR Competent Authority enforcement freeze`);
    err.status = 423;
    err.code = 'REGION_FREEZE_ACTIVE';
    throw err;
  }

  const eoriCheck = validateEoriNumber(input.eoriNumber || shipment.operatorEori || 'DE8492017462910');
  if (!eoriCheck.valid) {
    const err = new Error(eoriCheck.reason);
    err.status = 400;
    err.code = eoriCheck.code;
    throw err;
  }

  const riskEval = evaluateShipmentRisk(state, shipment);
  const activeWaivers = getActiveWaiversForShipment(state, shipment.id);
  const waivedCodes = new Set(activeWaivers.map((w) => w.waivedCode));
  const unresolvedBlockers = riskEval.blockers.filter((b) => !waivedCodes.has(b.code) || NON_WAIVABLE_CODES.has(b.code));

  if (unresolvedBlockers.length > 0) {
    const err = new Error(
      `Cannot compile TRACES NT DDS: unresolved EUDR blockers (${unresolvedBlockers.map((b) => b.code).join(', ')})`
    );
    err.status = 409;
    err.code = unresolvedBlockers[0].code;
    err.details = { blockers: unresolvedBlockers, riskEval };
    throw err;
  }

  const operatorInfo = {
    operatorName: String(input.operatorName || shipment.operatorName || 'Hanseatic Sustainable Commodities GmbH').trim(),
    eoriNumber: eoriCheck.normalized,
    operatorAddress: String(input.operatorAddress || 'Speicherstadt 14, 20457 Hamburg, Germany').trim(),
    activityType: String(input.activityType || 'IMPORT').toUpperCase(),
  };

  const annex2Payload = buildAnnex2TracesPayload(state, shipment, riskEval, operatorInfo);
  const referenceNumber = generateTracesRefNumber(shipment.reportingYear, shipment.shipmentRef);
  const verificationNumber = generateVerificationNumber(referenceNumber);
  const payloadSha256 = sha256Hex(canonicalJson(annex2Payload));

  const dds = {
    id: input.id || randomId('dds'),
    shipmentId: shipment.id,
    shipmentRef: shipment.shipmentRef,
    regionCode: shipment.regionCode,
    reportingYear: shipment.reportingYear,
    commodity: shipment.commodity,
    hsCode: shipment.hsCode,
    operatorName: operatorInfo.operatorName,
    operatorEori: operatorInfo.eoriNumber,
    referenceNumber,
    verificationNumber,
    dueDiligencePath: annex2Payload.dueDiligencePath,
    riskConclusion: riskEval.riskConclusion,
    netMassKg: annex2Payload.commodity.netMassKg,
    netMassGrams: String(shipment.netMassGrams),
    productionPlacesCount: annex2Payload.productionPlacesCount,
    payloadSha256,
    annex2Payload,
    status: 'PENDING_CERTIFICATION',
    certificate: null,
    createdBy: actorLabel(actor),
    createdById: actorIdentity(actor),
    createdAt: new Date().toISOString(),
  };

  state.ddsStatements.push(dds);
  appendAudit(state, {
    action: 'dds.compiled',
    actor,
    regionCode: shipment.regionCode,
    targetId: dds.id,
    details: {
      shipmentRef: shipment.shipmentRef,
      referenceNumber,
      dueDiligencePath: dds.dueDiligencePath,
      payloadSha256,
    },
  });
  return dds;
}

function certifyDdsStatement(state, actor, ddsId) {
  const dds = (state.ddsStatements || []).find((d) => d.id === ddsId);
  if (!dds) {
    const err = new Error('Due Diligence Statement (DDS) not found');
    err.status = 404;
    err.code = 'DDS_NOT_FOUND';
    throw err;
  }
  if (isRegionFrozen(state, dds.regionCode)) {
    const err = new Error(`Region ${dds.regionCode} is under active EUDR enforcement freeze`);
    err.status = 423;
    err.code = 'REGION_FREEZE_ACTIVE';
    throw err;
  }
  if (dds.createdById && dds.createdById === actorIdentity(actor)) {
    const err = new Error('Dual-Control SoD violation: DDS preparer cannot self-certify TRACES NT filing');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const shipment = (state.shipments || []).find((s) => s.id === dds.shipmentId);
  if (shipment) {
    const riskEval = evaluateShipmentRisk(state, shipment);
    const activeWaivers = getActiveWaiversForShipment(state, shipment.id);
    const waivedCodes = new Set(activeWaivers.map((w) => w.waivedCode));
    const unresolved = riskEval.blockers.filter((b) => !waivedCodes.has(b.code) || NON_WAIVABLE_CODES.has(b.code));
    if (unresolved.length > 0) {
      const err = new Error(`Cannot certify DDS: new blockers detected (${unresolved.map((b) => b.code).join(', ')})`);
      err.status = 409;
      err.code = unresolved[0].code;
      throw err;
    }
  }

  const cert = signCertificate(state, 'EDDS1', {
    ddsId: dds.id,
    shipmentId: dds.shipmentId,
    shipmentRef: dds.shipmentRef,
    referenceNumber: dds.referenceNumber,
    verificationNumber: dds.verificationNumber,
    operatorEori: dds.operatorEori,
    commodity: dds.commodity,
    hsCode: dds.hsCode,
    netMassKg: dds.netMassKg,
    dueDiligencePath: dds.dueDiligencePath,
    payloadSha256: dds.payloadSha256,
    certifiedBy: actorLabel(actor),
  });

  dds.status = 'CERTIFIED';
  dds.certifiedBy = actorLabel(actor);
  dds.certifiedAt = cert.issuedAt;
  dds.certificate = cert;

  appendAudit(state, {
    action: 'dds.certified',
    actor,
    regionCode: dds.regionCode,
    targetId: dds.id,
    details: { referenceNumber: dds.referenceNumber, shipmentRef: dds.shipmentRef, kid: cert.kid },
  });
  return dds;
}

function evaluateCustomsGate(state, shipmentRef, reportingYear = 2026) {
  const yr = Number(reportingYear || 2026);
  const shipment = (state.shipments || []).find(
    (s) =>
      (s.shipmentRef === shipmentRef || s.id === shipmentRef) &&
      Number(s.reportingYear) === yr
  );

  if (!shipment) {
    const err = new Error(`Shipment ${shipmentRef} for reporting year ${yr} not found`);
    err.status = 404;
    err.code = 'SHIPMENT_NOT_FOUND';
    throw err;
  }

  const blockers = [];
  if (isRegionFrozen(state, shipment.regionCode)) {
    blockers.push({
      code: 'REGION_FREEZE_ACTIVE',
      message: `EUDR enforcement freeze active for region ${shipment.regionCode}`,
    });
  }

  const riskEval = evaluateShipmentRisk(state, shipment);
  const activeWaivers = getActiveWaiversForShipment(state, shipment.id);
  const waivedCodes = new Set(activeWaivers.map((w) => w.waivedCode));

  for (const b of riskEval.blockers) {
    if (waivedCodes.has(b.code) && !NON_WAIVABLE_CODES.has(b.code)) continue;
    blockers.push(b);
  }

  const certifiedDds = (state.ddsStatements || []).find(
    (d) => d.shipmentId === shipment.id && Number(d.reportingYear) === yr && d.status === 'CERTIFIED'
  );
  if (!certifiedDds) {
    blockers.push({
      code: 'CERTIFIED_DDS_REQUIRED',
      article: 'EU 2023/1115 Art. 4(2) & Art. 26',
      message: 'Certified TRACES NT Due Diligence Statement (EDDS1) is mandatory before EU Customs release',
    });
  }

  return {
    shipmentId: shipment.id,
    shipmentRef: shipment.shipmentRef,
    reportingYear: yr,
    regionCode: shipment.regionCode,
    commodity: shipment.commodity,
    hsCode: shipment.hsCode,
    netMassKg: formatGramsAsKg(shipment.netMassGrams),
    gateStatus: blockers.length === 0 ? 'PASS' : 'BLOCKED',
    dueDiligencePath: certifiedDds?.dueDiligencePath || (riskEval.simplifiedDdEligible ? 'ART13_SIMPLIFIED_LOW_RISK' : 'ART8_STANDARD_FULL_DD'),
    tracesReferenceNumber: certifiedDds?.referenceNumber || null,
    tracesVerificationNumber: certifiedDds?.verificationNumber || null,
    riskScore: riskEval.riskScore,
    riskConclusion: riskEval.riskConclusion,
    activeWaiverCount: activeWaivers.length,
    blockers,
    evaluatedAt: new Date().toISOString(),
  };
}

function createWaiver(state, actor, input) {
  if (!Array.isArray(state.waivers)) state.waivers = [];
  const waivedCode = String(input.waivedCode || '').trim().toUpperCase();
  if (!waivedCode) {
    const err = new Error('waivedCode is required');
    err.status = 400;
    err.code = 'WAIVED_CODE_REQUIRED';
    throw err;
  }
  if (NON_WAIVABLE_CODES.has(waivedCode)) {
    const err = new Error(
      `Statutory EU 2023/1115 violation ${waivedCode} cannot be waived by administrative exception`
    );
    err.status = 409;
    err.code = 'STATUTORY_EUDR_NON_WAIVABLE';
    throw err;
  }

  const shipment = input.shipmentId && input.shipmentId !== '*'
    ? (state.shipments || []).find((s) => s.id === input.shipmentId)
    : null;
  if (input.shipmentId && input.shipmentId !== '*' && !shipment) {
    const err = new Error('Referenced shipment not found');
    err.status = 404;
    err.code = 'SHIPMENT_NOT_FOUND';
    throw err;
  }

  const waiver = {
    id: input.id || randomId('wav'),
    shipmentId: shipment ? shipment.id : '*',
    shipmentRef: shipment ? shipment.shipmentRef : '*',
    regionCode: String(input.regionCode || shipment?.regionCode || 'SEA').toUpperCase(),
    waivedCode,
    justification: String(input.justification || 'Temporary administrative grace pending certified translation').trim(),
    expiresAt: input.expiresAt || new Date(Date.now() + 14 * 24 * 60 * 60 * 1000).toISOString(),
    status: 'PENDING_APPROVAL',
    certificate: null,
    requestedBy: actorLabel(actor),
    requestedById: actorIdentity(actor),
    createdAt: new Date().toISOString(),
    approvedBy: null,
    approvedAt: null,
    revokedBy: null,
    revokedAt: null,
  };

  state.waivers.push(waiver);
  appendAudit(state, {
    action: 'waiver.requested',
    actor,
    regionCode: waiver.regionCode,
    targetId: waiver.id,
    details: { shipmentRef: waiver.shipmentRef, waivedCode, expiresAt: waiver.expiresAt },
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
  if (waiver.requestedById && waiver.requestedById === actorIdentity(actor)) {
    const err = new Error('Dual-Control SoD violation: requester cannot self-approve waiver');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const cert = signCertificate(state, 'EDWA1', {
    waiverId: waiver.id,
    shipmentRef: waiver.shipmentRef,
    waivedCode: waiver.waivedCode,
    expiresAt: waiver.expiresAt,
    approvedBy: actorLabel(actor),
  });

  waiver.status = 'APPROVED';
  waiver.approvedBy = actorLabel(actor);
  waiver.approvedAt = cert.issuedAt;
  waiver.certificate = cert;

  appendAudit(state, {
    action: 'waiver.approved',
    actor,
    regionCode: waiver.regionCode,
    targetId: waiver.id,
    details: { waivedCode: waiver.waivedCode, kid: cert.kid },
  });
  return waiver;
}

function revokeWaiver(state, actor, waiverId, reason = 'Administrative waiver revoked') {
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
  waiver.revokeReason = String(reason);
  appendAudit(state, {
    action: 'waiver.revoked',
    actor,
    regionCode: waiver.regionCode,
    targetId: waiver.id,
    details: { reason: waiver.revokeReason },
  });
  return waiver;
}

function setRegionFreeze(state, actor, regionCode, active, reason) {
  if (!state.regionFreezes) state.regionFreezes = {};
  const rc = String(regionCode || 'GLOBAL').trim().toUpperCase();
  state.regionFreezes[rc] = {
    regionCode: rc,
    active: Boolean(active),
    reason: active ? String(reason || 'Competent Authority EUDR Art. 23 Interim Customs Hold') : null,
    updatedBy: actorLabel(actor),
    updatedAt: new Date().toISOString(),
  };
  appendAudit(state, {
    action: active ? 'governance.region_frozen' : 'governance.region_unfrozen',
    actor,
    regionCode: rc,
    targetId: rc,
    details: { active: Boolean(active), reason: state.regionFreezes[rc].reason },
  });
  return state.regionFreezes[rc];
}

function computePortfolioSummary(state, reportingYear = 2026) {
  const yr = Number(reportingYear || 2026);
  const shipments = (state.shipments || []).filter((s) => Number(s.reportingYear) === yr);
  const plots = state.plots || [];
  const ddsList = (state.ddsStatements || []).filter((d) => Number(d.reportingYear) === yr);
  const openConcerns = (state.substantiatedConcerns || []).filter((c) => c.status === 'OPEN');

  let shipmentsPassing = 0;
  let totalMassGrams = 0n;
  const shipmentGates = shipments.map((s) => {
    totalMassGrams += BigInt(s.netMassGrams || '0');
    const g = evaluateCustomsGate(state, s.shipmentRef, yr);
    if (g.gateStatus === 'PASS') shipmentsPassing += 1;
    return g;
  });

  const geoValidPlots = plots.filter((p) => p.validation?.valid).length;
  const deforestationFreePlots = plots.filter((p) => p.cutoffEvaluation?.deforestationFree).length;
  const certifiedPlots = plots.filter((p) => p.status === 'CERTIFIED').length;
  const certifiedDdsCount = ddsList.filter((d) => d.status === 'CERTIFIED').length;
  const readinessPct = shipments.length > 0 ? Math.round((shipmentsPassing / shipments.length) * 100) : 100;

  return {
    reportingYear: yr,
    readinessPct,
    shipmentsTotal: shipments.length,
    shipmentsPassingGate: shipmentsPassing,
    shipmentsBlocked: shipments.length - shipmentsPassing,
    totalNetMassKg: formatGramsAsKg(totalMassGrams.toString()),
    plotsTotal: plots.length,
    geoValidPlots,
    deforestationFreePlots,
    certifiedPlots,
    ddsTotal: ddsList.length,
    ddsCertifiedCount: certifiedDdsCount,
    openConcernsCount: openConcerns.length,
    vaultDocsCount: (state.vault?.documents || []).filter((d) => !d.shredded).length,
    activeFreezes: Object.values(state.regionFreezes || {}).filter((f) => f.active).map((f) => f.regionCode),
    shipmentGates,
  };
}

function runPostureRadar(state, actor, input = {}) {
  if (!Array.isArray(state.radarSweeps)) state.radarSweeps = [];
  const force = Boolean(input.force);
  const yr = Number(input.reportingYear || 2026);
  const last = state.radarSweeps[state.radarSweeps.length - 1];
  if (!force && last && Date.now() - Date.parse(last.sweptAt) < RADAR_COOLDOWN_MS) {
    const err = new Error('24-hour EUDR Posture Radar cooldown active (pass force: true to override)');
    err.status = 429;
    err.code = 'RADAR_COOLDOWN_ACTIVE';
    throw err;
  }

  const summary = computePortfolioSummary(state, yr);
  const cert = signCertificate(state, 'EDPS1', {
    reportingYear: yr,
    readinessPct: summary.readinessPct,
    shipmentsTotal: summary.shipmentsTotal,
    shipmentsPassingGate: summary.shipmentsPassingGate,
    ddsCertifiedCount: summary.ddsCertifiedCount,
    openConcernsCount: summary.openConcernsCount,
    sweptBy: actorLabel(actor),
  });

  const sweep = {
    id: randomId('rad'),
    reportingYear: yr,
    sweptAt: cert.issuedAt,
    sweptBy: actorLabel(actor),
    summary,
    certificate: cert,
  };

  state.radarSweeps.push(sweep);
  appendAudit(state, {
    action: 'radar.sweep_completed',
    actor,
    targetId: sweep.id,
    details: { readinessPct: summary.readinessPct, shipmentsPassingGate: summary.shipmentsPassingGate, kid: cert.kid },
  });
  return sweep;
}

module.exports = {
  NON_WAIVABLE_CODES,
  formatGramsAsKg,
  isRegionFrozen,
  compileDdsStatement,
  certifyDdsStatement,
  evaluateCustomsGate,
  createWaiver,
  approveWaiver,
  revokeWaiver,
  setRegionFreeze,
  computePortfolioSummary,
  runPostureRadar,
};
