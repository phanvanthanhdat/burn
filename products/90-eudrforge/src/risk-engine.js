'use strict';

const {
  randomId,
  toBigIntInt,
  divRoundHalfUp,
  actorLabel,
  actorIdentity,
  signCertificate,
  appendAudit,
} = require('./security');
const {
  EUDR_COMMODITIES,
  validateCommodityAndHsCode,
  validatePlotGeoJson,
} = require('./geo-engine');

// EUDR Art. 2(13) statutory deforestation & forest degradation cut-off date
const EUDR_CUTOFF_DATE_ISO = '2020-12-31T23:59:59.000Z';
const EUDR_CUTOFF_MS = Date.parse(EUDR_CUTOFF_DATE_ISO);

// EUDR Art. 16 annual Competent Authority inspection quotas
const ART16_INSPECTION_QUOTA_PCT = {
  LOW: 1,
  STANDARD: 3,
  HIGH: 9,
};

function getCountryBenchmark(state, countryCode, subnationalCode = null) {
  const cc = String(countryCode || '').trim().toUpperCase();
  const sub = subnationalCode ? String(subnationalCode).trim().toUpperCase() : null;
  const list = state.countryBenchmarks || [];
  if (sub) {
    const exact = list.find((b) => b.countryCode === cc && b.subnationalCode === sub);
    if (exact) return exact;
  }
  const country = list.find((b) => b.countryCode === cc && !b.subnationalCode);
  if (country) return country;
  return {
    countryCode: cc || 'XX',
    subnationalCode: sub,
    tier: 'STANDARD',
    inspectionQuotaPct: ART16_INSPECTION_QUOTA_PCT.STANDARD,
    notes: 'Default EC Art. 29 STANDARD benchmark tier',
  };
}

function evaluatePlotCutoffAndLegality(plot, state) {
  const blockers = [];
  const warnings = [];
  const benchmark = getCountryBenchmark(state, plot.countryCode, plot.subnationalCode);

  const canopyLossBps = Number(plot.canopyLossPost2020Bps || 0);
  const harvestMs = plot.harvestDate ? Date.parse(plot.harvestDate) : Date.now();

  if (canopyLossBps > 0 && !plot.groundTruthCleared) {
    blockers.push({
      code: 'DEFORESTATION_DETECTED_POST_2020',
      article: 'EU 2023/1115 Art. 3(a) & Art. 2(13)',
      message: `Satellite telemetry detected ${(canopyLossBps / 100).toFixed(2)}% forest canopy loss after 2020-12-31 cut-off`,
    });
  }

  if (plot.commodity === 'WOOD' && plot.primaryForestConvertedToPlantation) {
    blockers.push({
      code: 'FOREST_DEGRADATION_WOOD_VIOLATION',
      article: 'EU 2023/1115 Art. 2(7) & Art. 3(a)',
      message: 'Primary/naturally regenerating forest converted to plantation forest after 2020-12-31 cut-off',
    });
  }

  if (Number.isFinite(harvestMs) && harvestMs < EUDR_CUTOFF_MS) {
    warnings.push({
      code: 'PRE_CUTOFF_HARVEST_ARCHIVE',
      message: 'Production/harvest date precedes Dec 31, 2020; legacy inventory proof required for exemption',
    });
  }

  const leg = plot.legality || {};
  if (!leg.landTenureVerified) {
    blockers.push({
      code: 'LAND_TENURE_UNVERIFIED',
      article: 'EU 2023/1115 Art. 2(40)(a)',
      message: 'Legal land-use rights / tenure deed not verified',
    });
  }
  if (!leg.fpicVerified && (benchmark.tier === 'HIGH' || plot.indigenousTerritoryOverlap)) {
    blockers.push({
      code: 'INDIGENOUS_FPIC_MISSING',
      article: 'EU 2023/1115 Art. 2(40)(d)',
      message: 'Free, Prior and Informed Consent (FPIC) documentation required for high-risk or indigenous zone',
    });
  }
  if (leg.environmentalCompliance === false) {
    blockers.push({
      code: 'ENVIRONMENTAL_LAW_BREACH',
      article: 'EU 2023/1115 Art. 2(40)(b)',
      message: 'Local environmental protection compliance check failed',
    });
  }

  return {
    benchmark,
    deforestationFree: !blockers.some(
      (b) => b.code === 'DEFORESTATION_DETECTED_POST_2020' || b.code === 'FOREST_DEGRADATION_WOOD_VIOLATION'
    ),
    legalityCompliant: !blockers.some(
      (b) =>
        b.code === 'LAND_TENURE_UNVERIFIED' ||
        b.code === 'INDIGENOUS_FPIC_MISSING' ||
        b.code === 'ENVIRONMENTAL_LAW_BREACH'
    ),
    blockers,
    warnings,
  };
}

function registerPlot(state, actor, input) {
  if (!Array.isArray(state.plots)) state.plots = [];
  const commodity = String(input.commodity || 'COFFEE').trim().toUpperCase();
  if (!EUDR_COMMODITIES[commodity]) {
    const err = new Error(`Unsupported EUDR commodity: ${commodity}`);
    err.status = 400;
    err.code = 'UNSUPPORTED_EUDR_COMMODITY';
    throw err;
  }

  const exporter = (state.exporters || []).find((e) => e.id === input.exporterId);
  if (!exporter) {
    const err = new Error('Referenced exporter/cooperative not found');
    err.status = 404;
    err.code = 'EXPORTER_NOT_FOUND';
    throw err;
  }

  const declaredAreaSqm =
    input.declaredAreaSqm !== undefined && input.declaredAreaSqm !== null
      ? toBigIntInt(input.declaredAreaSqm, 'declaredAreaSqm')
      : null;

  const validation = validatePlotGeoJson(input.geometry, {
    commodity,
    declaredAreaSqm,
    protectedZones: state.protectedZones || [],
    minDecimals: input.minDecimals !== undefined ? Number(input.minDecimals) : 6,
  });

  if (input.strictGeoJson && !validation.valid) {
    const err = new Error(`GeoJSON plot validation failed: ${validation.errors.map((e) => e.code).join(', ')}`);
    err.status = 400;
    err.code = validation.errors[0]?.code || 'INVALID_PLOT_GEOJSON';
    err.details = validation;
    throw err;
  }

  const areaSqmBig = BigInt(validation.geodesicAreaSqm || '0');
  const maxYieldPerHaKg = BigInt(EUDR_COMMODITIES[commodity].maxBiologicalYieldKgPerHa);
  // maxHarvestCapacityGrams = areaSqm * maxYieldPerHaKg * 1000 / 10000 = areaSqm * maxYieldPerHaKg / 10
  const maxHarvestCapacityGrams = areaSqmBig > 0n ? divRoundHalfUp(areaSqmBig * maxYieldPerHaKg, 10n) : 0n;

  const plot = {
    id: input.id || randomId('plt'),
    plotCode: String(input.plotCode || `PLT-${Date.now().toString(36).toUpperCase()}`).trim(),
    name: String(input.name || 'Unnamed Production Plot').trim(),
    exporterId: exporter.id,
    regionCode: String(input.regionCode || exporter.regionCode || 'SEA').toUpperCase(),
    countryCode: String(input.countryCode || exporter.countryCode || 'VN').toUpperCase(),
    subnationalCode: input.subnationalCode ? String(input.subnationalCode).toUpperCase() : null,
    commodity,
    geometry: input.geometry,
    declaredAreaSqm: declaredAreaSqm !== null ? declaredAreaSqm.toString() : validation.geodesicAreaSqm,
    validation,
    maxHarvestCapacityGrams: maxHarvestCapacityGrams.toString(),
    baselineCanopy2020Pct: Number(input.baselineCanopy2020Pct ?? 0),
    currentCanopyPct: Number(input.currentCanopyPct ?? 0),
    canopyLossPost2020Bps: Number(input.canopyLossPost2020Bps ?? 0),
    groundTruthCleared: Boolean(input.groundTruthCleared),
    primaryForestConvertedToPlantation: Boolean(input.primaryForestConvertedToPlantation),
    indigenousTerritoryOverlap: Boolean(input.indigenousTerritoryOverlap),
    harvestDate: input.harvestDate || '2026-06-15',
    legality: {
      landTenureVerified: input.legality?.landTenureVerified !== false,
      fpicVerified: Boolean(input.legality?.fpicVerified),
      environmentalCompliance: input.legality?.environmentalCompliance !== false,
      landTitleRef: String(input.legality?.landTitleRef || '').trim(),
    },
    status: 'PENDING_CERTIFICATION',
    deforestationFreeVerified: false,
    certificate: null,
    createdBy: actorLabel(actor),
    createdById: actorIdentity(actor),
    createdAt: new Date().toISOString(),
  };

  plot.cutoffEvaluation = evaluatePlotCutoffAndLegality(plot, state);
  state.plots.push(plot);

  appendAudit(state, {
    action: 'plot.registered',
    actor,
    regionCode: plot.regionCode,
    targetId: plot.id,
    details: {
      plotCode: plot.plotCode,
      commodity: plot.commodity,
      countryCode: plot.countryCode,
      geoValid: validation.valid,
      areaHectares: validation.areaHectaresDisplay,
      deforestationFree: plot.cutoffEvaluation.deforestationFree,
    },
  });

  return plot;
}

function certifyPlot(state, actor, plotId) {
  const plot = (state.plots || []).find((p) => p.id === plotId);
  if (!plot) {
    const err = new Error('Plot not found');
    err.status = 404;
    err.code = 'PLOT_NOT_FOUND';
    throw err;
  }
  if (plot.createdById && plot.createdById === actorIdentity(actor)) {
    const err = new Error('Dual-Control SoD violation: plot preparer cannot self-certify plot geolocation & cut-off');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const validation = validatePlotGeoJson(plot.geometry, {
    commodity: plot.commodity,
    declaredAreaSqm: plot.declaredAreaSqm,
    protectedZones: state.protectedZones || [],
  });
  plot.validation = validation;
  const cutoff = evaluatePlotCutoffAndLegality(plot, state);
  plot.cutoffEvaluation = cutoff;

  if (!validation.valid) {
    const err = new Error(`Cannot certify plot with invalid GeoJSON: ${validation.errors.map((e) => e.code).join(', ')}`);
    err.status = 409;
    err.code = validation.errors[0].code;
    err.details = validation;
    throw err;
  }
  if (!cutoff.deforestationFree || !cutoff.legalityCompliant) {
    const err = new Error(`Cannot certify plot with unresolved cut-off/legality blockers: ${cutoff.blockers.map((b) => b.code).join(', ')}`);
    err.status = 409;
    err.code = cutoff.blockers[0].code;
    err.details = cutoff;
    throw err;
  }

  const cert = signCertificate(state, 'EDPL1', {
    plotId: plot.id,
    plotCode: plot.plotCode,
    commodity: plot.commodity,
    countryCode: plot.countryCode,
    areaHectares: validation.areaHectaresDisplay,
    geodesicAreaSqm: validation.geodesicAreaSqm,
    deforestationFreePost2020: true,
    certifiedBy: actorLabel(actor),
  });

  plot.status = 'CERTIFIED';
  plot.deforestationFreeVerified = true;
  plot.certifiedBy = actorLabel(actor);
  plot.certifiedAt = cert.issuedAt;
  plot.certificate = cert;

  appendAudit(state, {
    action: 'plot.certified',
    actor,
    regionCode: plot.regionCode,
    targetId: plot.id,
    details: { plotCode: plot.plotCode, areaHectares: validation.areaHectaresDisplay, kid: cert.kid },
  });

  return plot;
}

function evaluateShipmentRisk(state, shipment) {
  const blockers = [];
  const warnings = [];
  const plotAllocations = Array.isArray(shipment.plotAllocations) ? shipment.plotAllocations : [];
  const netMassGrams = toBigIntInt(shipment.netMassGrams || '0', 'netMassGrams');

  const commCheck = validateCommodityAndHsCode(shipment.commodity, shipment.hsCode);
  if (!commCheck.valid) {
    blockers.push({ code: commCheck.code, message: commCheck.reason });
  } else if (commCheck.spec.requiresScientificName && !String(shipment.scientificName || '').trim()) {
    blockers.push({
      code: 'WOOD_SCIENTIFIC_NAME_REQUIRED',
      article: 'EU 2023/1115 Art. 9(1)(a)',
      message: 'Wood/timber shipments must declare exact botanical/scientific species name (e.g., Picea abies)',
    });
  }

  let allocatedTotalGrams = 0n;
  const linkedPlots = [];
  const riskTiers = new Set();
  const plotDetails = [];

  for (const alloc of plotAllocations) {
    const plot = (state.plots || []).find((p) => p.id === alloc.plotId);
    const allocGrams = toBigIntInt(alloc.allocatedMassGrams || '0', 'allocatedMassGrams');
    allocatedTotalGrams += allocGrams;

    if (!plot) {
      blockers.push({
        code: 'UNKNOWN_PLOT_ORIGIN',
        article: 'EU 2023/1115 Art. 9(1)(d)',
        message: `Referenced plot ${alloc.plotId} not found — zero unknown origin allowed`,
      });
      continue;
    }

    linkedPlots.push(plot);
    if (plot.commodity !== shipment.commodity) {
      blockers.push({
        code: 'PLOT_COMMODITY_MISMATCH',
        message: `Plot ${plot.plotCode} (${plot.commodity}) does not match shipment commodity ${shipment.commodity}`,
      });
    }

    const val = validatePlotGeoJson(plot.geometry, {
      commodity: plot.commodity,
      declaredAreaSqm: plot.declaredAreaSqm,
      protectedZones: state.protectedZones || [],
    });
    const cutoff = evaluatePlotCutoffAndLegality(plot, state);
    riskTiers.add(cutoff.benchmark.tier);

    if (!val.valid) {
      for (const e of val.errors) {
        blockers.push({ code: e.code, plotId: plot.id, plotCode: plot.plotCode, message: `${plot.plotCode}: ${e.message}` });
      }
    }
    if (!cutoff.deforestationFree || !cutoff.legalityCompliant) {
      for (const b of cutoff.blockers) {
        blockers.push({ code: b.code, plotId: plot.id, plotCode: plot.plotCode, message: `${plot.plotCode}: ${b.message}` });
      }
    }

    // Biological Yield-Fraud / Plot Laundering Check across committed shipments referencing this plot in same reporting year
    // Certified DDS shipments retain priority claim; later uncertified or individually-fraudulent drafts cannot retroactively poison a certified shipment.
    const maxCapGrams = BigInt(plot.maxHarvestCapacityGrams || '0');
    const certifiedShipmentIds = new Set(
      (state.ddsStatements || [])
        .filter((d) => Number(d.reportingYear) === Number(shipment.reportingYear) && d.status === 'CERTIFIED')
        .map((d) => d.shipmentId)
    );
    const isCurrentCertified = certifiedShipmentIds.has(shipment.id);
    const allShipments = state.shipments || [];
    const currentIndex = allShipments.findIndex((s) => s.id === shipment.id);
    const yearShipments = allShipments.filter((s, idx) => {
      if (Number(s.reportingYear) !== Number(shipment.reportingYear) || s.id === shipment.id) return false;
      if (certifiedShipmentIds.has(s.id)) return true;
      if (isCurrentCertified) return false;
      // For uncertified drafts, include earlier valid drafts (prevents split-shipment laundering while ignoring already-rejected fraud drafts)
      const isEarlier = currentIndex === -1 ? true : idx < currentIndex;
      if (!isEarlier) return false;
      const otherAlloc = (s.plotAllocations || [])
        .filter((a) => a.plotId === plot.id)
        .reduce((acc, a) => acc + BigInt(a.allocatedMassGrams || '0'), 0n);
      return maxCapGrams === 0n || otherAlloc <= maxCapGrams;
    });
    let otherAllocatedGrams = 0n;
    for (const s of yearShipments) {
      for (const a of s.plotAllocations || []) {
        if (a.plotId === plot.id) otherAllocatedGrams += BigInt(a.allocatedMassGrams || '0');
      }
    }
    const cumulativePlotGrams = otherAllocatedGrams + allocGrams;
    if (maxCapGrams > 0n && cumulativePlotGrams > maxCapGrams) {
      blockers.push({
        code: 'YIELD_FRAUD_EXCEEDS_PLOT_CAPACITY',
        article: 'EU 2023/1115 Art. 10(2)(j) — Mixing/Circumvention Guard',
        plotId: plot.id,
        plotCode: plot.plotCode,
        message: `Plot ${plot.plotCode} cumulative harvest (${cumulativePlotGrams}g) exceeds biological yield ceiling (${maxCapGrams}g for ${val.areaHectaresDisplay} ha)`,
      });
    }

    plotDetails.push({
      plotId: plot.id,
      plotCode: plot.plotCode,
      countryCode: plot.countryCode,
      benchmarkTier: cutoff.benchmark.tier,
      areaHectares: val.areaHectaresDisplay,
      allocatedMassGrams: allocGrams.toString(),
      geoValid: val.valid,
      deforestationFree: cutoff.deforestationFree,
      certified: plot.status === 'CERTIFIED',
    });
  }

  // Mass-balance traceability check: 100% of shipment mass must be traced to plots or upstream DDS references
  const hasUpstreamRefs = Array.isArray(shipment.upstreamDdsRefs) && shipment.upstreamDdsRefs.length > 0;
  if (!hasUpstreamRefs && plotAllocations.length === 0) {
    blockers.push({
      code: 'NO_GEOLOCATION_OR_UPSTREAM_DDS',
      article: 'EU 2023/1115 Art. 9(1)(d) & Art. 4(9)',
      message: 'Shipment has neither production plots nor upstream TRACES NT DDS references',
    });
  } else if (!hasUpstreamRefs && allocatedTotalGrams < netMassGrams) {
    blockers.push({
      code: 'MASS_BALANCE_DEFICIT',
      article: 'EU 2023/1115 Art. 10(2)(j)',
      message: `Traced plot volume (${allocatedTotalGrams}g) is below shipment net mass (${netMassGrams}g) — unknown-origin mixing prohibited`,
    });
  }

  // Open Art. 31 Substantiated Concerns affecting this shipment, its exporter, or its plots
  const plotIds = new Set(linkedPlots.map((p) => p.id));
  const openConcerns = (state.substantiatedConcerns || []).filter(
    (c) =>
      c.status === 'OPEN' &&
      (c.shipmentId === shipment.id ||
        c.exporterId === shipment.exporterId ||
        (c.plotId && plotIds.has(c.plotId)))
  );
  for (const c of openConcerns) {
    blockers.push({
      code: 'SUBSTANTIATED_CONCERN_OPEN',
      article: 'EU 2023/1115 Art. 31',
      concernId: c.id,
      message: `Unresolved Art. 31 substantiated concern (${c.source}): ${c.summary}`,
    });
  }

  // Art. 13 Simplified Due Diligence Eligibility
  const allLowRisk = riskTiers.size > 0 && riskTiers.size === 1 && riskTiers.has('LOW');
  const mixedTiers = riskTiers.size > 1;
  if (mixedTiers && riskTiers.has('LOW')) {
    warnings.push({
      code: 'ART13_MIXING_DISQUALIFIED',
      message: 'Art. 13 Simplified DD disallowed because LOW-risk plots are mixed with STANDARD/HIGH-risk plots',
    });
  }
  const simplifiedDdEligible = allLowRisk && openConcerns.length === 0 && blockers.length === 0;

  // Compute Art. 10 numeric risk score (0..100)
  let riskScore = 10;
  if (riskTiers.has('HIGH')) riskScore += 45;
  else if (riskTiers.has('STANDARD')) riskScore += 15;
  else if (riskTiers.has('LOW')) riskScore = 5;

  if (blockers.some((b) => b.code === 'DEFORESTATION_DETECTED_POST_2020' || b.code === 'FOREST_DEGRADATION_WOOD_VIOLATION')) {
    riskScore += 50;
  }
  if (blockers.some((b) => b.code === 'PROTECTED_FOREST_OVERLAP')) riskScore += 40;
  if (blockers.some((b) => b.code === 'YIELD_FRAUD_EXCEEDS_PLOT_CAPACITY' || b.code === 'MASS_BALANCE_DEFICIT')) {
    riskScore += 30;
  }
  if (openConcerns.length > 0) riskScore += 30;
  if (linkedPlots.some((p) => p.status !== 'CERTIFIED')) riskScore += 10;
  riskScore = Math.min(100, riskScore);

  // Check if an active certified RMAP (Risk Mitigation Action Plan) exists for HIGH-risk non-deforestation mitigation
  const openRmaps = (state.riskAssessments || []).filter(
    (r) => r.shipmentId === shipment.id && r.status !== 'CERTIFIED' && r.riskConclusion === 'NON_NEGLIGIBLE'
  );
  const certifiedRmap = (state.riskAssessments || []).find(
    (r) => r.shipmentId === shipment.id && r.status === 'CERTIFIED' && r.mitigationVerified
  );

  // HIGH-risk countries require Art. 11 verified RMAP unless already certified
  if (riskTiers.has('HIGH') && !certifiedRmap && blockers.length === 0) {
    blockers.push({
      code: 'HIGH_RISK_RMAP_REQUIRED',
      article: 'EU 2023/1115 Art. 11',
      message: 'Shipment includes Art. 29 HIGH-risk origin plots; Dual-Control Art. 11 Risk Mitigation Action Plan (RMAP) required',
    });
  }

  // If HIGH risk has certified RMAP and zero hard blockers, reduce effective risk score to NEGLIGIBLE
  const effectiveScore = certifiedRmap && blockers.length === 0 ? Math.min(riskScore, 20) : riskScore;
  const riskConclusion = blockers.length === 0 && effectiveScore <= 25 ? 'NEGLIGIBLE' : 'NON_NEGLIGIBLE';

  const highestTier = riskTiers.has('HIGH') ? 'HIGH' : riskTiers.has('STANDARD') ? 'STANDARD' : riskTiers.has('LOW') ? 'LOW' : 'STANDARD';

  return {
    shipmentId: shipment.id,
    shipmentRef: shipment.shipmentRef,
    commodity: shipment.commodity,
    reportingYear: shipment.reportingYear,
    netMassGrams: netMassGrams.toString(),
    allocatedTotalGrams: allocatedTotalGrams.toString(),
    highestBenchmarkTier: highestTier,
    inspectionQuotaPct: ART16_INSPECTION_QUOTA_PCT[highestTier],
    simplifiedDdEligible,
    riskScore: effectiveScore,
    riskConclusion,
    openConcernCount: openConcerns.length,
    openRmapCount: openRmaps.length,
    mitigationVerified: Boolean(certifiedRmap),
    plotCount: linkedPlots.length,
    plots: plotDetails,
    blockers,
    warnings,
  };
}

function createRiskAssessment(state, actor, input) {
  if (!Array.isArray(state.riskAssessments)) state.riskAssessments = [];
  const shipment = (state.shipments || []).find((s) => s.id === input.shipmentId);
  if (!shipment) {
    const err = new Error('Shipment not found');
    err.status = 404;
    err.code = 'SHIPMENT_NOT_FOUND';
    throw err;
  }

  const evaluation = evaluateShipmentRisk(state, shipment);
  const assessment = {
    id: input.id || randomId('rmap'),
    shipmentId: shipment.id,
    shipmentRef: shipment.shipmentRef,
    regionCode: shipment.regionCode,
    reportingYear: shipment.reportingYear,
    mitigationActions: Array.isArray(input.mitigationActions) ? input.mitigationActions.map(String) : [],
    independentAuditRef: String(input.independentAuditRef || '').trim(),
    satelliteProvider: String(input.satelliteProvider || 'Sentinel-2 / Planet NICFI 5m').trim(),
    notes: String(input.notes || '').trim(),
    initialRiskScore: evaluation.riskScore,
    riskConclusion: evaluation.riskConclusion,
    mitigationVerified: false,
    status: 'PENDING_CERTIFICATION',
    certificate: null,
    createdBy: actorLabel(actor),
    createdById: actorIdentity(actor),
    createdAt: new Date().toISOString(),
  };

  state.riskAssessments.push(assessment);
  appendAudit(state, {
    action: 'risk_assessment.created',
    actor,
    regionCode: shipment.regionCode,
    targetId: assessment.id,
    details: {
      shipmentRef: shipment.shipmentRef,
      riskScore: evaluation.riskScore,
      riskConclusion: evaluation.riskConclusion,
      actionsCount: assessment.mitigationActions.length,
    },
  });
  return assessment;
}

function certifyRiskAssessment(state, actor, assessmentId) {
  const assessment = (state.riskAssessments || []).find((r) => r.id === assessmentId);
  if (!assessment) {
    const err = new Error('Risk assessment / RMAP not found');
    err.status = 404;
    err.code = 'RISK_ASSESSMENT_NOT_FOUND';
    throw err;
  }
  if (assessment.createdById && assessment.createdById === actorIdentity(actor)) {
    const err = new Error('Dual-Control SoD violation: RMAP author cannot self-certify risk clearance');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const shipment = (state.shipments || []).find((s) => s.id === assessment.shipmentId);
  const evaluation = shipment ? evaluateShipmentRisk(state, shipment) : null;

  // Hard deforestation or GeoJSON errors cannot be waved away by RMAP certification alone
  const hardNonMitigable = (evaluation?.blockers || []).filter(
    (b) =>
      b.code === 'DEFORESTATION_DETECTED_POST_2020' ||
      b.code === 'FOREST_DEGRADATION_WOOD_VIOLATION' ||
      b.code === 'POLYGON_SELF_INTERSECTION' ||
      b.code === 'PROTECTED_FOREST_OVERLAP' ||
      b.code === 'YIELD_FRAUD_EXCEEDS_PLOT_CAPACITY'
  );
  if (hardNonMitigable.length > 0) {
    const err = new Error(
      `Cannot certify RMAP while hard statutory EUDR violations remain active: ${hardNonMitigable.map((b) => b.code).join(', ')}`
    );
    err.status = 409;
    err.code = hardNonMitigable[0].code;
    throw err;
  }

  if (assessment.mitigationActions.length === 0) {
    const err = new Error('At least one concrete Art. 11 risk mitigation action is required for RMAP certification');
    err.status = 400;
    err.code = 'MITIGATION_ACTIONS_REQUIRED';
    throw err;
  }

  const cert = signCertificate(state, 'EDRA1', {
    assessmentId: assessment.id,
    shipmentId: assessment.shipmentId,
    shipmentRef: assessment.shipmentRef,
    riskConclusion: 'NEGLIGIBLE',
    mitigationActionsCount: assessment.mitigationActions.length,
    certifiedBy: actorLabel(actor),
  });

  assessment.status = 'CERTIFIED';
  assessment.mitigationVerified = true;
  assessment.riskConclusion = 'NEGLIGIBLE';
  assessment.certifiedBy = actorLabel(actor);
  assessment.certifiedAt = cert.issuedAt;
  assessment.certificate = cert;

  appendAudit(state, {
    action: 'risk_assessment.certified',
    actor,
    regionCode: assessment.regionCode,
    targetId: assessment.id,
    details: { shipmentRef: assessment.shipmentRef, kid: cert.kid },
  });
  return assessment;
}

function fileSubstantiatedConcern(state, actor, input) {
  if (!Array.isArray(state.substantiatedConcerns)) state.substantiatedConcerns = [];
  const shipment = input.shipmentId ? (state.shipments || []).find((s) => s.id === input.shipmentId) : null;
  const plot = input.plotId ? (state.plots || []).find((p) => p.id === input.plotId) : null;
  const regionCode = String(input.regionCode || shipment?.regionCode || plot?.regionCode || 'LATAM').toUpperCase();

  const concern = {
    id: input.id || randomId('con'),
    shipmentId: shipment?.id || input.shipmentId || null,
    plotId: plot?.id || input.plotId || null,
    exporterId: input.exporterId || shipment?.exporterId || plot?.exporterId || null,
    regionCode,
    source: String(input.source || 'NGO / Competent Authority Notice').trim(),
    severity: String(input.severity || 'HIGH').toUpperCase(),
    summary: String(input.summary || 'Substantiated concern filed under EU 2023/1115 Art. 31').trim(),
    evidenceRef: String(input.evidenceRef || '').trim(),
    status: 'OPEN',
    filedBy: actorLabel(actor),
    filedById: actorIdentity(actor),
    filedAt: new Date().toISOString(),
    resolutionNotes: null,
    resolvedBy: null,
    resolvedAt: null,
  };

  state.substantiatedConcerns.push(concern);
  appendAudit(state, {
    action: 'concern.filed',
    actor,
    regionCode,
    targetId: concern.id,
    details: { source: concern.source, severity: concern.severity, shipmentId: concern.shipmentId, plotId: concern.plotId },
  });
  return concern;
}

function resolveSubstantiatedConcern(state, actor, concernId, input) {
  const concern = (state.substantiatedConcerns || []).find((c) => c.id === concernId);
  if (!concern) {
    const err = new Error('Substantiated concern not found');
    err.status = 404;
    err.code = 'CONCERN_NOT_FOUND';
    throw err;
  }
  if (concern.filedById && concern.filedById === actorIdentity(actor)) {
    const err = new Error('Dual-Control SoD violation: filer cannot self-close an Art. 31 substantiated concern');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }
  const notes = String(input?.resolutionNotes || '').trim();
  if (!notes) {
    const err = new Error('Investigation resolution notes are required to close an Art. 31 concern');
    err.status = 400;
    err.code = 'RESOLUTION_NOTES_REQUIRED';
    throw err;
  }
  concern.status = 'RESOLVED';
  concern.resolutionNotes = notes;
  concern.resolvedBy = actorLabel(actor);
  concern.resolvedAt = new Date().toISOString();

  appendAudit(state, {
    action: 'concern.resolved',
    actor,
    regionCode: concern.regionCode,
    targetId: concern.id,
    details: { resolutionNotes: notes },
  });
  return concern;
}

module.exports = {
  EUDR_CUTOFF_DATE_ISO,
  ART16_INSPECTION_QUOTA_PCT,
  getCountryBenchmark,
  evaluatePlotCutoffAndLegality,
  registerPlot,
  certifyPlot,
  evaluateShipmentRisk,
  createRiskAssessment,
  certifyRiskAssessment,
  fileSubstantiatedConcern,
  resolveSubstantiatedConcern,
};
