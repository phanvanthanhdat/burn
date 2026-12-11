'use strict';

const crypto = require('node:crypto');
const { appendAudit, signCertificate, actorLabel } = require('./security');
const { lookupHsSchedule } = require('./classifier-engine');

const DESTINATION_RULES = {
  US: {
    country: 'US',
    valuationBasis: 'FOB', // US CBP assesses duty on FOB transaction value
    deMinimisCents: 80000, // $800 Section 321
    deMinimisBlockedOnRemedies: true, // Section 301/232/AD-CVD disqualified from Section 321
    vatBps: 0,
    mpfBpsMicro: 3464, // 0.3464% = 3464 / 1,000,000
    mpfMinCents: 3271, // $32.71 CBP FY2025/2026 floor
    mpfMaxCents: 63462, // $634.62 CBP FY2025/2026 cap
    mpfFormalThresholdCents: 250000, // $2,500 formal entry
    hmfBpsTenth: 125, // 0.125% = 125 / 100,000 (OCEAN only)
    cbamEnabled: false,
  },
  DE: {
    country: 'DE',
    valuationBasis: 'CIF',
    deMinimisCents: 15000, // €150 duty de minimis (VAT still applies)
    deMinimisBlockedOnRemedies: true,
    vatBps: 1900, // 19% EUSt
    mpfBpsMicro: 0,
    mpfMinCents: 0,
    mpfMaxCents: 0,
    mpfFormalThresholdCents: 0,
    hmfBpsTenth: 0,
    cbamEnabled: true,
  },
  EU: {
    country: 'EU',
    valuationBasis: 'CIF',
    deMinimisCents: 15000,
    deMinimisBlockedOnRemedies: true,
    vatBps: 2000,
    mpfBpsMicro: 0,
    mpfMinCents: 0,
    mpfMaxCents: 0,
    mpfFormalThresholdCents: 0,
    hmfBpsTenth: 0,
    cbamEnabled: true,
  },
  GB: {
    country: 'GB',
    valuationBasis: 'CIF',
    deMinimisCents: 13500,
    deMinimisBlockedOnRemedies: true,
    vatBps: 2000,
    mpfBpsMicro: 0,
    mpfMinCents: 0,
    mpfMaxCents: 0,
    mpfFormalThresholdCents: 0,
    hmfBpsTenth: 0,
    cbamEnabled: false,
  },
  VN: {
    country: 'VN',
    valuationBasis: 'CIF',
    deMinimisCents: 4000,
    deMinimisBlockedOnRemedies: true,
    vatBps: 1000,
    mpfBpsMicro: 0,
    mpfMinCents: 0,
    mpfMaxCents: 0,
    mpfFormalThresholdCents: 0,
    hmfBpsTenth: 0,
    cbamEnabled: false,
  },
  SG: {
    country: 'SG',
    valuationBasis: 'CIF',
    deMinimisCents: 0,
    deMinimisBlockedOnRemedies: false,
    vatBps: 900,
    mpfBpsMicro: 0,
    mpfMinCents: 0,
    mpfMaxCents: 0,
    mpfFormalThresholdCents: 0,
    hmfBpsTenth: 0,
    cbamEnabled: false,
  },
  CA: {
    country: 'CA',
    valuationBasis: 'FOB',
    deMinimisCents: 1500,
    deMinimisBlockedOnRemedies: true,
    vatBps: 500,
    mpfBpsMicro: 0,
    mpfMinCents: 0,
    mpfMaxCents: 0,
    mpfFormalThresholdCents: 0,
    hmfBpsTenth: 0,
    cbamEnabled: false,
  },
};

function calcBpsCents(baseCents, bps) {
  return Math.round((Number(baseCents) * Number(bps)) / 10000);
}

function simulateLandedCost(state, input = {}) {
  const sku = input.skuId
    ? (state.skus || []).find((s) => s.id === input.skuId || s.skuCode === input.skuId)
    : null;
  const catalog = lookupHsSchedule(input.hsCode || (sku && sku.hsCode) || '');

  const originCountry = String(input.originCountry || (sku && sku.originCountry) || 'CN').trim().toUpperCase();
  const destCountry = String(input.destCountry || 'US').trim().toUpperCase();
  const destRule = DESTINATION_RULES[destCountry] || DESTINATION_RULES.EU;
  const transportMode = String(input.transportMode || 'OCEAN').trim().toUpperCase();
  const incoterm = String(input.incoterm || 'FOB').trim().toUpperCase();

  const quantity = Math.max(1, Math.round(Number(input.quantity || 1)));
  const unitValueCents = Math.round(Number(input.unitValueCents || (sku && sku.unitValueCents) || 10000));
  const goodsValueCents = input.goodsValueCents !== undefined
    ? Math.round(Number(input.goodsValueCents))
    : quantity * unitValueCents;
  const freightCents = Math.max(0, Math.round(Number(input.freightCents || 0)));
  const insuranceCents = Math.max(0, Math.round(Number(input.insuranceCents || 0)));
  const cifValueCents = goodsValueCents + freightCents + insuranceCents;

  // Statutory valuation basis: US/CA use FOB Transaction Value; EU/GB/VN/SG use CIF
  const customsValueCents = destRule.valuationBasis === 'FOB' ? goodsValueCents : cifValueCents;

  const mfnDutyBps =
    input.mfnDutyBps !== undefined
      ? Math.round(Number(input.mfnDutyBps))
      : sku
        ? sku.mfnDutyBps
        : catalog
          ? catalog.mfnDutyBps
          : 500;

  // Verify active certified TFCO1 Certificate of Origin if FTA preference is requested
  let activeOriginCert = null;
  if (input.originCertId) {
    activeOriginCert = (state.originCertificates || []).find(
      (c) =>
        c.id === input.originCertId &&
        c.status === 'CERTIFIED' &&
        c.exportCountry === originCountry &&
        c.importCountry === destCountry &&
        new Date(c.validUntil).getTime() >= Date.now()
    );
  } else if (input.applyFtaPreference && sku) {
    activeOriginCert = (state.originCertificates || []).find(
      (c) =>
        c.skuId === sku.id &&
        c.status === 'CERTIFIED' &&
        c.exportCountry === originCountry &&
        c.importCountry === destCountry &&
        new Date(c.validUntil).getTime() >= Date.now()
    );
  }

  const ftaApplied = Boolean(activeOriginCert);
  const ftaCode = activeOriginCert ? activeOriginCert.ftaCode : null;
  const effectiveBaseDutyBps = ftaApplied ? Number(activeOriginCert.evaluation.preferentialDutyBps || 0) : mfnDutyBps;

  // Trade Remedies Stacking: Section 301 (CN -> US), Section 232 (Steel/Aluminum -> US), AD/CVD
  const rawSec301Bps =
    input.usSection301Bps !== undefined
      ? Math.round(Number(input.usSection301Bps))
      : sku
        ? sku.usSection301Bps
        : catalog
          ? catalog.usSection301Bps
          : 0;
  const section301Bps = destCountry === 'US' && originCountry === 'CN' ? rawSec301Bps : 0;

  const rawSec232Bps =
    input.usSection232Bps !== undefined
      ? Math.round(Number(input.usSection232Bps))
      : sku
        ? sku.usSection232Bps
        : catalog
          ? catalog.usSection232Bps
          : 0;
  const section232Bps = destCountry === 'US' ? rawSec232Bps : 0;

  const adCvdBps =
    input.adCvdBps !== undefined
      ? Math.round(Number(input.adCvdBps))
      : sku
        ? sku.adCvdBps
        : 0;

  const hasRemedies = section301Bps > 0 || section232Bps > 0 || adCvdBps > 0;
  const deMinimisQualified =
    destRule.deMinimisCents > 0 &&
    customsValueCents <= destRule.deMinimisCents &&
    !(destRule.deMinimisBlockedOnRemedies && hasRemedies);

  const mfnBaselineDutyCents = calcBpsCents(customsValueCents, mfnDutyBps);
  const baseDutyCents = deMinimisQualified ? 0 : calcBpsCents(customsValueCents, effectiveBaseDutyBps);
  const section301DutyCents = deMinimisQualified ? 0 : calcBpsCents(customsValueCents, section301Bps);
  const section232DutyCents = deMinimisQualified ? 0 : calcBpsCents(customsValueCents, section232Bps);
  const adCvdDutyCents = deMinimisQualified ? 0 : calcBpsCents(customsValueCents, adCvdBps);
  const totalDutyCents = baseDutyCents + section301DutyCents + section232DutyCents + adCvdDutyCents;

  // US CBP MPF & HMF
  let mpfCents = 0;
  let mpfExemptReason = null;
  if (destCountry === 'US' && !deMinimisQualified) {
    if (ftaApplied && activeOriginCert.evaluation.mpfExempt) {
      mpfCents = 0;
      mpfExemptReason = `${ftaCode}_MPF_EXEMPT`;
    } else if (customsValueCents >= destRule.mpfFormalThresholdCents) {
      const rawMpf = Math.round((customsValueCents * destRule.mpfBpsMicro) / 1000000);
      mpfCents = Math.min(destRule.mpfMaxCents, Math.max(destRule.mpfMinCents, rawMpf));
    } else {
      mpfCents = 250; // Informal entry automated CBP fee $2.50
    }
  }

  let hmfCents = 0;
  if (destCountry === 'US' && transportMode === 'OCEAN' && !deMinimisQualified) {
    hmfCents = Math.round((customsValueCents * destRule.hmfBpsTenth) / 100000);
  }

  // EU CBAM Embedded Carbon Border Surcharge
  const cbamScope = Boolean(
    input.cbamScope !== undefined
      ? input.cbamScope
      : sku
        ? sku.cbamScope
        : catalog && catalog.cbamScope
  );
  const embeddedCo2eKgPerUnit = Number(
    input.embeddedCo2eKgPerUnit !== undefined
      ? input.embeddedCo2eKgPerUnit
      : sku
        ? sku.embeddedCo2eKgPerUnit
        : 0
  );
  const totalEmbeddedCo2eKg = Math.round(embeddedCo2eKgPerUnit * quantity * 1000) / 1000;
  const euEtsPriceCentsPerTonne = Math.round(Number(input.euEtsPriceCentsPerTonne || 8500)); // €85/tCO2e default
  const originCarbonCreditCentsPerTonne = Math.round(Number(input.originCarbonCreditCentsPerTonne || 0));
  const netCarbonPricePerTonne = Math.max(0, euEtsPriceCentsPerTonne - originCarbonCreditCentsPerTonne);

  let cbamCents = 0;
  if (destRule.cbamEnabled && cbamScope && totalEmbeddedCo2eKg > 0) {
    cbamCents = Math.round((totalEmbeddedCo2eKg * netCarbonPricePerTonne) / 1000);
  }

  // Import VAT/GST on (CIF + Total Duties + CBAM)
  const vatBps = input.vatBps !== undefined ? Math.round(Number(input.vatBps)) : destRule.vatBps;
  const vatTaxableBaseCents = cifValueCents + totalDutyCents + cbamCents;
  const importVatCents = vatBps > 0 ? calcBpsCents(vatTaxableBaseCents, vatBps) : 0;

  const brokerageFeeCents = Math.max(0, Math.round(Number(input.brokerageFeeCents || 0)));
  const totalCustomsAndTaxCents = totalDutyCents + mpfCents + hmfCents + cbamCents + importVatCents + brokerageFeeCents;
  const totalLandedCostCents = cifValueCents + totalCustomsAndTaxCents;
  const landedCostPerUnitCents = Math.round(totalLandedCostCents / quantity);
  const effectiveTariffBurdenBps =
    goodsValueCents > 0 ? Math.round(((totalDutyCents + mpfCents + hmfCents + cbamCents) * 10000) / goodsValueCents) : 0;

  // FTA savings vs MFN baseline (including USMCA MPF savings)
  const baselineMpfIfNoFta =
    destCountry === 'US' && !deMinimisQualified && customsValueCents >= destRule.mpfFormalThresholdCents
      ? Math.min(destRule.mpfMaxCents, Math.max(destRule.mpfMinCents, Math.round((customsValueCents * destRule.mpfBpsMicro) / 1000000)))
      : 0;
  const ftaDutySavingsCents = ftaApplied
    ? Math.max(0, mfnBaselineDutyCents - baseDutyCents) + (mpfExemptReason ? baselineMpfIfNoFta : 0)
    : 0;

  return {
    skuId: sku ? sku.id : null,
    skuCode: sku ? sku.skuCode : input.skuCode || null,
    hsCode: input.hsCode || (sku && sku.hsCode) || (catalog && catalog.hsCode) || null,
    originCountry,
    destCountry,
    incoterm,
    transportMode,
    valuationBasis: destRule.valuationBasis,
    quantity,
    unitValueCents,
    goodsValueCents,
    freightCents,
    insuranceCents,
    cifValueCents,
    customsValueCents,
    deMinimisThresholdCents: destRule.deMinimisCents,
    deMinimisQualified,
    deMinimisDisqualifiedReason:
      destRule.deMinimisCents > 0 && customsValueCents <= destRule.deMinimisCents && !deMinimisQualified
        ? 'TRADE_REMEDY_SECTION_301_232_ADCVD_DISQUALIFIED'
        : null,
    ftaApplied,
    ftaCode,
    originCertId: activeOriginCert ? activeOriginCert.id : null,
    ratesBps: {
      mfnDutyBps,
      effectiveBaseDutyBps,
      section301Bps,
      section232Bps,
      adCvdBps,
      vatBps,
    },
    breakdownCents: {
      baseDutyCents,
      section301DutyCents,
      section232DutyCents,
      adCvdDutyCents,
      totalDutyCents,
      mpfCents,
      mpfExemptReason,
      hmfCents,
      cbamCents,
      importVatCents,
      brokerageFeeCents,
      totalCustomsAndTaxCents,
      totalLandedCostCents,
      landedCostPerUnitCents,
      ftaDutySavingsCents,
    },
    cbamDetails: {
      cbamScope,
      cbamApplied: cbamCents > 0,
      totalEmbeddedCo2eKg,
      euEtsPriceCentsPerTonne,
      originCarbonCreditCentsPerTonne,
    },
    effectiveTariffBurdenBps,
  };
}

function compareSourcingCorridors(state, input = {}) {
  const corridors = Array.isArray(input.corridors) && input.corridors.length > 0 ? input.corridors : [];
  if (corridors.length < 2) {
    const err = new Error('At least 2 sourcing corridors are required for comparison');
    err.status = 400;
    err.code = 'MIN_TWO_CORRIDORS_REQUIRED';
    throw err;
  }
  const results = corridors.map((c) => ({
    label: String(c.label || `${c.originCountry}->${c.destCountry}`).trim(),
    simulation: simulateLandedCost(state, {
      ...input.base,
      ...c,
    }),
  }));
  results.sort((a, b) => a.simulation.breakdownCents.totalLandedCostCents - b.simulation.breakdownCents.totalLandedCostCents);
  const optimal = results[0];
  const worst = results[results.length - 1];
  const maxSavingsCents =
    worst.simulation.breakdownCents.totalLandedCostCents - optimal.simulation.breakdownCents.totalLandedCostCents;

  return {
    optimalCorridor: optimal.label,
    maxSavingsCents,
    savingsPerUnitCents: Math.round(maxSavingsCents / Math.max(1, optimal.simulation.quantity)),
    corridors: results,
  };
}

function createShipmentEntry(state, input, actor = 'system') {
  if (state.governance && state.governance.auditFreezeActive) {
    const err = new Error('Global CBP/Customs Audit Freeze is active; new shipment entry mutations are locked');
    err.status = 423;
    err.code = 'AUDIT_FREEZE_ACTIVE';
    throw err;
  }
  const importerId = String(input.importerId || '').trim();
  const importer = (state.importers || []).find((i) => i.id === importerId);
  if (!importer) {
    const err = new Error(`Importer entity not found: ${importerId}`);
    err.status = 404;
    err.code = 'IMPORTER_NOT_FOUND';
    throw err;
  }

  const simulation = simulateLandedCost(state, input);
  if (!Array.isArray(state.shipments)) state.shipments = [];

  const entry = {
    id: input.id || `shp_${crypto.randomBytes(5).toString('hex')}`,
    entryNumber: String(input.entryNumber || `CBP-${Date.now().toString().slice(-6)}`).trim(),
    importerId,
    skuId: simulation.skuId,
    skuCode: simulation.skuCode,
    hsCode: simulation.hsCode,
    originCountry: simulation.originCountry,
    destCountry: simulation.destCountry,
    portOfEntry: String(input.portOfEntry || (simulation.destCountry === 'US' ? 'USLAX' : 'DEHAM')).trim().toUpperCase(),
    brokerFirm: String(input.brokerFirm || 'Expeditors Customs Brokerage').trim(),
    simulation,
    status: 'PENDING_CERTIFICATION',
    preparedBy: actorLabel(actor),
    certifiedBy: null,
    certifiedAt: null,
    certificate: null,
    createdAt: new Date().toISOString(),
  };

  state.shipments.push(entry);
  appendAudit(state, {
    action: 'shipment.created',
    actor,
    importerId,
    targetId: entry.id,
    details: {
      entryNumber: entry.entryNumber,
      skuCode: entry.skuCode,
      corridor: `${entry.originCountry}->${entry.destCountry}`,
      totalLandedCostCents: simulation.breakdownCents.totalLandedCostCents,
      totalDutyCents: simulation.breakdownCents.totalDutyCents,
      cbamCents: simulation.breakdownCents.cbamCents,
    },
  });

  return entry;
}

function certifyShipmentEntry(state, shipmentId, input = {}, actor = 'system') {
  if (state.governance && state.governance.auditFreezeActive) {
    const err = new Error('Global CBP/Customs Audit Freeze is active; entry certification is locked');
    err.status = 423;
    err.code = 'AUDIT_FREEZE_ACTIVE';
    throw err;
  }
  const entry = (state.shipments || []).find((s) => s.id === shipmentId || s.entryNumber === shipmentId);
  if (!entry) {
    const err = new Error(`Shipment entry not found: ${shipmentId}`);
    err.status = 404;
    err.code = 'SHIPMENT_NOT_FOUND';
    throw err;
  }
  const certifier = actorLabel(actor);
  if (certifier.toLowerCase() === String(entry.preparedBy || '').toLowerCase()) {
    const err = new Error('Dual-control SoD violation: entry preparer cannot self-certify landed-cost valuation');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const cert = signCertificate(state, 'TFLC1', {
    shipmentId: entry.id,
    entryNumber: entry.entryNumber,
    importerId: entry.importerId,
    skuCode: entry.skuCode,
    hsCode: entry.hsCode,
    originCountry: entry.originCountry,
    destCountry: entry.destCountry,
    valuationBasis: entry.simulation.valuationBasis,
    customsValueCents: entry.simulation.customsValueCents,
    totalDutyCents: entry.simulation.breakdownCents.totalDutyCents,
    mpfCents: entry.simulation.breakdownCents.mpfCents,
    hmfCents: entry.simulation.breakdownCents.hmfCents,
    cbamCents: entry.simulation.breakdownCents.cbamCents,
    importVatCents: entry.simulation.breakdownCents.importVatCents,
    totalLandedCostCents: entry.simulation.breakdownCents.totalLandedCostCents,
    ftaCode: entry.simulation.ftaCode,
    originCertId: entry.simulation.originCertId,
    preparedBy: entry.preparedBy,
    certifiedBy: certifier,
  });

  entry.status = 'CERTIFIED';
  entry.certifiedBy = certifier;
  entry.certifiedAt = new Date().toISOString();
  entry.certificationNotes = String(input.notes || '').trim();
  entry.certificate = cert;

  appendAudit(state, {
    action: 'shipment.certified',
    actor,
    importerId: entry.importerId,
    targetId: entry.id,
    details: {
      entryNumber: entry.entryNumber,
      certKid: cert.kid,
      totalLandedCostCents: entry.simulation.breakdownCents.totalLandedCostCents,
      certifiedBy: certifier,
    },
  });

  return entry;
}

module.exports = {
  DESTINATION_RULES,
  simulateLandedCost,
  compareSourcingCorridors,
  createShipmentEntry,
  certifyShipmentEntry,
};
