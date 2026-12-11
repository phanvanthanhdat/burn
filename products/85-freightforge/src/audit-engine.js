'use strict';

const {
  randomId,
  toBigIntInt,
  divRoundHalfUp,
  actorLabel,
  actorIdentity,
  signCertificate,
  appendAudit,
  sha256Hex,
} = require('./security');
const {
  calculateDimAndNmfc,
  getNmfcMultiplierBps,
  evaluateOsraCompliance,
  calculateFtlDetention,
  diffDaysUtc,
  parseIsoDateUtc,
} = require('./tariff-engine');

const VALID_MODES = new Set(['PARCEL', 'LTL', 'FTL', 'OCEAN_DRAYAGE']);

function createRateCard(state, actor, input) {
  if (!Array.isArray(state.rateCards)) state.rateCards = [];
  const scac = String(input.scac || '').trim().toUpperCase();
  const carrierName = String(input.carrierName || '').trim();
  const mode = String(input.mode || 'LTL').trim().toUpperCase();
  const regionCode = String(input.regionCode || 'US_WEST').trim().toUpperCase();

  if (!scac || !carrierName) {
    const err = new Error('scac and carrierName are required');
    err.status = 400;
    err.code = 'INVALID_RATE_CARD';
    throw err;
  }
  if (!VALID_MODES.has(mode)) {
    const err = new Error(`Unsupported freight mode: ${mode}`);
    err.status = 400;
    err.code = 'INVALID_FREIGHT_MODE';
    throw err;
  }

  const rateCard = {
    id: input.id || randomId('rc'),
    scac,
    carrierName,
    mode,
    regionCode,
    contractCode: String(input.contractCode || `CTR-${scac}-${mode}`).trim(),
    dimDivisor: Number(toBigIntInt(input.dimDivisor ?? (mode === 'PARCEL' ? 166 : 194), 'dimDivisor')),
    ratePerLbCents: Number(toBigIntInt(input.ratePerLbCents ?? (mode === 'PARCEL' ? 145 : 42), 'ratePerLbCents')),
    contractFscBps: Number(toBigIntInt(input.contractFscBps ?? 2400, 'contractFscBps')),
    freeTimeMinutes: Number(toBigIntInt(input.freeTimeMinutes ?? 120, 'freeTimeMinutes')),
    detentionRatePerHourCents: Number(toBigIntInt(input.detentionRatePerHourCents ?? 7500, 'detentionRatePerHourCents')),
    oceanFreeDays: Number(toBigIntInt(input.oceanFreeDays ?? 4, 'oceanFreeDays')),
    oceanDemurrageDailyCents: Number(toBigIntInt(input.oceanDemurrageDailyCents ?? 22500, 'oceanDemurrageDailyCents')),
    accessorialCapsCents: {
      LIFTGATE: Number(toBigIntInt(input.accessorialCapsCents?.LIFTGATE ?? 8500, 'LIFTGATE')),
      RESIDENTIAL: Number(toBigIntInt(input.accessorialCapsCents?.RESIDENTIAL ?? 6500, 'RESIDENTIAL')),
      INSIDE_DELIVERY: Number(toBigIntInt(input.accessorialCapsCents?.INSIDE_DELIVERY ?? 12000, 'INSIDE_DELIVERY')),
      LIMITED_ACCESS: Number(toBigIntInt(input.accessorialCapsCents?.LIMITED_ACCESS ?? 9500, 'LIMITED_ACCESS')),
      ADDR_CORR: Number(toBigIntInt(input.accessorialCapsCents?.ADDR_CORR ?? 1800, 'ADDR_CORR')),
    },
    autoApproveToleranceCents: Number(toBigIntInt(input.autoApproveToleranceCents ?? 500, 'autoApproveToleranceCents')),
    dualControlThresholdCents: Number(toBigIntInt(input.dualControlThresholdCents ?? 250000, 'dualControlThresholdCents')),
    gsrEligible: input.gsrEligible !== false && mode === 'PARCEL',
    effectiveFrom: input.effectiveFrom || '2026-01-01',
    effectiveTo: input.effectiveTo || '2026-12-31',
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };

  state.rateCards.push(rateCard);
  appendAudit(state, {
    action: 'ratecard.created',
    actor,
    regionCode,
    targetId: rateCard.id,
    details: { scac, carrierName, mode, contractCode: rateCard.contractCode, dimDivisor: rateCard.dimDivisor },
  });
  return rateCard;
}

function registerShipment(state, actor, input) {
  if (!Array.isArray(state.shipments)) state.shipments = [];
  const rateCard = (state.rateCards || []).find((r) => r.id === input.rateCardId);
  if (!rateCard) {
    const err = new Error('Referenced carrier rate card not found');
    err.status = 404;
    err.code = 'RATE_CARD_NOT_FOUND';
    throw err;
  }

  const bolNumber = String(input.bolNumber || '').trim().toUpperCase();
  const proNumber = String(input.proNumber || '').trim().toUpperCase();
  const trackingNumber = String(input.trackingNumber || '').trim().toUpperCase();
  if (!bolNumber && !proNumber && !trackingNumber) {
    const err = new Error('At least one of bolNumber, proNumber, or trackingNumber is required');
    err.status = 400;
    err.code = 'MISSING_SHIPMENT_IDENTIFIER';
    throw err;
  }

  const dims = input.dimensionsIn || { length: 24, width: 18, height: 16 };
  const weightLbs = Number(toBigIntInt(input.actualWeightLbs ?? 25, 'actualWeightLbs'));
  const dimCalc = calculateDimAndNmfc({
    lengthIn: dims.length,
    widthIn: dims.width,
    heightIn: dims.height,
    actualWeightLbs: weightLbs,
    contractDimDivisor: rateCard.dimDivisor,
    billedDimDivisor: rateCard.dimDivisor,
  });

  const contractedLinehaulCents = Number(toBigIntInt(input.contractedLinehaulCents ?? 0, 'contractedLinehaulCents'));
  const declaredValueCents = Number(toBigIntInt(input.declaredValueCents ?? 500000, 'declaredValueCents'));
  const releasedValuePerLbCents = Number(toBigIntInt(input.releasedValuePerLbCents ?? 0, 'releasedValuePerLbCents'));

  const shipment = {
    id: input.id || randomId('shp'),
    rateCardId: rateCard.id,
    carrierId: rateCard.id,
    scac: rateCard.scac,
    carrierName: rateCard.carrierName,
    mode: rateCard.mode,
    regionCode: String(input.regionCode || rateCard.regionCode).trim().toUpperCase(),
    bolNumber: bolNumber || null,
    proNumber: proNumber || null,
    trackingNumber: trackingNumber || null,
    containerNumber: input.containerNumber ? String(input.containerNumber).trim().toUpperCase() : null,
    origin: String(input.origin || 'Los Angeles, CA').trim(),
    destination: String(input.destination || 'Dallas, TX').trim(),
    costCenter: String(input.costCenter || 'CC-SUPPLY-01').trim().toUpperCase(),
    serviceLevel: String(input.serviceLevel || (rateCard.mode === 'PARCEL' ? 'NEXT_DAY_AIR' : 'STANDARD')).trim().toUpperCase(),
    serviceGuaranteed: Boolean(input.serviceGuaranteed ?? rateCard.gsrEligible),
    actualWeightLbs: weightLbs,
    dimensionsIn: {
      length: Number(dims.length),
      width: Number(dims.width),
      height: Number(dims.height),
    },
    contractDimWeightLbs: dimCalc.contractDimWeightLbs,
    contractBillableWeightLbs: dimCalc.contractBillableWeightLbs,
    trueDensityPcf: dimCalc.densityPcf,
    trueNmfcClass: Number(input.declaredNmfcClass || dimCalc.nmfcClass),
    contractedLinehaulCents,
    declaredValueCents,
    releasedValuePerLbCents,
    approvedAccessorials: Array.isArray(input.approvedAccessorials)
      ? input.approvedAccessorials.map((a) => String(a).trim().toUpperCase())
      : [],
    expectedDeliveryDate: input.expectedDeliveryDate || null,
    actualDeliveryDate: input.actualDeliveryDate || null,
    podSigned: input.podSigned !== false,
    gateInAt: input.gateInAt || null,
    gateOutAt: input.gateOutAt || null,
    carrierLateArrival: Boolean(input.carrierLateArrival),
    lastFreeDayDate: input.lastFreeDayDate || null,
    containerReturnedDate: input.containerReturnedDate || null,
    carrierOrPortFaultDays: Number(toBigIntInt(input.carrierOrPortFaultDays ?? 0, 'carrierOrPortFaultDays')),
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };

  state.shipments.push(shipment);
  appendAudit(state, {
    action: 'shipment.registered',
    actor,
    regionCode: shipment.regionCode,
    targetId: shipment.id,
    details: {
      scac: shipment.scac,
      mode: shipment.mode,
      bolNumber: shipment.bolNumber,
      proNumber: shipment.proNumber,
      trueNmfcClass: shipment.trueNmfcClass,
    },
  });
  return shipment;
}

function buildDuplicateFingerprint(carrierId, invoiceType, proNumber, bolNumber, trackingNumber) {
  const key = proNumber || trackingNumber || bolNumber;
  if (!key) return null;
  return sha256Hex(`${String(carrierId).toLowerCase()}|${String(invoiceType).toUpperCase()}|${String(key).trim().toUpperCase()}`);
}

function auditFreightInvoice(state, actor, input) {
  if (!Array.isArray(state.invoices)) state.invoices = [];
  if (!Array.isArray(state.journalEntries)) state.journalEntries = [];

  const shipment = (state.shipments || []).find((s) => s.id === input.shipmentId);
  if (!shipment) {
    const err = new Error('Referenced shipment not found');
    err.status = 404;
    err.code = 'SHIPMENT_NOT_FOUND';
    throw err;
  }
  const rateCard = (state.rateCards || []).find((r) => r.id === shipment.rateCardId);
  if (!rateCard) {
    const err = new Error('Referenced carrier rate card not found');
    err.status = 404;
    err.code = 'RATE_CARD_NOT_FOUND';
    throw err;
  }

  const invoiceNumber = String(input.invoiceNumber || '').trim().toUpperCase();
  if (!invoiceNumber) {
    const err = new Error('invoiceNumber is required');
    err.status = 400;
    err.code = 'MISSING_INVOICE_NUMBER';
    throw err;
  }
  const invoiceType = String(input.invoiceType || 'ORIGINAL').trim().toUpperCase();
  const proNumber = String(input.proNumber || shipment.proNumber || '').trim().toUpperCase() || null;
  const bolNumber = String(input.bolNumber || shipment.bolNumber || '').trim().toUpperCase() || null;
  const trackingNumber = String(input.trackingNumber || shipment.trackingNumber || '').trim().toUpperCase() || null;
  const invoiceIssuedDate = input.invoiceIssuedDate
    ? parseIsoDateUtc(input.invoiceIssuedDate, 'invoiceIssuedDate').iso
    : new Date().toISOString().slice(0, 10);

  // Duplicate PRO/BOL/Tracking Guard
  const dupFingerprint = buildDuplicateFingerprint(rateCard.id, invoiceType, proNumber, bolNumber, trackingNumber);
  const existingDup = state.invoices.find(
    (inv) =>
      inv.carrierId === rateCard.id &&
      (inv.invoiceNumber === invoiceNumber || (dupFingerprint && inv.dupFingerprint === dupFingerprint))
  );
  if (existingDup) {
    const err = new Error(
      `Duplicate freight invoice detected for carrier ${rateCard.scac} (matches ${existingDup.invoiceNumber} / PRO ${existingDup.proNumber || existingDup.trackingNumber || existingDup.bolNumber})`
    );
    err.status = 409;
    err.code = 'DUPLICATE_FREIGHT_INVOICE';
    err.details = { existingInvoiceId: existingDup.id, existingInvoiceNumber: existingDup.invoiceNumber };
    throw err;
  }

  const billedLinehaulCents = toBigIntInt(input.billedLinehaulCents ?? 0, 'billedLinehaulCents');
  const billedFscCents = toBigIntInt(input.billedFscCents ?? 0, 'billedFscCents');
  const billedDetentionDemurrageCents = toBigIntInt(input.billedDetentionDemurrageCents ?? 0, 'billedDetentionDemurrageCents');
  const billedAccessorials = Array.isArray(input.billedAccessorials) ? input.billedAccessorials : [];

  let totalBilledAccessorialsCents = 0n;
  let totalExpectedAccessorialsCents = 0n;
  const accessorialAuditLines = [];
  const findings = [];

  for (const acc of billedAccessorials) {
    const code = String(acc.code || 'OTHER').trim().toUpperCase();
    const billedAmt = toBigIntInt(acc.billedCents ?? 0, `accessorial.${code}`);
    totalBilledAccessorialsCents += billedAmt;

    const preApproved = shipment.approvedAccessorials.includes(code);
    const cap = rateCard.accessorialCapsCents?.[code];
    let allowedAmt = 0n;
    let status = 'APPROVED';
    if (!preApproved) {
      allowedAmt = 0n;
      status = 'DISPUTED_UNAPPROVED';
      findings.push({
        code: 'UNAPPROVED_ACCESSORIAL',
        line: code,
        varianceCents: Number(billedAmt),
        message: `Accessorial ${code} ($${(Number(billedAmt) / 100).toFixed(2)}) was not pre-authorized on BOL.`,
      });
    } else if (cap !== undefined && billedAmt > BigInt(cap)) {
      allowedAmt = BigInt(cap);
      status = 'DISPUTED_OVER_CAP';
      findings.push({
        code: 'ACCESSORIAL_OVER_CONTRACT_CAP',
        line: code,
        varianceCents: Number(billedAmt - allowedAmt),
        message: `Accessorial ${code} exceeded contracted cap of $${(cap / 100).toFixed(2)}.`,
      });
    } else {
      allowedAmt = billedAmt;
    }
    totalExpectedAccessorialsCents += allowedAmt;
    accessorialAuditLines.push({
      code,
      billedCents: Number(billedAmt),
      allowedCents: Number(allowedAmt),
      varianceCents: Number(billedAmt - allowedAmt),
      status,
    });
  }

  let expectedLinehaulCents = BigInt(shipment.contractedLinehaulCents);
  let dimWeightVarianceCents = 0n;
  let nmfcReclassVarianceCents = 0n;
  let linehaulRateVarianceCents = 0n;
  let gsrLateRefundCents = 0n;
  let dimAudit = null;
  let osraAudit = null;
  let detentionAudit = null;
  let blockedOsraInvalid = false;

  if (shipment.mode === 'PARCEL') {
    const billedDimDivisor = Number(input.billedDimDivisor ?? rateCard.dimDivisor);
    dimAudit = calculateDimAndNmfc({
      lengthIn: shipment.dimensionsIn.length,
      widthIn: shipment.dimensionsIn.width,
      heightIn: shipment.dimensionsIn.height,
      actualWeightLbs: shipment.actualWeightLbs,
      contractDimDivisor: rateCard.dimDivisor,
      billedDimDivisor,
    });
    if (expectedLinehaulCents === 0n) {
      expectedLinehaulCents = BigInt(dimAudit.contractBillableWeightLbs) * BigInt(rateCard.ratePerLbCents);
    }
    if (dimAudit.excessDimWeightLbs > 0) {
      const calcDimOver = BigInt(dimAudit.excessDimWeightLbs) * BigInt(rateCard.ratePerLbCents);
      const rawLinehaulOver = billedLinehaulCents > expectedLinehaulCents ? billedLinehaulCents - expectedLinehaulCents : 0n;
      dimWeightVarianceCents = rawLinehaulOver > 0n ? (calcDimOver < rawLinehaulOver ? calcDimOver : rawLinehaulOver) : 0n;
      if (dimWeightVarianceCents > 0n) {
        findings.push({
          code: 'DIM_DIVISOR_OVERCHARGE',
          varianceCents: Number(dimWeightVarianceCents),
          message: `Carrier billed DIM divisor ${billedDimDivisor} (${dimAudit.carrierBilledWeightLbs} lbs) instead of contracted ${rateCard.dimDivisor} (${dimAudit.contractBillableWeightLbs} lbs).`,
        });
      }
    }
    const remainingLhVar =
      billedLinehaulCents > expectedLinehaulCents + dimWeightVarianceCents
        ? billedLinehaulCents - expectedLinehaulCents - dimWeightVarianceCents
        : 0n;
    linehaulRateVarianceCents = remainingLhVar;
    if (linehaulRateVarianceCents > 0n) {
      findings.push({
        code: 'LINEHAUL_RATE_OVERCHARGE',
        varianceCents: Number(linehaulRateVarianceCents),
        message: `Billed base transportation exceeds contracted tariff rate.`,
      });
    }

    // Parcel GSR (Guaranteed Service Refund) check
    if (shipment.serviceGuaranteed && shipment.expectedDeliveryDate && shipment.actualDeliveryDate) {
      const lateDays = diffDaysUtc(shipment.expectedDeliveryDate, shipment.actualDeliveryDate);
      if (lateDays > 0) {
        gsrLateRefundCents = expectedLinehaulCents;
        findings.push({
          code: 'PARCEL_GSR_LATE_DELIVERY',
          varianceCents: Number(gsrLateRefundCents),
          message: `Guaranteed ${shipment.serviceLevel} delivered ${lateDays} day(s) late — 100% GSR refund eligible.`,
        });
      }
    }
  } else if (shipment.mode === 'LTL') {
    const billedNmfcClass = Number(input.billedNmfcClass ?? shipment.trueNmfcClass);
    const hasWiCertificate = Boolean(input.hasWiCertificate);
    if (expectedLinehaulCents === 0n) {
      const mult = BigInt(getNmfcMultiplierBps(shipment.trueNmfcClass));
      expectedLinehaulCents = divRoundHalfUp(BigInt(shipment.actualWeightLbs) * BigInt(rateCard.ratePerLbCents) * mult, 10000n);
    }
    if (billedNmfcClass > shipment.trueNmfcClass && !hasWiCertificate && billedLinehaulCents > expectedLinehaulCents) {
      nmfcReclassVarianceCents = billedLinehaulCents - expectedLinehaulCents;
      findings.push({
        code: 'UNAUTHORIZED_NMFC_RECLASSIFICATION',
        varianceCents: Number(nmfcReclassVarianceCents),
        message: `Carrier reclassified shipment from true density Class ${shipment.trueNmfcClass} to Class ${billedNmfcClass} without valid W&I certificate.`,
      });
    } else if (billedLinehaulCents > expectedLinehaulCents) {
      linehaulRateVarianceCents = billedLinehaulCents - expectedLinehaulCents;
      findings.push({
        code: 'LTL_LINEHAUL_OVERCHARGE',
        varianceCents: Number(linehaulRateVarianceCents),
        message: 'LTL linehaul charge exceeds contracted rate tariff.',
      });
    }
  } else {
    // FTL or OCEAN_DRAYAGE
    if (billedLinehaulCents > expectedLinehaulCents) {
      linehaulRateVarianceCents = billedLinehaulCents - expectedLinehaulCents;
      findings.push({
        code: 'LINEHAUL_RATE_OVERCHARGE',
        varianceCents: Number(linehaulRateVarianceCents),
        message: `${shipment.mode} base linehaul exceeds contracted quote.`,
      });
    }
  }

  // Fuel Surcharge (FSC) check against contracted DOE bracket bps
  const expectedFscCents = divRoundHalfUp(expectedLinehaulCents * BigInt(rateCard.contractFscBps), 10000n);
  const fscVarianceCents = billedFscCents > expectedFscCents ? billedFscCents - expectedFscCents : 0n;
  if (fscVarianceCents > 0n) {
    findings.push({
      code: 'FUEL_SURCHARGE_OVERCHARGE',
      varianceCents: Number(fscVarianceCents),
      message: `Invoiced FSC ($${(Number(billedFscCents) / 100).toFixed(2)}) exceeds contracted ${rateCard.contractFscBps} bps ($${(Number(expectedFscCents) / 100).toFixed(2)}).`,
    });
  }

  // Detention & Demurrage audit (FTL or Ocean OSRA 2022)
  let expectedDetentionDemurrageCents = 0n;
  if (shipment.mode === 'FTL' && (billedDetentionDemurrageCents > 0n || (shipment.gateInAt && shipment.gateOutAt))) {
    if (shipment.gateInAt && shipment.gateOutAt) {
      detentionAudit = calculateFtlDetention({
        gateInAt: shipment.gateInAt,
        gateOutAt: shipment.gateOutAt,
        freeTimeMinutes: rateCard.freeTimeMinutes,
        detentionRatePerHourCents: rateCard.detentionRatePerHourCents,
        carrierLateArrival: shipment.carrierLateArrival,
      });
      expectedDetentionDemurrageCents = BigInt(detentionAudit.expectedDetentionCents);
    }
  } else if (shipment.mode === 'OCEAN_DRAYAGE' && (billedDetentionDemurrageCents > 0n || shipment.lastFreeDayDate)) {
    if (shipment.lastFreeDayDate && shipment.containerReturnedDate) {
      osraAudit = evaluateOsraCompliance({
        lastFreeDayDate: shipment.lastFreeDayDate,
        containerReturnedDate: shipment.containerReturnedDate,
        invoiceIssuedDate,
        hasContainerNumber: Boolean(shipment.containerNumber),
        hasPortTerminal: input.hasPortTerminal !== false,
        hasDailyRateBreakdown: input.hasDailyRateBreakdown !== false,
        carrierOrPortFaultDays: shipment.carrierOrPortFaultDays,
        contractFreeDays: rateCard.oceanFreeDays,
        dailyRateCents: rateCard.oceanDemurrageDailyCents,
      });
      expectedDetentionDemurrageCents = BigInt(osraAudit.expectedDemurrageCents);
      if (!osraAudit.osraCompliant) {
        blockedOsraInvalid = true;
        findings.push({
          code: osraAudit.violated30DayRule ? 'OSRA_30_DAY_STATUTORY_VIOLATION' : 'OSRA_MISSING_STATUTORY_ELEMENTS',
          varianceCents: Number(billedDetentionDemurrageCents),
          message: osraAudit.violated30DayRule
            ? `Ocean D&D invoice issued ${osraAudit.daysAfterReturnToBill} days after return (>30-day FMC 46 CFR §541.7 limit) — 100% uncollectible.`
            : `Ocean D&D invoice missing mandatory OSRA 2022 elements: ${osraAudit.missingElements.join(', ')}.`,
        });
      }
    }
  } else {
    expectedDetentionDemurrageCents = 0n;
  }

  const detentionDemurrageVarianceCents =
    billedDetentionDemurrageCents > expectedDetentionDemurrageCents
      ? billedDetentionDemurrageCents - expectedDetentionDemurrageCents
      : 0n;

  if (detentionDemurrageVarianceCents > 0n && !blockedOsraInvalid) {
    findings.push({
      code: 'DETENTION_DEMURRAGE_OVERCHARGE',
      varianceCents: Number(detentionDemurrageVarianceCents),
      message: `Invoiced D&D ($${(Number(billedDetentionDemurrageCents) / 100).toFixed(2)}) exceeds contracted/verified allowance ($${(Number(expectedDetentionDemurrageCents) / 100).toFixed(2)}).`,
    });
  }

  const billedTotalCents =
    billedLinehaulCents + billedFscCents + totalBilledAccessorialsCents + billedDetentionDemurrageCents;

  // For Parcel GSR, net payable reflects contracted charges minus 100% transport refund if claimed via short-pay
  const rawExpectedTotalCents =
    expectedLinehaulCents + expectedFscCents + totalExpectedAccessorialsCents + expectedDetentionDemurrageCents;
  const auditedPayableCents =
    rawExpectedTotalCents > gsrLateRefundCents ? rawExpectedTotalCents - gsrLateRefundCents : 0n;
  const overchargeCents = billedTotalCents > auditedPayableCents ? billedTotalCents - auditedPayableCents : 0n;
  const accessorialVarianceCents =
    totalBilledAccessorialsCents > totalExpectedAccessorialsCents
      ? totalBilledAccessorialsCents - totalExpectedAccessorialsCents
      : 0n;

  const tolerance = BigInt(rateCard.autoApproveToleranceCents);
  const dualThreshold = BigInt(rateCard.dualControlThresholdCents);

  let status = 'APPROVED_CLEAN';
  let shortPayApplied = false;
  if (blockedOsraInvalid) {
    status = 'BLOCKED_OSRA_INVALID';
  } else if (overchargeCents > tolerance) {
    status = 'DISPUTED_SHORT_PAY';
    shortPayApplied = true;
  } else if (auditedPayableCents >= dualThreshold) {
    status = 'PENDING_DUAL_APPROVAL';
  }

  if (!shipment.podSigned) {
    findings.push({
      code: 'MISSING_SIGNED_POD',
      varianceCents: 0,
      message: 'Signed POD missing; AP release blocked until POD uploaded or governance waiver approved.',
    });
  }

  const invoice = {
    id: input.id || randomId('finv'),
    invoiceNumber,
    invoiceType,
    invoiceIssuedDate,
    shipmentId: shipment.id,
    carrierId: rateCard.id,
    scac: rateCard.scac,
    carrierName: rateCard.carrierName,
    mode: shipment.mode,
    regionCode: shipment.regionCode,
    costCenter: shipment.costCenter,
    proNumber,
    bolNumber,
    trackingNumber,
    dupFingerprint,
    podSigned: shipment.podSigned,
    billedLinehaulCents: Number(billedLinehaulCents),
    expectedLinehaulCents: Number(expectedLinehaulCents),
    billedFscCents: Number(billedFscCents),
    expectedFscCents: Number(expectedFscCents),
    billedAccessorialsCents: Number(totalBilledAccessorialsCents),
    expectedAccessorialsCents: Number(totalExpectedAccessorialsCents),
    billedDetentionDemurrageCents: Number(billedDetentionDemurrageCents),
    expectedDetentionDemurrageCents: Number(expectedDetentionDemurrageCents),
    billedTotalCents: Number(billedTotalCents),
    auditedPayableCents: Number(auditedPayableCents),
    overchargeCents: Number(overchargeCents),
    varianceBreakdown: {
      dimWeightVarianceCents: Number(dimWeightVarianceCents),
      nmfcReclassVarianceCents: Number(nmfcReclassVarianceCents),
      linehaulRateVarianceCents: Number(linehaulRateVarianceCents),
      fscVarianceCents: Number(fscVarianceCents),
      accessorialVarianceCents: Number(accessorialVarianceCents),
      detentionDemurrageVarianceCents: Number(detentionDemurrageVarianceCents),
      gsrLateRefundCents: Number(gsrLateRefundCents),
    },
    accessorialAuditLines,
    dimAudit,
    osraAudit,
    detentionAudit,
    findings,
    shortPayApplied,
    requiresDualControl: auditedPayableCents >= dualThreshold || overchargeCents >= 50000n,
    status,
    auditedBy: actorLabel(actor),
    auditedById: actorIdentity(actor),
    auditedAt: new Date().toISOString(),
    certified: false,
    certifiedBy: null,
    certifiedAt: null,
    auditCertificate: null,
    carrierResponses: [],
  };

  state.invoices.push(invoice);

  // Balanced Double-Entry GL Allocation JE
  const jeLines = [];
  if (auditedPayableCents > 0n) {
    jeLines.push({
      account: '5100-Freight-Expense',
      costCenter: shipment.costCenter,
      debitCents: Number(auditedPayableCents),
      creditCents: 0,
      memo: `Audited freight expense ${invoice.invoiceNumber} (${rateCard.scac})`,
    });
  }
  if (overchargeCents > 0n) {
    jeLines.push({
      account: '1250-Carrier-Dispute-Receivable',
      costCenter: shipment.costCenter,
      debitCents: Number(overchargeCents),
      creditCents: 0,
      memo: `Short-pay / overcharge variance held against ${rateCard.scac}`,
    });
  }
  if (billedTotalCents > 0n) {
    jeLines.push({
      account: '2100-AP-Freight-Payable',
      costCenter: shipment.costCenter,
      debitCents: 0,
      creditCents: Number(billedTotalCents),
      memo: `Gross carrier invoice ${invoice.invoiceNumber} control liability`,
    });
  }
  const totalDebitsCents = jeLines.reduce((acc, l) => acc + BigInt(l.debitCents), 0n);
  const totalCreditsCents = jeLines.reduce((acc, l) => acc + BigInt(l.creditCents), 0n);

  const je = {
    id: randomId('je'),
    refType: 'FREIGHT_INVOICE_AUDIT',
    refId: invoice.id,
    carrierId: rateCard.id,
    regionCode: shipment.regionCode,
    periodKey: invoiceIssuedDate.slice(0, 7),
    totalDebitsCents: Number(totalDebitsCents),
    totalCreditsCents: Number(totalCreditsCents),
    balanced: totalDebitsCents === totalCreditsCents,
    lines: jeLines,
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };
  state.journalEntries.push(je);

  appendAudit(state, {
    action: 'invoice.audited',
    actor,
    regionCode: invoice.regionCode,
    targetId: invoice.id,
    details: {
      invoiceNumber: invoice.invoiceNumber,
      scac: invoice.scac,
      billedTotalCents: invoice.billedTotalCents,
      auditedPayableCents: invoice.auditedPayableCents,
      overchargeCents: invoice.overchargeCents,
      status: invoice.status,
    },
  });

  return { invoice, journalEntry: je };
}

function certifyFreightInvoice(state, actor, invoiceId) {
  if (state.governance?.globalAuditFreeze) {
    const err = new Error('Global Freight Audit Freeze is active; invoice certification is locked');
    err.status = 423;
    err.code = 'AUDIT_FREEZE_ACTIVE';
    throw err;
  }
  const invoice = (state.invoices || []).find((i) => i.id === invoiceId);
  if (!invoice) {
    const err = new Error('Freight invoice not found');
    err.status = 404;
    err.code = 'INVOICE_NOT_FOUND';
    throw err;
  }
  if (invoice.status === 'BLOCKED_OSRA_INVALID') {
    const err = new Error('Cannot certify an OSRA 2022 non-compliant Ocean D&D invoice');
    err.status = 409;
    err.code = 'OSRA_INVOICE_UNCOLLECTIBLE';
    throw err;
  }
  if (invoice.requiresDualControl && invoice.auditedById === actorIdentity(actor)) {
    const err = new Error('Strict Segregation of Duties: invoice auditor cannot self-certify high-value or high-variance invoice');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  const cert = signCertificate(state, 'FFAU1', {
    invoiceId: invoice.id,
    invoiceNumber: invoice.invoiceNumber,
    scac: invoice.scac,
    mode: invoice.mode,
    regionCode: invoice.regionCode,
    billedTotalCents: invoice.billedTotalCents,
    auditedPayableCents: invoice.auditedPayableCents,
    overchargeCents: invoice.overchargeCents,
    shortPayApplied: invoice.shortPayApplied,
    certifiedBy: actorLabel(actor),
  });

  invoice.certified = true;
  invoice.certifiedBy = actorLabel(actor);
  invoice.certifiedById = actorIdentity(actor);
  invoice.certifiedAt = cert.issuedAt;
  invoice.auditCertificate = cert.token;
  if (invoice.status === 'PENDING_DUAL_APPROVAL') {
    invoice.status = 'APPROVED_CERTIFIED';
  }

  appendAudit(state, {
    action: 'invoice.certified',
    actor,
    regionCode: invoice.regionCode,
    targetId: invoice.id,
    details: { invoiceNumber: invoice.invoiceNumber, certKid: cert.kid, auditedPayableCents: invoice.auditedPayableCents },
  });

  return { invoice, certificate: cert };
}

module.exports = {
  createRateCard,
  registerShipment,
  auditFreightInvoice,
  certifyFreightInvoice,
};
