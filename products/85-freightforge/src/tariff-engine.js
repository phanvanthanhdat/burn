'use strict';

const { toBigIntInt, divRoundHalfUp, divCeilBigInt } = require('./security');

// Official NMFC 18-tier density-based freight classification schedule
// Density thresholds in hundredths of lbs/ft^3 (e.g. 5000 = 50.00 PCF) for exact integer comparison
const NMFC_DENSITY_TABLE = [
  { minPcfX100: 5000, freightClass: 50, multiplierBps: 10000, label: 'Class 50 (>= 50 PCF)' },
  { minPcfX100: 3500, freightClass: 55, multiplierBps: 10600, label: 'Class 55 (35-50 PCF)' },
  { minPcfX100: 3000, freightClass: 60, multiplierBps: 11200, label: 'Class 60 (30-35 PCF)' },
  { minPcfX100: 2250, freightClass: 65, multiplierBps: 11800, label: 'Class 65 (22.5-30 PCF)' },
  { minPcfX100: 1500, freightClass: 70, multiplierBps: 12500, label: 'Class 70 (15-22.5 PCF)' },
  { minPcfX100: 1350, freightClass: 77.5, multiplierBps: 13200, label: 'Class 77.5 (13.5-15 PCF)' },
  { minPcfX100: 1200, freightClass: 85, multiplierBps: 14000, label: 'Class 85 (12-13.5 PCF)' },
  { minPcfX100: 1050, freightClass: 92.5, multiplierBps: 15000, label: 'Class 92.5 (10.5-12 PCF)' },
  { minPcfX100: 900, freightClass: 100, multiplierBps: 16200, label: 'Class 100 (9-10.5 PCF)' },
  { minPcfX100: 800, freightClass: 110, multiplierBps: 17600, label: 'Class 110 (8-9 PCF)' },
  { minPcfX100: 700, freightClass: 125, multiplierBps: 19500, label: 'Class 125 (7-8 PCF)' },
  { minPcfX100: 600, freightClass: 150, multiplierBps: 22000, label: 'Class 150 (6-7 PCF)' },
  { minPcfX100: 500, freightClass: 175, multiplierBps: 25000, label: 'Class 175 (5-6 PCF)' },
  { minPcfX100: 400, freightClass: 200, multiplierBps: 28500, label: 'Class 200 (4-5 PCF)' },
  { minPcfX100: 300, freightClass: 250, multiplierBps: 33000, label: 'Class 250 (3-4 PCF)' },
  { minPcfX100: 200, freightClass: 300, multiplierBps: 39000, label: 'Class 300 (2-3 PCF)' },
  { minPcfX100: 100, freightClass: 400, multiplierBps: 47000, label: 'Class 400 (1-2 PCF)' },
  { minPcfX100: 0, freightClass: 500, multiplierBps: 58000, label: 'Class 500 (< 1 PCF)' },
];

// Statutory & regulatory rules directory for freight audit & recovery
const STATUTORY_FRAMEWORKS = {
  CARMACK_49_USC_14706: {
    code: 'CARMACK_49_USC_14706',
    citation: '49 U.S.C. § 14706 & 49 CFR Part 370',
    scope: 'Interstate Motor Carrier / LTL / FTL Cargo Loss & Damage',
    filingWindowDays: 274, // 9 months statutory floor
    carrierAckDays: 30,
    carrierDispositionDays: 120,
    lawsuitWindowDays: 730, // 2 years from written declination
    summary: 'Minimum 9-month filing window from delivery; carrier must acknowledge within 30 days and pay/decline within 120 days.',
  },
  OVERCHARGE_49_USC_13710: {
    code: 'OVERCHARGE_49_USC_13710',
    citation: '49 U.S.C. § 13710(a)(3)(B)',
    scope: 'Motor Carrier Billing Overcharge & Duplicate Invoice Contest',
    filingWindowDays: 180,
    carrierAckDays: 30,
    carrierDispositionDays: 60,
    lawsuitWindowDays: 548, // 18 months
    summary: 'Shipper must contest motor carrier freight bill overcharges within 180 days of receipt of the original bill.',
  },
  FMC_OSRA_46_CFR_541: {
    code: 'FMC_OSRA_46_CFR_541',
    citation: 'OSRA 2022 / FMC 46 CFR Part 541 (§541.7)',
    scope: 'Ocean Carrier & Marine Terminal Detention & Demurrage (D&D)',
    carrierBillingDeadlineDays: 30, // >30 days from last charge date = legally uncollectible!
    filingWindowDays: 30, // 30-day fee mitigation request window
    carrierDispositionDays: 30,
    summary: 'VOCC/MTO must issue compliant D&D invoices within 30 calendar days; late or non-compliant bills eliminate shipper obligation to pay.',
  },
  PARCEL_GSR_SERVICE_GUARANTEE: {
    code: 'PARCEL_GSR_SERVICE_GUARANTEE',
    citation: 'UPS / FedEx Guaranteed Service Refund (GSR) Tariff Terms',
    scope: 'Guaranteed Express / Air / Ground Parcel Late Delivery Refunds',
    filingWindowDays: 15,
    carrierAckDays: 7,
    carrierDispositionDays: 14,
    summary: 'Late guaranteed parcel deliveries qualify for 100% transportation charge refund if filed within 15 calendar days of scheduled delivery.',
  },
};

function parseIsoDateUtc(dateStr, fieldName = 'date') {
  if (!dateStr || typeof dateStr !== 'string' || !/^\d{4}-\d{2}-\d{2}/.test(dateStr.trim())) {
    const err = new Error(`${fieldName} must be an ISO date (YYYY-MM-DD)`);
    err.status = 400;
    err.code = 'INVALID_DATE_FORMAT';
    throw err;
  }
  const iso = dateStr.trim().slice(0, 10);
  const ms = Date.parse(`${iso}T00:00:00Z`);
  if (!Number.isFinite(ms)) {
    const err = new Error(`Invalid calendar date for ${fieldName}: ${dateStr}`);
    err.status = 400;
    err.code = 'INVALID_DATE_FORMAT';
    throw err;
  }
  return { iso, ms };
}

function addDaysIso(isoDate, days) {
  const { ms } = parseIsoDateUtc(isoDate);
  const next = new Date(ms + Number(days) * 86400000);
  return next.toISOString().slice(0, 10);
}

function diffDaysUtc(fromIso, toIso) {
  const a = parseIsoDateUtc(fromIso).ms;
  const b = parseIsoDateUtc(toIso).ms;
  return Math.round((b - a) / 86400000);
}

function listStatutoryFrameworks() {
  return Object.values(STATUTORY_FRAMEWORKS);
}

function calculateDimAndNmfc({
  lengthIn,
  widthIn,
  heightIn,
  actualWeightLbs,
  contractDimDivisor = 166,
  billedDimDivisor = 139,
}) {
  const l = toBigIntInt(lengthIn, 'lengthIn');
  const w = toBigIntInt(widthIn, 'widthIn');
  const h = toBigIntInt(heightIn, 'heightIn');
  const wt = toBigIntInt(actualWeightLbs, 'actualWeightLbs');
  const contractDiv = toBigIntInt(contractDimDivisor, 'contractDimDivisor');
  const billedDiv = toBigIntInt(billedDimDivisor, 'billedDimDivisor');

  if (l <= 0n || w <= 0n || h <= 0n || wt <= 0n || contractDiv <= 0n || billedDiv <= 0n) {
    const err = new Error('Dimensions, weight, and DIM divisors must be positive integers');
    err.status = 400;
    err.code = 'INVALID_DIMENSIONS';
    throw err;
  }

  const cubicInches = l * w * h;
  const contractDimWeightLbs = divCeilBigInt(cubicInches, contractDiv);
  const billedDimWeightLbs = divCeilBigInt(cubicInches, billedDiv);
  const contractBillableWeightLbs = wt > contractDimWeightLbs ? wt : contractDimWeightLbs;
  const carrierBilledWeightLbs = wt > billedDimWeightLbs ? wt : billedDimWeightLbs;
  const excessDimWeightLbs =
    carrierBilledWeightLbs > contractBillableWeightLbs
      ? carrierBilledWeightLbs - contractBillableWeightLbs
      : 0n;

  // Density in hundredths of lbs per cubic foot: (wt * 1728 * 100) / cubicInches
  const densityPcfX100 = Number(divRoundHalfUp(wt * 172800n, cubicInches));
  const nmfcEntry =
    NMFC_DENSITY_TABLE.find((row) => densityPcfX100 >= row.minPcfX100) ||
    NMFC_DENSITY_TABLE[NMFC_DENSITY_TABLE.length - 1];

  return {
    cubicInches: Number(cubicInches),
    cubicFeetRounded: Number(divRoundHalfUp(cubicInches * 100n, 1728n)) / 100,
    actualWeightLbs: Number(wt),
    contractDimDivisor: Number(contractDiv),
    billedDimDivisor: Number(billedDiv),
    contractDimWeightLbs: Number(contractDimWeightLbs),
    billedDimWeightLbs: Number(billedDimWeightLbs),
    contractBillableWeightLbs: Number(contractBillableWeightLbs),
    carrierBilledWeightLbs: Number(carrierBilledWeightLbs),
    excessDimWeightLbs: Number(excessDimWeightLbs),
    densityPcf: densityPcfX100 / 100,
    densityPcfX100,
    nmfcClass: nmfcEntry.freightClass,
    nmfcMultiplierBps: nmfcEntry.multiplierBps,
    nmfcLabel: nmfcEntry.label,
  };
}

function getNmfcMultiplierBps(freightClass) {
  const num = Number(freightClass);
  const found = NMFC_DENSITY_TABLE.find((r) => r.freightClass === num);
  if (!found) {
    const err = new Error(`Unsupported NMFC freight class: ${freightClass}`);
    err.status = 400;
    err.code = 'INVALID_NMFC_CLASS';
    throw err;
  }
  return found.multiplierBps;
}

function evaluateOsraCompliance({
  lastFreeDayDate,
  containerReturnedDate,
  invoiceIssuedDate,
  hasContainerNumber = true,
  hasPortTerminal = true,
  hasDailyRateBreakdown = true,
  carrierOrPortFaultDays = 0,
  contractFreeDays = 4,
  dailyRateCents = 22500,
}) {
  const lfd = parseIsoDateUtc(lastFreeDayDate, 'lastFreeDayDate').iso;
  const ret = parseIsoDateUtc(containerReturnedDate, 'containerReturnedDate').iso;
  const inv = parseIsoDateUtc(invoiceIssuedDate, 'invoiceIssuedDate').iso;
  const dailyRate = toBigIntInt(dailyRateCents, 'dailyRateCents');
  const faultDays = toBigIntInt(carrierOrPortFaultDays, 'carrierOrPortFaultDays');

  const daysAfterReturnToBill = diffDaysUtc(ret, inv);
  const rawOverdueDays = Math.max(0, diffDaysUtc(lfd, ret));
  const netBillableDays = BigInt(rawOverdueDays) > faultDays ? BigInt(rawOverdueDays) - faultDays : 0n;

  const missingElements = [];
  if (!hasContainerNumber) missingElements.push('CONTAINER_NUMBER');
  if (!hasPortTerminal) missingElements.push('PORT_TERMINAL_NAME');
  if (!hasDailyRateBreakdown) missingElements.push('DAILY_RATE_BREAKDOWN');

  const violated30DayRule = daysAfterReturnToBill > 30;
  const osraCompliant = !violated30DayRule && missingElements.length === 0;
  const expectedDemurrageCents = osraCompliant ? netBillableDays * dailyRate : 0n;

  return {
    osraCompliant,
    violated30DayRule,
    daysAfterReturnToBill,
    statutoryBillingLimitDays: 30,
    missingElements,
    contractFreeDays: Number(contractFreeDays),
    rawOverdueDays,
    carrierOrPortFaultDays: Number(faultDays),
    netBillableDays: Number(netBillableDays),
    expectedDemurrageCents: Number(expectedDemurrageCents),
    citation: STATUTORY_FRAMEWORKS.FMC_OSRA_46_CFR_541.citation,
  };
}

function calculateFtlDetention({
  gateInAt,
  gateOutAt,
  freeTimeMinutes = 120,
  detentionRatePerHourCents = 7500,
  carrierLateArrival = false,
}) {
  const inMs = Date.parse(gateInAt);
  const outMs = Date.parse(gateOutAt);
  if (!Number.isFinite(inMs) || !Number.isFinite(outMs) || outMs < inMs) {
    const err = new Error('Invalid gateInAt/gateOutAt timestamps for FTL detention calculation');
    err.status = 400;
    err.code = 'INVALID_GATE_TIMESTAMPS';
    throw err;
  }
  const freeMin = toBigIntInt(freeTimeMinutes, 'freeTimeMinutes');
  const rateHr = toBigIntInt(detentionRatePerHourCents, 'detentionRatePerHourCents');
  const totalMinutes = BigInt(Math.ceil((outMs - inMs) / 60000));
  if (carrierLateArrival) {
    return {
      totalMinutes: Number(totalMinutes),
      freeTimeMinutes: Number(freeMin),
      billableMinutes: 0,
      billableQuarterHours: 0,
      expectedDetentionCents: 0,
      waivedReason: 'CARRIER_MISSED_APPOINTMENT_FORFEITS_DETENTION',
    };
  }
  const billableMinutes = totalMinutes > freeMin ? totalMinutes - freeMin : 0n;
  const billableQuarterHours = divCeilBigInt(billableMinutes, 15n);
  const expectedDetentionCents = divRoundHalfUp(billableQuarterHours * rateHr, 4n);
  return {
    totalMinutes: Number(totalMinutes),
    freeTimeMinutes: Number(freeMin),
    billableMinutes: Number(billableMinutes),
    billableQuarterHours: Number(billableQuarterHours),
    expectedDetentionCents: Number(expectedDetentionCents),
    waivedReason: null,
  };
}

function lintCarrierInvoice(input) {
  const findings = [];
  const mode = String(input.mode || 'LTL').toUpperCase();

  if (mode === 'PARCEL') {
    const contractDiv = Number(input.contractDimDivisor || 166);
    const billedDiv = Number(input.billedDimDivisor || contractDiv);
    if (billedDiv < contractDiv) {
      findings.push({
        code: 'DIM_DIVISOR_BREACH',
        severity: 'HIGH',
        message: `Carrier applied retail DIM divisor ${billedDiv} instead of contracted divisor ${contractDiv}.`,
      });
    }
    if (input.serviceGuaranteed && input.expectedDeliveryDate && input.actualDeliveryDate) {
      const lateDays = diffDaysUtc(input.expectedDeliveryDate, input.actualDeliveryDate);
      if (lateDays > 0) {
        findings.push({
          code: 'PARCEL_GSR_LATE_REFUND_ELIGIBLE',
          severity: 'HIGH',
          message: `Guaranteed parcel arrived ${lateDays} day(s) late; 100% GSR transport refund eligible within 15 days.`,
        });
      }
    }
  }

  if (mode === 'LTL') {
    if (input.billedNmfcClass && input.trueNmfcClass && Number(input.billedNmfcClass) > Number(input.trueNmfcClass)) {
      if (!input.hasWiCertificate) {
        findings.push({
          code: 'UNAUTHORIZED_NMFC_RECLASS',
          severity: 'HIGH',
          message: `Carrier reclassified freight from Class ${input.trueNmfcClass} to Class ${input.billedNmfcClass} without W&I certificate.`,
        });
      }
    }
  }

  if (mode === 'OCEAN_DRAYAGE') {
    if (input.lastFreeDayDate && input.containerReturnedDate && input.invoiceIssuedDate) {
      const osra = evaluateOsraCompliance(input);
      if (osra.violated30DayRule) {
        findings.push({
          code: 'OSRA_30_DAY_BILLING_VIOLATION',
          severity: 'CRITICAL',
          message: `Ocean D&D invoice issued ${osra.daysAfterReturnToBill} days after return (>30-day FMC 46 CFR §541.7 limit) — legally uncollectible.`,
        });
      }
      if (osra.missingElements.length > 0) {
        findings.push({
          code: 'OSRA_MISSING_STATUTORY_ELEMENTS',
          severity: 'CRITICAL',
          message: `Ocean D&D invoice missing mandatory OSRA 2022 elements: ${osra.missingElements.join(', ')}.`,
        });
      }
    }
  }

  if (input.billedFscBps && input.contractFscBps && Number(input.billedFscBps) > Number(input.contractFscBps)) {
    findings.push({
      code: 'FSC_RATE_OVERCHARGE',
      severity: 'MEDIUM',
      message: `Invoiced fuel surcharge ${input.billedFscBps} bps exceeds contracted DOE bracket ${input.contractFscBps} bps.`,
    });
  }

  if (input.unapprovedAccessorialCount && Number(input.unapprovedAccessorialCount) > 0) {
    findings.push({
      code: 'UNAPPROVED_ACCESSORIAL_CHARGES',
      severity: 'MEDIUM',
      message: `${input.unapprovedAccessorialCount} uncontracted or pre-approval-missing accessorial line(s) detected.`,
    });
  }

  if (input.podMissing) {
    findings.push({
      code: 'MISSING_SIGNED_POD',
      severity: 'HIGH',
      message: 'Carrier invoice lacks signed Proof of Delivery (POD) required for AP release.',
    });
  }

  return {
    passed: findings.length === 0,
    mode,
    findingCount: findings.length,
    findings,
  };
}

module.exports = {
  NMFC_DENSITY_TABLE,
  STATUTORY_FRAMEWORKS,
  parseIsoDateUtc,
  addDaysIso,
  diffDaysUtc,
  listStatutoryFrameworks,
  calculateDimAndNmfc,
  getNmfcMultiplierBps,
  evaluateOsraCompliance,
  calculateFtlDetention,
  lintCarrierInvoice,
};
