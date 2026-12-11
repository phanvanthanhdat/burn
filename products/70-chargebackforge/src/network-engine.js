'use strict';

const NETWORK_REASON_CODES = {
  VISA: {
    '10.1': {
      code: '10.1',
      network: 'VISA',
      title: 'EMV Liability Shift Counterfeit Fraud',
      category: 'FRAUD',
      responseDays: 30,
      ce3Eligible: false,
      baseWinRateBps: 4200,
      requiredEvidence: ['EMV_CHIP_AUTH_LOG', 'AVS_CVV_MATCH'],
      optionalEvidence: ['CUSTOMER_COMMS', 'DELIVERY_POD'],
    },
    '10.4': {
      code: '10.4',
      network: 'VISA',
      title: 'Other Fraud — Card-Absent Environment',
      category: 'FRAUD',
      responseDays: 30,
      ce3Eligible: true,
      baseWinRateBps: 5200,
      requiredEvidence: ['AVS_CVV_MATCH', 'DIGITAL_USAGE_LOG'],
      ce3BypassEvidence: ['CE3_HISTORICAL_LINK'],
      optionalEvidence: ['3DS2_AUTH_LOG', 'DELIVERY_POD', 'SIGNED_TOS'],
    },
    '10.5': {
      code: '10.5',
      network: 'VISA',
      title: 'Visa Fraud Monitoring Program (VFMP / VAMP)',
      category: 'FRAUD',
      responseDays: 30,
      ce3Eligible: false,
      baseWinRateBps: 1800,
      requiredEvidence: ['3DS2_AUTH_LOG', 'DIGITAL_USAGE_LOG'],
      optionalEvidence: ['AVS_CVV_MATCH'],
    },
    '13.1': {
      code: '13.1',
      network: 'VISA',
      title: 'Merchandise / Services Not Received',
      category: 'CONSUMER',
      responseDays: 30,
      ce3Eligible: false,
      baseWinRateBps: 6800,
      requiredEvidence: ['DELIVERY_POD'],
      optionalEvidence: ['DIGITAL_USAGE_LOG', 'CUSTOMER_COMMS', 'SIGNED_TOS'],
    },
    '13.2': {
      code: '13.2',
      network: 'VISA',
      title: 'Cancelled Recurring Transaction',
      category: 'CONSUMER',
      responseDays: 30,
      ce3Eligible: false,
      baseWinRateBps: 6400,
      requiredEvidence: ['SIGNED_TOS', 'REFUND_POLICY', 'DIGITAL_USAGE_LOG'],
      optionalEvidence: ['CUSTOMER_COMMS', 'BILLING_DESCRIPTOR_PROOF'],
    },
    '13.3': {
      code: '13.3',
      network: 'VISA',
      title: 'Not as Described or Defective Merchandise / Services',
      category: 'CONSUMER',
      responseDays: 30,
      ce3Eligible: false,
      baseWinRateBps: 5600,
      requiredEvidence: ['SIGNED_TOS', 'CUSTOMER_COMMS'],
      optionalEvidence: ['DIGITAL_USAGE_LOG', 'REFUND_POLICY'],
    },
    '13.6': {
      code: '13.6',
      network: 'VISA',
      title: 'Credit Not Processed',
      category: 'CONSUMER',
      responseDays: 30,
      ce3Eligible: false,
      baseWinRateBps: 6000,
      requiredEvidence: ['REFUND_POLICY', 'SIGNED_TOS'],
      optionalEvidence: ['CUSTOMER_COMMS', 'BILLING_DESCRIPTOR_PROOF'],
    },
    '13.7': {
      code: '13.7',
      network: 'VISA',
      title: 'Cancelled Merchandise / Services',
      category: 'CONSUMER',
      responseDays: 30,
      ce3Eligible: false,
      baseWinRateBps: 6100,
      requiredEvidence: ['SIGNED_TOS', 'REFUND_POLICY'],
      optionalEvidence: ['CUSTOMER_COMMS', 'DIGITAL_USAGE_LOG'],
    },
  },
  MASTERCARD: {
    '4837': {
      code: '4837',
      network: 'MASTERCARD',
      title: 'No Cardholder Authorization',
      category: 'FRAUD',
      responseDays: 45,
      ce3Eligible: false,
      firstPartyTrustEligible: true,
      baseWinRateBps: 4900,
      requiredEvidence: ['AVS_CVV_MATCH', 'DIGITAL_USAGE_LOG'],
      optionalEvidence: ['3DS2_AUTH_LOG', 'DELIVERY_POD', 'SIGNED_TOS'],
    },
    '4853': {
      code: '4853',
      network: 'MASTERCARD',
      title: 'Cardholder Dispute — Defective / Cancelled Recurring',
      category: 'CONSUMER',
      responseDays: 45,
      ce3Eligible: false,
      baseWinRateBps: 6200,
      requiredEvidence: ['SIGNED_TOS', 'REFUND_POLICY'],
      optionalEvidence: ['DIGITAL_USAGE_LOG', 'CUSTOMER_COMMS'],
    },
    '4855': {
      code: '4855',
      network: 'MASTERCARD',
      title: 'Goods or Services Not Provided',
      category: 'CONSUMER',
      responseDays: 45,
      ce3Eligible: false,
      baseWinRateBps: 6700,
      requiredEvidence: ['DELIVERY_POD'],
      optionalEvidence: ['DIGITAL_USAGE_LOG', 'CUSTOMER_COMMS'],
    },
    '4863': {
      code: '4863',
      network: 'MASTERCARD',
      title: 'Cardholder Does Not Recognize — Potential Fraud',
      category: 'FRAUD',
      responseDays: 45,
      ce3Eligible: false,
      firstPartyTrustEligible: true,
      baseWinRateBps: 5800,
      requiredEvidence: ['BILLING_DESCRIPTOR_PROOF', 'DIGITAL_USAGE_LOG'],
      optionalEvidence: ['AVS_CVV_MATCH', 'SIGNED_TOS'],
    },
    '4834': {
      code: '4834',
      network: 'MASTERCARD',
      title: 'Point-of-Interaction Error / Duplicate Processing',
      category: 'PROCESSING_ERROR',
      responseDays: 45,
      ce3Eligible: false,
      baseWinRateBps: 7100,
      requiredEvidence: ['BILLING_DESCRIPTOR_PROOF'],
      optionalEvidence: ['DIGITAL_USAGE_LOG', 'CUSTOMER_COMMS'],
    },
  },
  AMEX: {
    F29: {
      code: 'F29',
      network: 'AMEX',
      title: 'Card Not Present Fraud',
      category: 'FRAUD',
      responseDays: 20,
      ce3Eligible: false,
      baseWinRateBps: 4700,
      requiredEvidence: ['AVS_CVV_MATCH', 'DIGITAL_USAGE_LOG'],
      optionalEvidence: ['3DS2_AUTH_LOG', 'DELIVERY_POD'],
    },
    C08: {
      code: 'C08',
      network: 'AMEX',
      title: 'Goods / Services Not Received or Only Partially Received',
      category: 'CONSUMER',
      responseDays: 20,
      ce3Eligible: false,
      baseWinRateBps: 6500,
      requiredEvidence: ['DELIVERY_POD'],
      optionalEvidence: ['DIGITAL_USAGE_LOG', 'CUSTOMER_COMMS'],
    },
    C28: {
      code: 'C28',
      network: 'AMEX',
      title: 'Cancelled Recurring Billing',
      category: 'CONSUMER',
      responseDays: 20,
      ce3Eligible: false,
      baseWinRateBps: 6200,
      requiredEvidence: ['SIGNED_TOS', 'REFUND_POLICY'],
      optionalEvidence: ['DIGITAL_USAGE_LOG', 'CUSTOMER_COMMS'],
    },
    C31: {
      code: 'C31',
      network: 'AMEX',
      title: 'Goods / Services Not as Described',
      category: 'CONSUMER',
      responseDays: 20,
      ce3Eligible: false,
      baseWinRateBps: 5400,
      requiredEvidence: ['SIGNED_TOS', 'CUSTOMER_COMMS'],
      optionalEvidence: ['REFUND_POLICY'],
    },
  },
  DISCOVER: {
    UA02: {
      code: 'UA02',
      network: 'DISCOVER',
      title: 'Fraud — Card-Not-Present Transaction',
      category: 'FRAUD',
      responseDays: 20,
      ce3Eligible: false,
      baseWinRateBps: 4800,
      requiredEvidence: ['AVS_CVV_MATCH', 'DIGITAL_USAGE_LOG'],
      optionalEvidence: ['3DS2_AUTH_LOG', 'DELIVERY_POD'],
    },
    AA: {
      code: 'AA',
      network: 'DISCOVER',
      title: 'Does Not Recognize',
      category: 'CONSUMER',
      responseDays: 20,
      ce3Eligible: false,
      baseWinRateBps: 5900,
      requiredEvidence: ['BILLING_DESCRIPTOR_PROOF', 'DIGITAL_USAGE_LOG'],
      optionalEvidence: ['SIGNED_TOS'],
    },
    '4755': {
      code: '4755',
      network: 'DISCOVER',
      title: 'Services Not Provided / Merchandise Not Received',
      category: 'CONSUMER',
      responseDays: 20,
      ce3Eligible: false,
      baseWinRateBps: 6600,
      requiredEvidence: ['DELIVERY_POD'],
      optionalEvidence: ['DIGITAL_USAGE_LOG'],
    },
  },
};

function normalizeNetwork(network) {
  const n = String(network || 'VISA').trim().toUpperCase();
  if (n === 'MC' || n === 'MASTERCARD') return 'MASTERCARD';
  if (n === 'AMERICAN_EXPRESS' || n === 'AMEX') return 'AMEX';
  if (n === 'DISC' || n === 'DISCOVER') return 'DISCOVER';
  return 'VISA';
}

function lookupReasonCode(network, reasonCode) {
  const normNet = normalizeNetwork(network);
  const code = String(reasonCode || '').trim().toUpperCase();
  const netCatalog = NETWORK_REASON_CODES[normNet] || {};
  if (netCatalog[code]) {
    return { ...netCatalog[code], recognized: true };
  }
  return {
    code: code || 'UNKNOWN',
    network: normNet,
    title: `Unmapped ${normNet} Dispute Reason (${code || 'UNKNOWN'})`,
    category: 'CONSUMER',
    responseDays: normNet === 'MASTERCARD' ? 45 : normNet === 'VISA' ? 30 : 20,
    ce3Eligible: false,
    baseWinRateBps: 4000,
    requiredEvidence: ['SIGNED_TOS', 'DIGITAL_USAGE_LOG'],
    optionalEvidence: ['CUSTOMER_COMMS', 'DELIVERY_POD'],
    recognized: false,
  };
}

function listAllReasonCodes() {
  const out = [];
  for (const net of Object.keys(NETWORK_REASON_CODES)) {
    for (const code of Object.keys(NETWORK_REASON_CODES[net])) {
      out.push({ ...NETWORK_REASON_CODES[net][code] });
    }
  }
  return out;
}

/**
 * Evaluates 3D Secure 2 (EMV 3DS) liability shift deterministically.
 */
function evaluate3ds2LiabilityShift({ network, eci, cavv, dsTransId, reasonCategory = 'FRAUD' }) {
  const normNet = normalizeNetwork(network);
  const normEci = String(eci || '').trim().padStart(2, '0');
  const hasProof = Boolean(cavv && String(cavv).trim().length >= 8);

  if (reasonCategory !== 'FRAUD') {
    return {
      network: normNet,
      eci: normEci,
      liabilityShift: false,
      shiftType: 'NOT_APPLICABLE_NON_FRAUD',
      reason: '3DS2 liability shift applies only to fraud reason codes, not consumer/merchandise disputes.',
    };
  }

  if (normNet === 'VISA' || normNet === 'AMEX' || normNet === 'DISCOVER') {
    if (normEci === '05' && hasProof) {
      return {
        network: normNet,
        eci: normEci,
        dsTransId: dsTransId || null,
        liabilityShift: true,
        shiftType: 'FULL_AUTHENTICATED_3DS2',
        reason: `${normNet} ECI 05 with valid CAVV/AEVV grants issuer liability shift for card-absent fraud.`,
      };
    }
    if (normEci === '06' && hasProof) {
      return {
        network: normNet,
        eci: normEci,
        dsTransId: dsTransId || null,
        liabilityShift: true,
        shiftType: 'ATTEMPTED_AUTHENTICATION_SHIFT',
        reason: `${normNet} ECI 06 with attempts CAVV grants merchant liability shift (issuer did not participate).`,
      };
    }
  }

  if (normNet === 'MASTERCARD') {
    if (normEci === '02' && hasProof) {
      return {
        network: normNet,
        eci: normEci,
        dsTransId: dsTransId || null,
        liabilityShift: true,
        shiftType: 'FULL_AUTHENTICATED_3DS2',
        reason: 'Mastercard ECI 02 with valid UCAF/AAV grants full issuer liability shift for RC 4837/4863.',
      };
    }
    if (normEci === '01' && hasProof) {
      return {
        network: normNet,
        eci: normEci,
        dsTransId: dsTransId || null,
        liabilityShift: true,
        shiftType: 'ATTEMPTED_AUTHENTICATION_SHIFT',
        reason: 'Mastercard ECI 01 with attempts AAV grants liability shift.',
      };
    }
  }

  return {
    network: normNet,
    eci: normEci,
    dsTransId: dsTransId || null,
    liabilityShift: false,
    shiftType: 'NO_LIABILITY_SHIFT',
    reason: hasProof
      ? `ECI ${normEci} does not qualify for ${normNet} issuer liability shift.`
      : 'Missing cryptographic CAVV/AAV proof or non-3DS transaction.',
  };
}

/**
 * Exact integer-cent Expected Value (EV) and representment strategy evaluator.
 */
function evaluateDisputeRoi({
  disputedAmountCents,
  disputeFeeCents = 1500,
  operationalCostCents = 500,
  reasonMeta,
  ce3Qualified = false,
  liabilityShift = false,
  avsMatch = false,
  cvvMatch = false,
  vampZone = 'HEALTHY',
}) {
  const amt = Math.max(0, Math.round(Number(disputedAmountCents) || 0));
  const fee = Math.max(0, Math.round(Number(disputeFeeCents) || 0));
  const ops = Math.max(0, Math.round(Number(operationalCostCents) || 0));

  let winRateBps = reasonMeta ? reasonMeta.baseWinRateBps : 4500;
  if (ce3Qualified) {
    winRateBps = 9600;
  } else if (liabilityShift) {
    winRateBps = 9400;
  } else {
    if (avsMatch) winRateBps += 600;
    if (cvvMatch) winRateBps += 400;
  }
  winRateBps = Math.min(9800, Math.max(500, winRateBps));

  // Expected recovery = round(amt * winRateBps / 10000)
  // Dispute fee is sunk on chargeback receipt, while representment incurs operationalCostCents
  // (plus acquirer representment fee if lost, modeled conservatively via fee * (1 - p) when disputing small tickets).
  const expectedRecoveryCents = Math.round((amt * winRateBps) / 10000);
  const expectedNetGainCents = expectedRecoveryCents - ops;
  const fightFeeFloorCents = fee + ops;

  let recommendation = 'FIGHT_STANDARD';
  let rationale = 'Positive expected recovery justifies structured representment pack.';

  if (ce3Qualified) {
    recommendation = 'FIGHT_CE3';
    rationale = 'Visa CE 3.0 historical footprint match qualifies for liability shift and VAMP numerator exclusion.';
  } else if (liabilityShift) {
    recommendation = 'FIGHT_LIABILITY_SHIFT';
    rationale = '3DS2 ECI/CAVV authentication grants direct card-network liability shift.';
  } else if (amt < fightFeeFloorCents && winRateBps < 8000) {
    recommendation = 'CONCEDE_ACCEPT';
    rationale = `Disputed amount (${amt} cents) is below economical representment floor (${fightFeeFloorCents} cents) without liability shift.`;
  } else if (expectedNetGainCents <= 0) {
    recommendation = 'CONCEDE_ACCEPT';
    rationale = 'Negative expected value after operational representment cost.';
  } else if ((vampZone === 'EARLY_WARNING' || vampZone === 'EXCESSIVE_VAMP') && amt <= 10000) {
    recommendation = 'PRE_DISPUTE_RDR_REFUND';
    rationale = 'MID is in elevated VAMP zone; prioritize pre-dispute RDR/Ethoca deflection on future similar alerts.';
  }

  return {
    disputedAmountCents: amt,
    disputeFeeCents: fee,
    operationalCostCents: ops,
    estimatedWinRateBps: winRateBps,
    expectedRecoveryCents,
    expectedNetGainCents,
    isNegativeEv: !ce3Qualified && !liabilityShift && (amt < fightFeeFloorCents || expectedNetGainCents <= 0),
    recommendation,
    rationale,
  };
}

module.exports = {
  NETWORK_REASON_CODES,
  normalizeNetwork,
  lookupReasonCode,
  listAllReasonCodes,
  evaluate3ds2LiabilityShift,
  evaluateDisputeRoi,
};
