'use strict';

const { randomId, sha256Hex, actorLabel, signCertificate, appendAudit } = require('./security');
const { normalizeNetwork } = require('./network-engine');

const MS_PER_DAY = 86400000;
const CE3_MIN_DAYS = 120;
const CE3_MAX_DAYS = 365;

function normalizeElement(val) {
  if (val === null || val === undefined) return null;
  const s = String(val).trim().toLowerCase();
  return s.length > 0 ? s : null;
}

function normalizeShippingHash(addr) {
  const norm = normalizeElement(addr);
  if (!norm) return null;
  if (/^[a-f0-9]{64}$/.test(norm)) return norm;
  return sha256Hex(norm.replace(/\s+/g, ' '));
}

function recordHistoricalTransaction(state, input, actor) {
  const {
    externalTxId,
    merchantId,
    network = 'VISA',
    cardFingerprint,
    amountCents,
    currency = 'USD',
    settledAt,
    status = 'SETTLED',
    disputed = false,
    fraudReported = false,
    accountId = null,
    ipAddress = null,
    deviceId = null,
    shippingAddress = null,
    shippingAddressHash = null,
    avsMatch = true,
    cvvMatch = true,
  } = input || {};

  if (!externalTxId || !merchantId || !cardFingerprint || !settledAt) {
    const err = new Error('Historical transaction requires externalTxId, merchantId, cardFingerprint, and settledAt.');
    err.status = 400;
    err.code = 'INVALID_TRANSACTION_INPUT';
    throw err;
  }

  const parsedDate = Date.parse(settledAt);
  if (!Number.isFinite(parsedDate)) {
    const err = new Error('settledAt must be a valid ISO-8601 timestamp.');
    err.status = 400;
    err.code = 'INVALID_SETTLED_DATE';
    throw err;
  }

  const existing = state.historicalTransactions.find(
    (t) => t.externalTxId === String(externalTxId) && t.merchantId === String(merchantId)
  );
  if (existing) {
    return { transaction: existing, idempotentReplay: true };
  }

  const tx = {
    id: randomId('htx', 6),
    externalTxId: String(externalTxId),
    merchantId: String(merchantId),
    network: normalizeNetwork(network),
    cardFingerprint: String(cardFingerprint).trim(),
    amountCents: Math.max(0, Math.round(Number(amountCents) || 0)),
    currency: String(currency || 'USD').toUpperCase(),
    settledAt: new Date(parsedDate).toISOString(),
    status: String(status).toUpperCase(),
    disputed: Boolean(disputed),
    fraudReported: Boolean(fraudReported),
    footprints: {
      accountId: normalizeElement(accountId),
      ipAddress: normalizeElement(ipAddress),
      deviceId: normalizeElement(deviceId),
      shippingAddressHash: normalizeShippingHash(shippingAddressHash || shippingAddress),
    },
    avsMatch: Boolean(avsMatch),
    cvvMatch: Boolean(cvvMatch),
    recordedAt: new Date().toISOString(),
    recordedBy: actorLabel(actor),
  };

  state.historicalTransactions.push(tx);
  appendAudit(state, {
    actor,
    action: 'HISTORICAL_TX_RECORDED',
    resourceType: 'historical_transaction',
    resourceId: tx.id,
    details: {
      externalTxId: tx.externalTxId,
      merchantId: tx.merchantId,
      network: tx.network,
      amountCents: tx.amountCents,
      settledAt: tx.settledAt,
    },
  });

  return { transaction: tx, idempotentReplay: false };
}

/**
 * Deterministic Visa Compelling Evidence 3.0 (CE 3.0) Evaluator:
 * - Strictly eligible for Visa Reason Code 10.4 (Other Fraud - Card Absent).
 * - Requires >= 2 prior settled, undisputed, non-fraud transactions for the same merchantId & cardFingerprint.
 * - Each qualifying prior transaction must be settled between 120 and 365 days BEFORE the disputed transaction.
 * - Across BOTH prior transactions AND the disputed transaction, at least 2 of the 4 core elements
 *   (`accountId`, `ipAddress`, `deviceId`, `shippingAddressHash`) must match identically, AND
 *   at least 1 of those shared elements MUST be `ipAddress` or `deviceId`.
 */
function evaluateVisaCe3(state, disputeInput, options = {}) {
  const network = normalizeNetwork(disputeInput.network);
  const reasonCode = String(disputeInput.reasonCode || '').trim().toUpperCase();
  const merchantId = String(disputeInput.merchantId || '');
  const cardFingerprint = String(disputeInput.cardFingerprint || '').trim();
  const disputedTxAtMs = Date.parse(disputeInput.transactionAt || disputeInput.createdAt || new Date().toISOString());

  const targetFootprints = {
    accountId: normalizeElement(disputeInput.footprints?.accountId ?? disputeInput.accountId),
    ipAddress: normalizeElement(disputeInput.footprints?.ipAddress ?? disputeInput.ipAddress),
    deviceId: normalizeElement(disputeInput.footprints?.deviceId ?? disputeInput.deviceId),
    shippingAddressHash: normalizeShippingHash(
      disputeInput.footprints?.shippingAddressHash ??
        disputeInput.shippingAddressHash ??
        disputeInput.shippingAddress
    ),
  };

  const baseResult = {
    disputeId: disputeInput.id || null,
    merchantId,
    network,
    reasonCode,
    evaluatedAt: new Date().toISOString(),
    qualified: false,
    ruleStandard: 'VISA_CE_3_0_RC_10_4',
    reasons: [],
    qualifyingTransactions: [],
    rejectedCandidates: [],
    sharedElements: [],
    hasMandatoryIpOrDevice: false,
    certificate: null,
  };

  if (network !== 'VISA' || reasonCode !== '10.4') {
    baseResult.reasons.push(
      `Visa CE 3.0 applies exclusively to VISA reason code 10.4 (received ${network} ${reasonCode}).`
    );
    return baseResult;
  }

  if (!cardFingerprint || !Number.isFinite(disputedTxAtMs)) {
    baseResult.reasons.push('Missing cardFingerprint or valid disputed transactionAt timestamp.');
    return baseResult;
  }

  const sameCardPool = state.historicalTransactions.filter(
    (t) =>
      t.merchantId === merchantId &&
      t.cardFingerprint === cardFingerprint &&
      t.externalTxId !== disputeInput.externalTxId
  );

  const inWindowClean = [];
  for (const tx of sameCardPool) {
    const txMs = Date.parse(tx.settledAt);
    const ageDays = Math.floor((disputedTxAtMs - txMs) / MS_PER_DAY);
    if (tx.status !== 'SETTLED') {
      baseResult.rejectedCandidates.push({ externalTxId: tx.externalTxId, ageDays, reason: 'NOT_SETTLED' });
      continue;
    }
    if (tx.disputed || tx.fraudReported) {
      baseResult.rejectedCandidates.push({ externalTxId: tx.externalTxId, ageDays, reason: 'PRIOR_DISPUTE_OR_FRAUD' });
      continue;
    }
    if (ageDays < CE3_MIN_DAYS) {
      baseResult.rejectedCandidates.push({
        externalTxId: tx.externalTxId,
        ageDays,
        reason: `TOO_RECENT_LT_${CE3_MIN_DAYS}_DAYS`,
      });
      continue;
    }
    if (ageDays > CE3_MAX_DAYS) {
      baseResult.rejectedCandidates.push({
        externalTxId: tx.externalTxId,
        ageDays,
        reason: `TOO_OLD_GT_${CE3_MAX_DAYS}_DAYS`,
      });
      continue;
    }

    const matchedWithDispute = [];
    for (const key of ['accountId', 'ipAddress', 'deviceId', 'shippingAddressHash']) {
      if (targetFootprints[key] && tx.footprints[key] && targetFootprints[key] === tx.footprints[key]) {
        matchedWithDispute.push(key);
      }
    }
    inWindowClean.push({ tx, ageDays, matchedWithDispute });
  }

  if (inWindowClean.length < 2) {
    baseResult.reasons.push(
      `Need at least 2 clean settled transactions aged ${CE3_MIN_DAYS}-${CE3_MAX_DAYS} days prior; found ${inWindowClean.length}.`
    );
    return baseResult;
  }

  // Visa CE 3.0 mandates that the SAME >=2 core elements (including >=1 of ipAddress or deviceId)
  // match across the disputed transaction AND at least 2 qualifying prior transactions.
  const coreKeys = ['ipAddress', 'deviceId', 'accountId', 'shippingAddressHash'];
  const validPairs = [];
  for (let i = 0; i < coreKeys.length; i += 1) {
    for (let j = i + 1; j < coreKeys.length; j += 1) {
      const k1 = coreKeys[i];
      const k2 = coreKeys[j];
      if (k1 !== 'ipAddress' && k1 !== 'deviceId' && k2 !== 'ipAddress' && k2 !== 'deviceId') {
        continue;
      }
      const matchingTxs = inWindowClean.filter(
        (c) => c.matchedWithDispute.includes(k1) && c.matchedWithDispute.includes(k2)
      );
      if (matchingTxs.length >= 2) {
        validPairs.push({ elements: [k1, k2], matchingTxs });
      }
    }
  }

  if (validPairs.length === 0) {
    // Check if there were 2 matching elements WITHOUT ipAddress/deviceId so we give a crystal-clear diagnostic.
    const nonIpDeviceTxs = inWindowClean.filter(
      (c) =>
        c.matchedWithDispute.includes('accountId') &&
        c.matchedWithDispute.includes('shippingAddressHash')
    );
    if (nonIpDeviceTxs.length >= 2) {
      baseResult.reasons.push(
        'Matched accountId + shippingAddressHash on >=2 prior txns, but Visa CE 3.0 REQUIRES at least one shared ipAddress or deviceId.'
      );
    } else {
      baseResult.reasons.push(
        'Insufficient consistent shared footprints across 2+ qualifying 120-365d transactions (requires >=2 elements including ipAddress or deviceId).'
      );
    }
    return baseResult;
  }

  // Pick the strongest matching set (most qualifying transactions, then compute full intersection across them)
  validPairs.sort((a, b) => b.matchingTxs.length - a.matchingTxs.length);
  const best = validPairs[0];
  const selected = best.matchingTxs.slice(0, 4);
  const fullIntersection = coreKeys.filter((k) =>
    selected.every((c) => c.matchedWithDispute.includes(k))
  );

  baseResult.qualified = true;
  baseResult.sharedElements = fullIntersection;
  baseResult.hasMandatoryIpOrDevice =
    fullIntersection.includes('ipAddress') || fullIntersection.includes('deviceId');
  baseResult.qualifyingTransactions = selected.map((c) => ({
    id: c.tx.id,
    externalTxId: c.tx.externalTxId,
    settledAt: c.tx.settledAt,
    ageDays: c.ageDays,
    amountCents: c.tx.amountCents,
    matchedElements: c.matchedWithDispute,
  }));
  baseResult.reasons.push(
    `Qualified under Visa CE 3.0: ${selected.length} undisputed settled transactions (120-365d window) share [${fullIntersection.join(', ')}].`
  );

  if (options.issueCertificate) {
    const certPayload = {
      ruleStandard: baseResult.ruleStandard,
      disputeId: disputeInput.id || null,
      externalDisputeId: disputeInput.externalDisputeId || null,
      merchantId,
      cardFingerprintHash: sha256Hex(cardFingerprint),
      sharedElements: baseResult.sharedElements,
      qualifyingTransactions: baseResult.qualifyingTransactions.map((q) => ({
        externalTxId: q.externalTxId,
        settledAt: q.settledAt,
        ageDays: q.ageDays,
      })),
      vampNumeratorExcluded: true,
    };
    const cert = signCertificate(state, 'CBCE1', certPayload);
    baseResult.certificate = cert;
    state.ce3Matches.push({
      id: randomId('ce3', 6),
      disputeId: disputeInput.id || null,
      merchantId,
      certId: cert.certId,
      sharedElements: baseResult.sharedElements,
      qualifyingCount: baseResult.qualifyingTransactions.length,
      qualifyingTxIds: baseResult.qualifyingTransactions.map((q) => q.externalTxId),
      evaluatedAt: baseResult.evaluatedAt,
    });
    appendAudit(state, {
      actor: options.actor || 'system',
      action: 'CE3_ATTESTATION_SEALED',
      resourceType: 'ce3_match',
      resourceId: cert.certId,
      details: {
        disputeId: disputeInput.id || null,
        merchantId,
        sharedElements: baseResult.sharedElements,
        qualifyingCount: baseResult.qualifyingTransactions.length,
      },
    });
  }

  return baseResult;
}

module.exports = {
  CE3_MIN_DAYS,
  CE3_MAX_DAYS,
  recordHistoricalTransaction,
  evaluateVisaCe3,
};
