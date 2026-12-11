'use strict';

const { randomId, actorLabel, signCertificate, appendAudit } = require('./security');
const { determineTaxTreatment, US_STATE_SAAS_RULES } = require('./taxid-engine');
const { findActiveExemption } = require('./exemption-engine');

// Authoritative US Economic Nexus (Wayfair) & Global Digital VAT/GST Thresholds
// thresholdCents in USD-equivalent integer cents; txThreshold null if state repealed 200-tx rule;
// operator: 'OR' | 'AND' | 'REVENUE_ONLY' | 'NOMAD_EXEMPT' | 'IMMEDIATE_FIRST_SALE'
const NEXUS_RULES = [
  // Key US SaaS-taxable & high-volume states + full 45-state + DC + NOMAD coverage
  { code: 'US-NY', name: 'New York', region: 'US', thresholdCents: 50000000, txThreshold: 100, operator: 'AND', saasTaxable: true, rateBps: 888, lookback: 'PRIOR_4_QUARTERS' },
  { code: 'US-TX', name: 'Texas', region: 'US', thresholdCents: 50000000, txThreshold: null, operator: 'REVENUE_ONLY', saasTaxable: true, rateBps: 825, taxableBaseBps: 8000, lookback: 'PRECEDING_12_MONTHS' },
  { code: 'US-CA', name: 'California', region: 'US', thresholdCents: 50000000, txThreshold: null, operator: 'REVENUE_ONLY', saasTaxable: false, rateBps: 0, lookback: 'CURRENT_OR_PRIOR_YEAR' },
  { code: 'US-WA', name: 'Washington', region: 'US', thresholdCents: 10000000, txThreshold: null, operator: 'REVENUE_ONLY', saasTaxable: true, rateBps: 1025, lookback: 'CURRENT_OR_PRIOR_YEAR' },
  { code: 'US-MA', name: 'Massachusetts', region: 'US', thresholdCents: 10000000, txThreshold: null, operator: 'REVENUE_ONLY', saasTaxable: true, rateBps: 625, lookback: 'CURRENT_OR_PRIOR_YEAR' },
  { code: 'US-PA', name: 'Pennsylvania', region: 'US', thresholdCents: 10000000, txThreshold: null, operator: 'REVENUE_ONLY', saasTaxable: true, rateBps: 600, lookback: 'PRECEDING_12_MONTHS' },
  { code: 'US-OH', name: 'Ohio', region: 'US', thresholdCents: 10000000, txThreshold: 200, operator: 'OR', saasTaxable: true, rateBps: 725, lookback: 'CURRENT_OR_PRIOR_YEAR' },
  { code: 'US-CT', name: 'Connecticut', region: 'US', thresholdCents: 10000000, txThreshold: 200, operator: 'AND', saasTaxable: true, rateBps: 100, lookback: 'OCT1_SEP30_12M' },
  { code: 'US-UT', name: 'Utah', region: 'US', thresholdCents: 10000000, txThreshold: null, operator: 'REVENUE_ONLY', saasTaxable: true, rateBps: 725, lookback: 'CURRENT_OR_PRIOR_YEAR' },
  { code: 'US-AZ', name: 'Arizona', region: 'US', thresholdCents: 10000000, txThreshold: null, operator: 'REVENUE_ONLY', saasTaxable: true, rateBps: 860, lookback: 'CURRENT_OR_PRIOR_YEAR' },
  { code: 'US-HI', name: 'Hawaii', region: 'US', thresholdCents: 10000000, txThreshold: 200, operator: 'OR', saasTaxable: true, rateBps: 450, lookback: 'CURRENT_OR_PRIOR_YEAR' },
  { code: 'US-NM', name: 'New Mexico', region: 'US', thresholdCents: 10000000, txThreshold: null, operator: 'REVENUE_ONLY', saasTaxable: true, rateBps: 763, lookback: 'PRIOR_YEAR' },
  { code: 'US-SD', name: 'South Dakota', region: 'US', thresholdCents: 10000000, txThreshold: null, operator: 'REVENUE_ONLY', saasTaxable: true, rateBps: 620, lookback: 'CURRENT_OR_PRIOR_YEAR' },
  { code: 'US-SC', name: 'South Carolina', region: 'US', thresholdCents: 10000000, txThreshold: null, operator: 'REVENUE_ONLY', saasTaxable: true, rateBps: 700, lookback: 'CURRENT_OR_PRIOR_YEAR' },
  { code: 'US-TN', name: 'Tennessee', region: 'US', thresholdCents: 10000000, txThreshold: null, operator: 'REVENUE_ONLY', saasTaxable: true, rateBps: 955, lookback: 'PRECEDING_12_MONTHS' },
  { code: 'US-DC', name: 'District of Columbia', region: 'US', thresholdCents: 10000000, txThreshold: 200, operator: 'OR', saasTaxable: true, rateBps: 600, lookback: 'CURRENT_OR_PRIOR_YEAR' },
  { code: 'US-FL', name: 'Florida', region: 'US', thresholdCents: 10000000, txThreshold: null, operator: 'REVENUE_ONLY', saasTaxable: false, rateBps: 0, lookback: 'PRIOR_YEAR' },
  { code: 'US-GA', name: 'Georgia', region: 'US', thresholdCents: 10000000, txThreshold: 200, operator: 'OR', saasTaxable: false, rateBps: 0, lookback: 'CURRENT_OR_PRIOR_YEAR' },
  { code: 'US-IL', name: 'Illinois', region: 'US', thresholdCents: 10000000, txThreshold: 200, operator: 'OR', saasTaxable: false, rateBps: 0, lookback: 'PRECEDING_12_MONTHS' },
  { code: 'US-NJ', name: 'New Jersey', region: 'US', thresholdCents: 10000000, txThreshold: 200, operator: 'OR', saasTaxable: false, rateBps: 0, lookback: 'CURRENT_OR_PRIOR_YEAR' },
  { code: 'US-VA', name: 'Virginia', region: 'US', thresholdCents: 10000000, txThreshold: 200, operator: 'OR', saasTaxable: false, rateBps: 0, lookback: 'CURRENT_OR_PRIOR_YEAR' },
  { code: 'US-NC', name: 'North Carolina', region: 'US', thresholdCents: 10000000, txThreshold: null, operator: 'REVENUE_ONLY', saasTaxable: false, rateBps: 0, lookback: 'CURRENT_OR_PRIOR_YEAR' },
  { code: 'US-CO', name: 'Colorado', region: 'US', thresholdCents: 10000000, txThreshold: null, operator: 'REVENUE_ONLY', saasTaxable: false, rateBps: 0, lookback: 'CURRENT_OR_PRIOR_YEAR' },
  { code: 'US-AL', name: 'Alabama', region: 'US', thresholdCents: 25000000, txThreshold: null, operator: 'REVENUE_ONLY', saasTaxable: false, rateBps: 0, lookback: 'PRIOR_YEAR' },
  { code: 'US-MS', name: 'Mississippi', region: 'US', thresholdCents: 25000000, txThreshold: null, operator: 'REVENUE_ONLY', saasTaxable: false, rateBps: 0, lookback: 'PRECEDING_12_MONTHS' },
  { code: 'US-MD', name: 'Maryland', region: 'US', thresholdCents: 10000000, txThreshold: 200, operator: 'OR', saasTaxable: true, rateBps: 600, lookback: 'CURRENT_OR_PRIOR_YEAR' },
  { code: 'US-OR', name: 'Oregon (NOMAD)', region: 'US', thresholdCents: 0, txThreshold: null, operator: 'NOMAD_EXEMPT', saasTaxable: false, rateBps: 0, lookback: 'NONE' },
  { code: 'US-DE', name: 'Delaware (NOMAD)', region: 'US', thresholdCents: 0, txThreshold: null, operator: 'NOMAD_EXEMPT', saasTaxable: false, rateBps: 0, lookback: 'NONE' },
  { code: 'US-MT', name: 'Montana (NOMAD)', region: 'US', thresholdCents: 0, txThreshold: null, operator: 'NOMAD_EXEMPT', saasTaxable: false, rateBps: 0, lookback: 'NONE' },
  { code: 'US-NH', name: 'New Hampshire (NOMAD)', region: 'US', thresholdCents: 0, txThreshold: null, operator: 'NOMAD_EXEMPT', saasTaxable: false, rateBps: 0, lookback: 'NONE' },
  // Global Digital Services VAT/GST Thresholds (Non-Established Digital Suppliers)
  { code: 'EU-DE', name: 'Germany (EU VAT / OSS)', region: 'EU', thresholdCents: 1000000, txThreshold: null, operator: 'REVENUE_ONLY', saasTaxable: true, rateBps: 1900, lookback: 'EU_OSS_B2C_THRESHOLD' },
  { code: 'EU-FR', name: 'France (EU VAT / OSS)', region: 'EU', thresholdCents: 1000000, txThreshold: null, operator: 'REVENUE_ONLY', saasTaxable: true, rateBps: 2000, lookback: 'EU_OSS_B2C_THRESHOLD' },
  { code: 'EU-NL', name: 'Netherlands (EU VAT / OSS)', region: 'EU', thresholdCents: 1000000, txThreshold: null, operator: 'REVENUE_ONLY', saasTaxable: true, rateBps: 2100, lookback: 'EU_OSS_B2C_THRESHOLD' },
  { code: 'GB', name: 'United Kingdom (HMRC VAT)', region: 'UK', thresholdCents: 100, txThreshold: null, operator: 'IMMEDIATE_FIRST_SALE', saasTaxable: true, rateBps: 2000, lookback: 'ZERO_THRESHOLD_B2C' },
  { code: 'AU', name: 'Australia (ATO GST)', region: 'APAC', thresholdCents: 5000000, txThreshold: null, operator: 'REVENUE_ONLY', saasTaxable: true, rateBps: 1000, lookback: 'ROLLING_12M_AUD75K' },
  { code: 'CA', name: 'Canada (CRA GST/HST)', region: 'NA', thresholdCents: 2200000, txThreshold: null, operator: 'REVENUE_ONLY', saasTaxable: true, rateBps: 500, lookback: 'ROLLING_12M_CAD30K' },
  { code: 'SG', name: 'Singapore (IRAS OVR GST)', region: 'APAC', thresholdCents: 7500000, txThreshold: null, operator: 'REVENUE_ONLY', saasTaxable: true, rateBps: 900, lookback: 'ROLLING_12M_SGD100K' },
  { code: 'VN', name: 'Vietnam (GDT E-Commerce / FCT)', region: 'APAC', thresholdCents: 100, txThreshold: null, operator: 'IMMEDIATE_FIRST_SALE', saasTaxable: true, rateBps: 1000, lookback: 'CIRCULAR_80_NONRESIDENT' },
];

const RULE_MAP = new Map(NEXUS_RULES.map((r) => [r.code, r]));

function getRule(code) {
  const norm = String(code || '').toUpperCase();
  if (RULE_MAP.has(norm)) return RULE_MAP.get(norm);
  if (norm.startsWith('US-')) {
    const st = norm.slice(3);
    const saas = US_STATE_SAAS_RULES[st];
    return {
      code: norm,
      name: saas ? saas.name : norm,
      region: 'US',
      thresholdCents: 10000000,
      txThreshold: 200,
      operator: 'OR',
      saasTaxable: saas ? saas.b2bSaasTaxable : false,
      rateBps: saas ? saas.rateBps : 0,
      lookback: 'CURRENT_OR_PRIOR_YEAR',
    };
  }
  if (norm.startsWith('EU-')) {
    return {
      code: norm,
      name: `${norm} (EU VAT / OSS)`,
      region: 'EU',
      thresholdCents: 1000000,
      txThreshold: null,
      operator: 'REVENUE_ONLY',
      saasTaxable: true,
      rateBps: 2000,
      lookback: 'EU_OSS_B2C_THRESHOLD',
    };
  }
  return {
    code: norm || 'GLOBAL',
    name: norm || 'Global',
    region: 'INTL',
    thresholdCents: 10000000,
    txThreshold: null,
    operator: 'REVENUE_ONLY',
    saasTaxable: false,
    rateBps: 0,
    lookback: 'ROLLING_12M',
  };
}

function evaluateJurisdictionNexus(state, jurisdictionCode) {
  const code = String(jurisdictionCode || '').toUpperCase();
  const rule = getRule(code);
  const reg = state.registrations[code] || null;
  const physical = state.physicalNexus[code] || null;

  const txs = state.transactions.filter((t) => t.jurisdictionCode === code);
  let grossSalesCents = 0;
  let taxableSalesCents = 0;
  let exemptSalesCents = 0;
  let reverseChargeSalesCents = 0;
  let taxCollectedCents = 0;
  let expectedTaxCents = 0;
  let uncollectedExposureCents = 0;
  let txCount = 0;

  for (const t of txs) {
    const countWeight = Number.isInteger(t.syntheticTxCount) && t.syntheticTxCount > 0 ? t.syntheticTxCount : 1;
    txCount += countWeight;
    grossSalesCents += t.amountCents;
    taxableSalesCents += t.taxableBaseCents;
    if (t.treatment === 'EXEMPT_CERTIFICATE') exemptSalesCents += t.amountCents;
    if (t.reverseCharge) reverseChargeSalesCents += t.amountCents;
    taxCollectedCents += t.taxCollectedCents;
    expectedTaxCents += t.expectedTaxCents;
    if (t.expectedTaxCents > t.taxCollectedCents) {
      uncollectedExposureCents += t.expectedTaxCents - t.taxCollectedCents;
    }
  }

  // For EU/UK/INTL digital thresholds, B2B reverse-charge sales do not trigger B2C digital VAT registration
  const nexusRelevantSalesCents = rule.region === 'US' ? grossSalesCents : Math.max(0, grossSalesCents - reverseChargeSalesCents);
  const nexusRelevantTxCount = rule.region === 'US' ? txCount : txs.filter((t) => !t.reverseCharge).reduce((a, t) => a + (t.syntheticTxCount || 1), 0);

  const revenuePctBps =
    rule.thresholdCents > 0 ? Math.min(99999, Math.round((nexusRelevantSalesCents * 10000) / rule.thresholdCents)) : 0;
  const txPctBps =
    rule.txThreshold && rule.txThreshold > 0 ? Math.min(99999, Math.round((nexusRelevantTxCount * 10000) / rule.txThreshold)) : 0;

  let economicTriggered = false;
  let effectivePctBps = 0;

  if (rule.operator === 'NOMAD_EXEMPT') {
    economicTriggered = false;
    effectivePctBps = 0;
  } else if (rule.operator === 'IMMEDIATE_FIRST_SALE') {
    economicTriggered = nexusRelevantSalesCents > 0;
    effectivePctBps = economicTriggered ? 10000 : 0;
  } else if (rule.operator === 'AND') {
    economicTriggered = nexusRelevantSalesCents >= rule.thresholdCents && nexusRelevantTxCount >= rule.txThreshold;
    effectivePctBps = Math.min(revenuePctBps, txPctBps);
  } else if (rule.operator === 'OR') {
    economicTriggered =
      nexusRelevantSalesCents >= rule.thresholdCents ||
      (rule.txThreshold !== null && nexusRelevantTxCount >= rule.txThreshold);
    effectivePctBps = Math.max(revenuePctBps, txPctBps);
  } else {
    // REVENUE_ONLY
    economicTriggered = nexusRelevantSalesCents >= rule.thresholdCents;
    effectivePctBps = revenuePctBps;
  }

  const hasPhysicalNexus = Boolean(physical && physical.active);
  const nexusEstablished = hasPhysicalNexus || economicTriggered;
  const isRegistered = Boolean(reg && reg.status === 'ACTIVE');

  let status = 'SAFE';
  if (rule.operator === 'NOMAD_EXEMPT') {
    status = 'EXEMPT_NOMAD';
  } else if (isRegistered) {
    status = 'REGISTERED_ACTIVE';
  } else if (!rule.saasTaxable && taxableSalesCents === 0 && !hasPhysicalNexus) {
    status = 'SAFE_SAAS_EXEMPT';
  } else if (nexusEstablished) {
    status = 'THRESHOLD_EXCEEDED_UNREGISTERED';
  } else if (effectivePctBps >= 8000) {
    status = 'APPROACHING_80';
  }

  // Estimated statutory penalty + interest exposure (approx 15% on uncollected tax if unregistered + taxable)
  const estimatedPenaltyInterestCents =
    status === 'THRESHOLD_EXCEEDED_UNREGISTERED' && uncollectedExposureCents > 0
      ? Math.round((uncollectedExposureCents * 1500) / 10000)
      : 0;

  return {
    code,
    name: rule.name,
    region: rule.region,
    operator: rule.operator,
    lookback: rule.lookback,
    saasTaxable: rule.saasTaxable,
    rateBps: rule.rateBps,
    thresholdCents: rule.thresholdCents,
    txThreshold: rule.txThreshold,
    grossSalesCents,
    nexusRelevantSalesCents,
    taxableSalesCents,
    exemptSalesCents,
    reverseChargeSalesCents,
    txCount,
    nexusRelevantTxCount,
    revenuePctBps,
    txPctBps,
    effectivePctBps,
    economicTriggered,
    hasPhysicalNexus,
    physicalReason: hasPhysicalNexus ? physical.reason : null,
    nexusEstablished,
    isRegistered,
    registration: reg,
    taxCollectedCents,
    expectedTaxCents,
    uncollectedExposureCents,
    estimatedPenaltyInterestCents,
    totalExposureCents: uncollectedExposureCents + estimatedPenaltyInterestCents,
    status,
  };
}

function listAllNexusStatuses(state) {
  const codes = new Set(NEXUS_RULES.map((r) => r.code));
  for (const t of state.transactions) codes.add(t.jurisdictionCode);
  for (const k of Object.keys(state.registrations || {})) codes.add(k);
  for (const k of Object.keys(state.physicalNexus || {})) codes.add(k);

  const items = Array.from(codes).map((code) => evaluateJurisdictionNexus(state, code));
  const order = {
    THRESHOLD_EXCEEDED_UNREGISTERED: 0,
    APPROACHING_80: 1,
    REGISTERED_ACTIVE: 2,
    SAFE: 3,
    SAFE_SAAS_EXEMPT: 4,
    EXEMPT_NOMAD: 5,
  };
  items.sort((a, b) => {
    const diff = (order[a.status] ?? 9) - (order[b.status] ?? 9);
    if (diff !== 0) return diff;
    return b.grossSalesCents - a.grossSalesCents;
  });
  return items;
}

function isPeriodLocked(state, jurisdictionCode, periodKey) {
  return state.returns.some(
    (r) =>
      r.jurisdictionCode === jurisdictionCode &&
      r.periodKey === periodKey &&
      (r.status === 'LOCKED_FILED' || r.status === 'REMITTED')
  );
}

function derivePeriodKey(isoDate) {
  const d = new Date(isoDate || Date.now());
  const year = d.getUTCFullYear();
  const quarter = Math.floor(d.getUTCMonth() / 3) + 1;
  return `${year}-Q${quarter}`;
}

function recordSaleTransaction(state, input, actor) {
  if (!input || typeof input !== 'object') {
    const err = new Error('Transaction input required.');
    err.status = 400;
    err.code = 'INVALID_TRANSACTION';
    throw err;
  }
  const amountCents = Math.round(Number(input.amountCents));
  if (!Number.isFinite(amountCents) || amountCents < 0) {
    const err = new Error('amountCents must be a non-negative integer.');
    err.status = 400;
    err.code = 'INVALID_AMOUNT_CENTS';
    throw err;
  }

  // Idempotency guard by externalInvoiceId
  if (input.externalInvoiceId) {
    const existing = state.transactions.find((t) => t.externalInvoiceId === input.externalInvoiceId);
    if (existing) {
      return {
        idempotentReplay: true,
        transaction: existing,
        nexusStatus: evaluateJurisdictionNexus(state, existing.jurisdictionCode),
        nexusCertificate: null,
      };
    }
  }

  const buyerCountry = String(input.buyerCountry || 'US').toUpperCase();
  const buyerState = String(input.buyerState || '').toUpperCase();
  const sellerCountry = String(input.sellerCountry || state.workspace.homeCountry || 'US').toUpperCase();
  const buyerType = String(input.buyerType || 'B2B').toUpperCase();

  const preliminaryJurisdiction =
    buyerCountry === 'US'
      ? `US-${buyerState || 'UNKNOWN'}`
      : ['AT', 'BE', 'BG', 'CY', 'CZ', 'DE', 'DK', 'EE', 'EL', 'ES', 'FI', 'FR', 'HR', 'HU', 'IE', 'IT', 'LT', 'LU', 'LV', 'MT', 'NL', 'PL', 'PT', 'RO', 'SE', 'SI', 'SK'].includes(buyerCountry)
        ? `EU-${buyerCountry}`
        : buyerCountry;

  const periodKey = input.periodKey || derivePeriodKey(input.occurredAt);
  if (isPeriodLocked(state, preliminaryJurisdiction, periodKey)) {
    const err = new Error(`Tax period ${periodKey} for ${preliminaryJurisdiction} is LOCKED_FILED; backdated transactions are prohibited.`);
    err.status = 423;
    err.code = 'PERIOD_LOCKED';
    throw err;
  }

  const beforeNexus = evaluateJurisdictionNexus(state, preliminaryJurisdiction);
  const activeExemption = findActiveExemption(state, input.customerId, preliminaryJurisdiction);

  const calc = determineTaxTreatment({
    sellerCountry,
    buyerCountry,
    buyerState,
    buyerType,
    amountCents,
    taxIdType: input.taxIdType || '',
    taxId: input.taxId || '',
    hasValidExemptionCert: Boolean(activeExemption),
    exemptionCertId: activeExemption ? activeExemption.id : null,
    sellerRegisteredInJurisdiction: beforeNexus.isRegistered,
  });

  const taxCollectedCents =
    input.taxCollectedCents !== undefined && input.taxCollectedCents !== null
      ? Math.max(0, Math.round(Number(input.taxCollectedCents)))
      : calc.taxToCollectCents;

  const tx = {
    id: input.id || randomId('txn', 6),
    externalInvoiceId: input.externalInvoiceId || null,
    customerId: String(input.customerId || randomId('cust', 4)),
    customerName: String(input.customerName || 'Commercial Customer'),
    sellerCountry,
    buyerCountry,
    buyerState,
    buyerType,
    jurisdictionCode: calc.jurisdictionCode,
    periodKey,
    occurredAt: input.occurredAt || new Date().toISOString(),
    amountCents,
    taxableBaseCents: calc.taxableBaseCents,
    rateBps: calc.rateBps,
    expectedTaxCents: calc.expectedTaxCents,
    taxCollectedCents,
    varianceCents: taxCollectedCents - calc.expectedTaxCents,
    treatment: calc.treatment,
    regime: calc.regime,
    reverseCharge: calc.reverseCharge,
    invoiceLegend: calc.invoiceLegend,
    taxId: input.taxId || null,
    taxIdValid: calc.idValidation ? calc.idValidation.valid : null,
    exemptionCertId: activeExemption ? activeExemption.id : null,
    syntheticTxCount: Number.isInteger(input.syntheticTxCount) && input.syntheticTxCount > 0 ? input.syntheticTxCount : 1,
    recordedBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };

  state.transactions.push(tx);

  const afterNexus = evaluateJurisdictionNexus(state, tx.jurisdictionCode);
  let nexusCertificate = null;

  // Issue TXNX1 Ed25519 Determination Certificate when crossing 100% economic nexus threshold in a taxable jurisdiction
  if (afterNexus.saasTaxable && !beforeNexus.economicTriggered && afterNexus.economicTriggered) {
    nexusCertificate = signCertificate(state, 'TXNX1', {
      jurisdictionCode: afterNexus.code,
      jurisdictionName: afterNexus.name,
      triggeringTransactionId: tx.id,
      grossSalesCents: afterNexus.grossSalesCents,
      nexusRelevantSalesCents: afterNexus.nexusRelevantSalesCents,
      txCount: afterNexus.nexusRelevantTxCount,
      thresholdCents: afterNexus.thresholdCents,
      txThreshold: afterNexus.txThreshold,
      operator: afterNexus.operator,
      isRegistered: afterNexus.isRegistered,
      status: afterNexus.status,
    });
    appendAudit(state, {
      actor,
      action: 'ECONOMIC_NEXUS_THRESHOLD_CROSSED',
      resourceType: 'jurisdiction',
      resourceId: afterNexus.code,
      details: {
        certId: nexusCertificate.certId,
        nexusRelevantSalesCents: afterNexus.nexusRelevantSalesCents,
        txCount: afterNexus.nexusRelevantTxCount,
        isRegistered: afterNexus.isRegistered,
      },
    });
  }

  appendAudit(state, {
    actor,
    action: 'TAX_TRANSACTION_RECORDED',
    resourceType: 'transaction',
    resourceId: tx.id,
    details: {
      jurisdictionCode: tx.jurisdictionCode,
      periodKey: tx.periodKey,
      amountCents: tx.amountCents,
      expectedTaxCents: tx.expectedTaxCents,
      taxCollectedCents: tx.taxCollectedCents,
      treatment: tx.treatment,
    },
  });

  return {
    idempotentReplay: false,
    transaction: tx,
    nexusStatus: afterNexus,
    nexusCertificate,
  };
}

function registerJurisdiction(state, jurisdictionCode, { permitNumber, effectiveDate, filingFrequency = 'QUARTERLY' }, actor) {
  const code = String(jurisdictionCode || '').toUpperCase();
  if (!permitNumber || String(permitNumber).trim().length < 3) {
    const err = new Error('Registration permitNumber (>= 3 chars) is required.');
    err.status = 400;
    err.code = 'INVALID_PERMIT_NUMBER';
    throw err;
  }
  const record = {
    jurisdictionCode: code,
    permitNumber: String(permitNumber).trim(),
    effectiveDate: effectiveDate || new Date().toISOString(),
    filingFrequency: String(filingFrequency || 'QUARTERLY').toUpperCase(),
    status: 'ACTIVE',
    registeredBy: actorLabel(actor),
    registeredAt: new Date().toISOString(),
  };
  state.registrations[code] = record;
  appendAudit(state, {
    actor,
    action: 'TAX_JURISDICTION_REGISTERED',
    resourceType: 'jurisdiction',
    resourceId: code,
    details: { permitNumber: record.permitNumber, filingFrequency: record.filingFrequency },
  });
  return evaluateJurisdictionNexus(state, code);
}

function setPhysicalNexus(state, jurisdictionCode, { active = true, reason = 'Remote W-2 employee / office' }, actor) {
  const code = String(jurisdictionCode || '').toUpperCase();
  state.physicalNexus[code] = {
    jurisdictionCode: code,
    active: Boolean(active),
    reason: String(reason || ''),
    updatedBy: actorLabel(actor),
    updatedAt: new Date().toISOString(),
  };
  appendAudit(state, {
    actor,
    action: active ? 'PHYSICAL_NEXUS_ACTIVATED' : 'PHYSICAL_NEXUS_CLEARED',
    resourceType: 'jurisdiction',
    resourceId: code,
    details: { active: Boolean(active), reason: String(reason || '') },
  });
  return evaluateJurisdictionNexus(state, code);
}

module.exports = {
  NEXUS_RULES,
  getRule,
  evaluateJurisdictionNexus,
  listAllNexusStatuses,
  isPeriodLocked,
  derivePeriodKey,
  recordSaleTransaction,
  registerJurisdiction,
  setPhysicalNexus,
};
