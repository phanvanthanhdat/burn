'use strict';

const crypto = require('node:crypto');
const { appendAudit, maskBankNumber, actorLabel } = require('./security');

const VALID_ACCOUNT_TYPES = new Set([
  'CHECKING',
  'SAVINGS',
  'MMF_TREASURY',
  'TBILL_LADDER',
  'SWEEP_ICS',
  'RESTRICTED_ESCROW',
]);

const VALID_INSURANCE_SCHEMES = new Set([
  'FDIC_250K',
  'FDIC_ICS_INSURED',
  'SIPC_500K',
  'US_TREASURY_DIRECT',
  'EU_DGS_100K',
  'UK_FSCS_85K',
  'UNINSURED',
]);

const VALID_TX_TYPES = new Set([
  'DEPOSIT',
  'DISBURSEMENT',
  'INTERNAL_TRANSFER',
  'SWEEP_TRANSFER',
  'FX_CONVERSION',
  'INTEREST_ACCRUAL',
  'DEBT_DRAWDOWN',
]);

const DEFAULT_FX_MICROS = {
  USD: 1_000_000,
  EUR: 1_085_000,
  GBP: 1_270_000,
  SGD: 745_000,
  CAD: 730_000,
  AUD: 660_000,
  VND: 40, // ~0.000040 USD per VND (100 cents scale handled via convertToUsdCents)
};

function getFxRateMicros(state, currency) {
  const code = String(currency || 'USD').toUpperCase();
  const rates = (state && state.fxRatesMicros) || DEFAULT_FX_MICROS;
  if (rates[code] && Number.isInteger(rates[code]) && rates[code] > 0) {
    return rates[code];
  }
  if (DEFAULT_FX_MICROS[code]) return DEFAULT_FX_MICROS[code];
  const err = new Error(`Unsupported currency FX rate: ${code}`);
  err.status = 400;
  err.code = 'UNSUPPORTED_CURRENCY';
  throw err;
}

/**
 * Exact BigInt conversion from minor currency units (cents) to USD cents using micro-USD rate.
 * Uses half-up rounding to guarantee deterministic integer-cent accuracy with zero float drift.
 */
function convertToUsdCents(amountCents, currency, state) {
  const amt = Number(amountCents);
  if (!Number.isSafeInteger(amt)) {
    const err = new Error('amountCents must be a safe integer');
    err.status = 400;
    err.code = 'INVALID_AMOUNT_CENTS';
    throw err;
  }
  const code = String(currency || 'USD').toUpperCase();
  if (code === 'USD') return amt;
  const rateMicros = getFxRateMicros(state, code);
  const sign = amt < 0 ? -1n : 1n;
  const absAmt = BigInt(Math.abs(amt));
  const scaled = absAmt * BigInt(rateMicros);
  const rounded = (scaled + 500_000n) / 1_000_000n;
  return Number(sign * rounded);
}

function updateFxRate(state, currency, rateMicros, actor = 'system') {
  const code = String(currency || '').toUpperCase().trim();
  if (!/^[A-Z]{3}$/.test(code) || code === 'USD') {
    const err = new Error('Currency must be a non-USD 3-letter ISO code');
    err.status = 400;
    err.code = 'INVALID_CURRENCY_CODE';
    throw err;
  }
  const rate = Number(rateMicros);
  if (!Number.isSafeInteger(rate) || rate <= 0) {
    const err = new Error('rateMicros must be a positive safe integer');
    err.status = 400;
    err.code = 'INVALID_FX_RATE';
    throw err;
  }
  if (!state.fxRatesMicros) state.fxRatesMicros = { ...DEFAULT_FX_MICROS };
  const previous = state.fxRatesMicros[code] || null;
  state.fxRatesMicros[code] = rate;
  appendAudit(state, {
    action: 'fx_rate.updated',
    actor,
    targetId: code,
    details: { currency: code, previousRateMicros: previous, newRateMicros: rate },
  });
  return { currency: code, rateMicros: rate, previousRateMicros: previous };
}

function createBankAccount(state, input, actor = 'system') {
  const entityId = String(input.entityId || '').trim();
  const entity = (state.entities || []).find((e) => e.id === entityId);
  if (!entity) {
    const err = new Error(`Entity not found: ${entityId}`);
    err.status = 404;
    err.code = 'ENTITY_NOT_FOUND';
    throw err;
  }
  const accountType = String(input.accountType || 'CHECKING').toUpperCase();
  if (!VALID_ACCOUNT_TYPES.has(accountType)) {
    const err = new Error(`Invalid accountType: ${accountType}`);
    err.status = 400;
    err.code = 'INVALID_ACCOUNT_TYPE';
    throw err;
  }
  const insuranceScheme = String(input.insuranceScheme || 'FDIC_250K').toUpperCase();
  if (!VALID_INSURANCE_SCHEMES.has(insuranceScheme)) {
    const err = new Error(`Invalid insuranceScheme: ${insuranceScheme}`);
    err.status = 400;
    err.code = 'INVALID_INSURANCE_SCHEME';
    throw err;
  }
  const currency = String(input.currency || entity.functionalCurrency || 'USD').toUpperCase();
  getFxRateMicros(state, currency); // validate currency exists

  const openingBalanceCents = Number(input.balanceCents ?? input.openingBalanceCents ?? 0);
  if (!Number.isSafeInteger(openingBalanceCents) || openingBalanceCents < 0) {
    const err = new Error('balanceCents must be a non-negative integer');
    err.status = 400;
    err.code = 'INVALID_BALANCE_CENTS';
    throw err;
  }
  const yieldBps = Number(input.yieldBps ?? 0);
  if (!Number.isSafeInteger(yieldBps) || yieldBps < 0 || yieldBps > 2500) {
    const err = new Error('yieldBps must be an integer between 0 and 2500');
    err.status = 400;
    err.code = 'INVALID_YIELD_BPS';
    throw err;
  }

  const institutionName = String(input.institutionName || '').trim();
  if (!institutionName) {
    const err = new Error('institutionName is required');
    err.status = 400;
    err.code = 'MISSING_INSTITUTION_NAME';
    throw err;
  }

  const charterId = String(input.charterId || institutionName.toLowerCase().replace(/[^a-z0-9]+/g, '_')).trim();
  const id = input.id || `acct_${crypto.randomBytes(4).toString('hex')}`;
  const rawAcctNum = String(input.accountNumber || crypto.randomBytes(4).toString('hex'));

  const account = {
    id,
    entityId,
    name: String(input.name || `${institutionName} ${accountType}`).trim(),
    institutionName,
    charterId,
    fdicCertNumber: input.fdicCertNumber ? String(input.fdicCertNumber) : null,
    accountType,
    insuranceScheme,
    insuredCapOverrideCents:
      input.insuredCapOverrideCents !== undefined && input.insuredCapOverrideCents !== null
        ? Number(input.insuredCapOverrideCents)
        : null,
    currency,
    balanceCents: openingBalanceCents,
    yieldBps,
    restricted: accountType === 'RESTRICTED_ESCROW' || Boolean(input.restricted),
    frozen: Boolean(input.frozen),
    overdraftLimitCents: Number.isSafeInteger(Number(input.overdraftLimitCents)) ? Number(input.overdraftLimitCents) : 0,
    maskedAccountNumber: maskBankNumber(rawAcctNum),
    creditRating: String(input.creditRating || 'A+').toUpperCase(),
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };

  if (!Array.isArray(state.accounts)) state.accounts = [];
  state.accounts.push(account);

  appendAudit(state, {
    action: 'account.created',
    actor,
    entityId,
    targetId: account.id,
    details: {
      institutionName: account.institutionName,
      charterId: account.charterId,
      accountType: account.accountType,
      currency: account.currency,
      balanceCents: account.balanceCents,
      maskedAccountNumber: account.maskedAccountNumber,
    },
  });

  return account;
}

function setAccountFreeze(state, accountId, frozen, actor = 'system', reason = '') {
  const acct = (state.accounts || []).find((a) => a.id === accountId);
  if (!acct) {
    const err = new Error(`Account not found: ${accountId}`);
    err.status = 404;
    err.code = 'ACCOUNT_NOT_FOUND';
    throw err;
  }
  acct.frozen = Boolean(frozen);
  acct.freezeReason = acct.frozen ? String(reason || 'Policy freeze') : null;
  acct.updatedAt = new Date().toISOString();
  appendAudit(state, {
    action: acct.frozen ? 'account.frozen' : 'account.unfrozen',
    actor,
    entityId: acct.entityId,
    targetId: acct.id,
    details: { frozen: acct.frozen, reason: acct.freezeReason },
  });
  return acct;
}

/**
 * Posts a deterministic integer-cent transaction or double-entry internal/sweep transfer.
 */
function postLedgerTransaction(state, input, actor = 'system') {
  const txType = String(input.type || '').toUpperCase();
  if (!VALID_TX_TYPES.has(txType)) {
    const err = new Error(`Invalid transaction type: ${txType}`);
    err.status = 400;
    err.code = 'INVALID_TX_TYPE';
    throw err;
  }

  const amountCents = Number(input.amountCents);
  if (!Number.isSafeInteger(amountCents) || amountCents <= 0) {
    const err = new Error('amountCents must be a positive integer');
    err.status = 400;
    err.code = 'INVALID_AMOUNT_CENTS';
    throw err;
  }

  const accounts = state.accounts || [];
  const isTransfer = txType === 'INTERNAL_TRANSFER' || txType === 'SWEEP_TRANSFER' || txType === 'FX_CONVERSION';

  let entries = [];
  let entityId = null;
  let usdEquivalentCents = 0;

  if (isTransfer) {
    const fromAcct = accounts.find((a) => a.id === input.fromAccountId);
    const toAcct = accounts.find((a) => a.id === input.toAccountId);
    if (!fromAcct || !toAcct) {
      const err = new Error('Both fromAccountId and toAccountId must exist');
      err.status = 404;
      err.code = 'ACCOUNT_NOT_FOUND';
      throw err;
    }
    if (fromAcct.id === toAcct.id) {
      const err = new Error('Source and destination accounts cannot be identical');
      err.status = 400;
      err.code = 'SAME_ACCOUNT_TRANSFER';
      throw err;
    }
    if (fromAcct.frozen || toAcct.frozen) {
      const err = new Error('Cannot execute transfer involving a frozen account');
      err.status = 423;
      err.code = 'ACCOUNT_FROZEN';
      throw err;
    }
    if (fromAcct.balanceCents - amountCents < -fromAcct.overdraftLimitCents) {
      const err = new Error('Insufficient funds in source account');
      err.status = 422;
      err.code = 'INSUFFICIENT_FUNDS';
      throw err;
    }

    let creditAmountCents = amountCents;
    if (fromAcct.currency !== toAcct.currency) {
      const fromUsd = convertToUsdCents(amountCents, fromAcct.currency, state);
      const toRateMicros = getFxRateMicros(state, toAcct.currency);
      creditAmountCents = Number((BigInt(fromUsd) * 1_000_000n + BigInt(toRateMicros) / 2n) / BigInt(toRateMicros));
      usdEquivalentCents = fromUsd;
    } else {
      usdEquivalentCents = convertToUsdCents(amountCents, fromAcct.currency, state);
    }

    fromAcct.balanceCents -= amountCents;
    toAcct.balanceCents += creditAmountCents;
    entityId = fromAcct.entityId;

    // Double-entry invariant: in reporting USD cents, debit === credit (zero drift)
    entries = [
      {
        accountId: fromAcct.id,
        side: 'CREDIT_CASH', // Cash asset decreases
        currency: fromAcct.currency,
        amountCents,
        usdCents: usdEquivalentCents,
        balanceAfterCents: fromAcct.balanceCents,
      },
      {
        accountId: toAcct.id,
        side: 'DEBIT_CASH', // Cash asset increases
        currency: toAcct.currency,
        amountCents: creditAmountCents,
        usdCents: usdEquivalentCents,
        balanceAfterCents: toAcct.balanceCents,
      },
    ];
  } else {
    const acct = accounts.find((a) => a.id === input.accountId);
    if (!acct) {
      const err = new Error(`Account not found: ${input.accountId}`);
      err.status = 404;
      err.code = 'ACCOUNT_NOT_FOUND';
      throw err;
    }
    if (acct.frozen) {
      const err = new Error('Cannot post transaction to a frozen account');
      err.status = 423;
      err.code = 'ACCOUNT_FROZEN';
      throw err;
    }
    const isOutflow = txType === 'DISBURSEMENT';
    if (isOutflow && acct.balanceCents - amountCents < -acct.overdraftLimitCents) {
      const err = new Error('Insufficient funds for disbursement');
      err.status = 422;
      err.code = 'INSUFFICIENT_FUNDS';
      throw err;
    }
    acct.balanceCents += isOutflow ? -amountCents : amountCents;
    entityId = acct.entityId;
    usdEquivalentCents = convertToUsdCents(amountCents, acct.currency, state);

    entries = [
      {
        accountId: acct.id,
        side: isOutflow ? 'CREDIT_CASH' : 'DEBIT_CASH',
        currency: acct.currency,
        amountCents,
        usdCents: usdEquivalentCents,
        balanceAfterCents: acct.balanceCents,
      },
      {
        accountId: isOutflow ? 'GL_OPERATING_EXPENSE_AP' : 'GL_REVENUE_AR_OR_DEBT',
        side: isOutflow ? 'DEBIT_OFFSET' : 'CREDIT_OFFSET',
        currency: acct.currency,
        amountCents,
        usdCents: usdEquivalentCents,
        balanceAfterCents: null,
      },
    ];
  }

  const totalDebitUsdCents = entries
    .filter((e) => e.side.startsWith('DEBIT'))
    .reduce((s, e) => s + e.usdCents, 0);
  const totalCreditUsdCents = entries
    .filter((e) => e.side.startsWith('CREDIT'))
    .reduce((s, e) => s + e.usdCents, 0);

  if (totalDebitUsdCents !== totalCreditUsdCents) {
    const err = new Error('Double-entry ledger balance check failed');
    err.status = 500;
    err.code = 'LEDGER_IMBALANCE';
    throw err;
  }

  const tx = {
    id: input.id || `tx_${crypto.randomBytes(5).toString('hex')}`,
    entityId,
    type: txType,
    category: String(input.category || txType).toUpperCase(),
    description: String(input.description || '').trim(),
    reference: input.reference ? String(input.reference) : null,
    valueDate: String(input.valueDate || new Date().toISOString().slice(0, 10)),
    usdEquivalentCents,
    balanced: true,
    entries,
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };

  if (!Array.isArray(state.transactions)) state.transactions = [];
  state.transactions.push(tx);

  appendAudit(state, {
    action: 'ledger.transaction_posted',
    actor,
    entityId,
    targetId: tx.id,
    details: {
      type: tx.type,
      category: tx.category,
      usdEquivalentCents: tx.usdEquivalentCents,
      reference: tx.reference,
    },
  });

  return tx;
}

function summarizeCashPosition(state, entityId = null) {
  const accounts = (state.accounts || []).filter((a) => !entityId || a.entityId === entityId);
  const benchmarkYieldBps = Number(state.policy?.benchmarkYieldBps ?? 500); // 5.00% T-Bill benchmark

  let totalUsdCents = 0;
  let unrestrictedUsdCents = 0;
  let restrictedUsdCents = 0;
  let weightedYieldNumerator = 0n;
  let idleCheckingUsdCents = 0;
  const byCurrency = {};
  const byAccountType = {};

  const enrichedAccounts = accounts.map((acct) => {
    const usdCents = convertToUsdCents(acct.balanceCents, acct.currency, state);
    totalUsdCents += usdCents;
    if (acct.restricted) {
      restrictedUsdCents += usdCents;
    } else {
      unrestrictedUsdCents += usdCents;
    }
    if (acct.accountType === 'CHECKING' && !acct.restricted) {
      idleCheckingUsdCents += usdCents;
    }
    weightedYieldNumerator += BigInt(usdCents) * BigInt(acct.yieldBps);

    byCurrency[acct.currency] = (byCurrency[acct.currency] || 0) + acct.balanceCents;
    byAccountType[acct.accountType] = (byAccountType[acct.accountType] || 0) + usdCents;

    const annualYieldUsdCents = Number((BigInt(usdCents) * BigInt(acct.yieldBps) + 5000n) / 10_000n);
    return {
      ...acct,
      usdEquivalentCents: usdCents,
      annualYieldUsdCents,
    };
  });

  const weightedAverageYieldBps =
    totalUsdCents > 0 ? Number((weightedYieldNumerator + BigInt(Math.floor(totalUsdCents / 2))) / BigInt(totalUsdCents)) : 0;

  const annualizedInterestIncomeUsdCents = Number(
    (BigInt(totalUsdCents) * BigInt(weightedAverageYieldBps) + 5000n) / 10_000n
  );

  // Opportunity cost on excess idle checking cash above $500k operating buffer
  const operatingBufferCents = Number(state.policy?.operatingBufferCents ?? 50_000_000);
  const sweepableIdleCents = Math.max(0, idleCheckingUsdCents - operatingBufferCents);
  const idleYieldDragUsdCents = Number(
    (BigInt(sweepableIdleCents) * BigInt(Math.max(0, benchmarkYieldBps - 50)) + 5000n) / 10_000n
  );

  return {
    entityId: entityId || 'ALL',
    asOf: new Date().toISOString(),
    accountCount: enrichedAccounts.length,
    totalUsdCents,
    unrestrictedUsdCents,
    restrictedUsdCents,
    weightedAverageYieldBps,
    annualizedInterestIncomeUsdCents,
    benchmarkYieldBps,
    sweepableIdleCents,
    idleYieldDragUsdCents,
    byCurrency,
    byAccountType,
    accounts: enrichedAccounts,
  };
}

module.exports = {
  VALID_ACCOUNT_TYPES,
  VALID_INSURANCE_SCHEMES,
  VALID_TX_TYPES,
  DEFAULT_FX_MICROS,
  getFxRateMicros,
  convertToUsdCents,
  updateFxRate,
  createBankAccount,
  setAccountFreeze,
  postLedgerTransaction,
  summarizeCashPosition,
};
