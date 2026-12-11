'use strict';

const crypto = require('node:crypto');
const { appendAudit, signCertificate, sha256Hex, actorLabel } = require('./security');
const { roundDivBigInt } = require('./entity-engine');

const OECD_METHODS = new Set([
  'COST_PLUS',
  'TNMM_OM',
  'CUP_ROYALTY',
  'RESALE_PRICE',
  'PROFIT_SPLIT',
]);

// Deterministic linear interpolation quartile in exact integer bps (matches Excel PERCENTILE.INC / OECD standard)
function computePercentileBps(sorted, pNum, pDen) {
  const n = sorted.length;
  if (n === 0) return 0;
  if (n === 1) return sorted[0];
  // index = (n - 1) * pNum / pDen
  const scaled = (n - 1) * pNum;
  const lowerIdx = Math.floor(scaled / pDen);
  const rem = scaled % pDen;
  if (rem === 0 || lowerIdx >= n - 1) {
    return sorted[lowerIdx];
  }
  const lowerVal = sorted[lowerIdx];
  const upperVal = sorted[lowerIdx + 1];
  return lowerVal + roundDivBigInt(BigInt(upperVal - lowerVal) * BigInt(rem), BigInt(pDen));
}

function computeIqrStats(comparables) {
  const list = Array.isArray(comparables) ? comparables : [];
  const accepted = list.filter((c) => c && c.accepted !== false && Number.isInteger(c.pliBps));
  const rejected = list.filter((c) => !c || c.accepted === false);

  const sorted = accepted.map((c) => c.pliBps).sort((a, b) => a - b);
  if (sorted.length === 0) {
    return {
      totalCount: list.length,
      acceptedCount: 0,
      rejectedCount: rejected.length,
      minBps: 0,
      q1Bps: 0,
      medianBps: 0,
      q3Bps: 0,
      maxBps: 0,
      iqrSpreadBps: 0,
      validForSealing: false,
    };
  }

  const minBps = sorted[0];
  const maxBps = sorted[sorted.length - 1];
  const q1Bps = computePercentileBps(sorted, 1, 4);
  const medianBps = computePercentileBps(sorted, 1, 2);
  const q3Bps = computePercentileBps(sorted, 3, 4);

  return {
    totalCount: list.length,
    acceptedCount: sorted.length,
    rejectedCount: rejected.length,
    sortedPliBps: sorted,
    minBps,
    q1Bps,
    medianBps,
    q3Bps,
    maxBps,
    iqrSpreadBps: q3Bps - q1Bps,
    validForSealing: sorted.length >= 3,
  };
}

function isBenchmarkStale(benchmark, asOfIso = null) {
  const nowMs = asOfIso ? Date.parse(asOfIso) : Date.now();
  const validUntilMs = Date.parse(benchmark.validUntil || '');
  if (!Number.isNaN(validUntilMs)) {
    return nowMs > validUntilMs;
  }
  const studyMs = Date.parse(benchmark.studyDate || benchmark.createdAt || '');
  if (Number.isNaN(studyMs)) return true;
  // OECD 3-year fresh comparable search standard (1096 days)
  return nowMs - studyMs > 1096 * 86400 * 1000;
}

function evaluatePliAgainstBenchmark(actualPliBps, benchmark, baseUsdCents = 0, asOfIso = null) {
  const stats = benchmark.stats || computeIqrStats(benchmark.comparables);
  const stale = isBenchmarkStale(benchmark, asOfIso);
  const inIqr = actualPliBps >= stats.q1Bps && actualPliBps <= stats.q3Bps;
  let position = 'IN_IQR';
  let adjustmentToMedianBps = 0;
  let medianAdjustmentUsdCents = 0;

  if (actualPliBps < stats.q1Bps) {
    position = 'BELOW_Q1';
    adjustmentToMedianBps = stats.medianBps - actualPliBps;
    medianAdjustmentUsdCents = roundDivBigInt(BigInt(Math.trunc(baseUsdCents)) * BigInt(adjustmentToMedianBps), 10000n);
  } else if (actualPliBps > stats.q3Bps) {
    position = 'ABOVE_Q3';
    adjustmentToMedianBps = stats.medianBps - actualPliBps; // negative adjustment toward median
    medianAdjustmentUsdCents = roundDivBigInt(BigInt(Math.trunc(baseUsdCents)) * BigInt(adjustmentToMedianBps), 10000n);
  }

  return {
    benchmarkId: benchmark.id,
    benchmarkTitle: benchmark.title,
    method: benchmark.method,
    actualPliBps,
    q1Bps: stats.q1Bps,
    medianBps: stats.medianBps,
    q3Bps: stats.q3Bps,
    inIqr,
    position,
    stale,
    sealed: benchmark.status === 'SEALED',
    adjustmentToMedianBps,
    medianAdjustmentUsdCents,
    verdict: !inIqr ? 'OUT_OF_RANGE' : stale ? 'STALE_BENCHMARK' : 'ARMS_LENGTH',
  };
}

function createBenchmarkStudy(state, input, actor = 'system') {
  if (!Array.isArray(state.benchmarks)) state.benchmarks = [];
  const title = String(input.title || '').trim();
  const method = String(input.method || 'COST_PLUS').trim().toUpperCase();
  const databaseSource = String(input.databaseSource || 'Bureau van Dijk Orbis / TP Catalyst').trim();
  const region = String(input.region || 'GLOBAL').trim().toUpperCase();
  const studyDate = String(input.studyDate || new Date().toISOString().slice(0, 10)).trim();

  if (!title) {
    const err = new Error('Benchmark study title is required');
    err.status = 400;
    err.code = 'MISSING_BENCHMARK_TITLE';
    throw err;
  }
  if (!OECD_METHODS.has(method)) {
    const err = new Error(`Unsupported OECD method: ${method}`);
    err.status = 400;
    err.code = 'INVALID_OECD_METHOD';
    throw err;
  }

  const rawComparables = Array.isArray(input.comparables) ? input.comparables : [];
  const comparables = rawComparables.map((c, idx) => ({
    id: c.id || `cmp_${idx + 1}_${crypto.randomBytes(2).toString('hex')}`,
    name: String(c.name || `Comparable ${idx + 1}`).trim(),
    country: String(c.country || 'US').toUpperCase(),
    sicCode: String(c.sicCode || '7371').trim(),
    pliBps: Math.trunc(Number(c.pliBps)),
    accepted: c.accepted !== false,
    rejectionReason: c.accepted === false ? String(c.rejectionReason || 'Failed independence/functional screen') : null,
  }));

  const stats = computeIqrStats(comparables);
  if (!stats.validForSealing) {
    const err = new Error('At least 3 accepted comparables with integer pliBps are required for an OECD IQR study');
    err.status = 422;
    err.code = 'INSUFFICIENT_COMPARABLES';
    throw err;
  }

  const studyMs = Date.parse(studyDate);
  const validUntil =
    input.validUntil ||
    new Date((Number.isNaN(studyMs) ? Date.now() : studyMs) + 3 * 365 * 86400 * 1000).toISOString().slice(0, 10);

  const study = {
    id: input.id || `bm_${crypto.randomBytes(5).toString('hex')}`,
    title,
    method,
    pliMetric: String(input.pliMetric || (method === 'COST_PLUS' ? 'NET_COST_PLUS' : method === 'TNMM_OM' ? 'OPERATING_MARGIN' : 'ROYALTY_ON_SALES')).toUpperCase(),
    databaseSource,
    region,
    studyDate,
    validUntil,
    comparables,
    stats,
    comparablesSha256: sha256Hex(comparables),
    status: 'DRAFT',
    preparedBy: actorLabel(actor),
    sealedBy: null,
    sealedAt: null,
    sealCert: null,
    createdAt: new Date().toISOString(),
  };

  state.benchmarks.push(study);
  appendAudit(state, {
    action: 'benchmark.created',
    actor,
    targetId: study.id,
    details: {
      title: study.title,
      method: study.method,
      acceptedCount: stats.acceptedCount,
      q1Bps: stats.q1Bps,
      medianBps: stats.medianBps,
      q3Bps: stats.q3Bps,
    },
  });
  return study;
}

function sealBenchmarkStudy(state, benchmarkId, actor = 'system', notes = '') {
  const study = (state.benchmarks || []).find((b) => b.id === benchmarkId);
  if (!study) {
    const err = new Error(`Benchmark study not found: ${benchmarkId}`);
    err.status = 404;
    err.code = 'BENCHMARK_NOT_FOUND';
    throw err;
  }
  const reviewer = actorLabel(actor);
  // Strict Separation of Duties (SoD): Reviewer cannot be the Preparer
  if (study.preparedBy && reviewer === study.preparedBy) {
    const err = new Error('Dual-control Separation of Duties violation: benchmark preparer cannot self-seal study');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }
  if (!study.stats || !study.stats.validForSealing) {
    const err = new Error('Cannot seal benchmark study with fewer than 3 accepted comparables');
    err.status = 422;
    err.code = 'INSUFFICIENT_COMPARABLES';
    throw err;
  }

  const cert = signCertificate(state, 'TPBM1', {
    benchmarkId: study.id,
    title: study.title,
    method: study.method,
    pliMetric: study.pliMetric,
    databaseSource: study.databaseSource,
    acceptedCount: study.stats.acceptedCount,
    q1Bps: study.stats.q1Bps,
    medianBps: study.stats.medianBps,
    q3Bps: study.stats.q3Bps,
    studyDate: study.studyDate,
    validUntil: study.validUntil,
    comparablesSha256: study.comparablesSha256,
    preparedBy: study.preparedBy,
    sealedBy: reviewer,
    notes: String(notes || 'OECD 2022 IQR study independently reviewed and sealed'),
  });

  study.status = 'SEALED';
  study.sealedBy = reviewer;
  study.sealedAt = cert.issuedAt;
  study.sealCert = cert;

  appendAudit(state, {
    action: 'benchmark.sealed',
    actor,
    targetId: study.id,
    details: { kid: cert.kid, q1Bps: study.stats.q1Bps, medianBps: study.stats.medianBps, q3Bps: study.stats.q3Bps },
  });
  return study;
}

module.exports = {
  OECD_METHODS,
  computePercentileBps,
  computeIqrStats,
  isBenchmarkStale,
  evaluatePliAgainstBenchmark,
  createBenchmarkStudy,
  sealBenchmarkStudy,
};
