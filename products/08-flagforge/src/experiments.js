/**
 * FlagForge A/B Experimentation & Frequentist Statistical Significance Engine (Zero-Dependency)
 *
 * Computes:
 * - Conversion rates, relative lift, absolute lift, standard errors
 * - Two-proportion Z-test & Pearson Chi-Squared (1 df) statistic
 * - Two-tailed p-value using high-precision Abramowitz & Stegun erfc approximation (max error < 1.5e-7)
 * - 95% / 99% / 90% Confidence Interval for lift
 * - Sample Ratio Mismatch (SRM) goodness-of-fit Chi-Squared detector (p < 0.001 alert)
 * - Statistical verdict: SIGNIFICANT_WIN, SIGNIFICANT_LOSS, INSUFFICIENT_SAMPLE, INCONCLUSIVE
 */

/**
 * Complementary error function erfc(x) via Abramowitz & Stegun 7.1.26.
 */
export function erfc(x) {
  const z = Math.abs(x);
  const t = 1 / (1 + 0.5 * z);
  const ans =
    t *
    Math.exp(
      -z * z -
        1.26551223 +
        t *
          (1.00002368 +
            t *
              (0.37409196 +
                t *
                  (0.09678418 +
                    t *
                      (-0.18628806 +
                        t *
                          (0.27886807 +
                            t * (-1.13520398 + t * (1.48851587 + t * (-0.82215223 + t * 0.17087277))))))))
    );
  return x >= 0 ? ans : 2 - ans;
}

/**
 * Standard normal cumulative distribution function Phi(z).
 */
export function normalCdf(z) {
  return 0.5 * erfc(-z / Math.SQRT2);
}

/**
 * Two-tailed p-value from a standard normal Z-score.
 */
export function zToTwoTailedPValue(z) {
  return Math.max(0, Math.min(1, erfc(Math.abs(z) / Math.SQRT2)));
}

/**
 * Approximate upper-tail p-value for Chi-Squared with k degrees of freedom.
 * Exact for df=1 (via erfc) and df=2 (exp(-x/2)); Wilson-Hilferty cube-root approximation for df >= 3.
 */
export function chiSquaredPValue(chi2, df = 1) {
  if (!Number.isFinite(chi2) || chi2 <= 0) return 1;
  if (df === 1) {
    return Math.max(0, Math.min(1, erfc(Math.sqrt(chi2 / 2))));
  }
  if (df === 2) {
    return Math.max(0, Math.min(1, Math.exp(-chi2 / 2)));
  }
  // Wilson-Hilferty transformation to standard normal
  const k = df;
  const z = (Math.pow(chi2 / k, 1 / 3) - (1 - 2 / (9 * k))) / Math.sqrt(2 / (9 * k));
  return Math.max(0, Math.min(1, 1 - normalCdf(z)));
}

function zCriticalForConfidence(confidenceLevel = 0.95) {
  if (confidenceLevel >= 0.99) return 2.575829;
  if (confidenceLevel >= 0.95) return 1.959964;
  return 1.644854; // 90%
}

/**
 * Computes Sample Ratio Mismatch (SRM) via Pearson Chi-Squared Goodness-of-Fit test.
 * Expected weights map: { variationKey: weight } (percentages or basis points).
 */
export function detectSampleRatioMismatch(observedCounts, expectedWeights) {
  const keys = Object.keys(expectedWeights || {});
  if (keys.length < 2) {
    return { checked: false, detected: false, chiSquared: 0, pValue: 1, totalObserved: 0 };
  }
  const totalWeight = keys.reduce((s, k) => s + Math.max(0, Number(expectedWeights[k]) || 0), 0);
  const totalObserved = keys.reduce((s, k) => s + Math.max(0, Number(observedCounts[k]) || 0), 0);
  if (totalWeight <= 0 || totalObserved < 20) {
    return { checked: false, detected: false, chiSquared: 0, pValue: 1, totalObserved };
  }

  let chi2 = 0;
  const breakdown = {};
  for (const k of keys) {
    const expectedRatio = (Number(expectedWeights[k]) || 0) / totalWeight;
    const expected = totalObserved * expectedRatio;
    const observed = Number(observedCounts[k]) || 0;
    if (expected > 0) {
      chi2 += Math.pow(observed - expected, 2) / expected;
    }
    breakdown[k] = {
      observed,
      expected: Number(expected.toFixed(2)),
      observedRatio: Number((observed / totalObserved).toFixed(4)),
      expectedRatio: Number(expectedRatio.toFixed(4))
    };
  }

  const df = keys.length - 1;
  const pValue = chiSquaredPValue(chi2, df);
  return {
    checked: true,
    detected: pValue < 0.001,
    chiSquared: Number(chi2.toFixed(4)),
    degreesOfFreedom: df,
    pValue: Number(pValue.toFixed(6)),
    totalObserved,
    breakdown
  };
}

/**
 * Two-proportion Z-test + 2x2 Pearson Chi-Squared comparing treatment vs control.
 */
export function compareVariantToControl(control, treatment, { confidenceLevel = 0.95, minSampleSize = 30 } = {}) {
  const n1 = Math.max(0, Number(control.exposures) || 0);
  const c1 = Math.max(0, Math.min(n1, Number(control.conversions) || 0));
  const n2 = Math.max(0, Number(treatment.exposures) || 0);
  const c2 = Math.max(0, Math.min(n2, Number(treatment.conversions) || 0));

  const p1 = n1 > 0 ? c1 / n1 : 0;
  const p2 = n2 > 0 ? c2 / n2 : 0;
  const absLift = p2 - p1;
  const relLift = p1 > 0 ? (p2 - p1) / p1 : p2 > 0 ? 1 : 0;

  if (n1 === 0 || n2 === 0) {
    return {
      controlRate: Number(p1.toFixed(6)),
      treatmentRate: Number(p2.toFixed(6)),
      absoluteLift: Number(absLift.toFixed(6)),
      relativeLiftPct: Number((relLift * 100).toFixed(2)),
      zScore: 0,
      chiSquared: 0,
      pValue: 1,
      confidenceInterval: [0, 0],
      significant: false,
      verdict: 'INSUFFICIENT_SAMPLE'
    };
  }

  const pPool = (c1 + c2) / (n1 + n2);
  const sePool = Math.sqrt(pPool * (1 - pPool) * (1 / n1 + 1 / n2));
  const zScore = sePool > 0 ? (p2 - p1) / sePool : 0;
  const chiSquared = zScore * zScore;
  const pValue = zToTwoTailedPValue(zScore);

  const seUnpooled = Math.sqrt((p1 * (1 - p1)) / n1 + (p2 * (1 - p2)) / n2);
  const zCrit = zCriticalForConfidence(confidenceLevel);
  const ciLow = absLift - zCrit * seUnpooled;
  const ciHigh = absLift + zCrit * seUnpooled;

  const alpha = 1 - confidenceLevel;
  const hasMinSample = n1 >= minSampleSize && n2 >= minSampleSize;
  const significant = hasMinSample && pValue < alpha;

  let verdict = 'INCONCLUSIVE';
  if (!hasMinSample) {
    verdict = 'INSUFFICIENT_SAMPLE';
  } else if (significant) {
    verdict = absLift > 0 ? 'SIGNIFICANT_WIN' : 'SIGNIFICANT_LOSS';
  }

  return {
    controlRate: Number(p1.toFixed(6)),
    treatmentRate: Number(p2.toFixed(6)),
    absoluteLift: Number(absLift.toFixed(6)),
    relativeLiftPct: Number((relLift * 100).toFixed(2)),
    zScore: Number(zScore.toFixed(4)),
    chiSquared: Number(chiSquared.toFixed(4)),
    pValue: Number(pValue.toFixed(6)),
    confidenceInterval: [Number(ciLow.toFixed(6)), Number(ciHigh.toFixed(6))],
    significant,
    verdict
  };
}

/**
 * Computes full experiment analytics from an experiment record and raw deduplicated exposures/conversions.
 */
export function analyzeExperiment(experiment, exposures = [], conversions = []) {
  const controlKey = experiment.controlVariation;
  const confidenceLevel = Number(experiment.confidenceLevel) || 0.95;
  const minSampleSize = Number(experiment.minSampleSize) || 30;

  // Deduplicate exposures per contextKey -> first assigned variation wins
  const assignedByUser = new Map();
  for (const exp of exposures) {
    if (!exp.contextKey || !exp.variationKey) continue;
    if (!assignedByUser.has(exp.contextKey)) {
      assignedByUser.set(exp.contextKey, exp.variationKey);
    }
  }

  // Deduplicate conversions per contextKey (only count users who were exposed to this experiment)
  const convertedUsers = new Set();
  const revenueByVariation = new Map();
  for (const conv of conversions) {
    if (!conv.contextKey) continue;
    if (experiment.metricKey && conv.metricKey && conv.metricKey !== experiment.metricKey) continue;
    const assignedVar = assignedByUser.get(conv.contextKey) || conv.variationKey;
    if (!assignedVar) continue;
    if (!assignedByUser.has(conv.contextKey)) {
      assignedByUser.set(conv.contextKey, assignedVar);
    }
    const dedupKey = `${conv.contextKey}:${assignedVar}`;
    if (!convertedUsers.has(dedupKey)) {
      convertedUsers.add(dedupKey);
    }
    const val = Number(conv.value) || 0;
    revenueByVariation.set(assignedVar, (revenueByVariation.get(assignedVar) || 0) + val);
  }

  // Aggregate counts per variation
  const variationKeys = new Set([controlKey, ...(experiment.variations || [])]);
  for (const v of assignedByUser.values()) variationKeys.add(v);

  const statsMap = {};
  const observedCounts = {};
  for (const vKey of variationKeys) {
    statsMap[vKey] = {
      variationKey: vKey,
      isControl: vKey === controlKey,
      exposures: 0,
      conversions: 0,
      totalValue: Number((revenueByVariation.get(vKey) || 0).toFixed(2)),
      conversionRate: 0
    };
    observedCounts[vKey] = 0;
  }

  for (const vKey of assignedByUser.values()) {
    statsMap[vKey].exposures += 1;
    observedCounts[vKey] += 1;
  }

  for (const entry of convertedUsers) {
    const idx = entry.lastIndexOf(':');
    const vKey = entry.slice(idx + 1);
    if (statsMap[vKey]) statsMap[vKey].conversions += 1;
  }

  for (const vKey of Object.keys(statsMap)) {
    const s = statsMap[vKey];
    s.conversionRate = s.exposures > 0 ? Number((s.conversions / s.exposures).toFixed(6)) : 0;
    s.conversionRatePct = Number((s.conversionRate * 100).toFixed(2));
    s.avgValuePerUser = s.exposures > 0 ? Number((s.totalValue / s.exposures).toFixed(2)) : 0;
  }

  const controlStats = statsMap[controlKey] || { exposures: 0, conversions: 0 };
  let recommendedWinner = null;
  let bestLift = 0;

  const variants = Object.values(statsMap).map((v) => {
    if (v.isControl) {
      return {
        ...v,
        comparison: {
          controlRate: v.conversionRate,
          treatmentRate: v.conversionRate,
          absoluteLift: 0,
          relativeLiftPct: 0,
          zScore: 0,
          chiSquared: 0,
          pValue: 1,
          confidenceInterval: [0, 0],
          significant: false,
          verdict: 'CONTROL_BASELINE'
        }
      };
    }
    const cmp = compareVariantToControl(controlStats, v, { confidenceLevel, minSampleSize });
    if (cmp.verdict === 'SIGNIFICANT_WIN' && cmp.absoluteLift > bestLift) {
      bestLift = cmp.absoluteLift;
      recommendedWinner = v.variationKey;
    }
    return { ...v, comparison: cmp };
  });

  const srm = detectSampleRatioMismatch(observedCounts, experiment.expectedWeights);
  const totalExposures = Object.values(observedCounts).reduce((a, b) => a + b, 0);
  const totalConversions = variants.reduce((a, v) => a + v.conversions, 0);

  return {
    experimentId: experiment.id,
    name: experiment.name,
    flagKey: experiment.flagKey,
    environment: experiment.environment,
    metricKey: experiment.metricKey,
    status: experiment.status,
    confidenceLevel,
    minSampleSize,
    totalExposures,
    totalConversions,
    srm,
    recommendedWinner: srm.detected ? null : recommendedWinner,
    winnerBlockedBySrm: Boolean(srm.detected && recommendedWinner),
    variants
  };
}
