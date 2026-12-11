/**
 * CronPulse Statistical Runtime Anomaly Detector & Output Assertion Engine.
 * Detects silent failures (duration spikes, suspiciously fast short-circuit runs,
 * hard bound violations, and stdout/stderr assertion failures).
 */

function percentile(sorted, p) {
  if (!sorted.length) return 0;
  if (sorted.length === 1) return sorted[0];
  const idx = (p / 100) * (sorted.length - 1);
  const lo = Math.floor(idx);
  const hi = Math.ceil(idx);
  if (lo === hi) return sorted[lo];
  return sorted[lo] + (sorted[hi] - sorted[lo]) * (idx - lo);
}

/**
 * Computes robust runtime distribution metrics from an array of positive durationMs values.
 */
export function computeDurationStats(durations) {
  const valid = (durations || [])
    .map(Number)
    .filter((n) => Number.isFinite(n) && n >= 0);

  if (valid.length === 0) {
    return {
      count: 0,
      minMs: 0,
      maxMs: 0,
      meanMs: 0,
      medianMs: 0,
      p95Ms: 0,
      p99Ms: 0,
      stdDevMs: 0,
      madMs: 0
    };
  }

  const sorted = [...valid].sort((a, b) => a - b);
  const count = sorted.length;
  const sum = sorted.reduce((acc, v) => acc + v, 0);
  const meanMs = sum / count;
  const medianMs = percentile(sorted, 50);
  const p95Ms = percentile(sorted, 95);
  const p99Ms = percentile(sorted, 99);

  const variance = count > 1
    ? sorted.reduce((acc, v) => acc + (v - meanMs) ** 2, 0) / (count - 1)
    : 0;
  const stdDevMs = Math.sqrt(variance);

  const absDevs = sorted.map((v) => Math.abs(v - medianMs)).sort((a, b) => a - b);
  const madMs = percentile(absDevs, 50);

  return {
    count,
    minMs: Math.round(sorted[0]),
    maxMs: Math.round(sorted[count - 1]),
    meanMs: Math.round(meanMs),
    medianMs: Math.round(medianMs),
    p95Ms: Math.round(p95Ms),
    p99Ms: Math.round(p99Ms),
    stdDevMs: Math.round(stdDevMs * 100) / 100,
    madMs: Math.round(madMs * 100) / 100
  };
}

/**
 * Evaluates a completed run's duration and output tail against monitor rules & historical baseline.
 * Returns { anomalous, anomalies: Array<{ type, severity, message, metric, baseline }>, baseline }.
 */
export function evaluateRunAnomalies(monitor, { durationMs, output = '' }, historicalDurations = []) {
  const anomalies = [];
  const cfg = monitor.anomalyConfig || {};
  const enabled = cfg.enabled !== false;
  const minSamples = Math.max(3, Number(cfg.minBaselineSamples) || 5);
  const spikeMultiplier = Math.max(1.2, Number(cfg.spikeMultiplier) || 2.5);
  const dropRatio = Math.min(0.8, Math.max(0.05, Number(cfg.dropRatio) || 0.25));
  const zThreshold = Math.max(2.0, Number(cfg.zScoreThreshold) || 3.0);

  const baseline = computeDurationStats(historicalDurations);
  const dur = Number(durationMs);

  // 1. Hard bounds always checked when configured
  if (Number.isFinite(dur) && dur >= 0) {
    if (monitor.maxDurationMs && dur > Number(monitor.maxDurationMs)) {
      anomalies.push({
        type: 'MAX_DURATION_EXCEEDED',
        severity: 'high',
        message: `Run duration ${dur}ms exceeded hard ceiling ${monitor.maxDurationMs}ms`,
        metric: dur,
        baseline: Number(monitor.maxDurationMs)
      });
    }
    if (monitor.minDurationMs && dur < Number(monitor.minDurationMs)) {
      anomalies.push({
        type: 'MIN_DURATION_VIOLATION',
        severity: 'high',
        message: `Run duration ${dur}ms fell below hard floor ${monitor.minDurationMs}ms (possible silent short-circuit)`,
        metric: dur,
        baseline: Number(monitor.minDurationMs)
      });
    }

    // 2. Statistical anomaly detection when enough baseline history exists
    if (enabled && baseline.count >= minSamples && baseline.medianMs > 0) {
      const p95Ceiling = Math.max(baseline.p95Ms * spikeMultiplier, baseline.medianMs + 500);
      const zScore = baseline.stdDevMs > 0 ? (dur - baseline.meanMs) / baseline.stdDevMs : 0;
      const modifiedZ = baseline.madMs > 0 ? (0.6745 * (dur - baseline.medianMs)) / baseline.madMs : 0;

      if (dur > p95Ceiling && (zScore >= zThreshold || modifiedZ >= zThreshold || dur > baseline.p95Ms * spikeMultiplier)) {
        anomalies.push({
          type: 'DURATION_SPIKE',
          severity: dur > baseline.p95Ms * (spikeMultiplier * 1.5) ? 'high' : 'medium',
          message: `Runtime spike detected: ${dur}ms vs p95 ${baseline.p95Ms}ms (median ${baseline.medianMs}ms, z=${zScore.toFixed(2)})`,
          metric: dur,
          baseline: baseline.p95Ms,
          zScore: Number(zScore.toFixed(2))
        });
      }

      // Suspiciously fast short-circuit (e.g., backup script exited 0 in 120ms when median is 45,000ms)
      if (baseline.medianMs >= 500 && dur < baseline.medianMs * dropRatio) {
        anomalies.push({
          type: 'DURATION_DROP',
          severity: 'high',
          message: `Suspiciously fast completion: ${dur}ms is ${(dur / baseline.medianMs * 100).toFixed(1)}% of median ${baseline.medianMs}ms (possible silent failure/empty dump)`,
          metric: dur,
          baseline: baseline.medianMs
        });
      }
    }
  }

  // 3. Output / log keyword assertions (safe bounded literal substring check, zero ReDoS risk)
  const text = String(output || '');
  if (monitor.expectedOutputKeyword && String(monitor.expectedOutputKeyword).trim()) {
    const kw = String(monitor.expectedOutputKeyword).trim();
    if (!text.toLowerCase().includes(kw.toLowerCase())) {
      anomalies.push({
        type: 'MISSING_EXPECTED_OUTPUT',
        severity: 'high',
        message: `Expected output keyword "${kw}" was not found in job output tail`,
        metric: text.length,
        baseline: kw
      });
    }
  }

  if (monitor.forbiddenOutputKeyword && String(monitor.forbiddenOutputKeyword).trim()) {
    const bad = String(monitor.forbiddenOutputKeyword).trim();
    if (text.toLowerCase().includes(bad.toLowerCase())) {
      anomalies.push({
        type: 'FORBIDDEN_OUTPUT_MATCH',
        severity: 'high',
        message: `Forbidden error signature "${bad}" appeared in job output tail`,
        metric: text.length,
        baseline: bad
      });
    }
  }

  return {
    anomalous: anomalies.length > 0,
    anomalies,
    baseline
  };
}
