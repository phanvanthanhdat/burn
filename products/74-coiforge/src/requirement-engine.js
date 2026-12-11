'use strict';

const crypto = require('node:crypto');
const { appendAudit, sha256Hex, actorLabel } = require('./security');
const { COVERAGE_LINES, ISO_ENDORSEMENTS, isValidAmBestRating } = require('./carrier-engine');

function formatUsdCents(cents) {
  const bi = BigInt(Math.round(Number(cents || 0)));
  const neg = bi < 0n;
  const abs = neg ? -bi : bi;
  const dollars = abs / 100n;
  const rem = abs % 100n;
  const dStr = dollars.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  return `${neg ? '-' : ''}$${dStr}.${rem.toString().padStart(2, '0')}`;
}

/**
 * Zero-eval static policy linter for COI insurance requirement templates.
 * Blocks unsafe/contradictory coverage definitions before activation.
 */
function lintRequirementTemplate(input) {
  const errors = [];
  const warnings = [];

  if (!input || typeof input !== 'object') {
    return { valid: false, errors: [{ code: 'INVALID_TEMPLATE_OBJECT', message: 'Template must be an object' }], warnings };
  }

  const name = String(input.name || '').trim();
  if (!name) {
    errors.push({ code: 'MISSING_TEMPLATE_NAME', message: 'Template name is required' });
  }

  const minAmBestRating = String(input.minAmBestRating || 'A-').trim().toUpperCase();
  if (!isValidAmBestRating(minAmBestRating) || minAmBestRating === 'NR') {
    errors.push({
      code: 'INVALID_AM_BEST_FLOOR',
      message: `Minimum AM Best rating floor must be a valid rated code (got ${input.minAmBestRating})`,
    });
  }

  const lines = Array.isArray(input.requiredLines) ? input.requiredLines : [];
  if (lines.length === 0) {
    errors.push({ code: 'NO_REQUIRED_LINES', message: 'Template must define at least one required coverage line' });
  }

  const seenLines = new Set();
  for (const rule of lines) {
    const code = String((rule && rule.line) || '').trim().toUpperCase();
    if (!COVERAGE_LINES[code]) {
      errors.push({ code: 'UNKNOWN_COVERAGE_LINE', message: `Unsupported coverage line: ${code}` });
      continue;
    }
    if (seenLines.has(code)) {
      errors.push({ code: 'DUPLICATE_COVERAGE_LINE', message: `Duplicate coverage line rule: ${code}` });
      continue;
    }
    seenLines.add(code);

    const perOcc = Number(rule.minPerOccurrenceCents);
    const agg = Number(rule.minAggregateCents);
    const maxDed = rule.maxDeductibleCents !== undefined && rule.maxDeductibleCents !== null ? Number(rule.maxDeductibleCents) : null;

    if (!Number.isSafeInteger(perOcc) || perOcc <= 0) {
      errors.push({ code: 'INVALID_PER_OCCURRENCE_CENTS', message: `${code}: minPerOccurrenceCents must be a positive safe integer` });
    }
    if (!Number.isSafeInteger(agg) || agg <= 0) {
      errors.push({ code: 'INVALID_AGGREGATE_CENTS', message: `${code}: minAggregateCents must be a positive safe integer` });
    }
    if (Number.isSafeInteger(perOcc) && Number.isSafeInteger(agg) && agg < perOcc) {
      errors.push({
        code: 'AGGREGATE_BELOW_OCCURRENCE',
        message: `${code}: minAggregateCents (${agg}) cannot be less than minPerOccurrenceCents (${perOcc})`,
      });
    }
    if (maxDed !== null && (!Number.isSafeInteger(maxDed) || maxDed < 0)) {
      errors.push({ code: 'INVALID_MAX_DEDUCTIBLE_CENTS', message: `${code}: maxDeductibleCents must be a non-negative safe integer` });
    }
    if (maxDed !== null && Number.isSafeInteger(perOcc) && maxDed >= perOcc) {
      warnings.push({ code: 'DEDUCTIBLE_EQUALS_OR_EXCEEDS_LIMIT', message: `${code}: maxDeductibleCents >= minPerOccurrenceCents` });
    }
  }

  const endorsements = Array.isArray(input.requiredEndorsements) ? input.requiredEndorsements : [];
  for (const end of endorsements) {
    const code = String(end || '').trim().toUpperCase();
    if (!ISO_ENDORSEMENTS[code]) {
      errors.push({ code: 'UNKNOWN_ISO_ENDORSEMENT', message: `Unsupported ISO endorsement code: ${code}` });
    }
  }

  const cureWindowDays = input.cureWindowDays !== undefined ? Number(input.cureWindowDays) : 15;
  if (!Number.isInteger(cureWindowDays) || cureWindowDays < 1 || cureWindowDays > 90) {
    errors.push({ code: 'INVALID_CURE_WINDOW', message: 'cureWindowDays must be an integer between 1 and 90' });
  }

  const rawStr = JSON.stringify(input);
  if (/\beval\s*\(|new\s+Function|__proto__|constructor\s*:/i.test(rawStr)) {
    errors.push({ code: 'UNSAFE_EXPRESSION_BLOCKED', message: 'Executable expressions are prohibited in requirement templates' });
  }

  return {
    valid: errors.length === 0,
    errors,
    warnings,
  };
}

function createRequirementTemplate(state, input, actor = 'system') {
  const lint = lintRequirementTemplate(input);
  if (!lint.valid) {
    const err = new Error(`Template lint failed: ${lint.errors.map((e) => e.code).join(', ')}`);
    err.status = 409;
    err.code = 'TEMPLATE_LINT_BLOCKED';
    err.details = lint;
    throw err;
  }

  if (!Array.isArray(state.templates)) state.templates = [];
  const id = input.id || `tpl_${crypto.randomBytes(4).toString('hex')}`;
  const normalized = {
    id,
    name: String(input.name).trim(),
    riskTier: String(input.riskTier || 'TIER_2_STANDARD').trim().toUpperCase(),
    description: String(input.description || '').trim(),
    minAmBestRating: String(input.minAmBestRating || 'A-').trim().toUpperCase(),
    requireAdmittedCarrier: Boolean(input.requireAdmittedCarrier),
    allowUmbrellaStacking: input.allowUmbrellaStacking !== false,
    requireExactCertHolder: input.requireExactCertHolder !== false,
    requireClaimsMadeRetroContinuity: input.requireClaimsMadeRetroContinuity !== false,
    cureWindowDays: Number(input.cureWindowDays || 15),
    requiredLines: input.requiredLines.map((r) => ({
      line: String(r.line).trim().toUpperCase(),
      minPerOccurrenceCents: Number(r.minPerOccurrenceCents),
      minAggregateCents: Number(r.minAggregateCents),
      maxDeductibleCents: r.maxDeductibleCents !== undefined && r.maxDeductibleCents !== null ? Number(r.maxDeductibleCents) : null,
      requireStatutory: Boolean(r.requireStatutory),
    })),
    requiredEndorsements: (input.requiredEndorsements || []).map((e) => String(e).trim().toUpperCase()),
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };
  normalized.templateSha256 = sha256Hex({
    riskTier: normalized.riskTier,
    minAmBestRating: normalized.minAmBestRating,
    requireAdmittedCarrier: normalized.requireAdmittedCarrier,
    allowUmbrellaStacking: normalized.allowUmbrellaStacking,
    requireExactCertHolder: normalized.requireExactCertHolder,
    requireClaimsMadeRetroContinuity: normalized.requireClaimsMadeRetroContinuity,
    requiredLines: normalized.requiredLines,
    requiredEndorsements: normalized.requiredEndorsements,
  });

  state.templates.push(normalized);
  appendAudit(state, {
    action: 'template.created',
    actor,
    targetId: normalized.id,
    details: { name: normalized.name, riskTier: normalized.riskTier, templateSha256: normalized.templateSha256 },
  });
  return normalized;
}

module.exports = {
  formatUsdCents,
  lintRequirementTemplate,
  createRequirementTemplate,
};
