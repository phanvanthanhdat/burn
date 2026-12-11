'use strict';

const crypto = require('node:crypto');
const { appendAudit, sha256Hex, signCertificate, actorLabel } = require('./security');
const { COVERAGE_LINES, ISO_ENDORSEMENTS, findCarrierByNaic, meetsAmBestFloor, isValidNaic } = require('./carrier-engine');
const { formatUsdCents } = require('./requirement-engine');

function normalizeHolderName(name) {
  return String(name || '')
    .toLowerCase()
    .replace(/[.,]/g, '')
    .replace(/\s+/g, ' ')
    .trim();
}

function parseUtcDate(dateStr) {
  if (typeof dateStr !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(dateStr.trim())) {
    return null;
  }
  const ms = Date.parse(`${dateStr.trim()}T00:00:00.000Z`);
  return Number.isFinite(ms) ? ms : null;
}

function todayUtcDateString() {
  return new Date().toISOString().slice(0, 10);
}

function daysBetweenUtc(fromDateStr, toDateStr) {
  const a = parseUtcDate(fromDateStr);
  const b = parseUtcDate(toDateStr);
  if (a === null || b === null) return null;
  return Math.floor((b - a) / 86400000);
}

function registerVendor(state, input, actor = 'system') {
  const entityId = String(input.entityId || '').trim();
  const entity = (state.entities || []).find((e) => e.id === entityId);
  if (!entity) {
    const err = new Error(`Entity not found: ${entityId}`);
    err.status = 404;
    err.code = 'ENTITY_NOT_FOUND';
    throw err;
  }
  const templateId = String(input.templateId || '').trim();
  const template = (state.templates || []).find((t) => t.id === templateId);
  if (!template) {
    const err = new Error(`Requirement template not found: ${templateId}`);
    err.status = 404;
    err.code = 'TEMPLATE_NOT_FOUND';
    throw err;
  }
  const name = String(input.name || '').trim();
  if (!name) {
    const err = new Error('Vendor name is required');
    err.status = 400;
    err.code = 'MISSING_VENDOR_NAME';
    throw err;
  }
  const contractStartDate = String(input.contractStartDate || todayUtcDateString()).trim();
  if (parseUtcDate(contractStartDate) === null) {
    const err = new Error('contractStartDate must be YYYY-MM-DD');
    err.status = 422;
    err.code = 'INVALID_CONTRACT_START_DATE';
    throw err;
  }
  const annualSpendCents = Number(input.annualSpendCents || 0);
  if (!Number.isSafeInteger(annualSpendCents) || annualSpendCents < 0) {
    const err = new Error('annualSpendCents must be a non-negative safe integer');
    err.status = 422;
    err.code = 'INVALID_ANNUAL_SPEND_CENTS';
    throw err;
  }

  if (!Array.isArray(state.vendors)) state.vendors = [];
  const vendor = {
    id: input.id || `vnd_${crypto.randomBytes(4).toString('hex')}`,
    entityId,
    name,
    category: String(input.category || 'SAAS_SUBPROCESSOR').trim().toUpperCase(),
    templateId,
    contractStartDate,
    annualSpendCents,
    brokerName: String(input.brokerName || '').trim(),
    brokerEmail: String(input.brokerEmail || '').trim(),
    expectedCertificateHolderName: String(input.expectedCertificateHolderName || entity.certificateHolderName).trim(),
    apHold: Boolean(input.apHold),
    apHoldReason: input.apHold ? String(input.apHoldReason || 'Manual AP Hold') : null,
    internalRiskNotes: String(input.internalRiskNotes || '').trim(),
    createdBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };

  state.vendors.push(vendor);
  appendAudit(state, {
    action: 'vendor.registered',
    actor,
    entityId,
    targetId: vendor.id,
    details: { name: vendor.name, templateId: vendor.templateId, annualSpendCents: vendor.annualSpendCents },
  });
  return vendor;
}

function validatePolicyEntry(policy, idx) {
  if (!policy || typeof policy !== 'object') {
    const err = new Error(`Policy at index ${idx} must be an object`);
    err.status = 422;
    err.code = 'INVALID_POLICY_ENTRY';
    throw err;
  }
  const line = String(policy.line || '').trim().toUpperCase();
  if (!COVERAGE_LINES[line]) {
    const err = new Error(`Unsupported coverage line at index ${idx}: ${policy.line}`);
    err.status = 422;
    err.code = 'UNKNOWN_COVERAGE_LINE';
    throw err;
  }
  const policyNumber = String(policy.policyNumber || '').trim();
  if (!policyNumber) {
    const err = new Error(`Policy number is required for ${line}`);
    err.status = 422;
    err.code = 'MISSING_POLICY_NUMBER';
    throw err;
  }
  const carrierNaic = String(policy.carrierNaic || '').trim();
  if (!isValidNaic(carrierNaic)) {
    const err = new Error(`Invalid 5-digit NAIC code for ${line}: ${policy.carrierNaic}`);
    err.status = 422;
    err.code = 'INVALID_NAIC_CODE';
    throw err;
  }
  const effMs = parseUtcDate(policy.effectiveDate);
  const expMs = parseUtcDate(policy.expirationDate);
  if (effMs === null || expMs === null || expMs <= effMs) {
    const err = new Error(`Invalid policy dates for ${line}: expirationDate must be after effectiveDate (YYYY-MM-DD)`);
    err.status = 422;
    err.code = 'INVALID_POLICY_DATES';
    throw err;
  }
  const perOcc = Number(policy.perOccurrenceCents);
  const agg = Number(policy.aggregateCents);
  const ded = Number(policy.deductibleCents || 0);
  if (!Number.isSafeInteger(perOcc) || perOcc <= 0 || !Number.isSafeInteger(agg) || agg < perOcc) {
    const err = new Error(`Invalid integer-cent limits for ${line}`);
    err.status = 422;
    err.code = 'INVALID_POLICY_LIMITS';
    throw err;
  }
  if (!Number.isSafeInteger(ded) || ded < 0) {
    const err = new Error(`Invalid deductibleCents for ${line}`);
    err.status = 422;
    err.code = 'INVALID_DEDUCTIBLE_CENTS';
    throw err;
  }
  const coverageType = String(policy.coverageType || (COVERAGE_LINES[line].supportsClaimsMade ? 'CLAIMS_MADE' : 'OCCURRENCE'))
    .trim()
    .toUpperCase();
  if (coverageType !== 'OCCURRENCE' && coverageType !== 'CLAIMS_MADE') {
    const err = new Error(`Invalid coverageType for ${line}: ${coverageType}`);
    err.status = 422;
    err.code = 'INVALID_COVERAGE_TYPE';
    throw err;
  }
  if (policy.retroactiveDate && parseUtcDate(policy.retroactiveDate) === null) {
    const err = new Error(`Invalid retroactiveDate for ${line}: must be YYYY-MM-DD`);
    err.status = 422;
    err.code = 'INVALID_RETROACTIVE_DATE';
    throw err;
  }
  return {
    line,
    policyNumber,
    carrierNaic,
    carrierName: String(policy.carrierName || '').trim(),
    coverageType,
    effectiveDate: policy.effectiveDate.trim(),
    expirationDate: policy.expirationDate.trim(),
    retroactiveDate: policy.retroactiveDate ? policy.retroactiveDate.trim() : null,
    perOccurrenceCents: perOcc,
    aggregateCents: agg,
    deductibleCents: ded,
    statutory: Boolean(policy.statutory),
    endorsements: Array.isArray(policy.endorsements)
      ? Array.from(new Set(policy.endorsements.map((e) => String(e).trim().toUpperCase())))
      : [],
    underlyingLines: Array.isArray(policy.underlyingLines)
      ? Array.from(new Set(policy.underlyingLines.map((l) => String(l).trim().toUpperCase())))
      : [],
  };
}

function submitCoi(state, input, actor = 'system', source = 'INTERNAL_API') {
  const vendorId = String(input.vendorId || '').trim();
  const vendor = (state.vendors || []).find((v) => v.id === vendorId);
  if (!vendor) {
    const err = new Error(`Vendor not found: ${vendorId}`);
    err.status = 404;
    err.code = 'VENDOR_NOT_FOUND';
    throw err;
  }
  const rawPolicies = Array.isArray(input.policies) ? input.policies : [];
  if (rawPolicies.length === 0) {
    const err = new Error('ACORD 25 submission must include at least one policy');
    err.status = 422;
    err.code = 'EMPTY_POLICIES';
    throw err;
  }
  const policies = rawPolicies.map((p, i) => validatePolicyEntry(p, i));

  // Detect duplicate policy numbers within the same ACORD 25 certificate
  const seenPolNums = new Set();
  for (const p of policies) {
    const key = `${p.line}:${p.policyNumber.toUpperCase()}`;
    if (seenPolNums.has(key)) {
      const err = new Error(`Duplicate policy number in ACORD 25 submission: ${p.policyNumber}`);
      err.status = 409;
      err.code = 'DUPLICATE_POLICY_NUMBER';
      throw err;
    }
    seenPolNums.add(key);
  }

  if (!Array.isArray(state.cois)) state.cois = [];
  const prevCois = state.cois.filter((c) => c.vendorId === vendorId);
  const revision = prevCois.length + 1;
  for (const old of prevCois) {
    if (old.status === 'ACTIVE' || old.status === 'PENDING_VERIFICATION' || old.status === 'VERIFIED') {
      old.superseded = true;
    }
  }

  const submittedBy = actorLabel(actor);
  const coi = {
    id: input.id || `coi_${crypto.randomBytes(5).toString('hex')}`,
    vendorId,
    entityId: vendor.entityId,
    revision,
    acordFormVersion: String(input.acordFormVersion || 'ACORD 25 (2016/03)').trim(),
    certificateNumber: String(input.certificateNumber || `CERT-${Date.now()}`).trim(),
    issueDate: String(input.issueDate || todayUtcDateString()).trim(),
    producerName: String(input.producerName || vendor.brokerName || 'Brokerage Agency').trim(),
    producerEmail: String(input.producerEmail || vendor.brokerEmail || '').trim(),
    certificateHolderName: String(input.certificateHolderName || '').trim(),
    certificateHolderAddress: String(input.certificateHolderAddress || '').trim(),
    policies,
    source,
    superseded: false,
    verificationStatus: 'PENDING_VERIFICATION',
    verifiedBy: null,
    verifiedAt: null,
    civr1Cert: null,
    submittedBy,
    submittedAt: new Date().toISOString(),
  };
  coi.payloadSha256 = sha256Hex({
    vendorId: coi.vendorId,
    acordFormVersion: coi.acordFormVersion,
    certificateNumber: coi.certificateNumber,
    issueDate: coi.issueDate,
    certificateHolderName: coi.certificateHolderName,
    policies: coi.policies,
  });

  state.cois.push(coi);
  const evaluation = evaluateVendorCompliance(state, vendorId, { asOfDate: input.asOfDate });

  appendAudit(state, {
    action: 'coi.submitted',
    actor,
    entityId: vendor.entityId,
    targetId: coi.id,
    details: {
      vendorId,
      revision,
      source,
      policyCount: policies.length,
      payloadSha256: coi.payloadSha256,
      complianceStatus: evaluation.status,
      uninsuredExposureCents: evaluation.uninsuredExposureCents,
    },
  });

  return { coi, evaluation };
}

function getLatestCoiForVendor(state, vendorId) {
  const list = (state.cois || []).filter((c) => c.vendorId === vendorId);
  if (list.length === 0) return null;
  return list.sort((a, b) => b.revision - a.revision)[0];
}

function findActiveWaiver(state, vendorId, findingCode, asOfDateStr) {
  const asOfMs = parseUtcDate(asOfDateStr) ?? Date.now();
  return (state.waivers || []).find((w) => {
    if (w.vendorId !== vendorId) return false;
    if (w.status !== 'APPROVED') return false;
    if (w.findingCode !== findingCode && w.findingCode !== '*') return false;
    const expMs = Date.parse(w.expiresAt);
    return Number.isFinite(expMs) && expMs >= asOfMs;
  });
}

/**
 * Deterministic Multi-Line Policy Gap Analyzer + Umbrella Tower Stacking Engine.
 */
function evaluateVendorCompliance(state, vendorId, options = {}) {
  const vendor = (state.vendors || []).find((v) => v.id === vendorId);
  if (!vendor) {
    const err = new Error(`Vendor not found: ${vendorId}`);
    err.status = 404;
    err.code = 'VENDOR_NOT_FOUND';
    throw err;
  }
  const entity = (state.entities || []).find((e) => e.id === vendor.entityId);
  const template = (state.templates || []).find((t) => t.id === vendor.templateId);
  if (!template) {
    const err = new Error(`Template not found for vendor: ${vendor.templateId}`);
    err.status = 404;
    err.code = 'TEMPLATE_NOT_FOUND';
    throw err;
  }

  const asOfDate = options.asOfDate && parseUtcDate(options.asOfDate) !== null ? options.asOfDate : todayUtcDateString();
  const coi = options.coi || getLatestCoiForVendor(state, vendorId);

  const findings = [];
  const lineEvaluations = [];
  let rawUninsuredBig = 0n;
  let effectiveUninsuredBig = 0n;

  function addFinding(f) {
    const waiver = findActiveWaiver(state, vendorId, f.code, asOfDate);
    const gapBig = BigInt(Math.round(Number(f.shortfallCents || 0)));
    rawUninsuredBig += gapBig;
    if (!waiver) {
      effectiveUninsuredBig += gapBig;
    }
    findings.push({
      ...f,
      waived: Boolean(waiver),
      waiverId: waiver ? waiver.id : null,
      waiverExpiresAt: waiver ? waiver.expiresAt : null,
    });
  }

  if (!coi) {
    for (const req of template.requiredLines) {
      addFinding({
        code: `MISSING_LINE:${req.line}`,
        line: req.line,
        severity: 'CRITICAL',
        message: `No ACORD 25 on file — missing ${req.line} coverage (min ${formatUsdCents(req.minPerOccurrenceCents)} occ / ${formatUsdCents(req.minAggregateCents)} agg)`,
        shortfallCents: req.minAggregateCents,
      });
    }
    return {
      vendorId: vendor.id,
      vendorName: vendor.name,
      entityId: vendor.entityId,
      templateId: template.id,
      templateName: template.name,
      asOfDate,
      coiId: null,
      coiRevision: 0,
      verifiedSeal: false,
      status: 'NON_COMPLIANT',
      complianceScoreBps: 0,
      rawUninsuredExposureCents: Number(rawUninsuredBig),
      uninsuredExposureCents: Number(effectiveUninsuredBig),
      uninsuredExposureFormatted: formatUsdCents(Number(effectiveUninsuredBig)),
      expiringSoonCount: 0,
      expiredCount: 0,
      blockingFindingsCount: findings.filter((f) => !f.waived && f.severity === 'CRITICAL').length,
      waivedFindingsCount: findings.filter((f) => f.waived).length,
      lineEvaluations,
      findings,
      cureInstructions: findings.filter((f) => !f.waived).map((f) => f.message),
    };
  }

  // Evaluate policy expiration status & carrier ratings first
  const policyStatusMap = new Map();
  let expiredCount = 0;
  let expiringSoonCount = 0;
  let minDaysToExpiry = null;

  for (const pol of coi.policies) {
    const daysRemaining = daysBetweenUtc(asOfDate, pol.expirationDate);
    let expiryStatus = 'ACTIVE';
    if (daysRemaining <= 0) {
      expiryStatus = 'EXPIRED';
      expiredCount++;
      addFinding({
        code: `POLICY_EXPIRED:${pol.line}`,
        line: pol.line,
        severity: 'CRITICAL',
        message: `${pol.line} policy ${pol.policyNumber} expired on ${pol.expirationDate} (${Math.abs(daysRemaining)}d ago)`,
        shortfallCents: 0,
      });
    } else if (daysRemaining <= 15) {
      expiryStatus = 'EXPIRING_15D';
      expiringSoonCount++;
      addFinding({
        code: `POLICY_EXPIRING_15D:${pol.line}`,
        line: pol.line,
        severity: 'HIGH',
        message: `${pol.line} policy ${pol.policyNumber} expires in ${daysRemaining} days (${pol.expirationDate})`,
        shortfallCents: 0,
      });
    } else if (daysRemaining <= 30) {
      expiryStatus = 'EXPIRING_30D';
      expiringSoonCount++;
      addFinding({
        code: `POLICY_EXPIRING_30D:${pol.line}`,
        line: pol.line,
        severity: 'MEDIUM',
        message: `${pol.line} policy ${pol.policyNumber} expires in ${daysRemaining} days (${pol.expirationDate})`,
        shortfallCents: 0,
      });
    }

    if (minDaysToExpiry === null || daysRemaining < minDaysToExpiry) {
      minDaysToExpiry = daysRemaining;
    }

    const carrier = findCarrierByNaic(state, pol.carrierNaic);
    const actualRating = carrier ? carrier.amBestRating : 'NR';
    if (!carrier || actualRating === 'NR') {
      addFinding({
        code: `CARRIER_UNRATED:${pol.line}`,
        line: pol.line,
        severity: 'CRITICAL',
        message: `${pol.line} carrier NAIC ${pol.carrierNaic} is unrated (NR) — minimum AM Best ${template.minAmBestRating} required`,
        shortfallCents: 0,
      });
    } else if (!meetsAmBestFloor(actualRating, template.minAmBestRating)) {
      addFinding({
        code: `CARRIER_RATING_BELOW_FLOOR:${pol.line}`,
        line: pol.line,
        severity: 'CRITICAL',
        message: `${pol.line} carrier ${carrier.name} (NAIC ${pol.carrierNaic}) rated ${actualRating}, below minimum ${template.minAmBestRating}`,
        shortfallCents: 0,
      });
    }
    if (template.requireAdmittedCarrier && carrier && !carrier.admitted) {
      addFinding({
        code: `CARRIER_NON_ADMITTED:${pol.line}`,
        line: pol.line,
        severity: 'CRITICAL',
        message: `${pol.line} carrier ${carrier.name} is non-admitted / surplus lines; admitted carrier required`,
        shortfallCents: 0,
      });
    }

    // Claims-Made retroactive date continuity check
    if (template.requireClaimsMadeRetroContinuity && pol.coverageType === 'CLAIMS_MADE') {
      if (!pol.retroactiveDate) {
        addFinding({
          code: `RETROACTIVE_DATE_MISSING:${pol.line}`,
          line: pol.line,
          severity: 'CRITICAL',
          message: `${pol.line} is Claims-Made without a retroactiveDate (must be <= contract start ${vendor.contractStartDate})`,
          shortfallCents: 0,
        });
      } else {
        const retroMs = parseUtcDate(pol.retroactiveDate);
        const startMs = parseUtcDate(vendor.contractStartDate);
        if (retroMs !== null && startMs !== null && retroMs > startMs) {
          addFinding({
            code: `RETROACTIVE_DATE_GAP:${pol.line}`,
            line: pol.line,
            severity: 'CRITICAL',
            message: `${pol.line} Claims-Made retroactiveDate (${pol.retroactiveDate}) is after contractStartDate (${vendor.contractStartDate}), leaving prior acts uninsured`,
            shortfallCents: 0,
          });
        }
      }
    }

    policyStatusMap.set(pol.line, {
      policy: pol,
      carrier,
      actualRating,
      daysRemaining,
      expiryStatus,
    });
  }

  // Identify active, non-expired Umbrella policy for tower stacking
  const umbrellaInfo = policyStatusMap.get('UMBRELLA');
  const usableUmbrella =
    template.allowUmbrellaStacking && umbrellaInfo && umbrellaInfo.expiryStatus !== 'EXPIRED' ? umbrellaInfo.policy : null;

  // Check each required line
  for (const req of template.requiredLines) {
    const info = policyStatusMap.get(req.line);
    if (!info) {
      addFinding({
        code: `MISSING_LINE:${req.line}`,
        line: req.line,
        severity: 'CRITICAL',
        message: `Missing required ${req.line} policy (min ${formatUsdCents(req.minPerOccurrenceCents)} occ / ${formatUsdCents(req.minAggregateCents)} agg)`,
        shortfallCents: req.minAggregateCents,
      });
      lineEvaluations.push({
        line: req.line,
        present: false,
        compliant: false,
        requiredPerOccurrenceCents: req.minPerOccurrenceCents,
        requiredAggregateCents: req.minAggregateCents,
        directPerOccurrenceCents: 0,
        directAggregateCents: 0,
        umbrellaStackPerOccurrenceCents: 0,
        umbrellaStackAggregateCents: 0,
        effectivePerOccurrenceCents: 0,
        effectiveAggregateCents: 0,
        shortfallCents: req.minAggregateCents,
      });
      continue;
    }

    const pol = info.policy;
    const isExpired = info.expiryStatus === 'EXPIRED';
    const canStack =
      usableUmbrella &&
      COVERAGE_LINES[req.line].stackableUnderUmbrella &&
      (usableUmbrella.underlyingLines.length === 0 || usableUmbrella.underlyingLines.includes(req.line));

    const directOcc = isExpired ? 0 : pol.perOccurrenceCents;
    const directAgg = isExpired ? 0 : pol.aggregateCents;
    const stackOcc = canStack && !isExpired ? usableUmbrella.perOccurrenceCents : 0;
    const stackAgg = canStack && !isExpired ? usableUmbrella.aggregateCents : 0;

    const effOcc = directOcc + stackOcc;
    const effAgg = directAgg + stackAgg;

    const occShortfall = Math.max(0, req.minPerOccurrenceCents - effOcc);
    const aggShortfall = Math.max(0, req.minAggregateCents - effAgg);
    const lineShortfall = Math.max(occShortfall, aggShortfall);

    if (occShortfall > 0) {
      addFinding({
        code: `LIMIT_OCCURRENCE_GAP:${req.line}`,
        line: req.line,
        severity: 'CRITICAL',
        message: `${req.line} Per-Occurrence effective limit ${formatUsdCents(effOcc)} is below required ${formatUsdCents(req.minPerOccurrenceCents)} (shortfall ${formatUsdCents(occShortfall)})`,
        shortfallCents: occShortfall,
      });
    }
    if (aggShortfall > 0) {
      addFinding({
        code: `LIMIT_AGGREGATE_GAP:${req.line}`,
        line: req.line,
        severity: 'CRITICAL',
        message: `${req.line} Aggregate effective limit ${formatUsdCents(effAgg)} is below required ${formatUsdCents(req.minAggregateCents)} (shortfall ${formatUsdCents(aggShortfall)})`,
        shortfallCents: aggShortfall,
      });
    }
    if (req.maxDeductibleCents !== null && req.maxDeductibleCents !== undefined && pol.deductibleCents > req.maxDeductibleCents) {
      addFinding({
        code: `DEDUCTIBLE_EXCEEDS_MAX:${req.line}`,
        line: req.line,
        severity: 'CRITICAL',
        message: `${req.line} deductible/SIR ${formatUsdCents(pol.deductibleCents)} exceeds maximum allowed ${formatUsdCents(req.maxDeductibleCents)}`,
        shortfallCents: pol.deductibleCents - req.maxDeductibleCents,
      });
    }
    if (req.requireStatutory && !pol.statutory) {
      addFinding({
        code: `STATUTORY_WC_MISSING:${req.line}`,
        line: req.line,
        severity: 'CRITICAL',
        message: `${req.line} must include Statutory Workers' Compensation coverage`,
        shortfallCents: 0,
      });
    }

    lineEvaluations.push({
      line: req.line,
      present: true,
      policyNumber: pol.policyNumber,
      carrierNaic: pol.carrierNaic,
      carrierRating: info.actualRating,
      expiryStatus: info.expiryStatus,
      daysRemaining: info.daysRemaining,
      compliant: !isExpired && occShortfall === 0 && aggShortfall === 0 && (req.maxDeductibleCents === null || pol.deductibleCents <= req.maxDeductibleCents),
      requiredPerOccurrenceCents: req.minPerOccurrenceCents,
      requiredAggregateCents: req.minAggregateCents,
      directPerOccurrenceCents: directOcc,
      directAggregateCents: directAgg,
      umbrellaStackPerOccurrenceCents: stackOcc,
      umbrellaStackAggregateCents: stackAgg,
      effectivePerOccurrenceCents: effOcc,
      effectiveAggregateCents: effAgg,
      deductibleCents: pol.deductibleCents,
      shortfallCents: lineShortfall,
    });
  }

  // Mandatory ISO Endorsements check
  const allEndorsements = new Set();
  for (const pol of coi.policies) {
    const st = policyStatusMap.get(pol.line);
    if (st && st.expiryStatus !== 'EXPIRED') {
      for (const e of pol.endorsements) allEndorsements.add(e);
    }
  }
  for (const reqEnd of template.requiredEndorsements) {
    if (!allEndorsements.has(reqEnd)) {
      const meta = ISO_ENDORSEMENTS[reqEnd];
      addFinding({
        code: `MISSING_ENDORSEMENT:${reqEnd}`,
        line: reqEnd.startsWith('WC_') ? 'WC' : 'CGL',
        severity: 'CRITICAL',
        message: `Missing mandatory endorsement ${reqEnd} (${meta ? meta.title : reqEnd})`,
        shortfallCents: 0,
      });
    }
  }

  // Exact Certificate Holder Name check
  const expectedHolder = vendor.expectedCertificateHolderName || (entity ? entity.certificateHolderName : '');
  if (template.requireExactCertHolder && expectedHolder) {
    if (normalizeHolderName(coi.certificateHolderName) !== normalizeHolderName(expectedHolder)) {
      addFinding({
        code: 'CERT_HOLDER_MISMATCH',
        line: 'ACORD_25',
        severity: 'CRITICAL',
        message: `Certificate Holder "${coi.certificateHolderName || '(blank)'}" does not match required legal name "${expectedHolder}"`,
        shortfallCents: 0,
      });
    }
  }

  const unwaivedCritical = findings.filter((f) => !f.waived && f.severity === 'CRITICAL');
  const waivedCount = findings.filter((f) => f.waived).length;

  let status = 'COMPLIANT';
  if (expiredCount > 0 && unwaivedCritical.some((f) => f.code.startsWith('POLICY_EXPIRED:'))) {
    status = 'EXPIRED_LAPSED';
  } else if (unwaivedCritical.length > 0) {
    status = 'NON_COMPLIANT';
  } else if (expiringSoonCount > 0) {
    status = 'EXPIRING_SOON';
  } else if (waivedCount > 0) {
    status = 'COMPLIANT_WITH_WAIVER';
  }

  // Deterministic 0–10,000 bps compliance score
  const totalCheckUnits = template.requiredLines.length + template.requiredEndorsements.length + 2;
  const penaltyUnits = unwaivedCritical.length * 1.5 + expiringSoonCount * 0.35 + waivedCount * 0.25;
  const rawRatio = Math.max(0, Math.min(1, 1 - penaltyUnits / Math.max(1, totalCheckUnits)));
  const complianceScoreBps = Math.round(rawRatio * 10000);

  return {
    vendorId: vendor.id,
    vendorName: vendor.name,
    entityId: vendor.entityId,
    templateId: template.id,
    templateName: template.name,
    asOfDate,
    coiId: coi.id,
    coiRevision: coi.revision,
    coiPayloadSha256: coi.payloadSha256,
    verifiedSeal: coi.verificationStatus === 'VERIFIED' && Boolean(coi.civr1Cert),
    civr1Token: coi.civr1Cert ? coi.civr1Cert.token : null,
    status,
    complianceScoreBps,
    rawUninsuredExposureCents: Number(rawUninsuredBig),
    uninsuredExposureCents: Number(effectiveUninsuredBig),
    uninsuredExposureFormatted: formatUsdCents(Number(effectiveUninsuredBig)),
    minDaysToExpiry,
    expiringSoonCount,
    expiredCount,
    blockingFindingsCount: unwaivedCritical.length,
    waivedFindingsCount: waivedCount,
    lineEvaluations,
    findings,
    cureInstructions: findings.filter((f) => !f.waived).map((f) => f.message),
  };
}

/**
 * Dual-Control SoD ACORD 25 Verification & Ed25519 CIVR1 Sealing.
 */
function verifyAndSealCoi(state, coiId, actor = 'system', options = {}) {
  const coi = (state.cois || []).find((c) => c.id === coiId);
  if (!coi) {
    const err = new Error(`COI not found: ${coiId}`);
    err.status = 404;
    err.code = 'COI_NOT_FOUND';
    throw err;
  }
  const verifier = actorLabel(actor);
  if (verifier === coi.submittedBy) {
    const err = new Error('Segregation of Duties violation: COI submitter cannot self-verify and seal their own ACORD 25 submission');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }
  const evaluation = evaluateVendorCompliance(state, coi.vendorId, { coi, asOfDate: options.asOfDate });
  if (evaluation.blockingFindingsCount > 0) {
    const err = new Error(`Cannot verify/seal COI with ${evaluation.blockingFindingsCount} unresolved critical compliance gaps`);
    err.status = 409;
    err.code = 'COI_GAPS_UNRESOLVED';
    err.details = { findings: evaluation.findings.filter((f) => !f.waived && f.severity === 'CRITICAL') };
    throw err;
  }

  const cert = signCertificate(state, 'CIVR1', {
    coiId: coi.id,
    vendorId: coi.vendorId,
    entityId: coi.entityId,
    revision: coi.revision,
    coiPayloadSha256: coi.payloadSha256,
    complianceStatus: evaluation.status,
    complianceScoreBps: evaluation.complianceScoreBps,
    waivedFindingsCount: evaluation.waivedFindingsCount,
    minDaysToExpiry: evaluation.minDaysToExpiry,
    submittedBy: coi.submittedBy,
    verifiedBy: verifier,
  });

  coi.verificationStatus = 'VERIFIED';
  coi.verifiedBy = verifier;
  coi.verifiedAt = cert.issuedAt;
  coi.civr1Cert = cert;

  appendAudit(state, {
    action: 'coi.verified_and_sealed',
    actor,
    entityId: coi.entityId,
    targetId: coi.id,
    details: { vendorId: coi.vendorId, kid: cert.kid, payloadSha256: cert.payloadSha256 },
  });

  return { coi, cert, evaluation };
}

function getPortfolioSummary(state, filter = {}) {
  const vendors = (state.vendors || []).filter((v) => {
    if (filter.entityId && v.entityId !== filter.entityId) return false;
    if (Array.isArray(filter.entityIds) && filter.entityIds.length > 0 && !filter.entityIds.includes(v.entityId)) return false;
    return true;
  });

  const evaluations = vendors.map((v) => evaluateVendorCompliance(state, v.id, { asOfDate: filter.asOfDate }));
  let totalExposureBig = 0n;
  let totalSpendBig = 0n;
  let compliantCount = 0;
  let expiringSoonCount = 0;
  let nonCompliantCount = 0;
  let expiredLapsedCount = 0;
  let apHoldCount = 0;

  for (let i = 0; i < vendors.length; i++) {
    const v = vendors[i];
    const ev = evaluations[i];
    totalExposureBig += BigInt(ev.uninsuredExposureCents);
    totalSpendBig += BigInt(v.annualSpendCents || 0);
    if (v.apHold) apHoldCount++;
    if (ev.status === 'COMPLIANT' || ev.status === 'COMPLIANT_WITH_WAIVER') compliantCount++;
    else if (ev.status === 'EXPIRING_SOON') expiringSoonCount++;
    else if (ev.status === 'EXPIRED_LAPSED') expiredLapsedCount++;
    else nonCompliantCount++;
  }

  const complianceRateBps =
    vendors.length > 0 ? Math.round(((compliantCount + expiringSoonCount) / vendors.length) * 10000) : 10000;

  return {
    asOfDate: filter.asOfDate || todayUtcDateString(),
    entityId: filter.entityId || 'ALL',
    vendorCount: vendors.length,
    compliantCount,
    expiringSoonCount,
    nonCompliantCount,
    expiredLapsedCount,
    apHoldCount,
    complianceRateBps,
    totalAnnualSpendCents: Number(totalSpendBig),
    totalAnnualSpendFormatted: formatUsdCents(Number(totalSpendBig)),
    totalUninsuredExposureCents: Number(totalExposureBig),
    totalUninsuredExposureFormatted: formatUsdCents(Number(totalExposureBig)),
    vendors: evaluations,
  };
}

module.exports = {
  normalizeHolderName,
  parseUtcDate,
  todayUtcDateString,
  daysBetweenUtc,
  registerVendor,
  submitCoi,
  getLatestCoiForVendor,
  evaluateVendorCompliance,
  verifyAndSealCoi,
  getPortfolioSummary,
};
