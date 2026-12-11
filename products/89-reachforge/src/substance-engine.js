'use strict';

const { toBigIntInt, divRoundHalfUp } = require('./security');

const PPM_SCALE = 1_000_000n;
const PPB_SCALE = 1_000_000_000n;
const BPS_SCALE = 10_000n;

// Official EU RoHS 3 (2011/65/EU + Delegated Directive 2015/863) homogeneous-material limits
const ROHS3_RESTRICTED_CAS = {
  '7439-92-1': { name: 'Lead (Pb)', limitPpm: 1000, directive: 'RoHS 3 (2011/65/EU)' },
  '7439-97-6': { name: 'Mercury (Hg)', limitPpm: 1000, directive: 'RoHS 3 (2011/65/EU)' },
  '7440-43-9': { name: 'Cadmium (Cd)', limitPpm: 100, directive: 'RoHS 3 (2011/65/EU)' },
  '18540-29-9': { name: 'Hexavalent Chromium (Cr(VI))', limitPpm: 1000, directive: 'RoHS 3 (2011/65/EU)' },
  '59536-65-1': { name: 'Polybrominated Biphenyls (PBB)', limitPpm: 1000, directive: 'RoHS 3 (2011/65/EU)' },
  '1163-19-5': { name: 'Decabromodiphenyl Ether (DecaBDE / PBDE)', limitPpm: 1000, directive: 'RoHS 3 (2011/65/EU)' },
  '117-81-7': { name: 'Bis(2-ethylhexyl) phthalate (DEHP)', limitPpm: 1000, directive: 'RoHS 3 (2015/863)' },
  '85-68-7': { name: 'Butyl benzyl phthalate (BBP)', limitPpm: 1000, directive: 'RoHS 3 (2015/863)' },
  '84-74-2': { name: 'Dibutyl phthalate (DBP)', limitPpm: 1000, directive: 'RoHS 3 (2015/863)' },
  '84-69-5': { name: 'Diisobutyl phthalate (DIBP)', limitPpm: 1000, directive: 'RoHS 3 (2015/863)' },
};

// Official US EPA TSCA Section 6(h) Persistent, Bioaccumulative, and Toxic (PBT) bans
const TSCA_PBT_CAS = new Set([
  '68937-41-7', // PIP (3:1)
  '1163-19-5',  // DecaBDE
  '732-26-3',   // 2,4,6-TTBP
  '87-68-3',    // HCBD
  '133-49-3',   // PCTP
]);

const EU_POP_PFAS_PPB_LIMIT = 25; // 25 ppb (0.025 ppm) EU POPs (EU 2019/1021) PFOA/PFHxS limit
const REACH_SVHC_THRESHOLD_PPM = 1000; // 0.1% w/w at article level (O5A ECJ C-106/14)
const MASS_BALANCE_TOLERANCE_BPS = 50; // 0.50% max mass-balance discrepancy for IPC-1752A Class D

/**
 * Official CAS Registry Number format & mathematical check-digit validator.
 * Format: 2-7 digits, hyphen, 2 digits, hyphen, 1 check digit.
 * Check digit = sum(digit_i * position_from_right) mod 10.
 */
function validateCasNumber(rawCas) {
  const cas = String(rawCas || '').trim();
  const match = cas.match(/^(\d{2,7})-(\d{2})-(\d)$/);
  if (!match) {
    return {
      valid: false,
      cas,
      reason: 'INVALID_CAS_FORMAT',
      message: 'CAS RN must match NNNNNNN-NN-C (2-7 digits, 2 digits, 1 check digit)',
    };
  }
  const digits = `${match[1]}${match[2]}`;
  const actualCheck = Number(match[3]);
  let sum = 0;
  let weight = 1;
  for (let i = digits.length - 1; i >= 0; i--) {
    sum += Number(digits[i]) * weight;
    weight += 1;
  }
  const expectedCheck = sum % 10;
  if (actualCheck !== expectedCheck) {
    return {
      valid: false,
      cas,
      expectedCheck,
      actualCheck,
      reason: 'INVALID_CAS_CHECKSUM',
      message: `CAS RN ${cas} failed check-digit verification (expected ${expectedCheck}, got ${actualCheck})`,
    };
  }
  return { valid: true, cas, checkDigit: actualCheck };
}

/**
 * Exact BigInt homogeneous-material concentration calculator (no floating-point drift).
 * Inputs in integer micrograms (ug).
 */
function calculateHomogeneousConcentration({ substanceMassUg, homogeneousMaterialMassUg, articleMassUg }) {
  const subUg = toBigIntInt(substanceMassUg, 'substanceMassUg');
  const matUg = toBigIntInt(homogeneousMaterialMassUg, 'homogeneousMaterialMassUg');
  const artUg = articleMassUg !== undefined && articleMassUg !== null
    ? toBigIntInt(articleMassUg, 'articleMassUg')
    : matUg;

  if (matUg <= 0n) {
    const err = new Error('homogeneousMaterialMassUg must be > 0');
    err.status = 400;
    err.code = 'INVALID_MATERIAL_MASS';
    throw err;
  }
  if (artUg <= 0n) {
    const err = new Error('articleMassUg must be > 0');
    err.status = 400;
    err.code = 'INVALID_ARTICLE_MASS';
    throw err;
  }
  if (subUg > matUg) {
    const err = new Error('substanceMassUg cannot exceed homogeneousMaterialMassUg');
    err.status = 400;
    err.code = 'SUBSTANCE_EXCEEDS_MATERIAL_MASS';
    throw err;
  }

  const homogeneousPpm = divRoundHalfUp(subUg * PPM_SCALE, matUg);
  const homogeneousPpb = divRoundHalfUp(subUg * PPB_SCALE, matUg);
  const articleO5aPpm = divRoundHalfUp(subUg * PPM_SCALE, artUg);
  const articleO5aBps = divRoundHalfUp(subUg * BPS_SCALE, artUg);

  return {
    substanceMassUg: Number(subUg),
    homogeneousMaterialMassUg: Number(matUg),
    articleMassUg: Number(artUg),
    homogeneousPpm: Number(homogeneousPpm),
    homogeneousPpb: Number(homogeneousPpb),
    articleO5aPpm: Number(articleO5aPpm),
    articleO5aBps: Number(articleO5aBps),
    exceedsReachSvhcO5a: articleO5aPpm > BigInt(REACH_SVHC_THRESHOLD_PPM),
    scipConcentrationRange: classifyScipConcentrationBand(Number(articleO5aPpm)),
  };
}

function classifyScipConcentrationBand(ppm) {
  if (ppm <= 1000) return '<= 0.1% w/w (Not SCIP-Triggering)';
  if (ppm <= 3000) return '> 0.1% w/w and <= 0.3% w/w';
  if (ppm <= 10000) return '> 0.3% w/w and <= 1.0% w/w';
  if (ppm <= 100000) return '> 1.0% w/w and <= 10.0% w/w';
  if (ppm <= 200000) return '> 10.0% w/w and <= 20.0% w/w';
  return '> 20.0% w/w and <= 100.0% w/w';
}

/**
 * Evaluate a RoHS Annex III / IV Exemption status against a reference ISO date.
 */
function evaluateExemptionStatus(exemption, asOfIso = new Date().toISOString()) {
  if (!exemption) {
    return { status: 'NOT_FOUND', valid: false, daysRemaining: -1 };
  }
  const asOfMs = Date.parse(asOfIso);
  const expMs = Date.parse(exemption.expiresAt);
  if (!Number.isFinite(expMs)) {
    return { status: 'INVALID_EXPIRY', valid: false, daysRemaining: -1 };
  }
  const daysRemaining = Math.floor((expMs - asOfMs) / (24 * 60 * 60 * 1000));
  if (daysRemaining < 0) {
    if (exemption.renewalSubmitted && exemption.renewalPendingGrace) {
      return {
        code: exemption.code,
        status: 'RENEWAL_PENDING',
        valid: true,
        daysRemaining,
        expiresAt: exemption.expiresAt,
      };
    }
    return {
      code: exemption.code,
      status: 'EXPIRED',
      valid: false,
      daysRemaining,
      expiresAt: exemption.expiresAt,
    };
  }
  if (daysRemaining <= 90) {
    return {
      code: exemption.code,
      status: 'EXPIRING_SOON',
      valid: true,
      daysRemaining,
      expiresAt: exemption.expiresAt,
    };
  }
  return {
    code: exemption.code,
    status: 'ACTIVE',
    valid: true,
    daysRemaining,
    expiresAt: exemption.expiresAt,
  };
}

/**
 * Evaluate a single substance occurrence inside a component's homogeneous material
 * across EU RoHS 3, EU REACH SVHC (O5A), REACH Annex XVII, US EPA TSCA 6(h) PBT, and PFAS.
 */
function evaluateSubstanceEntry({
  entry,
  articleMassUg,
  substancesRegistry = [],
  exemptionsRegistry = [],
  targetMarkets = ['EU', 'US'],
  asOfDate = new Date().toISOString(),
}) {
  const casCheck = validateCasNumber(entry.casNumber);
  if (!casCheck.valid) {
    return {
      casNumber: entry.casNumber,
      valid: false,
      blockers: [{ code: casCheck.reason, severity: 'CRITICAL', message: casCheck.message }],
      warnings: [],
    };
  }

  const calc = calculateHomogeneousConcentration({
    substanceMassUg: entry.substanceMassUg,
    homogeneousMaterialMassUg: entry.homogeneousMaterialMassUg,
    articleMassUg,
  });

  const reg = substancesRegistry.find((s) => s.casNumber === casCheck.cas) || null;
  const rohsRule = ROHS3_RESTRICTED_CAS[casCheck.cas] || null;
  const markets = new Set((targetMarkets || ['EU', 'US']).map((m) => String(m).toUpperCase()));
  const blockers = [];
  const warnings = [];

  // 1. EU RoHS 3 Homogeneous Material Check
  let rohsResult = 'COMPLIANT';
  let appliedExemption = null;
  const rohsLimit = reg?.rohsRestricted ? (reg.rohsLimitPpm ?? rohsRule?.limitPpm ?? 1000) : rohsRule?.limitPpm ?? null;
  if (rohsLimit !== null && calc.homogeneousPpm > rohsLimit) {
    const claimedCode = entry.rohsExemptionCode ? String(entry.rohsExemptionCode).trim() : null;
    if (claimedCode) {
      const exObj = exemptionsRegistry.find((e) => e.code.toUpperCase() === claimedCode.toUpperCase());
      const exEval = evaluateExemptionStatus(exObj, asOfDate);
      const casMatchesExemption =
        exObj && (!Array.isArray(exObj.applicableCas) || exObj.applicableCas.includes(casCheck.cas));
      if (exObj && casMatchesExemption && exEval.valid) {
        rohsResult = 'EXEMPTED';
        appliedExemption = {
          code: exObj.code,
          status: exEval.status,
          daysRemaining: exEval.daysRemaining,
          expiresAt: exObj.expiresAt,
        };
        if (exEval.status === 'EXPIRING_SOON') {
          warnings.push({
            code: 'ROHS_EXEMPTION_EXPIRING_SOON',
            severity: 'MEDIUM',
            message: `RoHS Annex III exemption ${exObj.code} for CAS ${casCheck.cas} expires in ${exEval.daysRemaining} days (${exObj.expiresAt})`,
          });
        }
      } else {
        rohsResult = 'EXCEEDED';
        blockers.push({
          code: exObj && !exEval.valid ? 'ROHS_EXEMPTION_EXPIRED' : 'ROHS_EXEMPTION_INVALID',
          severity: 'CRITICAL',
          message: `RoHS 3 exemption ${claimedCode} for CAS ${casCheck.cas} is ${exObj ? exEval.status : 'UNKNOWN'}; concentration ${calc.homogeneousPpm} ppm exceeds ${rohsLimit} ppm limit`,
        });
      }
    } else if (markets.has('EU') || markets.has('UK')) {
      rohsResult = 'EXCEEDED';
      blockers.push({
        code: 'ROHS3_HOMOGENEOUS_LIMIT_EXCEEDED',
        severity: 'CRITICAL',
        message: `CAS ${casCheck.cas} (${reg?.name || rohsRule?.name || 'Restricted'}) at ${calc.homogeneousPpm} ppm in homogeneous material exceeds RoHS 3 limit of ${rohsLimit} ppm`,
      });
    }
  }

  // 2. EU REACH SVHC Candidate List (O5A — 0.1% w/w at article level)
  let svhcTriggered = false;
  if (reg?.reachSvhc && calc.articleO5aPpm > REACH_SVHC_THRESHOLD_PPM) {
    svhcTriggered = true;
    warnings.push({
      code: 'REACH_SVHC_SCIP_DUTY_TRIGGERED',
      severity: 'HIGH',
      message: `Article contains SVHC ${reg.name} (CAS ${casCheck.cas}) at ${calc.articleO5aPpm} ppm (> 0.1% w/w O5A); REACH Art. 33 communication & ECHA SCIP notification required`,
    });
  }

  // 3. EU REACH Annex XVII Hard Market Restriction
  if (reg?.reachAnnexXVII && (markets.has('EU') || markets.has('UK'))) {
    const xviiLimit = Number(reg.annexXVIILimitPpm ?? 0);
    if (calc.homogeneousPpm > xviiLimit) {
      blockers.push({
        code: 'REACH_ANNEX_XVII_RESTRICTED',
        severity: 'CRITICAL',
        message: `CAS ${casCheck.cas} (${reg.name}) at ${calc.homogeneousPpm} ppm violates REACH Annex XVII limit (${xviiLimit} ppm)`,
      });
    }
  }

  // 4. US EPA TSCA Section 6(h) PBT Ban
  const isTscaPbt = Boolean(reg?.tscaPbt || TSCA_PBT_CAS.has(casCheck.cas));
  if (isTscaPbt && markets.has('US') && calc.substanceMassUg > 0) {
    blockers.push({
      code: 'TSCA_PBT_PROHIBITED',
      severity: 'CRITICAL',
      message: `CAS ${casCheck.cas} (${reg?.name || 'TSCA PBT'}) is prohibited under US EPA TSCA Section 6(h) (${calc.homogeneousPpm} ppm detected)`,
    });
  }

  // 5. PFAS — US TSCA §8(a)(7) Reportable & EU POPs 25 ppb Ban
  let pfasReportable = false;
  if (reg?.pfasFamily) {
    pfasReportable = true;
    if (reg.pfasPopBanned && calc.homogeneousPpb > EU_POP_PFAS_PPB_LIMIT && (markets.has('EU') || markets.has('US'))) {
      blockers.push({
        code: 'PFAS_POP_THRESHOLD_EXCEEDED',
        severity: 'CRITICAL',
        message: `Banned PFAS ${reg.name} (CAS ${casCheck.cas}) at ${calc.homogeneousPpb} ppb exceeds EU POPs / US state ${EU_POP_PFAS_PPB_LIMIT} ppb threshold`,
      });
    } else {
      warnings.push({
        code: 'TSCA_8A7_PFAS_REPORTABLE',
        severity: 'MEDIUM',
        message: `PFAS substance ${reg.name} (CAS ${casCheck.cas}) is reportable under US EPA TSCA §8(a)(7) (${calc.homogeneousPpm} ppm)`,
      });
    }
  }

  return {
    casNumber: casCheck.cas,
    substanceName: reg?.name || rohsRule?.name || entry.substanceName || 'Declared Substance',
    materialName: entry.materialName || 'Homogeneous Material',
    valid: blockers.length === 0,
    ...calc,
    rohsResult,
    appliedExemption,
    svhcTriggered,
    pfasReportable,
    blockers,
    warnings,
  };
}

/**
 * IPC-1752A Full Material Disclosure (FMD) Linter.
 * Checks CAS checksums, Class D mass-balance reconciliation (<= 50 bps drift),
 * signatory presence, RoHS exemption validity, and safe-use instructions for SVHC > 0.1%.
 */
function lintFmdDeclaration(declaration, substancesRegistry = [], exemptionsRegistry = [], asOfDate = new Date().toISOString()) {
  const issues = [];
  const warnings = [];

  const ipcClass = String(declaration.ipcClass || 'CLASS_D').toUpperCase();
  if (!['CLASS_C', 'CLASS_D'].includes(ipcClass)) {
    issues.push({ code: 'UNSUPPORTED_IPC_CLASS', message: `IPC-1752A class must be CLASS_C or CLASS_D (got ${ipcClass})` });
  }
  if (!declaration.signatoryName || String(declaration.signatoryName).trim().length < 2) {
    issues.push({ code: 'MISSING_SIGNATORY', message: 'IPC-1752A declaration requires authorized signatoryName' });
  }

  let partTotalMassUg = 0n;
  try {
    partTotalMassUg = toBigIntInt(declaration.partTotalMassUg ?? 0, 'partTotalMassUg');
  } catch (err) {
    issues.push({ code: err.code || 'INVALID_PART_MASS', message: err.message });
  }
  if (partTotalMassUg <= 0n) {
    issues.push({ code: 'ZERO_PART_MASS', message: 'partTotalMassUg must be > 0 ug' });
  }

  const materials = Array.isArray(declaration.materials) ? declaration.materials : [];
  if (materials.length === 0) {
    issues.push({ code: 'EMPTY_MATERIALS_LIST', message: 'IPC-1752A declaration must include at least one homogeneous material' });
  }

  let declaredMaterialsMassUg = 0n;
  const evaluatedSubstances = [];

  for (const mat of materials) {
    let matUg = 0n;
    try {
      matUg = toBigIntInt(mat.homogeneousMaterialMassUg ?? 0, 'homogeneousMaterialMassUg');
    } catch (err) {
      issues.push({ code: err.code || 'INVALID_MATERIAL_MASS', message: err.message });
      continue;
    }
    declaredMaterialsMassUg += matUg;

    const subs = Array.isArray(mat.substances) ? mat.substances : [];
    let subSumUg = 0n;
    for (const sub of subs) {
      const casCheck = validateCasNumber(sub.casNumber);
      if (!casCheck.valid) {
        issues.push({ code: casCheck.reason, message: casCheck.message });
        continue;
      }
      let subUg = 0n;
      try {
        subUg = toBigIntInt(sub.substanceMassUg ?? 0, 'substanceMassUg');
      } catch (err) {
        issues.push({ code: err.code || 'INVALID_SUBSTANCE_MASS', message: err.message });
        continue;
      }
      subSumUg += subUg;

      if (subUg > matUg) {
        issues.push({
          code: 'SUBSTANCE_EXCEEDS_MATERIAL_MASS',
          message: `Substance ${casCheck.cas} (${subUg} ug) exceeds material ${mat.materialName} mass (${matUg} ug)`,
        });
        continue;
      }

      const ev = evaluateSubstanceEntry({
        entry: {
          ...sub,
          materialName: mat.materialName,
          homogeneousMaterialMassUg: Number(matUg),
        },
        articleMassUg: partTotalMassUg > 0n ? Number(partTotalMassUg) : Number(matUg),
        substancesRegistry,
        exemptionsRegistry,
        targetMarkets: declaration.targetMarkets || ['EU', 'US'],
        asOfDate,
      });
      evaluatedSubstances.push(ev);

      for (const b of ev.blockers) {
        issues.push({ code: b.code, message: b.message });
      }
      for (const w of ev.warnings) {
        warnings.push({ code: w.code, message: w.message });
      }
      if (ev.svhcTriggered && (!declaration.safeUseInstructions || String(declaration.safeUseInstructions).trim().length < 5)) {
        warnings.push({
          code: 'MISSING_SCIP_SAFE_USE_INSTRUCTIONS',
          message: `SVHC ${ev.casNumber} > 0.1% w/w requires REACH Art. 33 / ECHA SCIP safeUseInstructions`,
        });
      }
    }

    if (subSumUg > matUg) {
      issues.push({
        code: 'MATERIAL_SUBSTANCE_SUM_EXCEEDS_MASS',
        message: `Sum of substances (${subSumUg} ug) in material '${mat.materialName}' exceeds homogeneous material mass (${matUg} ug)`,
      });
    }
  }

  let massBalanceDriftBps = 0;
  if (partTotalMassUg > 0n) {
    const diff = declaredMaterialsMassUg >= partTotalMassUg
      ? declaredMaterialsMassUg - partTotalMassUg
      : partTotalMassUg - declaredMaterialsMassUg;
    massBalanceDriftBps = Number(divRoundHalfUp(diff * BPS_SCALE, partTotalMassUg));
    if (ipcClass === 'CLASS_D' && massBalanceDriftBps > MASS_BALANCE_TOLERANCE_BPS) {
      issues.push({
        code: 'IPC1752A_MASS_BALANCE_MISMATCH',
        message: `IPC-1752A Class D mass-balance drift ${massBalanceDriftBps} bps exceeds ${MASS_BALANCE_TOLERANCE_BPS} bps tolerance (declared=${declaredMaterialsMassUg} ug vs part=${partTotalMassUg} ug)`,
      });
    }
  }

  return {
    passed: issues.length === 0,
    ipcClass,
    partTotalMassUg: Number(partTotalMassUg),
    declaredMaterialsMassUg: Number(declaredMaterialsMassUg),
    massBalanceDriftBps,
    evaluatedSubstances,
    issues,
    warnings,
  };
}

module.exports = {
  PPM_SCALE,
  PPB_SCALE,
  BPS_SCALE,
  ROHS3_RESTRICTED_CAS,
  TSCA_PBT_CAS,
  EU_POP_PFAS_PPB_LIMIT,
  REACH_SVHC_THRESHOLD_PPM,
  MASS_BALANCE_TOLERANCE_BPS,
  validateCasNumber,
  calculateHomogeneousConcentration,
  classifyScipConcentrationBand,
  evaluateExemptionStatus,
  evaluateSubstanceEntry,
  lintFmdDeclaration,
};
