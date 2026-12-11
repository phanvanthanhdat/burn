'use strict';

const {
  randomId,
  sha256Hex,
  canonicalJson,
  actorLabel,
  actorIdentity,
  signCertificate,
  appendAudit,
  divRoundHalfUp,
} = require('./security');
const { evaluateSubstanceEntry, evaluateExemptionStatus, BPS_SCALE } = require('./substance-engine');
const { assertRegionNotFrozen } = require('./fmd-engine');

const RADAR_COOLDOWN_MS = 24 * 60 * 60 * 1000;

function findLatestCertifiedFmd(state, supplierId, partNumber, reportingYear) {
  const matches = (state.declarations || []).filter(
    (d) =>
      d.partNumber === partNumber &&
      (!supplierId || d.supplierId === supplierId) &&
      d.reportingYear === Number(reportingYear) &&
      d.status === 'CERTIFIED'
  );
  if (matches.length === 0) return null;
  return matches.sort((a, b) => (b.revision || 0) - (a.revision || 0))[0];
}

function getActiveWaiversForProduct(state, productId, asOfIso) {
  const nowMs = Date.parse(asOfIso);
  return (state.waivers || []).filter(
    (w) =>
      w.productId === productId &&
      w.status === 'APPROVED' &&
      (!w.expiresAt || Date.parse(w.expiresAt) > nowMs)
  );
}

/**
 * Evaluate a product's complete chemical compliance posture across:
 * - EU RoHS 3 (2011/65/EU + 2015/863) homogeneous-material PPM + Annex III exemptions
 * - EU REACH SVHC Candidate List (O5A > 0.1% w/w) & ECHA SCIP notification duty
 * - EU REACH Annex XVII hard restrictions
 * - US EPA TSCA §6(h) PBT prohibitions & §8(a)(7) PFAS reporting / EU POPs 25 ppb limit
 */
function evaluateProductCompliance(state, product, reportingYear = 2026, asOfDate = new Date().toISOString()) {
  const lines = Array.isArray(product.bomLines) ? product.bomLines : [];
  const activeWaivers = getActiveWaiversForProduct(state, product.id, asOfDate);
  const waivedCodes = new Set(activeWaivers.map((w) => w.scopeBlockerCode));

  let totalBomMassUg = 0n;
  let certifiedBomMassUg = 0n;
  const lineEvaluations = [];
  const svhcArticles = [];
  const activeExemptions = [];
  const pfasFindings = [];
  const rawBlockers = [];
  const warnings = [];

  for (const line of lines) {
    const lineMassUg = BigInt(line.articleMassUg || 0) * BigInt(line.quantity || 1);
    totalBomMassUg += lineMassUg;
    const fmd = findLatestCertifiedFmd(state, line.supplierId, line.partNumber, reportingYear);

    if (!fmd) {
      rawBlockers.push({
        code: 'MISSING_CERTIFIED_FMD',
        partNumber: line.partNumber,
        severity: 'CRITICAL',
        message: `BOM part ${line.partNumber} has no certified IPC-1752A FMD declaration for ${reportingYear}`,
      });
      lineEvaluations.push({
        partNumber: line.partNumber,
        supplierId: line.supplierId,
        articleMassUg: line.articleMassUg,
        quantity: line.quantity,
        fmdId: null,
        fmdStatus: 'MISSING',
        rohsStatus: 'UNKNOWN',
        svhcCount: 0,
        blockerCount: 1,
      });
      continue;
    }

    certifiedBomMassUg += lineMassUg;
    let lineRohs = 'COMPLIANT';
    let lineSvhcCount = 0;
    let lineBlockerCount = 0;

    for (const mat of fmd.materials || []) {
      for (const sub of mat.substances || []) {
        const ev = evaluateSubstanceEntry({
          entry: {
            ...sub,
            materialName: mat.materialName,
            homogeneousMaterialMassUg: mat.homogeneousMaterialMassUg,
          },
          articleMassUg: line.articleMassUg || fmd.partTotalMassUg,
          substancesRegistry: state.substances || [],
          exemptionsRegistry: state.exemptions || [],
          targetMarkets: product.targetMarkets || ['EU', 'US', 'UK'],
          asOfDate,
        });

        if (ev.rohsResult === 'EXCEEDED') lineRohs = 'NON_COMPLIANT';
        else if (ev.rohsResult === 'EXEMPTED' && lineRohs !== 'NON_COMPLIANT') {
          lineRohs = 'COMPLIANT_WITH_EXEMPTION';
          if (ev.appliedExemption) {
            activeExemptions.push({
              partNumber: line.partNumber,
              casNumber: ev.casNumber,
              ...ev.appliedExemption,
            });
          }
        }

        if (ev.svhcTriggered) {
          lineSvhcCount += 1;
          svhcArticles.push({
            partNumber: line.partNumber,
            description: line.description,
            taricCode: line.taricCode || product.taricCode,
            casNumber: ev.casNumber,
            substanceName: ev.substanceName,
            articleO5aPpm: ev.articleO5aPpm,
            concentrationBand: ev.scipConcentrationRange,
            safeUseInstructions: fmd.safeUseInstructions || 'Handle in accordance with REACH Art. 33 industrial safety guidelines',
            materialCategory: fmd.scipMaterialCategory || 'Electronic component',
          });
        }

        if (ev.pfasReportable) {
          pfasFindings.push({
            partNumber: line.partNumber,
            casNumber: ev.casNumber,
            substanceName: ev.substanceName,
            homogeneousPpm: ev.homogeneousPpm,
            homogeneousPpb: ev.homogeneousPpb,
          });
        }

        for (const b of ev.blockers) {
          rawBlockers.push({ ...b, partNumber: line.partNumber, casNumber: ev.casNumber });
          lineBlockerCount += 1;
        }
        for (const w of ev.warnings) {
          warnings.push({ ...w, partNumber: line.partNumber, casNumber: ev.casNumber });
        }
      }
    }

    lineEvaluations.push({
      partNumber: line.partNumber,
      supplierId: line.supplierId,
      articleMassUg: line.articleMassUg,
      quantity: line.quantity,
      fmdId: fmd.id,
      fmdStatus: 'CERTIFIED',
      rohsStatus: lineRohs,
      svhcCount: lineSvhcCount,
      blockerCount: lineBlockerCount,
    });
  }

  // Check if SCIP notification is required (>0.1% SVHC article in EU/UK market) and whether a CERTIFIED SCIP dossier exists
  const euTarget = (product.targetMarkets || []).some((m) => m === 'EU' || m === 'UK');
  const scipRequired = euTarget && svhcArticles.length > 0;
  const certifiedScip = (state.scipDossiers || []).find(
    (d) => d.productId === product.id && d.reportingYear === Number(reportingYear) && d.status === 'CERTIFIED'
  );
  if (scipRequired && !certifiedScip) {
    warnings.push({
      code: 'ECHA_SCIP_FILING_PENDING',
      severity: 'HIGH',
      message: `Product ${product.sku} has ${svhcArticles.length} O5A SVHC article(s) > 0.1% w/w requiring certified ECHA SCIP dossier`,
    });
  }

  // Apply approved waivers (only for waivable codes; never waive REACH Annex XVII or TSCA PBT hard statutory bans)
  const nonWaivable = new Set(['REACH_ANNEX_XVII_RESTRICTED', 'TSCA_PBT_PROHIBITED', 'PFAS_POP_THRESHOLD_EXCEEDED']);
  const blockers = [];
  const appliedWaivers = [];
  for (const b of rawBlockers) {
    if (!nonWaivable.has(b.code) && waivedCodes.has(b.code)) {
      appliedWaivers.push({ code: b.code, partNumber: b.partNumber });
    } else {
      blockers.push(b);
    }
  }

  const fmdCoverageBps = totalBomMassUg > 0n ? Number(divRoundHalfUp(certifiedBomMassUg * BPS_SCALE, totalBomMassUg)) : 0;

  let rohsStatus = 'COMPLIANT';
  if (blockers.some((b) => b.code.startsWith('ROHS') || b.code === 'MISSING_CERTIFIED_FMD')) {
    rohsStatus = 'NON_COMPLIANT';
  } else if (activeExemptions.length > 0) {
    rohsStatus = 'COMPLIANT_WITH_EXEMPTION';
  }

  let reachSvhcStatus = 'SVHC_FREE';
  if (blockers.some((b) => b.code === 'REACH_ANNEX_XVII_RESTRICTED')) {
    reachSvhcStatus = 'ANNEX_XVII_BLOCKED';
  } else if (svhcArticles.length > 0) {
    reachSvhcStatus = certifiedScip ? 'SCIP_FILED' : 'SCIP_REQUIRED';
  }

  let tscaPfasStatus = 'COMPLIANT';
  if (blockers.some((b) => b.code === 'TSCA_PBT_PROHIBITED' || b.code === 'PFAS_POP_THRESHOLD_EXCEEDED')) {
    tscaPfasStatus = 'TSCA_PFAS_BLOCKED';
  } else if (pfasFindings.length > 0) {
    tscaPfasStatus = 'PFAS_REPORTABLE';
  }

  const gateStatus = blockers.length === 0 ? 'PASS' : 'BLOCKED';

  return {
    productId: product.id,
    productSku: product.sku,
    productName: product.name,
    regionCode: product.regionCode,
    rohsCategory: product.rohsCategory,
    targetMarkets: product.targetMarkets,
    reportingYear: Number(reportingYear),
    gateStatus,
    rohsStatus,
    reachSvhcStatus,
    tscaPfasStatus,
    scipRequired,
    scipDossierCertified: Boolean(certifiedScip),
    scipDossierId: certifiedScip?.id || null,
    totalBomMassUg: Number(totalBomMassUg),
    certifiedBomMassUg: Number(certifiedBomMassUg),
    fmdCoverageBps,
    svhcArticles,
    activeExemptions,
    pfasFindings,
    appliedWaivers,
    lineEvaluations,
    blockers,
    warnings,
    evaluatedAt: asOfDate,
  };
}

/**
 * Compile an ECHA IUCLID-compatible SCIP Notification & EU RoHS 3 DoC Dossier.
 */
function compileScipDossier(state, actor, input) {
  if (!Array.isArray(state.scipDossiers)) state.scipDossiers = [];
  const product = (state.products || []).find((p) => p.id === input.productId || p.sku === input.productSku);
  if (!product) {
    const err = new Error('Product not found for SCIP/DoC compilation');
    err.status = 404;
    err.code = 'PRODUCT_NOT_FOUND';
    throw err;
  }
  const reportingYear = Number(input.reportingYear || 2026);
  const evalRes = evaluateProductCompliance(state, product, reportingYear);

  const iuclidPayload = {
    schemaVersion: 'ECHA-SCIP-IUCLID6-v2.0',
    candidateListVersion: String(input.candidateListVersion || 'ECHA-SVHC-2026-01 (247 Substances)'),
    euRoHSDirective: '2011/65/EU as amended by (EU) 2015/863',
    legalEntityName: String(input.legalEntityName || 'ReachForge Hardware Manufacturing GmbH').trim(),
    primaryArticle: {
      articleName: product.name,
      primaryArticleIdentifier: product.sku,
      taricCode: product.taricCode,
      rohsCategory: product.rohsCategory,
      producedInEu: product.regionCode === 'EU',
      complexObjectComponents: evalRes.svhcArticles.map((art) => ({
        componentIdentifier: art.partNumber,
        componentName: art.description,
        taricCode: art.taricCode,
        materialCategory: art.materialCategory,
        concernElement: {
          casNumber: art.casNumber,
          substanceName: art.substanceName,
          articleConcentrationPpm: art.articleO5aPpm,
          concentrationRange: art.concentrationBand,
        },
        safeUseInstructions: art.safeUseInstructions,
      })),
    },
    rohsComplianceSummary: {
      rohsStatus: evalRes.rohsStatus,
      activeExemptions: evalRes.activeExemptions,
      fmdCoverageBps: evalRes.fmdCoverageBps,
    },
    tscaPfasSummary: {
      tscaPfasStatus: evalRes.tscaPfasStatus,
      reportablePfasCount: evalRes.pfasFindings.length,
    },
  };

  const dossierDigest = sha256Hex(canonicalJson(iuclidPayload));
  const dossier = {
    id: input.id || randomId('scip'),
    scipSubmissionNumber: `SCIP-${reportingYear}-${product.sku}-${randomId('n').slice(-6).toUpperCase()}`,
    productId: product.id,
    productSku: product.sku,
    productName: product.name,
    regionCode: product.regionCode,
    reportingYear,
    gateStatusAtCompile: evalRes.gateStatus,
    blockerCountAtCompile: evalRes.blockers.length,
    svhcArticleCount: evalRes.svhcArticles.length,
    rohsStatus: evalRes.rohsStatus,
    reachSvhcStatus: evalRes.reachSvhcStatus,
    tscaPfasStatus: evalRes.tscaPfasStatus,
    dossierDigest,
    iuclidPayload,
    status: 'DRAFT',
    createdBy: actorLabel(actor),
    createdByIdentity: actorIdentity(actor),
    createdAt: new Date().toISOString(),
    certifiedBy: null,
    certifiedAt: null,
    certificate: null,
  };

  state.scipDossiers.push(dossier);
  appendAudit(state, {
    action: 'scip.dossier_compiled',
    actor,
    regionCode: product.regionCode,
    targetId: dossier.id,
    details: { productSku: product.sku, scipSubmissionNumber: dossier.scipSubmissionNumber, svhcArticleCount: dossier.svhcArticleCount },
  });
  return dossier;
}

function certifyScipDossier(state, actor, dossierId) {
  const dossier = (state.scipDossiers || []).find((d) => d.id === dossierId);
  if (!dossier) {
    const err = new Error('SCIP / EU DoC dossier not found');
    err.status = 404;
    err.code = 'SCIP_DOSSIER_NOT_FOUND';
    throw err;
  }
  assertRegionNotFrozen(state, dossier.regionCode, 'certify ECHA SCIP / EU RoHS DoC dossier');
  if (dossier.createdByIdentity && dossier.createdByIdentity === actorIdentity(actor)) {
    const err = new Error('Strict Separation of Duties (SoD): dossier compiler cannot self-certify ECHA SCIP / EU DoC');
    err.status = 409;
    err.code = 'SOD_SELF_CERTIFICATION_FORBIDDEN';
    throw err;
  }

  const product = (state.products || []).find((p) => p.id === dossier.productId);
  if (product) {
    const currentEval = evaluateProductCompliance(state, product, dossier.reportingYear);
    if (currentEval.gateStatus !== 'PASS') {
      const err = new Error(`Cannot certify ECHA SCIP / EU DoC while product ${product.sku} has ${currentEval.blockers.length} unresolved blocker(s)`);
      err.status = 422;
      err.code = 'PRODUCT_COMPLIANCE_BLOCKED';
      err.blockers = currentEval.blockers;
      throw err;
    }
  }

  dossier.status = 'CERTIFIED';
  dossier.certifiedBy = actorLabel(actor);
  dossier.certifiedAt = new Date().toISOString();
  dossier.certificate = signCertificate(state, 'RFSC1', {
    dossierId: dossier.id,
    scipSubmissionNumber: dossier.scipSubmissionNumber,
    productId: dossier.productId,
    productSku: dossier.productSku,
    reportingYear: dossier.reportingYear,
    svhcArticleCount: dossier.svhcArticleCount,
    dossierDigest: dossier.dossierDigest,
    certifiedBy: dossier.certifiedBy,
  });

  appendAudit(state, {
    action: 'scip.dossier_certified',
    actor,
    regionCode: dossier.regionCode,
    targetId: dossier.id,
    details: { productSku: dossier.productSku, scipSubmissionNumber: dossier.scipSubmissionNumber, certKid: dossier.certificate.kid },
  });
  return dossier;
}

/**
 * Compute organization-wide Chemical Compliance Readiness Score (0-100%).
 */
function computeComplianceReadiness(state, reportingYear = 2026, asOfDate = new Date().toISOString()) {
  const products = state.products || [];
  const evals = products.map((p) => evaluateProductCompliance(state, p, reportingYear, asOfDate));
  const productsPassing = evals.filter((e) => e.gateStatus === 'PASS').length;
  const productsScore = products.length > 0 ? Math.round((productsPassing / products.length) * 40) : 0;

  const avgFmdCov = evals.length > 0
    ? Math.round(evals.reduce((acc, e) => acc + e.fmdCoverageBps, 0) / evals.length)
    : 0;
  const fmdScore = Math.round((avgFmdCov / 10000) * 25);

  const scipNeeded = evals.filter((e) => e.scipRequired).length;
  const scipFiled = evals.filter((e) => e.scipRequired && e.scipDossierCertified).length;
  const scipScore = scipNeeded === 0 ? 15 : Math.round((scipFiled / scipNeeded) * 15);

  const exemptions = state.exemptions || [];
  const expiredExemptions = exemptions.filter((e) => !evaluateExemptionStatus(e, asOfDate).valid).length;
  const exemptionScore = exemptions.length === 0 ? 10 : Math.max(0, 10 - expiredExemptions * 5);

  const openCaps = (state.caps || []).filter((c) => c.status !== 'CLOSED_VERIFIED').length;
  const capScore = openCaps === 0 ? 10 : Math.max(0, 10 - openCaps * 3);

  const readinessPct = Math.min(100, productsScore + fmdScore + scipScore + exemptionScore + capScore);

  return {
    reportingYear: Number(reportingYear),
    readinessPct,
    productsTotal: products.length,
    productsPassingGate: productsPassing,
    productsBlocked: products.length - productsPassing,
    averageFmdCoverageBps: avgFmdCov,
    scipRequiredCount: scipNeeded,
    scipCertifiedCount: scipFiled,
    expiredExemptionsCount: expiredExemptions,
    openCapsCount: openCaps,
    breakdown: { productsScore, fmdScore, scipScore, exemptionScore, capScore },
  };
}

function runPostureRadar(state, actor, { reportingYear = 2026, force = false, asOfDate = new Date().toISOString() } = {}) {
  if (!Array.isArray(state.radarSweeps)) state.radarSweeps = [];
  const lastSweep = state.radarSweeps[state.radarSweeps.length - 1];
  if (!force && lastSweep && Date.now() - Date.parse(lastSweep.createdAt) < RADAR_COOLDOWN_MS) {
    const retryAfterSec = Math.ceil((RADAR_COOLDOWN_MS - (Date.now() - Date.parse(lastSweep.createdAt))) / 1000);
    const err = new Error(`Posture radar cooldown active (24h guard). Retry in ${retryAfterSec}s or pass force:true`);
    err.status = 429;
    err.code = 'RADAR_COOLDOWN_ACTIVE';
    err.retryAfterSec = retryAfterSec;
    throw err;
  }

  const readiness = computeComplianceReadiness(state, reportingYear, asOfDate);
  const alerts = [];

  for (const ex of state.exemptions || []) {
    const ev = evaluateExemptionStatus(ex, asOfDate);
    if (ev.status === 'EXPIRED' || ev.status === 'EXPIRING_SOON') {
      alerts.push({
        type: ev.status === 'EXPIRED' ? 'ROHS_EXEMPTION_EXPIRED' : 'ROHS_EXEMPTION_EXPIRING_SOON',
        severity: ev.status === 'EXPIRED' ? 'CRITICAL' : 'HIGH',
        targetId: ex.code,
        message: `RoHS Annex III exemption ${ex.code} status=${ev.status} (daysRemaining=${ev.daysRemaining})`,
      });
    }
  }

  for (const prod of state.products || []) {
    const ev = evaluateProductCompliance(state, prod, reportingYear, asOfDate);
    if (ev.gateStatus === 'BLOCKED') {
      alerts.push({
        type: 'PRODUCT_GATE_BLOCKED',
        severity: 'CRITICAL',
        targetId: prod.sku,
        message: `Product ${prod.sku} blocked by ${ev.blockers.length} compliance issue(s): ${ev.blockers.map((b) => b.code).join(', ')}`,
      });
    } else if (ev.scipRequired && !ev.scipDossierCertified) {
      alerts.push({
        type: 'ECHA_SCIP_UNFILED',
        severity: 'HIGH',
        targetId: prod.sku,
        message: `Product ${prod.sku} contains SVHC > 0.1% w/w (O5A) and requires certified ECHA SCIP filing`,
      });
    }
  }

  for (const lab of state.labReports || []) {
    if (lab.expiresAt && Date.parse(lab.expiresAt) < Date.parse(asOfDate)) {
      alerts.push({
        type: 'ISO17025_LAB_REPORT_EXPIRED',
        severity: 'MEDIUM',
        targetId: lab.id,
        message: `ISO 17025 lab report ${lab.id} for part ${lab.partNumber} expired on ${lab.expiresAt}`,
      });
    }
  }

  const sweep = {
    id: randomId('rad'),
    reportingYear: Number(reportingYear),
    readinessPct: readiness.readinessPct,
    alertCount: alerts.length,
    alerts,
    readiness,
    executedBy: actorLabel(actor),
    createdAt: new Date().toISOString(),
  };
  sweep.certificate = signCertificate(state, 'RFPS1', {
    sweepId: sweep.id,
    reportingYear: sweep.reportingYear,
    readinessPct: sweep.readinessPct,
    alertCount: sweep.alertCount,
    productsPassingGate: readiness.productsPassingGate,
    productsTotal: readiness.productsTotal,
    executedBy: sweep.executedBy,
  });

  state.radarSweeps.push(sweep);
  appendAudit(state, {
    action: 'radar.sweep_executed',
    actor,
    targetId: sweep.id,
    details: { readinessPct: sweep.readinessPct, alertCount: sweep.alertCount, certKid: sweep.certificate.kid },
  });
  return sweep;
}

module.exports = {
  RADAR_COOLDOWN_MS,
  evaluateProductCompliance,
  compileScipDossier,
  certifyScipDossier,
  computeComplianceReadiness,
  runPostureRadar,
};
