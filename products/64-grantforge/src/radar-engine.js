'use strict';

const { genId, nowIso, appendAudit } = require('./security');
const { computeTaxYearCalculation } = require('./tax-engine');
const { lintTaxYear } = require('./ledger-engine');

function runComplianceRadarSweep(state, actor) {
  const alerts = [];
  const now = Date.now();

  for (const ty of state.taxYears || []) {
    const calc = computeTaxYearCalculation(state, ty.id);
    const lint = lintTaxYear(state, ty.id);

    // 1. Filing deadline proximity for open tax years
    if (ty.status !== 'CERTIFIED_LOCKED' && ty.filingDeadline) {
      const deadlineMs = Date.parse(ty.filingDeadline);
      if (Number.isFinite(deadlineMs)) {
        const daysLeft = Math.ceil((deadlineMs - now) / (24 * 3600 * 1000));
        if (daysLeft <= 60) {
          alerts.push({
            id: genId('rad'),
            severity: daysLeft < 0 ? 'CRITICAL' : daysLeft <= 14 ? 'HIGH' : 'MEDIUM',
            category: 'FILING_DEADLINE',
            taxYearId: ty.id,
            fiscalYear: ty.fiscalYear,
            title: daysLeft < 0
              ? `FY${ty.fiscalYear} Form 6765 original filing deadline passed (${ty.filingDeadline})`
              : `FY${ty.fiscalYear} Form 6765 & §41(h) payroll offset deadline in ${daysLeft}d`,
            detail: 'IRC §41(h) payroll tax credit election MUST be made on an originally timely filed return (including extensions).'
          });
        }
      }
    }

    // 2. Lint blockers & warnings
    for (const f of lint.findings) {
      if (f.severity === 'BLOCKER') {
        alerts.push({
          id: genId('rad'),
          severity: 'HIGH',
          category: f.code,
          taxYearId: ty.id,
          fiscalYear: ty.fiscalYear,
          title: `FY${ty.fiscalYear} Audit Blocker: ${f.code}`,
          detail: f.message
        });
      } else if (f.code === 'NEAR_80PCT_SUBSTANTIALLY_ALL_CLIFF') {
        alerts.push({
          id: genId('rad'),
          severity: 'INFO',
          category: 'QRE_OPTIMIZATION',
          taxYearId: ty.id,
          fiscalYear: ty.fiscalYear,
          title: `FY${ty.fiscalYear} IRC §41(b)(2)(B) 80% Rule Opportunity`,
          detail: f.message
        });
      }
    }

    // 3. High foreign R&D share impacting IRC §174 15-year amortization
    if (calc.section174.foreignTotalCents > 0) {
      alerts.push({
        id: genId('rad'),
        severity: 'MEDIUM',
        category: 'SECTION_174_FOREIGN_AMORTIZATION',
        taxYearId: ty.id,
        fiscalYear: ty.fiscalYear,
        title: `FY${ty.fiscalYear} Foreign R&D ($${(calc.section174.foreignTotalCents / 100).toFixed(2)}) requires 15-year IRC §174 amortization`,
        detail: 'Foreign research is excluded from IRC §41 credit and must be amortized over 15 years under IRC §174.'
      });
    }
  }

  // 4. Expiring waivers
  for (const w of state.waivers || []) {
    if (w.status === 'APPROVED') {
      const hoursLeft = Math.round((Date.parse(w.expiresAt) - now) / (3600 * 1000));
      if (hoursLeft <= 24) {
        alerts.push({
          id: genId('rad'),
          severity: hoursLeft <= 0 ? 'HIGH' : 'MEDIUM',
          category: 'WAIVER_EXPIRING',
          taxYearId: w.taxYearId,
          fiscalYear: w.fiscalYear,
          title: hoursLeft <= 0 ? `Waiver ${w.id} expired` : `Waiver ${w.id} expires in ${hoursLeft}h`,
          detail: w.reason
        });
      }
    }
  }

  state.radarAlerts = alerts;
  appendAudit(state, {
    action: 'radar.sweep_completed',
    actor,
    resourceType: 'radar',
    resourceId: 'workspace',
    details: { alertCount: alerts.length, criticalCount: alerts.filter((a) => a.severity === 'CRITICAL').length }
  });

  return {
    sweptAt: nowIso(),
    totalAlerts: alerts.length,
    bySeverity: {
      CRITICAL: alerts.filter((a) => a.severity === 'CRITICAL').length,
      HIGH: alerts.filter((a) => a.severity === 'HIGH').length,
      MEDIUM: alerts.filter((a) => a.severity === 'MEDIUM').length,
      INFO: alerts.filter((a) => a.severity === 'INFO').length
    },
    alerts
  };
}

module.exports = { runComplianceRadarSweep };
