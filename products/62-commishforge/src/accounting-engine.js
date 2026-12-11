'use strict';

const { genId, nowIso, signCertificate, appendAudit } = require('./security');
const { assertNotFrozen } = require('./commission-engine');

function addMonthsYm(ym, offset) {
  const [yStr, mStr] = ym.split('-');
  const totalMonths = Number(yStr) * 12 + (Number(mStr) - 1) + offset;
  const year = Math.floor(totalMonths / 12);
  const month = (totalMonths % 12) + 1;
  return `${year}-${String(month).padStart(2, '0')}`;
}

function buildAmortizationSchedule(totalCents, startPeriod, months) {
  const safeMonths = Math.max(1, months);
  const base = Math.floor(totalCents / safeMonths);
  const remainder = totalCents - base * safeMonths;
  const entries = [];
  for (let i = 0; i < safeMonths; i++) {
    const amountCents = base + (i < remainder ? 1 : 0);
    entries.push({
      monthIndex: i + 1,
      period: addMonthsYm(startPeriod, i),
      amountCents,
      posted: false
    });
  }
  return entries;
}

function createAsc606ScheduleForDeal(state, deal, actor) {
  const existing = state.asc606Schedules.find((s) => s.dealId === deal.id);
  if (existing) return existing;

  const capitalizedCents = deal.totalCommissionCents;
  const amortMonths = (deal.allocations[0] && deal.allocations[0].amortizationMonths) || state.workspace.defaultAmortizationMonths || 36;
  const monthlySchedule = buildAmortizationSchedule(capitalizedCents, deal.period, amortMonths);

  const schedule = {
    id: genId('asc'),
    dealId: deal.id,
    customerId: deal.customerId,
    customerName: deal.customerName,
    originPeriod: deal.period,
    amortizationMonths: amortMonths,
    capitalizedCents,
    amortizedToDateCents: 0,
    unamortizedBalanceCents: capitalizedCents,
    status: 'active',
    monthlySchedule,
    createdAt: nowIso()
  };
  state.asc606Schedules.push(schedule);

  // Post initial double-entry capitalization journal entry
  const je = {
    id: genId('je'),
    period: deal.period,
    type: 'asc606_capitalization',
    referenceId: schedule.id,
    memo: `ASC 606 Capitalize incremental sales commission for ${deal.customerName} (${deal.id})`,
    lines: [
      { accountCode: '1450', accountName: 'Capitalized Sales Commission Asset', debitCents: capitalizedCents, creditCents: 0 },
      { accountCode: '2150', accountName: 'Accrued Sales Commissions Payable', debitCents: 0, creditCents: capitalizedCents }
    ],
    totalDebitCents: capitalizedCents,
    totalCreditCents: capitalizedCents,
    createdAt: nowIso()
  };
  state.journalEntries.push(je);

  appendAudit(state, {
    action: 'asc606.schedule_created',
    actor,
    resourceType: 'asc606_schedule',
    resourceId: schedule.id,
    details: { dealId: deal.id, capitalizedCents, amortizationMonths: amortMonths }
  });
  return schedule;
}

function postMonthlyAmortization(state, period, actor) {
  if (!/^\d{4}-\d{2}$/.test(String(period || ''))) {
    throw Object.assign(new Error('period must be YYYY-MM'), { statusCode: 400, code: 'INVALID_PERIOD' });
  }
  let totalAmortizedCents = 0;
  let postedCount = 0;
  for (const sched of state.asc606Schedules) {
    if (sched.status !== 'active') continue;
    for (const row of sched.monthlySchedule) {
      if (row.period === period && !row.posted && row.amountCents > 0) {
        row.posted = true;
        row.postedAt = nowIso();
        sched.amortizedToDateCents += row.amountCents;
        sched.unamortizedBalanceCents -= row.amountCents;
        totalAmortizedCents += row.amountCents;
        postedCount += 1;
        if (sched.unamortizedBalanceCents === 0) {
          sched.status = 'fully_amortized';
        }
      }
    }
  }

  let journalEntry = null;
  if (totalAmortizedCents > 0) {
    journalEntry = {
      id: genId('je'),
      period,
      type: 'asc606_monthly_amortization',
      referenceId: `amort_${period}`,
      memo: `ASC 606 Monthly Commission Amortization for ${period} (${postedCount} schedules)`,
      lines: [
        { accountCode: '6120', accountName: 'Sales Commission Amortization Expense', debitCents: totalAmortizedCents, creditCents: 0 },
        { accountCode: '1451', accountName: 'Accumulated Amortization - Sales Commissions', debitCents: 0, creditCents: totalAmortizedCents }
      ],
      totalDebitCents: totalAmortizedCents,
      totalCreditCents: totalAmortizedCents,
      createdAt: nowIso()
    };
    state.journalEntries.push(journalEntry);
    appendAudit(state, {
      action: 'asc606.amortization_posted',
      actor,
      resourceType: 'journal_entry',
      resourceId: journalEntry.id,
      details: { period, postedCount, totalAmortizedCents }
    });
  }

  return { period, postedCount, totalAmortizedCents, journalEntry };
}

function reverseAsc606ForClawback(state, clawback, actor) {
  if (!clawback || clawback.totalClawbackCents <= 0) return null;
  const sched = state.asc606Schedules.find((s) => s.dealId === clawback.dealId);
  if (!sched || sched.unamortizedBalanceCents <= 0) return null;

  const writeOffCents = Math.min(sched.unamortizedBalanceCents, clawback.totalClawbackCents);
  sched.unamortizedBalanceCents -= writeOffCents;
  for (const row of sched.monthlySchedule) {
    if (!row.posted) row.amountCents = 0;
  }
  if (sched.unamortizedBalanceCents === 0) {
    sched.status = 'reversed_clawback';
  }

  const je = {
    id: genId('je'),
    period: clawback.period,
    type: 'asc606_clawback_reversal',
    referenceId: clawback.id,
    memo: `ASC 606 Reverse unamortized commission asset on clawback ${clawback.id}`,
    lines: [
      { accountCode: '2150', accountName: 'Accrued Sales Commissions Payable', debitCents: writeOffCents, creditCents: 0 },
      { accountCode: '1450', accountName: 'Capitalized Sales Commission Asset', debitCents: 0, creditCents: writeOffCents }
    ],
    totalDebitCents: writeOffCents,
    totalCreditCents: writeOffCents,
    createdAt: nowIso()
  };
  state.journalEntries.push(je);
  appendAudit(state, {
    action: 'asc606.clawback_reversed',
    actor,
    resourceType: 'journal_entry',
    resourceId: je.id,
    details: { clawbackId: clawback.id, scheduleId: sched.id, writeOffCents }
  });
  return je;
}

function getTrialBalance(state) {
  const accounts = {};
  let totalDebitCents = 0;
  let totalCreditCents = 0;
  for (const je of state.journalEntries || []) {
    for (const line of je.lines || []) {
      if (!accounts[line.accountCode]) {
        accounts[line.accountCode] = {
          accountCode: line.accountCode,
          accountName: line.accountName,
          debitCents: 0,
          creditCents: 0,
          netBalanceCents: 0
        };
      }
      accounts[line.accountCode].debitCents += line.debitCents;
      accounts[line.accountCode].creditCents += line.creditCents;
      accounts[line.accountCode].netBalanceCents =
        accounts[line.accountCode].debitCents - accounts[line.accountCode].creditCents;
      totalDebitCents += line.debitCents;
      totalCreditCents += line.creditCents;
    }
  }
  return {
    balanced: totalDebitCents === totalCreditCents,
    driftCents: totalDebitCents - totalCreditCents,
    totalDebitCents,
    totalCreditCents,
    journalCount: (state.journalEntries || []).length,
    accounts: Object.values(accounts).sort((a, b) => a.accountCode.localeCompare(b.accountCode))
  };
}

function generatePayrollRun(state, { period, applyDraws = true }, actor) {
  if (!/^\d{4}-\d{2}$/.test(String(period || ''))) {
    throw Object.assign(new Error('period must be YYYY-MM'), { statusCode: 400, code: 'INVALID_PERIOD' });
  }
  assertNotFrozen(state, period);

  const existing = state.payrollRuns.find((r) => r.period === period && r.status !== 'voided');
  if (existing) {
    throw Object.assign(new Error(`Payroll run already exists for period ${period} (${existing.id})`), {
      statusCode: 409,
      code: 'PAYROLL_RUN_EXISTS'
    });
  }

  const runId = genId('pay');
  const statements = [];
  let grandGrossCommissionCents = 0;
  let grandClawbacksCents = 0;
  let grandDrawAdvanceCents = 0;
  let grandDrawRecoveryCents = 0;
  let grandAdjustmentsCents = 0;
  let grandNetPayoutCents = 0;

  for (const rep of state.reps) {
    if (rep.status !== 'active') continue;
    const plan = state.plans.find((p) => p.id === rep.planId);
    const dealLines = [];
    let grossCommissionCents = 0;
    let creditedAcvCents = 0;

    for (const deal of state.deals) {
      if (deal.period !== period || deal.status === 'voided') continue;
      for (const alloc of deal.allocations) {
        if (alloc.repId === rep.id) {
          grossCommissionCents += alloc.totalCommissionCents;
          if (!alloc.isManagerOverride) creditedAcvCents += alloc.creditedAcvCents;
          dealLines.push({
            dealId: deal.id,
            customerName: deal.customerName,
            closeDate: deal.closeDate,
            role: alloc.role,
            splitBps: alloc.splitBps,
            creditedAcvCents: alloc.creditedAcvCents,
            baseCommissionCents: alloc.baseCommissionCents,
            multiYearKickerCents: alloc.multiYearKickerCents,
            spiffCents: alloc.spiffCents,
            totalCommissionCents: alloc.totalCommissionCents
          });
        }
      }
    }

    let periodClawbackCents = 0;
    const clawbackLines = [];
    for (const clw of state.clawbacks) {
      if (clw.period !== period || clw.waived) continue;
      for (const d of clw.repDeductions) {
        if (d.repId === rep.id && d.deductionCents > 0) {
          periodClawbackCents += d.deductionCents;
          clawbackLines.push({
            clawbackId: clw.id,
            dealId: clw.dealId,
            customerName: clw.customerName,
            deductionCents: d.deductionCents
          });
        }
      }
    }

    // Approved dispute adjustments for this rep and period
    let disputeAdjustmentCents = 0;
    for (const disp of state.disputes) {
      if (disp.repId === rep.id && disp.period === period && disp.status === 'resolved_adjusted') {
        disputeAdjustmentCents += disp.adjustmentCents;
      }
    }

    const priorCarryForwardCents = rep.clawbackCarryForwardCents || 0;
    const totalClawbackPool = periodClawbackCents + priorCarryForwardCents;
    let netBeforeDraw = grossCommissionCents + disputeAdjustmentCents - totalClawbackPool;
    let newCarryForwardCents = 0;
    if (netBeforeDraw < 0) {
      newCarryForwardCents = Math.abs(netBeforeDraw);
      netBeforeDraw = 0;
    }

    let drawAdvanceCents = 0;
    let drawRecoveryCents = 0;
    const priorDrawBalance = rep.recoverableDrawBalanceCents || 0;
    let newDrawBalance = priorDrawBalance;

    if (applyDraws && plan) {
      const inRamp = plan.drawType !== 'none' && plan.drawMonthlyCents > 0 && rep.rampMonthIndex < plan.drawMonths;
      if (inRamp) {
        if (netBeforeDraw < plan.drawMonthlyCents) {
          drawAdvanceCents = plan.drawMonthlyCents - netBeforeDraw;
          if (plan.drawType === 'recoverable') {
            newDrawBalance += drawAdvanceCents;
          }
        } else if (plan.drawType === 'recoverable' && priorDrawBalance > 0) {
          // Recover prior recoverable draw ONLY from surplus above the monthly draw guarantee floor
          const surplus = netBeforeDraw - plan.drawMonthlyCents;
          drawRecoveryCents = Math.min(priorDrawBalance, surplus);
          newDrawBalance -= drawRecoveryCents;
        }
        rep.rampMonthIndex += 1;
      } else if (priorDrawBalance > 0 && netBeforeDraw > 0) {
        // Post-ramp: recover remaining draw balance from earned commissions
        drawRecoveryCents = Math.min(priorDrawBalance, netBeforeDraw);
        newDrawBalance -= drawRecoveryCents;
      }
    }

    const netPayoutCents = netBeforeDraw + drawAdvanceCents - drawRecoveryCents;
    rep.recoverableDrawBalanceCents = newDrawBalance;
    rep.clawbackCarryForwardCents = newCarryForwardCents;

    const attainmentBps = Math.round((creditedAcvCents * 10000) / Math.max(1, rep.periodQuotaCents));
    const cert = signCertificate(state, 'CMST1', {
      payrollRunId: runId,
      period,
      repId: rep.id,
      repEmail: rep.email,
      quotaCents: rep.periodQuotaCents,
      creditedAcvCents,
      attainmentBps,
      grossCommissionCents,
      disputeAdjustmentCents,
      clawbackAppliedCents: totalClawbackPool - newCarryForwardCents,
      clawbackCarryForwardCents: newCarryForwardCents,
      drawAdvanceCents,
      drawRecoveryCents,
      recoverableDrawBalanceCents: newDrawBalance,
      netPayoutCents
    });

    const stmt = {
      id: genId('stmt'),
      payrollRunId: runId,
      period,
      repId: rep.id,
      repName: rep.fullName,
      repEmail: rep.email,
      planCode: plan ? plan.code : 'N/A',
      quotaCents: rep.periodQuotaCents,
      creditedAcvCents,
      attainmentBps,
      grossCommissionCents,
      disputeAdjustmentCents,
      periodClawbackCents,
      priorCarryForwardCents,
      clawbackCarryForwardCents: newCarryForwardCents,
      drawAdvanceCents,
      drawRecoveryCents,
      recoverableDrawBalanceCents: newDrawBalance,
      netPayoutCents,
      dealLines,
      clawbackLines,
      certId: cert.certId,
      certificateToken: cert.token,
      createdAt: nowIso()
    };

    statements.push(stmt);
    state.statements.push(stmt);
    state.certificates.push({
      certId: cert.certId,
      prefix: 'CMST1',
      resourceId: stmt.id,
      kid: cert.kid,
      issuedAt: cert.issuedAt,
      token: cert.token
    });

    grandGrossCommissionCents += grossCommissionCents;
    grandClawbacksCents += periodClawbackCents;
    grandDrawAdvanceCents += drawAdvanceCents;
    grandDrawRecoveryCents += drawRecoveryCents;
    grandAdjustmentsCents += disputeAdjustmentCents;
    grandNetPayoutCents += netPayoutCents;
  }

  const run = {
    id: runId,
    period,
    status: 'pending_approval',
    preparedBy: actor && actor.email ? actor.email : 'system',
    preparedAt: nowIso(),
    approvedBy: null,
    approvedAt: null,
    certId: null,
    certificateToken: null,
    statementIds: statements.map((s) => s.id),
    repCount: statements.length,
    totalGrossCommissionCents: grandGrossCommissionCents,
    totalClawbacksCents: grandClawbacksCents,
    totalDrawAdvanceCents: grandDrawAdvanceCents,
    totalDrawRecoveryCents: grandDrawRecoveryCents,
    totalAdjustmentsCents: grandAdjustmentsCents,
    totalNetPayoutCents: grandNetPayoutCents
  };

  state.payrollRuns.push(run);
  appendAudit(state, {
    action: 'payroll.run_generated',
    actor,
    resourceType: 'payroll_run',
    resourceId: run.id,
    details: { period, repCount: statements.length, totalNetPayoutCents: grandNetPayoutCents }
  });

  return { run, statements };
}

module.exports = {
  addMonthsYm,
  buildAmortizationSchedule,
  createAsc606ScheduleForDeal,
  postMonthlyAmortization,
  reverseAsc606ForClawback,
  getTrialBalance,
  generatePayrollRun
};
