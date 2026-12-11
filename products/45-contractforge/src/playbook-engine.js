'use strict';

const { randomId, sanitizeObject } = require('./security');

const DEFAULT_PLAYBOOK_RULES = [
  {
    id: 'pb_lol',
    clauseType: 'LIMITATION_OF_LIABILITY',
    title: 'Limitation of Liability Cap',
    standardPosition: 'Mutual cap equal to 12 months fees paid or payable; exclusion of indirect/consequential damages.',
    fallbackTier1: '24 months fees paid or payable for direct damages; mutual consequential waiver.',
    fallbackTier2: '2x-3x Supercap strictly limited to Data Breach / Confidentiality / IP Indemnification.',
    redlineBlocker: 'Uncapped or unlimited direct/consequential liability for SaaS provider.',
    approverTrack: 'LEGAL_AND_FINANCE',
    weights: { STANDARD: 0, FALLBACK_APPROVED: 8, ESCALATION_REQUIRED: 18, REDLINE_BLOCKER: 35 },
    blockerPatterns: ['unlimited liability', 'uncapped liability', 'no cap on liability', 'without limitation of liability', 'liability shall not be limited'],
    escalationPatterns: ['supercap', '3x fees', 'three times', '5x fees', 'consequential damages recoverable', '24 months'],
    standardPatterns: ['12 months', 'twelve (12) months', 'twelve months', 'fees paid in the preceding 12']
  },
  {
    id: 'pb_indem',
    clauseType: 'INDEMNIFICATION',
    title: 'Indemnification & Defense',
    standardPosition: 'Mutual IP infringement & third-party bodily injury/property indemnity, subject to notice and control of defense.',
    fallbackTier1: 'Add data-breach indemnity capped at Supercap (2x annual fees).',
    fallbackTier2: 'Broad third-party breach indemnity subject to liability cap.',
    redlineBlocker: 'Unilateral uncapped indemnity covering any breach of contract or customer-supplied data.',
    approverTrack: 'LEGAL',
    weights: { STANDARD: 0, FALLBACK_APPROVED: 6, ESCALATION_REQUIRED: 15, REDLINE_BLOCKER: 25 },
    blockerPatterns: ['unilateral indemnity', 'uncapped indemnity', 'indemnify for any breach', 'unlimited indemnification'],
    escalationPatterns: ['broad indemnity', 'indemnify without cap', 'indemnify customer data'],
    standardPatterns: ['mutual indemnification', 'intellectual property infringement', 'control of defense']
  },
  {
    id: 'pb_dpa',
    clauseType: 'DATA_PRIVACY_DPA',
    title: 'GDPR/CCPA DPA & Breach Notification',
    standardPosition: 'Standard Contractual Clauses (SCCs), 72-hour personal data breach notice, 30-day subprocessor notice, 30-day post-termination deletion.',
    fallbackTier1: '48-hour security incident notice; 45-day subprocessor advance notice.',
    fallbackTier2: '24-hour confirmed breach notice with reasonable cooperation.',
    redlineBlocker: 'Immediate/<12h unconfirmed incident notice, zero subprocessor change rights, or audit-at-will without notice.',
    approverTrack: 'LEGAL_AND_INFOSEC',
    weights: { STANDARD: 0, FALLBACK_APPROVED: 5, ESCALATION_REQUIRED: 12, REDLINE_BLOCKER: 20 },
    blockerPatterns: ['within 12 hours', 'immediate breach notification', 'unannounced onsite audit', 'prior written consent for any subprocessor', 'prohibit all subprocessors'],
    escalationPatterns: ['within 24 hours', '24-hour breach', 'onsite audit right'],
    standardPatterns: ['72 hours', 'standard contractual clauses', 'gdpr', '30 days deletion']
  },
  {
    id: 'pb_autorenew',
    clauseType: 'AUTO_RENEWAL_NOTICE',
    title: 'Auto-Renewal & Opt-Out Notice Window',
    standardPosition: 'Annual term with <= 30 days non-renewal notice or mutual written opt-in.',
    fallbackTier1: 'Annual auto-renewal with 45-60 days advance opt-out notice.',
    fallbackTier2: 'Multi-year commitment with explicit executive budget approval.',
    redlineBlocker: 'Evergreen auto-renewal with >= 90 days lock-in notice window or silent multi-year auto-extension.',
    approverTrack: 'FINANCE',
    weights: { STANDARD: 0, FALLBACK_APPROVED: 4, ESCALATION_REQUIRED: 10, REDLINE_BLOCKER: 18 },
    blockerPatterns: ['90 days prior', 'ninety (90) days', '120 days notice', 'automatically renew for successive 3-year', 'evergreen non-cancellable'],
    escalationPatterns: ['60 days prior', 'sixty (60) days', 'auto-renew for 2 years'],
    standardPatterns: ['30 days prior', 'thirty (30) days', 'mutual written agreement', 'opt-in renewal']
  },
  {
    id: 'pb_escalator',
    clauseType: 'PRICE_ESCALATOR',
    title: 'Renewal Price Escalator / CPI Cap',
    standardPosition: 'Annual renewal price increase capped at <= 5% or CPI, whichever is lower.',
    fallbackTier1: 'Annual renewal uplift capped at 7% with 60 days advance notice.',
    fallbackTier2: 'Fixed pricing for 2 years, then capped at 8%.',
    redlineBlocker: 'Uncapped unilateral renewal pricing or > 10% mandatory annual price escalator.',
    approverTrack: 'FINANCE',
    weights: { STANDARD: 0, FALLBACK_APPROVED: 4, ESCALATION_REQUIRED: 10, REDLINE_BLOCKER: 15 },
    blockerPatterns: ['sole discretion price increase', 'uncapped price increase', '15% annual uplift', '12% increase', 'without price cap', 'unilateral fee adjustment'],
    escalationPatterns: ['8% annual', '9% annual', '10% annual', 'cpi plus 5%'],
    standardPatterns: ['not exceed 5%', 'capped at 5%', 'capped at 3%', 'cpi cap']
  },
  {
    id: 'pb_t4c',
    clauseType: 'TERMINATION_CONVENIENCE',
    title: 'Termination for Convenience',
    standardPosition: 'Termination for material uncured breach (30-day cure period); non-cancellable committed term.',
    fallbackTier1: 'Termination for convenience with 60 days notice and early-termination fee of remaining commit.',
    fallbackTier2: 'Annual break clause at Year 2 anniversary without refund of prepaid fees.',
    redlineBlocker: 'Unilateral termination for convenience <= 30 days with full pro-rata refund on committed sell-side deal.',
    approverTrack: 'LEGAL_AND_FINANCE',
    weights: { STANDARD: 0, FALLBACK_APPROVED: 5, ESCALATION_REQUIRED: 12, REDLINE_BLOCKER: 22 },
    blockerPatterns: ['terminate for convenience upon 15 days', 'terminate at any time with pro-rata refund', 'terminate for convenience with full refund', 'cancellable at will with refund'],
    escalationPatterns: ['terminate for convenience upon 60 days', 'termination for convenience without cause'],
    standardPatterns: ['material breach', '30 days cure', 'non-cancellable']
  },
  {
    id: 'pb_ip',
    clauseType: 'IP_OWNERSHIP',
    title: 'Intellectual Property & Work-for-Hire',
    standardPosition: 'Vendor retains all platform/background/foreground IP; Customer retains all Customer Data.',
    fallbackTier1: 'Customer owns bespoke custom deliverables; Vendor retains reusable tooling & platform IP.',
    fallbackTier2: 'Joint ownership strictly limited to named co-development specs.',
    redlineBlocker: 'Work-made-for-hire assignment of core SaaS platform IP or open-source copyleft contamination.',
    approverTrack: 'LEGAL',
    weights: { STANDARD: 0, FALLBACK_APPROVED: 6, ESCALATION_REQUIRED: 16, REDLINE_BLOCKER: 35 },
    blockerPatterns: ['work made for hire', 'assigns all intellectual property in the platform', 'customer shall own all software', 'transfer of background ip'],
    escalationPatterns: ['joint ownership of ip', 'exclusive license to vendor platform'],
    standardPatterns: ['vendor retains all right, title, and interest', 'customer retains all rights to customer data']
  },
  {
    id: 'pb_sla',
    clauseType: 'SLA_CREDITS',
    title: 'SLA Uptime & Service Credits',
    standardPosition: '99.9% monthly uptime commitment; tiered credits capped at 10% monthly fee as sole and exclusive remedy.',
    fallbackTier1: '99.95% uptime; credits capped at 20% monthly fee.',
    fallbackTier2: 'Chronic failure termination right only after 3 consecutive months below 99.0%.',
    redlineBlocker: '99.99% uptime with immediate penalty refunds or uncapped liquidated damages.',
    approverTrack: 'LEGAL_AND_FINANCE',
    weights: { STANDARD: 0, FALLBACK_APPROVED: 4, ESCALATION_REQUIRED: 10, REDLINE_BLOCKER: 15 },
    blockerPatterns: ['99.99% uptime', 'liquidated damages', 'uncapped service credits', '100% monthly fee credit'],
    escalationPatterns: ['99.95% uptime', 'chronic sla termination', '25% monthly credit'],
    standardPatterns: ['99.9%', 'sole and exclusive remedy', '10% of monthly fees']
  },
  {
    id: 'pb_law',
    clauseType: 'GOVERNING_LAW_VENUE',
    title: 'Governing Law & Jurisdiction',
    standardPosition: 'State of Delaware, New York, England & Wales, or Singapore courts.',
    fallbackTier1: 'Neutral ICC/SIAC/AAA arbitration or counterparty home state in US/EU.',
    fallbackTier2: 'Silent governing law or defendant home venue.',
    redlineBlocker: 'Sanctioned jurisdiction or mandatory punitive foreign local court outside insured territory.',
    approverTrack: 'LEGAL',
    weights: { STANDARD: 0, FALLBACK_APPROVED: 3, ESCALATION_REQUIRED: 7, REDLINE_BLOCKER: 10 },
    blockerPatterns: ['exclusive jurisdiction of non-insured venue', 'waiver of sovereign immunity'],
    escalationPatterns: ['local foreign arbitration', 'non-standard venue'],
    standardPatterns: ['delaware', 'new york', 'england and wales', 'singapore', 'california']
  },
  {
    id: 'pb_pay',
    clauseType: 'PAYMENT_TERMS',
    title: 'Payment Terms & Invoicing',
    standardPosition: 'Annual upfront invoicing, Net 30 payment terms, undisputed invoice obligation.',
    fallbackTier1: 'Net 45 payment terms or semi-annual invoicing for >= $100k ACV.',
    fallbackTier2: 'Net 60 payment terms with late-payment interest at 1.5%/mo.',
    redlineBlocker: 'Net 90+ payment terms or subjective milestone acceptance withholding.',
    approverTrack: 'FINANCE',
    weights: { STANDARD: 0, FALLBACK_APPROVED: 3, ESCALATION_REQUIRED: 8, REDLINE_BLOCKER: 12 },
    blockerPatterns: ['net 90', 'net 120', 'payment contingent on subjective acceptance', 'pay when paid'],
    escalationPatterns: ['net 60', 'quarterly in arrears'],
    standardPatterns: ['net 30', 'annual upfront', 'within thirty (30) days']
  }
];

function ensurePlaybookSeeded(store) {
  if (!Array.isArray(store.state.playbookRules) || store.state.playbookRules.length === 0) {
    store.state.playbookRules = JSON.parse(JSON.stringify(DEFAULT_PLAYBOOK_RULES));
  }
  return store.state.playbookRules;
}

function addOrUpdatePlaybookRule(store, input, actorEmail = 'system') {
  const clean = sanitizeObject(input || {});
  const clauseType = String(clean.clauseType || '').trim().toUpperCase();
  if (!clauseType || !clean.title) {
    const err = new Error('Playbook rule requires clauseType and title');
    err.status = 400;
    err.code = 'PLAYBOOK_INVALID';
    throw err;
  }
  ensurePlaybookSeeded(store);
  const existing = store.state.playbookRules.find((r) => r.clauseType === clauseType);
  const ruleData = {
    id: existing ? existing.id : randomId('pb'),
    clauseType,
    title: String(clean.title),
    standardPosition: String(clean.standardPosition || ''),
    fallbackTier1: String(clean.fallbackTier1 || ''),
    fallbackTier2: String(clean.fallbackTier2 || ''),
    redlineBlocker: String(clean.redlineBlocker || ''),
    approverTrack: String(clean.approverTrack || 'LEGAL'),
    weights: {
      STANDARD: Number(clean.weights?.STANDARD ?? 0),
      FALLBACK_APPROVED: Number(clean.weights?.FALLBACK_APPROVED ?? 5),
      ESCALATION_REQUIRED: Number(clean.weights?.ESCALATION_REQUIRED ?? 12),
      REDLINE_BLOCKER: Number(clean.weights?.REDLINE_BLOCKER ?? 25)
    },
    blockerPatterns: Array.isArray(clean.blockerPatterns) ? clean.blockerPatterns.map((p) => String(p).toLowerCase()) : (existing?.blockerPatterns || []),
    escalationPatterns: Array.isArray(clean.escalationPatterns) ? clean.escalationPatterns.map((p) => String(p).toLowerCase()) : (existing?.escalationPatterns || []),
    standardPatterns: Array.isArray(clean.standardPatterns) ? clean.standardPatterns.map((p) => String(p).toLowerCase()) : (existing?.standardPatterns || []),
    updatedAt: new Date().toISOString()
  };

  if (existing) {
    Object.assign(existing, ruleData);
  } else {
    store.state.playbookRules.push(ruleData);
  }
  store.appendAudit({
    action: existing ? 'playbook.rule.updated' : 'playbook.rule.created',
    actor: actorEmail,
    resourceType: 'playbook_rule',
    resourceId: ruleData.id,
    details: { clauseType, title: ruleData.title, approverTrack: ruleData.approverTrack }
  });
  store.save();
  return ruleData;
}

/**
 * Deterministic zero-eval, zero-ReDoS clause & text risk evaluator.
 * Evaluates both structured clause entries and raw MSA/DPA text blocks.
 */
function analyzeContractRisk(store, { text = '', clauses = [], financials = {}, direction = 'SELL_SIDE' } = {}) {
  const rules = ensurePlaybookSeeded(store);
  const ruleMap = new Map(rules.map((r) => [r.clauseType, r]));
  const lowerText = String(text || '').toLowerCase();
  const findings = [];
  const seenTypes = new Set();

  // 1. Evaluate explicit structured clauses first
  for (const rawClause of Array.isArray(clauses) ? clauses : []) {
    const clauseType = String(rawClause.clauseType || 'CUSTOM').toUpperCase();
    const rule = ruleMap.get(clauseType);
    const clauseText = String(rawClause.text || rawClause.summary || '');
    const lowerClause = clauseText.toLowerCase();
    let tier = rawClause.tier ? String(rawClause.tier).toUpperCase() : null;
    let matchedSignal = null;

    if (!tier && rule) {
      const hitBlocker = (rule.blockerPatterns || []).find((p) => lowerClause.includes(p));
      const hitEscalation = (rule.escalationPatterns || []).find((p) => lowerClause.includes(p));
      const hitStandard = (rule.standardPatterns || []).find((p) => lowerClause.includes(p));
      if (hitBlocker) {
        tier = 'REDLINE_BLOCKER';
        matchedSignal = hitBlocker;
      } else if (hitEscalation) {
        tier = 'ESCALATION_REQUIRED';
        matchedSignal = hitEscalation;
      } else if (hitStandard) {
        tier = 'STANDARD';
        matchedSignal = hitStandard;
      } else {
        tier = 'FALLBACK_APPROVED';
        matchedSignal = 'non_standard_language';
      }
    }
    if (!tier) tier = 'STANDARD';
    const weight = rule ? Number(rule.weights?.[tier] ?? 0) : (tier === 'REDLINE_BLOCKER' ? 25 : tier === 'ESCALATION_REQUIRED' ? 12 : tier === 'FALLBACK_APPROVED' ? 5 : 0);
    seenTypes.add(clauseType);
    findings.push({
      id: rawClause.id || randomId('cl'),
      clauseType,
      title: rule ? rule.title : String(rawClause.title || clauseType),
      tier,
      riskPoints: weight,
      approverTrack: rule ? rule.approverTrack : 'LEGAL',
      matchedSignal,
      excerpt: clauseText.slice(0, 240),
      recommendedFallback: rule ? (tier === 'REDLINE_BLOCKER' ? rule.fallbackTier1 : rule.standardPosition) : '',
      resolved: Boolean(rawClause.resolved)
    });
  }

  // 2. Scan raw contract text against remaining playbook rules (substring match = O(N), zero ReDoS)
  if (lowerText.trim().length > 0) {
    for (const rule of rules) {
      if (seenTypes.has(rule.clauseType)) continue;
      const hitBlocker = (rule.blockerPatterns || []).find((p) => lowerText.includes(p));
      const hitEscalation = !hitBlocker ? (rule.escalationPatterns || []).find((p) => lowerText.includes(p)) : null;
      const hitStandard = !hitBlocker && !hitEscalation ? (rule.standardPatterns || []).find((p) => lowerText.includes(p)) : null;

      if (hitBlocker || hitEscalation || hitStandard) {
        const tier = hitBlocker ? 'REDLINE_BLOCKER' : hitEscalation ? 'ESCALATION_REQUIRED' : 'STANDARD';
        const signal = hitBlocker || hitEscalation || hitStandard;
        const idx = lowerText.indexOf(signal);
        const start = Math.max(0, idx - 45);
        const end = Math.min(text.length, idx + signal.length + 75);
        seenTypes.add(rule.clauseType);
        findings.push({
          id: randomId('cl'),
          clauseType: rule.clauseType,
          title: rule.title,
          tier,
          riskPoints: Number(rule.weights?.[tier] ?? 0),
          approverTrack: rule.approverTrack,
          matchedSignal: signal,
          excerpt: String(text).slice(start, end).trim(),
          recommendedFallback: tier === 'REDLINE_BLOCKER' ? rule.fallbackTier1 : rule.standardPosition,
          resolved: false
        });
      }
    }
  }

  // 3. Deterministic commercial guardrail checks on structured financial terms
  const ws = store.state.workspace;
  const noticeDays = Number(financials.noticePeriodDays ?? 0);
  if (financials.autoRenew && noticeDays >= 90 && !seenTypes.has('AUTO_RENEWAL_NOTICE')) {
    const rule = ruleMap.get('AUTO_RENEWAL_NOTICE');
    findings.push({
      id: randomId('cl'),
      clauseType: 'AUTO_RENEWAL_NOTICE',
      title: rule ? rule.title : 'Auto-Renewal Notice Trap',
      tier: 'REDLINE_BLOCKER',
      riskPoints: rule ? rule.weights.REDLINE_BLOCKER : 18,
      approverTrack: 'FINANCE',
      matchedSignal: `autoRenew=true,noticePeriodDays=${noticeDays}`,
      excerpt: `Auto-renewal requires ${noticeDays} days prior notice (exceeds standard ${ws.maxStandardNoticeDays}d).`,
      recommendedFallback: rule ? rule.fallbackTier1 : 'Reduce notice period to <= 30 days.',
      resolved: false
    });
  }

  const cpiCapBps = Number(financials.cpiCapBps ?? 0);
  const uncappedEscalator = Boolean(financials.uncappedEscalator);
  if ((uncappedEscalator || cpiCapBps > 1000) && !seenTypes.has('PRICE_ESCALATOR')) {
    const rule = ruleMap.get('PRICE_ESCALATOR');
    findings.push({
      id: randomId('cl'),
      clauseType: 'PRICE_ESCALATOR',
      title: rule ? rule.title : 'Price Escalator Cap',
      tier: 'REDLINE_BLOCKER',
      riskPoints: rule ? rule.weights.REDLINE_BLOCKER : 15,
      approverTrack: 'FINANCE',
      matchedSignal: uncappedEscalator ? 'uncappedEscalator=true' : `cpiCapBps=${cpiCapBps}`,
      excerpt: uncappedEscalator
        ? 'Uncapped renewal price escalator exposes budget to arbitrary uplift.'
        : `Annual escalator ${(cpiCapBps / 100).toFixed(2)}% exceeds maximum 10.00% threshold.`,
      recommendedFallback: rule ? rule.standardPosition : 'Cap annual uplift at <= 5% or CPI.',
      resolved: false
    });
  }

  const liabilityCapType = String(financials.liabilityCapType || '').toLowerCase();
  if (liabilityCapType === 'uncapped' && !seenTypes.has('LIMITATION_OF_LIABILITY')) {
    const rule = ruleMap.get('LIMITATION_OF_LIABILITY');
    findings.push({
      id: randomId('cl'),
      clauseType: 'LIMITATION_OF_LIABILITY',
      title: rule ? rule.title : 'Limitation of Liability Cap',
      tier: 'REDLINE_BLOCKER',
      riskPoints: rule ? rule.weights.REDLINE_BLOCKER : 35,
      approverTrack: 'LEGAL_AND_FINANCE',
      matchedSignal: 'liabilityCapType=uncapped',
      excerpt: 'Contract specifies uncapped liability without a 12-month or 24-month cap.',
      recommendedFallback: rule ? rule.fallbackTier1 : 'Cap direct liability at 12-24 months fees.',
      resolved: false
    });
  }

  const unresolvedFindings = findings.filter((f) => !f.resolved);
  const rawScore = unresolvedFindings.reduce((acc, f) => acc + Number(f.riskPoints || 0), 0);
  const riskScore = Math.min(100, rawScore);
  const blockerCount = unresolvedFindings.filter((f) => f.tier === 'REDLINE_BLOCKER').length;
  const escalationCount = unresolvedFindings.filter((f) => f.tier === 'ESCALATION_REQUIRED').length;

  let riskBand = 'LOW';
  if (riskScore >= 55 || blockerCount >= 2) {
    riskBand = 'CRITICAL';
  } else if (riskScore >= 30 || blockerCount >= 1) {
    riskBand = 'HIGH';
  } else if (riskScore >= 12 || escalationCount >= 1) {
    riskBand = 'MEDIUM';
  }

  const requiredTracks = new Set();
  for (const f of unresolvedFindings) {
    if (f.tier === 'REDLINE_BLOCKER' || f.tier === 'ESCALATION_REQUIRED') {
      if (f.approverTrack === 'LEGAL_AND_FINANCE') {
        requiredTracks.add('LEGAL');
        requiredTracks.add('FINANCE');
      } else if (f.approverTrack === 'LEGAL_AND_INFOSEC') {
        requiredTracks.add('LEGAL');
      } else {
        requiredTracks.add(f.approverTrack);
      }
    }
  }
  const acvCents = Math.max(0, Math.trunc(Number(financials.acvCents) || 0));
  if (acvCents >= (ws.financeApprovalThresholdCents || 5_000_000)) {
    requiredTracks.add('FINANCE');
  }
  if (blockerCount > 0 || riskBand === 'CRITICAL') {
    requiredTracks.add('LEGAL');
    requiredTracks.add('FINANCE');
  }

  return {
    direction,
    riskScore,
    riskBand,
    blockerCount,
    escalationCount,
    dualControlRequired: blockerCount > 0 || riskBand === 'CRITICAL' || requiredTracks.size >= 2,
    requiredApproverTracks: Array.from(requiredTracks),
    findings
  };
}

module.exports = {
  DEFAULT_PLAYBOOK_RULES,
  ensurePlaybookSeeded,
  addOrUpdatePlaybookRule,
  analyzeContractRisk
};
