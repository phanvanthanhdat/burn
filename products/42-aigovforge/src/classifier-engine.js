'use strict';

/**
 * Deterministic EU AI Act (Regulation (EU) 2024/1689) & ISO/IEC 42001 Classifier Engine.
 * Evaluates Article 5 Prohibited Practices, Article 6 / Annex III High-Risk Systems,
 * Article 51 GPAI Systemic Risk, Article 50 Limited-Risk Transparency obligations,
 * and derives exact ISO/IEC 42001 & NIST AI RMF control requirements.
 */

const PROHIBITED_PRACTICES = {
  subliminal_manipulation: {
    code: 'subliminal_manipulation',
    article: 'EU AI Act Art. 5(1)(a)',
    title: 'Subliminal, Manipulative or Deceptive Techniques Causing Significant Harm',
    severity: 'PROHIBITED'
  },
  vulnerability_exploitation: {
    code: 'vulnerability_exploitation',
    article: 'EU AI Act Art. 5(1)(b)',
    title: 'Exploitation of Age, Disability or Socio-Economic Vulnerability',
    severity: 'PROHIBITED'
  },
  social_scoring: {
    code: 'social_scoring',
    article: 'EU AI Act Art. 5(1)(c)',
    title: 'Social Scoring Leading to Detrimental or Unfavorable Treatment',
    severity: 'PROHIBITED'
  },
  predictive_policing_profiling: {
    code: 'predictive_policing_profiling',
    article: 'EU AI Act Art. 5(1)(d)',
    title: 'Criminal Offence Risk Prediction Solely Based on Profiling / Personality Traits',
    severity: 'PROHIBITED'
  },
  untargeted_facial_scraping: {
    code: 'untargeted_facial_scraping',
    article: 'EU AI Act Art. 5(1)(e)',
    title: 'Untargeted Scraping of Facial Images from Internet or CCTV',
    severity: 'PROHIBITED'
  },
  emotion_recognition_workplace_edu: {
    code: 'emotion_recognition_workplace_edu',
    article: 'EU AI Act Art. 5(1)(f)',
    title: 'Emotion Recognition in Workplace or Educational Institutions',
    severity: 'PROHIBITED'
  },
  biometric_categorization_sensitive: {
    code: 'biometric_categorization_sensitive',
    article: 'EU AI Act Art. 5(1)(g)',
    title: 'Biometric Categorization Inferring Race, Political Opinions, Religion or Sexual Orientation',
    severity: 'PROHIBITED'
  },
  realtime_remote_biometric_public: {
    code: 'realtime_remote_biometric_public',
    article: 'EU AI Act Art. 5(1)(h)',
    title: 'Real-Time Remote Biometric Identification in Publicly Accessible Spaces',
    severity: 'PROHIBITED'
  }
};

const ANNEX_III_DOMAINS = {
  biometrics: {
    code: 'biometrics',
    annexRef: 'Annex III(1)',
    title: 'Biometric Identification, Categorization & Emotion Recognition (Non-Prohibited Contexts)',
    weight: 28
  },
  critical_infrastructure: {
    code: 'critical_infrastructure',
    annexRef: 'Annex III(2)',
    title: 'Safety Components in Critical Digital Infrastructure, Road Traffic, Water, Gas, Heating & Electricity',
    weight: 30
  },
  education_vocational: {
    code: 'education_vocational',
    annexRef: 'Annex III(3)',
    title: 'Education Admission, Student Assessment & Proctoring',
    weight: 24
  },
  employment_hr: {
    code: 'employment_hr',
    annexRef: 'Annex III(4)',
    title: 'Employment, Recruitment, CV Screening, Promotion, Termination & Worker Performance Monitoring',
    weight: 26
  },
  essential_services_credit_insurance: {
    code: 'essential_services_credit_insurance',
    annexRef: 'Annex III(5)',
    title: 'Access to Essential Public/Private Services, Creditworthiness Scoring, Life/Health Insurance Risk Pricing & Emergency Triage',
    weight: 28
  },
  law_enforcement: {
    code: 'law_enforcement',
    annexRef: 'Annex III(6)',
    title: 'Law Enforcement Polygraphs, Evidence Reliability, Risk Assessment & Crime Analytics',
    weight: 30
  },
  migration_asylum: {
    code: 'migration_asylum',
    annexRef: 'Annex III(7)',
    title: 'Migration, Asylum, Visa Examination & Border Control Risk Assessment',
    weight: 28
  },
  justice_democracy: {
    code: 'justice_democracy',
    annexRef: 'Annex III(8)',
    title: 'Administration of Justice, Judicial Fact Interpretation & Election Outcome Influence',
    weight: 28
  }
};

const LIMITED_RISK_TRIGGERS = {
  chatbot_interaction: {
    code: 'chatbot_interaction',
    article: 'EU AI Act Art. 50(1)',
    title: 'Direct Human-AI Interaction (Chatbot / Conversational Assistant)',
    disclosure: 'Users must be clearly informed they are interacting with an AI system.'
  },
  synthetic_media_watermark: {
    code: 'synthetic_media_watermark',
    article: 'EU AI Act Art. 50(2)',
    title: 'Synthetic Audio, Image, Video or Text Generation',
    disclosure: 'Outputs must be marked in a machine-readable format as artificially generated or manipulated.'
  },
  emotion_or_biometric_notice: {
    code: 'emotion_or_biometric_notice',
    article: 'EU AI Act Art. 50(3)',
    title: 'Permitted Emotion Recognition or Biometric Categorization System',
    disclosure: 'Exposed natural persons must be informed of system operation and personal data processing.'
  },
  deepfake_or_public_text: {
    code: 'deepfake_or_public_text',
    article: 'EU AI Act Art. 50(4)',
    title: 'Deepfake Content or AI-Generated Text on Matters of Public Interest',
    disclosure: 'Content must disclose artificial generation or manipulation unless subject to human editorial responsibility.'
  }
};

function normalizeCodeList(list, allowedMap) {
  if (!Array.isArray(list)) return [];
  const seen = new Set();
  const out = [];
  for (const raw of list) {
    const code = String(raw || '').trim().toLowerCase();
    if (allowedMap[code] && !seen.has(code)) {
      seen.add(code);
      out.push(code);
    }
  }
  return out;
}

/**
 * Deterministically classify an AI System under the EU AI Act, ISO/IEC 42001 & NIST AI RMF.
 */
function classifyAiSystem(input = {}) {
  const prohibitedFlags = normalizeCodeList(input.prohibitedPractices, PROHIBITED_PRACTICES);
  const annexIIIDomains = normalizeCodeList(input.annexIIIDomains, ANNEX_III_DOMAINS);
  const transparencyTriggers = normalizeCodeList(input.transparencyTriggers, LIMITED_RISK_TRIGGERS);

  const annexISafetyComponent = Boolean(input.annexISafetyComponent);
  const gpaiTrainingFlopsExp = Number(input.gpaiTrainingFlopsExp || 0); // e.g. 25 means 10^25 FLOPs
  const gpaiSystemicRisk = Boolean(input.gpaiSystemicRisk) || (Number.isFinite(gpaiTrainingFlopsExp) && gpaiTrainingFlopsExp >= 25);
  const autonomousDecisionImpact = Boolean(input.autonomousDecisionImpact);
  const processesPersonalData = Boolean(input.processesPersonalData);
  const processesSpecialCategoryData = Boolean(input.processesSpecialCategoryData);
  const affectsVulnerableGroups = Boolean(input.affectsVulnerableGroups);
  const euMarketExposed = input.euMarketExposed !== false; // default true for SaaS selling into EU
  const article6DerogationClaimed = Boolean(input.article6DerogationClaimed);
  const profilesNaturalPersons = Boolean(input.profilesNaturalPersons);

  // EU AI Act Art. 6(3): Derogation NEVER applies if system performs profiling of natural persons
  const derogationValid = article6DerogationClaimed && !profilesNaturalPersons && !annexISafetyComponent && !gpaiSystemicRisk;

  let riskTier = 'MINIMAL_RISK';
  const matchedRules = [];

  if (prohibitedFlags.length > 0) {
    riskTier = 'PROHIBITED';
    for (const code of prohibitedFlags) {
      matchedRules.push({
        tier: 'PROHIBITED',
        ref: PROHIBITED_PRACTICES[code].article,
        reason: PROHIBITED_PRACTICES[code].title
      });
    }
  } else if (annexISafetyComponent || gpaiSystemicRisk || (annexIIIDomains.length > 0 && !derogationValid)) {
    riskTier = 'HIGH_RISK';
    if (annexISafetyComponent) {
      matchedRules.push({
        tier: 'HIGH_RISK',
        ref: 'EU AI Act Art. 6(1) / Annex I',
        reason: 'AI safety component of a product covered by EU harmonization legislation'
      });
    }
    if (gpaiSystemicRisk) {
      matchedRules.push({
        tier: 'HIGH_RISK',
        ref: 'EU AI Act Art. 51 / Art. 55',
        reason: `General-Purpose AI model with systemic risk (compute >= 10^25 FLOPs or designated)`
      });
    }
    for (const code of annexIIIDomains) {
      matchedRules.push({
        tier: 'HIGH_RISK',
        ref: ANNEX_III_DOMAINS[code].annexRef,
        reason: ANNEX_III_DOMAINS[code].title
      });
    }
    if (article6DerogationClaimed && profilesNaturalPersons) {
      matchedRules.push({
        tier: 'HIGH_RISK',
        ref: 'EU AI Act Art. 6(3) Final Subparagraph',
        reason: 'Art. 6(3) derogation disallowed because system performs profiling of natural persons'
      });
    }
  } else if (transparencyTriggers.length > 0 || derogationValid) {
    riskTier = 'LIMITED_RISK';
    if (derogationValid) {
      matchedRules.push({
        tier: 'LIMITED_RISK',
        ref: 'EU AI Act Art. 6(3) & Art. 6(4)',
        reason: 'Annex III non-profiling narrow procedural derogation claimed (mandatory written assessment & EU database registration required)'
      });
    }
    for (const code of transparencyTriggers) {
      matchedRules.push({
        tier: 'LIMITED_RISK',
        ref: LIMITED_RISK_TRIGGERS[code].article,
        reason: LIMITED_RISK_TRIGGERS[code].title
      });
    }
  } else {
    matchedRules.push({
      tier: 'MINIMAL_RISK',
      ref: 'EU AI Act Art. 95 (Voluntary Codes of Conduct)',
      reason: 'No Article 5, Annex III, or Article 50 triggers detected; voluntary ISO/IEC 42001 governance recommended'
    });
  }

  // Deterministic quantitative Risk Score (0-100)
  let riskScore = 10;
  if (riskTier === 'PROHIBITED') {
    riskScore = 100;
  } else {
    if (riskTier === 'HIGH_RISK') riskScore = 62;
    else if (riskTier === 'LIMITED_RISK') riskScore = 34;

    if (annexIIIDomains.length > 0 && !derogationValid) {
      const maxDomainWeight = Math.max(...annexIIIDomains.map((c) => ANNEX_III_DOMAINS[c].weight));
      riskScore = Math.max(riskScore, 50 + maxDomainWeight);
    }
    if (annexISafetyComponent) riskScore += 10;
    if (gpaiSystemicRisk) riskScore += 12;
    if (autonomousDecisionImpact) riskScore += 8;
    if (processesPersonalData) riskScore += 5;
    if (processesSpecialCategoryData) riskScore += 9;
    if (affectsVulnerableGroups) riskScore += 8;
    if (profilesNaturalPersons) riskScore += 6;
    if (euMarketExposed && riskTier !== 'MINIMAL_RISK') riskScore += 3;
    riskScore = Math.min(99, Math.max(5, Math.round(riskScore)));
  }

  // Obligations Matrix mapped to EU AI Act + ISO/IEC 42001 + NIST AI RMF
  const obligations = [];
  if (riskTier === 'PROHIBITED') {
    obligations.push({
      id: 'OBL_PROHIBITED_BAN',
      framework: 'EU AI Act Art. 5',
      iso42001: 'Clause 6.1.2 / A.5.2',
      nistRmf: 'GOVERN 1.1',
      mandatory: true,
      title: 'Immediate Deployment Prohibition',
      description: 'System engages in an Article 5 prohibited practice. Deployment in the EU is illegal (fines up to EUR 35M or 7% global annual turnover).'
    });
  }
  if (riskTier === 'HIGH_RISK') {
    obligations.push(
      {
        id: 'OBL_RISK_MGMT',
        framework: 'EU AI Act Art. 9',
        iso42001: 'Clause 6.1.2 / 8.2',
        nistRmf: 'MAP 1.1 / MANAGE 1.1',
        mandatory: true,
        title: 'Continuous AI Risk Management System',
        description: 'Maintain lifecycle risk identification, mitigation, and residual risk testing.'
      },
      {
        id: 'OBL_DATA_GOV',
        framework: 'EU AI Act Art. 10',
        iso42001: 'Annex A.7.2-A.7.5',
        nistRmf: 'MAP 2.3 / MEASURE 2.11',
        mandatory: true,
        title: 'Data Governance & Bias Examination',
        description: 'Document training, validation, and testing dataset provenance and demographic bias checks.'
      },
      {
        id: 'OBL_ANNEX_IV',
        framework: 'EU AI Act Art. 11 / Annex IV',
        iso42001: 'Clause 7.5 / A.6.2',
        nistRmf: 'MAP 1.6',
        mandatory: true,
        title: 'Annex IV Technical Documentation & Model Card',
        description: 'Maintain complete architecture, intended purpose, accuracy metrics, and known limitations.'
      },
      {
        id: 'OBL_HUMAN_OVERSIGHT',
        framework: 'EU AI Act Art. 14',
        iso42001: 'Annex A.9.3',
        nistRmf: 'GOVERN 3.2 / MANAGE 2.4',
        mandatory: true,
        title: 'Human Oversight & Override Stop-Button',
        description: 'Define human-in-the-loop / human-on-the-loop review procedures and intervention controls.'
      },
      {
        id: 'OBL_REDTEAM_ROBUSTNESS',
        framework: 'EU AI Act Art. 15',
        iso42001: 'Annex A.6.2.4 / A.8.2',
        nistRmf: 'MEASURE 2.5 / 2.7',
        mandatory: true,
        title: 'Accuracy, Robustness & Adversarial Red-Team Testing',
        description: 'Pass adversarial jailbreak, robustness, and fairness evaluation prior to production release.'
      },
      {
        id: 'OBL_FRIA',
        framework: 'EU AI Act Art. 27',
        iso42001: 'Clause 6.1.4 / Annex A.5',
        nistRmf: 'MAP 5.1 / MEASURE 2.11',
        mandatory: true,
        title: 'Fundamental Rights Impact Assessment (FRIA)',
        description: 'Complete and dual-control sign off FRIA evaluating impact on fundamental rights before deployment.'
      },
      {
        id: 'OBL_CONFORMITY',
        framework: 'EU AI Act Art. 43 & Art. 47 / Annex V',
        iso42001: 'Clause 9.2 / 9.3',
        nistRmf: 'GOVERN 1.4',
        mandatory: true,
        title: 'EU Declaration of Conformity (Ed25519 AIGF1)',
        description: 'Issue signed Annex V Declaration of Conformity and register system in EU database (Art. 49).'
      },
      {
        id: 'OBL_POST_MARKET',
        framework: 'EU AI Act Art. 72 & Art. 73',
        iso42001: 'Clause 9.1 / 10.1',
        nistRmf: 'MANAGE 4.1',
        mandatory: true,
        title: 'Post-Market Monitoring & Serious Incident Reporting',
        description: 'Monitor production drift and report serious AI incidents within statutory 2/10/15-day deadlines.'
      }
    );
  }
  if (riskTier === 'LIMITED_RISK' || transparencyTriggers.length > 0) {
    obligations.push({
      id: 'OBL_ART50_TRANSPARENCY',
      framework: 'EU AI Act Art. 50',
      iso42001: 'Annex A.8.2 / A.8.3',
      nistRmf: 'MAP 1.5 / GOVERN 4.1',
      mandatory: true,
      title: 'Article 50 User Transparency & AI Disclosure Notice',
      description: 'Clearly inform natural persons of AI interaction or synthetic content generation.'
    });
  }
  if (riskTier !== 'PROHIBITED') {
    obligations.push({
      id: 'OBL_AI_LITERACY',
      framework: 'EU AI Act Art. 4',
      iso42001: 'Clause 7.2 / 7.3',
      nistRmf: 'GOVERN 2.2',
      mandatory: true,
      title: 'Staff AI Literacy & Operator Training',
      description: 'Ensure operators and deployers maintain sufficient AI literacy for safe system oversight.'
    });
  }

  return {
    riskTier,
    riskScore,
    euMarketExposed,
    derogationValid,
    prohibitedPractices: prohibitedFlags,
    annexIIIDomains,
    transparencyTriggers,
    annexISafetyComponent,
    gpaiSystemicRisk,
    gpaiTrainingFlopsExp: gpaiTrainingFlopsExp || 0,
    autonomousDecisionImpact,
    processesPersonalData,
    processesSpecialCategoryData,
    affectsVulnerableGroups,
    profilesNaturalPersons,
    requiresFria: riskTier === 'HIGH_RISK',
    requiresConformity: riskTier === 'HIGH_RISK',
    requiresRedTeamPass: riskTier === 'HIGH_RISK' || gpaiSystemicRisk,
    requiresArt50Notice: riskTier === 'LIMITED_RISK' || transparencyTriggers.length > 0,
    deployBlockedByLaw: riskTier === 'PROHIBITED',
    matchedRules,
    obligations,
    enforcementTimeline:
      riskTier === 'PROHIBITED'
        ? 'In force since 2025-02-02 (Art. 5 Ban)'
        : gpaiSystemicRisk
          ? 'In force since 2025-08-02 (GPAI Rules)'
          : riskTier === 'HIGH_RISK'
            ? 'Full Annex III enforcement 2026-08-02'
            : 'Art. 4 AI Literacy in force; Art. 50 Transparency 2026-08-02'
  };
}

module.exports = {
  PROHIBITED_PRACTICES,
  ANNEX_III_DOMAINS,
  LIMITED_RISK_TRIGGERS,
  classifyAiSystem
};
