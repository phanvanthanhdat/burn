'use strict';

const { randomId, signEd25519Certificate, appendAudit } = require('./security');

/**
 * Computes real-time EU AI Act, ISO/IEC 42001 & NIST AI RMF governance readiness
 * and issues signed Ed25519 Workspace AI Governance Posture Certificates (AIGP1).
 */
function computeCompliancePosture(state) {
  const systems = (state.aiSystems || []).filter((s) => s.status !== 'RETIRED');
  const highRiskSystems = systems.filter((s) => s.classification && s.classification.riskTier === 'HIGH_RISK');
  const limitedRiskSystems = systems.filter((s) => s.classification && s.classification.riskTier === 'LIMITED_RISK');
  const prohibitedActive = systems.filter(
    (s) =>
      s.classification &&
      s.classification.riskTier === 'PROHIBITED' &&
      s.status !== 'PROHIBITED_BLOCKED'
  );
  const frias = state.frias || [];
  const evidence = state.evidenceVault || [];
  const shadowTools = state.shadowAiTools || [];
  const incidents = state.incidents || [];
  const nowMs = Date.now();

  const hrWithAnnexIV = highRiskSystems.filter(
    (s) => s.annexIV && s.annexIV.intendedPurpose && s.annexIV.humanOversight && s.annexIV.dataGovernance
  );
  const hrWithApprovedFria = highRiskSystems.filter((s) =>
    frias.some((f) => f.systemId === s.id && f.status === 'APPROVED' && f.certificate)
  );
  const hrWithValidRedTeam = highRiskSystems.filter((s) =>
    evidence.some(
      (e) =>
        e.systemId === s.id &&
        e.evaluation &&
        e.evaluation.passed &&
        Date.parse(e.expiresAt) > nowMs
    )
  );
  const hrWithValidConformity = highRiskSystems.filter(
    (s) =>
      s.conformity &&
      s.conformity.certificate &&
      (!s.conformity.expiresAt || Date.parse(s.conformity.expiresAt) > nowMs)
  );
  const limitedWithNotice = limitedRiskSystems.filter(
    (s) => s.transparencyNotice && s.transparencyNotice.trim().length >= 10
  );
  const unreviewedShadow = shadowTools.filter((t) => t.status === 'DISCOVERED' || t.status === 'PENDING_REVIEW');
  const overdueIncidents = incidents.filter(
    (i) => i.status !== 'CLOSED' && !i.regulatorNotifiedAt && i.reportingDeadlineAt && Date.parse(i.reportingDeadlineAt) < nowMs
  );

  const controls = [
    {
      id: 'EU-AI-ART5',
      framework: 'EU AI Act Art. 5',
      iso42001: 'Clause 6.1.2',
      nistRmf: 'GOVERN 1.1',
      title: 'Zero Active Prohibited AI Practices',
      status: prohibitedActive.length === 0 ? 'PASS' : 'FAIL',
      weight: 16,
      detail:
        prohibitedActive.length === 0
          ? 'All Article 5 prohibited systems are blocked from deployment.'
          : `${prohibitedActive.length} prohibited system(s) not marked PROHIBITED_BLOCKED.`
    },
    {
      id: 'EU-AI-ART6-REG',
      framework: 'EU AI Act Art. 6 & Art. 49',
      iso42001: 'Clause 4.1 / A.4.2',
      nistRmf: 'MAP 1.1',
      title: 'AI System Inventory & Deterministic Risk Classification',
      status: systems.length > 0 && systems.every((s) => s.classification && s.classification.riskTier) ? 'PASS' : 'PARTIAL',
      weight: 12,
      detail: `${systems.length} active AI system(s) registered and classified.`
    },
    {
      id: 'EU-AI-ART11-ANNEXIV',
      framework: 'EU AI Act Art. 11 / Annex IV',
      iso42001: 'Clause 7.5 / A.6.2',
      nistRmf: 'MAP 1.6',
      title: 'High-Risk Annex IV Technical Docs & Art. 14 Human Oversight',
      status:
        highRiskSystems.length === 0 || hrWithAnnexIV.length === highRiskSystems.length
          ? 'PASS'
          : hrWithAnnexIV.length > 0
            ? 'PARTIAL'
            : 'FAIL',
      weight: 14,
      detail: `${hrWithAnnexIV.length}/${highRiskSystems.length} High-Risk system(s) have complete Annex IV & human oversight docs.`
    },
    {
      id: 'EU-AI-ART27-FRIA',
      framework: 'EU AI Act Art. 27',
      iso42001: 'Clause 6.1.4 / A.5',
      nistRmf: 'MAP 5.1',
      title: 'Dual-Control Fundamental Rights Impact Assessments (FRIA)',
      status:
        highRiskSystems.length === 0 || hrWithApprovedFria.length === highRiskSystems.length
          ? 'PASS'
          : hrWithApprovedFria.length > 0
            ? 'PARTIAL'
            : 'FAIL',
      weight: 14,
      detail: `${hrWithApprovedFria.length}/${highRiskSystems.length} High-Risk system(s) hold signed AIFR1 FRIA certificates.`
    },
    {
      id: 'EU-AI-ART15-REDTEAM',
      framework: 'EU AI Act Art. 15',
      iso42001: 'Annex A.6.2.4',
      nistRmf: 'MEASURE 2.5',
      title: 'Encrypted Adversarial Red-Team & Bias Evidence Vault',
      status:
        highRiskSystems.length === 0 || hrWithValidRedTeam.length === highRiskSystems.length
          ? 'PASS'
          : hrWithValidRedTeam.length > 0
            ? 'PARTIAL'
            : 'FAIL',
      weight: 14,
      detail: `${hrWithValidRedTeam.length}/${highRiskSystems.length} High-Risk system(s) have non-expired passing AIRT1 red-team proofs.`
    },
    {
      id: 'EU-AI-ART47-CONFORMITY',
      framework: 'EU AI Act Art. 47 / Annex V',
      iso42001: 'Clause 9.2 / 9.3',
      nistRmf: 'GOVERN 1.4',
      title: 'Signed Annex V Declarations of Conformity (AIGF1)',
      status:
        highRiskSystems.length === 0 || hrWithValidConformity.length === highRiskSystems.length
          ? 'PASS'
          : hrWithValidConformity.length > 0
            ? 'PARTIAL'
            : 'FAIL',
      weight: 12,
      detail: `${hrWithValidConformity.length}/${highRiskSystems.length} High-Risk system(s) hold active AIGF1 conformity certificates.`
    },
    {
      id: 'EU-AI-ART50-TRANSPARENCY',
      framework: 'EU AI Act Art. 50',
      iso42001: 'Annex A.8.2',
      nistRmf: 'GOVERN 4.1',
      title: 'Limited-Risk AI Transparency & Disclosure Notices',
      status:
        limitedRiskSystems.length === 0 || limitedWithNotice.length === limitedRiskSystems.length
          ? 'PASS'
          : 'PARTIAL',
      weight: 6,
      detail: `${limitedWithNotice.length}/${limitedRiskSystems.length} Limited-Risk system(s) publish Article 50 notices.`
    },
    {
      id: 'ISO42001-SHADOW-AI',
      framework: 'ISO/IEC 42001 A.10.2',
      iso42001: 'Annex A.10.2 / A.10.3',
      nistRmf: 'GOVERN 6.1',
      title: 'Third-Party & Shadow-AI Tool Intake Governance',
      status: unreviewedShadow.length === 0 ? 'PASS' : 'PARTIAL',
      weight: 6,
      detail:
        unreviewedShadow.length === 0
          ? `All ${shadowTools.length} discovered third-party AI tool(s) triaged.`
          : `${unreviewedShadow.length} Shadow-AI tool(s) awaiting governance review.`
    },
    {
      id: 'EU-AI-ART73-INCIDENTS',
      framework: 'EU AI Act Art. 73',
      iso42001: 'Clause 10.1',
      nistRmf: 'MANAGE 4.1',
      title: 'Post-Market Serious AI Incident Reporting Compliance',
      status: overdueIncidents.length === 0 ? 'PASS' : 'FAIL',
      weight: 6,
      detail:
        overdueIncidents.length === 0
          ? 'Zero overdue Art. 73 serious AI incident regulator notifications.'
          : `${overdueIncidents.length} serious AI incident(s) past statutory reporting deadline.`
    }
  ];

  let earned = 0;
  let totalWeight = 0;
  for (const c of controls) {
    totalWeight += c.weight;
    if (c.status === 'PASS') earned += c.weight;
    else if (c.status === 'PARTIAL') earned += c.weight * 0.5;
  }
  const readinessScore = totalWeight > 0 ? Math.round((earned / totalWeight) * 100) : 100;
  const grade =
    readinessScore >= 90 ? 'A' : readinessScore >= 80 ? 'B' : readinessScore >= 65 ? 'C' : readinessScore >= 50 ? 'D' : 'F';

  return {
    generatedAt: new Date().toISOString(),
    readinessScore,
    grade,
    frameworks: ['EU AI Act (Reg. 2024/1689)', 'ISO/IEC 42001:2023', 'NIST AI RMF 1.0'],
    counts: {
      totalSystems: systems.length,
      highRisk: highRiskSystems.length,
      limitedRisk: limitedRiskSystems.length,
      minimalRisk: systems.filter((s) => s.classification && s.classification.riskTier === 'MINIMAL_RISK').length,
      prohibitedBlocked: systems.filter((s) => s.status === 'PROHIBITED_BLOCKED').length,
      approvedConformity: hrWithValidConformity.length,
      approvedFrias: frias.filter((f) => f.status === 'APPROVED').length,
      passingRedTeams: evidence.filter((e) => e.evaluation && e.evaluation.passed).length,
      shadowAiTotal: shadowTools.length,
      shadowAiPending: unreviewedShadow.length,
      openIncidents: incidents.filter((i) => i.status !== 'CLOSED').length
    },
    controls
  };
}

function issuePostureCertificate(state, actor = 'ai_officer') {
  const posture = computeCompliancePosture(state);
  const keypair = state.keys.ed25519[0];
  const payload = {
    certId: randomId('crt'),
    type: 'AIGP1',
    issuer: (state.workspace && state.workspace.name) || 'AIGovForge',
    issuedBy: actor,
    issuedAt: posture.generatedAt,
    readinessScore: posture.readinessScore,
    grade: posture.grade,
    frameworks: posture.frameworks,
    counts: posture.counts,
    controlsSummary: posture.controls.map((c) => ({ id: c.id, status: c.status }))
  };
  const signed = signEd25519Certificate(payload, keypair, 'AIGP1');
  const snapshot = {
    id: payload.certId,
    issuedBy: actor,
    issuedAt: posture.generatedAt,
    readinessScore: posture.readinessScore,
    grade: posture.grade,
    certificate: signed.certificate,
    kid: signed.kid,
    fingerprint: signed.fingerprint
  };
  if (!Array.isArray(state.postureSnapshots)) state.postureSnapshots = [];
  state.postureSnapshots.unshift(snapshot);
  if (state.postureSnapshots.length > 50) state.postureSnapshots.length = 50;

  appendAudit(state, 'POSTURE_SNAPSHOT_ISSUED', actor, 'workspace', payload.certId, {
    readinessScore: posture.readinessScore,
    grade: posture.grade,
    fingerprint: signed.fingerprint
  });

  return {
    ...snapshot,
    posture
  };
}

module.exports = {
  computeCompliancePosture,
  issuePostureCertificate
};
