'use strict';

const { computeCompliancePosture } = require('./compliance-engine');

function computeTrustAnalytics(state, workspaceId, nowIso = new Date().toISOString()) {
  const posture = computeCompliancePosture(state, workspaceId, nowIso);
  const docs = (state.documents || []).filter((d) => d.workspaceId === workspaceId && d.status === 'active');
  const requests = (state.accessRequests || []).filter((r) => r.workspaceId === workspaceId);
  const downloads = (state.downloadLogs || []).filter((d) => d.workspaceId === workspaceId);
  const questionnaires = (state.questionnaires || []).filter((q) => q.workspaceId === workspaceId);
  const answerBank = (state.answerBank || []).filter((a) => a.workspaceId === workspaceId);
  const subprocessors = (state.subprocessors || []).filter((s) => s.workspaceId === workspaceId);
  const subscribers = (state.subscribers || []).filter((s) => s.workspaceId === workspaceId && s.status === 'active');

  const pendingRequests = requests.filter((r) => r.status === 'pending').length;
  const approvedRequests = requests.filter((r) => r.status === 'approved').length;
  const deniedRequests = requests.filter((r) => r.status === 'denied').length;
  const revokedRequests = requests.filter((r) => r.status === 'revoked').length;
  const autoApprovedRequests = requests.filter((r) => r.policyDecision === 'auto_approve').length;
  const ndaSignedCount = requests.filter((r) => Boolean(r.ndaReceipt?.receipt)).length;

  // Approval SLA minutes for approved requests
  const approvalDurationsMin = requests
    .filter((r) => r.approvedAt && r.createdAt)
    .map((r) => Math.max(0, (Date.parse(r.approvedAt) - Date.parse(r.createdAt)) / 60000));
  const avgApprovalSlaMinutes = approvalDurationsMin.length > 0
    ? Number((approvalDurationsMin.reduce((a, b) => a + b, 0) / approvalDurationsMin.length).toFixed(1))
    : 0;

  // Enterprise ARR influenced (strictly internal executive metric, never exposed on buyer portal)
  const requestDealCents = requests
    .filter((r) => r.status === 'approved' || r.status === 'pending')
    .reduce((acc, r) => acc + (Number(r.dealValueCents) || 0), 0);
  const questionnaireDealCents = questionnaires.reduce((acc, q) => acc + (Number(q.dealValueCents) || 0), 0);
  const totalInfluencedArrCents = requestDealCents + questionnaireDealCents;

  // Questionnaire metrics
  const totalQItems = questionnaires.reduce((acc, q) => acc + (q.stats?.total || 0), 0);
  const totalQAutoFilled = questionnaires.reduce((acc, q) => acc + (q.stats?.autoFilled || 0), 0);
  const totalMinutesSaved = questionnaires.reduce((acc, q) => acc + (q.stats?.estimatedMinutesSaved || 0), 0);
  const avgQuestionnaireCoveragePct = totalQItems > 0 ? Math.round((totalQAutoFilled / totalQItems) * 100) : 0;

  // Top downloaded documents
  const topDocuments = docs
    .map((d) => ({
      id: d.id,
      title: d.title,
      accessLevel: d.accessLevel,
      downloadCount: d.downloadCount || 0
    }))
    .sort((a, b) => b.downloadCount - a.downloadCount)
    .slice(0, 5);

  // Subprocessor region distribution
  const regionDistribution = {};
  for (const sub of subprocessors) {
    if (sub.status === 'removed') continue;
    for (const r of sub.regions || []) {
      regionDistribution[r] = (regionDistribution[r] || 0) + 1;
    }
  }

  return {
    generatedAt: nowIso,
    posture,
    vault: {
      totalDocuments: docs.length,
      publicDocuments: docs.filter((d) => d.accessLevel === 'public').length,
      ndaGatedDocuments: docs.filter((d) => d.accessLevel === 'nda_required').length,
      restrictedDocuments: docs.filter((d) => d.accessLevel === 'restricted').length,
      totalDownloads: downloads.length,
      watermarkedDownloads: downloads.filter((d) => Boolean(d.watermarkId)).length,
      topDocuments
    },
    accessWorkflow: {
      totalRequests: requests.length,
      pendingRequests,
      approvedRequests,
      deniedRequests,
      revokedRequests,
      autoApprovedRequests,
      ndaSignedCount,
      ndaCompletionRatePct: requests.length > 0 ? Math.round((ndaSignedCount / requests.length) * 100) : 100,
      avgApprovalSlaMinutes
    },
    questionnaires: {
      answerBankCount: answerBank.length,
      totalProjects: questionnaires.length,
      completedProjects: questionnaires.filter((q) => q.status === 'completed').length,
      totalQuestionsProcessed: totalQItems,
      avgAutoFillCoveragePct: avgQuestionnaireCoveragePct,
      estimatedHoursSaved: Number((totalMinutesSaved / 60).toFixed(1))
    },
    subprocessors: {
      totalActive: subprocessors.filter((s) => s.status === 'active').length,
      totalUpcoming: subprocessors.filter((s) => s.status === 'upcoming').length,
      activeSubscribers: subscribers.length,
      regionDistribution
    },
    revenueImpact: {
      totalInfluencedArrCents,
      activeBuyerOrganizations: new Set(requests.filter((r) => r.status === 'approved').map((r) => r.buyerCompany.toLowerCase())).size
    }
  };
}

module.exports = {
  computeTrustAnalytics
};
