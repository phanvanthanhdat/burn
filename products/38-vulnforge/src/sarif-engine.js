'use strict';

const { randomId, sanitizeObject } = require('./security');
const {
  severityFromCvssScore,
  defaultCvssForSeverity,
  evaluateRiskPriority,
  computeSlaStatus,
  computeFindingFingerprint
} = require('./risk-engine');

function extractTagMatch(tags, regex) {
  if (!Array.isArray(tags)) return null;
  for (const tag of tags) {
    const match = String(tag).match(regex);
    if (match) return match[0].toUpperCase();
  }
  return null;
}

function mapSarifLevelToSeverity(level, securitySeverity) {
  const secNum = Number(securitySeverity);
  if (Number.isFinite(secNum) && secNum > 0) {
    return {
      severity: severityFromCvssScore(secNum),
      cvssScore: Number(Math.min(10, secNum).toFixed(1))
    };
  }
  const lvl = String(level || 'warning').toLowerCase();
  if (lvl === 'error') return { severity: 'high', cvssScore: 7.5 };
  if (lvl === 'warning') return { severity: 'medium', cvssScore: 5.3 };
  if (lvl === 'note') return { severity: 'low', cvssScore: 2.6 };
  return { severity: 'info', cvssScore: 0.0 };
}

function parseSarif210(sarifDoc) {
  const doc = sanitizeObject(sarifDoc);
  if (!doc || !Array.isArray(doc.runs)) {
    throw new Error('INVALID_SARIF: Expected SARIF 2.1.0 document with runs[] array');
  }
  const normalized = [];
  for (const run of doc.runs) {
    const driver = (run.tool && run.tool.driver) || {};
    const toolName = String(driver.name || 'sarif-scanner');
    const ruleMap = new Map();
    if (Array.isArray(driver.rules)) {
      for (const r of driver.rules) {
        if (r && r.id) ruleMap.set(r.id, r);
      }
    }
    const results = Array.isArray(run.results) ? run.results : [];
    for (const res of results) {
      const ruleId = String(res.ruleId || (res.rule && res.rule.id) || 'UNKNOWN_RULE');
      const ruleDef = ruleMap.get(ruleId) || {};
      const ruleProps = ruleDef.properties || {};
      const resProps = res.properties || {};

      const allTags = [
        ...(Array.isArray(ruleProps.tags) ? ruleProps.tags : []),
        ...(Array.isArray(resProps.tags) ? resProps.tags : [])
      ];
      const cweId = resProps.cweId || extractTagMatch(allTags, /CWE-\d+/i) || null;
      const cveId = resProps.cveId || extractTagMatch(allTags, /CVE-\d{4}-\d{4,7}/i) || null;

      const secSeverity = resProps['security-severity'] ?? ruleProps['security-severity'];
      const mapped = mapSarifLevelToSeverity(res.level || (ruleDef.defaultConfiguration && ruleDef.defaultConfiguration.level), secSeverity);

      const firstLoc = Array.isArray(res.locations) && res.locations[0] && res.locations[0].physicalLocation
        ? res.locations[0].physicalLocation
        : {};
      const filePath = (firstLoc.artifactLocation && firstLoc.artifactLocation.uri) || '';
      const startLine = (firstLoc.region && Number(firstLoc.region.startLine)) || null;

      const title = String(
        (ruleDef.shortDescription && ruleDef.shortDescription.text)
        || (res.message && res.message.text)
        || `${toolName}: ${ruleId}`
      ).slice(0, 180);

      const description = String(
        (res.message && res.message.text)
        || (ruleDef.fullDescription && ruleDef.fullDescription.text)
        || title
      );

      const externalFingerprint = res.partialFingerprints
        ? (res.partialFingerprints.primaryLocationLineHash || Object.values(res.partialFingerprints)[0] || null)
        : null;

      normalized.push({
        source: `sarif:${toolName.toLowerCase()}`,
        toolName,
        ruleId,
        cweId,
        cveId,
        title,
        description,
        filePath,
        startLine,
        severity: mapped.severity,
        cvssScore: mapped.cvssScore,
        cvssVector: resProps.cvssVector || ruleProps.cvssVector || null,
        epssScore: Number.isFinite(Number(resProps.epssScore)) ? Number(resProps.epssScore) : 0.08,
        isKev: Boolean(resProps.isKev),
        externalFingerprint
      });
    }
  }
  return normalized;
}

function ingestNormalizedFindings(state, { assetId, engagementId = null, items = [], actor = 'scanner', nowIso = new Date().toISOString() }) {
  const asset = (state.assets || []).find((a) => a.id === assetId);
  if (!asset) {
    const err = new Error(`Asset not found: ${assetId}`);
    err.statusCode = 404;
    err.code = 'ASSET_NOT_FOUND';
    throw err;
  }

  const created = [];
  const deduplicated = [];
  const reopenedRegressions = [];

  for (const raw of items) {
    const item = sanitizeObject(raw);
    const fingerprint = item.fingerprint || computeFindingFingerprint({
      assetId,
      ruleId: item.ruleId,
      cveId: item.cveId,
      cweId: item.cweId,
      filePath: item.filePath,
      startLine: item.startLine,
      endpoint: item.endpoint,
      title: item.title
    });

    const existing = (state.findings || []).find((f) => f.assetId === assetId && f.fingerprint === fingerprint);
    if (existing) {
      existing.lastSeenAt = nowIso;
      existing.occurrenceCount = (Number(existing.occurrenceCount) || 1) + 1;
      existing.updatedAt = nowIso;

      if (existing.status === 'verified_fixed') {
        existing.status = 'open';
        existing.regressionCount = (Number(existing.regressionCount) || 0) + 1;
        existing.verifiedAt = null;
        existing.retestCertificate = null;
        existing.discoveredAt = nowIso;
        const sla = computeSlaStatus(existing, state.slaPolicy, nowIso);
        existing.slaDueAt = sla.dueAt;
        existing.timeline = existing.timeline || [];
        existing.timeline.push({
          ts: nowIso,
          event: 'REOPENED_REGRESSION',
          actor,
          note: `Re-detected by ${item.source || 'scanner'} (regression #${existing.regressionCount})`
        });
        reopenedRegressions.push(existing);
      } else {
        deduplicated.push(existing);
      }
      continue;
    }

    const risk = evaluateRiskPriority({
      severity: item.severity,
      cvssScore: item.cvssScore ?? defaultCvssForSeverity(item.severity),
      cvssVector: item.cvssVector || null,
      epssScore: item.epssScore ?? 0.08,
      isKev: Boolean(item.isKev)
    }, asset);

    const finding = {
      id: randomId('fnd'),
      refCode: `VF-${String((state.findings || []).length + 1001)}`,
      assetId,
      engagementId: engagementId || null,
      fingerprint,
      externalFingerprint: item.externalFingerprint || null,
      source: item.source || 'manual',
      toolName: item.toolName || item.source || 'manual',
      ruleId: item.ruleId || null,
      cveId: item.cveId || null,
      cweId: item.cweId || null,
      title: String(item.title || 'Untitled Vulnerability').slice(0, 200),
      description: String(item.description || ''),
      remediationGuidance: String(item.remediationGuidance || 'Apply vendor patch or sanitize untrusted input and add regression test.'),
      filePath: item.filePath || '',
      startLine: item.startLine || null,
      endpoint: item.endpoint || '',
      severity: risk.severity,
      effectiveSeverity: risk.effectiveSeverity,
      cvssVector: item.cvssVector || null,
      cvssScore: risk.cvssScore,
      epssScore: risk.epssScore,
      isKev: risk.isKev,
      compositeRiskScore: risk.compositeRiskScore,
      priorityBucket: risk.priorityBucket,
      riskFactors: risk.factors,
      status: 'open',
      ownerTeam: item.ownerTeam || asset.ownerTeam || 'engineering',
      assigneeEmail: item.assigneeEmail || asset.ownerEmail || null,
      reportedBy: item.reportedBy || actor,
      internalNotes: item.internalNotes || '',
      fixedBy: null,
      fixCommitSha: null,
      fixPrUrl: null,
      fixNotes: null,
      fixedAt: null,
      verifiedBy: null,
      verifiedAt: null,
      retestNotes: null,
      retestFailCount: 0,
      retestCertificate: null,
      activeWaiverId: null,
      waiverExpiresAt: null,
      vaultItemIds: [],
      occurrenceCount: 1,
      regressionCount: 0,
      discoveredAt: item.discoveredAt || nowIso,
      lastSeenAt: nowIso,
      createdAt: nowIso,
      updatedAt: nowIso,
      timeline: [
        {
          ts: nowIso,
          event: 'FINDING_INGESTED',
          actor,
          note: `Ingested via ${item.source || 'manual'} (${risk.effectiveSeverity.toUpperCase()}, risk ${risk.compositeRiskScore}/100)`
        }
      ]
    };

    const sla = computeSlaStatus(finding, state.slaPolicy, nowIso);
    finding.slaDueAt = sla.dueAt;
    state.findings.push(finding);
    created.push(finding);
  }

  return {
    totalProcessed: items.length,
    createdCount: created.length,
    deduplicatedCount: deduplicated.length,
    reopenedRegressionCount: reopenedRegressions.length,
    created,
    deduplicated,
    reopenedRegressions
  };
}

module.exports = {
  parseSarif210,
  ingestNormalizedFindings
};
