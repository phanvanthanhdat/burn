'use strict';

const {
  randomId,
  signEd25519Certificate,
  appendAudit
} = require('./security');
const {
  ENDPOINT_CATEGORIES,
  computeDepreciation,
  getActiveEd25519Key
} = require('./asset-engine');

const DEFAULT_POLICY = {
  requireDiskEncryption: true,
  requireMdm: true,
  requireEdrForLaptops: true,
  requireFirewallForLaptops: true,
  requireOsUpToDate: true,
  requireSignedHandover: true,
  maxScreenLockSeconds: 300,
  maxCheckinStaleDays: 14
};

function getCompliancePolicy(state) {
  return { ...DEFAULT_POLICY, ...(state.compliancePolicy || {}) };
}

function evaluateAssetCompliance(asset, policy = DEFAULT_POLICY, nowMs = Date.now()) {
  if (!ENDPOINT_CATEGORIES.has(asset.category)) {
    return {
      applicable: false,
      status: 'NOT_APPLICABLE',
      score: 100,
      violations: [],
      staleDays: null,
      exceptionActive: false
    };
  }
  if (['RETIRED', 'IN_STOCK', 'WIPED_READY', 'RETURNED_PENDING_WIPE'].includes(asset.status)) {
    return {
      applicable: false,
      status: 'INACTIVE_ASSET',
      score: 100,
      violations: [],
      staleDays: null,
      exceptionActive: false
    };
  }

  const p = { ...DEFAULT_POLICY, ...policy };
  const ep = asset.endpointPosture || {};
  const violations = [];
  let score = 100;

  const isLaptopOrWorkstation = asset.category === 'LAPTOP' || asset.category === 'WORKSTATION';

  if (p.requireDiskEncryption && !ep.diskEncrypted) {
    violations.push({ code: 'DISK_ENCRYPTION_DISABLED', severity: 'CRITICAL', detail: 'Full-disk encryption (FileVault/BitLocker/LUKS) is disabled' });
    score -= 35;
  }
  if (p.requireMdm && !ep.mdmEnrolled) {
    violations.push({ code: 'MDM_NOT_ENROLLED', severity: 'CRITICAL', detail: 'Device is not enrolled in corporate MDM' });
    score -= 25;
  }
  if (p.requireEdrForLaptops && isLaptopOrWorkstation && !ep.edrActive) {
    violations.push({ code: 'EDR_INACTIVE', severity: 'HIGH', detail: 'Endpoint Detection & Response (EDR) agent is inactive' });
    score -= 15;
  }
  if (p.requireFirewallForLaptops && isLaptopOrWorkstation && !ep.firewallEnabled) {
    violations.push({ code: 'FIREWALL_DISABLED', severity: 'MEDIUM', detail: 'Host firewall is disabled' });
    score -= 8;
  }
  if (p.requireOsUpToDate && !ep.osUpToDate) {
    violations.push({ code: 'OS_OUTDATED', severity: 'MEDIUM', detail: 'Operating system security patches are out of date' });
    score -= 7;
  }
  if (Number(ep.screenLockMaxSeconds || 9999) > p.maxScreenLockSeconds) {
    violations.push({
      code: 'SCREEN_LOCK_EXCEEDS_POLICY',
      severity: 'MEDIUM',
      detail: `Screen lock timeout (${ep.screenLockMaxSeconds || 'unset'}s) exceeds policy (${p.maxScreenLockSeconds}s)`
    });
    score -= 5;
  }

  let staleDays = null;
  if (!ep.lastCheckinAt) {
    violations.push({ code: 'MDM_CHECKIN_MISSING', severity: 'HIGH', detail: 'No MDM telemetry check-in has ever been recorded' });
    score -= 15;
  } else {
    const lastMs = Date.parse(ep.lastCheckinAt);
    if (Number.isFinite(lastMs)) {
      staleDays = Math.floor((nowMs - lastMs) / 86400000);
      if (staleDays > p.maxCheckinStaleDays) {
        violations.push({
          code: 'MDM_CHECKIN_STALE',
          severity: 'HIGH',
          detail: `Last MDM check-in was ${staleDays} days ago (max ${p.maxCheckinStaleDays}d)`
        });
        score -= 15;
      }
    }
  }

  if (p.requireSignedHandover && asset.status === 'ASSIGNED' && !asset.handoverCertificateId) {
    violations.push({
      code: 'HANDOVER_CERT_MISSING',
      severity: 'MEDIUM',
      detail: 'Assigned device lacks cryptographic Ed25519 employee handover receipt (AFHC1)'
    });
    score -= 10;
  }

  if (asset.status === 'LOST_STOLEN' && asset.lostStolenReport?.remoteWipeStatus !== 'REMOTE_WIPED') {
    violations.push({
      code: 'LOST_DEVICE_UNWIPED',
      severity: 'CRITICAL',
      detail: 'Lost/stolen endpoint has not been confirmed remote-wiped'
    });
    score -= 40;
  }

  score = Math.max(0, score);

  let exceptionActive = false;
  if (asset.complianceException && asset.complianceException.expiresAt) {
    const expMs = Date.parse(asset.complianceException.expiresAt);
    if (Number.isFinite(expMs) && expMs > nowMs && asset.complianceException.status === 'ACTIVE') {
      exceptionActive = true;
    }
  }

  let status = 'COMPLIANT';
  if (violations.length > 0) {
    if (exceptionActive) {
      status = 'EXEMPT';
    } else if (violations.some((v) => v.severity === 'CRITICAL' || v.severity === 'HIGH')) {
      status = 'NON_COMPLIANT';
    } else {
      status = 'WARNING';
    }
  }

  return {
    applicable: true,
    status,
    score,
    violations,
    staleDays,
    exceptionActive,
    exceptionExpiresAt: exceptionActive ? asset.complianceException.expiresAt : null
  };
}

function updateEndpointPosture(state, assetId, input, actor = 'security_lead') {
  const asset = (state.assets || []).find((a) => a.id === assetId);
  if (!asset) {
    throw Object.assign(new Error('Asset not found'), { statusCode: 404, code: 'ASSET_NOT_FOUND' });
  }
  if (!ENDPOINT_CATEGORIES.has(asset.category)) {
    throw Object.assign(new Error('Endpoint posture telemetry only applies to endpoint hardware'), { statusCode: 400, code: 'NOT_AN_ENDPOINT' });
  }
  const nowIso = new Date().toISOString();
  const prev = asset.endpointPosture || {};
  asset.endpointPosture = {
    diskEncrypted: input.diskEncrypted !== undefined ? Boolean(input.diskEncrypted) : Boolean(prev.diskEncrypted),
    encryptionTool: input.encryptionTool !== undefined ? String(input.encryptionTool).trim() : (prev.encryptionTool || 'FileVault 2'),
    mdmEnrolled: input.mdmEnrolled !== undefined ? Boolean(input.mdmEnrolled) : Boolean(prev.mdmEnrolled),
    mdmProvider: input.mdmProvider !== undefined ? String(input.mdmProvider).trim() : (prev.mdmProvider || ''),
    edrActive: input.edrActive !== undefined ? Boolean(input.edrActive) : Boolean(prev.edrActive),
    edrProvider: input.edrProvider !== undefined ? String(input.edrProvider).trim() : (prev.edrProvider || ''),
    firewallEnabled: input.firewallEnabled !== undefined ? Boolean(input.firewallEnabled) : Boolean(prev.firewallEnabled),
    osUpToDate: input.osUpToDate !== undefined ? Boolean(input.osUpToDate) : Boolean(prev.osUpToDate),
    screenLockMaxSeconds: input.screenLockMaxSeconds !== undefined ? Number(input.screenLockMaxSeconds) : Number(prev.screenLockMaxSeconds ?? 300),
    recoveryKeyEscrowed: input.recoveryKeyEscrowed !== undefined ? Boolean(input.recoveryKeyEscrowed) : Boolean(prev.recoveryKeyEscrowed),
    lastCheckinAt: input.lastCheckinAt || nowIso
  };
  if (input.osVersion) asset.osVersion = String(input.osVersion).trim();
  asset.updatedAt = nowIso;

  const evalRes = evaluateAssetCompliance(asset, getCompliancePolicy(state));
  appendAudit(state, 'asset.compliance_updated', actor, 'asset', asset.id, {
    assetTag: asset.assetTag,
    status: evalRes.status,
    score: evalRes.score,
    violationCount: evalRes.violations.length
  });
  return { asset, compliance: evalRes };
}

function grantComplianceException(state, assetId, input, actor = 'security_lead') {
  const asset = (state.assets || []).find((a) => a.id === assetId);
  if (!asset) {
    throw Object.assign(new Error('Asset not found'), { statusCode: 404, code: 'ASSET_NOT_FOUND' });
  }
  const justification = String(input.justification || '').trim();
  if (!justification || justification.length < 8) {
    throw Object.assign(new Error('Justification (min 8 chars) is required for compliance exception'), { statusCode: 400, code: 'INVALID_JUSTIFICATION' });
  }
  const ttlDays = Math.min(90, Math.max(1, Number(input.ttlDays || 30)));
  const expiresAt = input.expiresAt || new Date(Date.now() + ttlDays * 86400000).toISOString();
  if (!Number.isFinite(Date.parse(expiresAt)) || Date.parse(expiresAt) <= Date.now()) {
    throw Object.assign(new Error('expiresAt must be a valid future ISO timestamp'), { statusCode: 400, code: 'INVALID_EXPIRY' });
  }
  asset.complianceException = {
    id: randomId('exc'),
    status: 'ACTIVE',
    justification,
    approvedBy: actor,
    approvedAt: new Date().toISOString(),
    expiresAt
  };
  asset.updatedAt = new Date().toISOString();
  appendAudit(state, 'asset.compliance_exception_granted', actor, 'asset', asset.id, {
    assetTag: asset.assetTag,
    exceptionId: asset.complianceException.id,
    expiresAt
  });
  return asset;
}

function computeFleetSummary(state, nowMs = Date.now()) {
  const policy = getCompliancePolicy(state);
  const assets = state.assets || [];
  const employees = state.employees || [];
  const empById = new Map(employees.map((e) => [e.id, e]));

  let totalPurchaseCents = 0;
  let totalBookValueCents = 0;
  let activeEndpoints = 0;
  let compliantEndpoints = 0;
  let exemptEndpoints = 0;
  let nonCompliantEndpoints = 0;
  let warningEndpoints = 0;
  let encryptedCount = 0;
  let mdmEnrolledCount = 0;
  let edrActiveCount = 0;
  let staleCheckinCount = 0;
  let pendingHandoverCount = 0;
  let pendingWipeCount = 0;
  let lostStolenCount = 0;
  let expiringWarrantyCount = 0;
  let totalComplianceScore = 0;

  const byStatus = {};
  const byCategory = {};
  const byDepartment = {};
  const activeViolations = [];

  for (const a of assets) {
    byStatus[a.status] = (byStatus[a.status] || 0) + 1;
    byCategory[a.category] = (byCategory[a.category] || 0) + 1;
    const dep = computeDepreciation(a, nowMs);
    if (a.status !== 'RETIRED') {
      totalPurchaseCents += dep.purchasePriceCents;
      totalBookValueCents += dep.bookValueCents;
    }
    if (dep.warrantyStatus === 'EXPIRING_SOON') expiringWarrantyCount += 1;
    if (a.status === 'PENDING_HANDOVER') pendingHandoverCount += 1;
    if (a.status === 'RETURNED_PENDING_WIPE') pendingWipeCount += 1;
    if (a.status === 'LOST_STOLEN') lostStolenCount += 1;

    const comp = evaluateAssetCompliance(a, policy, nowMs);
    const emp = a.assignedToEmployeeId ? empById.get(a.assignedToEmployeeId) : null;
    const dept = emp ? emp.department : 'IT Stockroom';
    if (!byDepartment[dept]) {
      byDepartment[dept] = { assets: 0, activeEndpoints: 0, compliant: 0, bookValueCents: 0 };
    }
    byDepartment[dept].assets += 1;
    if (a.status !== 'RETIRED') byDepartment[dept].bookValueCents += dep.bookValueCents;

    if (comp.applicable) {
      activeEndpoints += 1;
      byDepartment[dept].activeEndpoints += 1;
      totalComplianceScore += comp.score;
      if (comp.status === 'COMPLIANT') {
        compliantEndpoints += 1;
        byDepartment[dept].compliant += 1;
      } else if (comp.status === 'EXEMPT') {
        exemptEndpoints += 1;
        byDepartment[dept].compliant += 1;
      } else if (comp.status === 'WARNING') {
        warningEndpoints += 1;
      } else {
        nonCompliantEndpoints += 1;
      }
      if (a.endpointPosture?.diskEncrypted) encryptedCount += 1;
      if (a.endpointPosture?.mdmEnrolled) mdmEnrolledCount += 1;
      if (a.endpointPosture?.edrActive) edrActiveCount += 1;
      if (comp.violations.some((v) => v.code === 'MDM_CHECKIN_STALE' || v.code === 'MDM_CHECKIN_MISSING')) {
        staleCheckinCount += 1;
      }
      for (const v of comp.violations) {
        activeViolations.push({
          assetId: a.id,
          assetTag: a.assetTag,
          assignedToName: a.assignedToName,
          assignedToEmail: a.assignedToEmail,
          ...v
        });
      }
    }
  }

  const openCases = (state.offboardingCases || []).filter((c) => c.status !== 'CLOSED_VERIFIED');
  let offboardingAtRiskCents = 0;
  let overdueOffboardingCases = 0;
  for (const c of openCases) {
    for (const item of c.items || []) {
      if (!['RETURNED_WIPED', 'BUYOUT_APPROVED', 'LOST_DOCUMENTED'].includes(item.returnStatus)) {
        const asset = assets.find((a) => a.id === item.assetId);
        if (asset) offboardingAtRiskCents += computeDepreciation(asset, nowMs).bookValueCents;
      }
    }
    if (c.returnDueAt && Date.parse(c.returnDueAt) < nowMs) {
      overdueOffboardingCases += 1;
    }
  }

  const pct = (num, den) => (den > 0 ? Number(((num / den) * 100).toFixed(1)) : 100);

  return {
    totalAssets: assets.length,
    totalEmployees: employees.length,
    activeEndpoints,
    compliantEndpoints,
    exemptEndpoints,
    warningEndpoints,
    nonCompliantEndpoints,
    complianceRatePct: pct(compliantEndpoints + exemptEndpoints, activeEndpoints),
    averageComplianceScore: activeEndpoints > 0 ? Number((totalComplianceScore / activeEndpoints).toFixed(1)) : 100,
    encryptionCoveragePct: pct(encryptedCount, activeEndpoints),
    mdmCoveragePct: pct(mdmEnrolledCount, activeEndpoints),
    edrCoveragePct: pct(edrActiveCount, activeEndpoints),
    staleCheckinCount,
    pendingHandoverCount,
    pendingWipeCount,
    lostStolenCount,
    expiringWarrantyCount,
    openOffboardingCases: openCases.length,
    overdueOffboardingCases,
    offboardingAtRiskCents,
    totalPurchaseCents,
    totalBookValueCents,
    certificatesIssued: (state.certificates || []).length,
    vaultItemsCount: (state.vaultItems || []).length,
    byStatus,
    byCategory,
    byDepartment,
    activeViolations
  };
}

function issueFleetComplianceCertificate(state, actor = 'security_lead') {
  const nowIso = new Date().toISOString();
  const summary = computeFleetSummary(state);
  const certId = randomId('cert');
  const keypair = getActiveEd25519Key(state);
  const payload = {
    certId,
    type: 'SOC2_CC61_CC67_FLEET_COMPLIANCE_SNAPSHOT',
    standard: 'SOC2_CC6.1_CC6.7_ISO27001_A5.9_A7.14',
    workspace: state.workspace?.name || 'AssetForge',
    snapshotAt: nowIso,
    issuedBy: actor,
    totalAssets: summary.totalAssets,
    activeEndpoints: summary.activeEndpoints,
    compliantEndpoints: summary.compliantEndpoints,
    exemptEndpoints: summary.exemptEndpoints,
    nonCompliantEndpoints: summary.nonCompliantEndpoints,
    complianceRatePct: summary.complianceRatePct,
    encryptionCoveragePct: summary.encryptionCoveragePct,
    mdmCoveragePct: summary.mdmCoveragePct,
    edrCoveragePct: summary.edrCoveragePct,
    pendingWipeCount: summary.pendingWipeCount,
    openOffboardingCases: summary.openOffboardingCases,
    offboardingAtRiskCents: summary.offboardingAtRiskCents
  };
  const signed = signEd25519Certificate(payload, keypair, 'AFCC1');
  const certRecord = {
    id: certId,
    typ: 'AFCC1',
    kid: signed.kid,
    fingerprint: signed.fingerprint,
    assetId: null,
    assetTag: 'FLEET',
    employeeId: null,
    employeeEmail: null,
    issuedAt: nowIso,
    summary: `SOC2 CC6.1/CC6.7 Fleet Snapshot (${summary.complianceRatePct}% compliant, ${summary.encryptionCoveragePct}% encrypted)`,
    payload,
    certificate: signed.certificate
  };
  state.certificates.unshift(certRecord);
  appendAudit(state, 'compliance.snapshot_signed', actor, 'workspace', state.workspace?.id || 'ws', {
    certificateId: certId,
    complianceRatePct: summary.complianceRatePct,
    encryptionCoveragePct: summary.encryptionCoveragePct
  });
  return certRecord;
}

module.exports = {
  DEFAULT_POLICY,
  getCompliancePolicy,
  evaluateAssetCompliance,
  updateEndpointPosture,
  grantComplianceException,
  computeFleetSummary,
  issueFleetComplianceCertificate
};
