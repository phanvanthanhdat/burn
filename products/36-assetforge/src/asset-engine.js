'use strict';

const {
  randomId,
  sha256Hex,
  signEd25519Certificate,
  encryptVaultBlob,
  appendAudit
} = require('./security');

const ASSET_CATEGORIES = new Set([
  'LAPTOP',
  'WORKSTATION',
  'MOBILE',
  'TABLET',
  'SECURITY_KEY',
  'MONITOR',
  'SERVER',
  'PERIPHERAL'
]);

const ENDPOINT_CATEGORIES = new Set(['LAPTOP', 'WORKSTATION', 'MOBILE', 'TABLET']);

const ASSET_STATUSES = new Set([
  'IN_STOCK',
  'PENDING_HANDOVER',
  'ASSIGNED',
  'RETURN_REQUESTED',
  'IN_TRANSIT',
  'RETURNED_PENDING_WIPE',
  'WIPED_READY',
  'MAINTENANCE',
  'LOST_STOLEN',
  'RETIRED'
]);

const WIPE_METHODS = new Set([
  'CRYPTO_ERASE',
  'PURGE_NVME',
  'CLEAR_ZERO',
  'MDM_REMOTE_WIPE',
  'PHYSICAL_DESTROY'
]);

const CONDITION_GRADES = new Set(['EXCELLENT', 'GOOD', 'MINOR_WEAR', 'DAMAGED']);

const CATEGORY_TAG_PREFIX = {
  LAPTOP: 'LPT',
  WORKSTATION: 'WKS',
  MOBILE: 'MOB',
  TABLET: 'TBL',
  SECURITY_KEY: 'KEY',
  MONITOR: 'MON',
  SERVER: 'SRV',
  PERIPHERAL: 'PER'
};

const DEFAULT_USEFUL_LIFE_MONTHS = {
  LAPTOP: 36,
  WORKSTATION: 48,
  MOBILE: 24,
  TABLET: 36,
  SECURITY_KEY: 60,
  MONITOR: 48,
  SERVER: 60,
  PERIPHERAL: 36
};

function normalizeSerial(serial) {
  return String(serial || '').trim().toUpperCase();
}

function getActiveEd25519Key(state) {
  const keys = state.signingKeys || [];
  return keys.find((k) => k.kid === state.activeSigningKid) || keys[0];
}

function getActiveVaultKey(state) {
  const keys = state.vaultKeys || [];
  return keys.find((k) => k.kid === state.activeVaultKid) || keys[0];
}

function generateAssetTag(state, category) {
  const prefix = CATEGORY_TAG_PREFIX[category] || 'AST';
  const existing = (state.assets || [])
    .map((a) => {
      const m = String(a.assetTag || '').match(/^AF-[A-Z]+-(\d+)$/);
      return m ? Number(m[1]) : 0;
    })
    .reduce((max, n) => (n > max ? n : max), 0);
  const next = existing + 1;
  return `AF-${prefix}-${String(next).padStart(4, '0')}`;
}

function computeDepreciation(asset, nowMs = Date.now()) {
  const purchaseCents = Math.max(0, Math.round(Number(asset.purchasePriceCents) || 0));
  const salvageCents = Math.min(purchaseCents, Math.max(0, Math.round(Number(asset.salvageValueCents) || 0)));
  const usefulLifeMonths = Math.max(1, Math.round(Number(asset.usefulLifeMonths) || DEFAULT_USEFUL_LIFE_MONTHS[asset.category] || 36));
  const purchaseMs = asset.purchaseDate ? Date.parse(asset.purchaseDate) : nowMs;
  let elapsedMonths = 0;
  if (Number.isFinite(purchaseMs) && nowMs > purchaseMs) {
    const start = new Date(purchaseMs);
    const end = new Date(nowMs);
    elapsedMonths = (end.getUTCFullYear() - start.getUTCFullYear()) * 12 + (end.getUTCMonth() - start.getUTCMonth());
    if (end.getUTCDate() < start.getUTCDate()) {
      elapsedMonths -= 1;
    }
    elapsedMonths = Math.max(0, elapsedMonths);
  }
  const ageMonths = Math.min(usefulLifeMonths, elapsedMonths);
  const depreciableCents = purchaseCents - salvageCents;
  const accumulatedDepreciationCents = Math.round((depreciableCents * ageMonths) / usefulLifeMonths);
  const bookValueCents = Math.max(salvageCents, purchaseCents - accumulatedDepreciationCents);
  const depreciationPct = purchaseCents > 0
    ? Number(((accumulatedDepreciationCents / purchaseCents) * 100).toFixed(1))
    : 0;

  let warrantyStatus = 'UNKNOWN';
  let warrantyDaysRemaining = null;
  if (asset.warrantyExpiresAt) {
    const wMs = Date.parse(asset.warrantyExpiresAt);
    if (Number.isFinite(wMs)) {
      warrantyDaysRemaining = Math.ceil((wMs - nowMs) / 86400000);
      if (warrantyDaysRemaining < 0) warrantyStatus = 'EXPIRED';
      else if (warrantyDaysRemaining <= 30) warrantyStatus = 'EXPIRING_SOON';
      else warrantyStatus = 'ACTIVE';
    }
  }

  return {
    purchasePriceCents: purchaseCents,
    salvageValueCents: salvageCents,
    usefulLifeMonths,
    ageMonths,
    accumulatedDepreciationCents,
    bookValueCents,
    depreciationPct,
    warrantyStatus,
    warrantyDaysRemaining
  };
}

function addCustodyEvent(asset, eventType, actor, details = {}) {
  if (!Array.isArray(asset.custodyHistory)) asset.custodyHistory = [];
  const evt = {
    id: randomId('cst'),
    ts: new Date().toISOString(),
    eventType,
    actor: String(actor || 'system'),
    ...details
  };
  asset.custodyHistory.unshift(evt);
  return evt;
}

function createAsset(state, input, actor = 'admin') {
  const category = String(input.category || 'LAPTOP').toUpperCase();
  if (!ASSET_CATEGORIES.has(category)) {
    throw Object.assign(new Error(`Invalid asset category: ${category}`), { statusCode: 400, code: 'INVALID_CATEGORY' });
  }
  const serialNumber = normalizeSerial(input.serialNumber);
  if (!serialNumber || serialNumber.length < 3) {
    throw Object.assign(new Error('serialNumber is required (min 3 characters)'), { statusCode: 400, code: 'INVALID_SERIAL' });
  }
  const dup = (state.assets || []).find((a) => normalizeSerial(a.serialNumber) === serialNumber);
  if (dup) {
    throw Object.assign(new Error(`Duplicate serial number: ${serialNumber}`), { statusCode: 409, code: 'DUPLICATE_SERIAL' });
  }
  const manufacturer = String(input.manufacturer || '').trim();
  const model = String(input.model || '').trim();
  if (!manufacturer || !model) {
    throw Object.assign(new Error('manufacturer and model are required'), { statusCode: 400, code: 'MISSING_FIELDS' });
  }

  const assetTag = input.assetTag ? String(input.assetTag).trim().toUpperCase() : generateAssetTag(state, category);
  if ((state.assets || []).some((a) => String(a.assetTag).toUpperCase() === assetTag)) {
    throw Object.assign(new Error(`Duplicate assetTag: ${assetTag}`), { statusCode: 409, code: 'DUPLICATE_ASSET_TAG' });
  }

  const purchasePriceCents = Math.max(0, Math.round(Number(input.purchasePriceCents ?? 0)));
  const salvageValueCents = Math.min(purchasePriceCents, Math.max(0, Math.round(Number(input.salvageValueCents ?? Math.round(purchasePriceCents * 0.1)))));
  const usefulLifeMonths = Math.max(1, Math.round(Number(input.usefulLifeMonths || DEFAULT_USEFUL_LIFE_MONTHS[category] || 36)));
  const nowIso = new Date().toISOString();
  const isEndpoint = ENDPOINT_CATEGORIES.has(category);

  const asset = {
    id: randomId('ast'),
    assetTag,
    serialNumber,
    category,
    manufacturer,
    model,
    specs: String(input.specs || '').trim(),
    osName: String(input.osName || (category === 'LAPTOP' ? 'macOS' : '')).trim(),
    osVersion: String(input.osVersion || '').trim(),
    status: 'IN_STOCK',
    conditionGrade: CONDITION_GRADES.has(String(input.conditionGrade || 'EXCELLENT').toUpperCase())
      ? String(input.conditionGrade || 'EXCELLENT').toUpperCase()
      : 'EXCELLENT',
    location: String(input.location || 'HQ Vault').trim(),
    vendor: String(input.vendor || 'Direct Vendor').trim(),
    purchaseDate: input.purchaseDate || nowIso.slice(0, 10),
    warrantyExpiresAt: input.warrantyExpiresAt || null,
    purchasePriceCents,
    salvageValueCents,
    usefulLifeMonths,
    currency: String(input.currency || 'USD').toUpperCase(),
    internalNotes: String(input.internalNotes || '').trim(),
    assignedToEmployeeId: null,
    assignedToEmail: null,
    assignedToName: null,
    assignedAt: null,
    handoverSignedAt: null,
    handoverCertificateId: null,
    lastWipeCertificateId: null,
    lastWipedAt: null,
    offboardingCaseId: null,
    lostStolenReport: null,
    endpointPosture: isEndpoint ? {
      diskEncrypted: Boolean(input.endpointPosture?.diskEncrypted ?? false),
      encryptionTool: String(input.endpointPosture?.encryptionTool || (category === 'LAPTOP' ? 'FileVault 2' : 'OS Native')).trim(),
      mdmEnrolled: Boolean(input.endpointPosture?.mdmEnrolled ?? false),
      mdmProvider: String(input.endpointPosture?.mdmProvider || '').trim(),
      edrActive: Boolean(input.endpointPosture?.edrActive ?? false),
      edrProvider: String(input.endpointPosture?.edrProvider || '').trim(),
      firewallEnabled: Boolean(input.endpointPosture?.firewallEnabled ?? false),
      osUpToDate: Boolean(input.endpointPosture?.osUpToDate ?? true),
      screenLockMaxSeconds: Number(input.endpointPosture?.screenLockMaxSeconds ?? 300),
      lastCheckinAt: input.endpointPosture?.lastCheckinAt || null,
      recoveryKeyEscrowed: Boolean(input.endpointPosture?.recoveryKeyEscrowed ?? false)
    } : null,
    complianceException: null,
    custodyHistory: [],
    createdAt: nowIso,
    updatedAt: nowIso
  };

  addCustodyEvent(asset, 'PROVISIONED_IN_STOCK', actor, {
    location: asset.location,
    conditionGrade: asset.conditionGrade
  });

  state.assets.push(asset);
  appendAudit(state, 'asset.created', actor, 'asset', asset.id, {
    assetTag: asset.assetTag,
    serialNumber: asset.serialNumber,
    category: asset.category,
    purchasePriceCents: asset.purchasePriceCents
  });
  return asset;
}

function assignAsset(state, assetId, input, actor = 'it_ops') {
  const asset = (state.assets || []).find((a) => a.id === assetId);
  if (!asset) {
    throw Object.assign(new Error('Asset not found'), { statusCode: 404, code: 'ASSET_NOT_FOUND' });
  }
  if (asset.status === 'RETURNED_PENDING_WIPE') {
    throw Object.assign(
      new Error('Asset must pass NIST SP 800-88 wipe certification before reassignment (SOC2 CC6.7)'),
      { statusCode: 409, code: 'WIPE_CERTIFICATION_REQUIRED' }
    );
  }
  if (!['IN_STOCK', 'WIPED_READY'].includes(asset.status)) {
    throw Object.assign(
      new Error(`Asset cannot be assigned from status "${asset.status}"`),
      { statusCode: 409, code: 'INVALID_ASSET_TRANSITION' }
    );
  }

  const employee = (state.employees || []).find(
    (e) => e.id === input.employeeId || (input.employeeEmail && e.email.toLowerCase() === String(input.employeeEmail).toLowerCase())
  );
  if (!employee) {
    throw Object.assign(new Error('Employee not found'), { statusCode: 404, code: 'EMPLOYEE_NOT_FOUND' });
  }
  if (employee.status === 'OFFBOARDED') {
    throw Object.assign(new Error('Cannot assign hardware to an offboarded employee'), { statusCode: 409, code: 'EMPLOYEE_OFFBOARDED' });
  }

  const requireHandoverSignature = input.requireHandoverSignature !== false;
  const nowIso = new Date().toISOString();
  asset.assignedToEmployeeId = employee.id;
  asset.assignedToEmail = employee.email;
  asset.assignedToName = employee.name;
  asset.assignedAt = nowIso;
  asset.handoverSignedAt = requireHandoverSignature ? null : nowIso;
  asset.handoverCertificateId = null;
  asset.status = requireHandoverSignature ? 'PENDING_HANDOVER' : 'ASSIGNED';
  if (input.location) asset.location = String(input.location).trim();
  asset.updatedAt = nowIso;

  addCustodyEvent(asset, 'ASSIGNED_TO_EMPLOYEE', actor, {
    employeeId: employee.id,
    employeeEmail: employee.email,
    employeeName: employee.name,
    requireHandoverSignature
  });

  appendAudit(state, 'asset.assigned', actor, 'asset', asset.id, {
    assetTag: asset.assetTag,
    employeeId: employee.id,
    employeeEmail: employee.email,
    status: asset.status
  });
  return asset;
}

function signHandoverReceipt(state, assetId, employee, input, actor) {
  const asset = (state.assets || []).find((a) => a.id === assetId);
  if (!asset) {
    throw Object.assign(new Error('Asset not found'), { statusCode: 404, code: 'ASSET_NOT_FOUND' });
  }
  if (asset.assignedToEmployeeId !== employee.id) {
    throw Object.assign(new Error('Asset is not assigned to this employee'), { statusCode: 403, code: 'ASSET_OWNERSHIP_MISMATCH' });
  }
  if (!['PENDING_HANDOVER', 'ASSIGNED'].includes(asset.status)) {
    throw Object.assign(new Error(`Handover cannot be signed in status "${asset.status}"`), { statusCode: 409, code: 'INVALID_HANDOVER_STATE' });
  }

  const confirmedSerial = normalizeSerial(input.confirmedSerial);
  if (confirmedSerial !== normalizeSerial(asset.serialNumber)) {
    throw Object.assign(
      new Error('Confirmed serial number does not match the assigned hardware record'),
      { statusCode: 400, code: 'SERIAL_MISMATCH' }
    );
  }
  if (!input.acceptedPolicyTerms) {
    throw Object.assign(new Error('Acceptable-use & return policy terms must be accepted'), { statusCode: 400, code: 'TERMS_NOT_ACCEPTED' });
  }
  const conditionGrade = String(input.conditionGrade || asset.conditionGrade || 'EXCELLENT').toUpperCase();
  if (!CONDITION_GRADES.has(conditionGrade)) {
    throw Object.assign(new Error(`Invalid conditionGrade: ${conditionGrade}`), { statusCode: 400, code: 'INVALID_CONDITION' });
  }

  const nowIso = new Date().toISOString();
  const certId = randomId('cert');
  const keypair = getActiveEd25519Key(state);
  const payload = {
    certId,
    type: 'HARDWARE_HANDOVER_CUSTODY',
    standard: 'SOC2_CC6.1_ISO27001_A5.9',
    workspace: state.workspace?.name || 'AssetForge',
    assetId: asset.id,
    assetTag: asset.assetTag,
    serialNumber: asset.serialNumber,
    serialHash: sha256Hex(asset.serialNumber),
    manufacturer: asset.manufacturer,
    model: asset.model,
    category: asset.category,
    employeeId: employee.id,
    employeeEmail: employee.email,
    employeeName: employee.name,
    conditionGrade,
    notes: String(input.notes || '').trim(),
    acceptedPolicyTerms: true,
    signedAt: nowIso
  };
  const signed = signEd25519Certificate(payload, keypair, 'AFHC1');

  const certRecord = {
    id: certId,
    typ: 'AFHC1',
    kid: signed.kid,
    fingerprint: signed.fingerprint,
    assetId: asset.id,
    assetTag: asset.assetTag,
    employeeId: employee.id,
    employeeEmail: employee.email,
    issuedAt: nowIso,
    summary: `Handover receipt for ${asset.assetTag} (${asset.manufacturer} ${asset.model}) to ${employee.name}`,
    payload,
    certificate: signed.certificate
  };
  state.certificates.unshift(certRecord);

  asset.conditionGrade = conditionGrade;
  asset.status = 'ASSIGNED';
  asset.handoverSignedAt = nowIso;
  asset.handoverCertificateId = certId;
  asset.updatedAt = nowIso;

  addCustodyEvent(asset, 'HANDOVER_SIGNED', actor || employee.email, {
    employeeId: employee.id,
    employeeEmail: employee.email,
    conditionGrade,
    certificateId: certId,
    fingerprint: signed.fingerprint
  });

  appendAudit(state, 'asset.handover_signed', actor || employee.email, 'asset', asset.id, {
    assetTag: asset.assetTag,
    employeeEmail: employee.email,
    certificateId: certId,
    fingerprint: signed.fingerprint
  });

  return { asset, certificate: certRecord };
}

function certifyWipe(state, assetId, input, actor = 'it_ops') {
  const asset = (state.assets || []).find((a) => a.id === assetId);
  if (!asset) {
    throw Object.assign(new Error('Asset not found'), { statusCode: 404, code: 'ASSET_NOT_FOUND' });
  }
  if (!['RETURNED_PENDING_WIPE', 'IN_STOCK', 'MAINTENANCE', 'LOST_STOLEN'].includes(asset.status)) {
    throw Object.assign(
      new Error(`Cannot certify NIST 800-88 wipe from status "${asset.status}"`),
      { statusCode: 409, code: 'INVALID_WIPE_STATE' }
    );
  }
  const method = String(input.method || 'CRYPTO_ERASE').toUpperCase();
  if (!WIPE_METHODS.has(method)) {
    throw Object.assign(new Error(`Unsupported NIST SP 800-88 wipe method: ${method}`), { statusCode: 400, code: 'INVALID_WIPE_METHOD' });
  }
  const operatorEmail = String(input.operatorEmail || '').trim().toLowerCase();
  const verifierEmail = String(input.verifierEmail || '').trim().toLowerCase();
  if (!operatorEmail || !verifierEmail) {
    throw Object.assign(
      new Error('Both operatorEmail and verifierEmail are required for Dual-Control NIST 800-88 wipe attestation'),
      { statusCode: 400, code: 'DUAL_CONTROL_REQUIRED' }
    );
  }
  if (operatorEmail === verifierEmail) {
    throw Object.assign(
      new Error('Segregation of Duties violation: verifierEmail must be different from operatorEmail'),
      { statusCode: 409, code: 'SELF_VERIFICATION_FORBIDDEN' }
    );
  }

  const nowIso = new Date().toISOString();
  const certId = randomId('cert');
  const wipeLogText = String(input.wipeLog || '').trim();
  let vaultItemId = null;

  if (wipeLogText) {
    const vaultKey = getActiveVaultKey(state);
    vaultItemId = randomId('vlt');
    const aadContext = `assetforge:vault:${vaultItemId}:asset:${asset.id}:WIPE_LOG`;
    const envelope = encryptVaultBlob(wipeLogText, vaultKey, aadContext);
    state.vaultItems.unshift({
      id: vaultItemId,
      assetId: asset.id,
      assetTag: asset.assetTag,
      kind: 'WIPE_LOG',
      title: `NIST 800-88 Wipe Log — ${asset.assetTag} (${method})`,
      aadContext,
      envelope,
      sha256: sha256Hex(wipeLogText),
      createdBy: actor,
      createdAt: nowIso
    });
  }

  const keypair = getActiveEd25519Key(state);
  const payload = {
    certId,
    type: 'NIST_SP_800_88_MEDIA_SANITIZATION',
    standard: 'NIST_SP_800_88_REV1_SOC2_CC6.7',
    workspace: state.workspace?.name || 'AssetForge',
    assetId: asset.id,
    assetTag: asset.assetTag,
    serialNumber: asset.serialNumber,
    manufacturer: asset.manufacturer,
    model: asset.model,
    method,
    passes: Number(input.passes || (method === 'CLEAR_ZERO' ? 3 : 1)),
    toolUsed: String(input.toolUsed || 'Apple Erase All Content & Settings / NVMe Crypto Erase').trim(),
    operatorEmail,
    verifierEmail,
    wipeLogSha256: wipeLogText ? sha256Hex(wipeLogText) : null,
    vaultItemId,
    wipedAt: nowIso
  };
  const signed = signEd25519Certificate(payload, keypair, 'AFWC1');

  const certRecord = {
    id: certId,
    typ: 'AFWC1',
    kid: signed.kid,
    fingerprint: signed.fingerprint,
    assetId: asset.id,
    assetTag: asset.assetTag,
    employeeId: asset.assignedToEmployeeId,
    employeeEmail: asset.assignedToEmail,
    issuedAt: nowIso,
    summary: `NIST 800-88 ${method} wipe for ${asset.assetTag} verified by ${verifierEmail}`,
    payload,
    certificate: signed.certificate
  };
  state.certificates.unshift(certRecord);

  const prevEmployeeId = asset.assignedToEmployeeId;
  asset.lastWipeCertificateId = certId;
  asset.lastWipedAt = nowIso;
  if (method === 'PHYSICAL_DESTROY') {
    asset.status = 'RETIRED';
  } else if (asset.status === 'LOST_STOLEN' && method === 'MDM_REMOTE_WIPE') {
    if (asset.lostStolenReport) {
      asset.lostStolenReport.remoteWipeStatus = 'REMOTE_WIPED';
      asset.lostStolenReport.remoteWipeCertId = certId;
      asset.lostStolenReport.remoteWipedAt = nowIso;
    }
  } else {
    asset.status = 'WIPED_READY';
    asset.assignedToEmployeeId = null;
    asset.assignedToEmail = null;
    asset.assignedToName = null;
    asset.assignedAt = null;
    asset.handoverSignedAt = null;
    asset.handoverCertificateId = null;
  }
  asset.updatedAt = nowIso;

  addCustodyEvent(asset, 'NIST_800_88_WIPED', actor, {
    method,
    operatorEmail,
    verifierEmail,
    certificateId: certId,
    vaultItemId,
    previousEmployeeId: prevEmployeeId
  });

  appendAudit(state, 'asset.wiped', actor, 'asset', asset.id, {
    assetTag: asset.assetTag,
    method,
    operatorEmail,
    verifierEmail,
    certificateId: certId
  });

  return { asset, certificate: certRecord, vaultItemId };
}

function reportLostStolen(state, assetId, input, actor = 'security_lead') {
  const asset = (state.assets || []).find((a) => a.id === assetId);
  if (!asset) {
    throw Object.assign(new Error('Asset not found'), { statusCode: 404, code: 'ASSET_NOT_FOUND' });
  }
  const nowIso = new Date().toISOString();
  const dep = computeDepreciation(asset);
  asset.status = 'LOST_STOLEN';
  asset.lostStolenReport = {
    reportedAt: nowIso,
    reportedBy: actor,
    incidentType: String(input.incidentType || 'STOLEN').toUpperCase(),
    policeReportRef: String(input.policeReportRef || '').trim(),
    remoteWipeStatus: String(input.remoteWipeStatus || 'PENDING_REMOTE_WIPE').toUpperCase(),
    notes: String(input.notes || '').trim(),
    bookValueAtLossCents: dep.bookValueCents
  };
  asset.updatedAt = nowIso;

  addCustodyEvent(asset, 'REPORTED_LOST_STOLEN', actor, {
    incidentType: asset.lostStolenReport.incidentType,
    remoteWipeStatus: asset.lostStolenReport.remoteWipeStatus,
    bookValueAtLossCents: dep.bookValueCents
  });

  appendAudit(state, 'asset.lost_stolen', actor, 'asset', asset.id, {
    assetTag: asset.assetTag,
    incidentType: asset.lostStolenReport.incidentType,
    bookValueAtLossCents: dep.bookValueCents
  });
  return asset;
}

function enrichAssetView(asset, evaluateComplianceFn, nowMs = Date.now()) {
  const depreciation = computeDepreciation(asset, nowMs);
  const compliance = evaluateComplianceFn ? evaluateComplianceFn(asset, nowMs) : null;
  return {
    ...asset,
    depreciation,
    compliance
  };
}

module.exports = {
  ASSET_CATEGORIES,
  ENDPOINT_CATEGORIES,
  ASSET_STATUSES,
  WIPE_METHODS,
  CONDITION_GRADES,
  normalizeSerial,
  getActiveEd25519Key,
  getActiveVaultKey,
  generateAssetTag,
  computeDepreciation,
  addCustodyEvent,
  createAsset,
  assignAsset,
  signHandoverReceipt,
  certifyWipe,
  reportLostStolen,
  enrichAssetView
};
