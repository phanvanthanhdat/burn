import {
  appendAudit,
  canonicalJson,
  createKeyRecord,
  generateEd25519Keypair,
  generateId,
  sha256Hex,
  signPayloadEd25519,
  timingSafeEqualStr,
  verifyPayloadEd25519
} from './security.js';
import {
  getActivePolicy,
  normalizeCategoryDecisions,
  resolveJurisdiction,
  toGoogleConsentModeV2
} from './policy-engine.js';

export function getActiveSigningKey(state) {
  const keys = Array.isArray(state.signingKeys) ? state.signingKeys : [];
  const active = keys.find((k) => k.status === 'active');
  if (!active) {
    throw new Error('No active Ed25519 signing key configured');
  }
  return active;
}

export function rotateSigningKey(state, masterSecret, actor = 'admin') {
  if (!Array.isArray(state.signingKeys)) state.signingKeys = [];
  const nowIso = new Date().toISOString();
  for (const key of state.signingKeys) {
    if (key.status === 'active') {
      key.status = 'retired';
      key.retiredAt = nowIso;
    }
  }
  const kp = generateEd25519Keypair(generateId('edk'));
  const record = createKeyRecord(kp, masterSecret);
  state.signingKeys.push(record);
  appendAudit(state, {
    actor,
    action: 'signing_key.rotated',
    resourceType: 'signing_key',
    resourceId: record.keyId,
    details: { fingerprint: record.fingerprint, totalKeys: state.signingKeys.length }
  });
  return {
    keyId: record.keyId,
    fingerprint: record.fingerprint,
    publicKeyPem: record.publicKeyPem,
    publicJwk: record.publicJwk,
    createdAt: record.createdAt,
    status: record.status
  };
}

export function buildReceiptSigningCore(receipt) {
  return {
    receiptId: receipt.receiptId,
    seq: receipt.seq,
    siteId: receipt.siteId,
    subjectId: receipt.subjectId,
    subjectIdHash: receipt.subjectIdHash,
    action: receipt.action,
    policyVersion: receipt.policyVersion,
    policyTextHash: receipt.policyTextHash,
    jurisdiction: receipt.jurisdiction,
    gpcActive: Boolean(receipt.gpcActive),
    categories: receipt.categories,
    source: receipt.source,
    ipHash: receipt.ipHash,
    userAgentHash: receipt.userAgentHash,
    recordedAt: receipt.recordedAt,
    expiresAt: receipt.expiresAt,
    prevReceiptHash: receipt.prevReceiptHash
  };
}

export function getLatestSubjectReceipt(state, siteId, subjectId) {
  const list = Array.isArray(state.receipts) ? state.receipts : [];
  for (let i = list.length - 1; i >= 0; i--) {
    const r = list[i];
    if (r.siteId === siteId && r.subjectId === subjectId) {
      return r;
    }
  }
  return null;
}

export function recordConsentReceipt(state, input, { masterSecret, actor = 'subject', nowMs = Date.now() } = {}) {
  const site = (state.sites || []).find((s) => s.id === input.siteId || s.siteKey === input.siteId);
  if (!site) {
    const err = new Error(`Site not found: ${input.siteId}`);
    err.statusCode = 404;
    throw err;
  }
  const subjectId = String(input.subjectId || '').trim();
  if (!subjectId) {
    const err = new Error('subjectId is required');
    err.statusCode = 400;
    throw err;
  }
  const policy = getActivePolicy(site);
  if (!policy) {
    const err = new Error(`Site ${site.id} has no published policy`);
    err.statusCode = 400;
    throw err;
  }

  const jurisdiction = resolveJurisdiction({
    country: input.country || '',
    region: input.region || '',
    fallback: input.jurisdiction || site.defaultJurisdiction || 'GDPR'
  });

  const gpcActive = Boolean(input.gpcActive);
  let rawCategories = input.categories && typeof input.categories === 'object' ? { ...input.categories } : {};

  // Support shorthand presets: accept_all, reject_all, withdraw_all
  const action = String(input.action || 'custom').trim();
  if (action === 'accept_all') {
    for (const c of policy.categories || []) {
      rawCategories[c.key] = true;
    }
  } else if (action === 'reject_all' || action === 'withdraw_all') {
    for (const c of policy.categories || []) {
      rawCategories[c.key] = Boolean(c.required || c.key === 'necessary');
    }
  }

  const categories = normalizeCategoryDecisions(site, rawCategories, {
    jurisdictionCode: jurisdiction.code,
    gpcActive
  });

  if (!Array.isArray(state.receipts)) state.receipts = [];
  const prev = state.receipts[state.receipts.length - 1];
  const prevReceiptHash = prev ? prev.receiptHash : 'GENESIS_CONSENT_LEDGER';

  const recordedAt = new Date(nowMs).toISOString();
  const ttlDays = Number(input.ttlDays || site.consentTtlDays || 365);
  const expiresAt = new Date(nowMs + ttlDays * 86400 * 1000).toISOString();

  const privacySalt = state.privacySalt || 'consentvault-salt-v1';
  const ipHash = input.clientIp ? sha256Hex(`${privacySalt}:ip:${input.clientIp}`).slice(0, 32) : null;
  const userAgentHash = input.userAgent ? sha256Hex(`${privacySalt}:ua:${input.userAgent}`).slice(0, 32) : null;
  const subjectIdHash = sha256Hex(`${privacySalt}:sub:${site.id}:${subjectId}`);

  const receiptDraft = {
    receiptId: generateId('rcpt'),
    seq: state.receipts.length + 1,
    siteId: site.id,
    subjectId,
    subjectIdHash,
    action: gpcActive && action === 'custom' ? 'gpc_opt_out' : action,
    policyVersion: policy.version,
    policyTextHash: policy.policyTextHash,
    jurisdiction: jurisdiction.code,
    gpcActive,
    categories,
    source: String(input.source || 'banner'),
    ipHash,
    userAgentHash,
    recordedAt,
    expiresAt,
    prevReceiptHash
  };

  const canonical = canonicalJson(buildReceiptSigningCore(receiptDraft));
  const receiptHash = sha256Hex(canonical);
  const activeKey = getActiveSigningKey(state);
  const signature = signPayloadEd25519(canonical, activeKey, masterSecret);

  const receipt = {
    ...receiptDraft,
    receiptHash,
    signingKeyId: activeKey.keyId,
    signatureAlg: 'Ed25519',
    signature,
    googleConsentModeV2: toGoogleConsentModeV2(categories)
  };

  state.receipts.push(receipt);

  appendAudit(state, {
    actor,
    action: action === 'withdraw_all' ? 'consent.withdrawn' : 'consent.recorded',
    resourceType: 'receipt',
    resourceId: receipt.receiptId,
    details: {
      siteId: site.id,
      subjectIdHash: receipt.subjectIdHash.slice(0, 16),
      jurisdiction: receipt.jurisdiction,
      policyVersion: receipt.policyVersion,
      gpcActive,
      categories
    }
  });

  return receipt;
}

export function verifyConsentReceipt(receipt, signingKeys = []) {
  if (!receipt || typeof receipt !== 'object') {
    return { valid: false, reason: 'Missing receipt object' };
  }
  const canonical = canonicalJson(buildReceiptSigningCore(receipt));
  const recomputedHash = sha256Hex(canonical);
  if (!timingSafeEqualStr(recomputedHash, receipt.receiptHash)) {
    return { valid: false, reason: 'Receipt payload hash mismatch (tampered data)' };
  }
  const keyRecord = signingKeys.find((k) => k.keyId === receipt.signingKeyId);
  if (!keyRecord || !keyRecord.publicKeyPem) {
    return { valid: false, reason: `Unknown signing keyId: ${receipt.signingKeyId}` };
  }
  const sigOk = verifyPayloadEd25519(canonical, receipt.signature, keyRecord.publicKeyPem);
  if (!sigOk) {
    return { valid: false, reason: 'Ed25519 signature verification failed' };
  }
  return {
    valid: true,
    receiptId: receipt.receiptId,
    keyId: keyRecord.keyId,
    keyStatus: keyRecord.status,
    fingerprint: keyRecord.fingerprint,
    receiptHash: recomputedHash
  };
}

export function verifyReceiptChain(receipts = [], signingKeys = []) {
  let expectedPrev = 'GENESIS_CONSENT_LEDGER';
  for (let i = 0; i < receipts.length; i++) {
    const r = receipts[i];
    if (r.prevReceiptHash !== expectedPrev) {
      return {
        valid: false,
        checked: i + 1,
        brokenAtReceiptId: r.receiptId,
        reason: `Broken prevReceiptHash link at seq ${r.seq}`
      };
    }
    const check = verifyConsentReceipt(r, signingKeys);
    if (!check.valid) {
      return {
        valid: false,
        checked: i + 1,
        brokenAtReceiptId: r.receiptId,
        reason: check.reason
      };
    }
    expectedPrev = r.receiptHash;
  }
  return {
    valid: true,
    checked: receipts.length,
    headHash: receipts.length ? receipts[receipts.length - 1].receiptHash : 'GENESIS_CONSENT_LEDGER'
  };
}

export function computeConsentAnalytics(state, { siteId = null } = {}) {
  const receipts = (state.receipts || []).filter((r) => !siteId || r.siteId === siteId);
  const dsars = (state.dsars || []).filter((d) => !siteId || d.siteId === siteId);

  // Deduplicate latest receipt per (siteId, subjectId) for current opt-in snapshot
  const latestBySubject = new Map();
  for (const r of receipts) {
    latestBySubject.set(`${r.siteId}::${r.subjectId}`, r);
  }
  const activeSubjects = Array.from(latestBySubject.values());
  const totalSubjects = activeSubjects.length;

  const categoryTotals = {};
  let acceptAllCount = 0;
  let rejectAllCount = 0;
  let customCount = 0;
  let gpcHonoredCount = 0;
  const byJurisdiction = {};
  const bySite = {};

  for (const r of receipts) {
    if (r.gpcActive) gpcHonoredCount++;
    byJurisdiction[r.jurisdiction] = (byJurisdiction[r.jurisdiction] || 0) + 1;
    bySite[r.siteId] = (bySite[r.siteId] || 0) + 1;
  }

  for (const r of activeSubjects) {
    const cats = r.categories || {};
    const optionalKeys = Object.keys(cats).filter((k) => k !== 'necessary');
    const grantedOptional = optionalKeys.filter((k) => cats[k] === true).length;
    if (optionalKeys.length > 0 && grantedOptional === optionalKeys.length) {
      acceptAllCount++;
    } else if (grantedOptional === 0) {
      rejectAllCount++;
    } else {
      customCount++;
    }
    for (const [k, v] of Object.entries(cats)) {
      if (!categoryTotals[k]) categoryTotals[k] = { granted: 0, denied: 0, ratePct: 0 };
      if (v) categoryTotals[k].granted++;
      else categoryTotals[k].denied++;
    }
  }

  for (const stat of Object.values(categoryTotals)) {
    const total = stat.granted + stat.denied;
    stat.ratePct = total > 0 ? Number(((stat.granted / total) * 100).toFixed(1)) : 0;
  }

  const nowMs = Date.now();
  const openDsars = dsars.filter((d) => !['fulfilled', 'rejected'].includes(d.status));
  const overdueDsars = openDsars.filter((d) => Date.parse(d.dueAt) < nowMs);
  const fulfilledDsars = dsars.filter((d) => d.status === 'fulfilled');
  const avgFulfillmentHours = fulfilledDsars.length
    ? Number(
        (
          fulfilledDsars.reduce((acc, d) => {
            const hrs = Math.max(0, (Date.parse(d.fulfilledAt || d.updatedAt) - Date.parse(d.createdAt)) / 3600000);
            return acc + hrs;
          }, 0) / fulfilledDsars.length
        ).toFixed(2)
      )
    : 0;

  return {
    totalSites: (state.sites || []).length,
    totalReceipts: receipts.length,
    uniqueSubjects: totalSubjects,
    acceptAllCount,
    rejectAllCount,
    customCount,
    overallOptInRatePct: totalSubjects > 0 ? Number((((acceptAllCount + customCount) / totalSubjects) * 100).toFixed(1)) : 0,
    gpcHonoredCount,
    categoryRates: categoryTotals,
    byJurisdiction,
    bySite,
    dsarSummary: {
      total: dsars.length,
      open: openDsars.length,
      overdue: overdueDsars.length,
      fulfilled: fulfilledDsars.length,
      avgFulfillmentHours
    }
  };
}
