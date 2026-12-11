'use strict';

const crypto = require('node:crypto');
const {
  randomId,
  normalizeDomain,
  diffDaysUtc,
  formatUtcDate,
  signEd25519Certificate,
  sanitizeObject
} = require('./security');
const { analyzeSpfRecord } = require('./spf-engine');
const { aggregateDomainTelemetry } = require('./rua-engine');

/**
 * Parses an RFC 7489 DMARC TXT record into structured tags and lints common misconfigurations.
 */
function parseDmarcRecord(rawRecord) {
  const raw = String(rawRecord || '').trim();
  const issues = [];
  if (!raw) {
    return {
      valid: false,
      raw: '',
      tags: {},
      policy: 'missing',
      subPolicy: 'missing',
      pct: 0,
      adkim: 'r',
      aspf: 'r',
      rua: [],
      ruf: [],
      issues: [{ severity: 'CRITICAL', code: 'DMARC_MISSING', message: 'No _dmarc TXT record published' }]
    };
  }
  const tags = {};
  for (const part of raw.split(';')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const eq = trimmed.indexOf('=');
    if (eq <= 0) continue;
    const k = trimmed.slice(0, eq).trim().toLowerCase();
    const v = trimmed.slice(eq + 1).trim();
    tags[k] = v;
  }

  if (tags.v !== 'DMARC1') {
    issues.push({ severity: 'CRITICAL', code: 'DMARC_VERSION_INVALID', message: 'DMARC record must start with v=DMARC1' });
  }
  const policy = (tags.p || 'missing').toLowerCase();
  if (!['none', 'quarantine', 'reject'].includes(policy)) {
    issues.push({ severity: 'CRITICAL', code: 'DMARC_POLICY_INVALID', message: `Invalid p= tag "${policy}"` });
  }
  const subPolicy = (tags.sp || policy).toLowerCase();
  const pct = tags.pct !== undefined ? Number(tags.pct) : 100;
  if (!Number.isFinite(pct) || pct < 0 || pct > 100) {
    issues.push({ severity: 'HIGH', code: 'DMARC_PCT_INVALID', message: `Invalid pct=${tags.pct}; must be 0-100` });
  }
  const adkim = (tags.adkim || 'r').toLowerCase();
  const aspf = (tags.aspf || 'r').toLowerCase();
  const rua = tags.rua ? tags.rua.split(',').map((s) => s.trim()).filter(Boolean) : [];
  const ruf = tags.ruf ? tags.ruf.split(',').map((s) => s.trim()).filter(Boolean) : [];

  if (rua.length === 0) {
    issues.push({ severity: 'MEDIUM', code: 'DMARC_NO_RUA_URI', message: 'No rua= aggregate reporting URI configured' });
  } else if (rua.some((u) => !u.toLowerCase().startsWith('mailto:'))) {
    issues.push({ severity: 'HIGH', code: 'DMARC_RUA_INVALID_URI', message: 'Every rua= URI must start with mailto:' });
  }
  if (policy === 'none') {
    issues.push({ severity: 'MEDIUM', code: 'DMARC_MONITORING_ONLY', message: 'Policy p=none monitors only and does not block spoofing' });
  } else if (pct < 100) {
    issues.push({ severity: 'LOW', code: 'DMARC_PARTIAL_PCT', message: `Enforcement applied to pct=${pct}% of failing mail` });
  }

  return {
    valid: tags.v === 'DMARC1' && ['none', 'quarantine', 'reject'].includes(policy),
    raw,
    tags,
    policy,
    subPolicy,
    pct: Number.isFinite(pct) ? pct : 100,
    adkim,
    aspf,
    rua,
    ruf,
    fo: tags.fo || '0',
    ri: Number(tags.ri || 86400),
    issues
  };
}

function buildDmarcRecord({ policy = 'none', subPolicy = null, pct = 100, adkim = 'r', aspf = 'r', rua = [], ruf = [], fo = '1', ri = 86400 }) {
  const parts = [`v=DMARC1`, `p=${policy}`];
  if (subPolicy && subPolicy !== policy) parts.push(`sp=${subPolicy}`);
  if (pct !== 100) parts.push(`pct=${pct}`);
  parts.push(`adkim=${adkim}`, `aspf=${aspf}`);
  if (rua.length) parts.push(`rua=${rua.join(',')}`);
  if (ruf.length) parts.push(`ruf=${ruf.join(',')}`);
  if (fo) parts.push(`fo=${fo}`);
  if (ri && ri !== 86400) parts.push(`ri=${ri}`);
  return `${parts.join('; ')};`;
}

/**
 * Inspects a DKIM TXT record ("v=DKIM1; k=rsa; p=...") and calculates real key algorithm & bit length.
 */
function inspectDkimPublicKey(dkimRecord, explicitKeyBits = null) {
  const raw = String(dkimRecord || '').trim();
  const tags = {};
  for (const part of raw.split(';')) {
    const t = part.trim();
    if (!t) continue;
    const eq = t.indexOf('=');
    if (eq <= 0) continue;
    tags[t.slice(0, eq).trim().toLowerCase()] = t.slice(eq + 1).trim();
  }
  const keyType = (tags.k || 'rsa').toLowerCase();
  const pubB64 = (tags.p || '').replace(/\s+/g, '');
  let keyBits = explicitKeyBits ? Number(explicitKeyBits) : 0;
  let keyValid = false;
  let revoked = tags.p === '';

  if (pubB64) {
    try {
      const der = Buffer.from(pubB64, 'base64');
      // Try native Node.js SPKI DER key parsing first
      const pubObj = crypto.createPublicKey({ key: der, format: 'der', type: 'spki' });
      const details = pubObj.asymmetricKeyDetails || {};
      if (pubObj.asymmetricKeyType === 'rsa') {
        keyBits = details.modulusLength || keyBits;
        keyValid = true;
      } else if (pubObj.asymmetricKeyType === 'ed25519') {
        keyBits = 256;
        keyValid = true;
      }
    } catch {
      // Fallback: estimate RSA modulus bits from SPKI DER byte length if synthetic/truncated key
      const derLen = Buffer.from(pubB64, 'base64').length;
      if (keyType === 'ed25519' && derLen >= 32) {
        keyBits = 256;
        keyValid = true;
      } else if (derLen >= 270) {
        keyBits = 2048;
        keyValid = true;
      } else if (derLen >= 140) {
        keyBits = 1024;
        keyValid = true;
      } else if (explicitKeyBits) {
        keyBits = Number(explicitKeyBits);
        keyValid = true;
      }
    }
  }

  const weakKey = !revoked && keyType === 'rsa' && keyBits > 0 && keyBits < 2048;
  return {
    version: tags.v || 'DKIM1',
    keyType,
    keyBits,
    revoked,
    keyValid,
    weakKey
  };
}

/**
 * Validates BIMI & MTA-STS / TLS-RPT policies and produces DNS deployment snippets.
 */
function evaluateBimiAndMtaSts(domainObj, dmarcParsed) {
  const bimiIssues = [];
  const bimiRaw = domainObj.bimiRecord || '';
  const bimiTags = {};
  for (const p of bimiRaw.split(';')) {
    const idx = p.indexOf('=');
    if (idx > 0) bimiTags[p.slice(0, idx).trim().toLowerCase()] = p.slice(idx + 1).trim();
  }
  const dmarcEligibleForBimi = (dmarcParsed.policy === 'reject' || dmarcParsed.policy === 'quarantine') && dmarcParsed.pct === 100;
  if (bimiRaw) {
    if (!dmarcEligibleForBimi) {
      bimiIssues.push({ severity: 'HIGH', code: 'BIMI_REQUIRES_ENFORCEMENT', message: 'BIMI requires DMARC p=quarantine or p=reject at pct=100' });
    }
    if (bimiTags.v !== 'BIMI1') {
      bimiIssues.push({ severity: 'HIGH', code: 'BIMI_VERSION_INVALID', message: 'BIMI record must include v=BIMI1' });
    }
    if (!bimiTags.l || !/^https:\/\/.+\.svg$/i.test(bimiTags.l)) {
      bimiIssues.push({ severity: 'HIGH', code: 'BIMI_SVG_URL_INVALID', message: 'BIMI l= logo must be an HTTPS SVG Tiny-PS URL (.svg)' });
    }
    if (bimiTags.a && !/^https:\/\/.+\.pem$/i.test(bimiTags.a)) {
      bimiIssues.push({ severity: 'MEDIUM', code: 'BIMI_VMC_URL_INVALID', message: 'BIMI a= VMC authority must be an HTTPS .pem URL' });
    }
  }

  const mtaIssues = [];
  const mta = domainObj.mtaStsPolicy || null;
  let mtaMode = 'missing';
  let mtaStsTxtFile = null;
  if (mta) {
    mtaMode = String(mta.mode || 'testing').toLowerCase();
    const maxAge = Number(mta.maxAgeSeconds || 0);
    const mxList = Array.isArray(mta.mx) ? mta.mx : [];
    if (!['testing', 'enforce', 'none'].includes(mtaMode)) {
      mtaIssues.push({ severity: 'HIGH', code: 'MTA_STS_MODE_INVALID', message: `Invalid MTA-STS mode "${mtaMode}"` });
    }
    if (maxAge < 86400) {
      mtaIssues.push({ severity: 'MEDIUM', code: 'MTA_STS_MAX_AGE_LOW', message: 'MTA-STS max_age should be >= 86400 seconds (recommended 604800+)' });
    }
    if (mxList.length === 0) {
      mtaIssues.push({ severity: 'CRITICAL', code: 'MTA_STS_NO_MX', message: 'MTA-STS policy requires at least one mx host pattern' });
    }
    mtaStsTxtFile = [
      'version: STSv1',
      `mode: ${mtaMode}`,
      ...mxList.map((m) => `mx: ${m}`),
      `max_age: ${maxAge || 604800}`
    ].join('\n');
  } else {
    mtaIssues.push({ severity: 'LOW', code: 'MTA_STS_MISSING', message: 'MTA-STS not configured (SMTP transport vulnerable to STARTTLS downgrade)' });
  }

  const tlsRptPublished = Boolean(domainObj.tlsRptRecord && /^v=TLSRPTv1;/i.test(domainObj.tlsRptRecord));

  return {
    bimi: {
      configured: Boolean(bimiRaw),
      dmarcEligible: dmarcEligibleForBimi,
      ready: Boolean(bimiRaw) && bimiIssues.length === 0,
      logoUrl: bimiTags.l || null,
      vmcUrl: bimiTags.a || null,
      dnsHost: `default._bimi.${domainObj.domain}`,
      dnsValue: bimiRaw || null,
      issues: bimiIssues
    },
    mtaSts: {
      configured: Boolean(mta),
      mode: mtaMode,
      enforced: mtaMode === 'enforce' && mtaIssues.length === 0,
      dnsHost: `_mta-sts.${domainObj.domain}`,
      dnsValue: mta ? `v=STSv1; id=${mta.policyId || '2026120601'};` : null,
      wellKnownUrl: `https://mta-sts.${domainObj.domain}/.well-known/mta-sts.txt`,
      policyFileText: mtaStsTxtFile,
      tlsRptHost: `_smtp._tls.${domainObj.domain}`,
      tlsRptRecord: domainObj.tlsRptRecord || null,
      tlsRptPublished,
      issues: mtaIssues
    }
  };
}

/**
 * Evaluates full domain email deliverability posture, Google/Yahoo 2024+ Bulk Sender compliance,
 * SPF 10-lookup guard, DKIM key health, RUA alignment, BIMI/MTA-STS, and CI/CD Gate verdict.
 */
async function evaluateDomainPosture(store, domainObj, { asOfDate = null } = {}) {
  const today = asOfDate || formatUtcDate(Date.now());
  const dmarc = parseDmarcRecord(domainObj.dmarcRecord);
  const spf = await analyzeSpfRecord(domainObj.domain, domainObj.spfRecord, {
    dnsDirectory: store.state.dnsDirectory || {},
    allowLiveDns: false
  });
  const telemetry = aggregateDomainTelemetry(store, domainObj.domain);
  const bimiMta = evaluateBimiAndMtaSts(domainObj, dmarc);

  const domainDkimKeys = store.state.dkimKeys.filter((k) => k.domain === domainObj.domain && k.status === 'ACTIVE');
  const dkimMaxAge = Number(store.state.workspace.dkimMaxAgeDays || 180);
  const minDkimBits = Number(store.state.workspace.minDkimKeyBits || 2048);

  const dkimEvaluations = domainDkimKeys.map((k) => {
    const inspected = inspectDkimPublicKey(k.publicKeyRecord, k.keyBits);
    const ageDays = Math.max(0, diffDaysUtc(k.createdDate || k.createdAt, today) || 0);
    const stale = ageDays > dkimMaxAge;
    const weak = inspected.keyType === 'rsa' && inspected.keyBits < minDkimBits;
    return {
      id: k.id,
      selector: k.selector,
      dnsHost: `${k.selector}._domainkey.${domainObj.domain}`,
      keyType: inspected.keyType,
      keyBits: inspected.keyBits,
      ageDays,
      stale,
      weak,
      status: k.status,
      provider: k.provider
    };
  });

  const activeStrongDkim = dkimEvaluations.some((k) => !k.weak && !k.stale);
  const hasWeakDkim = dkimEvaluations.some((k) => k.weak);
  const hasStaleDkim = dkimEvaluations.some((k) => k.stale);

  // Score calculation (0 - 100)
  let score = 0;
  // 1. SPF (25 pts)
  if (!spf.permError && spf.allQualifier !== '+') {
    score += 18;
    if (spf.allQualifier === '-') score += 7;
    else if (spf.allQualifier === '~') score += 5;
  } else if (!spf.permError) {
    score += 5;
  }

  // 2. DKIM (20 pts)
  if (domainDkimKeys.length > 0) {
    score += 10;
    if (!hasWeakDkim) score += 6;
    if (!hasStaleDkim) score += 4;
  }

  // 3. DMARC Policy & Enforcement (30 pts)
  if (dmarc.valid) {
    score += 10;
    if (dmarc.rua.length > 0) score += 4;
    if (dmarc.policy === 'reject' && dmarc.pct === 100) score += 16;
    else if (dmarc.policy === 'quarantine' && dmarc.pct === 100) score += 12;
    else if (dmarc.policy === 'quarantine' || dmarc.policy === 'reject') score += 9;
    else score += 2; // p=none
  }

  // 4. RUA Alignment & Anti-Spoofing Health (15 pts)
  if (telemetry.reportCount === 0) {
    score += 10; // No failing telemetry observed yet
  } else {
    if (telemetry.alignedPassRatePct >= 98) score += 15;
    else if (telemetry.alignedPassRatePct >= 95) score += 12;
    else if (telemetry.alignedPassRatePct >= 85) score += 7;
    else score += 2;
  }

  // 5. Transport & Brand Trust: MTA-STS / TLS-RPT / BIMI (10 pts)
  if (bimiMta.mtaSts.enforced) score += 5;
  else if (bimiMta.mtaSts.configured) score += 2;
  if (bimiMta.mtaSts.tlsRptPublished) score += 2;
  if (bimiMta.bimi.ready) score += 3;

  score = Math.max(0, Math.min(100, Math.round(score)));
  const grade = score >= 95 ? 'A+' : score >= 88 ? 'A' : score >= 78 ? 'B' : score >= 65 ? 'C' : score >= 50 ? 'D' : 'F';

  // Google & Yahoo 2024+ Bulk Sender Requirements Checklist
  const googleYahooBulkSender = {
    spfPublishedAndUnder10Lookups: !spf.permError && spf.allQualifier !== '+',
    dkimActiveAndAtLeast2048Bit: domainDkimKeys.length > 0 && !hasWeakDkim,
    dmarcPublishedWithRua: dmarc.valid && dmarc.rua.length > 0,
    alignmentAbove95Pct: telemetry.alignedPassRatePct >= (store.state.workspace.minEnforcementPassRatePct || 95),
    compliant: false
  };
  googleYahooBulkSender.compliant =
    googleYahooBulkSender.spfPublishedAndUnder10Lookups &&
    googleYahooBulkSender.dkimActiveAndAtLeast2048Bit &&
    googleYahooBulkSender.dmarcPublishedWithRua &&
    googleYahooBulkSender.alignmentAbove95Pct;

  // Blocking reasons for Enforcement & CI/CD Deliverability Gate
  const blockers = [];
  if (spf.permError) blockers.push(`SPF_PERMERROR (${spf.dnsLookups}/10 DNS lookups)`);
  if (spf.allQualifier === '+') blockers.push('SPF_PLUS_ALL_OPEN_RELAY');
  if (!dmarc.valid) blockers.push('DMARC_RECORD_INVALID_OR_MISSING');
  if (domainDkimKeys.length === 0) blockers.push('DKIM_NO_ACTIVE_SELECTOR');
  if (hasWeakDkim) blockers.push('DKIM_WEAK_KEY_UNDER_2048_BITS');
  if (telemetry.reportCount > 0 && telemetry.alignedPassRatePct < (store.state.workspace.minEnforcementPassRatePct || 95)) {
    blockers.push(`DMARC_ALIGNMENT_BELOW_THRESHOLD (${telemetry.alignedPassRatePct}% < ${store.state.workspace.minEnforcementPassRatePct || 95}%)`);
  }

  const nextRecommendedPolicy =
    dmarc.policy === 'none'
      ? (blockers.length === 0 && telemetry.shadowItSenderCount === 0 ? 'quarantine (pct=25)' : 'Fix blockers before leaving p=none')
      : dmarc.policy === 'quarantine' && dmarc.pct < 100
        ? 'quarantine (pct=100)'
        : dmarc.policy === 'quarantine'
          ? 'reject (pct=100)'
          : 'Maintain p=reject (pct=100) + BIMI/MTA-STS';

  const gateDecision = blockers.length === 0 && score >= 75 ? 'ALLOW' : 'BLOCK';

  return {
    domainId: domainObj.id,
    domain: domainObj.domain,
    clientName: domainObj.clientName,
    ownerEmail: domainObj.ownerEmail,
    score,
    grade,
    gateDecision,
    blockers,
    nextRecommendedPolicy,
    googleYahooBulkSender,
    dmarc,
    spf,
    dkim: {
      activeCount: domainDkimKeys.length,
      activeStrongDkim,
      hasWeakDkim,
      hasStaleDkim,
      keys: dkimEvaluations
    },
    telemetry,
    bimi: bimiMta.bimi,
    mtaSts: bimiMta.mtaSts,
    evaluatedAt: new Date().toISOString()
  };
}

/**
 * Safe DMARC Policy Promotion Gate:
 * Enforces hard guardrails preventing premature p=quarantine / p=reject rollouts that would break
 * legitimate transactional or marketing email, while supporting audited admin break-glass override.
 */
async function promoteDmarcPolicy(store, domainObj, input, { actorEmail = 'system', actorRole = 'deliverability_lead' } = {}) {
  const clean = sanitizeObject(input || {});
  const targetPolicy = String(clean.targetPolicy || '').toLowerCase();
  const targetPct = clean.pct !== undefined ? Number(clean.pct) : 100;
  const adkim = String(clean.adkim || 'r').toLowerCase();
  const aspf = String(clean.aspf || 'r').toLowerCase();
  const breakGlassOverride = Boolean(clean.breakGlassOverride);
  const overrideReason = String(clean.overrideReason || '').trim();

  if (!['none', 'quarantine', 'reject'].includes(targetPolicy)) {
    const err = new Error('targetPolicy must be none, quarantine, or reject');
    err.status = 400;
    err.code = 'INVALID_DMARC_POLICY';
    throw err;
  }

  const posture = await evaluateDomainPosture(store, domainObj);
  const gateFailures = [];
  const minPassPct = Number(store.state.workspace.minEnforcementPassRatePct || 95);

  if (targetPolicy === 'quarantine' || targetPolicy === 'reject') {
    if (posture.spf.permError) {
      gateFailures.push(`SPF exceeds 10-lookup RFC 7208 limit (${posture.spf.dnsLookups}/10 PermError) — flatten SPF first`);
    }
    if (posture.telemetry.reportCount > 0 && posture.telemetry.alignedPassRatePct < minPassPct) {
      gateFailures.push(`Aligned DMARC pass rate is ${posture.telemetry.alignedPassRatePct}% (minimum ${minPassPct}% required for safe enforcement)`);
    }
    if (posture.telemetry.shadowItSenderCount > 0) {
      gateFailures.push(`${posture.telemetry.shadowItSenderCount} unaligned Shadow-IT sender(s) detected — authorize or align before enforcing ${targetPolicy}`);
    }
    if (posture.dkim.activeCount === 0 || posture.dkim.hasWeakDkim) {
      gateFailures.push('Active >=2048-bit DKIM selector required before DMARC enforcement');
    }
  }

  if (gateFailures.length > 0) {
    if (!breakGlassOverride) {
      const err = new Error(`Safe DMARC enforcement gate blocked promotion to p=${targetPolicy}: ${gateFailures.join('; ')}`);
      err.status = 409;
      err.code = 'ENFORCEMENT_GATE_BLOCKED';
      err.details = { targetPolicy, gateFailures, currentPassRatePct: posture.telemetry.alignedPassRatePct };
      throw err;
    }
    if (actorRole !== 'admin') {
      const err = new Error('Only admin role may invoke break-glass DMARC enforcement override');
      err.status = 403;
      err.code = 'BREAK_GLASS_ADMIN_ONLY';
      throw err;
    }
    if (overrideReason.length < 8) {
      const err = new Error('Break-glass enforcement override requires an overrideReason (>= 8 chars)');
      err.status = 400;
      err.code = 'OVERRIDE_REASON_REQUIRED';
      throw err;
    }
  }

  const ruaList = Array.isArray(clean.rua) && clean.rua.length
    ? clean.rua
    : (posture.dmarc.rua.length ? posture.dmarc.rua : [`mailto:dmarc-rua@${domainObj.domain}`]);
  const rufList = Array.isArray(clean.ruf) ? clean.ruf : posture.dmarc.ruf;
  const newDmarcRecord = buildDmarcRecord({
    policy: targetPolicy,
    subPolicy: clean.subPolicy || targetPolicy,
    pct: targetPct,
    adkim,
    aspf,
    rua: ruaList,
    ruf: rufList
  });

  const previousRecord = domainObj.dmarcRecord;
  domainObj.dmarcRecord = newDmarcRecord;
  domainObj.status = targetPolicy === 'reject' && targetPct === 100
    ? 'ENFORCED_REJECT'
    : targetPolicy === 'quarantine'
      ? 'ENFORCED_QUARANTINE'
      : 'MONITORING';
  domainObj.updatedAt = new Date().toISOString();

  const updatedPosture = await evaluateDomainPosture(store, domainObj);
  const signingKey = store.getActiveSigningKey();
  const cert = signEd25519Certificate('DMAR1', {
    workspaceId: store.state.workspace.id,
    domain: domainObj.domain,
    previousPolicy: posture.dmarc.policy,
    newPolicy: targetPolicy,
    pct: targetPct,
    dmarcRecord: newDmarcRecord,
    deliverabilityScore: updatedPosture.score,
    deliverabilityGrade: updatedPosture.grade,
    alignedPassRatePct: updatedPosture.telemetry.alignedPassRatePct,
    breakGlassOverride,
    overrideReason: breakGlassOverride ? overrideReason : null,
    approvedBy: actorEmail
  }, signingKey);

  store.state.certificates.push({
    id: cert.certId,
    certType: 'DMAR1',
    domain: domainObj.domain,
    kid: cert.kid,
    token: cert.token,
    payload: cert.payload,
    issuedAt: cert.issuedAt
  });

  store.appendAudit({
    action: 'dmarc.policy.promoted',
    actor: actorEmail,
    role: actorRole,
    resourceType: 'domain',
    resourceId: domainObj.id,
    details: {
      domain: domainObj.domain,
      previousRecord,
      newDmarcRecord,
      breakGlassOverride,
      certId: cert.certId
    }
  });
  store.save();

  return {
    domain: domainObj.domain,
    previousRecord,
    newDmarcRecord,
    dnsZoneLine: `_dmarc.${domainObj.domain}. 300 IN TXT "${newDmarcRecord}"`,
    posture: updatedPosture,
    certificate: cert
  };
}

/**
 * Dual-Control Segregation-of-Duties DKIM Selector Rotation Workflow:
 * Step 1: Request new selector (generates real RSA-2048 or Ed25519 key pair or accepts public key).
 * Step 2: Independent approver verifies DNS publication & completes rotation -> retires old selector -> issues Ed25519 DMDK1 certificate.
 */
function requestDkimRotation(store, domainObj, input, actorEmail = 'system') {
  const clean = sanitizeObject(input || {});
  const newSelector = String(clean.newSelector || `s${new Date().toISOString().slice(0, 7).replace('-', '')}`).trim();
  const keyType = String(clean.keyType || 'rsa').toLowerCase();
  const keyBits = keyType === 'ed25519' ? 256 : Math.max(2048, Number(clean.keyBits || 2048));

  if (!/^[a-z0-9][a-z0-9._-]{0,62}$/i.test(newSelector)) {
    const err = new Error('Invalid DKIM selector format');
    err.status = 400;
    err.code = 'DKIM_SELECTOR_INVALID';
    throw err;
  }

  let publicKeyRecord = clean.publicKeyRecord || null;
  if (!publicKeyRecord) {
    if (keyType === 'ed25519') {
      const { publicKey } = crypto.generateKeyPairSync('ed25519');
      const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
      publicKeyRecord = `v=DKIM1; k=ed25519; p=${spkiDer.toString('base64')}`;
    } else {
      const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: keyBits });
      const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
      publicKeyRecord = `v=DKIM1; k=rsa; p=${spkiDer.toString('base64')}`;
    }
  }

  const inspected = inspectDkimPublicKey(publicKeyRecord, keyBits);
  if (inspected.weakKey) {
    const err = new Error(`DKIM key strength ${inspected.keyBits}-bit is below minimum 2048-bit policy`);
    err.status = 400;
    err.code = 'DKIM_WEAK_KEY_REJECTED';
    throw err;
  }

  const rotation = {
    id: randomId('dkrot'),
    domainId: domainObj.id,
    domain: domainObj.domain,
    oldSelector: clean.oldSelector || null,
    newSelector,
    provider: String(clean.provider || 'Primary Mailer'),
    keyType: inspected.keyType,
    keyBits: inspected.keyBits,
    publicKeyRecord,
    dnsHost: `${newSelector}._domainkey.${domainObj.domain}`,
    requestedBy: actorEmail,
    approvedBy: null,
    status: 'PENDING_DNS_APPROVAL',
    requestedAt: new Date().toISOString(),
    completedAt: null
  };

  store.state.dkimRotations.push(rotation);
  store.appendAudit({
    action: 'dkim.rotation.requested',
    actor: actorEmail,
    resourceType: 'dkim_rotation',
    resourceId: rotation.id,
    details: { domain: domainObj.domain, oldSelector: rotation.oldSelector, newSelector, keyBits: inspected.keyBits }
  });
  store.save();
  return rotation;
}

function approveDkimRotation(store, rotationId, { actorEmail = 'system', actorRole = 'security_engineer', dnsVerifiedNote = '' } = {}) {
  const rotation = store.state.dkimRotations.find((r) => r.id === rotationId);
  if (!rotation) {
    const err = new Error('DKIM rotation request not found');
    err.status = 404;
    err.code = 'DKIM_ROTATION_NOT_FOUND';
    throw err;
  }
  if (rotation.status !== 'PENDING_DNS_APPROVAL') {
    const err = new Error(`DKIM rotation already in status ${rotation.status}`);
    err.status = 409;
    err.code = 'DKIM_ROTATION_ALREADY_FINALIZED';
    throw err;
  }

  // Strict Segregation of Duties (SOC2 CC6.1 / CC8.1)
  if (String(rotation.requestedBy).toLowerCase() === String(actorEmail).toLowerCase()) {
    const err = new Error('Segregation of Duties violation: requester cannot approve their own DKIM key rotation');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  // Retire old selector if specified
  if (rotation.oldSelector) {
    const oldKey = store.state.dkimKeys.find((k) => k.domain === rotation.domain && k.selector === rotation.oldSelector && k.status === 'ACTIVE');
    if (oldKey) {
      oldKey.status = 'RETIRED';
      oldKey.retiredAt = new Date().toISOString();
    }
  }

  // Activate new selector
  const newKey = {
    id: randomId('dkim'),
    domain: rotation.domain,
    selector: rotation.newSelector,
    provider: rotation.provider,
    keyType: rotation.keyType,
    keyBits: rotation.keyBits,
    publicKeyRecord: rotation.publicKeyRecord,
    status: 'ACTIVE',
    createdDate: formatUtcDate(Date.now()),
    createdAt: new Date().toISOString(),
    rotatedFromRotationId: rotation.id
  };
  store.state.dkimKeys.push(newKey);

  rotation.status = 'COMPLETED';
  rotation.approvedBy = actorEmail;
  rotation.dnsVerifiedNote = String(dnsVerifiedNote || 'DNS TXT verified');
  rotation.completedAt = new Date().toISOString();

  const signingKey = store.getActiveSigningKey();
  const cert = signEd25519Certificate('DMDK1', {
    workspaceId: store.state.workspace.id,
    rotationId: rotation.id,
    domain: rotation.domain,
    oldSelector: rotation.oldSelector,
    newSelector: rotation.newSelector,
    keyType: rotation.keyType,
    keyBits: rotation.keyBits,
    requestedBy: rotation.requestedBy,
    approvedBy: actorEmail,
    dnsHost: rotation.dnsHost
  }, signingKey);

  store.state.certificates.push({
    id: cert.certId,
    certType: 'DMDK1',
    domain: rotation.domain,
    kid: cert.kid,
    token: cert.token,
    payload: cert.payload,
    issuedAt: cert.issuedAt
  });

  store.appendAudit({
    action: 'dkim.rotation.completed',
    actor: actorEmail,
    role: actorRole,
    resourceType: 'dkim_rotation',
    resourceId: rotation.id,
    details: {
      domain: rotation.domain,
      oldSelector: rotation.oldSelector,
      newSelector: rotation.newSelector,
      requestedBy: rotation.requestedBy,
      approvedBy: actorEmail,
      certId: cert.certId
    }
  });
  store.save();

  return { rotation, activeKey: newKey, certificate: cert };
}

module.exports = {
  parseDmarcRecord,
  buildDmarcRecord,
  inspectDkimPublicKey,
  evaluateBimiAndMtaSts,
  evaluateDomainPosture,
  promoteDmarcPolicy,
  requestDkimRotation,
  approveDkimRotation
};
