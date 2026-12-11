'use strict';

const {
  randomId,
  sanitizeObject,
  normalizeSlug,
  isValidSlug,
  parseSemver,
  compareSemver,
  parseIsoDateUtc,
  formatUtcDate,
  diffDaysUtc,
  hashPin,
  verifyPin,
  signToken,
  verifyToken,
  signEd25519Certificate
} = require('./security');
const { normalizeSpecInput, lintContract, diffContracts } = require('./schema-engine');

function getApiBySlug(store, slug) {
  const clean = normalizeSlug(slug);
  return store.state.apis.find((a) => a.slug === clean) || null;
}

function getLatestVersionForApi(store, apiSlug) {
  const versions = store.state.versions
    .filter((v) => v.apiSlug === apiSlug)
    .sort((a, b) => compareSemver(b.version, a.version));
  return versions[0] || null;
}

function registerApi(store, input, actorEmail = 'system') {
  const clean = sanitizeObject(input || {});
  const slug = normalizeSlug(clean.slug || clean.name);
  if (!isValidSlug(slug)) {
    const err = new Error('Valid API slug is required (lowercase alphanumeric and hyphens)');
    err.status = 400;
    err.code = 'API_SLUG_INVALID';
    throw err;
  }
  if (getApiBySlug(store, slug)) {
    const err = new Error(`API contract "${slug}" is already registered`);
    err.status = 409;
    err.code = 'API_ALREADY_EXISTS';
    throw err;
  }

  const record = {
    id: randomId('api'),
    slug,
    name: String(clean.name || slug),
    ownerTeam: String(clean.ownerTeam || 'Platform API'),
    ownerEmail: String(clean.ownerEmail || actorEmail),
    tier: ['tier0_critical', 'tier1_external', 'tier2_internal'].includes(clean.tier)
      ? clean.tier
      : 'tier1_external',
    protocol: ['openapi', 'json_schema'].includes(clean.protocol) ? clean.protocol : 'openapi',
    baseUrl: String(clean.baseUrl || `https://api.example.com/${slug}`),
    description: String(clean.description || ''),
    activeVersion: null,
    latestLintScore: null,
    createdBy: actorEmail,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString()
  };

  store.state.apis.push(record);
  store.appendAudit({
    action: 'api.registered',
    actor: actorEmail,
    resourceType: 'api',
    resourceId: record.slug,
    details: { name: record.name, tier: record.tier, ownerTeam: record.ownerTeam }
  });
  store.save();

  if (clean.initialSpec) {
    const version = String(clean.initialVersion || '1.0.0');
    const published = publishApiVersion(store, slug, {
      version,
      spec: clean.initialSpec,
      changelog: clean.changelog || 'Initial contract registration'
    }, { actorEmail, actorRole: 'api_architect' });
    return { api: record, initialVersion: published };
  }

  return { api: record, initialVersion: null };
}

/**
 * Computes exact consumer blast radius for a given API slug and set of affected endpoints.
 */
function computeConsumerBlastRadius(store, apiSlug, affectedEndpoints = []) {
  const cleanSlug = normalizeSlug(apiSlug);
  const epSet = new Set(affectedEndpoints);
  const matchingConsumers = store.state.consumers.filter((c) => c.apiSlug === cleanSlug && c.status !== 'RETIRED');

  const impacted = [];
  let totalArrAtRiskUsd = 0;
  let enterpriseCount = 0;

  for (const consumer of matchingConsumers) {
    const subscribed = Array.isArray(consumer.endpoints) ? consumer.endpoints : [];
    const matchedEndpoints =
      epSet.size === 0 || epSet.has('$schema') || epSet.has('$root')
        ? subscribed.length > 0 ? subscribed : ['*']
        : subscribed.filter((e) => epSet.has(e) || e === '*');

    if (matchedEndpoints.length > 0) {
      const arr = Number(consumer.arrUsd || 0);
      totalArrAtRiskUsd += arr;
      if (consumer.tier === 'enterprise_partner') enterpriseCount += 1;
      impacted.push({
        consumerId: consumer.id,
        name: consumer.name,
        tier: consumer.tier,
        ownerEmail: consumer.ownerEmail,
        pinnedVersion: consumer.pinnedVersion,
        arrUsd: arr,
        matchedEndpoints
      });
    }
  }

  const severity =
    totalArrAtRiskUsd >= 100_000 || enterpriseCount >= 2
      ? 'CRITICAL'
      : totalArrAtRiskUsd >= 25_000 || enterpriseCount >= 1
        ? 'HIGH'
        : impacted.length > 0
          ? 'MEDIUM'
          : 'LOW';

  return {
    apiSlug: cleanSlug,
    affectedEndpointCount: epSet.size,
    impactedConsumerCount: impacted.length,
    enterprisePartnerCount: enterpriseCount,
    totalArrAtRiskUsd,
    severity,
    impactedConsumers: impacted
  };
}

/**
 * Runs and stores a deterministic OpenAPI/JSON-Schema diff (comparing explicit baseSpec or latest published version).
 */
function runContractDiff(store, apiSlug, input, actorEmail = 'system') {
  const clean = sanitizeObject(input || {});
  const api = getApiBySlug(store, apiSlug);
  if (!api) {
    const err = new Error(`API "${apiSlug}" not found`);
    err.status = 404;
    err.code = 'API_NOT_FOUND';
    throw err;
  }

  const latest = getLatestVersionForApi(store, api.slug);
  let baseSpec = clean.baseSpec || null;
  let baseVersion = clean.baseVersion || null;
  if (!baseSpec) {
    if (clean.baseVersion) {
      const foundBase = store.state.versions.find((v) => v.apiSlug === api.slug && v.version === clean.baseVersion);
      if (!foundBase) {
        const err = new Error(`Base version "${clean.baseVersion}" not found for API "${api.slug}"`);
        err.status = 404;
        err.code = 'BASE_VERSION_NOT_FOUND';
        throw err;
      }
      baseSpec = foundBase.spec;
      baseVersion = foundBase.version;
    } else if (latest) {
      baseSpec = latest.spec;
      baseVersion = latest.version;
    } else {
      const err = new Error(`No baseline version published for "${api.slug}" and no baseSpec supplied`);
      err.status = 400;
      err.code = 'BASE_SPEC_REQUIRED';
      throw err;
    }
  }

  if (!clean.targetSpec) {
    const err = new Error('targetSpec is required to compute AST contract diff');
    err.status = 400;
    err.code = 'TARGET_SPEC_REQUIRED';
    throw err;
  }

  const diffResult = diffContracts(baseSpec, clean.targetSpec, {
    baseVersion,
    targetVersion: clean.targetVersion || null
  });
  const blastRadius = computeConsumerBlastRadius(store, api.slug, diffResult.affectedEndpoints);

  const record = {
    id: randomId('diff'),
    apiSlug: api.slug,
    baseVersion: diffResult.baseVersion,
    targetVersion: diffResult.targetVersion,
    baseFingerprint: diffResult.baseFingerprint,
    targetFingerprint: diffResult.targetFingerprint,
    breakingCount: diffResult.breakingCount,
    dangerousCount: diffResult.dangerousCount,
    nonBreakingCount: diffResult.nonBreakingCount,
    hasBreakingChanges: diffResult.hasBreakingChanges,
    recommendedSemverBump: diffResult.recommendedSemverBump,
    semverViolation: diffResult.semverViolation,
    compatibilityScore: diffResult.compatibilityScore,
    riskGrade: diffResult.riskGrade,
    affectedEndpoints: diffResult.affectedEndpoints,
    targetLint: diffResult.targetLint,
    blastRadius,
    changes: diffResult.changes,
    createdBy: actorEmail,
    createdAt: new Date().toISOString()
  };

  store.state.diffs.push(record);
  store.appendAudit({
    action: 'contract.diff.computed',
    actor: actorEmail,
    resourceType: 'diff',
    resourceId: record.id,
    details: {
      apiSlug: api.slug,
      baseVersion: record.baseVersion,
      targetVersion: record.targetVersion,
      breakingCount: record.breakingCount,
      riskGrade: record.riskGrade,
      arrAtRiskUsd: blastRadius.totalArrAtRiskUsd
    }
  });
  store.save();

  return record;
}

/**
 * Publishes a new API contract version with automatic Breaking-Change Gate & Ed25519 SFCR1 certificate.
 */
function publishApiVersion(store, apiSlug, input, { actorEmail = 'system', actorRole = 'service_engineer' } = {}) {
  const clean = sanitizeObject(input || {});
  const api = getApiBySlug(store, apiSlug);
  if (!api) {
    const err = new Error(`API "${apiSlug}" not found`);
    err.status = 404;
    err.code = 'API_NOT_FOUND';
    throw err;
  }

  const version = String(clean.version || '').trim().replace(/^v/i, '');
  if (!parseSemver(version)) {
    const err = new Error(`Invalid SemVer version "${clean.version}". Expected format e.g. 2.1.0`);
    err.status = 400;
    err.code = 'VERSION_SEMVER_INVALID';
    throw err;
  }

  if (store.state.versions.some((v) => v.apiSlug === api.slug && v.version === version)) {
    const err = new Error(`Version ${version} already exists for API "${api.slug}"`);
    err.status = 409;
    err.code = 'VERSION_ALREADY_EXISTS';
    throw err;
  }

  if (!clean.spec) {
    const err = new Error('Contract spec payload is required');
    err.status = 400;
    err.code = 'SPEC_REQUIRED';
    throw err;
  }

  const normalized = normalizeSpecInput(clean.spec);
  const lint = lintContract(normalized);
  const prevVersion = getLatestVersionForApi(store, api.slug);
  let diffSummary = null;
  let blastRadius = computeConsumerBlastRadius(store, api.slug, []);
  let appliedWaiver = null;

  if (prevVersion) {
    const diff = diffContracts(prevVersion.spec, normalized.spec, {
      baseVersion: prevVersion.version,
      targetVersion: version
    });
    blastRadius = computeConsumerBlastRadius(store, api.slug, diff.affectedEndpoints);
    diffSummary = {
      baseVersion: prevVersion.version,
      targetVersion: version,
      breakingCount: diff.breakingCount,
      dangerousCount: diff.dangerousCount,
      nonBreakingCount: diff.nonBreakingCount,
      recommendedSemverBump: diff.recommendedSemverBump,
      semverViolation: diff.semverViolation,
      compatibilityScore: diff.compatibilityScore,
      riskGrade: diff.riskGrade,
      affectedEndpoints: diff.affectedEndpoints,
      changes: diff.changes
    };

    const requiresGate =
      diff.breakingCount > 0 ||
      (store.state.workspace.enforceSemverMajorOnBreaking && diff.semverViolation);

    if (requiresGate) {
      // Check for an approved Dual-Control Waiver (SFDW1) matching this API + targetVersion + fingerprint
      const waiverId = clean.waiverId || null;
      appliedWaiver = store.state.waivers.find((w) =>
        w.apiSlug === api.slug &&
        w.status === 'APPROVED' &&
        (waiverId ? w.id === waiverId : true) &&
        w.targetVersion === version &&
        (!w.targetFingerprint || w.targetFingerprint === normalized.canonicalFingerprint)
      ) || null;

      const breakGlassReason = String(clean.breakGlassReason || '').trim();
      const canBreakGlass = actorRole === 'admin' && breakGlassReason.length >= 10;

      if (!appliedWaiver && !canBreakGlass) {
        const err = new Error(
          `Breaking-change gate blocked publish of ${api.slug}@${version}: ${diff.breakingCount} breaking change(s) detected` +
          (diff.semverViolation ? ' (SemVer major bump required)' : '') +
          '. Obtain an approved Dual-Control SFDW1 waiver or admin break-glass override.'
        );
        err.status = 409;
        err.code = 'BREAKING_CHANGE_GATE_BLOCKED';
        err.details = {
          apiSlug: api.slug,
          version,
          breakingCount: diff.breakingCount,
          semverViolation: diff.semverViolation,
          recommendedSemverBump: diff.recommendedSemverBump,
          arrAtRiskUsd: blastRadius.totalArrAtRiskUsd,
          breakingChanges: diff.changes.filter((c) => c.severity === 'BREAKING')
        };
        throw err;
      }
    }
  }

  // Issue native Ed25519 SFCR1 Contract Release Certificate
  const signingKey = store.getActiveSigningKey();
  const cert = signEd25519Certificate('SFCR1', {
    workspaceId: store.state.workspace.id,
    apiSlug: api.slug,
    version,
    format: normalized.format,
    canonicalSha256: normalized.canonicalFingerprint,
    endpointCount: normalized.endpointCount,
    lintScore: lint.score,
    lintGrade: lint.grade,
    breakingCount: diffSummary ? diffSummary.breakingCount : 0,
    waiverId: appliedWaiver ? appliedWaiver.id : null,
    waiverCertId: appliedWaiver ? appliedWaiver.certId : null,
    breakGlassUsed: Boolean(clean.breakGlassReason && !appliedWaiver),
    publishedBy: actorEmail
  }, signingKey);

  store.state.certificates.push({
    certId: cert.certId,
    certType: 'SFCR1',
    apiSlug: api.slug,
    resourceId: `${api.slug}@${version}`,
    kid: cert.kid,
    issuedAt: cert.issuedAt,
    payloadSha256: cert.payloadSha256,
    token: cert.token,
    payload: cert.payload
  });

  const versionRecord = {
    id: randomId('ver'),
    apiSlug: api.slug,
    version,
    format: normalized.format,
    canonicalFingerprint: normalized.canonicalFingerprint,
    endpointCount: normalized.endpointCount,
    endpoints: normalized.endpoints.map((e) => ({
      key: e.key,
      method: e.method,
      path: e.path,
      operationId: e.operationId,
      deprecated: e.deprecated
    })),
    spec: normalized.spec,
    lint,
    diffSummary,
    blastRadius,
    changelog: String(clean.changelog || ''),
    waiverId: appliedWaiver ? appliedWaiver.id : null,
    breakGlassReason: clean.breakGlassReason && !appliedWaiver ? String(clean.breakGlassReason) : null,
    certId: cert.certId,
    certificateToken: cert.token,
    publishedBy: actorEmail,
    publishedAt: new Date().toISOString()
  };

  store.state.versions.push(versionRecord);
  api.activeVersion = version;
  api.protocol = normalized.format;
  api.latestLintScore = lint.score;
  api.updatedAt = new Date().toISOString();

  store.appendAudit({
    action: 'contract.version.published',
    actor: actorEmail,
    role: actorRole,
    resourceType: 'api_version',
    resourceId: `${api.slug}@${version}`,
    details: {
      canonicalSha256: normalized.canonicalFingerprint,
      lintScore: lint.score,
      breakingCount: diffSummary ? diffSummary.breakingCount : 0,
      waiverId: versionRecord.waiverId,
      certId: cert.certId
    }
  });
  store.save();

  return {
    version: versionRecord,
    certificate: cert
  };
}

/**
 * Submits a breaking-change waiver request for Dual-Control Architect/Admin review.
 */
function requestBreakingWaiver(store, input, actorEmail = 'system') {
  const clean = sanitizeObject(input || {});
  const api = getApiBySlug(store, clean.apiSlug);
  if (!api) {
    const err = new Error(`API "${clean.apiSlug}" not found`);
    err.status = 404;
    err.code = 'API_NOT_FOUND';
    throw err;
  }
  const targetVersion = String(clean.targetVersion || '').trim().replace(/^v/i, '');
  if (!parseSemver(targetVersion)) {
    const err = new Error('Valid targetVersion SemVer is required');
    err.status = 400;
    err.code = 'VERSION_SEMVER_INVALID';
    throw err;
  }
  const justification = String(clean.justification || '').trim();
  if (justification.length < 10) {
    const err = new Error('Breaking-change waiver justification must be at least 10 characters');
    err.status = 400;
    err.code = 'WAIVER_JUSTIFICATION_REQUIRED';
    throw err;
  }

  let targetFingerprint = clean.targetFingerprint || null;
  let breakingCount = Number(clean.breakingCount || 0);
  let affectedEndpoints = Array.isArray(clean.affectedEndpoints) ? clean.affectedEndpoints : [];

  if (clean.diffId) {
    const diff = store.state.diffs.find((d) => d.id === clean.diffId);
    if (diff) {
      targetFingerprint = targetFingerprint || diff.targetFingerprint;
      breakingCount = diff.breakingCount;
      affectedEndpoints = diff.affectedEndpoints;
    }
  } else if (clean.targetSpec) {
    const norm = normalizeSpecInput(clean.targetSpec);
    targetFingerprint = norm.canonicalFingerprint;
    const latest = getLatestVersionForApi(store, api.slug);
    if (latest) {
      const diff = diffContracts(latest.spec, norm.spec, { baseVersion: latest.version, targetVersion });
      breakingCount = diff.breakingCount;
      affectedEndpoints = diff.affectedEndpoints;
    }
  }

  const blastRadius = computeConsumerBlastRadius(store, api.slug, affectedEndpoints);
  const waiver = {
    id: randomId('wvr'),
    apiSlug: api.slug,
    targetVersion,
    targetFingerprint,
    diffId: clean.diffId || null,
    breakingCount,
    affectedEndpoints,
    arrAtRiskUsd: blastRadius.totalArrAtRiskUsd,
    justification,
    migrationGuideUrl: String(clean.migrationGuideUrl || ''),
    requestedBy: String(clean.requestedBy || actorEmail).trim().toLowerCase(),
    status: 'PENDING',
    decidedBy: null,
    decisionNotes: null,
    decidedAt: null,
    certId: null,
    certificateToken: null,
    createdAt: new Date().toISOString()
  };

  store.state.waivers.push(waiver);
  store.appendAudit({
    action: 'waiver.requested',
    actor: waiver.requestedBy,
    resourceType: 'waiver',
    resourceId: waiver.id,
    details: { apiSlug: api.slug, targetVersion, breakingCount, arrAtRiskUsd: waiver.arrAtRiskUsd }
  });
  store.save();

  return waiver;
}

/**
 * Dual-Control Segregation-of-Duties waiver decision (409 SELF_APPROVAL_FORBIDDEN).
 * Issues Ed25519 SFDW1 Breaking-Change Waiver Certificate on approval.
 */
function decideBreakingWaiver(store, waiverId, input, { actorEmail = 'system', actorRole = 'api_architect' } = {}) {
  const clean = sanitizeObject(input || {});
  const waiver = store.state.waivers.find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error('Breaking-change waiver not found');
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  if (waiver.status !== 'PENDING') {
    const err = new Error(`Waiver is already ${waiver.status}`);
    err.status = 409;
    err.code = 'WAIVER_ALREADY_DECIDED';
    throw err;
  }

  const decision = String(clean.decision || '').toUpperCase();
  if (decision !== 'APPROVED' && decision !== 'REJECTED') {
    const err = new Error('Decision must be APPROVED or REJECTED');
    err.status = 400;
    err.code = 'WAIVER_DECISION_INVALID';
    throw err;
  }

  const decider = String(clean.approverEmail || actorEmail).trim().toLowerCase();
  if (decision === 'APPROVED' && decider === waiver.requestedBy) {
    const err = new Error(`Segregation of Duties violation: requester (${waiver.requestedBy}) cannot self-approve their own breaking-change waiver`);
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }

  waiver.status = decision;
  waiver.decidedBy = decider;
  waiver.decisionNotes = String(clean.notes || '');
  waiver.decidedAt = new Date().toISOString();

  let cert = null;
  if (decision === 'APPROVED') {
    const signingKey = store.getActiveSigningKey();
    cert = signEd25519Certificate('SFDW1', {
      workspaceId: store.state.workspace.id,
      waiverId: waiver.id,
      apiSlug: waiver.apiSlug,
      targetVersion: waiver.targetVersion,
      targetFingerprint: waiver.targetFingerprint,
      breakingCount: waiver.breakingCount,
      arrAtRiskUsd: waiver.arrAtRiskUsd,
      requestedBy: waiver.requestedBy,
      approvedBy: decider,
      approvedRole: actorRole
    }, signingKey);

    waiver.certId = cert.certId;
    waiver.certificateToken = cert.token;

    store.state.certificates.push({
      certId: cert.certId,
      certType: 'SFDW1',
      apiSlug: waiver.apiSlug,
      resourceId: waiver.id,
      kid: cert.kid,
      issuedAt: cert.issuedAt,
      payloadSha256: cert.payloadSha256,
      token: cert.token,
      payload: cert.payload
    });
  }

  store.appendAudit({
    action: `waiver.${decision.toLowerCase()}`,
    actor: decider,
    role: actorRole,
    resourceType: 'waiver',
    resourceId: waiver.id,
    details: {
      apiSlug: waiver.apiSlug,
      targetVersion: waiver.targetVersion,
      requestedBy: waiver.requestedBy,
      certId: waiver.certId
    }
  });
  store.save();

  return { waiver, certificate: cert };
}

/**
 * Registers an API Consumer (B2B Enterprise Partner, Mobile Client, Internal Microservice).
 */
function registerConsumer(store, input, actorEmail = 'system') {
  const clean = sanitizeObject(input || {});
  const api = getApiBySlug(store, clean.apiSlug);
  if (!api) {
    const err = new Error(`API "${clean.apiSlug}" not found`);
    err.status = 404;
    err.code = 'API_NOT_FOUND';
    throw err;
  }
  if (!clean.name || String(clean.name).trim().length < 2) {
    const err = new Error('Consumer name is required');
    err.status = 400;
    err.code = 'CONSUMER_NAME_REQUIRED';
    throw err;
  }

  const consumer = {
    id: randomId('csm'),
    apiSlug: api.slug,
    name: String(clean.name).trim(),
    tier: ['enterprise_partner', 'tier1_internal', 'public_sdk', 'mobile_client'].includes(clean.tier)
      ? clean.tier
      : 'enterprise_partner',
    ownerEmail: String(clean.ownerEmail || 'api-team@partner.example'),
    pinnedVersion: String(clean.pinnedVersion || api.activeVersion || '1.0.0'),
    arrUsd: Math.max(0, Math.round(Number(clean.arrUsd || 0))),
    endpoints: Array.isArray(clean.endpoints) && clean.endpoints.length > 0
      ? clean.endpoints.map((e) => String(e).trim())
      : ['*'],
    status: 'ACTIVE',
    createdBy: actorEmail,
    createdAt: new Date().toISOString()
  };

  store.state.consumers.push(consumer);
  store.appendAudit({
    action: 'consumer.registered',
    actor: actorEmail,
    resourceType: 'consumer',
    resourceId: consumer.id,
    details: { apiSlug: api.slug, name: consumer.name, tier: consumer.tier, arrUsd: consumer.arrUsd }
  });
  store.save();

  return consumer;
}

/**
 * Builds standard RFC 8594 (Sunset) & RFC 9745 (Deprecation) HTTP response headers.
 */
function buildRfc8594Headers(deprecation) {
  const depMs = parseIsoDateUtc(deprecation.deprecationDate) ?? Date.now();
  const sunMs = parseIsoDateUtc(deprecation.sunsetDate) ?? (Date.now() + 90 * 86_400_000);
  const depUnix = Math.floor(depMs / 1000);
  const sunsetHttpDate = new Date(sunMs).toUTCString();

  const linkParts = [];
  if (deprecation.migrationGuideUrl) {
    linkParts.push(`<${deprecation.migrationGuideUrl}>; rel="sunset"; type="text/html"`);
  }
  if (deprecation.successorEndpoint) {
    const successorUri = deprecation.successorEndpoint.includes(' ')
      ? deprecation.successorEndpoint.split(' ').slice(1).join(' ')
      : deprecation.successorEndpoint;
    linkParts.push(`<${successorUri}>; rel="successor-version"`);
  }

  const headers = {
    Deprecation: `@${depUnix}`,
    Sunset: sunsetHttpDate
  };
  if (linkParts.length > 0) {
    headers.Link = linkParts.join(', ');
  }
  return headers;
}

/**
 * Schedules a formal RFC 8594 Deprecation & Sunset window with notice-period validation and consumer migration ledger.
 */
function createDeprecationSchedule(store, input, { actorEmail = 'system', actorRole = 'api_architect' } = {}) {
  const clean = sanitizeObject(input || {});
  const api = getApiBySlug(store, clean.apiSlug);
  if (!api) {
    const err = new Error(`API "${clean.apiSlug}" not found`);
    err.status = 404;
    err.code = 'API_NOT_FOUND';
    throw err;
  }
  const endpoint = String(clean.endpoint || '').trim();
  if (!endpoint) {
    const err = new Error('Deprecated endpoint (e.g. "POST /v1/charges") is required');
    err.status = 400;
    err.code = 'DEPRECATION_ENDPOINT_REQUIRED';
    throw err;
  }

  const todayIso = formatUtcDate(Date.now());
  const deprecationDate = clean.deprecationDate ? formatUtcDate(parseIsoDateUtc(clean.deprecationDate)) : todayIso;
  const sunsetDateMs = parseIsoDateUtc(clean.sunsetDate);
  if (sunsetDateMs === null) {
    const err = new Error('Valid sunsetDate (YYYY-MM-DD) is required');
    err.status = 400;
    err.code = 'SUNSET_DATE_INVALID';
    throw err;
  }
  const sunsetDate = formatUtcDate(sunsetDateMs);
  const noticeDays = diffDaysUtc(deprecationDate, sunsetDate);

  const blast = computeConsumerBlastRadius(store, api.slug, [endpoint]);
  const requiredNoticeDays =
    blast.enterprisePartnerCount > 0
      ? store.state.workspace.minEnterpriseNoticeDays
      : store.state.workspace.minStandardNoticeDays;

  const overrideNotice = Boolean(clean.overrideNoticeWindow && actorRole === 'admin');
  if (noticeDays < requiredNoticeDays && !overrideNotice) {
    const err = new Error(
      `Notice window (${noticeDays} days) is shorter than policy minimum (${requiredNoticeDays} days` +
      `${blast.enterprisePartnerCount > 0 ? ' for enterprise partners' : ''}). Extend sunsetDate or use admin overrideNoticeWindow.`
    );
    err.status = 409;
    err.code = 'NOTICE_WINDOW_TOO_SHORT';
    err.details = { noticeDays, requiredNoticeDays, enterprisePartnerCount: blast.enterprisePartnerCount };
    throw err;
  }

  const consumerMigrations = blast.impactedConsumers.map((c) => ({
    consumerId: c.consumerId,
    consumerName: c.name,
    tier: c.tier,
    ownerEmail: c.ownerEmail,
    arrUsd: c.arrUsd,
    status: 'NOT_STARTED', // NOT_STARTED | IN_PROGRESS | VERIFIED_MIGRATED | WAIVED
    updatedAt: new Date().toISOString(),
    notes: ''
  }));

  const record = {
    id: randomId('dep'),
    apiSlug: api.slug,
    endpoint,
    successorEndpoint: String(clean.successorEndpoint || ''),
    migrationGuideUrl: String(clean.migrationGuideUrl || `https://developers.example.com/migrations/${api.slug}`),
    reason: String(clean.reason || 'Superseded by newer contract version'),
    deprecationDate,
    sunsetDate,
    noticeDays,
    status: 'ACTIVE', // ACTIVE | DECOMMISSIONED | CANCELLED
    consumerMigrations,
    decommissionCertId: null,
    decommissionCertToken: null,
    createdBy: actorEmail,
    createdAt: new Date().toISOString()
  };

  record.rfc8594Headers = buildRfc8594Headers(record);

  store.state.deprecations.push(record);
  store.appendAudit({
    action: 'deprecation.scheduled',
    actor: actorEmail,
    role: actorRole,
    resourceType: 'deprecation',
    resourceId: record.id,
    details: {
      apiSlug: api.slug,
      endpoint,
      sunsetDate,
      noticeDays,
      impactedConsumers: consumerMigrations.length,
      arrAtRiskUsd: blast.totalArrAtRiskUsd
    }
  });
  store.save();

  return record;
}

function updateConsumerMigrationStatus(store, deprecationId, consumerId, input, actorEmail = 'system') {
  const clean = sanitizeObject(input || {});
  const dep = store.state.deprecations.find((d) => d.id === deprecationId);
  if (!dep) {
    const err = new Error('Deprecation schedule not found');
    err.status = 404;
    err.code = 'DEPRECATION_NOT_FOUND';
    throw err;
  }
  const entry = dep.consumerMigrations.find((m) => m.consumerId === consumerId);
  if (!entry) {
    const err = new Error('Consumer migration entry not found for this deprecation');
    err.status = 404;
    err.code = 'CONSUMER_MIGRATION_NOT_FOUND';
    throw err;
  }
  const validStatuses = ['NOT_STARTED', 'IN_PROGRESS', 'VERIFIED_MIGRATED', 'WAIVED'];
  const nextStatus = String(clean.status || '').toUpperCase();
  if (!validStatuses.includes(nextStatus)) {
    const err = new Error(`Invalid migration status "${clean.status}"`);
    err.status = 400;
    err.code = 'MIGRATION_STATUS_INVALID';
    throw err;
  }

  entry.status = nextStatus;
  entry.notes = String(clean.notes || entry.notes || '');
  entry.updatedBy = actorEmail;
  entry.updatedAt = new Date().toISOString();

  store.appendAudit({
    action: 'deprecation.consumer_migration.updated',
    actor: actorEmail,
    resourceType: 'deprecation',
    resourceId: dep.id,
    details: { consumerId, consumerName: entry.consumerName, status: nextStatus }
  });
  store.save();

  return dep;
}

/**
 * Safe Endpoint Decommission Gate: blocks decommission if any impacted consumer is still unmigrated
 * (unless admin break-glass) and issues Ed25519 SFDS1 Sunset Decommission Certificate.
 */
function decommissionDeprecation(store, deprecationId, input, { actorEmail = 'system', actorRole = 'api_architect' } = {}) {
  const clean = sanitizeObject(input || {});
  const dep = store.state.deprecations.find((d) => d.id === deprecationId);
  if (!dep) {
    const err = new Error('Deprecation schedule not found');
    err.status = 404;
    err.code = 'DEPRECATION_NOT_FOUND';
    throw err;
  }
  if (dep.status === 'DECOMMISSIONED') {
    const err = new Error('Endpoint deprecation is already decommissioned');
    err.status = 409;
    err.code = 'ALREADY_DECOMMISSIONED';
    throw err;
  }

  const unmigrated = dep.consumerMigrations.filter(
    (m) => m.status !== 'VERIFIED_MIGRATED' && m.status !== 'WAIVED'
  );
  const breakGlassReason = String(clean.breakGlassReason || '').trim();
  const canBreakGlass = actorRole === 'admin' && breakGlassReason.length >= 10;

  if (unmigrated.length > 0 && !canBreakGlass) {
    const arrBlocked = unmigrated.reduce((acc, m) => acc + Number(m.arrUsd || 0), 0);
    const err = new Error(
      `Safe Decommission Gate blocked: ${unmigrated.length} active consumer(s) ($${arrBlocked.toLocaleString('en-US')} ARR) have not completed migration`
    );
    err.status = 409;
    err.code = 'DECOMMISSION_GATE_BLOCKED';
    err.details = { unmigratedConsumers: unmigrated, arrBlockedUsd: arrBlocked };
    throw err;
  }

  const signingKey = store.getActiveSigningKey();
  const cert = signEd25519Certificate('SFDS1', {
    workspaceId: store.state.workspace.id,
    deprecationId: dep.id,
    apiSlug: dep.apiSlug,
    endpoint: dep.endpoint,
    sunsetDate: dep.sunsetDate,
    totalConsumers: dep.consumerMigrations.length,
    migratedCount: dep.consumerMigrations.filter((m) => m.status === 'VERIFIED_MIGRATED').length,
    waivedCount: dep.consumerMigrations.filter((m) => m.status === 'WAIVED').length,
    breakGlassUsed: unmigrated.length > 0,
    decommissionedBy: actorEmail
  }, signingKey);

  dep.status = 'DECOMMISSIONED';
  dep.decommissionedAt = new Date().toISOString();
  dep.decommissionedBy = actorEmail;
  dep.decommissionCertId = cert.certId;
  dep.decommissionCertToken = cert.token;

  store.state.certificates.push({
    certId: cert.certId,
    certType: 'SFDS1',
    apiSlug: dep.apiSlug,
    resourceId: dep.id,
    kid: cert.kid,
    issuedAt: cert.issuedAt,
    payloadSha256: cert.payloadSha256,
    token: cert.token,
    payload: cert.payload
  });

  store.appendAudit({
    action: 'deprecation.decommissioned',
    actor: actorEmail,
    role: actorRole,
    resourceType: 'deprecation',
    resourceId: dep.id,
    details: { apiSlug: dep.apiSlug, endpoint: dep.endpoint, certId: cert.certId, breakGlassUsed: unmigrated.length > 0 }
  });
  store.save();

  return { deprecation: dep, certificate: cert };
}

/**
 * CI/CD Compatibility & Contract Readiness Gate Evaluator.
 */
function evaluateCiGate(store, input) {
  const clean = sanitizeObject(input || {});
  const api = getApiBySlug(store, clean.apiSlug);
  if (!api) {
    const err = new Error(`API "${clean.apiSlug}" not found`);
    err.status = 404;
    err.code = 'API_NOT_FOUND';
    throw err;
  }

  const reasons = [];
  const latest = getLatestVersionForApi(store, api.slug);
  let diff = null;
  let blastRadius = null;
  let lint = latest ? latest.lint : null;

  if (clean.candidateSpec) {
    const norm = normalizeSpecInput(clean.candidateSpec);
    lint = lintContract(norm);
    if (latest) {
      diff = diffContracts(latest.spec, norm.spec, {
        baseVersion: latest.version,
        targetVersion: clean.targetVersion || null
      });
      blastRadius = computeConsumerBlastRadius(store, api.slug, diff.affectedEndpoints);

      if (diff.breakingCount > 0) {
        const hasApprovedWaiver = store.state.waivers.some((w) =>
          w.apiSlug === api.slug &&
          w.status === 'APPROVED' &&
          (!clean.targetVersion || w.targetVersion === String(clean.targetVersion).replace(/^v/i, '')) &&
          (!w.targetFingerprint || w.targetFingerprint === norm.canonicalFingerprint)
        );
        if (!hasApprovedWaiver) {
          reasons.push({
            code: 'BREAKING_CHANGES_UNWAIVED',
            message: `${diff.breakingCount} unwaived breaking change(s) detected against ${latest.version} (ARR at risk: $${blastRadius.totalArrAtRiskUsd.toLocaleString('en-US')})`
          });
        }
      }
      if (store.state.workspace.enforceSemverMajorOnBreaking && diff.semverViolation) {
        reasons.push({
          code: 'SEMVER_MAJOR_REQUIRED',
          message: `Breaking changes require a major SemVer bump (proposed ${clean.targetVersion} over ${latest.version})`
        });
      }
    }
  }

  const minLintScore = Number(clean.minLintScore ?? store.state.workspace.minLintScore ?? 70);
  if (lint && lint.score < minLintScore) {
    reasons.push({
      code: 'LINT_SCORE_BELOW_THRESHOLD',
      message: `Contract lint score ${lint.score} is below required threshold ${minLintScore}`
    });
  }

  // Check overdue active deprecations with unmigrated consumers
  const today = formatUtcDate(Date.now());
  const overdueDeps = store.state.deprecations.filter((d) => {
    if (d.apiSlug !== api.slug || d.status !== 'ACTIVE') return false;
    const daysLeft = diffDaysUtc(today, d.sunsetDate);
    const hasUnmigrated = d.consumerMigrations.some((m) => m.status !== 'VERIFIED_MIGRATED' && m.status !== 'WAIVED');
    return daysLeft !== null && daysLeft < 0 && hasUnmigrated;
  });
  if (overdueDeps.length > 0 && clean.blockOnOverdueSunsets !== false) {
    reasons.push({
      code: 'OVERDUE_SUNSET_UNMIGRATED',
      message: `${overdueDeps.length} overdue RFC 8594 sunset(s) still have unmigrated active consumers`
    });
  }

  return {
    apiSlug: api.slug,
    activeVersion: api.activeVersion,
    passed: reasons.length === 0,
    decision: reasons.length === 0 ? 'PASS' : 'FAIL',
    reasons,
    lintScore: lint ? lint.score : null,
    lintGrade: lint ? lint.grade : null,
    diff,
    blastRadius,
    evaluatedAt: new Date().toISOString()
  };
}

/**
 * Zero-Leakage PIN-Gated Partner API Migration Portal (SFPP1).
 * Scoped strictly to ONE consumer (no other consumers, ARR, or internal notes ever exposed).
 */
function createPartnerPortal(store, input, actorEmail = 'system') {
  const clean = sanitizeObject(input || {});
  const consumer = store.state.consumers.find((c) => c.id === clean.consumerId);
  if (!consumer) {
    const err = new Error('Consumer not found');
    err.status = 404;
    err.code = 'CONSUMER_NOT_FOUND';
    throw err;
  }
  const pin = String(clean.pin || '').trim();
  if (pin.length < 4) {
    const err = new Error('Partner migration portal requires a PIN of at least 4 characters');
    err.status = 400;
    err.code = 'PORTAL_PIN_INVALID';
    throw err;
  }

  const portalId = randomId('prt');
  const ttlDays = Math.max(1, Math.min(365, Number(clean.ttlDays || 30)));
  const signed = signToken(
    {
      portalId,
      consumerId: consumer.id,
      apiSlug: consumer.apiSlug
    },
    store.state.workspace.portalSigningSecret,
    ttlDays * 86400,
    'SFPP1'
  );

  const record = {
    id: portalId,
    consumerId: consumer.id,
    consumerName: consumer.name,
    apiSlug: consumer.apiSlug,
    jti: signed.payload.jti,
    pinHash: hashPin(pin),
    token: signed.token,
    expiresAt: new Date(signed.payload.exp * 1000).toISOString(),
    revoked: false,
    createdBy: actorEmail,
    createdAt: new Date().toISOString()
  };

  store.state.portals.push(record);
  store.appendAudit({
    action: 'portal.created',
    actor: actorEmail,
    resourceType: 'portal',
    resourceId: portalId,
    details: { consumerId: consumer.id, consumerName: consumer.name, apiSlug: consumer.apiSlug }
  });
  store.save();

  return {
    id: record.id,
    consumerId: record.consumerId,
    consumerName: record.consumerName,
    apiSlug: record.apiSlug,
    jti: record.jti,
    token: record.token,
    portalUrl: `/portal?token=${encodeURIComponent(record.token)}`,
    expiresAt: record.expiresAt,
    createdAt: record.createdAt
  };
}

function revokePartnerPortal(store, portalId, actorEmail = 'system') {
  const portal = store.state.portals.find((p) => p.id === portalId);
  if (!portal) {
    const err = new Error('Portal not found');
    err.status = 404;
    err.code = 'PORTAL_NOT_FOUND';
    throw err;
  }
  portal.revoked = true;
  portal.revokedAt = new Date().toISOString();
  if (!store.state.revokedJtis.includes(portal.jti)) {
    store.state.revokedJtis.push(portal.jti);
  }
  store.appendAudit({
    action: 'portal.revoked',
    actor: actorEmail,
    resourceType: 'portal',
    resourceId: portal.id,
    details: { jti: portal.jti, consumerId: portal.consumerId }
  });
  store.save();
  return { id: portal.id, revoked: true, jti: portal.jti, revokedAt: portal.revokedAt };
}

function verifyPartnerPortalAccess(store, token, pin) {
  const verified = verifyToken(token, store.state.workspace.portalSigningSecret, store.state.revokedJtis, 'SFPP1');
  if (!verified.valid) {
    const err = new Error(verified.error);
    err.status = 401;
    err.code = verified.code;
    throw err;
  }
  const portal = store.state.portals.find((p) => p.id === verified.payload.portalId);
  if (!portal || portal.revoked) {
    const err = new Error('Partner portal is revoked or unavailable');
    err.status = 401;
    err.code = 'PORTAL_REVOKED';
    throw err;
  }
  if (!verifyPin(pin, portal.pinHash)) {
    const err = new Error('Invalid partner portal PIN');
    err.status = 403;
    err.code = 'PORTAL_PIN_MISMATCH';
    throw err;
  }

  const consumer = store.state.consumers.find((c) => c.id === portal.consumerId);
  const api = getApiBySlug(store, portal.apiSlug);
  const latest = api ? getLatestVersionForApi(store, api.slug) : null;
  const today = formatUtcDate(Date.now());

  // Zero-leakage projection: ONLY this consumer's own migration entries, ZERO ARR, ZERO other customers
  const myDeprecations = store.state.deprecations
    .filter((d) => d.apiSlug === portal.apiSlug && d.consumerMigrations.some((m) => m.consumerId === portal.consumerId))
    .map((d) => {
      const myEntry = d.consumerMigrations.find((m) => m.consumerId === portal.consumerId);
      return {
        deprecationId: d.id,
        endpoint: d.endpoint,
        successorEndpoint: d.successorEndpoint,
        migrationGuideUrl: d.migrationGuideUrl,
        reason: d.reason,
        deprecationDate: d.deprecationDate,
        sunsetDate: d.sunsetDate,
        daysUntilSunset: diffDaysUtc(today, d.sunsetDate),
        rfc8594Headers: d.rfc8594Headers,
        status: d.status,
        myMigrationStatus: myEntry.status,
        myNotes: myEntry.notes || '',
        updatedAt: myEntry.updatedAt
      };
    });

  return {
    portalId: portal.id,
    workspaceName: store.state.workspace.name,
    partner: {
      name: consumer ? consumer.name : portal.consumerName,
      pinnedVersion: consumer ? consumer.pinnedVersion : null,
      subscribedEndpoints: consumer ? consumer.endpoints : []
    },
    api: api ? {
      slug: api.slug,
      name: api.name,
      activeVersion: api.activeVersion,
      baseUrl: api.baseUrl,
      latestLintScore: api.latestLintScore,
      latestCertId: latest ? latest.certId : null
    } : null,
    deprecations: myDeprecations
  };
}

module.exports = {
  getApiBySlug,
  getLatestVersionForApi,
  registerApi,
  computeConsumerBlastRadius,
  runContractDiff,
  publishApiVersion,
  requestBreakingWaiver,
  decideBreakingWaiver,
  registerConsumer,
  buildRfc8594Headers,
  createDeprecationSchedule,
  updateConsumerMigrationStatus,
  decommissionDeprecation,
  evaluateCiGate,
  createPartnerPortal,
  revokePartnerPortal,
  verifyPartnerPortalAccess
};
