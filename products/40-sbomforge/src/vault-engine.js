'use strict';

const {
  randomId,
  sha256Hex,
  sanitizeObject,
  hashPin,
  verifyPin,
  signToken,
  signEd25519Certificate,
  generateEd25519Keypair,
  generateVaultKey,
  encryptVaultBlob,
  decryptVaultBlob,
  appendAudit
} = require('./security');
const { parseSbomDocument, diffSboms } = require('./sbom-parser');
const {
  VALID_VEX_STATUSES,
  VALID_VEX_JUSTIFICATIONS,
  DEFAULT_LICENSE_POLICY,
  evaluateSbomLicenses,
  evaluateVulnerabilityForSbom,
  evaluateReleaseGate
} = require('./policy-engine');

const VALID_DISTRIBUTIONS = new Set(['saas_hosted', 'on_prem_binary', 'sdk_library', 'embedded_device']);

function getActiveSigningKey(state) {
  return state.crypto.signingKeys.find((k) => k.kid === state.crypto.activeSigningKid) || state.crypto.signingKeys[0];
}

function getActiveVaultKey(state) {
  return state.crypto.vaultKeys.find((k) => k.kid === state.crypto.activeVaultKid) || state.crypto.vaultKeys[0];
}

function getLatestSbomForProduct(state, productId) {
  const list = (state.sboms || [])
    .filter((s) => s.productId === productId)
    .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
  return list[0] || null;
}

function createProduct(state, rawInput, actor) {
  const input = sanitizeObject(rawInput || {});
  const name = String(input.name || '').trim();
  if (!name) throw Object.assign(new Error('Product name is required'), { statusCode: 400, code: 'VALIDATION_ERROR' });
  const slug = String(input.slug || name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '')).trim();
  if (!slug) throw Object.assign(new Error('Invalid product slug'), { statusCode: 400, code: 'VALIDATION_ERROR' });
  if (state.products.some((p) => p.slug === slug)) {
    throw Object.assign(new Error(`Product slug "${slug}" already exists`), { statusCode: 409, code: 'DUPLICATE_SLUG' });
  }
  const distributionModel = VALID_DISTRIBUTIONS.has(input.distributionModel) ? input.distributionModel : 'saas_hosted';
  const id = input.id && !state.products.some((p) => p.id === input.id)
    ? String(input.id).trim()
    : `PROD-${String(state.products.length + 1).padStart(3, '0')}`;

  const product = {
    id,
    slug,
    name,
    description: String(input.description || '').trim(),
    distributionModel,
    criticality: ['tier0', 'tier1', 'tier2'].includes(input.criticality) ? input.criticality : 'tier1',
    ownerEmail: String(input.ownerEmail || `${actor}@${state.org.slug}.local`).trim(),
    repositoryUrl: String(input.repositoryUrl || '').trim(),
    euCraInScope: input.euCraInScope !== undefined ? Boolean(input.euCraInScope) : true,
    gatePolicy: {
      minNtiaScore: Number(input.gatePolicy && input.gatePolicy.minNtiaScore !== undefined ? input.gatePolicy.minNtiaScore : 80),
      blockOnLicenseDeny: input.gatePolicy ? input.gatePolicy.blockOnLicenseDeny !== false : true,
      blockOnCriticalVuln: input.gatePolicy ? input.gatePolicy.blockOnCriticalVuln !== false : true,
      blockOnCisaKev: input.gatePolicy ? input.gatePolicy.blockOnCisaKev !== false : true,
      requireAttestation: Boolean(input.gatePolicy && input.gatePolicy.requireAttestation)
    },
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString()
  };

  state.products.push(product);
  appendAudit(state, 'product.created', actor, 'product', product.id, {
    slug: product.slug,
    distributionModel: product.distributionModel
  });
  return product;
}

function ingestSbom(state, rawInput, actor) {
  const input = sanitizeObject(rawInput || {});
  const product = state.products.find((p) => p.id === input.productId || p.slug === input.productId);
  if (!product) {
    throw Object.assign(new Error(`Product not found: ${input.productId}`), { statusCode: 404, code: 'PRODUCT_NOT_FOUND' });
  }
  if (!input.document) {
    throw Object.assign(new Error('SBOM document payload is required'), { statusCode: 400, code: 'VALIDATION_ERROR' });
  }
  let parsed;
  try {
    parsed = parseSbomDocument(input.document);
  } catch (err) {
    throw Object.assign(new Error(err.message), { statusCode: 400, code: 'INVALID_SBOM' });
  }
  if (parsed.components.length === 0) {
    throw Object.assign(new Error('SBOM document contains zero components'), { statusCode: 400, code: 'EMPTY_SBOM' });
  }

  const releaseVersion = String(input.releaseVersion || parsed.rootVersion || '1.0.0').trim();
  const id = input.id && !state.sboms.some((s) => s.id === input.id)
    ? String(input.id).trim()
    : `SBOM-${String(state.sboms.length + 1).padStart(4, '0')}`;

  const sbom = {
    id,
    productId: product.id,
    releaseVersion,
    gitCommitSha: String(input.gitCommitSha || '').trim(),
    buildPipelineRef: String(input.buildPipelineRef || '').trim(),
    sourceFormat: parsed.format,
    specVersion: parsed.specVersion,
    serialNumber: parsed.serialNumber,
    author: parsed.author || String(input.author || actor),
    timestamp: parsed.timestamp || new Date().toISOString(),
    canonicalDigest: parsed.canonicalDigest,
    ntia: parsed.ntia,
    components: parsed.components,
    dependencies: parsed.dependencies,
    uploadedBy: String(actor || 'system'),
    internalNotes: String(input.internalNotes || '').trim(),
    attestation: null,
    rawVaultEvidenceId: null,
    createdAt: input.createdAt || new Date().toISOString()
  };

  // Optional: encrypt raw uploaded SBOM manifest in AES-256-GCM AAD vault
  if (input.archiveRawManifest !== false) {
    const rawStr = typeof input.document === 'string' ? input.document : JSON.stringify(input.document);
    const ev = storeEvidenceBlob(state, {
      entityType: 'sbom',
      entityId: sbom.id,
      title: `Raw ${parsed.format.toUpperCase()} Manifest (${product.slug}@${releaseVersion})`,
      category: 'raw_sbom_manifest',
      content: rawStr,
      internalOnly: false
    }, actor);
    sbom.rawVaultEvidenceId = ev.id;
  }

  // Auto-ingest any vulnerabilities embedded inside CycloneDX
  let embeddedIngested = 0;
  for (const evuln of (parsed.embeddedVulns || [])) {
    const exists = state.vulnerabilities.some((v) => v.cveId === evuln.cveId && v.productId === product.id);
    if (!exists) {
      ingestVulnerability(state, {
        productId: product.id,
        cveId: evuln.cveId,
        severity: evuln.severity,
        cvssScore: evuln.cvssScore,
        summary: evuln.description || `Embedded advisory for ${evuln.cveId}`,
        affectedPurls: evuln.affectedPurls,
        source: 'cyclonedx_embedded'
      }, actor);
      embeddedIngested += 1;
    }
  }

  state.sboms.push(sbom);
  const licenseEval = evaluateSbomLicenses(sbom, product, state.licensePolicy, state.licenseWaivers);
  const gate = evaluateReleaseGate(sbom, product, state);

  appendAudit(state, 'sbom.ingested', actor, 'sbom', sbom.id, {
    productId: product.id,
    releaseVersion: sbom.releaseVersion,
    format: sbom.sourceFormat,
    componentCount: sbom.components.length,
    ntiaScore: sbom.ntia.score,
    canonicalDigest: sbom.canonicalDigest.slice(0, 16),
    gateStatus: gate.status
  });

  return { sbom, licenseEval, gate, embeddedVulnsIngested: embeddedIngested };
}

function attestSbom(state, sbomId, rawInput, actor, actorRole) {
  const input = sanitizeObject(rawInput || {});
  const sbom = state.sboms.find((s) => s.id === sbomId);
  if (!sbom) {
    throw Object.assign(new Error(`SBOM not found: ${sbomId}`), { statusCode: 404, code: 'SBOM_NOT_FOUND' });
  }
  const product = state.products.find((p) => p.id === sbom.productId);
  const reviewer = String(input.reviewer || actor || '').trim();
  if (!reviewer) {
    throw Object.assign(new Error('Reviewer identity is required'), { statusCode: 400, code: 'VALIDATION_ERROR' });
  }

  // Segregation of Duties (SOC2 CC8.1 / EO 14028): Uploader cannot self-attest their own SBOM
  if (reviewer.toLowerCase() === String(sbom.uploadedBy || '').toLowerCase()) {
    throw Object.assign(
      new Error('Segregation of Duties violation: SBOM uploader cannot self-attest the same release.'),
      { statusCode: 409, code: 'SELF_ATTESTATION_FORBIDDEN' }
    );
  }

  // Evaluate release gate (temporarily ignoring requireAttestation since we are attesting now)
  const productForCheck = {
    ...product,
    gatePolicy: { ...(product.gatePolicy || {}), requireAttestation: false }
  };
  const gate = evaluateReleaseGate(sbom, productForCheck, state);
  const riskOverride = Boolean(input.adminRiskAcceptedOverride);

  if (!gate.allowed) {
    if (!riskOverride || actorRole !== 'admin') {
      throw Object.assign(
        new Error(`Release gate blocked attestation (${gate.blockers.map((b) => b.code).join(', ')}). Resolve blockers or supply admin risk-accepted override.`),
        { statusCode: 409, code: 'RELEASE_GATE_BLOCKED', blockers: gate.blockers }
      );
    }
    if (!input.overrideReason || String(input.overrideReason).trim().length < 10) {
      throw Object.assign(
        new Error('Admin override requires an overrideReason of at least 10 characters.'),
        { statusCode: 400, code: 'OVERRIDE_REASON_REQUIRED' }
      );
    }
  }

  const keypair = getActiveSigningKey(state);
  const attestedAt = new Date().toISOString();
  const payload = {
    iss: state.org.name,
    orgSlug: state.org.slug,
    sbomId: sbom.id,
    productId: product.id,
    productName: product.name,
    releaseVersion: sbom.releaseVersion,
    gitCommitSha: sbom.gitCommitSha || null,
    canonicalDigest: sbom.canonicalDigest,
    componentCount: sbom.components.length,
    ntiaScore: sbom.ntia.score,
    ntiaCompliant: sbom.ntia.ntiaCompliant,
    licenseDeniedCount: gate.licenseSummary.denied,
    unresolvedKevCount: gate.vulnSummary.unresolvedKev,
    unresolvedCriticalCount: gate.vulnSummary.unresolvedCritical,
    riskAcceptedOverride: !gate.allowed && riskOverride,
    overrideReason: !gate.allowed && riskOverride ? String(input.overrideReason).trim() : null,
    uploadedBy: sbom.uploadedBy,
    attestedBy: reviewer,
    attestedAt
  };
  const signed = signEd25519Certificate(payload, keypair, 'SBAT1');

  sbom.attestation = {
    typ: 'SBAT1',
    kid: signed.kid,
    fingerprint: signed.fingerprint,
    certificate: signed.certificate,
    attestedBy: reviewer,
    attestedAt,
    riskAcceptedOverride: payload.riskAcceptedOverride,
    overrideReason: payload.overrideReason
  };

  appendAudit(state, 'sbom.attested', reviewer, 'sbom', sbom.id, {
    productId: product.id,
    releaseVersion: sbom.releaseVersion,
    fingerprint: signed.fingerprint,
    kid: signed.kid,
    riskAcceptedOverride: payload.riskAcceptedOverride
  });

  return sbom.attestation;
}

function updateLicensePolicy(state, rawInput, actor) {
  const input = sanitizeObject(rawInput || {});
  const current = state.licensePolicy || JSON.parse(JSON.stringify(DEFAULT_LICENSE_POLICY));

  if (input.blockUnknownLicenses !== undefined) {
    current.blockUnknownLicenses = Boolean(input.blockUnknownLicenses);
  }
  if (input.requireAttributionNotice !== undefined) {
    current.requireAttributionNotice = Boolean(input.requireAttributionNotice);
  }
  if (Array.isArray(input.explicitDenyLicenses)) {
    current.explicitDenyLicenses = input.explicitDenyLicenses.map((x) => String(x).trim()).filter(Boolean);
  }
  if (Array.isArray(input.explicitAllowLicenses)) {
    current.explicitAllowLicenses = input.explicitAllowLicenses.map((x) => String(x).trim()).filter(Boolean);
  }
  if (input.rulesByDistribution && typeof input.rulesByDistribution === 'object') {
    for (const [dist, rules] of Object.entries(input.rulesByDistribution)) {
      if (!VALID_DISTRIBUTIONS.has(dist) || !rules || typeof rules !== 'object') continue;
      current.rulesByDistribution[dist] = { ...(current.rulesByDistribution[dist] || {}) };
      for (const [cat, act] of Object.entries(rules)) {
        if (['ALLOW', 'ALLOW_WITH_NOTICE', 'WARN', 'DENY'].includes(act)) {
          current.rulesByDistribution[dist][cat] = act;
        }
      }
    }
  }
  current.updatedAt = new Date().toISOString();
  state.licensePolicy = current;

  appendAudit(state, 'license_policy.updated', actor, 'license_policy', 'org', {
    blockUnknownLicenses: current.blockUnknownLicenses,
    explicitDenyCount: current.explicitDenyLicenses.length
  });
  return current;
}

function requestLicenseWaiver(state, rawInput, actor) {
  const input = sanitizeObject(rawInput || {});
  const productId = String(input.productId || '').trim();
  const product = productId === '*' ? { id: '*', name: 'All Products' } : state.products.find((p) => p.id === productId);
  if (!product) {
    throw Object.assign(new Error(`Product not found: ${productId}`), { statusCode: 404, code: 'PRODUCT_NOT_FOUND' });
  }
  const componentName = String(input.componentName || '').trim();
  const purl = String(input.purl || '').trim();
  const licenseId = String(input.licenseId || '').trim();
  const justification = String(input.justification || '').trim();
  if ((!componentName && !purl) || !licenseId || justification.length < 8) {
    throw Object.assign(
      new Error('componentName (or purl), licenseId, and business justification (>=8 chars) are required'),
      { statusCode: 400, code: 'VALIDATION_ERROR' }
    );
  }

  const expiresInDays = Math.min(365, Math.max(1, Number(input.expiresInDays) || 180));
  const expiresAt = input.expiresAt && !Number.isNaN(Date.parse(input.expiresAt))
    ? new Date(input.expiresAt).toISOString()
    : new Date(Date.now() + expiresInDays * 86400 * 1000).toISOString();

  const waiver = {
    id: `WAIV-${String(state.licenseWaivers.length + 1).padStart(3, '0')}`,
    productId: product.id,
    componentName,
    purl,
    licenseId,
    justification,
    conditions: String(input.conditions || 'Dynamic linking / isolated microservice boundary only').trim(),
    internalLegalMemo: String(input.internalLegalMemo || '').trim(),
    requestedBy: String(input.requestedBy || actor || 'developer'),
    status: 'PENDING_LEGAL',
    approvedBy: null,
    approvedAt: null,
    expiresAt,
    certificate: null,
    certificateFingerprint: null,
    createdAt: new Date().toISOString()
  };

  state.licenseWaivers.push(waiver);
  appendAudit(state, 'license_waiver.requested', waiver.requestedBy, 'license_waiver', waiver.id, {
    productId: waiver.productId,
    componentName: waiver.componentName,
    licenseId: waiver.licenseId
  });
  return waiver;
}

function decideLicenseWaiver(state, waiverId, rawInput, actor, actorRole) {
  const input = sanitizeObject(rawInput || {});
  const waiver = state.licenseWaivers.find((w) => w.id === waiverId);
  if (!waiver) {
    throw Object.assign(new Error(`License waiver not found: ${waiverId}`), { statusCode: 404, code: 'WAIVER_NOT_FOUND' });
  }
  if (actorRole !== 'legal' && actorRole !== 'admin') {
    throw Object.assign(new Error('Only Legal Counsel or Admin can approve/reject license waivers'), { statusCode: 403, code: 'FORBIDDEN' });
  }
  const decision = String(input.decision || 'APPROVE').toUpperCase();
  if (!['APPROVE', 'REJECT', 'REVOKE'].includes(decision)) {
    throw Object.assign(new Error('Invalid waiver decision (APPROVE | REJECT | REVOKE)'), { statusCode: 400, code: 'VALIDATION_ERROR' });
  }
  const approver = String(input.approver || actor || '').trim();
  if (decision === 'APPROVE' && approver.toLowerCase() === String(waiver.requestedBy || '').toLowerCase()) {
    throw Object.assign(
      new Error('Segregation of Duties violation: Requester cannot self-approve their own legal license waiver.'),
      { statusCode: 409, code: 'SELF_APPROVAL_FORBIDDEN' }
    );
  }

  const decidedAt = new Date().toISOString();
  if (decision === 'REJECT' || decision === 'REVOKE') {
    waiver.status = decision === 'REJECT' ? 'REJECTED' : 'REVOKED';
    waiver.approvedBy = approver;
    waiver.approvedAt = decidedAt;
    waiver.decisionNotes = String(input.notes || '').trim();
    appendAudit(state, `license_waiver.${waiver.status.toLowerCase()}`, approver, 'license_waiver', waiver.id, {
      notes: waiver.decisionNotes
    });
    return waiver;
  }

  if (input.expiresAt && !Number.isNaN(Date.parse(input.expiresAt))) {
    waiver.expiresAt = new Date(input.expiresAt).toISOString();
  }
  if (input.conditions) waiver.conditions = String(input.conditions).trim();
  if (input.internalLegalMemo) waiver.internalLegalMemo = String(input.internalLegalMemo).trim();

  const keypair = getActiveSigningKey(state);
  const certPayload = {
    iss: state.org.name,
    orgSlug: state.org.slug,
    waiverId: waiver.id,
    productId: waiver.productId,
    componentName: waiver.componentName,
    purl: waiver.purl || null,
    licenseId: waiver.licenseId,
    conditions: waiver.conditions,
    requestedBy: waiver.requestedBy,
    approvedBy: approver,
    approvedAt: decidedAt,
    expiresAt: waiver.expiresAt
  };
  const signed = signEd25519Certificate(certPayload, keypair, 'SBLW1');
  waiver.status = 'APPROVED';
  waiver.approvedBy = approver;
  waiver.approvedAt = decidedAt;
  waiver.certificate = signed.certificate;
  waiver.certificateKid = signed.kid;
  waiver.certificateFingerprint = signed.fingerprint;

  appendAudit(state, 'license_waiver.approved', approver, 'license_waiver', waiver.id, {
    licenseId: waiver.licenseId,
    expiresAt: waiver.expiresAt,
    fingerprint: signed.fingerprint
  });
  return waiver;
}

function ingestVulnerability(state, rawInput, actor) {
  const input = sanitizeObject(rawInput || {});
  const cveId = String(input.cveId || '').trim().toUpperCase();
  if (!cveId) {
    throw Object.assign(new Error('cveId is required'), { statusCode: 400, code: 'VALIDATION_ERROR' });
  }
  const product = state.products.find((p) => p.id === input.productId || p.slug === input.productId);
  if (!product) {
    throw Object.assign(new Error(`Product not found: ${input.productId}`), { statusCode: 404, code: 'PRODUCT_NOT_FOUND' });
  }
  const severity = ['critical', 'high', 'medium', 'low'].includes(String(input.severity || '').toLowerCase())
    ? String(input.severity).toLowerCase()
    : 'high';

  const affectedPurls = Array.isArray(input.affectedPurls)
    ? input.affectedPurls.map(String).filter(Boolean)
    : (input.affectedPurl ? [String(input.affectedPurl)] : []);

  const vuln = {
    id: input.id && !state.vulnerabilities.some((v) => v.id === input.id)
      ? String(input.id)
      : `VULN-${String(state.vulnerabilities.length + 1).padStart(3, '0')}`,
    productId: product.id,
    cveId,
    ghsaId: String(input.ghsaId || '').trim(),
    severity,
    cvssScore: Number(input.cvssScore) || (severity === 'critical' ? 9.8 : severity === 'high' ? 7.5 : 5.3),
    epssScore: Number(input.epssScore) || 0,
    cisaKev: Boolean(input.cisaKev),
    affectedPurls,
    fixedVersion: input.fixedVersion ? String(input.fixedVersion).trim() : null,
    summary: String(input.summary || '').trim(),
    source: String(input.source || 'osv_feed').trim(),
    status: VALID_VEX_STATUSES.has(input.status) ? input.status : 'affected',
    enisaNotifiedAt: input.enisaNotifiedAt || null,
    enisaReferenceId: input.enisaReferenceId || null,
    detectedAt: input.detectedAt || new Date().toISOString(),
    createdAt: new Date().toISOString()
  };

  state.vulnerabilities.push(vuln);
  appendAudit(state, 'vulnerability.ingested', actor, 'vulnerability', vuln.id, {
    cveId: vuln.cveId,
    productId: vuln.productId,
    severity: vuln.severity,
    cisaKev: vuln.cisaKev
  });
  return vuln;
}

function recordEnisaEarlyWarning(state, vulnId, rawInput, actor) {
  const input = sanitizeObject(rawInput || {});
  const vuln = state.vulnerabilities.find((v) => v.id === vulnId || v.cveId === vulnId);
  if (!vuln) {
    throw Object.assign(new Error(`Vulnerability not found: ${vulnId}`), { statusCode: 404, code: 'VULN_NOT_FOUND' });
  }
  const ref = String(input.enisaReferenceId || '').trim();
  if (!ref) {
    throw Object.assign(new Error('enisaReferenceId is required'), { statusCode: 400, code: 'VALIDATION_ERROR' });
  }
  vuln.enisaReferenceId = ref;
  vuln.enisaNotifiedAt = input.notifiedAt || new Date().toISOString();
  appendAudit(state, 'eu_cra.enisa_notified', actor, 'vulnerability', vuln.id, {
    cveId: vuln.cveId,
    enisaReferenceId: ref
  });
  return vuln;
}

function createVexStatement(state, rawInput, actor) {
  const input = sanitizeObject(rawInput || {});
  const product = state.products.find((p) => p.id === input.productId || p.slug === input.productId);
  if (!product) {
    throw Object.assign(new Error(`Product not found: ${input.productId}`), { statusCode: 404, code: 'PRODUCT_NOT_FOUND' });
  }
  const cveId = String(input.cveId || '').trim().toUpperCase();
  const status = String(input.status || '').trim();
  if (!cveId || !VALID_VEX_STATUSES.has(status)) {
    throw Object.assign(
      new Error('cveId and valid OpenVEX status (under_investigation | affected | not_affected | fixed) are required'),
      { statusCode: 400, code: 'VALIDATION_ERROR' }
    );
  }
  let justification = null;
  if (status === 'not_affected') {
    if (!VALID_VEX_JUSTIFICATIONS.has(input.justification)) {
      throw Object.assign(
        new Error(`OpenVEX not_affected requires a valid justification enum: ${Array.from(VALID_VEX_JUSTIFICATIONS).join(', ')}`),
        { statusCode: 400, code: 'VEX_JUSTIFICATION_REQUIRED' }
      );
    }
    justification = input.justification;
  }

  const latestSbom = getLatestSbomForProduct(state, product.id);
  const vex = {
    id: `VEX-${String(state.vexStatements.length + 1).padStart(3, '0')}`,
    productId: product.id,
    productSlug: product.slug,
    releaseVersion: String(input.releaseVersion || (latestSbom && latestSbom.releaseVersion) || '1.0.0'),
    productPurl: `pkg:generic/${product.slug}@${input.releaseVersion || (latestSbom && latestSbom.releaseVersion) || '1.0.0'}`,
    cveId,
    affectedPurl: String(input.affectedPurl || '').trim(),
    status,
    justification,
    impactStatement: String(input.impactStatement || '').trim(),
    actionStatement: String(input.actionStatement || '').trim(),
    internalTriageNotes: String(input.internalTriageNotes || '').trim(),
    authoredBy: String(input.authoredBy || actor || 'developer'),
    sealed: false,
    sealedBy: null,
    sealedAt: null,
    certificate: null,
    certificateKid: null,
    certificateFingerprint: null,
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString()
  };

  state.vexStatements.push(vex);
  appendAudit(state, 'vex.created', vex.authoredBy, 'vex', vex.id, {
    productId: product.id,
    cveId: vex.cveId,
    status: vex.status,
    justification: vex.justification
  });
  return vex;
}

function sealVexStatement(state, vexId, rawInput, actor, actorRole) {
  const input = sanitizeObject(rawInput || {});
  const vex = state.vexStatements.find((v) => v.id === vexId);
  if (!vex) {
    throw Object.assign(new Error(`VEX statement not found: ${vexId}`), { statusCode: 404, code: 'VEX_NOT_FOUND' });
  }
  if (actorRole !== 'appsec' && actorRole !== 'admin') {
    throw Object.assign(new Error('Only AppSec or Admin can cryptographically seal VEX statements'), { statusCode: 403, code: 'FORBIDDEN' });
  }
  const reviewer = String(input.reviewer || actor || '').trim();
  if (reviewer.toLowerCase() === String(vex.authoredBy || '').toLowerCase()) {
    throw Object.assign(
      new Error('Segregation of Duties violation: VEX author cannot self-seal their own exploitability justification.'),
      { statusCode: 409, code: 'SELF_APPROVAL_FORBIDDEN' }
    );
  }

  const keypair = getActiveSigningKey(state);
  const sealedAt = new Date().toISOString();
  const payload = {
    iss: state.org.name,
    orgSlug: state.org.slug,
    vexId: vex.id,
    productId: vex.productId,
    productPurl: vex.productPurl,
    cveId: vex.cveId,
    affectedPurl: vex.affectedPurl || null,
    status: vex.status,
    justification: vex.justification,
    impactStatement: vex.impactStatement,
    authoredBy: vex.authoredBy,
    sealedBy: reviewer,
    sealedAt
  };
  const signed = signEd25519Certificate(payload, keypair, 'SBVX1');
  vex.sealed = true;
  vex.sealedBy = reviewer;
  vex.sealedAt = sealedAt;
  vex.updatedAt = sealedAt;
  vex.certificate = signed.certificate;
  vex.certificateKid = signed.kid;
  vex.certificateFingerprint = signed.fingerprint;

  // Sync matching vulnerability status when sealed as fixed or not_affected
  for (const vuln of state.vulnerabilities) {
    if (vuln.cveId === vex.cveId && vuln.productId === vex.productId) {
      vuln.status = vex.status;
    }
  }

  appendAudit(state, 'vex.sealed', reviewer, 'vex', vex.id, {
    cveId: vex.cveId,
    status: vex.status,
    fingerprint: signed.fingerprint,
    kid: signed.kid
  });
  return vex;
}

function storeEvidenceBlob(state, rawInput, actor) {
  const input = sanitizeObject(rawInput || {});
  const entityType = String(input.entityType || 'org').trim();
  const entityId = String(input.entityId || 'global').trim();
  const title = String(input.title || '').trim();
  const content = String(input.content ?? '');
  if (!title || !content) {
    throw Object.assign(new Error('Evidence title and content are required'), { statusCode: 400, code: 'VALIDATION_ERROR' });
  }
  const id = `EV-${String(state.evidenceVault.length + 1).padStart(4, '0')}`;
  const aadContext = `${state.org.slug}:${entityType}:${entityId}:${id}`;
  const activeKey = getActiveVaultKey(state);
  const envelope = encryptVaultBlob(content, activeKey, aadContext);

  const record = {
    id,
    entityType,
    entityId,
    title,
    category: String(input.category || 'slsa_provenance').trim(),
    contentType: String(input.contentType || 'application/json').trim(),
    sizeBytes: Buffer.byteLength(content, 'utf8'),
    contentSha256: sha256Hex(content),
    internalOnly: Boolean(input.internalOnly),
    aadContext,
    envelope,
    uploadedBy: String(actor || 'system'),
    createdAt: new Date().toISOString()
  };

  state.evidenceVault.push(record);
  appendAudit(state, 'evidence.encrypted_stored', actor, 'evidence', record.id, {
    entityType,
    entityId,
    kid: activeKey.kid,
    sizeBytes: record.sizeBytes
  });
  return record;
}

function decryptEvidenceBlob(state, evidenceId, actor) {
  const record = state.evidenceVault.find((e) => e.id === evidenceId);
  if (!record) {
    throw Object.assign(new Error(`Evidence not found: ${evidenceId}`), { statusCode: 404, code: 'EVIDENCE_NOT_FOUND' });
  }
  const plaintext = decryptVaultBlob(record.envelope, state.crypto.vaultKeys, record.aadContext);
  appendAudit(state, 'evidence.decrypted', actor, 'evidence', record.id, {
    kid: record.envelope.kid
  });
  return {
    id: record.id,
    title: record.title,
    category: record.category,
    entityType: record.entityType,
    entityId: record.entityId,
    contentSha256: record.contentSha256,
    kid: record.envelope.kid,
    plaintext
  };
}

function rotateVaultKey(state, actor) {
  const oldKid = state.crypto.activeVaultKid;
  const newKey = generateVaultKey();
  state.crypto.vaultKeys.push(newKey);
  state.crypto.activeVaultKid = newKey.kid;

  let rewrapped = 0;
  for (const rec of state.evidenceVault) {
    const plaintext = decryptVaultBlob(rec.envelope, state.crypto.vaultKeys, rec.aadContext);
    rec.envelope = encryptVaultBlob(plaintext, newKey, rec.aadContext);
    rewrapped += 1;
  }

  // Keep previous keys retained in history or keep only current + previous; since all items rewrapped, retain both for auditability
  appendAudit(state, 'crypto.vault_key_rotated', actor, 'crypto', newKey.kid, {
    previousKid: oldKid,
    rewrappedCount: rewrapped
  });
  return {
    previousKid: oldKid,
    activeVaultKid: newKey.kid,
    rewrappedCount: rewrapped,
    totalVaultKeys: state.crypto.vaultKeys.length
  };
}

function rotateSigningKey(state, actor) {
  const previousKid = state.crypto.activeSigningKid;
  const newKey = generateEd25519Keypair();
  state.crypto.signingKeys.push(newKey);
  state.crypto.activeSigningKid = newKey.kid;
  appendAudit(state, 'crypto.signing_key_rotated', actor, 'crypto', newKey.kid, {
    previousKid,
    activeJwksCount: state.crypto.signingKeys.length
  });
  return {
    previousKid,
    activeSigningKid: newKey.kid,
    jwksCount: state.crypto.signingKeys.length
  };
}

function createBuyerPortalGrant(state, rawInput, actor) {
  const input = sanitizeObject(rawInput || {});
  const buyerOrg = String(input.buyerOrg || '').trim();
  const buyerEmail = String(input.buyerEmail || '').trim();
  const pin = String(input.pin || '').trim();
  const productIds = Array.isArray(input.productIds) ? input.productIds.map(String).filter(Boolean) : [];
  if (!buyerOrg || !buyerEmail || pin.length < 4 || productIds.length === 0) {
    throw Object.assign(
      new Error('buyerOrg, buyerEmail, pin (>=4 chars), and at least one productId are required'),
      { statusCode: 400, code: 'VALIDATION_ERROR' }
    );
  }
  for (const pid of productIds) {
    if (!state.products.some((p) => p.id === pid)) {
      throw Object.assign(new Error(`Unknown productId in portal grant: ${pid}`), { statusCode: 400, code: 'PRODUCT_NOT_FOUND' });
    }
  }

  const ttlDays = Math.min(365, Math.max(1, Number(input.ttlDays) || 30));
  const grantId = randomId('bpg');
  const { token, payload } = signToken({
    grantId,
    buyerOrg,
    buyerEmail,
    productIds
  }, state.crypto.portalHmacSecret, ttlDays * 86400, 'SBBP1');

  const grant = {
    id: grantId,
    jti: payload.jti,
    buyerOrg,
    buyerEmail,
    productIds,
    pinHash: hashPin(pin),
    revoked: false,
    revokedAt: null,
    expiresAt: new Date(payload.exp * 1000).toISOString(),
    createdBy: String(actor || 'admin'),
    createdAt: new Date().toISOString()
  };

  state.portalGrants.push(grant);
  appendAudit(state, 'portal_grant.created', actor, 'portal_grant', grant.id, {
    buyerOrg,
    productIds,
    jti: grant.jti
  });

  return {
    grant: {
      id: grant.id,
      jti: grant.jti,
      buyerOrg: grant.buyerOrg,
      buyerEmail: grant.buyerEmail,
      productIds: grant.productIds,
      expiresAt: grant.expiresAt,
      revoked: grant.revoked,
      createdAt: grant.createdAt
    },
    token,
    portalUrl: `/portal?token=${encodeURIComponent(token)}`
  };
}

function revokeBuyerPortalGrant(state, grantId, actor) {
  const grant = state.portalGrants.find((g) => g.id === grantId);
  if (!grant) {
    throw Object.assign(new Error(`Portal grant not found: ${grantId}`), { statusCode: 404, code: 'GRANT_NOT_FOUND' });
  }
  grant.revoked = true;
  grant.revokedAt = new Date().toISOString();
  if (!state.revokedJtis.includes(grant.jti)) {
    state.revokedJtis.push(grant.jti);
  }
  appendAudit(state, 'portal_grant.revoked', actor, 'portal_grant', grant.id, {
    buyerOrg: grant.buyerOrg,
    jti: grant.jti
  });
  return grant;
}

function buildBuyerPortalView(state, grant) {
  // ZERO-LEAKAGE: strictly return only granted products, stripped of internalNotes, internalLegalMemo, internalTriageNotes, and non-sealed VEX drafts
  const scopedProducts = state.products
    .filter((p) => grant.productIds.includes(p.id))
    .map((p) => {
      const sboms = state.sboms
        .filter((s) => s.productId === p.id)
        .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
      const latest = sboms[0] || null;
      const licEval = latest ? evaluateSbomLicenses(latest, p, state.licensePolicy, state.licenseWaivers) : null;
      const vulnEval = latest ? evaluateVulnerabilityForSbom(latest, state.vulnerabilities, state.vexStatements) : null;
      const sealedVex = state.vexStatements
        .filter((v) => v.productId === p.id && v.sealed)
        .map((v) => ({
          id: v.id,
          cveId: v.cveId,
          affectedPurl: v.affectedPurl,
          status: v.status,
          justification: v.justification,
          impactStatement: v.impactStatement,
          sealedAt: v.sealedAt,
          certificate: v.certificate,
          certificateFingerprint: v.certificateFingerprint
        }));

      return {
        id: p.id,
        slug: p.slug,
        name: p.name,
        description: p.description,
        distributionModel: p.distributionModel,
        euCraInScope: p.euCraInScope,
        latestSbom: latest ? {
          id: latest.id,
          releaseVersion: latest.releaseVersion,
          sourceFormat: latest.sourceFormat,
          specVersion: latest.specVersion,
          canonicalDigest: latest.canonicalDigest,
          ntiaScore: latest.ntia.score,
          ntiaCompliant: latest.ntia.ntiaCompliant,
          componentCount: latest.components.length,
          components: latest.components.map((c) => ({
            name: c.name,
            version: c.version,
            purl: c.purl,
            ecosystem: c.ecosystem,
            supplier: c.supplier,
            licenseExpression: c.licenseExpression,
            direct: c.direct
          })),
          attestation: latest.attestation ? {
            typ: latest.attestation.typ,
            kid: latest.attestation.kid,
            fingerprint: latest.attestation.fingerprint,
            certificate: latest.attestation.certificate,
            attestedAt: latest.attestation.attestedAt
          } : null,
          createdAt: latest.createdAt
        } : null,
        licenseSummary: licEval ? {
          total: licEval.totalComponents,
          allowed: licEval.allowedCount,
          noticeRequired: licEval.noticeRequiredCount,
          compliant: licEval.compliant
        } : null,
        vulnSummary: vulnEval ? {
          totalMatched: vulnEval.totalMatched,
          unresolvedCritical: vulnEval.unresolvedCriticalCount,
          unresolvedKev: vulnEval.unresolvedKevCount,
          mitigatedByVex: vulnEval.mitigatedByVexCount
        } : null,
        sealedVexStatements: sealedVex
      };
    });

  return {
    organization: {
      name: state.org.name,
      slug: state.org.slug,
      securityEmail: state.org.securityEmail
    },
    buyer: {
      buyerOrg: grant.buyerOrg,
      buyerEmail: grant.buyerEmail,
      expiresAt: grant.expiresAt
    },
    products: scopedProducts
  };
}

function compareSbomReleases(state, fromSbomId, toSbomId) {
  const fromSbom = state.sboms.find((s) => s.id === fromSbomId);
  const toSbom = state.sboms.find((s) => s.id === toSbomId);
  if (!fromSbom || !toSbom) {
    throw Object.assign(new Error('One or both SBOM IDs not found'), { statusCode: 404, code: 'SBOM_NOT_FOUND' });
  }
  return diffSboms(fromSbom, toSbom);
}

module.exports = {
  getActiveSigningKey,
  getActiveVaultKey,
  getLatestSbomForProduct,
  createProduct,
  ingestSbom,
  attestSbom,
  updateLicensePolicy,
  requestLicenseWaiver,
  decideLicenseWaiver,
  ingestVulnerability,
  recordEnisaEarlyWarning,
  createVexStatement,
  sealVexStatement,
  storeEvidenceBlob,
  decryptEvidenceBlob,
  rotateVaultKey,
  rotateSigningKey,
  createBuyerPortalGrant,
  revokeBuyerPortalGrant,
  buildBuyerPortalView,
  compareSbomReleases,
  verifyPin
};
