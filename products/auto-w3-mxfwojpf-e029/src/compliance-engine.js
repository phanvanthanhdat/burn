import {
  appendAuditEntry,
  generateId,
  hashPin,
  signCertificate,
  verifyPin,
  verifyTotp,
} from './security.js';
import {
  compileCycloneDxCbom,
  evaluateMoscaHndl,
  validateFips140ModuleId,
  validateOid,
} from './pqc-engine.js';

/**
 * PQCForge 18-Control Enterprise Compliance Catalog, Non-Waivable Safety Invariants,
 * Dual-Control 2FA Waiver Engine, Audit Regression Gate, Vendor/HSM Readiness,
 * Executive Audit Pack & Zero-Leakage Auditor Portal Engine.
 */

export const PQC_CONTROL_CATALOG = Object.freeze([
  {
    id: 'PQC-01',
    domain: 'Discovery & CBOM',
    framework: 'OMB M-23-02 / EU PQC Roadmap',
    title: 'Automated CycloneDX 1.6 Cryptographic Bill of Materials (CBOM)',
    nonWaivable: false,
    weight: 7,
  },
  {
    id: 'PQC-02',
    domain: 'Discovery & CBOM',
    framework: 'NIST IR 8547 / Mosca HNDL',
    title: 'Harvest-Now-Decrypt-Later (X+Y>Z) Data Shelf-Life Classification',
    nonWaivable: false,
    weight: 7,
  },
  {
    id: 'PQC-03',
    domain: 'Key Exchange & Transport',
    framework: 'NIST FIPS 203 / CNSA 2.0',
    title: 'Hybrid or Exclusive ML-KEM (768/1024) Key Establishment on External Ingress',
    nonWaivable: false,
    weight: 8,
  },
  {
    id: 'PQC-04',
    domain: 'Key Exchange & Transport',
    framework: 'RFC 8446 / NIST SP 800-52r2',
    title: 'TLS 1.3 Minimum & Anti-Downgrade SCSV Enforcement',
    nonWaivable: true,
    weight: 7,
  },
  {
    id: 'PQC-05',
    domain: 'Key Exchange & Transport',
    framework: 'IETF TLS PQC / Operational Resilience',
    title: 'PQC ClientHello & Certificate Chain MTU Fragmentation Testing',
    nonWaivable: false,
    weight: 5,
  },
  {
    id: 'PQC-06',
    domain: 'Symmetric & Hash Hardening',
    framework: 'CNSA 2.0 / Grover Resistance',
    title: 'Zero Broken Primitives (No MD5, SHA-1, 3DES, RC4, RSA-1024, ECB)',
    nonWaivable: true,
    weight: 8,
  },
  {
    id: 'PQC-07',
    domain: 'Symmetric & Hash Hardening',
    framework: 'CNSA 2.0 / NIST SP 800-38D',
    title: 'AES-256-GCM & SHA-384/512 Minimum for Long-Lived Data at Rest',
    nonWaivable: false,
    weight: 6,
  },
  {
    id: 'PQC-08',
    domain: 'Digital Signatures & PKI',
    framework: 'NIST FIPS 204 / FIPS 205',
    title: 'ML-DSA (65/87) or SLH-DSA / LMS-HSS Code & Firmware Signing Gate',
    nonWaivable: false,
    weight: 7,
  },
  {
    id: 'PQC-09',
    domain: 'Digital Signatures & PKI',
    framework: 'CA/B Forum / X.509 Agility',
    title: 'Short-Lived Automated PKI Lifecycle & Dual-Algorithm Root Ceremony',
    nonWaivable: false,
    weight: 5,
  },
  {
    id: 'PQC-10',
    domain: 'Hardware Root of Trust',
    framework: 'NIST CMVP FIPS 140-3',
    title: 'FIPS 140-3 Validated HSM Module with Verified PQC Firmware',
    nonWaivable: false,
    weight: 6,
  },
  {
    id: 'PQC-11',
    domain: 'Hardware Root of Trust',
    framework: 'NIST SP 800-90B / SP 800-90A',
    title: 'Continuous DRBG & Hardware Entropy Health Attestation',
    nonWaivable: true,
    weight: 6,
  },
  {
    id: 'PQC-12',
    domain: 'Crypto-Agility Architecture',
    framework: 'NIST IR 8547 / CNSA 2.0',
    title: 'Zero Hardcoded OIDs — Policy-Driven Algorithm Registry Abstraction',
    nonWaivable: false,
    weight: 5,
  },
  {
    id: 'PQC-13',
    domain: 'Crypto-Agility Architecture',
    framework: 'EU DORA / NIS2 Resilience',
    title: '<24h Emergency Algorithm-Swap & Mass Certificate Re-Keying Drill',
    nonWaivable: false,
    weight: 5,
  },
  {
    id: 'PQC-14',
    domain: 'Supply Chain & Third Parties',
    framework: 'EU DORA / SOC2 CC9.2',
    title: 'HSM, KMS, CDN & SaaS Subprocessor PQC Roadmap Verification',
    nonWaivable: false,
    weight: 4,
  },
  {
    id: 'PQC-15',
    domain: 'Supply Chain & Third Parties',
    framework: 'US EO 14028 / EU CRA',
    title: 'Zero Unmitigated Critical CVEs / CISA KEVs in Crypto Libraries (OpenSSL/BoringSSL/liboqs)',
    nonWaivable: true,
    weight: 5,
  },
  {
    id: 'PQC-16',
    domain: 'Incident Response & Evidence',
    framework: 'EU NIS2 Art. 23 / DORA Art. 19',
    title: '1h Revocation / 24h Early Warning / 72h CSIRT Crypto Breach Playbook',
    nonWaivable: false,
    weight: 3,
  },
  {
    id: 'PQC-17',
    domain: 'Incident Response & Evidence',
    framework: 'SOC2 / ISO 27001 / Regulatory Vault',
    title: '10-Year (>=3,653-Day) Tamper-Evident Encrypted CBOM & Key-Ceremony Vault',
    nonWaivable: false,
    weight: 3,
  },
  {
    id: 'PQC-18',
    domain: 'Governance & Dual Control',
    framework: 'CNSA 2.0 / Separation of Duties',
    title: 'Dual-Control 2FA Approval for Cryptographic Waivers & Evidence Shredding',
    nonWaivable: true,
    weight: 3,
  },
]);

export function buildDefaultControlStates(overrides = {}) {
  return PQC_CONTROL_CATALOG.map((ctrl) => {
    const ov = overrides[ctrl.id] || {};
    return {
      id: ctrl.id,
      domain: ctrl.domain,
      framework: ctrl.framework,
      title: ctrl.title,
      nonWaivable: ctrl.nonWaivable,
      weight: ctrl.weight,
      status: ov.status || 'NOT_ASSESSED',
      evidenceRef: ov.evidenceRef || null,
      owner: ov.owner || 'pqc-program-office',
      notes: ov.notes || '',
      updatedAt: ov.updatedAt || new Date().toISOString(),
      waiverId: ov.waiverId || null,
    };
  });
}

export function computeComplianceSummary(profile) {
  const controls = profile.controls || [];
  let totalWeight = 0;
  let earnedWeight = 0;
  const counts = { PASS: 0, WARN: 0, FAIL: 0, WAIVED: 0, NOT_ASSESSED: 0 };
  const nonWaivableFailures = [];

  for (const c of controls) {
    totalWeight += c.weight;
    counts[c.status] = (counts[c.status] || 0) + 1;
    if (c.status === 'PASS') earnedWeight += c.weight;
    else if (c.status === 'WAIVED') earnedWeight += Math.round(c.weight * 0.7);
    else if (c.status === 'WARN') earnedWeight += Math.round(c.weight * 0.5);

    if (c.nonWaivable && c.status === 'FAIL') {
      nonWaivableFailures.push({ id: c.id, title: c.title });
    }
  }

  const scorePercent = totalWeight === 0 ? 0 : Math.round((earnedWeight / totalWeight) * 100);
  const baselineScore = Number(profile.baselineComplianceScore ?? 0);
  const regressed = baselineScore > 0 && scorePercent < baselineScore;

  return {
    totalControls: controls.length,
    counts,
    scorePercent,
    baselineScore,
    regressed,
    regressionDelta: baselineScore > 0 ? scorePercent - baselineScore : 0,
    nonWaivableFailures,
    auditReady: nonWaivableFailures.length === 0 && !regressed && counts.FAIL === 0 && scorePercent >= 80,
  };
}

export function updateProfileControl(storeData, profile, controlId, patch, actor = 'operator') {
  const ctrl = profile.controls.find((c) => c.id === controlId);
  if (!ctrl) {
    return { ok: false, statusCode: 404, error: `Control ${controlId} not found` };
  }
  const validStatuses = ['PASS', 'WARN', 'FAIL', 'NOT_ASSESSED'];
  if (patch.status && !validStatuses.includes(patch.status)) {
    return {
      ok: false,
      statusCode: 400,
      error: `Invalid control status. Use one of: ${validStatuses.join(', ')} (use waiver endpoint for WAIVED)`,
    };
  }

  const prevStatus = ctrl.status;
  if (patch.status) ctrl.status = patch.status;
  if (patch.evidenceRef !== undefined) ctrl.evidenceRef = patch.evidenceRef;
  if (patch.owner !== undefined) ctrl.owner = String(patch.owner);
  if (patch.notes !== undefined) ctrl.notes = String(patch.notes);
  ctrl.updatedAt = new Date().toISOString();

  const summary = computeComplianceSummary(profile);
  if (patch.lockBaseline && summary.nonWaivableFailures.length === 0) {
    profile.baselineComplianceScore = Math.max(profile.baselineComplianceScore || 0, summary.scorePercent);
  }

  appendAuditEntry(storeData.auditChain, actor, 'CONTROL_UPDATE', 'control', `${profile.id}:${controlId}`, {
    previousStatus: prevStatus,
    newStatus: ctrl.status,
    scorePercent: summary.scorePercent,
    regressed: summary.regressed,
  });

  return { ok: true, control: ctrl, compliance: computeComplianceSummary(profile) };
}

export function issueDualControlWaiver(storeData, profile, input, activeSigningKey, actor = 'operator') {
  const ctrl = profile.controls.find((c) => c.id === input.controlId);
  if (!ctrl) {
    return { ok: false, statusCode: 404, error: `Control ${input.controlId} not found` };
  }
  if (ctrl.nonWaivable) {
    return {
      ok: false,
      statusCode: 422,
      error: `Control ${ctrl.id} (${ctrl.title}) is a NON-WAIVABLE cryptographic safety invariant`,
    };
  }

  const requester = String(input.requestedBy || actor).trim();
  const approver = String(input.approvedBy || '').trim();
  if (!approver || approver.toLowerCase() === requester.toLowerCase()) {
    return {
      ok: false,
      statusCode: 400,
      error: 'Dual-control separation of duties violation: approvedBy must be a distinct principal from requestedBy',
    };
  }

  if (!verifyTotp(input.totpCode, storeData.security.totpSecret)) {
    return {
      ok: false,
      statusCode: 403,
      error: 'Valid 6-digit Dual-Control 2FA TOTP code required to issue PQC risk waiver',
    };
  }

  const ttlDays = Math.min(90, Math.max(1, Number(input.ttlDays || 30)));
  const expiresAt = new Date(Date.now() + ttlDays * 86_400_000).toISOString();
  const waiverId = generateId('pqwv');
  const compensatingControls = String(input.compensatingControls || '').trim();
  if (compensatingControls.length < 10) {
    return {
      ok: false,
      statusCode: 400,
      error: 'Compensating controls description (>= 10 chars) is required for a PQC waiver',
    };
  }

  const cert = signCertificate(
    'PQWV1',
    {
      waiverId,
      profileId: profile.id,
      controlId: ctrl.id,
      requestedBy: requester,
      approvedBy: approver,
      compensatingControls,
      expiresAt,
    },
    activeSigningKey
  );

  const waiver = {
    id: waiverId,
    profileId: profile.id,
    controlId: ctrl.id,
    requestedBy: requester,
    approvedBy: approver,
    compensatingControls,
    reason: String(input.reason || 'Temporary legacy vendor dependency during PQC transition'),
    issuedAt: cert.issuedAt,
    expiresAt,
    certificate: cert.token,
    jti: cert.jti,
  };

  profile.waivers.push(waiver);
  ctrl.status = 'WAIVED';
  ctrl.waiverId = waiverId;
  ctrl.updatedAt = cert.issuedAt;

  appendAuditEntry(storeData.auditChain, actor, 'WAIVER_ISSUED', 'waiver', waiverId, {
    profileId: profile.id,
    controlId: ctrl.id,
    requestedBy: requester,
    approvedBy: approver,
    expiresAt,
  });

  return { ok: true, waiver, compliance: computeComplianceSummary(profile) };
}

export function assessVendorReadiness(storeData, profile, input, activeSigningKey, actor = 'operator') {
  const vendorName = String(input.vendorName || '').trim();
  if (!vendorName) {
    return { ok: false, statusCode: 400, error: 'vendorName is required' };
  }

  const fipsCheck = input.fips140ModuleId ? validateFips140ModuleId(input.fips140ModuleId) : { valid: false };
  const supportedOids = Array.isArray(input.supportedOids) ? input.supportedOids : [];
  const validPqcOids = [];
  for (const oid of supportedOids) {
    const res = validateOid(oid);
    if (res.valid && res.knownAlgorithm?.quantumSafe) {
      validPqcOids.push({ oid: res.normalized, name: res.knownAlgorithm.name, cnsa20Approved: res.knownAlgorithm.cnsa20Approved });
    }
  }

  let readinessScore = 0;
  if (input.hasPublishedCbom) readinessScore += 20;
  if (input.supportsHybridMlKem) readinessScore += 25;
  if (input.supportsMlDsa) readinessScore += 25;
  if (fipsCheck.valid) readinessScore += 20;
  if (input.contractualPqcSlaDate) readinessScore += 10;

  const tier = readinessScore >= 85
    ? 'PQC_READY'
    : readinessScore >= 55
      ? 'TRANSITIONING'
      : 'HIGH_QUANTUM_SUPPLY_RISK';

  const vendorId = generateId('pqvn');
  const cert = signCertificate(
    'PQVN1',
    {
      vendorId,
      profileId: profile.id,
      vendorName,
      category: input.category || 'hsm-kms',
      readinessScore,
      tier,
      fipsModule: fipsCheck.valid ? fipsCheck.normalized : null,
      pqcOidCount: validPqcOids.length,
    },
    activeSigningKey
  );

  const record = {
    id: vendorId,
    profileId: profile.id,
    vendorName,
    category: String(input.category || 'hsm-kms'),
    hasPublishedCbom: Boolean(input.hasPublishedCbom),
    supportsHybridMlKem: Boolean(input.supportsHybridMlKem),
    supportsMlDsa: Boolean(input.supportsMlDsa),
    fips140ModuleId: fipsCheck.valid ? fipsCheck.normalized : null,
    contractualPqcSlaDate: input.contractualPqcSlaDate || null,
    supportedPqcOids: validPqcOids,
    readinessScore,
    tier,
    assessedAt: cert.issuedAt,
    certificate: cert.token,
  };

  profile.vendors.push(record);
  appendAuditEntry(storeData.auditChain, actor, 'VENDOR_ASSESSED', 'vendor', vendorId, {
    profileId: profile.id,
    vendorName,
    readinessScore,
    tier,
  });

  return { ok: true, vendor: record };
}

export function generateAuditPack(storeData, profile, activeSigningKey, actor = 'operator') {
  const cbom = compileCycloneDxCbom(profile, profile.cryptoAssets || []);
  const compliance = computeComplianceSummary(profile);
  const latestMosca = profile.moscaAssessments.length > 0
    ? profile.moscaAssessments[profile.moscaAssessments.length - 1]
    : evaluateMoscaHndl({
        dataShelfLifeYears: profile.dataShelfLifeYears || 10,
        migrationLeadYears: 3,
        crqcHorizonYears: 10,
        currentPrimitive: 'RSA-2048',
        annualTurnoverUsd: profile.annualTurnoverUsd || 50_000_000,
      });

  const packId = generateId('pqpa');
  const packBody = {
    packId,
    profileId: profile.id,
    organization: profile.name,
    lei: profile.lei || null,
    regulatoryTier: profile.classification?.tier || 'COMMERCIAL_STANDARD',
    frameworks: profile.classification?.frameworks || [],
    cbomSummary: cbom.summary,
    complianceScorePercent: compliance.scorePercent,
    auditReady: compliance.auditReady,
    nonWaivableFailures: compliance.nonWaivableFailures.length,
    moscaRiskLevel: latestMosca.riskLevel,
    releaseFreezeActive: Boolean(profile.releaseFreeze?.active),
    vaultArtifactCount: storeData.vaultArtifacts.filter((v) => v.profileId === profile.id).length,
    vendorCount: profile.vendors.length,
    openIncidents: profile.incidents.length,
  };

  const cert = signCertificate('PQPA1', packBody, activeSigningKey);
  const auditPack = {
    ...packBody,
    generatedAt: cert.issuedAt,
    certificate: cert.token,
    jti: cert.jti,
    cbom,
    compliance,
    latestMosca,
  };

  profile.auditPacks.push({
    packId,
    generatedAt: cert.issuedAt,
    complianceScorePercent: compliance.scorePercent,
    pqcReadinessPercent: cbom.summary.pqcReadinessPercent,
    auditReady: compliance.auditReady,
    certificate: cert.token,
  });

  appendAuditEntry(storeData.auditChain, actor, 'AUDIT_PACK_GENERATED', 'audit-pack', packId, {
    profileId: profile.id,
    complianceScorePercent: compliance.scorePercent,
    pqcReadinessPercent: cbom.summary.pqcReadinessPercent,
  });

  return auditPack;
}

export function issuePortalToken(storeData, profile, input, activeSigningKey, actor = 'operator') {
  const ttlHours = Math.min(720, Math.max(1, Number(input.ttlHours || 72)));
  const expiresAt = new Date(Date.now() + ttlHours * 3_600_000).toISOString();
  const audience = String(input.audience || 'External Regulator / Customer CISO').trim();
  const pin = input.pin ? String(input.pin).trim() : null;
  const pinHash = pin ? hashPin(pin) : null;

  const cert = signCertificate(
    'PQPT1',
    {
      profileId: profile.id,
      audience,
      scope: 'READ_ONLY_ZERO_LEAKAGE',
      pinProtected: Boolean(pinHash),
      expiresAt,
    },
    activeSigningKey
  );

  const record = {
    jti: cert.jti,
    profileId: profile.id,
    audience,
    pinProtected: Boolean(pinHash),
    pinHash,
    issuedAt: cert.issuedAt,
    expiresAt,
    revoked: false,
  };
  storeData.portalTokens.push(record);

  appendAuditEntry(storeData.auditChain, actor, 'PORTAL_TOKEN_ISSUED', 'portal-token', cert.jti, {
    profileId: profile.id,
    audience,
    pinProtected: record.pinProtected,
    expiresAt,
  });

  return {
    token: cert.token,
    jti: cert.jti,
    profileId: profile.id,
    audience,
    pinProtected: record.pinProtected,
    expiresAt,
  };
}

export function revokePortalToken(storeData, jti, actor = 'operator') {
  const rec = storeData.portalTokens.find((t) => t.jti === jti);
  if (!rec) return { found: false };
  rec.revoked = true;
  rec.revokedAt = new Date().toISOString();
  if (!storeData.revokedJtis.includes(jti)) {
    storeData.revokedJtis.push(jti);
  }
  appendAuditEntry(storeData.auditChain, actor, 'PORTAL_TOKEN_REVOKED', 'portal-token', jti, {
    profileId: rec.profileId,
  });
  return { found: true, jti, revokedAt: rec.revokedAt };
}

/**
 * Strictly redacted Zero-Leakage Auditor / Regulator / Customer CISO Portal View.
 * NEVER exposes: API keys, TOTP secrets, vault KEKs, vault ciphertext/plaintext,
 * webhook secrets, internal operator notes, or private Ed25519 keys.
 */
export function buildZeroLeakagePortalView(storeData, profile, tokenRecord, suppliedPin) {
  if (tokenRecord?.pinProtected) {
    if (!suppliedPin || !verifyPin(suppliedPin, tokenRecord.pinHash)) {
      return { ok: false, statusCode: 401, error: 'Valid portal access PIN required' };
    }
  }

  const cbom = compileCycloneDxCbom(profile, profile.cryptoAssets || []);
  const compliance = computeComplianceSummary(profile);
  const latestGate = profile.releaseGates.length > 0
    ? profile.releaseGates[profile.releaseGates.length - 1]
    : null;
  const latestPack = profile.auditPacks.length > 0
    ? profile.auditPacks[profile.auditPacks.length - 1]
    : null;

  return {
    ok: true,
    portal: {
      product: 'PQCForge Zero-Leakage Quantum-Readiness Portal',
      audience: tokenRecord?.audience || 'Public Auditor',
      generatedAt: new Date().toISOString(),
      organization: {
        id: profile.id,
        name: profile.name,
        sector: profile.sector,
        region: profile.region,
        lei: profile.lei || null,
        regulatoryTier: profile.classification?.tier,
        frameworks: profile.classification?.frameworks || [],
        mandatoryDeadlines: profile.classification?.mandatoryDeadlines || {},
      },
      cbomSummary: cbom.summary,
      compliance: {
        scorePercent: compliance.scorePercent,
        counts: compliance.counts,
        auditReady: compliance.auditReady,
        nonWaivableFailures: compliance.nonWaivableFailures.length,
      },
      controls: profile.controls.map((c) => ({
        id: c.id,
        domain: c.domain,
        framework: c.framework,
        title: c.title,
        status: c.status,
        nonWaivable: c.nonWaivable,
        updatedAt: c.updatedAt,
      })),
      vendors: profile.vendors.map((v) => ({
        vendorName: v.vendorName,
        category: v.category,
        readinessScore: v.readinessScore,
        tier: v.tier,
        fips140ModuleId: v.fips140ModuleId,
        assessedAt: v.assessedAt,
      })),
      latestReleaseGate: latestGate
        ? {
            decision: latestGate.decision,
            evaluatedAt: latestGate.evaluatedAt,
            hardBlockCount: latestGate.hardBlocks.length,
            certificate: latestGate.certificate,
          }
        : null,
      latestAuditPack: latestPack || null,
      releaseFreezeActive: Boolean(profile.releaseFreeze?.active),
      scopeCertificate: profile.scopeCertificate || null,
    },
  };
}
