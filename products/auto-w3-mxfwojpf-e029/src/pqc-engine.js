import crypto from 'node:crypto';

/**
 * PQCForge Core Domain Engine
 * - Authentic OID registry & ITU-T X.660 ASN.1 OID validator
 * - Authentic ISO 17442 LEI (Mod-97-10) validator & generator
 * - Authentic NIST CMVP FIPS 140-3 / CAVP module ID validator
 * - Authentic CycloneDX 1.6 CBOM asset reference validator
 * - Native Node.js 18+ X.509 PEM certificate & public-key quantum inspector
 * - NSA CNSA 2.0 / NIST IR 8547 / OMB M-23-02 / EU PQC Roadmap (2024/1101) / NIS2 / DORA classifier
 * - Mosca's Theorem (X + Y > Z) HNDL risk & exact BigInt penalty/exposure engine
 * - 5-Hard-Block PQC & Crypto-Agility Release Gate (HB-PQC-01..HB-PQC-05)
 * - Signed PQC Software/Firmware Artifact Gate (FIPS 204 ML-DSA / FIPS 205 SLH-DSA / LMS)
 * - CycloneDX 1.6 CBOM JSON compiler & readiness analyzer
 * - Cryptographic Breach / CA Compromise / Downgrade Incident Studio
 */

export const PQC_OID_REGISTRY = Object.freeze({
  '2.16.840.1.101.3.4.4.1': {
    name: 'ML-KEM-512',
    standard: 'NIST FIPS 203',
    primitive: 'kem',
    classicalBits: 128,
    pqLevel: 1,
    quantumSafe: true,
    cnsa20Approved: false,
    notes: 'Cat 1 ML-KEM; adequate for general commercial, below CNSA 2.0 Cat 5',
  },
  '2.16.840.1.101.3.4.4.2': {
    name: 'ML-KEM-768',
    standard: 'NIST FIPS 203',
    primitive: 'kem',
    classicalBits: 192,
    pqLevel: 3,
    quantumSafe: true,
    cnsa20Approved: false,
    notes: 'Cat 3 ML-KEM; recommended baseline for commercial TLS 1.3 & EU PQC Roadmap',
  },
  '2.16.840.1.101.3.4.4.3': {
    name: 'ML-KEM-1024',
    standard: 'NIST FIPS 203',
    primitive: 'kem',
    classicalBits: 256,
    pqLevel: 5,
    quantumSafe: true,
    cnsa20Approved: true,
    notes: 'Cat 5 ML-KEM; mandatory for NSA CNSA 2.0 key establishment',
  },
  '2.16.840.1.101.3.4.3.17': {
    name: 'ML-DSA-44',
    standard: 'NIST FIPS 204',
    primitive: 'signature',
    classicalBits: 128,
    pqLevel: 2,
    quantumSafe: true,
    cnsa20Approved: false,
    notes: 'Cat 2 ML-DSA; commercial/IoT signing',
  },
  '2.16.840.1.101.3.4.3.18': {
    name: 'ML-DSA-65',
    standard: 'NIST FIPS 204',
    primitive: 'signature',
    classicalBits: 192,
    pqLevel: 3,
    quantumSafe: true,
    cnsa20Approved: false,
    notes: 'Cat 3 ML-DSA; commercial PKI & EU PQC Roadmap',
  },
  '2.16.840.1.101.3.4.3.19': {
    name: 'ML-DSA-87',
    standard: 'NIST FIPS 204',
    primitive: 'signature',
    classicalBits: 256,
    pqLevel: 5,
    quantumSafe: true,
    cnsa20Approved: true,
    notes: 'Cat 5 ML-DSA; mandatory for NSA CNSA 2.0 signatures & certificates',
  },
  '2.16.840.1.101.3.4.3.20': {
    name: 'SLH-DSA-SHA2-128s',
    standard: 'NIST FIPS 205',
    primitive: 'signature',
    classicalBits: 128,
    pqLevel: 1,
    quantumSafe: true,
    cnsa20Approved: false,
    notes: 'Stateless hash-based signature (Cat 1)',
  },
  '2.16.840.1.101.3.4.3.25': {
    name: 'SLH-DSA-SHA2-256f',
    standard: 'NIST FIPS 205',
    primitive: 'signature',
    classicalBits: 256,
    pqLevel: 5,
    quantumSafe: true,
    cnsa20Approved: false,
    notes: 'Stateless hash-based signature (Cat 5); long-lived root fallback',
  },
  '2.16.840.1.101.3.4.1.46': {
    name: 'AES-256-GCM',
    standard: 'NIST SP 800-38D',
    primitive: 'ae',
    classicalBits: 256,
    pqLevel: 5,
    quantumSafe: true,
    cnsa20Approved: true,
    notes: '128-bit post-quantum security against Grover; CNSA 2.0 approved',
  },
  '2.16.840.1.101.3.4.1.6': {
    name: 'AES-128-GCM',
    standard: 'NIST SP 800-38D',
    primitive: 'ae',
    classicalBits: 128,
    pqLevel: 0,
    quantumSafe: false,
    cnsa20Approved: false,
    notes: 'Grover reduces to 64-bit PQ security; disallowed under CNSA 2.0',
  },
  '2.16.840.1.101.3.4.2.2': {
    name: 'SHA-384',
    standard: 'NIST FIPS 180-4',
    primitive: 'hash',
    classicalBits: 384,
    pqLevel: 5,
    quantumSafe: true,
    cnsa20Approved: true,
    notes: '192-bit collision / 384-bit preimage PQ security; CNSA 2.0 approved',
  },
  '2.16.840.1.101.3.4.2.3': {
    name: 'SHA-512',
    standard: 'NIST FIPS 180-4',
    primitive: 'hash',
    classicalBits: 512,
    pqLevel: 5,
    quantumSafe: true,
    cnsa20Approved: true,
    notes: '256-bit collision / 512-bit preimage PQ security; CNSA 2.0 approved',
  },
  '1.2.840.113549.1.1.1': {
    name: 'RSA',
    standard: 'PKCS#1 / NIST IR 8547 Deprecated 2030',
    primitive: 'pke',
    classicalBits: 112,
    pqLevel: 0,
    quantumSafe: false,
    cnsa20Approved: false,
    notes: 'Broken by Shor algorithm; disallowed by NIST IR 8547 (2035) & CNSA 2.0 (2030)',
  },
  '1.2.840.10045.2.1': {
    name: 'ECDSA/ECDH',
    standard: 'ANSI X9.62 / NIST IR 8547 Deprecated 2030',
    primitive: 'signature',
    classicalBits: 128,
    pqLevel: 0,
    quantumSafe: false,
    cnsa20Approved: false,
    notes: 'Broken by Shor algorithm; replace with ML-KEM / ML-DSA or hybrid',
  },
  '1.3.101.110': {
    name: 'X25519',
    standard: 'RFC 7748',
    primitive: 'key-agree',
    classicalBits: 128,
    pqLevel: 0,
    quantumSafe: false,
    cnsa20Approved: false,
    notes: 'Classical ECC KEX vulnerable to HNDL; migrate to X25519MLKEM768',
  },
  '1.3.101.112': {
    name: 'Ed25519',
    standard: 'RFC 8032',
    primitive: 'signature',
    classicalBits: 128,
    pqLevel: 0,
    quantumSafe: false,
    cnsa20Approved: false,
    notes: 'Classical EdDSA vulnerable to Shor; transition to ML-DSA or Dual Ed25519+ML-DSA',
  },
  '1.2.840.113549.1.1.5': {
    name: 'SHA1withRSA',
    standard: 'LEGACY BROKEN',
    primitive: 'signature',
    classicalBits: 64,
    pqLevel: 0,
    quantumSafe: false,
    cnsa20Approved: false,
    notes: 'Broken classically (SHAttered) and quantumly — immediate hard block',
  },
  '1.2.840.113549.2.5': {
    name: 'MD5',
    standard: 'RFC 1321 BROKEN',
    primitive: 'hash',
    classicalBits: 64,
    pqLevel: 0,
    quantumSafe: false,
    cnsa20Approved: false,
    notes: 'Cryptographically broken — immediate hard block',
  },
});

export function validateOid(oid) {
  const clean = String(oid || '').trim();
  if (!/^\d+(?:\.\d+){1,31}$/.test(clean)) {
    return { valid: false, error: 'OID must be dotted integers with 2-32 arcs (ITU-T X.660)' };
  }
  const arcs = clean.split('.').map((seg) => {
    if (seg.length > 1 && seg.startsWith('0')) return NaN;
    return Number(seg);
  });
  if (arcs.some((n) => !Number.isInteger(n) || n < 0)) {
    return { valid: false, error: 'OID arcs must be non-negative integers without leading zeros' };
  }
  if (arcs[0] > 2) {
    return { valid: false, error: 'Root OID arc must be 0 (itu-t), 1 (iso), or 2 (joint-iso-itu-t)' };
  }
  if ((arcs[0] === 0 || arcs[0] === 1) && arcs[1] > 39) {
    return { valid: false, error: 'Second OID arc under root 0 or 1 must be 0..39' };
  }
  const known = PQC_OID_REGISTRY[clean] || null;
  return {
    valid: true,
    normalized: clean,
    arcs,
    knownAlgorithm: known,
  };
}

export function validateFips140ModuleId(moduleId) {
  const clean = String(moduleId || '').trim().toUpperCase();
  const cmvpMatch = /^(?:CMVP-|FIPS140-3-#?)(\d{4,5})$/.exec(clean);
  const cavpMatch = /^(?:NIST-)?CAVP-A(\d{4,6})$/.exec(clean);
  if (!cmvpMatch && !cavpMatch) {
    return {
      valid: false,
      error: 'Expected CMVP-NNNN / FIPS140-3-#NNNN or CAVP-ANNNN format',
    };
  }
  const num = Number((cmvpMatch || cavpMatch)[1]);
  if (num === 0) {
    return { valid: false, error: 'Module certificate number cannot be zero' };
  }
  return {
    valid: true,
    normalized: cmvpMatch ? `CMVP-${cmvpMatch[1]}` : `CAVP-A${cavpMatch[1]}`,
    program: cmvpMatch ? 'NIST CMVP FIPS 140-3' : 'NIST ACVTS / CAVP',
    certNumber: num,
  };
}

export function validateCbomRef(cbomRef) {
  const clean = String(cbomRef || '').trim();
  const isCbom = /^cbom:[a-z0-9][a-z0-9-]{1,31}:(prod|staging|dev|gov|airgap):[a-z0-9-]{2,24}:[a-z0-9._-]{2,64}$/i.test(clean);
  const isUrn = /^urn:cdx:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\/\d+$/i.test(clean);
  if (!isCbom && !isUrn) {
    return {
      valid: false,
      error: 'Expected cbom:<org>:<env>:<assetType>:<slug> or urn:cdx:<uuid>/<version>',
    };
  }
  return {
    valid: true,
    normalized: clean,
    format: isCbom ? 'PQCForge-CBOM-Ref' : 'CycloneDX-BOM-Link-URN',
  };
}

/**
 * ISO 17442 LEI (20 chars: 18 alphanumeric + 2 Mod-97-10 check digits).
 */
function mod97AlphaNum(str) {
  let expanded = '';
  for (const ch of str) {
    const code = ch.charCodeAt(0);
    if (code >= 48 && code <= 57) expanded += ch;
    else if (code >= 65 && code <= 90) expanded += String(code - 55);
    else return NaN;
  }
  let rem = 0;
  for (let i = 0; i < expanded.length; i += 1) {
    rem = (rem * 10 + Number(expanded[i])) % 97;
  }
  return rem;
}

export function validateLei(lei) {
  const clean = String(lei || '').trim().toUpperCase();
  if (!/^[0-9A-Z]{18}\d{2}$/.test(clean)) {
    return { valid: false, error: 'LEI must be 18 alphanumeric chars followed by 2 check digits (ISO 17442)' };
  }
  if (clean.slice(4, 6) !== '00') {
    return { valid: false, error: 'ISO 17442 reserved characters 5-6 must be 00' };
  }
  const rem = mod97AlphaNum(clean);
  if (rem !== 1) {
    return { valid: false, error: `ISO 17442 Mod-97-10 check failed (remainder=${rem}, expected 1)` };
  }
  return {
    valid: true,
    normalized: clean,
    louPrefix: clean.slice(0, 4),
    entityCode: clean.slice(6, 18),
    checkDigits: clean.slice(18, 20),
  };
}

export function generateValidLei(louPrefix = '5493', entityCode = '00PQCFORGE01') {
  const lou = String(louPrefix).toUpperCase().replace(/[^0-9A-Z]/g, '0').slice(0, 4).padEnd(4, '0');
  const ent = String(entityCode).toUpperCase().replace(/[^0-9A-Z]/g, '0').slice(0, 12).padEnd(12, '0');
  const base = `${lou}00${ent}`;
  const rem = mod97AlphaNum(`${base}00`);
  const check = String(98 - rem).padStart(2, '0');
  return `${base}${check}`;
}

/**
 * Native Node.js X.509 Certificate PEM Inspector + Quantum Readiness Evaluation.
 */
export function inspectX509Pem(pemString, nowMs = Date.now()) {
  try {
    const cert = new crypto.X509Certificate(String(pemString || '').trim());
    const pub = cert.publicKey;
    const keyType = pub.asymmetricKeyType || 'unknown';
    const keyDetails = pub.asymmetricKeyDetails || {};
    const validFromMs = new Date(cert.validFrom).getTime();
    const validToMs = new Date(cert.validTo).getTime();
    const daysRemaining = Math.floor((validToMs - nowMs) / 86_400_000);
    const lifespanDays = Math.round((validToMs - validFromMs) / 86_400_000);

    const quantumSafeKeyTypes = new Set(['ml-kem-512', 'ml-kem-768', 'ml-kem-1024', 'ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87', 'slh-dsa']);
    const isQuantumSafe = quantumSafeKeyTypes.has(keyType);
    const classicalBits =
      keyType === 'rsa'
        ? (keyDetails.modulusLength >= 3072 ? 128 : keyDetails.modulusLength >= 2048 ? 112 : 80)
        : keyType === 'ec'
          ? (keyDetails.namedCurve === 'secp384r1' ? 192 : keyDetails.namedCurve === 'secp521r1' ? 256 : 128)
          : keyType === 'ed25519'
            ? 128
            : keyType === 'ed448'
              ? 224
              : 112;

    const issues = [];
    if (!isQuantumSafe) {
      issues.push(`Public key (${keyType}${keyDetails.modulusLength ? `-${keyDetails.modulusLength}` : keyDetails.namedCurve ? `-${keyDetails.namedCurve}` : ''}) is vulnerable to Shor quantum attack`);
    }
    if (keyType === 'rsa' && (keyDetails.modulusLength || 0) < 2048) {
      issues.push('RSA modulus < 2048 bits is classically weak and disallowed');
    }
    if (daysRemaining < 0) {
      issues.push('Certificate is expired');
    }
    if (lifespanDays > 398) {
      issues.push(`Certificate lifespan (${lifespanDays}d) exceeds CA/B Forum 398d / future 47d agility target`);
    }

    return {
      valid: true,
      subject: cert.subject,
      issuer: cert.issuer,
      serialNumber: cert.serialNumber,
      fingerprint256: cert.fingerprint256,
      validFrom: cert.validFrom,
      validTo: cert.validTo,
      daysRemaining,
      lifespanDays,
      keyType,
      keyDetails,
      classicalSecurityBits: classicalBits,
      quantumSafe: isQuantumSafe,
      cnsa20Compliant: isQuantumSafe && (keyType.includes('1024') || keyType.includes('87')),
      nistIr8547Status: isQuantumSafe ? 'QUANTUM_SAFE' : 'DISALLOWED_BY_2035_DEPRECATED_2030',
      issues,
    };
  } catch (err) {
    return { valid: false, error: err?.message || 'Invalid X.509 PEM certificate' };
  }
}

export function classifyPqcProfile(input = {}) {
  const sector = String(input.sector || 'saas-b2b').toLowerCase();
  const region = String(input.region || 'global').toLowerCase();
  const isNssOrDefense = Boolean(input.isNssOrDefense) || sector === 'defense-govtech';
  const isEuCritical = Boolean(input.isEuCritical) || region === 'eu' || ['finance-dora', 'telecom', 'energy-ot', 'healthcare'].includes(sector);
  const handlesLongLivedSecrets = Number(input.dataShelfLifeYears || 7) >= 5;

  const frameworks = ['NIST IR 8547 (FIPS 203/204/205)'];
  if (isNssOrDefense) frameworks.push('NSA CNSA 2.0', 'OMB M-23-02 / NSM-10');
  if (isEuCritical) frameworks.push('EU PQC Roadmap Rec. (EU) 2024/1101', 'EU NIS2 / DORA');
  if (sector === 'finance-dora' || input.pciScope) frameworks.push('PCI-DSS 4.0 Req. 3/4/12');
  if (region === 'us' && !isNssOrDefense) frameworks.push('OMB M-23-02 / NIST NCCoE Migration');

  let tier = 'COMMERCIAL_STANDARD';
  let mandatoryDeadlines = {
    cbomInventoryDeadline: '2026-12-31',
    softwareSigningTransition: '2027-06-30',
    hybridKexDeadline: '2028-12-31',
    exclusivePqcDeadline: '2035-01-01',
  };
  let targetParameterProfile = {
    kem: 'ML-KEM-768 (or X25519MLKEM768)',
    signature: 'ML-DSA-65',
    symmetric: 'AES-256-GCM',
    hash: 'SHA-384 / SHA-256',
  };

  if (isNssOrDefense) {
    tier = 'CNSA_2_0_HIGH_ASSURANCE';
    mandatoryDeadlines = {
      cbomInventoryDeadline: '2025-06-30',
      softwareSigningTransition: '2025-12-31',
      hybridKexDeadline: '2026-12-31',
      exclusivePqcDeadline: '2030-12-31',
    };
    targetParameterProfile = {
      kem: 'ML-KEM-1024 (FIPS 203 Cat 5)',
      signature: 'ML-DSA-87 (FIPS 204 Cat 5) / LMS-HSS',
      symmetric: 'AES-256-GCM',
      hash: 'SHA-384 / SHA-512',
    };
  } else if (isEuCritical || handlesLongLivedSecrets) {
    tier = 'HIGH_CRITICALITY_HNDL';
    mandatoryDeadlines = {
      cbomInventoryDeadline: '2026-06-30',
      softwareSigningTransition: '2027-01-01',
      hybridKexDeadline: '2027-12-31',
      exclusivePqcDeadline: '2030-12-31',
    };
    targetParameterProfile = {
      kem: 'ML-KEM-768 / ML-KEM-1024 (Hybrid SecP384r1MLKEM1024)',
      signature: 'ML-DSA-65 / ML-DSA-87',
      symmetric: 'AES-256-GCM',
      hash: 'SHA-384 / SHA-512',
    };
  }

  return {
    tier,
    frameworks,
    mandatoryDeadlines,
    targetParameterProfile,
    retentionDaysRequired: 3653,
    hndlPriority: handlesLongLivedSecrets || isNssOrDefense || isEuCritical,
  };
}

/**
 * Mosca's Theorem (X + Y > Z) Harvest-Now-Decrypt-Later Engine + Exact BigInt Financial Exposure.
 */
export function evaluateMoscaHndl(input = {}) {
  const xShelfLifeYears = Math.max(0, Number(input.dataShelfLifeYears ?? 10));
  const yMigrationYears = Math.max(0, Number(input.migrationLeadYears ?? 3));
  const zCrqcHorizonYears = Math.max(1, Number(input.crqcHorizonYears ?? 10));

  const sumXY = Number((xShelfLifeYears + yMigrationYears).toFixed(2));
  const marginYears = Number((zCrqcHorizonYears - sumXY).toFixed(2));
  const hndlBreachImminent = sumXY >= zCrqcHorizonYears;

  const alg = String(input.currentPrimitive || 'RSA-2048').toUpperCase();
  const isSymmetric = alg.includes('AES') || alg.includes('CHACHA') || alg.includes('SHA');
  const isPqc = alg.includes('ML-KEM') || alg.includes('ML-DSA') || alg.includes('SLH-DSA') || alg.includes('LMS') || alg.includes('XMSS');

  let effectivePqBits = 0;
  if (isPqc) {
    effectivePqBits = alg.includes('1024') || alg.includes('87') || alg.includes('256') ? 256 : alg.includes('768') || alg.includes('65') ? 192 : 128;
  } else if (isSymmetric) {
    if (alg.includes('256') || alg.includes('384') || alg.includes('512')) effectivePqBits = 128;
    else if (alg.includes('128')) effectivePqBits = 64;
    else effectivePqBits = 0;
  } else {
    // Shor's algorithm collapses RSA, ECDSA, ECDH, DH, X25519, Ed25519
    effectivePqBits = 0;
  }

  const annualTurnoverUsd = BigInt(Math.max(0, Math.round(Number(input.annualTurnoverUsd || 50_000_000))));
  const recordsAtRisk = BigInt(Math.max(0, Math.round(Number(input.recordsAtRisk || 1_000_000))));
  const perRecordCostUsd = BigInt(165); // Ponemon/IBM encrypted sensitive IP / PII exposure baseline

  const nis2DoraFloorUsd = BigInt(10_800_000); // ~EUR 10M
  const twoPctTurnoverUsd = (annualTurnoverUsd * BigInt(2)) / BigInt(100);
  const statutoryPenaltyUsd = nis2DoraFloorUsd > twoPctTurnoverUsd ? nis2DoraFloorUsd : twoPctTurnoverUsd;
  const dataExposureUsd = recordsAtRisk * perRecordCostUsd;
  const totalExposureUsd = isPqc || (isSymmetric && effectivePqBits >= 128)
    ? BigInt(0)
    : statutoryPenaltyUsd + dataExposureUsd;

  let riskLevel = 'LOW';
  if (!isPqc && effectivePqBits < 128) {
    if (hndlBreachImminent && effectivePqBits === 0) riskLevel = 'CRITICAL';
    else if (hndlBreachImminent || marginYears <= 2) riskLevel = 'HIGH';
    else riskLevel = 'MEDIUM';
  }

  return {
    moscaEquation: `${xShelfLifeYears} (X) + ${yMigrationYears} (Y) ${hndlBreachImminent ? '>=' : '<'} ${zCrqcHorizonYears} (Z)`,
    dataShelfLifeYears: xShelfLifeYears,
    migrationLeadYears: yMigrationYears,
    crqcHorizonYears: zCrqcHorizonYears,
    combinedExposureYears: sumXY,
    quantumSafetyMarginYears: marginYears,
    hndlUrgent: hndlBreachImminent && !isPqc && effectivePqBits < 128,
    currentPrimitive: alg,
    effectivePqSecurityBits: effectivePqBits,
    groverOrShorImpact: isPqc
      ? 'Resistant to Shor & Grover at NIST PQ category'
      : isSymmetric
        ? `Grover halving (${effectivePqBits}-bit effective PQ security)`
        : 'Broken in polynomial time by Shor algorithm',
    riskLevel,
    exposureUsd: {
      statutoryPenaltyUsd: statutoryPenaltyUsd.toString(),
      dataBreachExposureUsd: dataExposureUsd.toString(),
      totalExposureUsd: totalExposureUsd.toString(),
    },
  };
}

/**
 * 5-Hard-Block PQC & Crypto-Agility Release Gate (HB-PQC-01..HB-PQC-05).
 */
export function evaluatePqcReleaseGate(input = {}) {
  const hardBlocks = [];
  const kex = String(input.keyExchange || 'X25519MLKEM768').toUpperCase();
  const sym = String(input.symmetricCipher || 'AES-256-GCM').toUpperCase();
  const hashAlg = String(input.hashAlgorithm || 'SHA-384').toUpperCase();
  const sigAlg = String(input.signatureAlgorithm || 'ML-DSA-65').toUpperCase();
  const tlsMin = String(input.tlsMinVersion || '1.3');
  const hndlUrgent = Boolean(input.hndlUrgent);
  const cnsa20Mode = Boolean(input.cnsa20Mode);

  // HB-PQC-01: No classical-only KEX on HNDL-urgent or CNSA 2.0 channels
  const isPqcOrHybridKex = kex.includes('ML-KEM') || kex.includes('MLKEM') || kex.includes('KYBER');
  const isCnsaKex = kex.includes('ML-KEM-1024') || kex.includes('MLKEM1024');
  if (!isPqcOrHybridKex && (hndlUrgent || cnsa20Mode || input.requirePqcKex)) {
    hardBlocks.push({
      code: 'HB-PQC-01',
      title: 'Classical-Only Key Exchange on HNDL/CNSA Channel',
      detail: `Key exchange "${kex}" lacks FIPS 203 ML-KEM or hybrid protection against Harvest-Now-Decrypt-Later.`,
    });
  } else if (cnsa20Mode && !isCnsaKex) {
    hardBlocks.push({
      code: 'HB-PQC-01',
      title: 'Insufficient ML-KEM Parameter Set for CNSA 2.0',
      detail: `CNSA 2.0 mandates ML-KEM-1024 (Category 5); received "${kex}".`,
    });
  }

  // HB-PQC-02: No broken or Grover-weak symmetric/hash/signature primitives
  const forbiddenPrimitives = ['MD5', 'SHA-1', 'SHA1', 'DES', '3DES', 'RC4', 'RSA-1024', 'ECB', 'DSA-1024'];
  const combinedStr = `${sym} ${hashAlg} ${sigAlg}`;
  const hitForbidden = forbiddenPrimitives.find((bad) => combinedStr.includes(bad));
  const aes128InStrict = (cnsa20Mode || input.strictGrover256) && sym.includes('AES-128');
  if (hitForbidden || aes128InStrict) {
    hardBlocks.push({
      code: 'HB-PQC-02',
      title: 'Deprecated or Grover-Weak Cryptographic Primitive',
      detail: hitForbidden
        ? `Forbidden broken primitive "${hitForbidden}" detected.`
        : 'AES-128 provides only 64-bit Grover post-quantum security; AES-256-GCM required.',
    });
  }

  // HB-PQC-03: HSM / FIPS 140-3 Hardware Root-of-Trust Readiness
  const fipsCheck = validateFips140ModuleId(input.hsmModuleId || '');
  if (!fipsCheck.valid || !input.hsmPqcFirmwareVerified || !input.sp80090bEntropyHealthy) {
    hardBlocks.push({
      code: 'HB-PQC-03',
      title: 'HSM / FIPS 140-3 Root-of-Trust Not PQC-Ready',
      detail: !fipsCheck.valid
        ? fipsCheck.error
        : 'HSM PQC firmware verification and NIST SP 800-90B entropy health check must both pass.',
    });
  }

  // HB-PQC-04: TLS 1.3 Minimum, Downgrade SCSV & PQC MTU Fragmentation Guard
  if (tlsMin !== '1.3' || !input.downgradeProtectionEnabled || !input.pqcMtuTested) {
    hardBlocks.push({
      code: 'HB-PQC-04',
      title: 'TLS 1.3 / Downgrade Protection / PQC MTU Fragmentation Gate Failed',
      detail: 'Requires TLS 1.3 minimum, anti-downgrade SCSV/extension enforcement, and tested PQC ClientHello/Cert-chain MTU tolerance.',
    });
  }

  // HB-PQC-05: Cryptographic Agility & <24h Algorithm Swap Kill-Switch
  const swapHours = Number(input.emergencyAlgorithmSwapHours ?? 999);
  if (input.hardcodedCryptoOids || !input.policyDrivenCryptoAgility || swapHours > 24) {
    hardBlocks.push({
      code: 'HB-PQC-05',
      title: 'Insufficient Cryptographic Agility / Algorithm-Swap SLA Exceeds 24h',
      detail: 'Must eliminate hardcoded algorithm OIDs and prove <24h policy-driven algorithm rotation drill.',
    });
  }

  return {
    passed: hardBlocks.length === 0,
    decision: hardBlocks.length === 0 ? 'APPROVED' : 'BLOCKED',
    evaluatedAt: new Date().toISOString(),
    hardBlocks,
    telemetry: {
      keyExchange: kex,
      symmetricCipher: sym,
      hashAlgorithm: hashAlg,
      signatureAlgorithm: sigAlg,
      tlsMinVersion: tlsMin,
      hsmModuleId: fipsCheck.valid ? fipsCheck.normalized : input.hsmModuleId || null,
      emergencyAlgorithmSwapHours: swapHours,
    },
  };
}

/**
 * Signed PQC Firmware / Software Artifact Gate (CNSA 2.0 / FIPS 204 / FIPS 205).
 */
export function evaluatePqcArtifactGate(input = {}) {
  const failures = [];
  const sigAlg = String(input.signatureAlgorithm || '').toUpperCase();
  const allowedPqcSigs = ['ML-DSA-65', 'ML-DSA-87', 'SLH-DSA', 'LMS', 'XMSS', 'DUAL-ED25519-ML-DSA-65', 'DUAL-ECDSA-ML-DSA-87'];
  if (!allowedPqcSigs.some((a) => sigAlg.includes(a))) {
    failures.push(`Signature algorithm "${sigAlg || 'NONE'}" is not PQC/Hybrid approved (requires ML-DSA-65/87, SLH-DSA, LMS/XMSS, or Dual Hybrid)`);
  }
  if (input.cnsa20Mode && !sigAlg.includes('ML-DSA-87') && !sigAlg.includes('LMS') && !sigAlg.includes('XMSS')) {
    failures.push('CNSA 2.0 software/firmware signing requires ML-DSA-87 or stateful hash-based LMS/XMSS');
  }

  const digest = String(input.shaDigest || '').trim();
  const digestAlg = String(input.digestAlgorithm || 'SHA-384').toUpperCase();
  if (!['SHA-384', 'SHA-512', 'SHA3-384', 'SHA3-512'].includes(digestAlg)) {
    failures.push(`Digest algorithm "${digestAlg}" insufficient for PQC artifact integrity (use SHA-384 or SHA-512)`);
  }
  if (!/^[a-fA-F0-9]{64,128}$/.test(digest)) {
    failures.push('Cryptographic artifact digest must be 64-128 hex characters');
  }

  if (!input.cbomIncluded) {
    failures.push('CycloneDX 1.6 CBOM attestation missing from artifact release bundle');
  }
  if (Number(input.criticalCves || 0) > 0 || Number(input.cisaKevCount || 0) > 0) {
    failures.push('Crypto library dependencies contain unmitigated Critical CVEs or CISA KEV vulnerabilities');
  }
  if (Number(input.canaryPercent ?? 100) > 10) {
    failures.push(`Canary rollout ring (${input.canaryPercent}%) exceeds <=10% PQC safe deployment cap`);
  }
  if (!input.rollbackVerified) {
    failures.push('Signed crypto-agile rollback fallback verification missing');
  }

  return {
    passed: failures.length === 0,
    decision: failures.length === 0 ? 'RELEASE_ALLOWED' : 'RELEASE_BLOCKED',
    evaluatedAt: new Date().toISOString(),
    failures,
    artifact: {
      artifactName: input.artifactName || 'unnamed-artifact',
      version: input.version || '1.0.0',
      signatureAlgorithm: sigAlg,
      digestAlgorithm: digestAlg,
      canaryPercent: Number(input.canaryPercent ?? 5),
    },
  };
}

/**
 * CycloneDX 1.6 CBOM Compiler & Readiness Scorer.
 */
export function compileCycloneDxCbom(profile, assets = []) {
  const components = assets.map((asset, idx) => {
    const oidInfo = asset.oid ? PQC_OID_REGISTRY[asset.oid] : null;
    const isQuantumSafe = Boolean(asset.quantumSafe ?? oidInfo?.quantumSafe);
    return {
      type: 'cryptographic-asset',
      'bom-ref': asset.cbomRef || `cbom:${profile.slug || 'org'}:prod:${asset.assetType || 'algorithm'}:${idx + 1}`,
      name: asset.name || oidInfo?.name || 'Unnamed Crypto Asset',
      version: asset.version || '1.0',
      cryptoProperties: {
        assetType: asset.assetType || 'algorithm',
        oid: asset.oid || undefined,
        algorithmProperties: {
          primitive: asset.primitive || oidInfo?.primitive || 'unknown',
          parameterSetIdentifier: asset.parameterSet || asset.name || undefined,
          classicalSecurityLevel: Number(asset.classicalBits ?? oidInfo?.classicalBits ?? 112),
          nistQuantumSecurityLevel: Number(asset.pqLevel ?? oidInfo?.pqLevel ?? (isQuantumSafe ? 3 : 0)),
        },
        certificationLevel: asset.fipsModuleId ? [asset.fipsModuleId] : [],
      },
      properties: [
        { name: 'pqcforge:quantumSafe', value: String(isQuantumSafe) },
        { name: 'pqcforge:cnsa20Approved', value: String(Boolean(oidInfo?.cnsa20Approved || asset.cnsa20Approved)) },
        { name: 'pqcforge:location', value: String(asset.location || 'tls-ingress') },
      ],
    };
  });

  const total = components.length;
  const quantumSafeCount = components.filter(
    (c) => c.cryptoProperties.algorithmProperties.nistQuantumSecurityLevel > 0
  ).length;
  const cnsaApprovedCount = components.filter(
    (c) => c.properties.find((p) => p.name === 'pqcforge:cnsa20Approved')?.value === 'true'
  ).length;

  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: {
        components: [
          {
            type: 'application',
            name: 'PQCForge CBOM Compiler',
            version: '1.0.0',
          },
        ],
      },
      component: {
        type: 'application',
        name: profile.name,
        version: '1.0.0',
        'bom-ref': profile.cbomRef || `cbom:${profile.slug}:prod:system:root`,
      },
    },
    components,
    summary: {
      totalAssets: total,
      quantumSafeAssets: quantumSafeCount,
      vulnerableAssets: total - quantumSafeCount,
      cnsa20ApprovedAssets: cnsaApprovedCount,
      pqcReadinessPercent: total === 0 ? 0 : Math.round((quantumSafeCount / total) * 100),
    },
  };
}

export function analyzeInboundCbom(bomJson) {
  if (!bomJson || bomJson.bomFormat !== 'CycloneDX' || !Array.isArray(bomJson.components)) {
    return { valid: false, error: 'Payload must be a CycloneDX JSON document with a components array' };
  }
  const cryptoAssets = bomJson.components.filter((c) => c.type === 'cryptographic-asset' || c.cryptoProperties);
  const findings = [];
  let safeCount = 0;

  for (const comp of cryptoAssets) {
    const props = comp.cryptoProperties || {};
    const algProps = props.algorithmProperties || {};
    const oidInfo = props.oid ? PQC_OID_REGISTRY[props.oid] : null;
    const pqLevel = Number(algProps.nistQuantumSecurityLevel ?? oidInfo?.pqLevel ?? 0);
    const isSafe = pqLevel > 0;
    if (isSafe) {
      safeCount += 1;
    } else {
      findings.push({
        bomRef: comp['bom-ref'] || comp.name,
        name: comp.name,
        oid: props.oid || null,
        severity: oidInfo?.classicalBits < 112 ? 'CRITICAL' : 'HIGH',
        remediation: `Replace ${comp.name} with NIST FIPS 203/204/205 or AES-256/SHA-384 equivalent`,
      });
    }
  }

  return {
    valid: true,
    specVersion: bomJson.specVersion || 'unknown',
    totalCryptoAssets: cryptoAssets.length,
    quantumSafeAssets: safeCount,
    vulnerableAssets: cryptoAssets.length - safeCount,
    pqcReadinessPercent: cryptoAssets.length === 0 ? 0 : Math.round((safeCount / cryptoAssets.length) * 100),
    findings,
  };
}

/**
 * Cryptographic Incident & Key-Compromise Studio.
 */
export function evaluatePqcIncident(input = {}) {
  const type = String(input.incidentType || 'QUANTUM_DOWNGRADE_ATTACK').toUpperCase();
  const severity = String(input.severity || 'HIGH').toUpperCase();
  const occurredAtMs = input.occurredAt ? new Date(input.occurredAt).getTime() : Date.now();
  const affectedCerts = BigInt(Math.max(1, Number(input.affectedCertificates || 250)));
  const annualTurnoverUsd = BigInt(Math.max(0, Math.round(Number(input.annualTurnoverUsd || 50_000_000))));

  const deadlines = {
    emergencyRevocation1h: new Date(occurredAtMs + 3_600_000).toISOString(),
    nis2DoraEarlyWarning24h: new Date(occurredAtMs + 86_400_000).toISOString(),
    csirtFullReport72h: new Date(occurredAtMs + 3 * 86_400_000).toISOString(),
    reKeyingRootCause30d: new Date(occurredAtMs + 30 * 86_400_000).toISOString(),
  };

  const nis2DoraCap = (annualTurnoverUsd * BigInt(2)) / BigInt(100);
  const statutoryFloor = BigInt(10_800_000);
  const regExposure = severity === 'CRITICAL' ? (nis2DoraCap > statutoryFloor ? nis2DoraCap : statutoryFloor) : statutoryFloor / BigInt(2);
  const emergencyRekeyCost = affectedCerts * BigInt(420);
  const totalExposureUsd = regExposure + emergencyRekeyCost;

  const mandatoryActions = [
    'Trigger Emergency Algorithm-Swap / CRL-OCSP Revocation Kill-Switch',
    'Isolate compromised HSM partition or CA signing key',
    'Issue NIS2/DORA 24h Early Warning & preserve tamper-evident CBOM forensic snapshot',
  ];
  if (type === 'CA_PRIVATE_KEY_COMPROMISE') {
    mandatoryActions.unshift('Revoke subordinate CA & transition trust anchor to ML-DSA-87 dual-signed root');
  }

  return {
    incidentType: type,
    severity,
    occurredAt: new Date(occurredAtMs).toISOString(),
    deadlines,
    mandatoryActions,
    exposureUsd: {
      regulatoryFineExposureUsd: regExposure.toString(),
      emergencyRekeyCostUsd: emergencyRekeyCost.toString(),
      totalExposureUsd: totalExposureUsd.toString(),
    },
  };
}
