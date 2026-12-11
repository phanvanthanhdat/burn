'use strict';

const { canonicalStringify, sha256Hex } = require('./security');

// ---------------------------------------------------------------------------
// 1. ISO/IEC 7812 Luhn PAN Validator, BIN/IIN Network Classifier & Masking
// ---------------------------------------------------------------------------

function luhnCheck(digits) {
  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let d = Number(digits[i]);
    if (shouldDouble) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

function classifyCardNetwork(digits) {
  if (/^4\d{12}(\d{3})?(\d{3})?$/.test(digits)) return 'VISA';
  if (/^(5[1-5]\d{14}|2(22[1-9]|2[3-9]\d|[3-6]\d{2}|7[01]\d|720)\d{12})$/.test(digits)) return 'MASTERCARD';
  if (/^3[47]\d{13}$/.test(digits)) return 'AMEX';
  if (/^(6011\d{12}|65\d{14}|64[4-9]\d{13})$/.test(digits)) return 'DISCOVER';
  if (/^35(2[89]|[3-8]\d)\d{12}$/.test(digits)) return 'JCB';
  if (/^62\d{14,17}$/.test(digits)) return 'UNIONPAY';
  return 'UNKNOWN';
}

function maskPan(raw) {
  const digits = String(raw || '').replace(/[\s-]/g, '');
  if (!/^\d{13,19}$/.test(digits)) return null;
  // PCI-DSS v4.0.1 Req. 3.4.1: max first 6 (BIN) and last 4 digits visible
  const first6 = digits.slice(0, 6);
  const last4 = digits.slice(-4);
  const middle = '*'.repeat(Math.max(3, digits.length - 10));
  return `${first6}${middle}${last4}`;
}

function validatePan(rawPan) {
  const cleaned = String(rawPan || '').replace(/[\s-]/g, '');
  if (!/^\d{13,19}$/.test(cleaned)) {
    return {
      valid: false,
      code: 'PAN_FORMAT_INVALID',
      error: 'PAN must be 13-19 numeric digits (ISO/IEC 7812)',
    };
  }
  const luhnOk = luhnCheck(cleaned);
  if (!luhnOk) {
    return {
      valid: false,
      code: 'PAN_LUHN_INVALID',
      error: 'ISO/IEC 7812 Mod-10 Luhn check digit failed',
    };
  }
  const network = classifyCardNetwork(cleaned);
  return {
    valid: true,
    length: cleaned.length,
    bin6: cleaned.slice(0, 6),
    bin8: cleaned.slice(0, 8),
    last4: cleaned.slice(-4),
    maskedPan: maskPan(cleaned),
    network,
    standard: 'ISO/IEC 7812-1 & PCI-DSS v4.0.1 Req. 3.4.1',
  };
}

function validateMid(rawMid) {
  const cleaned = String(rawMid || '').replace(/[\s-]/g, '').toUpperCase();
  if (!/^[A-Z0-9]{8,16}$/.test(cleaned) || !/\d{6,}/.test(cleaned)) {
    return {
      valid: false,
      code: 'MID_FORMAT_INVALID',
      error: 'Acquirer Merchant ID (MID) must be 8-16 alphanumeric characters with at least 6 digits',
    };
  }
  return {
    valid: true,
    mid: cleaned,
    acquirerPrefix: cleaned.slice(0, 6),
  };
}

function validateAcquirerBin(rawBin) {
  const cleaned = String(rawBin || '').replace(/[\s-]/g, '');
  if (!/^\d{6}(\d{2})?$/.test(cleaned)) {
    return {
      valid: false,
      code: 'BIN_FORMAT_INVALID',
      error: 'ISO/IEC 7812 Acquirer/Issuer BIN must be 6 or 8 numeric digits',
    };
  }
  return {
    valid: true,
    bin: cleaned,
    iso8Digit: cleaned.length === 8,
  };
}

// ---------------------------------------------------------------------------
// 2. PCI-DSS Req. 3.3 / 3.4 Raw Cardholder Data (PAN) & SAD Leak Scanner
// ---------------------------------------------------------------------------

function scanForCardholderData(text) {
  const input = String(text || '');
  const findings = [];

  // 1. Track 1 Magstripe Data (%B<PAN>^<Name>^<YYMM>...) — Strictly prohibited post-auth (Req. 3.3.1)
  if (/%B\d{13,19}\^[^^]{2,26}\^\d{4}/.test(input)) {
    findings.push({
      type: 'SAD_TRACK1_MAGSTRIPE',
      requirement: 'Req. 3.3.1',
      severity: 'CRITICAL',
      detail: 'Unredacted Track-1 magnetic stripe data detected (prohibited post-authorization)',
    });
  }

  // 2. Track 2 Magstripe Data (;<PAN>=<YYMM>...) — Strictly prohibited post-auth (Req. 3.3.1)
  if (/;\d{13,19}=\d{4}/.test(input)) {
    findings.push({
      type: 'SAD_TRACK2_MAGSTRIPE',
      requirement: 'Req. 3.3.1',
      severity: 'CRITICAL',
      detail: 'Unredacted Track-2 magnetic stripe data detected (prohibited post-authorization)',
    });
  }

  // 3. Explicit CVV/CVC/CID/CAV2 or PIN Block — Strictly prohibited post-auth (Req. 3.3.1)
  if (/\b(?:CVV2?|CVC2?|CID|CAV2|PIN_BLOCK)\s*[:=#-]\s*\d{3,4}\b/i.test(input)) {
    findings.push({
      type: 'SAD_CVV_OR_PIN',
      requirement: 'Req. 3.3.1',
      severity: 'CRITICAL',
      detail: 'Explicit CVV/CVC/CID security code or PIN value detected (prohibited post-authorization)',
    });
  }

  // 4. Raw Luhn-Valid Primary Account Number (PAN) (13-19 digits, optionally grouped by space/hyphen)
  const panCandidates = input.match(/(?<!\d)(?:\d[ -]?){13,19}(?!\d)/g) || [];
  let panHits = 0;
  for (const cand of panCandidates) {
    const digits = cand.replace(/[\s-]/g, '');
    if (digits.length >= 13 && digits.length <= 19 && luhnCheck(digits)) {
      const network = classifyCardNetwork(digits);
      if (network !== 'UNKNOWN' || digits.length >= 15) {
        panHits += 1;
      }
    }
  }
  if (panHits > 0) {
    findings.push({
      type: 'RAW_UNMASKED_PAN',
      requirement: 'Req. 3.4.1 / 3.5.1',
      severity: 'CRITICAL',
      count: panHits,
      detail: `${panHits} Luhn-valid raw Primary Account Number(s) detected in unencrypted text`,
    });
  }

  return {
    chdSafe: findings.length === 0,
    findingCount: findings.length,
    findings,
  };
}

// ---------------------------------------------------------------------------
// 3. Deterministic PCI-DSS v4.0.1 Merchant/Service Provider Level & SAQ/ROC Classifier
// ---------------------------------------------------------------------------

function classifyPciScope(input = {}) {
  const entityRole = String(input.entityRole || 'MERCHANT').toUpperCase();
  const annualTxCount = Math.max(0, Number(input.annualTransactions || 0));
  const channel = String(input.channel || 'ECOMMERCE').toUpperCase();
  const storesChd = Boolean(input.storesChd);
  const processesChd = Boolean(input.processesChd);
  const transmitsChd = Boolean(input.transmitsChd);
  const outsourcedIframeOnly = Boolean(input.outsourcedIframeOnly);
  const usesP2peHardware = Boolean(input.usesP2peHardware);
  const priorBreachCompromise = Boolean(input.priorBreachCompromise);

  let level = 'MERCHANT_LEVEL_4';
  let validationInstrument = 'SAQ_D_MERCHANT';
  let requiresQsaRoc = false;
  let requiresQuarterlyAsv = true;
  let scopeReviewCadenceDays = 365;
  let segmentationTestCadenceDays = 365;
  let rationale = [];

  if (entityRole === 'SERVICE_PROVIDER' || entityRole === 'PAYFAC' || entityRole === 'GATEWAY') {
    scopeReviewCadenceDays = 180; // Req. 12.5.2.1: Service Providers every 6 months
    segmentationTestCadenceDays = 180; // Req. 11.4.6: Service Providers every 6 months
    if (annualTxCount >= 300000 || priorBreachCompromise) {
      level = 'SERVICE_PROVIDER_LEVEL_1';
      validationInstrument = 'ROC_AOC_SERVICE_PROVIDER';
      requiresQsaRoc = true;
      rationale.push('Service Provider >= 300,000 annual transactions (or prior compromise) requires annual QSA ROC + AOC');
    } else {
      level = 'SERVICE_PROVIDER_LEVEL_2';
      validationInstrument = 'SAQ_D_SERVICE_PROVIDER';
      requiresQsaRoc = false;
      rationale.push('Service Provider < 300,000 annual transactions eligible for SAQ D-Service Provider + AOC');
    }
    rationale.push('PCI-DSS v4.0.1 Req. 12.5.2.1 & 11.4.6 mandate semi-annual (6-month) scope confirmation and segmentation testing for Service Providers');
  } else {
    if (annualTxCount > 6000000 || priorBreachCompromise) {
      level = 'MERCHANT_LEVEL_1';
      validationInstrument = 'ROC_AOC_MERCHANT';
      requiresQsaRoc = true;
      rationale.push('Merchant > 6,000,000 annual transactions (or prior breach) requires annual QSA/ISA ROC + AOC');
    } else if (annualTxCount >= 1000000) {
      level = 'MERCHANT_LEVEL_2';
    } else if (annualTxCount >= 20000 && channel === 'ECOMMERCE') {
      level = 'MERCHANT_LEVEL_3';
    } else {
      level = 'MERCHANT_LEVEL_4';
    }

    if (!requiresQsaRoc) {
      if (usesP2peHardware && !storesChd && channel === 'CARD_PRESENT') {
        validationInstrument = 'SAQ_P2PE';
        requiresQuarterlyAsv = false;
        rationale.push('PCI-listed P2PE hardware solution with no electronic CHD storage qualifies for SAQ P2PE');
      } else if (outsourcedIframeOnly && !storesChd && !processesChd && !transmitsChd && channel === 'ECOMMERCE') {
        validationInstrument = 'SAQ_A';
        requiresQuarterlyAsv = true; // PCI-DSS v4.0.1 SAQ A now mandates Req. 11.3.2 quarterly ASV & Req. 6.4.3/11.6.1
        rationale.push('Fully outsourced iframe/redirect e-commerce qualifies for SAQ A (v4.0.1 mandates Req. 6.4.3, 11.6.1 & quarterly ASV)');
      } else if (!storesChd && channel === 'ECOMMERCE' && (processesChd || transmitsChd)) {
        validationInstrument = 'SAQ_A_EP';
        requiresQuarterlyAsv = true;
        rationale.push('E-commerce checkout impacting payment-page security (direct-post/JS) requires SAQ A-EP');
      } else if (!storesChd && channel === 'VIRTUAL_TERMINAL') {
        validationInstrument = 'SAQ_C_VT';
        requiresQuarterlyAsv = false;
        rationale.push('Web-based virtual terminal with no electronic CHD storage qualifies for SAQ C-VT');
      } else {
        validationInstrument = 'SAQ_D_MERCHANT';
        requiresQuarterlyAsv = true;
        rationale.push('Merchant storing, processing, or transmitting CHD inside CDE requires full SAQ D-Merchant');
      }
    }
  }

  return {
    entityRole,
    level,
    validationInstrument,
    requiresQsaRoc,
    requiresQuarterlyAsv,
    scopeReviewCadenceDays,
    segmentationTestCadenceDays,
    paymentPageIntegrityRequired: channel === 'ECOMMERCE' || validationInstrument === 'SAQ_A' || validationInstrument === 'SAQ_A_EP' || validationInstrument.startsWith('ROC') || validationInstrument.startsWith('SAQ_D'),
    march2025FutureDatedEffective: true,
    rationale,
  };
}

// ---------------------------------------------------------------------------
// 4. Authoritative 24-Control PCI-DSS v4.0.1 Catalog (12 Requirements + March 2025 Mandates)
// ---------------------------------------------------------------------------

const PCI_V401_CONTROLS = [
  {
    reqId: '1.2.1',
    principalReq: 'Req. 1: Network Security Controls',
    title: 'Network Security Controls (NSC) Configuration & CDE Segmentation Rulesets',
    march2025Mandate: false,
    nonWaivable: false,
    customizedEligible: true,
    defaultApproach: 'DEFINED',
  },
  {
    reqId: '1.3.1',
    principalReq: 'Req. 1: Network Security Controls',
    title: 'Inbound/Outbound CDE Traffic Strictly Restricted to Necessary Ports & Protocols',
    march2025Mandate: false,
    nonWaivable: false,
    customizedEligible: true,
    defaultApproach: 'DEFINED',
  },
  {
    reqId: '2.2.2',
    principalReq: 'Req. 2: Secure Configurations',
    title: 'Vendor Default Accounts & Passwords Eliminated Across All CDE Components',
    march2025Mandate: false,
    nonWaivable: true,
    customizedEligible: false,
    defaultApproach: 'DEFINED',
  },
  {
    reqId: '3.2.1',
    principalReq: 'Req. 3: Protect Account Data',
    title: 'Account Data Storage Minimized with Documented Retention & Quarterly Purge Policy',
    march2025Mandate: true,
    nonWaivable: false,
    customizedEligible: true,
    defaultApproach: 'DEFINED',
  },
  {
    reqId: '3.3.1',
    principalReq: 'Req. 3: Protect Account Data',
    title: 'Zero Post-Authorization Storage of Sensitive Authentication Data (SAD: CVV/Track/PIN)',
    march2025Mandate: false,
    nonWaivable: true,
    customizedEligible: false,
    defaultApproach: 'DEFINED',
  },
  {
    reqId: '3.4.1',
    principalReq: 'Req. 3: Protect Account Data',
    title: 'PAN Masked When Displayed (Maximum First 6 BIN and Last 4 Digits Visible)',
    march2025Mandate: false,
    nonWaivable: false,
    customizedEligible: true,
    defaultApproach: 'DEFINED',
  },
  {
    reqId: '3.5.1.2',
    principalReq: 'Req. 3: Protect Account Data',
    title: 'Disk-Level Encryption Restricted to Removable Media Only; Keyed Crypto/Tokenization for Stored PAN',
    march2025Mandate: true,
    nonWaivable: false,
    customizedEligible: true,
    defaultApproach: 'DEFINED',
  },
  {
    reqId: '4.2.1',
    principalReq: 'Req. 4: Strong Cryptography in Transit',
    title: 'TLS 1.2+/1.3 Strong Cryptography & Trusted Certificates for PAN Over Open Public Networks',
    march2025Mandate: false,
    nonWaivable: true,
    customizedEligible: false,
    defaultApproach: 'DEFINED',
  },
  {
    reqId: '5.4.1',
    principalReq: 'Req. 5: Protect Against Malware',
    title: 'Automated Phishing Detection & Prevention Mechanisms Protecting Personnel',
    march2025Mandate: true,
    nonWaivable: false,
    customizedEligible: true,
    defaultApproach: 'DEFINED',
  },
  {
    reqId: '6.3.2',
    principalReq: 'Req. 6: Secure Systems & Software',
    title: 'Inventory of Bespoke, Custom & Third-Party Software Components (SBOM) Maintained',
    march2025Mandate: true,
    nonWaivable: false,
    customizedEligible: true,
    defaultApproach: 'DEFINED',
  },
  {
    reqId: '6.4.2',
    principalReq: 'Req. 6: Secure Systems & Software',
    title: 'Automated Web Application Firewall (WAF) Deployed in Front of Public-Facing Web Apps',
    march2025Mandate: true,
    nonWaivable: false,
    customizedEligible: true,
    defaultApproach: 'DEFINED',
  },
  {
    reqId: '6.4.3',
    principalReq: 'Req. 6: Secure Systems & Software',
    title: 'Payment-Page Script Authorization, Integrity (SRI/CSP) & Written Business Justification Inventory',
    march2025Mandate: true,
    nonWaivable: true,
    customizedEligible: false,
    defaultApproach: 'DEFINED',
  },
  {
    reqId: '7.2.4',
    principalReq: 'Req. 7: Restrict Access (Least Privilege)',
    title: 'Semi-Annual (6-Month) Review of All User, Admin & Service Account Privileges',
    march2025Mandate: true,
    nonWaivable: false,
    customizedEligible: true,
    defaultApproach: 'DEFINED',
  },
  {
    reqId: '8.3.6',
    principalReq: 'Req. 8: Identify Users & Authenticate',
    title: 'Minimum 12-Character Alphanumeric Password Complexity Enforced Across CDE',
    march2025Mandate: true,
    nonWaivable: false,
    customizedEligible: true,
    defaultApproach: 'DEFINED',
  },
  {
    reqId: '8.4.2',
    principalReq: 'Req. 8: Identify Users & Authenticate',
    title: 'Phishing-Resistant MFA Enforced for ALL Non-Console Access into the CDE (Including Non-Admins)',
    march2025Mandate: true,
    nonWaivable: true,
    customizedEligible: false,
    defaultApproach: 'DEFINED',
  },
  {
    reqId: '9.4.1',
    principalReq: 'Req. 9: Restrict Physical Access',
    title: 'Physical Security, Visitor Logs & Tamper-Evident Media Controls for CDE Facilities',
    march2025Mandate: false,
    nonWaivable: false,
    customizedEligible: true,
    defaultApproach: 'DEFINED',
  },
  {
    reqId: '10.4.1.1',
    principalReq: 'Req. 10: Log & Monitor All Access',
    title: 'Automated SIEM / Log-Analysis Mechanisms Performing Daily Audit Log Reviews',
    march2025Mandate: true,
    nonWaivable: false,
    customizedEligible: true,
    defaultApproach: 'DEFINED',
  },
  {
    reqId: '10.7.2',
    principalReq: 'Req. 10: Log & Monitor All Access',
    title: 'Automated Detection & Alerting of Failures of Critical Security Control Systems',
    march2025Mandate: true,
    nonWaivable: false,
    customizedEligible: true,
    defaultApproach: 'DEFINED',
  },
  {
    reqId: '11.3.1.2',
    principalReq: 'Req. 11: Test Security Regularly',
    title: 'Quarterly Authenticated Internal Vulnerability Scans Performed with Remediation Tracking',
    march2025Mandate: true,
    nonWaivable: false,
    customizedEligible: true,
    defaultApproach: 'DEFINED',
  },
  {
    reqId: '11.3.2',
    principalReq: 'Req. 11: Test Security Regularly',
    title: 'Quarterly External Vulnerability Scans by PCI SSC Approved Scanning Vendor (ASV) Passing CVSS < 4.0',
    march2025Mandate: false,
    nonWaivable: true,
    customizedEligible: false,
    defaultApproach: 'DEFINED',
  },
  {
    reqId: '11.4.6',
    principalReq: 'Req. 11: Test Security Regularly',
    title: 'Annual External/Internal Penetration Testing & CDE Segmentation Verification (6-Mo for Service Providers)',
    march2025Mandate: false,
    nonWaivable: false,
    customizedEligible: true,
    defaultApproach: 'DEFINED',
  },
  {
    reqId: '11.6.1',
    principalReq: 'Req. 11: Test Security Regularly',
    title: 'Change- and Tamper-Detection Mechanism Alerting on Unauthorized Payment-Page HTTP Headers & Scripts (<=7d)',
    march2025Mandate: true,
    nonWaivable: true,
    customizedEligible: false,
    defaultApproach: 'DEFINED',
  },
  {
    reqId: '12.3.1',
    principalReq: 'Req. 12: Support Information Security',
    title: 'Annual Targeted Risk Analysis (TRA) Documented for Every Periodic & Flexible-Frequency Requirement',
    march2025Mandate: true,
    nonWaivable: false,
    customizedEligible: true,
    defaultApproach: 'DEFINED',
  },
  {
    reqId: '12.8.2',
    principalReq: 'Req. 12: Support Information Security',
    title: 'TPSP Written CHD Responsibility Acknowledgement, Shared Responsibility Matrix (12.8.5) & Annual AOC Monitoring',
    march2025Mandate: false,
    nonWaivable: false,
    customizedEligible: true,
    defaultApproach: 'DEFINED',
  },
];

// ---------------------------------------------------------------------------
// 5. Req. 6.4.3 & Req. 11.6.1 Payment-Page Script Integrity & E-Skimming Guard
// ---------------------------------------------------------------------------

function evaluatePaymentPageIntegrity(page, observedSnapshot = {}) {
  const authorizedScripts = Array.isArray(page.authorizedScripts) ? page.authorizedScripts : [];
  const observedScripts = Array.isArray(observedSnapshot.scripts) ? observedSnapshot.scripts : [];
  const expectedHeaders = page.expectedHeaders || {};
  const observedHeaders = observedSnapshot.headers || {};

  const authMap = new Map();
  for (const s of authorizedScripts) {
    authMap.set(String(s.scriptUrl || '').trim().toLowerCase(), s);
  }

  const alerts = [];
  let unauthorizedCount = 0;
  let hashMismatchCount = 0;
  let missingJustificationCount = 0;
  let headerDriftCount = 0;

  // Check inventory hygiene (Req. 6.4.3 written business justification)
  for (const auth of authorizedScripts) {
    if (!auth.businessJustification || String(auth.businessJustification).trim().length < 10) {
      missingJustificationCount += 1;
      alerts.push({
        type: 'MISSING_BUSINESS_JUSTIFICATION',
        requirement: 'Req. 6.4.3',
        severity: 'HIGH',
        scriptUrl: auth.scriptUrl,
        detail: 'Authorized script lacks sufficient written business justification (>= 10 chars)',
      });
    }
    if (!auth.sha384Integrity || !/^sha(256|384|512)-[A-Za-z0-9+/=]{20,}$/.test(String(auth.sha384Integrity))) {
      alerts.push({
        type: 'WEAK_OR_MISSING_SRI_HASH',
        requirement: 'Req. 6.4.3',
        severity: 'HIGH',
        scriptUrl: auth.scriptUrl,
        detail: 'Script lacks valid Subresource Integrity (SRI) digest (sha256-/sha384-/sha512-)',
      });
    }
  }

  // Compare observed live checkout scripts against Req. 6.4.3 authorized inventory
  for (const obs of observedScripts) {
    const key = String(obs.scriptUrl || '').trim().toLowerCase();
    const matched = authMap.get(key);
    if (!matched) {
      unauthorizedCount += 1;
      alerts.push({
        type: 'UNAUTHORIZED_SCRIPT_ESKIMMING',
        requirement: 'Req. 6.4.3 / 11.6.1',
        severity: 'CRITICAL',
        scriptUrl: obs.scriptUrl,
        detail: `Unauthorized script "${obs.scriptUrl}" detected on payment page — possible Magecart e-skimming injection`,
      });
    } else if (
      obs.sha384Integrity &&
      matched.sha384Integrity &&
      String(obs.sha384Integrity).trim() !== String(matched.sha384Integrity).trim()
    ) {
      hashMismatchCount += 1;
      alerts.push({
        type: 'SRI_HASH_TAMPER_DETECTED',
        requirement: 'Req. 6.4.3 / 11.6.1',
        severity: 'CRITICAL',
        scriptUrl: obs.scriptUrl,
        expectedHash: matched.sha384Integrity,
        observedHash: obs.sha384Integrity,
        detail: `Script integrity digest mismatch on "${obs.scriptUrl}" — active DOM/CDN tampering suspected`,
      });
    }
  }

  // Req. 11.6.1 HTTP Security Header Tamper Detection (CSP, HSTS, X-Frame-Options, etc.)
  for (const [headerName, expectedVal] of Object.entries(expectedHeaders)) {
    const lowerName = headerName.toLowerCase();
    let observedVal = null;
    for (const [k, v] of Object.entries(observedHeaders)) {
      if (k.toLowerCase() === lowerName) {
        observedVal = v;
        break;
      }
    }
    if (observedVal === null || observedVal === undefined || String(observedVal).trim() === '') {
      headerDriftCount += 1;
      alerts.push({
        type: 'SECURITY_HEADER_STRIPPED',
        requirement: 'Req. 11.6.1',
        severity: 'CRITICAL',
        header: headerName,
        expectedValue: expectedVal,
        detail: `Payment-page HTTP security header "${headerName}" was stripped or missing`,
      });
    } else if (String(observedVal).trim() !== String(expectedVal).trim()) {
      headerDriftCount += 1;
      alerts.push({
        type: 'SECURITY_HEADER_DRIFT',
        requirement: 'Req. 11.6.1',
        severity: 'HIGH',
        header: headerName,
        expectedValue: expectedVal,
        observedValue: observedVal,
        detail: `Payment-page HTTP header "${headerName}" modified from authorized baseline`,
      });
    }
  }

  // Check Req. 11.6.1 7-day cadence
  const maxCadenceDays = Number(page.checkCadenceDays || 7);
  const lastCheckedMs = observedSnapshot.checkedAt
    ? Date.parse(observedSnapshot.checkedAt)
    : (page.lastCheckedAt ? Date.parse(page.lastCheckedAt) : Date.now());
  const ageDays = Number.isFinite(lastCheckedMs) ? Math.max(0, (Date.now() - lastCheckedMs) / 86400000) : 999;
  const cadenceBreached = ageDays > maxCadenceDays;
  if (cadenceBreached) {
    alerts.push({
      type: 'TAMPER_CHECK_CADENCE_BREACHED',
      requirement: 'Req. 11.6.1',
      severity: 'HIGH',
      ageDays: Number(ageDays.toFixed(1)),
      maxCadenceDays,
      detail: `Payment-page tamper check is ${ageDays.toFixed(1)} days old (exceeds Req. 11.6.1 limit of ${maxCadenceDays} days)`,
    });
  }

  const criticalAlerts = alerts.filter((a) => a.severity === 'CRITICAL').length;
  const status = criticalAlerts > 0
    ? 'TAMPER_ALERT'
    : (alerts.length > 0 ? 'DRIFT_WARNING' : 'VERIFIED_CLEAN');

  return {
    status,
    compliant: alerts.length === 0,
    unauthorizedCount,
    hashMismatchCount,
    missingJustificationCount,
    headerDriftCount,
    cadenceBreached,
    alertCount: alerts.length,
    criticalAlertCount: criticalAlerts,
    alerts,
  };
}

// ---------------------------------------------------------------------------
// 6. Quarterly ASV External Scan (Req. 11.3.2) & Pentest / Segmentation Evaluator
// ---------------------------------------------------------------------------

const ASV_AUTO_FAIL_TYPES = new Set([
  'SQL_INJECTION',
  'XSS_PAYMENT_PAGE',
  'DEFAULT_CREDENTIALS',
  'UNENCRYPTED_CHD',
  'DEPRECATED_TLS_SSL',
  'BACKDOOR_TROJAN',
]);

function evaluateAsvScan(input = {}) {
  const scanType = String(input.scanType || 'QUARTERLY_ASV_EXTERNAL').toUpperCase();
  const findings = Array.isArray(input.findings) ? input.findings : [];
  const blockingFindings = [];
  let maxCvss = 0;

  for (const f of findings) {
    const cvss = Number(f.cvssScore || 0);
    if (cvss > maxCvss) maxCvss = cvss;
    const disputedAccepted = Boolean(f.asvFalsePositiveAccepted);
    const autoFailType = String(f.autoFailCategory || '').toUpperCase();
    const isAutoFail = ASV_AUTO_FAIL_TYPES.has(autoFailType);
    // PCI SSC ASV Program Guide: CVSS >= 4.0 OR Automatic Failure Condition fails scan unless formally disputed & accepted by ASV
    if (!disputedAccepted && (cvss >= 4.0 || isAutoFail)) {
      blockingFindings.push({
        cveId: f.cveId || f.id || 'UNASSIGNED',
        host: f.host || 'cde-edge',
        cvssScore: cvss,
        autoFailCategory: isAutoFail ? autoFailType : null,
        reason: isAutoFail
          ? `PCI SSC ASV Automatic Failure (${autoFailType})`
          : `CVSS v3.1 score ${cvss.toFixed(1)} >= 4.0 threshold`,
      });
    }
  }

  const scanDateMs = input.scanDate ? Date.parse(input.scanDate) : Date.now();
  const ageDays = Number.isFinite(scanDateMs) ? Math.max(0, (Date.now() - scanDateMs) / 86400000) : 0;
  const maxValidDays = scanType === 'QUARTERLY_ASV_EXTERNAL' || scanType === 'QUARTERLY_INTERNAL_AUTH'
    ? 90
    : (scanType === 'SEGMENTATION_TEST_SP' ? 180 : 365);
  const expired = ageDays > maxValidDays;

  const passed = blockingFindings.length === 0 && !expired;
  const status = blockingFindings.length > 0
    ? 'ASV_FAIL'
    : (expired ? 'SCAN_EXPIRED' : 'ASV_PASS');

  return {
    scanType,
    status,
    passed,
    maxCvss: Number(maxCvss.toFixed(1)),
    totalFindings: findings.length,
    blockingCount: blockingFindings.length,
    blockingFindings,
    ageDays: Number(ageDays.toFixed(1)),
    maxValidDays,
    expired,
    nextDueAt: new Date((Number.isFinite(scanDateMs) ? scanDateMs : Date.now()) + maxValidDays * 86400000).toISOString(),
  };
}

// ---------------------------------------------------------------------------
// 7. Req. 12.3.1 Targeted Risk Analysis (TRA) & Card-Brand Fine Exposure Engine
// ---------------------------------------------------------------------------

function scoreTargetedRiskAnalysis(input = {}) {
  const likelihood = Math.min(5, Math.max(1, Math.round(Number(input.likelihood || 3))));
  const impact = Math.min(5, Math.max(1, Math.round(Number(input.impact || 3))));
  const cdeExposureFactor = Math.min(3, Math.max(1, Number(input.cdeExposureFactor || 1)));
  const rawScore = likelihood * impact;
  const weightedScore = Math.min(75, Math.round(rawScore * cdeExposureFactor));

  let tier = 'LOW';
  let maxAllowedCadenceDays = 90;
  let remediationSlaDays = 180;
  if (rawScore >= 20 || weightedScore >= 45) {
    tier = 'CRITICAL';
    maxAllowedCadenceDays = 1;
    remediationSlaDays = 15;
  } else if (rawScore >= 12 || weightedScore >= 25) {
    tier = 'HIGH';
    maxAllowedCadenceDays = 7;
    remediationSlaDays = 30;
  } else if (rawScore >= 6 || weightedScore >= 12) {
    tier = 'MODERATE';
    maxAllowedCadenceDays = 30;
    remediationSlaDays = 90;
  }

  // Exact BigInt integer-cent annual card-brand non-compliance fine + card reissuance exposure
  // Visa/MC non-compliance fines: $5,000/mo (LOW), $25,000/mo (MODERATE), $50,000/mo (HIGH), $100,000/mo (CRITICAL)
  const monthlyFineMapCents = {
    LOW: 500000n,
    MODERATE: 2500000n,
    HIGH: 5000000n,
    CRITICAL: 10000000n,
  };
  const monthsExposed = BigInt(Math.min(12, Math.max(1, Math.round(Number(input.monthsExposed || 3)))));
  const exposedCards = BigInt(Math.max(0, Math.round(Number(input.exposedCardCount || 0))));
  const cardReissuanceCostPerCardCents = 1500n; // $15.00/card Visa/MC issuer recovery average
  const fineExposureCents = monthlyFineMapCents[tier] * monthsExposed;
  const reissuanceExposureCents = exposedCards * cardReissuanceCostPerCardCents;
  const totalExposureCents = fineExposureCents + reissuanceExposureCents;

  const proposedCadenceDays = Math.max(1, Math.round(Number(input.proposedCadenceDays || maxAllowedCadenceDays)));
  const cadenceJustified = proposedCadenceDays <= maxAllowedCadenceDays;

  return {
    likelihood,
    impact,
    cdeExposureFactor,
    rawScore,
    weightedScore,
    tier,
    proposedCadenceDays,
    maxAllowedCadenceDays,
    cadenceJustified,
    remediationSlaDays,
    fineExposureCents: fineExposureCents.toString(),
    reissuanceExposureCents: reissuanceExposureCents.toString(),
    totalExposureCents: totalExposureCents.toString(),
    totalExposureUsd: formatCentsToUsd(totalExposureCents),
  };
}

function formatCentsToUsd(centsBigInt) {
  const val = BigInt(centsBigInt || 0n);
  const sign = val < 0n ? '-' : '';
  const abs = val < 0n ? -val : val;
  const dollars = abs / 100n;
  const cents = abs % 100n;
  return `${sign}$${dollars.toString()}.${cents.toString().padStart(2, '0')}`;
}

// ---------------------------------------------------------------------------
// 8. Req. 12.8 Third-Party Service Provider (TPSP) AOC & Responsibility Linter
// ---------------------------------------------------------------------------

function evaluateTpspCompliance(tpsp = {}) {
  const issues = [];
  const nowMs = Date.now();
  const aocExpiryMs = tpsp.aocExpiresAt ? Date.parse(tpsp.aocExpiresAt) : NaN;
  const aocExpired = !Number.isFinite(aocExpiryMs) || aocExpiryMs < nowMs;
  const daysUntilExpiry = Number.isFinite(aocExpiryMs)
    ? Math.floor((aocExpiryMs - nowMs) / 86400000)
    : -999;

  if (!tpsp.writtenChdAcknowledgement) {
    issues.push({
      requirement: 'Req. 12.8.2',
      severity: 'CRITICAL',
      detail: 'Missing written TPSP acknowledgement of responsibility for security of CHD possessed/stored/processed/transmitted',
    });
  }
  if (!tpsp.responsibilityMatrixDocumented) {
    issues.push({
      requirement: 'Req. 12.8.5',
      severity: 'HIGH',
      detail: 'Shared Responsibility Matrix (Merchant vs TPSP per PCI requirement) not documented',
    });
  }
  if (aocExpired) {
    issues.push({
      requirement: 'Req. 12.8.4',
      severity: 'CRITICAL',
      detail: 'TPSP PCI-DSS Attestation of Compliance (AOC) is missing or expired',
    });
  } else if (daysUntilExpiry <= 30) {
    issues.push({
      requirement: 'Req. 12.8.4',
      severity: 'MODERATE',
      detail: `TPSP AOC expires within ${daysUntilExpiry} days — renewal collection required`,
    });
  }

  const criticalCount = issues.filter((i) => i.severity === 'CRITICAL').length;
  return {
    compliant: criticalCount === 0 && !issues.some((i) => i.severity === 'HIGH'),
    aocExpired,
    daysUntilExpiry,
    criticalCount,
    issueCount: issues.length,
    issues,
  };
}

// ---------------------------------------------------------------------------
// 9. PCI-DSS v4.0.1 AOC & ROC Readiness Dossier Compiler
// ---------------------------------------------------------------------------

function compileAocDossier(cde, controls, pages, scans, tras, tpsps, waivers) {
  const totalControls = controls.length;
  const metControls = controls.filter((c) => c.status === 'IN_PLACE' || c.status === 'NOT_APPLICABLE').length;
  const march2025Controls = controls.filter((c) => c.march2025Mandate);
  const march2025Met = march2025Controls.filter((c) => c.status === 'IN_PLACE' || c.status === 'NOT_APPLICABLE').length;

  const readinessBps = totalControls > 0 ? (BigInt(metControls) * 10000n) / BigInt(totalControls) : 0n;
  const readinessPct = `${(readinessBps / 100n).toString()}.${(readinessBps % 100n).toString().padStart(2, '0')}`;
  const march2025Bps = march2025Controls.length > 0
    ? (BigInt(march2025Met) * 10000n) / BigInt(march2025Controls.length)
    : 10000n;
  const march2025Pct = `${(march2025Bps / 100n).toString()}.${(march2025Bps % 100n).toString().padStart(2, '0')}`;

  const totalFineExposureCents = tras.reduce(
    (acc, t) => acc + BigInt((t.scoring && t.scoring.totalExposureCents) || '0'),
    0n
  );

  const dossier = {
    schema: 'PCI-SSC-DSS-v4.0.1-AOC-2026.1',
    standard: 'PCI-DSS v4.0.1 (including March 31, 2025 Future-Dated Requirements)',
    generatedAt: new Date().toISOString(),
    cde: {
      id: cde.id,
      name: cde.name,
      cdeScope: cde.cdeScope,
      mid: cde.mid,
      acquirerBin: cde.acquirerBin,
      entityRole: cde.entityRole,
      level: cde.classification.level,
      validationInstrument: cde.classification.validationInstrument,
      requiresQsaRoc: cde.classification.requiresQsaRoc,
      aocStatus: cde.aocStatus,
      aocExpiresAt: cde.aocExpiresAt || null,
    },
    readiness: {
      totalControls,
      metControls,
      openControls: totalControls - metControls,
      readinessPct,
      march2025Total: march2025Controls.length,
      march2025Met,
      march2025Pct,
    },
    paymentPageIntegrity: {
      monitoredPages: pages.length,
      cleanPages: pages.filter((p) => p.lastEvaluation && p.lastEvaluation.compliant).length,
      tamperAlertPages: pages.filter((p) => p.lastEvaluation && p.lastEvaluation.status === 'TAMPER_ALERT').length,
    },
    asvAndPentesting: {
      totalScans: scans.length,
      passingAsvScans: scans.filter((s) => s.scanType === 'QUARTERLY_ASV_EXTERNAL' && s.evaluation && s.evaluation.passed).length,
      failingScans: scans.filter((s) => s.evaluation && !s.evaluation.passed).length,
    },
    targetedRiskAnalyses: {
      totalTras: tras.length,
      approvedTras: tras.filter((t) => t.status === 'APPROVED').length,
      aggregateExposureCents: totalFineExposureCents.toString(),
      aggregateExposureUsd: formatCentsToUsd(totalFineExposureCents),
    },
    thirdPartyServiceProviders: {
      totalTpsps: tpsps.length,
      compliantTpsps: tpsps.filter((t) => t.compliance && t.compliance.compliant).length,
      expiredAocTpsps: tpsps.filter((t) => t.compliance && t.compliance.aocExpired).length,
    },
    compensatingControlWaivers: {
      total: waivers.length,
      approved: waivers.filter((w) => w.status === 'APPROVED').length,
    },
    controls: controls.map((c) => ({
      reqId: c.reqId,
      principalReq: c.principalReq,
      status: c.status,
      approach: c.approach,
      march2025Mandate: c.march2025Mandate,
      evidenceRef: c.evidenceRef || null,
    })),
  };

  const canonicalDigest = sha256Hex(canonicalStringify(dossier));
  return { ...dossier, canonicalDigest };
}

module.exports = {
  PCI_V401_CONTROLS,
  luhnCheck,
  classifyCardNetwork,
  maskPan,
  validatePan,
  validateMid,
  validateAcquirerBin,
  scanForCardholderData,
  classifyPciScope,
  evaluatePaymentPageIntegrity,
  evaluateAsvScan,
  scoreTargetedRiskAnalysis,
  formatCentsToUsd,
  evaluateTpspCompliance,
  compileAocDossier,
};
