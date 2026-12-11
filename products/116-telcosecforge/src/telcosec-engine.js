'use strict';

const TELCO_REGIONS = [
  'UK_OFCOM_TSA',
  'EU_NIS2_5G_TELECOM',
  'US_FCC_CPNI_BGP',
  'NORDIC_BALTIC_5G',
  'APAC_TELECOM_CORE',
  'GLOBAL_SUBSEA_TRANSIT',
];

const REGULATORS = [
  'UK_OFCOM_TSA_2021',
  'EU_NIS2_ENISA_5G',
  'US_FCC_PSHSB_EB',
  'DE_BNETZA_BSI',
  'FR_ARCEP_ANSSI',
  'JP_MIC_TELECOM',
];

// Official 3GPP E.212 Mobile Country Code (MCC) reference catalog
const KNOWN_MCC_CATALOG = {
  '234': { country: 'United Kingdom', region: 'UK_OFCOM_TSA' },
  '235': { country: 'United Kingdom', region: 'UK_OFCOM_TSA' },
  '262': { country: 'Germany', region: 'EU_NIS2_5G_TELECOM' },
  '208': { country: 'France', region: 'EU_NIS2_5G_TELECOM' },
  '204': { country: 'Netherlands', region: 'EU_NIS2_5G_TELECOM' },
  '240': { country: 'Sweden', region: 'NORDIC_BALTIC_5G' },
  '244': { country: 'Finland', region: 'NORDIC_BALTIC_5G' },
  '310': { country: 'United States', region: 'US_FCC_CPNI_BGP' },
  '311': { country: 'United States', region: 'US_FCC_CPNI_BGP' },
  '312': { country: 'United States', region: 'US_FCC_CPNI_BGP' },
  '313': { country: 'United States', region: 'US_FCC_CPNI_BGP' },
  '440': { country: 'Japan', region: 'APAC_TELECOM_CORE' },
  '452': { country: 'Vietnam', region: 'APAC_TELECOM_CORE' },
  '525': { country: 'Singapore', region: 'APAC_TELECOM_CORE' },
  '505': { country: 'Australia', region: 'APAC_TELECOM_CORE' },
};

const TELCO_NETWORK_DOMAINS = {
  TIER1_NATIONAL_5G_MNO: {
    label: 'Tier-1 National 5G Standalone (SA) Mobile Network Operator (MNO)',
    statuteRef: 'UK TSA 2021 Tier 1 / EU 5G Cybersecurity Toolbox / 3GPP TS 33.501 / EU NIS2 Essential',
    criticalInfra: true,
    defaultDailyOutageLossUsd: 650000,
    defaultOutageDays: 3,
    capacityUnit: 'Gbps',
  },
  REGIONAL_FIBER_ISP_TRANSIT: {
    label: 'Regional Fiber Broadband ISP, IXP & BGP Transit Carrier',
    statuteRef: 'UK TSA 2021 Tier 2 / US FCC BGP RPKI / MANRS / EU NIS2 Telecom',
    criticalInfra: true,
    defaultDailyOutageLossUsd: 280000,
    defaultOutageDays: 2,
    capacityUnit: 'Gbps',
  },
  MVNO_ROAMING_CARRIER: {
    label: 'Full MVNO & International SS7 / Diameter / 5G SEPP Roaming Hub',
    statuteRef: 'GSMA FS.11 & FS.19 / UK TSA 2021 / US FCC CPNI 47 CFR Part 64',
    criticalInfra: true,
    defaultDailyOutageLossUsd: 210000,
    defaultOutageDays: 2,
    capacityUnit: 'Gbps',
  },
  PRIVATE_5G_CAMPUS_OT: {
    label: 'Enterprise Private 5G Standalone (Campus / Port / Manufacturing) Network',
    statuteRef: 'EU 5G Toolbox / 3GPP TS 33.501 / EU NIS2 / UK TSA Tier 3',
    criticalInfra: false,
    defaultDailyOutageLossUsd: 165000,
    defaultOutageDays: 2,
    capacityUnit: 'Gbps',
  },
  VOIP_UCAAS_CPAAS_CARRIER: {
    label: 'VoIP / SIP Trunking / UCaaS / CPaaS & Emergency 999/911 Carrier',
    statuteRef: 'US FCC CPNI 47 CFR §64.2011 / STIR-SHAKEN / UK TSA Emergency Services',
    criticalInfra: true,
    defaultDailyOutageLossUsd: 240000,
    defaultOutageDays: 2,
    capacityUnit: 'Gbps',
  },
  SUBSEA_WHOLESALE_BACKBONE: {
    label: 'Subsea Cable Landing Station & International Wholesale Optical/IP Backbone',
    statuteRef: 'EU NIS2 Essential / UK TSA 2021 Tier 1 / US FCC Team Telecom',
    criticalInfra: true,
    defaultDailyOutageLossUsd: 540000,
    defaultOutageDays: 4,
    capacityUnit: 'Gbps',
  },
};

// 12 Mandatory UK TSA 2021, EU 5G Toolbox / NIS2 & US FCC CPNI / BGP RPKI Controls
const TELCO_SEC_CONTROLS_TEMPLATE = [
  {
    code: 'TELCO-TSA-1',
    pillar: 'CORE_PROTECTION',
    title: 'UK TSA Reg. 3 — Protection of Core Network Functions (5GC / IMS / HSS / UDM) & Dedicated Management Plane Isolation',
    standardRef: 'UK TSA 2021 / ECSR 2022 Reg. 3 / Ofcom Code of Practice §2',
    mandatory: true,
  },
  {
    code: 'TELCO-TSA-2',
    pillar: 'CORE_PROTECTION',
    title: 'UK TSA Reg. 4 — Privileged Access Workstations (PAW), Phishing-Resistant MFA & Offshore Core Admin Restrictions',
    standardRef: 'ECSR 2022 Reg. 4 / Ofcom CoP §2.26 / EU NIS2 Art. 21(2)(i)',
    mandatory: true,
  },
  {
    code: 'TELCO-HRV-1',
    pillar: 'HRV_SUPPLY_CHAIN',
    title: 'EU 5G Toolbox & UK TSA Designated Vendor Direction — 0% High-Risk Vendor (HRV) Core Ban & <=35% Access/RAN Cap',
    standardRef: 'EU 5G Toolbox SM03 / UK TSA s.105Z1 / Ofcom HRV Direction',
    mandatory: true,
  },
  {
    code: 'TELCO-HRV-2',
    pillar: 'HRV_SUPPLY_CHAIN',
    title: 'US FCC Secure & Trusted Communications Networks Act (Covered List) Rip-and-Replace Verification & Signed Firmware SBOM',
    standardRef: '47 U.S.C. §1601 / FCC Covered List / EU NIS2 Art. 21(2)(d)',
    mandatory: true,
  },
  {
    code: 'TELCO-BGP-1',
    pillar: 'BGP_RPKI_ROUTING',
    title: 'BGP Routing Security — RPKI ROA Publication (>=95% Originated Prefixes), ROV Drop-Invalid & IRR Route Filtering (MANRS)',
    standardRef: 'RFC 6811 / RFC 8205 / MANRS / FCC BGP Security Rulemaking',
    mandatory: true,
  },
  {
    code: 'TELCO-BGP-2',
    pillar: 'BGP_RPKI_ROUTING',
    title: 'Inter-AS eBGP Peering Hardening — GTSM (RFC 5082 TTL Security), TCP-AO/MD5 Session Auth & Strict Max-Prefix Guard',
    standardRef: 'RFC 5082 / RFC 5925 / NIST SP 800-189 Resilient Interdomain Routing',
    mandatory: true,
  },
  {
    code: 'TELCO-SIG-1',
    pillar: 'SIGNALING_FIREWALL',
    title: 'GSMA FS.11 / FS.19 SS7 (MAP/CAP) & Diameter (S6a/Ro) Signaling Firewall Active (Location-Track & SMS-Intercept Blocking)',
    standardRef: 'GSMA FS.11 / GSMA FS.19 / UK TSA CoP §3 Signaling Security',
    mandatory: true,
  },
  {
    code: 'TELCO-SIG-2',
    pillar: 'SIGNALING_FIREWALL',
    title: '3GPP TS 33.501 5G Service-Based Architecture (SBA) Security Edge Protection Proxy (SEPP) & TLS 1.3 mTLS Inter-PLMN Roaming',
    standardRef: '3GPP TS 33.501 / GSMA FS.36 / EU 5G Toolbox TM03',
    mandatory: true,
  },
  {
    code: 'TELCO-MON-1',
    pillar: 'MONITOR_PATCH',
    title: 'UK TSA Reg. 6 — Continuous 24/7 Telecom SOC, Signaling & BGP Hijack Telemetry & 13-Month Immutable Security Log Retention',
    standardRef: 'ECSR 2022 Reg. 6 / Ofcom CoP §2.50 (13-Month Log Retention)',
    mandatory: true,
  },
  {
    code: 'TELCO-MON-2',
    pillar: 'MONITOR_PATCH',
    title: 'UK TSA 14-Day Internet-Facing Edge/Signaling CVE & 30-Day Core Network Element KEV Patching SLA',
    standardRef: 'Ofcom CoP §2.18 (14-Day Patch Rule) / CISA KEV Directive',
    mandatory: true,
  },
  {
    code: 'TELCO-INC-1',
    pillar: 'INCIDENT_RESILIENCE',
    title: '24-Hour Ofcom TSA / EU NIS2 CSIRT Early Warning & 7-Business-Day US FCC CPNI (47 CFR §64.2011) Breach Notification',
    standardRef: 'UK TSA s.105K / EU NIS2 Art. 23 / 47 CFR §64.2011 (FCC CPNI)',
    mandatory: true,
  },
  {
    code: 'TELCO-INC-2',
    pillar: 'INCIDENT_RESILIENCE',
    title: 'Emergency Calling (999/112/911) & Lawful Interception (LI/CALEA) Resilience + Air-Gapped Out-of-Band Core Recovery',
    standardRef: 'UK TSA Reg. 8 / FCC 47 CFR §9.10 (911) / CALEA / ETSI TS 102 232',
    mandatory: true,
  },
];

const AUDIT_STAGES = [
  'UK_TSA_COP_ANNUAL_AUDIT',
  'EU_5G_HRV_CAP_ASSESSMENT',
  'BGP_RPKI_MANRS_ATTESTATION',
  'SS7_DIAMETER_5G_PEN_TEST',
  'FCC_CPNI_ANNUAL_CERTIFICATION',
];

const INCIDENT_CATEGORIES = [
  'BGP_HIJACK_OR_ROUTE_LEAK',
  'SS7_DIAMETER_SUBSCRIBER_INTERCEPT',
  'FIVE_G_CORE_SBA_COMPROMISE',
  'CPNI_SUBSCRIBER_DATA_BREACH',
  'LAWFUL_INTERCEPT_NODE_TAMPER',
  'EMERGENCY_999_911_CYBER_OUTAGE',
];

// Official IANA 32-Bit Autonomous System Number (ASN) Validator
// Accepts: AS15169, 15169, AS4200000000, or RFC 5396 ASDOT (e.g. 1.100 -> 65636)
function validateAsn(raw) {
  const trimmed = String(raw || '').trim().toUpperCase();
  if (!trimmed) {
    return { valid: false, normalized: '', reason: 'ASN is required (e.g. AS2856, AS3320, AS7018, or AS19679)' };
  }
  const body = trimmed.startsWith('AS') ? trimmed.slice(2) : trimmed;
  let asnNum = null;

  if (/^\d+$/.test(body)) {
    asnNum = Number(body);
  } else if (/^\d+\.\d+$/.test(body)) {
    const [hiStr, loStr] = body.split('.');
    const hi = Number(hiStr);
    const lo = Number(loStr);
    if (hi >= 0 && hi <= 65535 && lo >= 0 && lo <= 65535) {
      asnNum = hi * 65536 + lo;
    }
  }

  if (!Number.isInteger(asnNum) || asnNum < 0 || asnNum > 4294967295) {
    return {
      valid: false,
      normalized: trimmed,
      reason: 'IANA ASN must be a valid 32-bit integer (1..4294967294) or RFC 5396 ASDOT notation',
    };
  }

  if (asnNum === 0 || asnNum === 23456 || asnNum === 65535 || asnNum === 4294967295) {
    return {
      valid: false,
      normalized: `AS${asnNum}`,
      asnNumber: asnNum,
      reason: `AS${asnNum} is IANA-reserved (AS0, AS23456 AS_TRANS, AS65535, or AS4294967295)`,
    };
  }

  let allocation = 'PUBLIC_32BIT';
  let isPublicRoutable = true;
  if ((asnNum >= 64512 && asnNum <= 65534) || (asnNum >= 4200000000 && asnNum <= 4294967294)) {
    allocation = 'PRIVATE_RFC6996';
    isPublicRoutable = false;
  } else if ((asnNum >= 64496 && asnNum <= 64511) || (asnNum >= 65536 && asnNum <= 65551)) {
    allocation = 'DOCUMENTATION_RFC5398';
    isPublicRoutable = false;
  } else if (asnNum <= 64495) {
    allocation = 'PUBLIC_16BIT';
  }

  return {
    valid: true,
    normalized: `AS${asnNum}`,
    asnNumber: asnNum,
    allocation,
    isPublicRoutable,
  };
}

// Official 3GPP TS 23.003 E.212 PLMN ID (MCC-MNC) Validator
// Format: NNN-NN or NNN-NNN (e.g. 234-15 UK, 262-01 DE, 310-410 US)
function validatePlmnId(raw) {
  const trimmed = String(raw || '').trim();
  const match = trimmed.match(/^(\d{3})-?(\d{2,3})$/);
  if (!match) {
    return {
      valid: false,
      normalized: trimmed,
      reason: '3GPP PLMN ID must match MCC-MNC format (3-digit MCC + 2 or 3-digit MNC, e.g. 234-15 or 310-410)',
    };
  }
  const mcc = match[1];
  const mnc = match[2];
  const mccNum = Number(mcc);
  if (mccNum < 200 || mccNum > 799) {
    return {
      valid: false,
      normalized: `${mcc}-${mnc}`,
      reason: `MCC "${mcc}" is outside ITU-T E.212 valid geographic range (200-799)`,
    };
  }
  if (/^0+$/.test(mnc) && mnc.length === 3 && mccNum !== 310) {
    return {
      valid: false,
      normalized: `${mcc}-${mnc}`,
      reason: `MNC "${mnc}" cannot be all zeroes for non-US MCC ${mcc}`,
    };
  }
  const catalog = KNOWN_MCC_CATALOG[mcc] || null;
  return {
    valid: true,
    normalized: `${mcc}-${mnc}`,
    mcc,
    mnc,
    country: catalog ? catalog.country : 'ITU-T E.212 Assigned Country',
    suggestedRegion: catalog ? catalog.region : 'EU_NIS2_5G_TELECOM',
  };
}

// Official US FCC 10-Digit Registration Number (FRN) / UK Ofcom Provider ID / EU NRA ID Validator
function validateFccFrn(raw) {
  const trimmed = String(raw || '').trim().toUpperCase();
  const ofcomMatch = trimmed.match(/^OFCOM-UK-(\d{4,6})$/);
  if (ofcomMatch) {
    if (/^0+$/.test(ofcomMatch[1])) {
      return { valid: false, normalized: trimmed, reason: 'Ofcom UK Provider numeric suffix cannot be all zeroes' };
    }
    return {
      valid: true,
      normalized: trimmed,
      formatted: trimmed,
      regime: 'UK_OFCOM_TSA',
      jurisdiction: 'UK',
    };
  }
  const euMatch = trimmed.match(/^EU-NRA-([A-Z]{2})-(\d{4})$/);
  if (euMatch) {
    if (euMatch[2] === '0000') {
      return { valid: false, normalized: trimmed, reason: 'EU NRA numeric suffix 0000 is invalid' };
    }
    return {
      valid: true,
      normalized: trimmed,
      formatted: trimmed,
      regime: 'EU_NIS2_5G_TELECOM',
      jurisdiction: euMatch[1],
    };
  }
  const digits = trimmed.replace(/[\s-]+/g, '');
  if (!/^00\d{8}$/.test(digits)) {
    return {
      valid: false,
      normalized: digits,
      reason: 'US FCC FRN must be 10 numeric digits starting with 00 (e.g. 0004963088), or OFCOM-UK-NNNN, or EU-NRA-CC-NNNN',
    };
  }
  if (digits === '0000000000') {
    return {
      valid: false,
      normalized: digits,
      reason: 'FCC FRN 0000000000 is reserved/invalid',
    };
  }
  return {
    valid: true,
    normalized: digits,
    formatted: `${digits.slice(0, 4)}-${digits.slice(4, 7)}-${digits.slice(7, 10)}`,
    regime: 'US_FCC_CPNI_BGP',
    jurisdiction: 'US',
  };
}

function classifyTelcoNetworkScope(input) {
  const networkDomain = String(input.networkDomain || 'TIER1_NATIONAL_5G_MNO').toUpperCase();
  const domainMeta = TELCO_NETWORK_DOMAINS[networkDomain] || TELCO_NETWORK_DOMAINS.TIER1_NATIONAL_5G_MNO;

  const telcoRegionRaw = String(input.telcoRegion || 'UK_OFCOM_TSA').toUpperCase();
  const telcoRegion = TELCO_REGIONS.includes(telcoRegionRaw) ? telcoRegionRaw : 'UK_OFCOM_TSA';
  const regulatorRaw = String(input.leadRegulator || 'UK_OFCOM_TSA_2021').toUpperCase();
  const leadRegulator = REGULATORS.includes(regulatorRaw) ? regulatorRaw : 'UK_OFCOM_TSA_2021';

  const relevantTurnoverMillionsUsd =
    Number.isFinite(Number(input.relevantTurnoverMillionsUsd)) && Number(input.relevantTurnoverMillionsUsd) >= 0
      ? Number(Number(input.relevantTurnoverMillionsUsd).toFixed(2))
      : 1450;

  const subscriberCount =
    Number.isFinite(Number(input.subscriberCount)) && Number(input.subscriberCount) >= 0
      ? Math.round(Number(input.subscriberCount))
      : 4200000;

  const hrvRanSharePct =
    Number.isFinite(Number(input.hrvRanSharePct)) && Number(input.hrvRanSharePct) >= 0
      ? Number(Number(input.hrvRanSharePct).toFixed(1))
      : 0;

  const hrvCoreSharePct =
    Number.isFinite(Number(input.hrvCoreSharePct)) && Number(input.hrvCoreSharePct) >= 0
      ? Number(Number(input.hrvCoreSharePct).toFixed(1))
      : 0;

  const rpkiRoaCoveragePct =
    Number.isFinite(Number(input.rpkiRoaCoveragePct)) && Number(input.rpkiRoaCoveragePct) >= 0
      ? Number(Number(input.rpkiRoaCoveragePct).toFixed(1))
      : 98.5;

  const requiredRegimes = ['BGP_RPKI_MANRS_ROUTING', 'GSMA_FS11_FS19_SIGNALING_SECURITY'];
  const reasons = [];
  let tsaTier;
  let regulatoryMandatory = true;
  let isTier1Essential = false;

  if (telcoRegion === 'UK_OFCOM_TSA') {
    if (relevantTurnoverMillionsUsd >= 1250 || subscriberCount >= 2000000) {
      tsaTier = 'UK_TSA_TIER_1_NATIONAL';
      isTier1Essential = true;
      requiredRegimes.push('UK_TSA_2021_TIER_1_COP', 'UK_OFCOM_HRV_35PCT_RAN_0PCT_CORE', 'OFCOM_24H_INCIDENT_NOTIFY');
      reasons.push(`Relevant turnover ($${relevantTurnoverMillionsUsd}M >= £1B threshold) classifies carrier as UK TSA Tier 1 National Provider`);
    } else if (relevantTurnoverMillionsUsd >= 63 || subscriberCount >= 100000) {
      tsaTier = 'UK_TSA_TIER_2_MEDIUM';
      requiredRegimes.push('UK_TSA_2021_TIER_2_COP', 'OFCOM_24H_INCIDENT_NOTIFY');
      reasons.push(`Relevant turnover ($${relevantTurnoverMillionsUsd}M in £50M–£1B band) classifies carrier as UK TSA Tier 2 Provider`);
    } else {
      tsaTier = 'UK_TSA_TIER_3_SMALL';
      regulatoryMandatory = false;
      requiredRegimes.push('UK_TSA_2021_TIER_3_BASELINE');
      reasons.push(`Relevant turnover ($${relevantTurnoverMillionsUsd}M < £50M) classifies operator as UK TSA Tier 3 Baseline`);
    }
  } else if (telcoRegion === 'US_FCC_CPNI_BGP') {
    if (relevantTurnoverMillionsUsd >= 250 || subscriberCount >= 500000 || domainMeta.criticalInfra) {
      tsaTier = 'US_FCC_TIER_1_COVERED_CARRIER';
      isTier1Essential = true;
      requiredRegimes.push('US_FCC_CPNI_47CFR64_7DAY', 'US_FCC_COVERED_LIST_RIP_REPLACE', 'FCC_BGP_RPKI_SECURITY', 'CALEA_911_RESILIENCE');
      reasons.push(`Carrier scale (${subscriberCount.toLocaleString()} subscribers) triggers US FCC CPNI 47 CFR §64.2011, Covered List & BGP RPKI mandates`);
    } else {
      tsaTier = 'US_FCC_SMALL_CARRIER';
      regulatoryMandatory = false;
      requiredRegimes.push('US_FCC_CPNI_47CFR64_7DAY');
      reasons.push('Small US regional carrier subject to baseline FCC CPNI & voluntary MANRS routing hygiene');
    }
  } else {
    if (relevantTurnoverMillionsUsd >= 50 || subscriberCount >= 250000) {
      tsaTier = 'EU_NIS2_ESSENTIAL_5G_CARRIER';
      isTier1Essential = true;
      requiredRegimes.push('EU_NIS2_ESSENTIAL_TELECOM_ART21', 'EU_5G_CYBERSECURITY_TOOLBOX_HRV_35PCT', 'EU_NIS2_24H_CSIRT_NOTIFY');
      reasons.push(`Turnover ($${relevantTurnoverMillionsUsd}M) & subscriber base place carrier in EU NIS2 Essential Telecom & 5G Toolbox scope`);
    } else {
      tsaTier = 'EU_NIS2_IMPORTANT_CARRIER';
      regulatoryMandatory = relevantTurnoverMillionsUsd >= 10;
      requiredRegimes.push('EU_NIS2_IMPORTANT_TELECOM', 'EU_NIS2_24H_CSIRT_NOTIFY');
      reasons.push('Medium/regional telecom operator under EU NIS2 Important Entity baseline');
    }
  }

  const dailyOutageLossUsd =
    Number.isFinite(Number(input.dailyOutageLossUsd)) && Number(input.dailyOutageLossUsd) > 0
      ? Math.round(Number(input.dailyOutageLossUsd))
      : domainMeta.defaultDailyOutageLossUsd;

  const peakTrafficGbps =
    Number.isFinite(Number(input.peakTrafficGbps)) && Number(input.peakTrafficGbps) > 0
      ? Number(Number(input.peakTrafficGbps).toFixed(2))
      : 1200.0;

  return {
    tsaTier,
    regulatoryMandatory,
    isTier1Essential,
    relevantTurnoverMillionsUsd,
    subscriberCount,
    hrvCoreSharePct,
    hrvRanSharePct,
    rpkiRoaCoveragePct,
    networkDomain,
    networkDomainLabel: domainMeta.label,
    statuteRef: domainMeta.statuteRef,
    capacityUnit: domainMeta.capacityUnit,
    peakTrafficGbps,
    telcoRegion,
    leadRegulator,
    dailyOutageLossUsd,
    defaultOutageDays: domainMeta.defaultOutageDays,
    requiredRegimes,
    reasons,
  };
}

function buildDefaultTelcoControls(networkId, telcoRegion, initialStatus = 'VERIFIED') {
  const now = new Date().toISOString();
  return TELCO_SEC_CONTROLS_TEMPLATE.map((tpl) => ({
    id: `${networkId}_${tpl.code}`,
    networkId,
    telcoRegion,
    code: tpl.code,
    pillar: tpl.pillar,
    title: tpl.title,
    standardRef: tpl.standardRef,
    mandatory: tpl.mandatory,
    status: initialStatus,
    evidenceSummary:
      initialStatus === 'VERIFIED'
        ? `Verified against ${tpl.standardRef}`
        : 'Pending UK TSA / EU 5G Toolbox / FCC CPNI & BGP RPKI evidence',
    updatedAt: now,
  }));
}

function evaluateNetworkNode(node) {
  const plane = String(node.networkPlane || 'CORE_5GC').toUpperCase();
  const isCoreOrSignaling = plane === 'CORE_5GC' || plane === 'SIGNALING_STP_SEPP' || plane === 'BGP_BORDER_PEERING';
  const isBgpBorder = plane === 'BGP_BORDER_PEERING' || Boolean(node.handlesBgpPeering);
  const isSignaling = plane === 'SIGNALING_STP_SEPP' || Boolean(node.handlesSs7Diameter5gSba);
  const hrvVendorFlag = Boolean(node.hrvVendorFlag);
  const hasFirmwareHash = /^[0-9a-f]{64}$/i.test(String(node.firmwareSha256 || ''));
  const blockers = [];

  if (hrvVendorFlag && isCoreOrSignaling) {
    blockers.push('CRITICAL UK TSA / EU 5G TOOLBOX VIOLATION: High-Risk Vendor (HRV) equipment deployed in Core / Signaling / Border plane (0% HRV Core Ban)');
  }
  if (!node.managementPlaneIsolated) {
    blockers.push('UK TSA Reg. 3 violation: Telecom network element management interface not isolated on dedicated out-of-band PAW network');
  }
  if (!node.phishingResistantMfa) {
    blockers.push('UK TSA Reg. 4 violation: Phishing-resistant MFA & PAW enforcement missing for Core/RAN privileged administration');
  }
  if (isBgpBorder && !node.rpkiRovDropInvalid) {
    blockers.push('BGP RPKI / MANRS violation: Border router does NOT enforce RPKI Route Origin Validation (ROV) Drop-Invalid');
  }
  if (isSignaling && !node.signalingFirewallActive) {
    blockers.push('GSMA FS.11/FS.19 / 3GPP TS 33.501 violation: SS7/Diameter/5G-SBA SEPP Signaling Firewall inactive');
  }
  if (!node.tls13MtlsEnabled) {
    blockers.push('3GPP TS 33.501 / UK TSA violation: TLS 1.3 mTLS / IPsec transport protection disabled on inter-node interfaces');
  }
  if (!hasFirmwareHash) {
    blockers.push('64-hex SHA-256 signed network-element firmware/NOS digest missing or malformed');
  }
  if (node.approvalStatus === 'NON_COMPLIANT') {
    blockers.push('Telecom network node marked NON_COMPLIANT during Ofcom / FCC / NIS2 inspection');
  }
  if (node.approvalStatus === 'PENDING_CISO') {
    blockers.push('Telecom network node awaiting dual-control Telco CISO / Network Security Director approval');
  }

  const compliant =
    blockers.length === 0 &&
    (node.approvalStatus === 'APPROVED' || node.approvalStatus === 'TSA_VERIFIED');

  return {
    networkPlane: plane,
    hrvVendorFlag,
    isBgpBorder,
    isSignaling,
    compliant,
    blockers,
  };
}

function evaluateComplianceAudit(audit) {
  const blockers = [];
  const stage = String(audit.stage || 'UK_TSA_COP_ANNUAL_AUDIT').toUpperCase();
  const unresolvedCriticalFindings = Math.max(0, Number(audit.unresolvedCriticalFindings || 0));
  const minorObservationsCount = Math.max(0, Number(audit.minorObservationsCount || 0));
  const hrvCoreSharePct = Number.isFinite(Number(audit.hrvCoreSharePct)) ? Number(audit.hrvCoreSharePct) : 100;
  const hrvRanSharePct = Number.isFinite(Number(audit.hrvRanSharePct)) ? Number(audit.hrvRanSharePct) : 100;
  const rpkiRoaCoveragePct = Number.isFinite(Number(audit.rpkiRoaCoveragePct)) ? Number(audit.rpkiRoaCoveragePct) : 0;
  const ss7DiameterLeakRatePct = Number.isFinite(Number(audit.ss7DiameterLeakRatePct))
    ? Number(audit.ss7DiameterLeakRatePct)
    : 100;
  const logRetentionMonths = Number.isFinite(Number(audit.logRetentionMonths)) ? Number(audit.logRetentionMonths) : 0;
  const hasGoldenHash = /^[0-9a-f]{64}$/i.test(String(audit.goldenConfigSha256 || ''));

  if (!AUDIT_STAGES.includes(stage)) {
    blockers.push(`Unknown Telecom compliance audit stage "${stage}"`);
  }
  if (unresolvedCriticalFindings > 0) {
    blockers.push(`${unresolvedCriticalFindings} unresolved CRITICAL security finding(s) block ${stage}`);
  }
  if (hrvCoreSharePct > 0) {
    blockers.push(`EU 5G Toolbox / UK TSA Designated Vendor Direction BREACH: High-Risk Vendor Core share is ${hrvCoreSharePct}% (must be strictly 0%)`);
  }
  if (hrvRanSharePct > 35) {
    blockers.push(`EU 5G Toolbox / UK TSA HRV 35% Access/RAN Cap BREACH: HRV RAN share is ${hrvRanSharePct}% (> 35.0% statutory maximum)`);
  }
  if (rpkiRoaCoveragePct < 95) {
    blockers.push(`BGP RPKI / MANRS ROA prefix coverage below 95% threshold (${rpkiRoaCoveragePct}%)`);
  }
  if (ss7DiameterLeakRatePct > 0) {
    blockers.push(`GSMA FS.11/FS.19 Signaling Firewall penetration test detected ${ss7DiameterLeakRatePct}% subscriber location/SMS bypass rate`);
  }
  if (logRetentionMonths < 13) {
    blockers.push(`UK TSA Reg. 6 security log retention (${logRetentionMonths} months) is below 13-month statutory minimum`);
  }
  if (!audit.emergencyCallingResilienceVerified) {
    blockers.push('Emergency 999/112/911 & Lawful Interception (LI/CALEA) cyber-resilience failover not verified');
  }
  if (!hasGoldenHash) {
    blockers.push('64-hex SHA-256 air-gapped golden Core/BGP recovery configuration digest missing');
  }
  if (audit.status !== 'APPROVED') {
    blockers.push(`Telecom audit "${stage}" status is ${audit.status || 'PENDING_APPROVAL'} (dual-control approval required)`);
  }

  return {
    stage,
    unresolvedCriticalFindings,
    minorObservationsCount,
    hrvCoreSharePct,
    hrvRanSharePct,
    rpkiRoaCoveragePct,
    ss7DiameterLeakRatePct,
    logRetentionMonths,
    ready: blockers.length === 0,
    blockers,
  };
}

function evaluateChangeOrPatchItem(item, nowMs = Date.now()) {
  const kind = String(item.kind || 'BGP_CORE_CHANGE_WINDOW').toUpperCase();
  const status = String(item.status || 'OPEN').toUpperCase();
  const blockers = [];

  if (kind === 'BGP_CORE_CHANGE_WINDOW') {
    const expiresMs = item.expiresAt ? new Date(item.expiresAt).getTime() : 0;
    const isExpired = expiresMs > 0 && nowMs > expiresMs;
    if (!item.nocDirectorAuthorized) {
      blockers.push('UK TSA Reg. 4 violation: Core/BGP maintenance window lacks Network Security / NOC Director authorization');
    }
    if (!item.changeTicketApproved) {
      blockers.push('Formal Carrier Change Advisory Board (CAB) & RPKI pre-flight check ticket not approved');
    }
    if (!item.pawMfaRecorded) {
      blockers.push('Privileged Access Workstation (PAW) + phishing-resistant MFA session recording missing');
    }
    if (!item.noOffshoreUnauthorizedAdmin) {
      blockers.push('UK TSA CoP violation: Unauthorized non-cleared offshore Core/LI administrative access detected');
    }
    if (status === 'ACTIVE' && isExpired) {
      blockers.push('Time-boxed Core/BGP maintenance window expired without automatic session termination');
    }
    if (status !== 'APPROVED' && status !== 'COMPLETED') {
      blockers.push(`Core/BGP change window "${item.title}" is ${status} (dual-control approval required)`);
    }
    return { kind, status, isExpired, compliant: blockers.length === 0, blockers };
  }

  // TELCO_CVE_PATCH (UK TSA 14-Day Internet-Facing Edge/Signaling & 30-Day Core CVE SLA)
  const severity = String(item.severity || 'CRITICAL').toUpperCase();
  const slaDays = severity === 'CRITICAL' ? 14 : 30;
  const discoveredMs = item.discoveredAt ? new Date(item.discoveredAt).getTime() : nowMs;
  const ageDays = Math.floor((nowMs - discoveredMs) / (24 * 3600 * 1000));
  const slaBreached = ageDays > slaDays && status !== 'PATCHED' && status !== 'MITIGATED_LEGACY_NE';

  if (status === 'MITIGATED_LEGACY_NE' && !item.compensatingControls) {
    blockers.push('UK TSA / NIS2 violation: Unpatchable legacy network element lacks documented ACL/Signaling Firewall compensating controls');
  }
  if (slaBreached) {
    blockers.push(`Telecom ${severity} CVE patch "${item.cveId || item.title}" exceeded ${slaDays}-day UK TSA / CISA KEV SLA (${ageDays} days old)`);
  } else if (status !== 'PATCHED' && status !== 'MITIGATED_LEGACY_NE') {
    blockers.push(`Telecom CVE patch "${item.cveId || item.title}" is ${status} (must be PATCHED or MITIGATED_LEGACY_NE)`);
  }

  return { kind, status, severity, slaDays, ageDays, slaBreached, compliant: blockers.length === 0, blockers };
}

function evaluateTelcoIncident(inc, nowMs = Date.now()) {
  const detectedMs = inc.detectedAt ? new Date(inc.detectedAt).getTime() : nowMs;
  const elapsedHours = Math.max(0, (nowMs - detectedMs) / (3600 * 1000));
  const involvesCpniOrLawfulIntercept = Boolean(inc.involvesCpniOrLawfulIntercept);
  const ofcomNis224hDeadlineIso = new Date(detectedMs + 24 * 3600 * 1000).toISOString();
  const fccCpni7dDeadlineIso = new Date(detectedMs + 7 * 24 * 3600 * 1000).toISOString();

  const ofcomNis224hOverdue = !inc.ofcomNis2NotifiedAt && elapsedHours > 24;
  const fccCpni7dOverdue = involvesCpniOrLawfulIntercept && !inc.fccCpniNotifiedAt && elapsedHours > 168;
  const blockers = [];

  if (inc.status !== 'CLOSED') {
    if (ofcomNis224hOverdue) {
      blockers.push(`24-hour Ofcom TSA / EU NIS2 CSIRT telecom early-warning clock BREACHED (${elapsedHours.toFixed(1)}h elapsed)`);
    }
    if (fccCpni7dOverdue) {
      blockers.push(`7-day US FCC CPNI (47 CFR §64.2011) Secret Service/FBI breach notification clock BREACHED (${elapsedHours.toFixed(1)}h elapsed)`);
    }
    if (!inc.emergencyCallingVerified) {
      blockers.push('Emergency 999/112/911 & Lawful Interception continuity not verified during active telecom cyber incident');
    }
    if (inc.severity === 'CRITICAL' && inc.status === 'OPEN') {
      blockers.push(`Active CRITICAL telecom security incident "${inc.category}" blocks carrier operational compliance gate`);
    }
  }

  return {
    elapsedHours: Number(elapsedHours.toFixed(2)),
    involvesCpniOrLawfulIntercept,
    ofcomNis224hDeadlineIso,
    fccCpni7dDeadlineIso,
    ofcomNis224hOverdue,
    fccCpni7dOverdue,
    hoursRemaining24h: Number(Math.max(0, 24 - elapsedHours).toFixed(2)),
    hoursRemainingFcc7d: Number(Math.max(0, 168 - elapsedHours).toFixed(2)),
    blockers,
  };
}

function formatUsdCents(centsBigInt) {
  const neg = centsBigInt < 0n;
  const abs = neg ? -centsBigInt : centsBigInt;
  const dollars = abs / 100n;
  const cents = abs % 100n;
  const dollarStr = dollars.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  const centStr = cents.toString().padStart(2, '0');
  return `${neg ? '-' : ''}$${dollarStr}.${centStr}`;
}

// Exact BigInt USD-Cent Financial Exposure:
// 1. Unplanned Carrier Outage / SLA Credits & Subscriber Churn (dailyOutageLossUsd * defaultOutageDays)
// 2. UK Ofcom TSA 2021 Continuing Daily Penalty: £100,000/day (~$127,000.00/day = 12700000n cents/day, capped 15d = $1,905,000.00) + $100,000 per overdue 24h Ofcom/NIS2 or 7-day FCC CPNI breach
// 3. US FCC 47 U.S.C. §503(b) Common Carrier Forfeiture ($244,958.00/violation, capped $2,449,580.00) / EU NIS2 Essential Telecom Administrative Fine
function calculateTelcoExposure(network, metrics = {}) {
  const blockerCount = BigInt(Math.max(0, Number(metrics.blockerCount || 0)));
  const overdueIncidentCount = BigInt(Math.max(0, Number(metrics.overdueIncidentCount || 0)));

  const dailyLossCents = BigInt(Math.max(0, Number(network.dailyOutageLossUsd || 650000))) * 100n;
  const outageDays = BigInt(Math.max(1, Number(network.defaultOutageDays || 3)));
  const carrierOutageLossUsdCents = blockerCount > 0n ? dailyLossCents * outageDays : 0n;

  // UK Ofcom TSA £100k/day (~$127,000.00/day) continuing penalty * 3 days per blocker (cap 15d = $1,905,000) + $100,000 per overdue statutory breach
  const OFCOM_DAILY_CENTS = 12700000n;
  const OFCOM_CAP_CENTS = 190500000n;
  const rawOfcom = blockerCount * OFCOM_DAILY_CENTS * 3n;
  const cappedOfcom = rawOfcom > OFCOM_CAP_CENTS ? OFCOM_CAP_CENTS : rawOfcom;
  const breachSurcharge = overdueIncidentCount * 10000000n;
  const ofcomTsaPenaltyUsdCents = cappedOfcom + breachSurcharge;

  // US FCC 47 U.S.C. §503(b) Common Carrier Forfeiture ($244,958.00/violation, cap 10x = $2,449,580.00) for Tier-1 / Essential carriers
  let fccNis2ForfeitureUsdCents = 0n;
  if (blockerCount > 0n && network.isTier1Essential) {
    const FCC_VIOLATION_CENTS = 24495800n;
    const FCC_CAP_CENTS = 244958000n;
    const rawFcc = FCC_VIOLATION_CENTS * (blockerCount > 10n ? 10n : blockerCount);
    fccNis2ForfeitureUsdCents = rawFcc > FCC_CAP_CENTS ? FCC_CAP_CENTS : rawFcc;
  }

  const totalExposureUsdCents =
    carrierOutageLossUsdCents + ofcomTsaPenaltyUsdCents + fccNis2ForfeitureUsdCents;

  return {
    currency: 'USD',
    carrierOutageLossUsdCents: carrierOutageLossUsdCents.toString(),
    carrierOutageLossFormatted: formatUsdCents(carrierOutageLossUsdCents),
    ofcomTsaPenaltyUsdCents: ofcomTsaPenaltyUsdCents.toString(),
    ofcomTsaPenaltyFormatted: formatUsdCents(ofcomTsaPenaltyUsdCents),
    fccNis2ForfeitureUsdCents: fccNis2ForfeitureUsdCents.toString(),
    fccNis2ForfeitureFormatted: formatUsdCents(fccNis2ForfeitureUsdCents),
    totalExposureUsdCents: totalExposureUsdCents.toString(),
    totalExposureFormatted: formatUsdCents(totalExposureUsdCents),
  };
}

module.exports = {
  TELCO_REGIONS,
  REGULATORS,
  KNOWN_MCC_CATALOG,
  TELCO_NETWORK_DOMAINS,
  TELCO_SEC_CONTROLS_TEMPLATE,
  AUDIT_STAGES,
  INCIDENT_CATEGORIES,
  validateAsn,
  validatePlmnId,
  validateFccFrn,
  classifyTelcoNetworkScope,
  buildDefaultTelcoControls,
  evaluateNetworkNode,
  evaluateComplianceAudit,
  evaluateChangeOrPatchItem,
  evaluateTelcoIncident,
  formatUsdCents,
  calculateTelcoExposure,
};
