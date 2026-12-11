'use strict';

const BIO_REGIONS = new Set([
  'US_CDC_FSAP',
  'US_USDA_APHIS',
  'EU_ECDC_ISO35001',
  'APAC_WHO_BIORISK',
  'GLOBAL_MULTI_LAB',
]);

const LAB_DOMAINS = new Set([
  'BSL4_MAXIMUM_CONTAINMENT',
  'BSL3_SELECT_AGENT_FACILITY',
  'DNA_SYNTHESIS_FOUNDRY',
  'BIOPHARMA_VACCINE_BIOREACTOR',
  'AGRICULTURAL_APHIS_CONTAINMENT',
  'CLINICAL_REFERENCE_BIOBANK',
]);

const LAB_OT_CLASSES = new Set([
  'BSL_BIOREACTOR_SCADA_PLC',
  'NEGATIVE_PRESSURE_HVAC_HEPA_BMS',
  'DNA_OLIGO_SYNTHESIZER_OT',
  'DUAL_CUSTODY_FREEZER_PACS',
  'AUTOCLAVE_EFFLUENT_DECON_PLC',
  'LIMS_GENOMIC_SEQUENCER_NODE',
]);

const AUDIT_STAGES = new Set([
  'CDC_USDA_FSAP_TRIENNIAL_INSPECTION',
  'ANNUAL_BSL_CONTAINMENT_RECERT',
  'SEMIANNUAL_SELECT_AGENT_INVENTORY',
  'ANNUAL_INCIDENT_RESPONSE_DRILL',
  'HHS_DNA_SCREENING_COMPLIANCE_AUDIT',
  'ISO_35001_BIORISK_SURVEILLANCE',
]);

const INCIDENT_TIERS = new Set([
  'IMMEDIATE_FSAP_FORM3_THEFT_LOSS_RELEASE',
  'HHS_DNA_REDFLAG_FBI_WMD_24H',
  'EU_NIS2_HEALTH_BIO_24H',
  'ISO_35001_BIORISK_ADVISORY',
]);

const CURATED_NCBI_PATHOGENS = {
  1392: { organism: 'Bacillus anthracis', selectAgent: true, tier1: true, agency: 'OVERLAP_CDC_USDA', minBsl: 'BSL-3' },
  632: { organism: 'Yersinia pestis', selectAgent: true, tier1: true, agency: 'HHS_CDC', minBsl: 'BSL-3' },
  186538: { organism: 'Zaire ebolavirus', selectAgent: true, tier1: true, agency: 'HHS_CDC', minBsl: 'BSL-4' },
  11269: { organism: 'Marburg marburgvirus', selectAgent: true, tier1: true, agency: 'HHS_CDC', minBsl: 'BSL-4' },
  263: { organism: 'Francisella tularensis', selectAgent: true, tier1: true, agency: 'HHS_CDC', minBsl: 'BSL-3' },
  1491: { organism: 'Clostridium botulinum', selectAgent: true, tier1: true, agency: 'HHS_CDC', minBsl: 'BSL-3' },
  10255: { organism: 'Variola virus', selectAgent: true, tier1: true, agency: 'HHS_CDC', minBsl: 'BSL-4' },
  11250: { organism: 'Foot-and-mouth disease virus', selectAgent: true, tier1: true, agency: 'USDA_APHIS', minBsl: 'BSL-3-AG' },
  28450: { organism: 'Burkholderia pseudomallei', selectAgent: true, tier1: true, agency: 'OVERLAP_CDC_USDA', minBsl: 'BSL-3' },
  13373: { organism: 'Burkholderia mallei', selectAgent: true, tier1: true, agency: 'OVERLAP_CDC_USDA', minBsl: 'BSL-3' },
  2697049: { organism: 'SARS-CoV-2', selectAgent: false, tier1: false, agency: 'CDC_NIH_BMBL', minBsl: 'BSL-3' },
  562: { organism: 'Escherichia coli', selectAgent: false, tier1: false, agency: 'STANDARD_BIOSAFETY', minBsl: 'BSL-1' },
};

const VALID_CLIA_STATE_CODES = new Set([
  '01', '02', '03', '04', '05', '06', '07', '08', '09', '10',
  '11', '12', '13', '14', '15', '16', '17', '18', '19', '20',
  '21', '22', '23', '24', '25', '26', '27', '28', '29', '30',
  '31', '32', '33', '34', '35', '36', '37', '38', '39', '40',
  '41', '42', '43', '44', '45', '46', '47', '48', '49', '50',
  '51', '52', '53', '64', '65', '66', '67', '99',
]);

const SHA256_RE = /^[0-9a-f]{64}$/i;

function validateFsapEntityId(input) {
  const raw = String(input || '').trim().toUpperCase();
  const patterns = [
    { agency: 'CDC_HHS_FSAP', re: /^C(20\d{2})-(\d{4,6})$/ },
    { agency: 'USDA_APHIS_FSAP', re: /^A(20\d{2})-(\d{4,6})$/ },
    { agency: 'OVERLAP_CDC_USDA_FSAP', re: /^O(20\d{2})-(\d{4,6})$/ },
    { agency: 'EU_BSL_CONTAINMENT', re: /^EU-BSL[34]-[A-Z]{2}-(\d{4,6})$/ },
    { agency: 'WHO_BIORISK_LAB', re: /^WHO-BSL-[A-Z]{2}-(\d{4,6})$/ },
  ];
  for (const p of patterns) {
    const m = raw.match(p.re);
    if (m) {
      const seq = m[m.length - 1];
      if (/^0+$/.test(seq)) {
        return { valid: false, normalized: raw, reason: 'Zeroed FSAP entity registration sequence rejected' };
      }
      return { valid: true, normalized: raw, agency: p.agency };
    }
  }
  return {
    valid: false,
    normalized: raw,
    reason: 'Must match CDC/USDA FSAP ID (C2026-0042, A2026-0118, O2026-0019), EU-BSL3/4-CC-NNNN, or WHO-BSL-CC-NNNN',
  };
}

function validateCliaIsoLabId(input) {
  const raw = String(input || '').trim().toUpperCase();
  const cliaMatch = raw.match(/^(\d{2})D(\d{7})$/);
  if (cliaMatch) {
    const stateCode = cliaMatch[1];
    const serial = cliaMatch[2];
    if (!VALID_CLIA_STATE_CODES.has(stateCode)) {
      return { valid: false, normalized: raw, reason: `Invalid CLIA state prefix "${stateCode}"` };
    }
    if (/^0+$/.test(serial)) {
      return { valid: false, normalized: raw, reason: 'Zeroed CLIA certificate serial rejected' };
    }
    return { valid: true, normalized: raw, scheme: 'US_CLIA_CERT', stateCode };
  }
  const iso35001 = raw.match(/^ISO35001-(20\d{2})-(\d{4,6})$/);
  if (iso35001) {
    if (/^0+$/.test(iso35001[2])) {
      return { valid: false, normalized: raw, reason: 'Zeroed ISO 35001 accreditation sequence rejected' };
    }
    return { valid: true, normalized: raw, scheme: 'ISO_35001_BIORISK' };
  }
  const iso17025 = raw.match(/^ISO17025-[A-Z]{2}-(\d{4,6})$/);
  if (iso17025) {
    if (/^0+$/.test(iso17025[1])) {
      return { valid: false, normalized: raw, reason: 'Zeroed ISO/IEC 17025 laboratory ID rejected' };
    }
    return { valid: true, normalized: raw, scheme: 'ISO_17025_TESTING_LAB' };
  }
  return {
    valid: false,
    normalized: raw,
    reason: 'Must match US CLIA ID (e.g. 11D2042001), ISO35001-YYYY-NNNN, or ISO17025-CC-NNNN',
  };
}

function validateNcbiTaxId(input) {
  const raw = String(input || '').trim();
  const m = raw.match(/^(?:txid|TAXID[:\s]*)?(\d{1,8})$/i);
  if (!m) {
    return {
      valid: false,
      normalized: raw,
      reason: 'NCBI TaxID must be numeric 1-8 digits (e.g. txid1392, TAXID:186538, or 2697049)',
    };
  }
  const taxId = Number(m[1]);
  if (!Number.isInteger(taxId) || taxId <= 0 || taxId > 99999999) {
    return { valid: false, normalized: raw, reason: 'NCBI TaxID must be a positive integer <= 99999999' };
  }
  const known = CURATED_NCBI_PATHOGENS[taxId] || null;
  return {
    valid: true,
    normalized: `txid${taxId}`,
    taxId,
    organism: known ? known.organism : 'Unclassified / Non-Curated Organism',
    selectAgent: known ? known.selectAgent : false,
    tier1: known ? known.tier1 : false,
    agency: known ? known.agency : 'GENERAL_BIOSAFETY',
    minBsl: known ? known.minBsl : 'BSL-2',
  };
}

function classifyFacilityScope(input) {
  const domain = LAB_DOMAINS.has(String(input.labDomain || '').toUpperCase())
    ? String(input.labDomain).toUpperCase()
    : 'BSL3_SELECT_AGENT_FACILITY';
  const region = BIO_REGIONS.has(String(input.bioRegion || '').toUpperCase())
    ? String(input.bioRegion).toUpperCase()
    : 'US_CDC_FSAP';

  const activeContainmentSuites = Math.max(1, Number(input.activeContainmentSuites || 2));
  const tier1AgentCount = Math.max(0, Number(input.tier1AgentCount || 0));
  const dnaSynthesizerCount = Math.max(0, Number(input.dnaSynthesizerCount || 0));
  const annualVialTransfers = Math.max(0, Number(input.annualVialTransfers || 150));

  const isUsCdc = region === 'US_CDC_FSAP';
  const isUsUsda = region === 'US_USDA_APHIS';
  const isEu = region === 'EU_ECDC_ISO35001';

  let bioriskTier = 'TIER_2_ISO35001_BSL3';
  if (
    domain === 'BSL4_MAXIMUM_CONTAINMENT' ||
    domain === 'BSL3_SELECT_AGENT_FACILITY' ||
    domain === 'DNA_SYNTHESIS_FOUNDRY' ||
    tier1AgentCount > 0 ||
    dnaSynthesizerCount > 0
  ) {
    bioriskTier = 'TIER_1_FSAP_BSAT_HIGH_CONTAINMENT';
  } else if (domain === 'CLINICAL_REFERENCE_BIOBANK' && tier1AgentCount === 0) {
    bioriskTier = 'TIER_3_DIAGNOSTIC_BIOBANK';
  }

  const regulatoryMandatory = bioriskTier !== 'TIER_3_DIAGNOSTIC_BIOBANK' || isUsCdc || isUsUsda || isEu;
  const requiredRegimes = [];
  if (isUsCdc) {
    requiredRegimes.push('CDC_42_CFR_PART_73_FSAP');
  }
  if (isUsUsda) {
    requiredRegimes.push('USDA_7_CFR_331_9_CFR_121_APHIS');
  }
  if (domain === 'DNA_SYNTHESIS_FOUNDRY' || dnaSynthesizerCount > 0) {
    requiredRegimes.push('HHS_SYNTHETIC_NUCLEIC_ACID_SCREENING');
  }
  if (isEu) {
    requiredRegimes.push('EU_DIRECTIVE_2000_54_EC_BIO');
    requiredRegimes.push('EU_NIS2_ESSENTIAL_HEALTH_BIOPHARMA');
  }
  requiredRegimes.push('ISO_35001_2019_BIORISK');

  const leadRegulator = isUsCdc
    ? 'US CDC Division of Regulatory Science and Compliance (FSAP)'
    : isUsUsda
      ? 'US USDA APHIS Division of Agricultural Select Agents & Toxins (DASAT)'
      : isEu
        ? 'EU National Biosafety Authority / ECDC / NIS2 Health CSIRT'
        : 'National Biosafety & WHO Biorisk Designated Authority';

  const statuteRef = isUsCdc
    ? '42 CFR Part 73 (42 U.S.C. §262a) & HHS Nucleic Acid Screening Framework'
    : isUsUsda
      ? '7 CFR Part 331 / 9 CFR Part 121 (7 U.S.C. §8401) & HHS Screening Framework'
      : isEu
        ? 'EU Directive 2000/54/EC, EU NIS2 (EU 2022/2555) & ISO 35001:2019'
        : 'ISO 35001:2019 Biorisk Management & WHO LBM 4th Ed.';

  return {
    labDomain: domain,
    bioRegion: region,
    bioriskTier,
    regulatoryMandatory,
    requiredRegimes,
    leadRegulator,
    statuteRef,
    activeContainmentSuites,
    tier1AgentCount,
    dnaSynthesizerCount,
    annualVialTransfers,
  };
}

function buildBaselineControls(facilityId, bioRegion) {
  const templates = [
    {
      code: 'BIO-GOV-1',
      pillar: 'RO_FSAP_GOVERNANCE',
      title: 'Designated Responsible Official (RO) & Alternate RO 24/7 Authority Registry (42 CFR §73.9)',
      mandatory: true,
    },
    {
      code: 'BIO-GOV-2',
      pillar: 'RO_FSAP_GOVERNANCE',
      title: 'FBI CJIS Security Risk Assessment (SRA) Personnel Vetting & 3-Year Renewal (42 CFR §73.10)',
      mandatory: true,
    },
    {
      code: 'BIO-CUS-1',
      pillar: 'DUAL_CUSTODY_INVENTORY',
      title: 'Two-Person Dual-Custody Rule & Biometric Freezer PACS for Tier-1 BSAT Vaults (§73.11(f))',
      mandatory: true,
    },
    {
      code: 'BIO-CUS-2',
      pillar: 'DUAL_CUSTODY_INVENTORY',
      title: 'Serialized Vial-Level Select Agent Inventory Ledger & Semiannual Reconciliation (§73.17)',
      mandatory: true,
    },
    {
      code: 'BIO-DNA-1',
      pillar: 'HHS_DNA_SCREENING',
      title: 'HHS Synthetic Nucleic Acid Customer Know-Your-Customer (KYC) & Institutional Vetting',
      mandatory: true,
    },
    {
      code: 'BIO-DNA-2',
      pillar: 'HHS_DNA_SCREENING',
      title: 'Automated Sequence-of-Concern (>=50 nt) Dual-Engine Screening & Hold-For-Review Gate',
      mandatory: true,
    },
    {
      code: 'BIO-OT-1',
      pillar: 'BIOREACTOR_HVAC_OT',
      title: 'Bioreactor SCADA, Negative-Pressure HVAC/HEPA BMS & DNA Synthesizer OT Air-Gap Segmentation',
      mandatory: true,
    },
    {
      code: 'BIO-OT-2',
      pillar: 'BIOREACTOR_HVAC_OT',
      title: 'Safety PLC RUN-Switch Lock, Phishing-Resistant MFA & 64-Hex Golden Firmware Verification',
      mandatory: true,
    },
    {
      code: 'BIO-DRL-1',
      pillar: 'DRILLS_BIOSAFETY',
      title: 'Annual BSAT Security/Biosafety Drill & Manual Negative-Pressure Fail-Safe Test (§73.14)',
      mandatory: true,
    },
    {
      code: 'BIO-DRL-2',
      pillar: 'DRILLS_BIOSAFETY',
      title: 'Immutable Air-Gapped LIMS & Select-Agent Vial Custody Golden Backups Verified (§73.11(c))',
      mandatory: true,
    },
    {
      code: 'BIO-INC-1',
      pillar: 'FSAP_FORM3_REPORTING',
      title: 'Immediate CDC/USDA FSAP Form 3 Theft, Loss, or Release Reporting (42 CFR §73.19)',
      mandatory: true,
      nonWaivable: true,
    },
    {
      code: 'BIO-INC-2',
      pillar: 'FSAP_FORM3_REPORTING',
      title: 'Emergency BSL-3/4 Containment Lock-Down & Autoclave/Effluent Sterilization Safety Continuity (§73.12)',
      mandatory: true,
      nonWaivable: true,
    },
  ];

  return templates.map((t) => ({
    id: `ctrl_${facilityId}_${t.code.toLowerCase().replace(/[^a-z0-9]+/g, '_')}`,
    facilityId,
    bioRegion,
    code: t.code,
    pillar: t.pillar,
    title: t.title,
    mandatory: t.mandatory,
    nonWaivable: Boolean(t.nonWaivable),
    status: 'IN_PROGRESS',
    evidenceRef: '',
    updatedAt: new Date().toISOString(),
  }));
}

function evaluateLabOtAsset(asset) {
  const blockers = [];
  const assetClass = LAB_OT_CLASSES.has(String(asset.assetClass || '').toUpperCase())
    ? String(asset.assetClass).toUpperCase()
    : 'BSL_BIOREACTOR_SCADA_PLC';
  const isTier1Containment = Boolean(asset.tier1AgentAsset);
  const needsPlcLock =
    assetClass === 'BSL_BIOREACTOR_SCADA_PLC' ||
    assetClass === 'NEGATIVE_PRESSURE_HVAC_HEPA_BMS' ||
    assetClass === 'AUTOCLAVE_EFFLUENT_DECON_PLC';

  if ((isTier1Containment || assetClass === 'DUAL_CUSTODY_FREEZER_PACS') && !asset.dualCustodyBiometricEnforced) {
    blockers.push('42 CFR §73.11(f) violation: Tier-1 select agent freezer/containment PACS lacks two-person dual-custody biometric interlock');
  }
  if (!asset.otAirGapSegmented) {
    blockers.push('BSL OT isolation violation: bioreactor/HVAC/synthesizer OT asset is not air-gapped or DMZ-segmented from corporate IT');
  }
  if ((assetClass === 'DNA_OLIGO_SYNTHESIZER_OT' || isTier1Containment) && !asset.outboundTelemetryBlocked) {
    blockers.push('Biosecurity violation: persistent vendor/cloud outbound telemetry is not blocked on DNA synthesizer / Tier-1 lab controller');
  }
  if (!asset.mfaEnforced) {
    blockers.push('Phishing-resistant MFA is mandatory for interactive BSL OT/LIMS administration');
  }
  if (needsPlcLock && !asset.plcRunSwitchLocked) {
    blockers.push('Containment safety PLC physical RUN/PROGRAM key-switch is not locked to prevent HVAC/autoclave/bioreactor tampering');
  }
  if (!asset.usbPortsLocked) {
    blockers.push('Physical USB/maintenance ports on containment OT node are not locked or kiosk-gated');
  }
  if (!asset.firmwareSha256 || !SHA256_RE.test(String(asset.firmwareSha256).trim())) {
    blockers.push('Valid 64-hex SHA-256 golden controller/firmware baseline digest is required');
  }
  if (asset.approvalStatus !== 'APPROVED') {
    blockers.push(`Lab OT asset "${asset.name}" is ${asset.approvalStatus || 'PENDING'} (Responsible Official / BSO dual-control approval required)`);
  }

  return {
    assetClass,
    tier1AgentAsset: isTier1Containment,
    compliant: blockers.length === 0,
    blockers,
  };
}

function evaluateBioriskAudit(audit) {
  const blockers = [];
  const stage = AUDIT_STAGES.has(String(audit.stage || '').toUpperCase())
    ? String(audit.stage).toUpperCase()
    : 'CDC_USDA_FSAP_TRIENNIAL_INSPECTION';

  const unreconciledVialDiscrepancies = Number(audit.unreconciledVialDiscrepancies ?? 0);
  const unscreenedSraPersonnel = Number(audit.unscreenedSraPersonnel ?? 0);
  const mfaCoveragePct = Number(audit.mfaCoveragePct ?? 0);
  const criticalFindingsOpen = Number(audit.criticalFindingsOpen ?? 0);

  if (unreconciledVialDiscrepancies > 0) {
    blockers.push(`42 CFR §73.17 critical blocker: ${unreconciledVialDiscrepancies} unreconciled select-agent vial discrepancy(ies) detected (immediate Form 3 review required)`);
  }
  if (unscreenedSraPersonnel > 0) {
    blockers.push(`42 CFR §73.10 critical blocker: ${unscreenedSraPersonnel} unvetted/expired FBI SRA personnel retain access to BSAT zones`);
  }
  if (!audit.negativePressureHepaVerified) {
    blockers.push('BSL-3/4 directional inward negative-pressure cascade & HEPA filtration differential verification failed');
  }
  if (mfaCoveragePct < 100) {
    blockers.push(`Lab IT/OT MFA coverage is ${mfaCoveragePct}% (100% mandatory across LIMS, PACS & bioreactor OT)`);
  }
  if (criticalFindingsOpen > 0) {
    blockers.push(`${criticalFindingsOpen} critical FSAP / ISO 35001 inspection finding(s) remain open`);
  }
  if (!audit.manualContainmentFailSafeVerified) {
    blockers.push('Manual negative-pressure & effluent sterilization fail-safe continuity was not verified during drill');
  }
  if (!audit.offlineGoldenBackupSha256 || !SHA256_RE.test(String(audit.offlineGoldenBackupSha256).trim())) {
    blockers.push('Valid 64-hex SHA-256 air-gapped LIMS & vial-custody golden backup digest is required');
  }
  if (audit.approvalStatus !== 'APPROVED') {
    blockers.push(`Biorisk audit "${audit.title}" is ${audit.approvalStatus || 'PENDING'} (RO / BSO dual-control approval required)`);
  }

  return {
    stage,
    ready: blockers.length === 0,
    blockers,
  };
}

function evaluateDnaOrderOrPatch(item, nowMs = Date.now()) {
  const blockers = [];
  const kind = String(item.kind || 'DNA_SYNTHESIS_ORDER_SCREEN').toUpperCase();

  if (kind === 'DNA_SYNTHESIS_ORDER_SCREEN') {
    const seqLen = Number(item.sequenceLengthNt ?? 0);
    const enginesClean = Number(item.screeningEnginesClean ?? 0);
    if (!item.customerKycVerified) {
      blockers.push('HHS DNA Screening violation: customer institutional KYC & physical shipping destination not verified');
    }
    if (!item.sanctionsCleared) {
      blockers.push('Export/OFAC/BIS sanctions & restricted-party screening not cleared for nucleic acid customer');
    }
    if (seqLen < 50) {
      blockers.push(`HHS 2023/2026 Screening window requires >=50 nt sequence screening record (received ${seqLen} nt)`);
    }
    if (enginesClean < 2) {
      blockers.push(`Sequence-of-Concern (SoC) screening requires >=2 independent genomic screening engines (found ${enginesClean})`);
    }
    if (item.sequenceOfConcernFlagged) {
      if (!item.legitimateUseEndUserVerified) {
        blockers.push('Sequence-of-Concern (SoC) match flagged: legitimate-use biosafety end-user verification is missing');
      }
      if (!item.fbiWmdEscalationCleared) {
        blockers.push('Sequence-of-Concern (SoC) match flagged: RO/FBI WMD biosecurity escalation clearance is required before synthesis');
      }
    }
    if (!item.sequenceManifestSha256 || !SHA256_RE.test(String(item.sequenceManifestSha256).trim())) {
      blockers.push('Valid 64-hex SHA-256 nucleic acid order manifest digest is required');
    }
  } else {
    // LAB_OT_KEV_PATCH
    const status = String(item.patchStatus || 'OPEN').toUpperCase();
    const isKev = Boolean(item.cisaKev);
    const slaDays = isKev ? 30 : 60;
    const detectedMs = item.detectedAt ? new Date(item.detectedAt).getTime() : nowMs;
    const elapsedDays = Math.floor((nowMs - detectedMs) / (24 * 3600 * 1000));

    if (status === 'OPEN') {
      if (elapsedDays > slaDays) {
        blockers.push(
          `${isKev ? 'CISA KEV 30-day' : 'Critical Lab OT 60-day'} patch SLA breached (${elapsedDays}d elapsed) on ${item.targetAssetName || item.id}`
        );
      } else {
        blockers.push(`Critical Lab OT patch "${item.cveId || item.id}" is still OPEN`);
      }
    } else if (status === 'MITIGATED_COMPENSATING') {
      if (!item.compensatingControls || String(item.compensatingControls).trim().length < 15) {
        blockers.push('MITIGATED_COMPENSATING status requires documented deterministic compensating controls (>=15 chars)');
      }
    } else if (status !== 'PATCHED') {
      blockers.push(`Unsupported patchStatus "${status}"`);
    }
  }

  if (item.approvalStatus !== 'APPROVED') {
    blockers.push(`${kind} "${item.title || item.id}" is ${item.approvalStatus || 'PENDING'} (dual-control approval required)`);
  }

  return {
    kind,
    compliant: blockers.length === 0,
    blockers,
  };
}

function evaluateBioIncident(incident, nowMs = Date.now()) {
  const blockers = [];
  const tier = INCIDENT_TIERS.has(String(incident.notificationTier || '').toUpperCase())
    ? String(incident.notificationTier).toUpperCase()
    : 'IMMEDIATE_FSAP_FORM3_THEFT_LOSS_RELEASE';

  const deadlineHours =
    tier === 'IMMEDIATE_FSAP_FORM3_THEFT_LOSS_RELEASE'
      ? 1
      : tier === 'HHS_DNA_REDFLAG_FBI_WMD_24H'
        ? 24
        : tier === 'EU_NIS2_HEALTH_BIO_24H'
          ? 24
          : 24;

  const detectedMs = incident.detectedAt ? new Date(incident.detectedAt).getTime() : nowMs;
  const deadlineMs = detectedMs + deadlineHours * 3600 * 1000;
  const notifiedMs = incident.regulatorNotifiedAt ? new Date(incident.regulatorNotifiedAt).getTime() : null;
  const fsapClockOverdue = notifiedMs ? notifiedMs > deadlineMs : nowMs > deadlineMs;

  if (incident.status !== 'CLOSED') {
    if (!incident.regulatorNotifiedAt) {
      blockers.push(
        `Open ${tier} biorisk incident "${incident.id}" has not been reported via CDC/USDA FSAP Form 3 / FBI WMD / CSIRT`
      );
    }
    if (fsapClockOverdue) {
      blockers.push(`Statutory ${deadlineHours}h biosecurity notification clock breached for incident "${incident.id}"`);
    }
    if (!incident.containmentLockdownVerified) {
      blockers.push(`BSL-3/4 emergency containment lock-down & effluent sterilization continuity not verified for incident "${incident.id}"`);
    }
    if (String(incident.severity || '').toUpperCase() === 'CRITICAL') {
      blockers.push(`CRITICAL select-agent / biosecurity incident "${incident.id}" remains ${incident.status}`);
    }
  }

  return {
    notificationTier: tier,
    deadlineHours,
    deadlineAt: new Date(deadlineMs).toISOString(),
    fsapClockOverdue,
    remainingMinutes: Math.round((deadlineMs - nowMs) / 60000),
    blockers,
  };
}

function formatUsdCents(centsBigInt) {
  const neg = centsBigInt < 0n;
  const abs = neg ? -centsBigInt : centsBigInt;
  const dollars = abs / 100n;
  const cents = abs % 100n;
  const formattedDollars = dollars.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  return `${neg ? '-' : ''}$${formattedDollars}.${cents.toString().padStart(2, '0')}`;
}

function calculateBioExposure(facility, metrics = {}) {
  const blockerCount = BigInt(Math.max(0, Number(metrics.blockerCount || 0)));
  const overdueIncidentCount = BigInt(Math.max(0, Number(metrics.overdueIncidentCount || 0)));
  const activeSuites = BigInt(Math.max(1, Number(facility.activeContainmentSuites || 2)));
  // Average BSL-3/4 bioreactor or vaccine batch quarantine & shutdown loss: $240,000/day per suite
  const dailySuiteShutdownCents = BigInt(Math.max(25000, Number(facility.dailyBatchShutdownUsd || 240000))) * 100n;
  // 42 U.S.C. §262a / 42 CFR §73.21 FSAP Institutional Civil Money Penalty: $500,000.00 per entity violation
  const fsapPenaltyPerViolationCents = 50000000n;
  // Overdue FSAP Form 3 / FBI WMD reporting enforcement surcharge: $250,000.00 per overdue incident
  const overdueForm3SurchargeCents = 25000000n;

  const estimatedShutdownDays = blockerCount > 0n ? (blockerCount > 5n ? 5n : blockerCount) : 0n;
  const batchShutdownExposureCents =
    blockerCount > 0n ? activeSuites * dailySuiteShutdownCents * estimatedShutdownDays : 0n;
  const fsapCivilPenaltyCents =
    blockerCount * fsapPenaltyPerViolationCents + overdueIncidentCount * overdueForm3SurchargeCents;

  const isEu = String(facility.bioRegion || '').toUpperCase() === 'EU_ECDC_ISO35001';
  // EU NIS2 Essential Health/Biopharma Entity penalty exposure reserve ($10,800,000 equivalent)
  const nis2ReserveCents = isEu && blockerCount >= 2n ? 1080000000n : 0n;
  const totalExposureCents = batchShutdownExposureCents + fsapCivilPenaltyCents + nis2ReserveCents;

  return {
    currency: 'USD',
    batchShutdownExposureUsdCents: batchShutdownExposureCents.toString(),
    fsapCivilPenaltyUsdCents: fsapCivilPenaltyCents.toString(),
    nis2ReserveUsdCents: nis2ReserveCents.toString(),
    totalExposureUsdCents: totalExposureCents.toString(),
    totalExposureFormatted: formatUsdCents(totalExposureCents),
  };
}

module.exports = {
  BIO_REGIONS,
  LAB_DOMAINS,
  LAB_OT_CLASSES,
  AUDIT_STAGES,
  INCIDENT_TIERS,
  CURATED_NCBI_PATHOGENS,
  SHA256_RE,
  validateFsapEntityId,
  validateCliaIsoLabId,
  validateNcbiTaxId,
  classifyFacilityScope,
  buildBaselineControls,
  evaluateLabOtAsset,
  evaluateBioriskAudit,
  evaluateDnaOrderOrPatch,
  evaluateBioIncident,
  formatUsdCents,
  calculateBioExposure,
};
