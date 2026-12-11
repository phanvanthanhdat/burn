'use strict';

const crypto = require('node:crypto');
const {
  randomId,
  sha256Hex,
  generateEd25519Keypair,
  generateVaultKey,
  encryptVaultBlob,
  signEd25519Certificate,
  appendAudit
} = require('./security');

const DEMO_KEYS = {
  admin: 'af_adm_demo_00000000000000000000000000000001',
  it_ops: 'af_it_demo_000000000000000000000000000000002',
  security_lead: 'af_sec_demo_00000000000000000000000000000003',
  hr_ops: 'af_hr_demo_000000000000000000000000000000004',
  observer: 'af_obs_demo_00000000000000000000000000000005'
};

function daysAgoIso(days) {
  return new Date(Date.now() - days * 86400000).toISOString();
}

function daysFromNowIso(days) {
  return new Date(Date.now() + days * 86400000).toISOString();
}

function createSeedState() {
  const signingKey = generateEd25519Keypair('afk_primary_v1');
  const vaultKey = generateVaultKey('afv_primary_v1');
  const portalSecret = crypto.randomBytes(32).toString('hex');
  const nowIso = new Date().toISOString();

  const employees = [
    {
      id: 'emp_01',
      name: 'Elena Vance',
      email: 'elena.vance@acmecloud.io',
      department: 'Engineering',
      title: 'Principal Staff Engineer',
      location: 'San Francisco, CA',
      status: 'ACTIVE',
      hiredAt: '2024-03-10',
      terminationDate: null,
      createdAt: daysAgoIso(360),
      updatedAt: nowIso
    },
    {
      id: 'emp_02',
      name: 'Marcus Chen',
      email: 'marcus.chen@acmecloud.io',
      department: 'Security',
      title: 'Head of Security',
      location: 'Seattle, WA',
      status: 'ACTIVE',
      hiredAt: '2023-11-01',
      terminationDate: null,
      createdAt: daysAgoIso(400),
      updatedAt: nowIso
    },
    {
      id: 'emp_03',
      name: 'Priya Nair',
      email: 'priya.nair@acmecloud.io',
      department: 'Finance',
      title: 'VP Finance',
      location: 'New York, NY',
      status: 'ACTIVE',
      hiredAt: '2024-06-15',
      terminationDate: null,
      createdAt: daysAgoIso(220),
      updatedAt: nowIso
    },
    {
      id: 'emp_04',
      name: 'Jordan Rivera',
      email: 'jordan.rivera@acmecloud.io',
      department: 'Sales',
      title: 'Account Executive',
      location: 'Austin, TX',
      status: 'OFFBOARDING',
      hiredAt: '2024-01-20',
      terminationDate: daysAgoIso(18).slice(0, 10),
      createdAt: daysAgoIso(380),
      updatedAt: nowIso
    },
    {
      id: 'emp_05',
      name: 'Hannah Lindqvist',
      email: 'hannah.lindqvist@acmecloud.io',
      department: 'Design',
      title: 'Lead Product Designer',
      location: 'Remote — EU',
      status: 'ACTIVE',
      hiredAt: '2025-11-01',
      terminationDate: null,
      createdAt: daysAgoIso(30),
      updatedAt: nowIso
    },
    {
      id: 'emp_06',
      name: 'Devon Brooks',
      email: 'devon.brooks@acmecloud.io',
      department: 'Engineering',
      title: 'Backend Engineer',
      location: 'Denver, CO',
      status: 'ACTIVE',
      hiredAt: '2025-05-12',
      terminationDate: null,
      createdAt: daysAgoIso(180),
      updatedAt: nowIso
    }
  ];

  const certHandoverId = 'cert_handover_seed01';
  const handoverPayload = {
    certId: certHandoverId,
    type: 'HARDWARE_HANDOVER_CUSTODY',
    standard: 'SOC2_CC6.1_ISO27001_A5.9',
    workspace: 'AcmeCloud IT & Security',
    assetId: 'ast_01',
    assetTag: 'AF-LPT-0001',
    serialNumber: 'C02M3MAX9911',
    serialHash: sha256Hex('C02M3MAX9911'),
    manufacturer: 'Apple',
    model: 'MacBook Pro 16" M3 Max',
    category: 'LAPTOP',
    employeeId: 'emp_01',
    employeeEmail: 'elena.vance@acmecloud.io',
    employeeName: 'Elena Vance',
    conditionGrade: 'EXCELLENT',
    notes: 'Sealed factory box verified',
    acceptedPolicyTerms: true,
    signedAt: daysAgoIso(240)
  };
  const signedHandover = signEd25519Certificate(handoverPayload, signingKey, 'AFHC1');

  const certWipeId = 'cert_wipe_seed01';
  const wipePayload = {
    certId: certWipeId,
    type: 'NIST_SP_800_88_MEDIA_SANITIZATION',
    standard: 'NIST_SP_800_88_REV1_SOC2_CC6.7',
    workspace: 'AcmeCloud IT & Security',
    assetId: 'ast_07',
    assetTag: 'AF-LPT-0007',
    serialNumber: 'PF4X1CRB7702',
    manufacturer: 'Lenovo',
    model: 'ThinkPad X1 Carbon Gen 12',
    method: 'CRYPTO_ERASE',
    passes: 1,
    toolUsed: 'NVMe Sanitize Crypto Erase',
    operatorEmail: 'it-ops@acmecloud.io',
    verifierEmail: 'marcus.chen@acmecloud.io',
    wipeLogSha256: sha256Hex('NVME-CRYPTO-ERASE-OK-PF4X1CRB7702'),
    vaultItemId: null,
    wipedAt: daysAgoIso(5)
  };
  const signedWipe = signEd25519Certificate(wipePayload, signingKey, 'AFWC1');

  const certificates = [
    {
      id: certWipeId,
      typ: 'AFWC1',
      kid: signedWipe.kid,
      fingerprint: signedWipe.fingerprint,
      assetId: 'ast_07',
      assetTag: 'AF-LPT-0007',
      employeeId: null,
      employeeEmail: null,
      issuedAt: daysAgoIso(5),
      summary: 'NIST 800-88 CRYPTO_ERASE wipe for AF-LPT-0007 verified by marcus.chen@acmecloud.io',
      payload: wipePayload,
      certificate: signedWipe.certificate
    },
    {
      id: certHandoverId,
      typ: 'AFHC1',
      kid: signedHandover.kid,
      fingerprint: signedHandover.fingerprint,
      assetId: 'ast_01',
      assetTag: 'AF-LPT-0001',
      employeeId: 'emp_01',
      employeeEmail: 'elena.vance@acmecloud.io',
      issuedAt: daysAgoIso(240),
      summary: 'Handover receipt for AF-LPT-0001 (Apple MacBook Pro 16" M3 Max) to Elena Vance',
      payload: handoverPayload,
      certificate: signedHandover.certificate
    }
  ];

  const assets = [
    {
      id: 'ast_01',
      assetTag: 'AF-LPT-0001',
      serialNumber: 'C02M3MAX9911',
      category: 'LAPTOP',
      manufacturer: 'Apple',
      model: 'MacBook Pro 16" M3 Max',
      specs: '64GB RAM / 2TB NVMe',
      osName: 'macOS',
      osVersion: '15.2',
      status: 'ASSIGNED',
      conditionGrade: 'EXCELLENT',
      location: 'San Francisco, CA',
      vendor: 'Apple Business Manager',
      purchaseDate: daysAgoIso(250).slice(0, 10),
      warrantyExpiresAt: daysFromNowIso(480).slice(0, 10),
      purchasePriceCents: 399900,
      salvageValueCents: 40000,
      usefulLifeMonths: 36,
      currency: 'USD',
      internalNotes: 'PO-2025-1001 ABM DEP Auto-Enroll',
      assignedToEmployeeId: 'emp_01',
      assignedToEmail: 'elena.vance@acmecloud.io',
      assignedToName: 'Elena Vance',
      assignedAt: daysAgoIso(242),
      handoverSignedAt: daysAgoIso(240),
      handoverCertificateId: certHandoverId,
      lastWipeCertificateId: null,
      lastWipedAt: null,
      offboardingCaseId: null,
      lostStolenReport: null,
      endpointPosture: {
        diskEncrypted: true,
        encryptionTool: 'FileVault 2',
        mdmEnrolled: true,
        mdmProvider: 'Kandji',
        edrActive: true,
        edrProvider: 'CrowdStrike Falcon',
        firewallEnabled: true,
        osUpToDate: true,
        screenLockMaxSeconds: 180,
        lastCheckinAt: daysAgoIso(1),
        recoveryKeyEscrowed: true
      },
      complianceException: null,
      custodyHistory: [
        { id: 'cst_01b', ts: daysAgoIso(240), eventType: 'HANDOVER_SIGNED', actor: 'elena.vance@acmecloud.io', certificateId: certHandoverId },
        { id: 'cst_01a', ts: daysAgoIso(242), eventType: 'ASSIGNED_TO_EMPLOYEE', actor: 'it-ops@acmecloud.io', employeeEmail: 'elena.vance@acmecloud.io' }
      ],
      createdAt: daysAgoIso(250),
      updatedAt: daysAgoIso(1)
    },
    {
      id: 'ast_02',
      assetTag: 'AF-LPT-0002',
      serialNumber: 'C02M3PRO4422',
      category: 'LAPTOP',
      manufacturer: 'Apple',
      model: 'MacBook Pro 14" M3 Pro',
      specs: '36GB RAM / 1TB NVMe',
      osName: 'macOS',
      osVersion: '15.2',
      status: 'ASSIGNED',
      conditionGrade: 'GOOD',
      location: 'Seattle, WA',
      vendor: 'Apple Business Manager',
      purchaseDate: daysAgoIso(320).slice(0, 10),
      warrantyExpiresAt: daysFromNowIso(20).slice(0, 10),
      purchasePriceCents: 279900,
      salvageValueCents: 28000,
      usefulLifeMonths: 36,
      currency: 'USD',
      internalNotes: 'AppleCare+ expiring soon — renew or rotate',
      assignedToEmployeeId: 'emp_02',
      assignedToEmail: 'marcus.chen@acmecloud.io',
      assignedToName: 'Marcus Chen',
      assignedAt: daysAgoIso(315),
      handoverSignedAt: daysAgoIso(314),
      handoverCertificateId: certHandoverId,
      lastWipeCertificateId: null,
      lastWipedAt: null,
      offboardingCaseId: null,
      lostStolenReport: null,
      endpointPosture: {
        diskEncrypted: true,
        encryptionTool: 'FileVault 2',
        mdmEnrolled: true,
        mdmProvider: 'Kandji',
        edrActive: true,
        edrProvider: 'CrowdStrike Falcon',
        firewallEnabled: true,
        osUpToDate: true,
        screenLockMaxSeconds: 120,
        lastCheckinAt: daysAgoIso(0),
        recoveryKeyEscrowed: true
      },
      complianceException: null,
      custodyHistory: [
        { id: 'cst_02a', ts: daysAgoIso(315), eventType: 'ASSIGNED_TO_EMPLOYEE', actor: 'it-ops@acmecloud.io', employeeEmail: 'marcus.chen@acmecloud.io' }
      ],
      createdAt: daysAgoIso(320),
      updatedAt: nowIso
    },
    {
      id: 'ast_03',
      assetTag: 'AF-LPT-0003',
      serialNumber: 'DLXPS159988',
      category: 'LAPTOP',
      manufacturer: 'Dell',
      model: 'XPS 15 9530',
      specs: '32GB RAM / 1TB SSD',
      osName: 'Windows',
      osVersion: '11 Pro 23H2',
      status: 'ASSIGNED',
      conditionGrade: 'GOOD',
      location: 'Denver, CO',
      vendor: 'CDW Enterprise',
      purchaseDate: daysAgoIso(180).slice(0, 10),
      warrantyExpiresAt: daysFromNowIso(520).slice(0, 10),
      purchasePriceCents: 229900,
      salvageValueCents: 23000,
      usefulLifeMonths: 36,
      currency: 'USD',
      internalNotes: 'BitLocker disabled after BIOS update — needs immediate IT remediation',
      assignedToEmployeeId: 'emp_06',
      assignedToEmail: 'devon.brooks@acmecloud.io',
      assignedToName: 'Devon Brooks',
      assignedAt: daysAgoIso(175),
      handoverSignedAt: null,
      handoverCertificateId: null,
      lastWipeCertificateId: null,
      lastWipedAt: null,
      offboardingCaseId: null,
      lostStolenReport: null,
      endpointPosture: {
        diskEncrypted: false,
        encryptionTool: 'BitLocker',
        mdmEnrolled: true,
        mdmProvider: 'Microsoft Intune',
        edrActive: false,
        edrProvider: 'Defender for Endpoint',
        firewallEnabled: true,
        osUpToDate: false,
        screenLockMaxSeconds: 600,
        lastCheckinAt: daysAgoIso(22),
        recoveryKeyEscrowed: false
      },
      complianceException: null,
      custodyHistory: [
        { id: 'cst_03a', ts: daysAgoIso(175), eventType: 'ASSIGNED_TO_EMPLOYEE', actor: 'it-ops@acmecloud.io', employeeEmail: 'devon.brooks@acmecloud.io' }
      ],
      createdAt: daysAgoIso(180),
      updatedAt: daysAgoIso(22)
    },
    {
      id: 'ast_04',
      assetTag: 'AF-LPT-0004',
      serialNumber: 'C02AIRM31100',
      category: 'LAPTOP',
      manufacturer: 'Apple',
      model: 'MacBook Air 15" M3',
      specs: '24GB RAM / 512GB SSD',
      osName: 'macOS',
      osVersion: '15.1',
      status: 'RETURN_REQUESTED',
      conditionGrade: 'GOOD',
      location: 'Austin, TX',
      vendor: 'Apple Business Manager',
      purchaseDate: daysAgoIso(360).slice(0, 10),
      warrantyExpiresAt: daysFromNowIso(360).slice(0, 10),
      purchasePriceCents: 189900,
      salvageValueCents: 19000,
      usefulLifeMonths: 36,
      currency: 'USD',
      internalNotes: 'Offboarding return overdue — return box shipped via FedEx',
      assignedToEmployeeId: 'emp_04',
      assignedToEmail: 'jordan.rivera@acmecloud.io',
      assignedToName: 'Jordan Rivera',
      assignedAt: daysAgoIso(355),
      handoverSignedAt: daysAgoIso(354),
      handoverCertificateId: certHandoverId,
      lastWipeCertificateId: null,
      lastWipedAt: null,
      offboardingCaseId: 'off_seed01',
      lostStolenReport: null,
      endpointPosture: {
        diskEncrypted: true,
        encryptionTool: 'FileVault 2',
        mdmEnrolled: true,
        mdmProvider: 'Kandji',
        edrActive: true,
        edrProvider: 'CrowdStrike Falcon',
        firewallEnabled: true,
        osUpToDate: true,
        screenLockMaxSeconds: 300,
        lastCheckinAt: daysAgoIso(19),
        recoveryKeyEscrowed: true
      },
      complianceException: null,
      custodyHistory: [
        { id: 'cst_04b', ts: daysAgoIso(18), eventType: 'OFFBOARDING_RETURN_REQUESTED', actor: 'hr@acmecloud.io', offboardingCaseId: 'off_seed01' }
      ],
      createdAt: daysAgoIso(360),
      updatedAt: daysAgoIso(18)
    },
    {
      id: 'ast_05',
      assetTag: 'AF-MOB-0005',
      serialNumber: 'IP15PRO88776',
      category: 'MOBILE',
      manufacturer: 'Apple',
      model: 'iPhone 15 Pro',
      specs: '256GB / Corporate eSIM',
      osName: 'iOS',
      osVersion: '18.2',
      status: 'RETURNED_PENDING_WIPE',
      conditionGrade: 'MINOR_WEAR',
      location: 'HQ IT Intake Bench',
      vendor: 'Verizon Enterprise',
      purchaseDate: daysAgoIso(300).slice(0, 10),
      warrantyExpiresAt: daysFromNowIso(65).slice(0, 10),
      purchasePriceCents: 119900,
      salvageValueCents: 12000,
      usefulLifeMonths: 24,
      currency: 'USD',
      internalNotes: 'Returned by Jordan Rivera — awaiting dual-control NIST 800-88 wipe before stock',
      assignedToEmployeeId: 'emp_04',
      assignedToEmail: 'jordan.rivera@acmecloud.io',
      assignedToName: 'Jordan Rivera',
      assignedAt: daysAgoIso(290),
      handoverSignedAt: daysAgoIso(289),
      handoverCertificateId: certHandoverId,
      lastWipeCertificateId: null,
      lastWipedAt: null,
      offboardingCaseId: 'off_seed01',
      lostStolenReport: null,
      endpointPosture: {
        diskEncrypted: true,
        encryptionTool: 'iOS Data Protection',
        mdmEnrolled: true,
        mdmProvider: 'Kandji',
        edrActive: false,
        edrProvider: '',
        firewallEnabled: true,
        osUpToDate: true,
        screenLockMaxSeconds: 60,
        lastCheckinAt: daysAgoIso(3),
        recoveryKeyEscrowed: true
      },
      complianceException: null,
      custodyHistory: [
        { id: 'cst_05b', ts: daysAgoIso(2), eventType: 'RETURN_RECEIVED_PENDING_WIPE', actor: 'it-ops@acmecloud.io', offboardingCaseId: 'off_seed01' }
      ],
      createdAt: daysAgoIso(300),
      updatedAt: daysAgoIso(2)
    },
    {
      id: 'ast_06',
      assetTag: 'AF-LPT-0006',
      serialNumber: 'C02M4PRO6655',
      category: 'LAPTOP',
      manufacturer: 'Apple',
      model: 'MacBook Pro 14" M4 Pro',
      specs: '48GB RAM / 1TB NVMe',
      osName: 'macOS',
      osVersion: '15.2',
      status: 'PENDING_HANDOVER',
      conditionGrade: 'EXCELLENT',
      location: 'Remote — EU',
      vendor: 'Apple Business Manager',
      purchaseDate: daysAgoIso(20).slice(0, 10),
      warrantyExpiresAt: daysFromNowIso(1070).slice(0, 10),
      purchasePriceCents: 289900,
      salvageValueCents: 29000,
      usefulLifeMonths: 36,
      currency: 'USD',
      internalNotes: 'Delivered to Hannah Lindqvist — awaiting portal AFHC1 handover signature',
      assignedToEmployeeId: 'emp_05',
      assignedToEmail: 'hannah.lindqvist@acmecloud.io',
      assignedToName: 'Hannah Lindqvist',
      assignedAt: daysAgoIso(10),
      handoverSignedAt: null,
      handoverCertificateId: null,
      lastWipeCertificateId: null,
      lastWipedAt: null,
      offboardingCaseId: null,
      lostStolenReport: null,
      endpointPosture: {
        diskEncrypted: true,
        encryptionTool: 'FileVault 2',
        mdmEnrolled: true,
        mdmProvider: 'Kandji',
        edrActive: true,
        edrProvider: 'CrowdStrike Falcon',
        firewallEnabled: true,
        osUpToDate: true,
        screenLockMaxSeconds: 180,
        lastCheckinAt: daysAgoIso(1),
        recoveryKeyEscrowed: true
      },
      complianceException: null,
      custodyHistory: [
        { id: 'cst_06a', ts: daysAgoIso(10), eventType: 'ASSIGNED_TO_EMPLOYEE', actor: 'it-ops@acmecloud.io', employeeEmail: 'hannah.lindqvist@acmecloud.io' }
      ],
      createdAt: daysAgoIso(20),
      updatedAt: daysAgoIso(1)
    },
    {
      id: 'ast_07',
      assetTag: 'AF-LPT-0007',
      serialNumber: 'PF4X1CRB7702',
      category: 'LAPTOP',
      manufacturer: 'Lenovo',
      model: 'ThinkPad X1 Carbon Gen 12',
      specs: '32GB RAM / 1TB NVMe',
      osName: 'Ubuntu',
      osVersion: '24.04 LTS',
      status: 'WIPED_READY',
      conditionGrade: 'EXCELLENT',
      location: 'HQ Vault — Shelf B2',
      vendor: 'Lenovo Direct',
      purchaseDate: daysAgoIso(120).slice(0, 10),
      warrantyExpiresAt: daysFromNowIso(970).slice(0, 10),
      purchasePriceCents: 215000,
      salvageValueCents: 21500,
      usefulLifeMonths: 36,
      currency: 'USD',
      internalNotes: 'Sanitized via NIST 800-88 Crypto Erase — ready for next hire',
      assignedToEmployeeId: null,
      assignedToEmail: null,
      assignedToName: null,
      assignedAt: null,
      handoverSignedAt: null,
      handoverCertificateId: null,
      lastWipeCertificateId: certWipeId,
      lastWipedAt: daysAgoIso(5),
      offboardingCaseId: null,
      lostStolenReport: null,
      endpointPosture: {
        diskEncrypted: true,
        encryptionTool: 'LUKS2',
        mdmEnrolled: true,
        mdmProvider: 'FleetDM',
        edrActive: true,
        edrProvider: 'CrowdStrike Falcon',
        firewallEnabled: true,
        osUpToDate: true,
        screenLockMaxSeconds: 180,
        lastCheckinAt: daysAgoIso(5),
        recoveryKeyEscrowed: true
      },
      complianceException: null,
      custodyHistory: [
        { id: 'cst_07a', ts: daysAgoIso(5), eventType: 'NIST_800_88_WIPED', actor: 'it-ops@acmecloud.io', certificateId: certWipeId }
      ],
      createdAt: daysAgoIso(120),
      updatedAt: daysAgoIso(5)
    },
    {
      id: 'ast_08',
      assetTag: 'AF-KEY-0008',
      serialNumber: 'YK5CNFC20491',
      category: 'SECURITY_KEY',
      manufacturer: 'Yubico',
      model: 'YubiKey 5C NFC FIPS',
      specs: 'FIDO2 / WebAuthn Hardware Token',
      osName: 'Firmware',
      osVersion: '5.7',
      status: 'ASSIGNED',
      conditionGrade: 'EXCELLENT',
      location: 'New York, NY',
      vendor: 'Yubico Enterprise',
      purchaseDate: daysAgoIso(210).slice(0, 10),
      warrantyExpiresAt: daysFromNowIso(880).slice(0, 10),
      purchasePriceCents: 9500,
      salvageValueCents: 0,
      usefulLifeMonths: 60,
      currency: 'USD',
      internalNotes: 'Hardware MFA key for Finance wire approvals',
      assignedToEmployeeId: 'emp_03',
      assignedToEmail: 'priya.nair@acmecloud.io',
      assignedToName: 'Priya Nair',
      assignedAt: daysAgoIso(205),
      handoverSignedAt: daysAgoIso(205),
      handoverCertificateId: certHandoverId,
      lastWipeCertificateId: null,
      lastWipedAt: null,
      offboardingCaseId: null,
      lostStolenReport: null,
      endpointPosture: null,
      complianceException: null,
      custodyHistory: [
        { id: 'cst_08a', ts: daysAgoIso(205), eventType: 'ASSIGNED_TO_EMPLOYEE', actor: 'it-ops@acmecloud.io', employeeEmail: 'priya.nair@acmecloud.io' }
      ],
      createdAt: daysAgoIso(210),
      updatedAt: daysAgoIso(205)
    }
  ];

  const offboardingCases = [
    {
      id: 'off_seed01',
      employeeId: 'emp_04',
      employeeName: 'Jordan Rivera',
      employeeEmail: 'jordan.rivera@acmecloud.io',
      department: 'Sales',
      terminationDate: daysAgoIso(18).slice(0, 10),
      returnSlaDays: 14,
      returnDueAt: daysAgoIso(4),
      shippingAddress: 'HQ IT Vault, 548 Market St, San Francisco, CA',
      returnBoxSent: true,
      notes: 'iPhone returned to HQ bench; MacBook Air 15" still overdue for FedEx drop-off',
      status: 'RETURNED_AWAITING_WIPE',
      atRiskBookValueCents: 132000,
      items: [
        {
          assetId: 'ast_04',
          assetTag: 'AF-LPT-0004',
          serialNumber: 'C02AIRM31100',
          model: 'Apple MacBook Air 15" M3',
          bookValueCents: 132000,
          returnStatus: 'RETURN_REQUESTED',
          carrier: null,
          trackingNumber: null,
          shippedAt: null,
          receivedAt: null,
          receivedCondition: null,
          damageFeeCents: 0,
          wipeCertificateId: null,
          buyoutApprovedCents: null
        },
        {
          assetId: 'ast_05',
          assetTag: 'AF-MOB-0005',
          serialNumber: 'IP15PRO88776',
          model: 'Apple iPhone 15 Pro',
          bookValueCents: 75000,
          returnStatus: 'RECEIVED_PENDING_WIPE',
          carrier: 'FEDEX',
          trackingNumber: '784910229384',
          shippedAt: daysAgoIso(5),
          receivedAt: daysAgoIso(2),
          receivedCondition: 'MINOR_WEAR',
          damageFeeCents: 0,
          wipeCertificateId: null,
          buyoutApprovedCents: null
        }
      ],
      createdBy: 'hr@acmecloud.io',
      createdAt: daysAgoIso(18),
      closedAt: null
    }
  ];

  const vaultId1 = 'vlt_seed01';
  const aad1 = `assetforge:vault:${vaultId1}:asset:ast_01:PURCHASE_INVOICE`;
  const plain1 = 'INVOICE #ABM-2025-88412 | Apple Business Manager | MacBook Pro 16 M3 Max | Serial C02M3MAX9911 | Total $3,999.00 USD';
  const vaultId2 = 'vlt_seed02';
  const aad2 = `assetforge:vault:${vaultId2}:asset:ast_01:RECOVERY_KEY_ESCROW`;
  const plain2 = 'FILEVAULT2-PRK-ESCROW | Asset AF-LPT-0001 | Escrowed in Kandji MDM | Recovery Key Fingerprint: FV2-991A-44C2-88B1';

  const vaultItems = [
    {
      id: vaultId1,
      assetId: 'ast_01',
      assetTag: 'AF-LPT-0001',
      kind: 'PURCHASE_INVOICE',
      title: 'Apple Business Manager Invoice #ABM-2025-88412',
      aadContext: aad1,
      envelope: encryptVaultBlob(plain1, vaultKey, aad1),
      sha256: sha256Hex(plain1),
      createdBy: 'it-ops@acmecloud.io',
      createdAt: daysAgoIso(250)
    },
    {
      id: vaultId2,
      assetId: 'ast_01',
      assetTag: 'AF-LPT-0001',
      kind: 'RECOVERY_KEY_ESCROW',
      title: 'FileVault 2 Personal Recovery Key Escrow Receipt',
      aadContext: aad2,
      envelope: encryptVaultBlob(plain2, vaultKey, aad2),
      sha256: sha256Hex(plain2),
      createdBy: 'marcus.chen@acmecloud.io',
      createdAt: daysAgoIso(240)
    }
  ];

  const apiKeys = Object.entries(DEMO_KEYS).map(([role, raw]) => ({
    id: randomId('key'),
    label: `Demo ${role.replace('_', ' ').toUpperCase()} Key`,
    role,
    prefix: raw.slice(0, 15),
    hash: sha256Hex(raw),
    active: true,
    createdAt: nowIso
  }));

  const state = {
    schemaVersion: 1,
    workspace: {
      id: 'ws_acmecloud_it',
      name: 'AcmeCloud IT & Security',
      domain: 'acmecloud.io',
      soc2Framework: 'SOC2 CC6.1 / CC6.7 & ISO 27001 A.5.9 / A.7.14'
    },
    compliancePolicy: {
      requireDiskEncryption: true,
      requireMdm: true,
      requireEdrForLaptops: true,
      requireFirewallForLaptops: true,
      requireOsUpToDate: true,
      requireSignedHandover: true,
      maxScreenLockSeconds: 300,
      maxCheckinStaleDays: 14
    },
    portalSecret,
    activeSigningKid: signingKey.kid,
    signingKeys: [signingKey],
    activeVaultKid: vaultKey.kid,
    vaultKeys: [vaultKey],
    apiKeys,
    revokedJtis: [],
    portalLinks: [],
    employees,
    assets,
    offboardingCases,
    certificates,
    vaultItems,
    webhooks: [],
    webhookDeliveries: [],
    sweepCooldowns: {},
    lastSweepAt: null,
    auditLog: []
  };

  appendAudit(state, 'workspace.initialized', 'system', 'workspace', state.workspace.id, {
    assetsSeeded: assets.length,
    employeesSeeded: employees.length,
    certificatesSeeded: certificates.length
  });

  return state;
}

module.exports = {
  DEMO_KEYS,
  createSeedState
};
