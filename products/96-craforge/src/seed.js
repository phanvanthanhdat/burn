'use strict';

const { ensureSigningKeys, sha256Hex } = require('./security');
const { ensureVault, storeVaultDocument } = require('./vault-engine');
const {
  registerProduct,
  createOrUpdateAssessment,
  verifyAssessment,
  registerRelease,
  sealReleaseDoc,
  registerEnisaReport,
  advanceEnisaStage,
  certifyEnisaReport,
  submitCvdReport,
  createPortalInvite,
} = require('./compliance-engine');

function createInitialState() {
  const state = {
    meta: {
      product: 'CRAForge',
      version: '1.0.0',
      regulation: 'EU Cyber Resilience Act (Regulation (EU) 2024/2847)',
      createdAt: new Date().toISOString(),
    },
    governance: {
      globalFreeze: false,
      freezeReason: null,
      memberStateFreezes: {},
    },
    products: [],
    assessments: [],
    releases: [],
    enisaReports: [],
    cvdReports: [],
    waivers: [],
    portalInvites: [],
    portalSubmissions: [],
    webhooks: [],
    webhookDeliveries: [],
    lastRadarRun: null,
    auditLog: [],
  };

  ensureSigningKeys(state);
  ensureVault(state);

  const engActor = { id: 'eng_hannah', role: 'PSIRT_LEAD', memberStateScope: 'ALL' };
  const confActor = { id: 'officer_lukas', role: 'CONFORMITY_OFFICER', memberStateScope: 'ALL' };

  // 1. Germany (DE) — Annex III Class II Industrial Firewall (Passing & CE-Marked)
  const prodDe = registerProduct(
    state,
    {
      id: 'pde_plc_de',
      name: 'RheinGrid Industrial Firewall & PLC Gateway X9',
      modelNumber: 'RG-X9-IND',
      manufacturerName: 'RheinGrid Automation GmbH',
      eori: 'DE847291048219',
      cpe23: 'cpe:2.3:h:rheingrid:plc_gateway_x9:4.2.0:*:*:*:*:*:*:*',
      memberState: 'DE',
      operatorRole: 'MANUFACTURER',
      category: 'FIREWALLS_IDS_IPS',
      usesHarmonisedStandard: true,
      harmonisedStandardRef: 'EN IEC 62443-4-2 / prEN 40000',
      supportPeriodMonths: 84,
      globalTurnoverEurCents: '85000000000', // EUR 850M -> 2.5% = EUR 21.25M > EUR 15M floor
      securityContactEmail: 'psirt@rheingrid.de',
      cvdPolicyUrl: 'https://rheingrid.de/.well-known/security.txt',
    },
    engActor
  );

  const asmDe = createOrUpdateAssessment(
    state,
    {
      productId: prodDe.id,
      defaultAllPass: true,
      conformityModule: 'NOTIFIED_BODY_MODULE_BC_OR_H',
      notifiedBodyId: 'NB-0123',
      notifiedBodyCertRef: 'TUV-SUD-CRA-2026-88412',
    },
    engActor
  );
  verifyAssessment(state, asmDe.id, { notes: 'Module B+C EU-Type Exam verified by NB-0123' }, confActor);

  const relDe = registerRelease(
    state,
    {
      productId: prodDe.id,
      version: '4.2.0',
      sbom: {
        format: 'CYCLONEDX_1_5',
        components: [
          {
            name: 'openssl',
            version: '3.3.2',
            purl: 'pkg:generic/openssl@3.3.2',
            sha256: sha256Hex('openssl@3.3.2'),
            license: 'Apache-2.0',
            vulnerabilities: [],
          },
          {
            name: 'linux-kernel-lts',
            version: '6.6.58',
            purl: 'pkg:generic/linux-kernel@6.6.58',
            sha256: sha256Hex('linux-kernel@6.6.58'),
            license: 'GPL-2.0-only',
            vulnerabilities: [
              { cve: 'CVE-2026-10411', cvss: 7.8, activelyExploited: true, patched: true, vexStatus: 'FIXED' },
            ],
          },
        ],
      },
    },
    engActor
  );
  sealReleaseDoc(state, relDe.id, { signatoryTitle: 'VP Product Security & CE Conformity' }, confActor);

  // Closed & certified Art. 14 ENISA AEV report on DE product
  const awareDe = new Date(Date.now() - 48 * 3600 * 1000).toISOString();
  const repDe = registerEnisaReport(
    state,
    {
      productId: prodDe.id,
      releaseId: relDe.id,
      reportType: 'ACTIVELY_EXPLOITED_VULNERABILITY',
      cveId: 'CVE-2026-10411',
      cvssScore: 7.8,
      title: 'Modbus TCP Parser Heap Overflow (Patched in 4.2.0)',
      affectedVersions: ['4.1.9'],
      awareAt: awareDe,
    },
    engActor
  );
  advanceEnisaStage(state, repDe.id, { stage: 'EARLY_WARNING_24H', timestamp: new Date(Date.parse(awareDe) + 6 * 3600 * 1000).toISOString() }, engActor);
  advanceEnisaStage(state, repDe.id, { stage: 'NOTIFICATION_72H', timestamp: new Date(Date.parse(awareDe) + 28 * 3600 * 1000).toISOString() }, engActor);
  advanceEnisaStage(state, repDe.id, { stage: 'MITIGATION_AVAILABLE', timestamp: new Date(Date.parse(awareDe) + 32 * 3600 * 1000).toISOString() }, engActor);
  advanceEnisaStage(state, repDe.id, { stage: 'USER_ADVISORY', timestamp: new Date(Date.parse(awareDe) + 33 * 3600 * 1000).toISOString() }, engActor);
  advanceEnisaStage(state, repDe.id, { stage: 'FINAL_REPORT', timestamp: new Date(Date.parse(awareDe) + 40 * 3600 * 1000).toISOString() }, engActor);
  certifyEnisaReport(state, repDe.id, confActor);

  // 2. France (FR) — Annex IV Critical HSM (Blocked due to unpatched KEV on draft RC)
  const prodFr = registerProduct(
    state,
    {
      id: 'pde_hsm_fr',
      name: 'HexaVault Cryptographic Hardware Security Box H5',
      modelNumber: 'HV-HSM-500',
      manufacturerName: 'HexaVault Sécurité SAS',
      eori: 'FR394810294812',
      cpe23: 'cpe:2.3:h:hexavault:hsm_h5:2.1.0:*:*:*:*:*:*:*',
      memberState: 'FR',
      operatorRole: 'MANUFACTURER',
      category: 'HARDWARE_SECURITY_BOXES_HSM',
      usesHarmonisedStandard: true,
      supportPeriodMonths: 120,
      globalTurnoverEurCents: '40000000000', // EUR 400M -> EUR 15M statutory floor applies
      securityContactEmail: 'cert@hexavault.fr',
      cvdPolicyUrl: 'https://hexavault.fr/.well-known/security.txt',
    },
    engActor
  );

  const asmFr = createOrUpdateAssessment(
    state,
    {
      productId: prodFr.id,
      defaultAllPass: true,
      conformityModule: 'EUCC_OR_NOTIFIED_BODY_MODULE_BC_H',
      euccCertRef: 'ANSSI-EUCC-HIGH-2026-041',
    },
    engActor
  );
  verifyAssessment(state, asmFr.id, { notes: 'EUCC High assurance certificate verified' }, confActor);

  const relFr = registerRelease(
    state,
    {
      productId: prodFr.id,
      version: '2.1.0-rc1',
      sbom: {
        format: 'CYCLONEDX_1_5',
        components: [
          {
            name: 'pkcs11-bridge',
            version: '1.4.0',
            purl: 'pkg:generic/pkcs11-bridge@1.4.0',
            sha256: sha256Hex('pkcs11-bridge@1.4.0'),
            license: 'BSD-3-Clause',
            vulnerabilities: [
              { cve: 'CVE-2026-41022', cvss: 9.4, activelyExploited: true, patched: false },
            ],
          },
        ],
      },
    },
    engActor
  );

  // Active Art. 14 ENISA AEV report still within 24h window
  registerEnisaReport(
    state,
    {
      productId: prodFr.id,
      releaseId: relFr.id,
      reportType: 'ACTIVELY_EXPLOITED_VULNERABILITY',
      cveId: 'CVE-2026-41022',
      cvssScore: 9.4,
      title: 'PKCS#11 Session Token Bypass Under Active Exploitation',
      affectedVersions: ['2.0.9', '2.1.0-rc1'],
      awareAt: new Date(Date.now() - 3 * 3600 * 1000).toISOString(),
    },
    engActor
  );

  // 3. Netherlands (NL) — Annex III Class I Smart Home Lock with Harmonised Standard (Passing)
  const prodNl = registerProduct(
    state,
    {
      id: 'pde_lock_nl',
      name: 'OranjeHome Smart Lock & Matter Hub S2',
      modelNumber: 'OH-LOCK-S2',
      manufacturerName: 'OranjeHome IoT B.V.',
      eori: 'NL293847102934',
      cpe23: 'cpe:2.3:h:oranjehome:smartlock_s2:1.8.3:*:*:*:*:*:*:*',
      memberState: 'NL',
      operatorRole: 'MANUFACTURER',
      category: 'SMART_HOME_SECURITY',
      usesHarmonisedStandard: true,
      harmonisedStandardRef: 'EN 18031-1 / EN 18031-2',
      supportPeriodMonths: 60,
      globalTurnoverEurCents: '12000000000',
      securityContactEmail: 'security@oranjehome.nl',
      cvdPolicyUrl: 'https://oranjehome.nl/.well-known/security.txt',
    },
    engActor
  );

  const asmNl = createOrUpdateAssessment(
    state,
    {
      productId: prodNl.id,
      defaultAllPass: true,
      conformityModule: 'MODULE_A_VIA_HARMONISED_STANDARD',
    },
    engActor
  );
  verifyAssessment(state, asmNl.id, { notes: 'Harmonised standard EN 18031 applied in full' }, confActor);

  const relNl = registerRelease(
    state,
    {
      productId: prodNl.id,
      version: '1.8.3',
      sbom: {
        format: 'SPDX_2_3',
        components: [
          {
            name: 'mbedtls',
            version: '3.6.1',
            purl: 'pkg:generic/mbedtls@3.6.1',
            sha256: sha256Hex('mbedtls@3.6.1'),
            license: 'Apache-2.0',
            vulnerabilities: [],
          },
        ],
      },
    },
    engActor
  );
  sealReleaseDoc(state, relNl.id, { signatoryTitle: 'Director of IoT Compliance' }, confActor);

  // Seed 1 CVD disclosure, 1 encrypted 10-year Technical File, and 1 Portal Invite
  submitCvdReport(
    state,
    {
      productId: prodNl.id,
      reporterAlias: 'sec-researcher-eu',
      severity: 'MEDIUM',
      activelyExploitedSuspected: false,
      summary: 'BLE pairing rate-limit window allows 5 retries/min instead of 3',
    },
    engActor
  );

  storeVaultDocument(
    state,
    {
      productId: prodDe.id,
      memberState: 'DE',
      docType: 'ANNEX_VII_TECHNICAL_FILE',
      title: 'RheinGrid X9 — Annex VII Threat Model, PenTest & Module B+C Dossier',
      content: 'EU CRA Annex VII Technical Documentation — Threat Model STRIDE, Secure Boot Verification, NB-0123 Test Report #88412.',
      legalHold: true,
      legalHoldReason: 'Art. 13(13) Mandatory 10-Year MSA Technical File Retention',
    },
    confActor
  );

  createPortalInvite(
    state,
    {
      productId: prodDe.id,
      partnerName: 'TÜV SÜD Notified Body NB-0123',
      partnerRole: 'NOTIFIED_BODY',
      pin: 'CRA-NB-2026',
    },
    confActor
  );

  return state;
}

module.exports = { createInitialState };
