'use strict';

const {
  ensureSigningKeys,
  getActiveSigningKey,
  sha256Hex,
  appendAudit,
} = require('./security');
const {
  createSdJwtPresentation,
  createMdocPresentation,
} = require('./eidas-engine');
const {
  registerRelyingParty,
  certifyRelyingParty,
  registerQtsp,
  certifyQtspLotl,
  verifyWalletPresentation,
  recordQesValidation,
  reportIncident,
  createPortalInvite,
} = require('./compliance-engine');
const { ensureVault, storeVaultDocument } = require('./vault-engine');

function computeIso17442Lei(base18) {
  const clean = String(base18).toUpperCase().slice(0, 18).padEnd(18, '0');
  const full = `${clean}00`;
  let num = '';
  for (let i = 0; i < full.length; i += 1) {
    const code = full.charCodeAt(i);
    num += code >= 48 && code <= 57 ? full[i] : String(code - 55);
  }
  const rem = BigInt(num) % 97n;
  const check = String(98n - rem).padStart(2, '0');
  return `${clean}${check}`;
}

function createSeededState() {
  const state = {
    meta: {
      product: 'eIDASForge',
      version: '1.0.0',
      regulation: 'EU eIDAS 2.0 (Regulation EU 2024/1183)',
      createdAt: new Date().toISOString(),
    },
    apiKeys: [
      { id: 'usr_admin', name: 'Platform Trust Admin', role: 'ADMIN', memberStateScope: 'ALL', key: 'eidas_adm_demo_001' },
      { id: 'usr_director', name: 'EU eIDAS Trust Director', role: 'EIDAS_TRUST_DIRECTOR', memberStateScope: 'ALL', key: 'eidas_dir_demo_001' },
      { id: 'usr_dpo', name: 'Lead Privacy & DPO Officer', role: 'PRIVACY_DPO_OFFICER', memberStateScope: 'ALL', key: 'eidas_dpo_demo_001' },
      { id: 'usr_ops', name: 'EUDI Wallet Verifier Ops', role: 'WALLET_VERIFIER_OPS', memberStateScope: 'ALL', key: 'eidas_ops_demo_001' },
      { id: 'usr_de_bsi', name: 'DE BSI / BNetzA Liaison', role: 'DE_BSI_LIAISON', memberStateScope: 'DE', key: 'eidas_de_demo_001' },
      { id: 'usr_auditor', name: 'Read-Only CAB Auditor', role: 'AUDITOR', memberStateScope: 'ALL', key: 'eidas_aud_demo_001' },
    ],
    governance: {
      supervisoryFreeze: false,
      freezeReason: null,
      freezeUpdatedAt: null,
      freezeUpdatedBy: null,
    },
    relyingParties: [],
    qtsps: [],
    verifications: [],
    qesValidations: [],
    incidents: [],
    waivers: [],
    radarRuns: [],
    portalInvites: [],
    revokedStatusIndices: [999, 1024],
    webhooks: [],
    webhookDeliveries: [],
    auditLog: [],
  };

  ensureSigningKeys(state);
  ensureVault(state);

  const adminActor = { id: 'usr_admin', role: 'ADMIN', memberStateScope: 'ALL' };
  const directorActor = { id: 'usr_director', role: 'EIDAS_TRUST_DIRECTOR', memberStateScope: 'ALL' };
  const dpoActor = { id: 'usr_dpo', role: 'PRIVACY_DPO_OFFICER', memberStateScope: 'ALL' };
  const activeKey = getActiveSigningKey(state);

  const now = Date.now();
  const oneYearAhead = new Date(now + 365 * 86_400_000).toISOString();
  const sixMonthsAgo = new Date(now - 180 * 86_400_000).toISOString();

  // 1. Register 3 EU LOTL QTSPs
  const qtspDe = registerQtsp(state, {
    id: 'qtsp_de_bundestrust',
    name: 'BundesTrust Qualifizierte Dienste GmbH',
    lei: computeIso17442Lei('529900BUNDESTRST01'),
    memberState: 'DE',
    serviceType: 'QCertForESig',
    qualifiedStatus: 'GRANTED',
    lotlSequenceNumber: 358,
    supervisoryBody: 'Bundesnetzagentur (BNetzA) / BSI Germany',
    cabName: 'TÜV Informationstechnik GmbH (ETSI EN 319 403)',
    cabAuditDate: sixMonthsAgo,
    cabAuditExpiresAt: oneYearAhead,
    issuerJwks: [{ kid: activeKey.kid, kty: 'OKP', crv: 'Ed25519', x: activeKey.x }],
  }, adminActor);
  certifyQtspLotl(state, qtspDe.id, directorActor, 'Verified against EU LOTL #358');

  const qtspFr = registerQtsp(state, {
    id: 'qtsp_fr_certigna',
    name: 'Hexagone QEAA & Trust Services SAS',
    lei: computeIso17442Lei('969500HEXAGONEQT02'),
    memberState: 'FR',
    serviceType: 'QEAA_ISSUER',
    qualifiedStatus: 'GRANTED',
    lotlSequenceNumber: 358,
    supervisoryBody: 'ANSSI France',
    cabName: 'LSTI Accredited CAB France',
    cabAuditDate: sixMonthsAgo,
    cabAuditExpiresAt: oneYearAhead,
    issuerJwks: [{ kid: activeKey.kid, kty: 'OKP', crv: 'Ed25519', x: activeKey.x }],
  }, adminActor);
  certifyQtspLotl(state, qtspFr.id, directorActor, 'Verified ANSSI QEAA issuer');

  const qtspNl = registerQtsp(state, {
    id: 'qtsp_nl_lowlandsseal',
    name: 'Lowlands Qualified Seal & Timestamp B.V.',
    lei: computeIso17442Lei('724500LOWLANDSQL03'),
    memberState: 'NL',
    serviceType: 'QCertForESeal',
    qualifiedStatus: 'GRANTED',
    lotlSequenceNumber: 358,
    supervisoryBody: 'RDI (Rijksinspectie Digitale Infrastructuur) NL',
    cabName: 'BSI Group Netherlands B.V.',
    cabAuditDate: sixMonthsAgo,
    cabAuditExpiresAt: oneYearAhead,
  }, adminActor);
  certifyQtspLotl(state, qtspNl.id, directorActor, 'Verified RDI QSeal provider');

  // 2. Register 3 EU Relying Parties (DE Banking, FR VLOP Age Proof, NL Healthcare)
  const rpDe = registerRelyingParty(state, {
    id: 'rp_de_nordbank',
    name: 'NordRhein Digital Bank AG',
    eudiRpId: 'EU.RP.DE.NORDBANK01',
    lei: computeIso17442Lei('529900NORDRHEINB01'),
    memberState: 'DE',
    sector: 'BANKING_FINANCE',
    euMonthlyActiveUsers: 4_200_000,
    purpose: 'PSD2_SCA_LOGIN',
    requestedAttributes: ['family_name', 'given_name', 'iban', 'pseudonym_id'],
    unlinkabilityMode: 'EPHEMERAL_PAIRWISE',
    walletFeeEurCents: '0',
    supportsPseudonyms: true,
    privacyDashboardEnabled: true,
    linkedQtspIds: [qtspDe.id],
  }, adminActor);
  certifyRelyingParty(state, rpDe.id, dpoActor, 'Art. 5b registration verified for PSD2 SCA EUDI Wallet login');

  const rpFr = registerRelyingParty(state, {
    id: 'rp_fr_lumiere',
    name: 'Lumière Stream EU SAS (VLOP)',
    eudiRpId: 'EU.RP.FR.LUMIERE002',
    lei: computeIso17442Lei('969500LUMIEREEU002'),
    memberState: 'FR',
    sector: 'VLOP_DSA',
    euMonthlyActiveUsers: 52_000_000,
    purpose: 'AGE_VERIFICATION',
    requestedAttributes: ['age_over_18', 'pseudonym_id'],
    unlinkabilityMode: 'ZKP_PREDICATE',
    walletFeeEurCents: '0',
    supportsPseudonyms: true,
    privacyDashboardEnabled: true,
    linkedQtspIds: [qtspFr.id],
  }, adminActor);
  certifyRelyingParty(state, rpFr.id, dpoActor, 'Art. 5f(3) VLOP zero-knowledge age proof verified');

  const rpNl = registerRelyingParty(state, {
    id: 'rp_nl_meditrust',
    name: 'MediTrust Benelux Zorgportaal B.V.',
    eudiRpId: 'EU.RP.NL.MEDITRST03',
    lei: computeIso17442Lei('724500MEDITRUST003'),
    memberState: 'NL',
    sector: 'HEALTHCARE',
    euMonthlyActiveUsers: 1_850_000,
    purpose: 'HEALTHCARE_EHIC',
    requestedAttributes: ['family_name', 'given_name', 'birth_date', 'ehic_number', 'resident_country'],
    unlinkabilityMode: 'SINGLE_USE_BATCH',
    walletFeeEurCents: '0',
    supportsPseudonyms: true,
    privacyDashboardEnabled: true,
    linkedQtspIds: [qtspNl.id],
  }, adminActor);
  certifyRelyingParty(state, rpNl.id, directorActor, 'Art. 5f(2)(d) Healthcare EHIC EUDI Wallet acceptance verified');

  // 3. Seed Live Verified SD-JWT VC & ISO 18013-5 mdoc Presentations
  const sdJwtSample = createSdJwtPresentation({
    issuerKeyRecord: activeKey,
    issuerDid: 'did:web:bundestrust.de:eudi',
    vct: 'urn:eu.europa.ec.eudi:pid:1',
    disclosableClaims: {
      family_name: 'Weber',
      given_name: 'Hannah',
      birth_date: '1991-04-12',
      iban: 'DE89370400440532013000',
      pseudonym_id: 'psn_pair_99a4c1',
    },
    discloseKeys: ['family_name', 'given_name', 'iban', 'pseudonym_id'],
    statusListIndex: 42,
  });
  verifyWalletPresentation(state, {
    rpId: rpDe.id,
    format: 'SD_JWT_VC',
    compactSdJwt: sdJwtSample.compact,
    loa: 'HIGH',
  }, adminActor);

  const mdocSample = createMdocPresentation({
    issuerKeyRecord: activeKey,
    docType: 'eu.europa.ec.eudi.pid.1',
    namespace: 'eu.europa.ec.eudi.pid.1',
    elements: { age_over_18: true, pseudonym_id: 'zkp_age_77b21' },
  });
  verifyWalletPresentation(state, {
    rpId: rpFr.id,
    format: 'ISO_18013_5_MDOC',
    mdoc: mdocSample,
    loa: 'HIGH',
  }, adminActor);

  // 4. Seed Live QES Validation (Art. 25(2) Handwritten Equivalent)
  recordQesValidation(state, {
    rpId: rpDe.id,
    qtspId: qtspDe.id,
    documentName: 'SEPA-Credit-Facility-Master-Agreement-2026.pdf',
    documentSha256: sha256Hex('SEPA-Credit-Facility-Master-Agreement-2026'),
    signatureFormat: 'PAdES',
    signatureLevel: 'QES',
    signedAt: new Date(now - 3600_000).toISOString(),
    certValidFrom: sixMonthsAgo,
    certValidUntil: oneYearAhead,
    qscdBacked: true,
    loa: 'HIGH',
    revocationChecked: true,
    revocationStatus: 'GOOD',
  }, adminActor);

  // 5. Seed an Open (Within 24h SLA) Art. 19a / 5c Incident for Monitoring
  reportIncident(state, {
    rpId: rpDe.id,
    qtspId: qtspDe.id,
    memberState: 'DE',
    title: 'Transient OCSP responder latency spike during peak EUDI Wallet verification',
    severity: 'MEDIUM',
    category: 'REVOCATION_SERVICE_DEGRADATION',
    affectedWalletUnits: 0,
    detectedAt: new Date(now - 2 * 3600_000).toISOString(),
    notifiedAt: new Date(now - 3600_000).toISOString(),
    supervisoryAuthority: 'Bundesnetzagentur (BNetzA) / BSI Germany',
  }, adminActor);

  // 6. Seed 7-Year AES-256-GCM Evidence Vault Document & External Portal Invite
  storeVaultDocument(state, {
    rpId: rpDe.id,
    memberState: 'DE',
    docType: 'WRPAC_REGISTRATION_DOSSIER',
    title: 'NordRhein Digital Bank Art. 5b WRPAC & DPIA Evidence Pack (2026)',
    content: JSON.stringify({
      eudiRpId: rpDe.eudiRpId,
      lei: rpDe.lei,
      supervisoryAuthority: 'BSI Germany',
      dpiaRef: 'DPIA-2026-EUDI-001',
    }),
  }, adminActor);

  createPortalInvite(state, {
    rpId: rpDe.id,
    portalRole: 'SUPERVISORY_BODY',
    recipientName: 'BSI / BNetzA eIDAS 2.0 Supervisory Desk',
    recipientEmail: 'eidas2-supervision@bsi-demo.eu',
    pin: 'BSI2026#99',
  }, adminActor);

  appendAudit(state, 'FACTORY_SEED_INITIALIZED', adminActor, {
    rps: state.relyingParties.length,
    qtsps: state.qtsps.length,
  });

  return state;
}

module.exports = { createSeededState, computeIso17442Lei };
