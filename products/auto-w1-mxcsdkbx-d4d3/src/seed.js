import {
  appendAuditChain,
  generateEd25519KeyRecord,
  generateId,
  generateTotpSecret,
  signCertificate,
} from './security.js';
import {
  classifyLngFacility,
  evaluateCryogenicTelemetry,
  evaluateSafetyPlcGate,
  generateEicCode,
  generateValidImoNumber,
} from './lng-engine.js';
import { createInitialControlStates } from './compliance-engine.js';
import { generateKekRecord, sealEvidence } from './vault-engine.js';

/**
 * Seed realistic commercial LNG portfolio (Liquefaction Export Terminal,
 * European FSRU Regasification Hub, and Asia-Pacific LNG Marine Bunkering Terminal)
 * with 100% authentic domain identifiers and valid cryptographic certificates.
 */

export function buildSeedState(options = {}) {
  const signingKey = generateEd25519KeyRecord('lngsf');
  const kekV1 = generateKekRecord(1);
  const totpSecret = options.totpSecret || generateTotpSecret();
  const apiKey = options.apiKey || 'lngsf_admin_demo_key_2026_v1';

  const eicRotterdam = generateEicCode('21W-NL-GATELNG1');
  const eicBunker = generateEicCode('21Z-SG-JURONGL1');
  const imoFsru = generateValidImoNumber('984215');
  const imoBunker = generateValidImoNumber('991042');

  const store = {
    meta: {
      service: 'LNGSecForge',
      version: '1.0.0',
      createdAt: new Date().toISOString(),
      apiKey,
      totpSecret,
      globalEmergencyFreeze: false,
      freezeReason: null,
      freezeUpdatedAt: null,
    },
    signingKeys: [signingKey],
    revokedJtis: [],
    vaultKeks: [kekV1],
    vaultEvidence: [],
    facilities: [],
    safetyGateRuns: [],
    firmwareRuns: [],
    telemetryRuns: [],
    incidents: [],
    waivers: [],
    vendors: [],
    portalGrants: [],
    webhooks: [],
    webhookDeliveries: [],
    auditChain: [],
  };

  const rawFacilities = [
    {
      id: 'fac_sabine_export',
      name: 'Sabine Gulf LNG Liquefaction & Export Terminal',
      operator: 'Gulf Coast CryoEnergy LLC',
      location: 'Cameron Parish, LA, USA',
      facilityType: 'LIQUEFACTION_EXPORT',
      jurisdiction: 'US',
      storageCapacityM3: 640000,
      throughputMtpa: 18.0,
      waterfrontMarine: true,
      fsruOffshore: false,
      identifiers: {
        phmsaLngId: 'PHMSA-LNG-39412-TRN1',
        fercDocket: 'CP22-486-000',
        uscgFacilityId: 'USCG-127-PORT-4092',
        eicCode: null,
        imoNumber: null,
        primaryAssetId: 'LNG-SABINE-TRAIN-0101',
      },
    },
    {
      id: 'fac_gate_fsru',
      name: 'North Sea Gate FSRU & Regasification Hub',
      operator: 'EuroCryo Grid Terminals B.V.',
      location: 'Rotterdam Maasvlakte, Netherlands',
      facilityType: 'FSRU_OFFSHORE',
      jurisdiction: 'EU',
      storageCapacityM3: 174000,
      throughputMtpa: 5.2,
      waterfrontMarine: true,
      fsruOffshore: true,
      identifiers: {
        phmsaLngId: null,
        fercDocket: null,
        uscgFacilityId: null,
        eicCode: eicRotterdam,
        imoNumber: imoFsru,
        primaryAssetId: 'LNG-GATE-FSRU-0201',
      },
    },
    {
      id: 'fac_jurong_bunker',
      name: 'Jurong Island LNG Marine Bunkering & Peak-Shaving Hub',
      operator: 'Pacific CleanMarine LNG Pte Ltd',
      location: 'Jurong Island, Singapore',
      facilityType: 'BUNKERING_HUB',
      jurisdiction: 'GLOBAL',
      storageCapacityM3: 90000,
      throughputMtpa: 1.4,
      waterfrontMarine: true,
      fsruOffshore: false,
      identifiers: {
        phmsaLngId: 'PHMSA-LNG-51208-BNK1',
        fercDocket: null,
        uscgFacilityId: 'USCG-127-PACF-7721',
        eicCode: eicBunker,
        imoNumber: imoBunker,
        primaryAssetId: 'LNG-JURONG-JETTY-0301',
      },
    },
  ];

  for (const rf of rawFacilities) {
    const classification = classifyLngFacility(rf);
    const scopeCert = signCertificate(
      'LNSC1',
      {
        facilityId: rf.id,
        name: rf.name,
        riskTier: classification.riskTier,
        sevesoTier: classification.sevesoTier,
        frameworks: classification.applicableFrameworks,
      },
      signingKey
    );
    const fac = {
      ...rf,
      classification,
      controls: createInitialControlStates(),
      scopeCertToken: scopeCert.token,
      createdAt: new Date().toISOString(),
    };
    store.facilities.push(fac);

    // Seed baseline PASS 5-hard-block Safety-PLC / SIGTTO SSL gate run
    const safetyEval = evaluateSafetyPlcGate({
      shipShoreLink: {
        waterfrontActive: true,
        hardwiredFiberOrPneumaticSsl: true,
        esd1LiquidClosureSec: 18,
        esd1VaporClosureSec: 32,
        esd2PercDryBreakEnabled: true,
        esd2PercReleaseSec: 3,
        wanLoadingArmActuationEnabled: false,
      },
      safetyPlc: {
        keySwitchPosition: 'RUN',
        hardwareDataDiodeOrSl3Dmz: true,
        rogueCellularOrVpnModemDetected: false,
        directCorporateItRoute: false,
      },
      cryoTank: {
        independentSil2Lshh: true,
        dualPressureTransmittersAndPsv: true,
        ltdStratificationProfilerActive: true,
        tankRolloverInterlockBypassed: false,
      },
      gasFireSis: {
        hardwiredCh4LelEsd: true,
        ch4AlarmLelPct: 15,
        ch4TripLelPct: 30,
        cryoSpillTroughRtdActive: true,
        cryoSpillTripTempC: -120,
        delugeHighExpFoamArmed: true,
      },
      processInterlocks: {
        compressorAntisurgeOverspeedHardwired: true,
        bahxCooldownRateCPerMin: 1.4,
        bahxMaxStreamDeltaTC: 18,
        hasVaporizer: true,
        vaporizerFreezeProtectionActive: true,
      },
    });
    const gateCert = signCertificate(
      'LNSG1',
      {
        facilityId: fac.id,
        verdict: safetyEval.verdict,
        safetyScorePct: safetyEval.safetyScorePct,
      },
      signingKey
    );
    store.safetyGateRuns.push({
      id: generateId('sgr'),
      facilityId: fac.id,
      assetId: fac.identifiers.primaryAssetId,
      evaluation: safetyEval,
      certificateToken: gateCert.token,
      createdAt: new Date().toISOString(),
    });

    // Seed baseline nominal cryogenic physics & methane telemetry run
    const teleEval = evaluateCryogenicTelemetry({
      tempTopC: -161.6,
      tempBottomC: -161.3,
      densityTopKgM3: 447.2,
      densityBottomKgM3: 453.4,
      tankPressureMbarG: 112.5,
      tankMawpMbarG: 290,
      baselineBorPctPerDay: 0.08,
      actualBorPctPerDay: 0.082,
      recentPressureSamplesMbarG: [111.8, 112.1, 112.4, 112.5],
      flareDrePct: 99.6,
      bogFlaredKg: 120,
      directVentedCh4Kg: 0,
      cargoOrSendoutVolumeM3: 155000,
      lngPriceUsdPerMmbtu: 12.85,
    });
    const teleCert = signCertificate(
      'LNCR1',
      {
        facilityId: fac.id,
        status: teleEval.status,
        rolloverRisk: teleEval.rolloverRisk,
        cargoValueUsdCents: teleEval.valuation.cargoValueUsdCents,
      },
      signingKey
    );
    store.telemetryRuns.push({
      id: generateId('tel'),
      facilityId: fac.id,
      tankTag: `${fac.id.toUpperCase()}-TK01`,
      evaluation: teleEval,
      certificateToken: teleCert.token,
      createdAt: new Date().toISOString(),
    });
  }

  // Seed baseline vendor attestation
  const vendorCert = signCertificate(
    'LNVN1',
    {
      vendorName: 'CryoArm Marine Loading Systems AG',
      facilityId: 'fac_sabine_export',
      scope: 'Marine Loading Arm PERC ESD-2 & SIGTTO SSL Fiber Coupler',
      iec62443Certified: true,
      fatMalwareScanClean: true,
    },
    signingKey
  );
  store.vendors.push({
    id: generateId('vnd'),
    facilityId: 'fac_sabine_export',
    vendorName: 'CryoArm Marine Loading Systems AG',
    category: 'LOADING_ARM_OEM',
    scope: 'Marine Loading Arm PERC ESD-2 & SIGTTO SSL Fiber Coupler',
    iec62443Certified: true,
    fatMalwareScanClean: true,
    zeroHardcodedCreds: true,
    expiresAt: new Date(Date.now() + 365 * 86400000).toISOString(),
    certificateToken: vendorCert.token,
    createdAt: new Date().toISOString(),
  });

  // Seed baseline 15-year encrypted vault evidence
  sealEvidence(store, {
    facilityId: 'fac_sabine_export',
    title: 'Annual SIGTTO SSL ESD-1/ESD-2 & PERC Witnessed Functional Test Report',
    category: 'SIGTTO_SSL_PROOF',
    retentionDays: 5479,
    legalHold: false,
    actor: 'seed',
    content: JSON.stringify({
      facilityId: 'fac_sabine_export',
      esd1LiquidSec: 18,
      esd1VaporSec: 32,
      esd2PercSec: 3,
      witnessedBy: 'USCG COTP Port Arthur Marine Safety Unit',
    }),
  });

  appendAuditChain(store.auditChain, {
    action: 'FACTORY_SEED_INITIALIZED',
    actor: 'system',
    facilityId: null,
    summary: 'Initialized LNGSecForge v1.0.0 with 3 commercial LNG terminals/FSRUs, Ed25519 JWKS, and 15-year AES-256-GCM vault',
    metadata: { facilitiesCount: store.facilities.length, kekVersion: 1 },
  });

  return store;
}
