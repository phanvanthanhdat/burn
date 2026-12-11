import { generateId } from './security.js';

/**
 * CCUSSecForge 18-Control Regulatory Catalog (CC-01..CC-18)
 * Maps US EPA 40 CFR 146 Subpart H, Subpart RR, IRS §45Q, PHMSA 49 CFR 195,
 * EU CCS 2009/31/EC, EU NZIA, EU ETS MRR, EU NIS2, ISO 27914 & IEC 62443/61511.
 *
 * Includes 4 NON-WAIVABLE SAFETY INVARIANTS (CC-01..CC-04 -> HTTP 403)
 * and an Audit Regression Gate that flags readiness drops or expired waivers.
 */

export const CONTROL_CATALOG = [
  {
    id: 'CC-01',
    domain: 'WELLHEAD_SAFETY',
    title: 'Hard-Wired SIL-2+ MIP (<=90% Fracture Pressure) PSHH & SSSV Shutdown',
    regulation: '40 CFR 146.88(a) / IEC 61511',
    nonWaivable: true,
    weight: 10,
  },
  {
    id: 'CC-02',
    domain: 'OT_AIRGAP',
    title: 'Safety-PLC Physical RUN Key-Switch, SL-3+ Data Diode & Zero Rogue Modems',
    regulation: 'IEC 62443-3-3 SL-3 / EU NIS2 Art. 21',
    nonWaivable: true,
    weight: 10,
  },
  {
    id: 'CC-03',
    domain: 'USDW_INTEGRITY',
    title: 'Positive Annulus-Tubing ΔP (>=5 bar) & Annual Mechanical Integrity Test (MIT)',
    regulation: '40 CFR 146.88(c) / 40 CFR 146.89',
    nonWaivable: true,
    weight: 10,
  },
  {
    id: 'CC-04',
    domain: 'CO2_PLUME_SAFETY',
    title: 'Supercritical CO2 IDLH Gas ESD (<=30,000 ppm), Moisture <=50 ppmv & Microseismic TLP Trip',
    regulation: 'PHMSA 49 CFR 195 / ISO 27914 §8.5',
    nonWaivable: true,
    weight: 10,
  },
  {
    id: 'CC-05',
    domain: 'FIRMWARE_OTA',
    title: 'Cryptographically Signed PLC/RTU Firmware with CycloneDX/SPDX SBOM & Zero KEV',
    regulation: 'IEC 62443-4-2 / EU CRA / NIS2',
    nonWaivable: false,
    weight: 5,
  },
  {
    id: 'CC-06',
    domain: 'FIRMWARE_OTA',
    title: 'Wellhead Shut-In Bleed-Down (<=10 bar) & Dual-Control 2FA e-Sig Before Flash',
    regulation: 'IEC 61511 §11.7 / EPA Class VI O&M',
    nonWaivable: false,
    weight: 5,
  },
  {
    id: 'CC-07',
    domain: 'CARBON_MRV',
    title: 'Coriolis Mass-Flow Meter Tamper/Replay Guard & Supercritical Density Physics Verification',
    regulation: '40 CFR Part 98 Subpart RR / IRS §45Q / EU ETS MRR',
    nonWaivable: false,
    weight: 6,
  },
  {
    id: 'CC-08',
    domain: 'CARBON_MRV',
    title: 'Immutable Mass-Balance Ledger (Injected - Vented - Fugitive - Leak = Net Sequestered)',
    regulation: 'IRS §45Q / EU ETS MRR / ISO 27914',
    nonWaivable: false,
    weight: 6,
  },
  {
    id: 'CC-09',
    domain: 'SEISMIC_AOR',
    title: 'Area of Review (AoR) 5-Year Plume Re-Evaluation & Microseismic Array Calibration',
    regulation: '40 CFR 146.84 / EU CCS Art. 13',
    nonWaivable: false,
    weight: 4,
  },
  {
    id: 'CC-10',
    domain: 'INCIDENT_RESPONSE',
    title: '15m AHJ Plume Alert, 1h PHMSA NRC / EPA Emergency Cease-Injection & 24h NIS2 Runbook',
    regulation: '49 CFR 195.52 / 40 CFR 146.94 / EU NIS2 Art. 23',
    nonWaivable: false,
    weight: 5,
  },
  {
    id: 'CC-11',
    domain: 'PIPELINE_OT',
    title: 'Sectionalizing Block-Valve Remote/Local Closure (<=15m) & SCADA Command Authentication',
    regulation: 'PHMSA 49 CFR 195.446 CRM / TSA Pipeline',
    nonWaivable: false,
    weight: 4,
  },
  {
    id: 'CC-12',
    domain: 'ACCESS_CONTROL',
    title: 'Zero Shared OT Credentials, Phishing-Resistant 2FA & Just-In-Time Vendor Jump Host',
    regulation: 'IEC 62443-3-3 SR 1.1 / NIS2 Art. 21(2)(j)',
    nonWaivable: false,
    weight: 4,
  },
  {
    id: 'CC-13',
    domain: 'EVIDENCE_VAULT',
    title: '20-Year (>=7,305-Day) AES-256-GCM Encrypted PISC, MIT & 45Q MRV Evidence Archive',
    regulation: '40 CFR 146.93 PISC / EU CCS Art. 18',
    nonWaivable: false,
    weight: 5,
  },
  {
    id: 'CC-14',
    domain: 'CRYPTO_ATTESTATION',
    title: 'Ed25519 Offline-Verifiable Compliance Certificates & Regular JWKS / KEK Rotation',
    regulation: 'ISO 27914 / NIST SP 800-57',
    nonWaivable: false,
    weight: 3,
  },
  {
    id: 'CC-15',
    domain: 'SUPPLY_CHAIN',
    title: 'Compressor, Wellhead & Downhole Gauge OEM Cybersecurity Supply-Chain Attestation',
    regulation: 'EU NIS2 Art. 21(2)(d) / IEC 62443-2-4',
    nonWaivable: false,
    weight: 3,
  },
  {
    id: 'CC-16',
    domain: 'FINANCIAL_ASSURANCE',
    title: 'EPA Class VI Plugging/PISC Financial Responsibility & 45Q Recapture Reserve Proof',
    regulation: '40 CFR 146.85 / EU CCS Art. 19',
    nonWaivable: false,
    weight: 3,
  },
  {
    id: 'CC-17',
    domain: 'REGULATOR_PORTAL',
    title: 'Zero-Leakage PIN-Gated EPA UIC / IRS 45Q / EU Competent Authority Read-Only Portal',
    regulation: '40 CFR 146.91 / EU CCS Art. 14',
    nonWaivable: false,
    weight: 3,
  },
  {
    id: 'CC-18',
    domain: 'DRILL_READINESS',
    title: 'Annual Cyber-Physical Blowout / CO2 Plume / Induced-Seismicity Tabletop Drill',
    regulation: '40 CFR 146.94 ERP / EU NIS2 / PHMSA',
    nonWaivable: false,
    weight: 4,
  },
];

export const NON_WAIVABLE_CONTROL_IDS = new Set(
  CONTROL_CATALOG.filter((c) => c.nonWaivable).map((c) => c.id),
);

export function getControlById(controlId) {
  return CONTROL_CATALOG.find((c) => c.id === String(controlId || '').toUpperCase()) || null;
}

export function initializeDefaultControlAssessments(facilityId) {
  const map = {};
  for (const ctrl of CONTROL_CATALOG) {
    map[ctrl.id] = {
      controlId: ctrl.id,
      facilityId,
      status: 'PASS',
      evidenceRef: null,
      notes: 'Baseline verified during commissioning',
      updatedBy: 'seed',
      updatedAt: new Date().toISOString(),
    };
  }
  return map;
}

export function computeReadinessPosture(state, facilityId) {
  const assessments = state.controlAssessments[facilityId] || {};
  const nowMs = Date.now();
  const activeWaivers = new Map();
  const expiredWaivers = [];

  for (const w of state.waivers || []) {
    if (w.facilityId !== facilityId || w.status !== 'ACTIVE') continue;
    if (new Date(w.expiresAt).getTime() <= nowMs) {
      expiredWaivers.push(w);
    } else {
      activeWaivers.set(w.controlId, w);
    }
  }

  let totalWeight = 0;
  let earnedWeight = 0;
  const failedNonWaivable = [];
  const failedControls = [];
  const waivedControls = [];
  const controls = [];

  for (const ctrl of CONTROL_CATALOG) {
    totalWeight += ctrl.weight;
    const record = assessments[ctrl.id] || { status: 'NOT_ASSESSED' };
    const status = String(record.status || 'NOT_ASSESSED').toUpperCase();
    const waiver = activeWaivers.get(ctrl.id) || null;

    let effectiveStatus = status;
    if (status === 'PASS') {
      earnedWeight += ctrl.weight;
    } else if (waiver && !ctrl.nonWaivable) {
      effectiveStatus = 'WAIVED';
      earnedWeight += Math.floor(ctrl.weight * 0.7);
      waivedControls.push(ctrl.id);
    } else {
      failedControls.push(ctrl.id);
      if (ctrl.nonWaivable) failedNonWaivable.push(ctrl.id);
    }

    controls.push({
      ...ctrl,
      status,
      effectiveStatus,
      waiverId: waiver ? waiver.id : null,
      notes: record.notes || null,
      updatedAt: record.updatedAt || null,
    });
  }

  const scorePct = totalWeight > 0 ? Number(((earnedWeight / totalWeight) * 100).toFixed(1)) : 0;
  const auditRegressionBlocked = failedNonWaivable.length > 0 || expiredWaivers.length > 0 || scorePct < 80;
  const postureGrade =
    failedNonWaivable.length > 0
      ? 'BLOCKED_SAFETY_INVARIANT'
      : scorePct >= 95
        ? 'AUDIT_READY_A'
        : scorePct >= 80
          ? 'CONDITIONAL_B'
          : 'REGRESSION_FAIL';

  return {
    facilityId,
    scorePct,
    postureGrade,
    auditRegressionBlocked,
    totalControls: CONTROL_CATALOG.length,
    passedCount: controls.filter((c) => c.effectiveStatus === 'PASS').length,
    waivedCount: waivedControls.length,
    failedCount: failedControls.length,
    failedNonWaivable,
    failedControls,
    expiredWaiverCount: expiredWaivers.length,
    controls,
    computedAt: new Date().toISOString(),
  };
}

export function createWaiverRecord({ facilityId, controlId, reason, mitigatingControls, approver, expiresInDays = 30 }) {
  const ctrl = getControlById(controlId);
  if (!ctrl) {
    return { ok: false, httpStatus: 404, error: `Unknown controlId: ${controlId}` };
  }
  if (ctrl.nonWaivable) {
    return {
      ok: false,
      httpStatus: 403,
      error: `Control ${ctrl.id} (${ctrl.title}) is a NON-WAIVABLE safety invariant and cannot be waived.`,
    };
  }
  const days = Math.min(90, Math.max(1, Number(expiresInDays) || 30));
  const now = new Date();
  const waiver = {
    id: generateId('wvr'),
    facilityId,
    controlId: ctrl.id,
    reason: String(reason || 'Compensating control active'),
    mitigatingControls: String(mitigatingControls || 'Manual dual-operator verification'),
    approver: String(approver || 'chief-engineer'),
    status: 'ACTIVE',
    createdAt: now.toISOString(),
    expiresAt: new Date(now.getTime() + days * 86400000).toISOString(),
  };
  return { ok: true, httpStatus: 201, waiver };
}
