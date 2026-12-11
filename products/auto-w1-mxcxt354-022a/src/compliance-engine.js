/**
 * RigSecForge 18-Control Offshore OT & Well-Control Compliance Matrix (RIG-01 .. RIG-18)
 * - Controls RIG-01..RIG-04 are NON-WAIVABLE Life-Safety Invariants (HTTP 403 on waiver attempt).
 * - Controls RIG-05..RIG-18 support Dual-Control 2FA TOTP time-boxed waivers with expiration radar.
 */

export const NON_WAIVABLE_CONTROL_IDS = Object.freeze(['RIG-01', 'RIG-02', 'RIG-03', 'RIG-04']);

export const CONTROL_CATALOG = Object.freeze([
  {
    id: 'RIG-01',
    domain: 'BOP Well-Control Safety',
    title: 'Hard-Wired BOP Blind-Shear Ram Deadman / Autoshear & Acoustic Backup',
    standard: 'API STD 53 / BSEE 30 CFR 250.734',
    waivable: false,
  },
  {
    id: 'RIG-02',
    domain: 'Safety-PLC Integrity',
    title: 'Independent SIL-2/3 ESD-0/ESD-1 Safety-PLC & Physical RUN Key-Switch',
    standard: 'IEC 61511 / NORSOK Z-015',
    waivable: false,
  },
  {
    id: 'RIG-03',
    domain: 'Fire & Gas ESD',
    title: 'Hard-Wired H2S / Hydrocarbon LEL ESD-1/2 & Un-Bypassed Deluge Integrity',
    standard: 'API RP 14C / UK OSCR 2015',
    waivable: false,
  },
  {
    id: 'RIG-04',
    domain: 'Well Barriers & IGS',
    title: 'Two-Barrier Well Integrity (NORSOK D-010) & FPSO IGS O2 <= 8% Guard',
    standard: 'NORSOK D-010 / SOLAS ISGOTT',
    waivable: false,
  },
  {
    id: 'RIG-05',
    domain: 'Zone & Conduit Segmentation',
    title: 'IEC 62443 SL-3+ Hardware Data Diode Between Drilling OT and Crew VSAT/Starlink',
    standard: 'IEC 62443-3-3 / NOROG 104',
    waivable: true,
  },
  {
    id: 'RIG-06',
    domain: 'Subsea Wellhead Security',
    title: 'Authenticated Subsea Control Module (SCM) & LMRP EQD Interlock',
    standard: 'API RP 17F / IADC Cyber',
    waivable: true,
  },
  {
    id: 'RIG-07',
    domain: 'Firmware Supply Chain',
    title: 'Signed BOP/ESD PLC Firmware (Ed25519/ECDSA) + CycloneDX/SPDX SBOM & 0 KEV',
    standard: 'IEC 62443-4-1 / EU CRA',
    waivable: true,
  },
  {
    id: 'RIG-08',
    domain: 'Maintenance Window Guard',
    title: 'Out-of-Hole / Dual-Barrier Verified + LOTO Gate Before PLC Flashing',
    standard: 'BSEE 30 CFR 250.420 / NORSOK D-010',
    waivable: true,
  },
  {
    id: 'RIG-09',
    domain: 'Telemetry Anti-Spoof',
    title: 'BOP Accumulator, Pit-Volume Kick & Sensor Replay-Freeze Anomaly Detection',
    standard: 'API STD 53 / IADC Cyber',
    waivable: true,
  },
  {
    id: 'RIG-10',
    domain: 'Remote Vendor Access',
    title: 'Zero-Trust Jump-Host with 2FA TOTP & Session Recording for OEM Support',
    standard: 'NOROG 104 / USCG 33 CFR 101',
    waivable: true,
  },
  {
    id: 'RIG-11',
    domain: 'Removable Media Control',
    title: 'Dual-Engine Kiosk Scan & USB Port Physical Lock on Cyber-Chair & HPU HMIs',
    standard: 'IEC 62443-3-3 SR 2.3',
    waivable: true,
  },
  {
    id: 'RIG-12',
    domain: 'Network Access Control',
    title: '802.1X / MAC-Bound Switch Port Enforcement & Rogue Cellular/Wi-Fi Detection',
    standard: 'NOROG 104 Req. 06',
    waivable: true,
  },
  {
    id: 'RIG-13',
    domain: 'Incident Readiness',
    title: '1h BSEE/NRC & 24h Havtil/UK HSE/NIS2 Cyber-Physical Reporting Playbook',
    standard: 'EU NIS2 Art. 23 / USCG NVIC',
    waivable: true,
  },
  {
    id: 'RIG-14',
    domain: 'Backup & Golden Images',
    title: 'Offline Air-Gapped Golden PLC/SCADA Logic Backups Tested Quarterly',
    standard: 'BSEE SEMS / IEC 62443 SR 7.3',
    waivable: true,
  },
  {
    id: 'RIG-15',
    domain: 'Dynamic Positioning OT',
    title: 'DP-2/DP-3 Reference System (DGPS/Hydroacoustic) Spoof & Isolation Guard',
    standard: 'IMO MSC/Circ.645 / IACS E26',
    waivable: true,
  },
  {
    id: 'RIG-16',
    domain: 'FPSO Offloading Security',
    title: 'Shuttle-Tanker Tandem Offloading Telemetry Authentication & Breakaway ESD',
    standard: 'OCIMF / ISGOTT 6th Ed.',
    waivable: true,
  },
  {
    id: 'RIG-17',
    domain: 'Contractor & OEM TPRM',
    title: 'Annual Drilling Contractor / ROV / Logging Vendor OT Attestation Ledger',
    standard: 'BSEE 30 CFR 250.1914 / API RP 75',
    waivable: true,
  },
  {
    id: 'RIG-18',
    domain: 'Cryptographic Retention',
    title: '15-Year AES-256-GCM SEMS & Well-Control Evidence Retention Vault',
    standard: 'EU 2013/30 / BSEE SEMS Audit',
    waivable: true,
  },
]);

export function createInitialControlStates(failingIds = []) {
  const failSet = new Set(failingIds);
  return CONTROL_CATALOG.map((c) => ({
    controlId: c.id,
    status: failSet.has(c.id) ? 'FAIL' : 'PASS',
    updatedAt: new Date().toISOString(),
    notes: failSet.has(c.id) ? 'Pending offshore remediation' : 'Verified compliant',
  }));
}

export function evaluateCompliancePosture(facility, waivers = []) {
  const nowMs = Date.now();
  const stateMap = new Map((facility.controls || []).map((s) => [s.controlId, s]));
  const activeWaiverMap = new Map();
  for (const w of waivers) {
    if (
      w.facilityId === facility.id &&
      w.status === 'ACTIVE' &&
      (!w.expiresAt || Date.parse(w.expiresAt) > nowMs)
    ) {
      activeWaiverMap.set(w.controlId, w);
    }
  }

  let passCount = 0;
  let waivedCount = 0;
  let failCount = 0;
  let nonWaivableFailCount = 0;

  const controls = CONTROL_CATALOG.map((def) => {
    const state = stateMap.get(def.id) || { controlId: def.id, status: 'FAIL' };
    const waiver = activeWaiverMap.get(def.id) || null;
    let effectiveStatus = state.status === 'PASS' ? 'PASS' : 'FAIL';
    if (effectiveStatus === 'FAIL' && waiver && def.waivable) {
      effectiveStatus = 'WAIVED';
    }
    if (effectiveStatus === 'PASS') passCount += 1;
    else if (effectiveStatus === 'WAIVED') waivedCount += 1;
    else {
      failCount += 1;
      if (!def.waivable) nonWaivableFailCount += 1;
    }
    return {
      ...def,
      rawStatus: state.status,
      effectiveStatus,
      waiverId: waiver ? waiver.id : null,
      waiverExpiresAt: waiver ? waiver.expiresAt : null,
      notes: state.notes || '',
    };
  });

  const total = CONTROL_CATALOG.length;
  const scorePct = Math.round(((passCount + waivedCount) / total) * 100);
  const auditRegressionGatePassed = failCount === 0 && nonWaivableFailCount === 0;

  return {
    facilityId: facility.id,
    totalControls: total,
    passCount,
    waivedCount,
    failCount,
    nonWaivableFailCount,
    scorePct,
    auditRegressionGatePassed,
    controls,
  };
}
