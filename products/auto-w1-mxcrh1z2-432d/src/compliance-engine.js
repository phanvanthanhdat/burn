/**
 * HydroSecForge 18-Control Dam Safety & Hydro OT Cybersecurity Catalog (HY-01 .. HY-18)
 * Mapped across FERC 18 CFR Part 12D, NERC CIP, IEC 62443-3-3, ICOLD 154/194 & EU NIS2/CER.
 *
 * Non-Waivable Safety Invariants: HY-01, HY-02, HY-03, HY-04
 * Attempting to waive any non-waivable invariant MUST return HTTP 403.
 */

export const NON_WAIVABLE_CONTROLS = new Set(['HY-01', 'HY-02', 'HY-03', 'HY-04']);

export const HYDRO_CONTROL_CATALOG = [
  {
    id: 'HY-01',
    domain: 'Spillway Gate Safety',
    title: 'Spillway Radial/Tainter Gate Physical Interlock & Dual-Control Open Guard',
    framework: 'FERC Part 12D / USACE ER 1110-2-1156 / IEC 61511',
    nonWaivable: true,
    weight: 10,
    description: 'Hardware LOCAL/REMOTE key-switch, dual-channel dead-man permissive, mechanical over-travel limit switch, and zero direct WAN/IT remote open capability.',
  },
  {
    id: 'HY-02',
    domain: 'OT Network Isolation',
    title: 'Hydro Safety-PLC Air-Gap, RUN Key-Switch Lock & Zero Rogue Cellular Modem',
    framework: 'IEC 62443-3-3 SL-3 / NERC CIP-005 / EU NIS2',
    nonWaivable: true,
    weight: 10,
    description: 'Spillway/governor/MIV Safety-PLC locked in RUN key-switch, unidirectional data diode or hardened OT DMZ, and zero unauthorized cellular/vendor VPN modems.',
  },
  {
    id: 'HY-03',
    domain: 'Turbine Protection',
    title: 'Turbine Governor Hard-Wired Mechanical/SIL-2 Overspeed & Emergency Wicket-Gate Trip',
    framework: 'IEEE C37.102 / IEC 61511 / FERC Part 12D',
    nonWaivable: true,
    weight: 10,
    description: 'Independent overspeed trip <=140% RPM and SCADA-independent spring/gravity wicket-gate or needle-valve emergency shutdown.',
  },
  {
    id: 'HY-04',
    domain: 'Penstock Integrity',
    title: 'High-Head Penstock Excess-Velocity Inlet Valve (MIV) & Surge Protection',
    framework: 'ICOLD Bulletin 154 / FERC Engineering Guidelines',
    nonWaivable: true,
    weight: 10,
    description: 'Hard-wired excess-velocity butterfly/spherical main inlet valve rupture trip and verified water-hammer surge protection.',
  },
  {
    id: 'HY-05',
    domain: 'Pumped-Storage & Public Warning',
    title: 'PSH Mode-Reversal Hardware Interlock & Downstream Pre-Release Audible Siren',
    framework: 'FERC EAP / USACE / ICOLD',
    nonWaivable: false,
    weight: 6,
    description: 'Hardware pump-to-generate phase-reversal interlock for PSH units and hard-wired pre-release warning horn for High/Significant hazard dams.',
  },
  {
    id: 'HY-06',
    domain: 'FERC Part 12D Governance',
    title: 'Owner Dam Safety Program (ODSP) Annual Executive Review & CDSE Designation',
    framework: 'FERC 18 CFR §12.60-12.65',
    nonWaivable: false,
    weight: 6,
    description: 'Designated Chief Dam Safety Engineer (CDSE) with direct board reporting line and annual ODSP effectiveness review.',
  },
  {
    id: 'HY-07',
    domain: 'FERC Part 12D Inspection',
    title: '5-Year Periodic Inspection (PI) & 10-Year Comprehensive Assessment (CA) Currency',
    framework: 'FERC 18 CFR §12.30-12.42 / ICOLD 154',
    nonWaivable: false,
    weight: 6,
    description: 'Current Independent Consultant (IC) PI/CA reports and Potential Failure Modes Analysis (PFMA) including cyber-physical failure modes.',
  },
  {
    id: 'HY-08',
    domain: 'Emergency Action Plan',
    title: 'Annual EAP Orientation, Downstream Inundation Map & 5-Year Functional Exercise',
    framework: 'FERC 18 CFR Part 12 Subpart C / EU CER',
    nonWaivable: false,
    weight: 6,
    description: 'Verified inundation maps, county EOC/NWS contact drills, and cyber-induced spillway failure tabletop scenario.',
  },
  {
    id: 'HY-09',
    domain: 'Firmware & Logic Integrity',
    title: 'Cryptographically Signed PLC/Governor Firmware, SBOM & Zero-KEV Gate',
    framework: 'NERC CIP-007 / CIP-010 / EU NIS2 Art. 21',
    nonWaivable: false,
    weight: 5,
    description: 'Ed25519/ECDSA-verified firmware & ladder logic, CycloneDX/SPDX SBOM, HIL <=500ms test, and de-watered stoplog maintenance gate.',
  },
  {
    id: 'HY-10',
    domain: 'Structural Instrumentation',
    title: 'Dam Safety Instrumentation (Piezometer, Uplift, Seepage) Anti-Spoofing Integrity',
    framework: 'ICOLD Bulletin 194 / FERC DSI Guidelines',
    nonWaivable: false,
    weight: 5,
    description: 'Automated cross-check of piezometer uplift, weir seepage turbidity, and hydraulic power physics to detect flatline or spoofed telemetry.',
  },
  {
    id: 'HY-11',
    domain: 'Spillway Mechanical Readiness',
    title: 'Annual Spillway Gate Full-Stroke Test & Backup Hoist Power Verification',
    framework: 'FERC Spillway Gate Inspection / USACE',
    nonWaivable: false,
    weight: 4,
    description: 'Annual physical gate stroke verification and monthly emergency diesel/battery hoist load-bank testing.',
  },
  {
    id: 'HY-12',
    domain: 'Access & Privileged Control',
    title: '24-Hour Terminated Staff OT Access Revocation & MFA on Engineering Workstations',
    framework: 'NERC CIP-004 R4/R5 / IEC 62443-2-1',
    nonWaivable: false,
    weight: 4,
    description: 'Revocation of interactive remote and physical powerhouse access within 24 hours of termination or role transfer.',
  },
  {
    id: 'HY-13',
    domain: 'Transient Cyber Assets',
    title: 'Dual-Kiosk Offline Malware Scanning for Contractor Laptops & Relay Programmers',
    framework: 'NERC CIP-010 R4 / IEC 62443-3-3',
    nonWaivable: false,
    weight: 4,
    description: 'Mandatory dual-engine malware scan and USB port lockdown before connecting contractor engineering laptops to powerhouse buses.',
  },
  {
    id: 'HY-14',
    domain: 'Patch Management SLA',
    title: '35-Day Security Patch Assessment & Compensating Mitigation Plan',
    framework: 'NERC CIP-007 R2 / EU NIS2',
    nonWaivable: false,
    weight: 3,
    description: 'Evaluate hydro SCADA/HMI/RTU vendor security advisories within 35 calendar days and deploy or document compensating mitigations.',
  },
  {
    id: 'HY-15',
    domain: 'Physical Powerhouse Security',
    title: 'Six-Wall Physical Security Perimeter (PSP) for Gatehouse, Gallery & Control Room',
    framework: 'NERC CIP-006 / FERC Security Program',
    nonWaivable: false,
    weight: 3,
    description: 'Badge + PIN access logging, tamper alarms on spillway gatehouse cabinets, and 90-day video/access log retention.',
  },
  {
    id: 'HY-16',
    domain: 'Incident Response Clocks',
    title: '15m EAP / 1h FERC & E-ISAC / 24h NIS2 Cyber-Physical Incident Runbooks',
    framework: 'NERC CIP-008 / FERC §12.10 / EU NIS2 Art. 23',
    nonWaivable: false,
    weight: 3,
    description: 'Tested statutory reporting runbooks covering uncommanded spillway release, governor intrusion, and telemetry compromise.',
  },
  {
    id: 'HY-17',
    domain: 'Supply-Chain & Integrator Risk',
    title: 'Turbine/Governor OEM Remote-Support Just-In-Time Escrow & Session Recording',
    framework: 'NERC CIP-013 / EU NIS2 Art. 21(2)(d)',
    nonWaivable: false,
    weight: 3,
    description: 'Time-bounded, operator-escorted vendor remote support sessions with full video/command audit logging and instant disconnect.',
  },
  {
    id: 'HY-18',
    domain: 'Evidence Retention',
    title: '15-Year Cryptographic Dam Safety & OT Compliance Evidence Vault',
    framework: 'FERC Part 12D (10-yr CA + 5-yr buffer) / NERC RSAW',
    nonWaivable: false,
    weight: 2,
    description: 'Encrypted AES-256-GCM evidence archive preserving PFMA, Part 12D dossiers, spillway gate logs, and OT baselines for >= 15 years.',
  },
];

export function getControlById(controlId) {
  return HYDRO_CONTROL_CATALOG.find((c) => c.id === String(controlId).toUpperCase()) || null;
}

/**
 * Evaluate overall compliance posture for a dam, including active waivers and regression detection.
 */
export function evaluateCompliancePosture(damId, assessmentsMap = {}, waivers = []) {
  const now = Date.now();
  const damAssessments = assessmentsMap[damId] || {};
  const activeWaiversByControl = new Map();

  for (const w of waivers) {
    if (
      w.damId === damId &&
      w.status === 'ACTIVE' &&
      new Date(w.expiresAt).getTime() > now
    ) {
      activeWaiversByControl.set(w.controlId, w);
    }
  }

  let totalWeight = 0;
  let earnedWeight = 0;
  let passedCount = 0;
  let waivedCount = 0;
  let failedCount = 0;
  let unassessedCount = 0;
  const regressions = [];
  const invariantFailures = [];
  const details = [];

  for (const ctrl of HYDRO_CONTROL_CATALOG) {
    totalWeight += ctrl.weight;
    const rec = damAssessments[ctrl.id];
    const waiver = activeWaiversByControl.get(ctrl.id) || null;
    const status = rec?.status || 'NOT_ASSESSED';

    if (rec?.regressedFromPass) {
      regressions.push({
        controlId: ctrl.id,
        title: ctrl.title,
        regressedAt: rec.updatedAt,
        notes: rec.notes || 'Regressed from PASS to FAIL',
      });
    }

    let effectiveStatus = status;
    if (status === 'PASS') {
      earnedWeight += ctrl.weight;
      passedCount += 1;
    } else if (status === 'FAIL' && waiver && !ctrl.nonWaivable) {
      effectiveStatus = 'WAIVED';
      earnedWeight += Math.floor(ctrl.weight * 0.75);
      waivedCount += 1;
    } else if (status === 'FAIL') {
      failedCount += 1;
      if (ctrl.nonWaivable) {
        invariantFailures.push({ controlId: ctrl.id, title: ctrl.title });
      }
    } else {
      unassessedCount += 1;
    }

    details.push({
      ...ctrl,
      status,
      effectiveStatus,
      waiverId: waiver?.id || null,
      waiverExpiresAt: waiver?.expiresAt || null,
      evidenceId: rec?.evidenceId || null,
      updatedAt: rec?.updatedAt || null,
      updatedBy: rec?.updatedBy || null,
      notes: rec?.notes || null,
      regressedFromPass: Boolean(rec?.regressedFromPass),
    });
  }

  const scorePercent = totalWeight > 0 ? Math.round((earnedWeight / totalWeight) * 100) : 0;
  const auditRegressionGateBlocked = regressions.length > 0 || invariantFailures.length > 0;

  let postureVerdict = 'AUDIT_READY';
  if (invariantFailures.length > 0) postureVerdict = 'BLOCKED_SAFETY_INVARIANT_FAILURE';
  else if (regressions.length > 0) postureVerdict = 'BLOCKED_AUDIT_REGRESSION';
  else if (failedCount > 0 || unassessedCount > 0) postureVerdict = 'PARTIAL_COMPLIANCE';

  return {
    damId,
    scorePercent,
    postureVerdict,
    auditRegressionGateBlocked,
    summary: {
      total: HYDRO_CONTROL_CATALOG.length,
      passed: passedCount,
      waived: waivedCount,
      failed: failedCount,
      unassessed: unassessedCount,
      regressionsCount: regressions.length,
      invariantFailuresCount: invariantFailures.length,
    },
    invariantFailures,
    regressions,
    controls: details,
    evaluatedAt: new Date().toISOString(),
  };
}
