/* ============================================================================
 * DroneSecForge 18-Control UAS Compliance Catalog & Audit Regression Gate
 * - 18 controls (UAS-01..UAS-18) covering FAA Part 89/107/108/135, NDAA §848/ASDA,
 *   EASA SORA 2.5 / U-Space EU 2021/664, RTCA DO-326A & IEC 62443
 * - 4 Non-Waivable Safety & Statutory Invariants (UAS-01..UAS-04 -> HTTP 403)
 * ============================================================================ */

export const NON_WAIVABLE_CONTROLS = new Set(['UAS-01', 'UAS-02', 'UAS-03', 'UAS-04']);

export const CONTROL_CATALOG = [
  {
    id: 'UAS-01',
    domain: 'SUPPLY_CHAIN',
    title: 'NDAA §848 & American Security Drone Act (ASDA) Covered-Origin Prohibition',
    framework: 'NDAA §848 / ASDA 2023 / FCC Covered List',
    nonWaivable: true,
    severity: 'CRITICAL',
    description: 'Flight controllers, C2 radios, cameras, LiDAR, GNSS, batteries, and GCS software must be free of covered foreign entities and unauthorized foreign telemetry phone-home.',
  },
  {
    id: 'UAS-02',
    domain: 'C2_DATALINK',
    title: 'Authenticated C2 Link Encryption, Anti-Replay & GCS Air-Gap',
    framework: 'RTCA DO-326A / IEC 62443-3-3 SL-3',
    nonWaivable: true,
    severity: 'CRITICAL',
    description: 'All C2 links enforce AES-256-GCM or ChaCha20-Poly1305 with rolling anti-replay, zero cleartext MAVLink/SBUS over RF, and isolated Ground Control Stations.',
  },
  {
    id: 'UAS-03',
    domain: 'REMOTE_ID_FTS',
    title: 'ASTM F3411-22a Remote ID Self-Test, Signed NFZ Geofence & Independent FTS',
    framework: '14 CFR Part 89 / ASTM F3411-22a / ASTM F3322',
    nonWaivable: true,
    severity: 'CRITICAL',
    description: 'Pre-flight Remote ID broadcast self-test, cryptographically signed read-only geofence database, and independent Flight Termination System (<=250ms) for BVLOS/>25kg.',
  },
  {
    id: 'UAS-04',
    domain: 'PNT_NAVIGATION',
    title: 'Multi-Constellation GNSS Anti-Spoofing & INS/Baro Dead-Reckoning Cross-Check',
    framework: 'EASA SORA 2.5 OSO #10/#12 / CISA PNT',
    nonWaivable: true,
    severity: 'CRITICAL',
    description: 'Minimum two GNSS constellations cross-checked against INS/barometer with active spoofing detection and deterministic degraded-mode landing/RTH.',
  },
  {
    id: 'UAS-05',
    domain: 'FIRMWARE_OTA',
    title: 'Hardware Root-of-Trust Signed Flight-Controller & Companion Firmware OTA',
    framework: 'EU CRA / DO-326A / NIST SP 800-193',
    nonWaivable: false,
    severity: 'HIGH',
    description: 'Ed25519/ECDSA/RSA-PSS verified firmware digests with Secure Boot, anti-rollback counters, and Grounded-Disarmed maintenance window enforcement.',
  },
  {
    id: 'UAS-06',
    domain: 'VULNERABILITY_SBOM',
    title: 'CycloneDX/SPDX Avionics SBOM & Zero-KEV / Critical-CVE Gate',
    framework: 'EU CRA / CISA KEV / EO 14028',
    nonWaivable: false,
    severity: 'HIGH',
    description: 'Every flight controller, companion computer, and GCS build carries a signed SBOM with zero unmitigated CISA KEVs or Critical CVEs.',
  },
  {
    id: 'UAS-07',
    domain: 'SORA_GOVERNANCE',
    title: 'JARUS SORA 2.5 SAIL I-VI & OSO Cyber Robustness Attestation',
    framework: 'EASA EU 2019/947 / JARUS SORA 2.5',
    nonWaivable: false,
    severity: 'HIGH',
    description: 'Intrinsic/Final GRC, Air Risk Class, SAIL level, and corresponding Operational Safety Objectives (OSOs) verified prior to BVLOS operations.',
  },
  {
    id: 'UAS-08',
    domain: 'USPACE_UTM',
    title: 'U-Space / USSP / LAANC mTLS & Signed Flight Authorization Integrity',
    framework: 'EU 2021/664 U-Space / ASTM F3548-21',
    nonWaivable: false,
    severity: 'HIGH',
    description: 'All USSP strategic deconfliction and LAANC airspace authorizations use mTLS and cryptographically verified Ed25519/JWT tokens.',
  },
  {
    id: 'UAS-09',
    domain: 'DIAB_VERTIPORT',
    title: 'Drone-in-a-Box (DIAB) & eVTOL Vertiport Physical E-Stop & Charger OT Segmentation',
    framework: 'IEC 62443-3-3 / NFPA 855 / FAA Vertiport EB 105',
    nonWaivable: false,
    severity: 'HIGH',
    description: 'Hard-wired emergency stop interlocks, weather-station sanity checks, and VLAN/firewall isolation between dock OT and enterprise IT.',
  },
  {
    id: 'UAS-10',
    domain: 'TELEMETRY_DEFENSE',
    title: 'Real-Time Geodesic Velocity-Jump & Flatline Telemetry Replay Detection',
    framework: 'RTCA DO-356A / CISA UAS Security',
    nonWaivable: false,
    severity: 'HIGH',
    description: 'Continuous automated detection of impossible GNSS teleportation, altitude spoof divergence, and frozen/replayed MAVLink frames.',
  },
  {
    id: 'UAS-11',
    domain: 'RF_SPECTRUM',
    title: 'FCC Part 15/90/24 Authorized C2 Spectrum & RF Jamming Margin Monitoring',
    framework: 'US FCC 47 CFR / ETSI EN 300 328',
    nonWaivable: false,
    severity: 'MEDIUM',
    description: 'Validated FCC IDs for all RF transceivers and automated alerting when C2 SNR drops below 6 dB or packet loss exceeds 25%.',
  },
  {
    id: 'UAS-12',
    domain: 'IDENTITY_ACCESS',
    title: 'Pilot-in-Command (PIC) RBAC, Dual-Control 2FA TOTP & Hardware Key Separation',
    framework: 'FAA Part 107/108 / NIST SP 800-63B',
    nonWaivable: false,
    severity: 'HIGH',
    description: 'Strict role separation between Avionics Engineers, Chief Pilots, and UAS CISO with TOTP 2FA required for OTA approval, waivers, and grounding kill-switch.',
  },
  {
    id: 'UAS-13',
    domain: 'PAYLOAD_PRIVACY',
    title: 'Payload Media Encryption-at-Rest (AES-256-GCM) & Zero Foreign Cloud Exfiltration',
    framework: 'GDPR / US ASDA / SOC2 CC6.1',
    nonWaivable: false,
    severity: 'MEDIUM',
    description: 'Optical, thermal, and LiDAR payload captures encrypted on-board with zero unapproved sync to foreign cloud endpoints.',
  },
  {
    id: 'UAS-14',
    domain: 'INCIDENT_RESPONSE',
    title: 'Flyaway, Airspace Incursion & Cyber-Incident Statutory Clock Readiness',
    framework: '14 CFR §107.9 / EU 376/2014 / EU NIS2 / CISA CIRCIA',
    nonWaivable: false,
    severity: 'HIGH',
    description: 'Automated 15m ATC/USSP, 24h CISA/NIS2, 72h EASA/CSIRT, and 10-day FAA accident reporting workflows with exact statutory penalty tracking.',
  },
  {
    id: 'UAS-15',
    domain: 'HITL_TESTING',
    title: 'Pre-Release HITL/SITL Fail-Safe Latency (<=250ms) & <=10% Canary Cohort Testing',
    framework: 'RTCA DO-178C / DO-356A / ASTM F3322',
    nonWaivable: false,
    severity: 'MEDIUM',
    description: 'Every avionics firmware release validated in Hardware-in-the-Loop test cage before progressive <=10% canary deployment.',
  },
  {
    id: 'UAS-16',
    domain: 'CRYPTO_LIFECYCLE',
    title: 'Ed25519 Signing Key & AES-256-GCM Vault KEK Zero-Downtime Rotation',
    framework: 'NIST SP 800-57 / FIPS 140-3',
    nonWaivable: false,
    severity: 'MEDIUM',
    description: 'Scheduled rotation of Ed25519 certificate keys and AES-256-GCM KEKs with offline JWKS verification continuity.',
  },
  {
    id: 'UAS-17',
    domain: 'AUDIT_INTEGRITY',
    title: 'SHA-256 Tamper-Evident Flight & Compliance Audit Ledger',
    framework: 'FAA Part 135 / EASA Part-ORO / SOC2 CC7.2',
    nonWaivable: false,
    severity: 'MEDIUM',
    description: 'Append-only cryptographic hash chain across all pre-flight gate decisions, firmware approvals, waivers, and incidents.',
  },
  {
    id: 'UAS-18',
    domain: 'EVIDENCE_VAULT',
    title: '10-Year (>=3,653-Day) Encrypted Compliance Evidence Vault with Legal Hold',
    framework: 'FAA/EASA Recordkeeping / EU CRA Art. 13 / ASDA',
    nonWaivable: false,
    severity: 'MEDIUM',
    description: '10-year retention of SORA OSOs, NDAA BOM declarations, HITL logs, and Remote ID evidence under AES-256-GCM live-metadata AAD.',
  },
];

export function createInitialControlStates() {
  return CONTROL_CATALOG.map((ctrl) => ({
    ...ctrl,
    status: 'PASS',
    owner: ctrl.nonWaivable ? 'UAS_CISO' : 'AVIONICS_ENGINEER',
    evidenceRef: `ev-seed-${ctrl.id.toLowerCase()}`,
    lastAssessedAt: new Date().toISOString(),
    notes: 'Baseline verified during initial fleet onboarding',
  }));
}

export function evaluateWaiverRequest(controlId) {
  const id = String(controlId || '').toUpperCase();
  if (NON_WAIVABLE_CONTROLS.has(id)) {
    const err = new Error(`Control ${id} is a non-waivable UAS life-safety / statutory invariant and cannot be waived`);
    err.statusCode = 403;
    err.code = 'NON_WAIVABLE_SAFETY_INVARIANT';
    throw err;
  }
  const ctrl = CONTROL_CATALOG.find((c) => c.id === id);
  if (!ctrl) {
    const err = new Error(`Unknown control ID: ${id}`);
    err.statusCode = 404;
    err.code = 'CONTROL_NOT_FOUND';
    throw err;
  }
  return ctrl;
}

export function evaluateAuditRegressionGate(state, fleetId = null) {
  const controls = state.controls || [];
  const activeWaivers = (state.waivers || []).filter(
    (w) => w.status === 'APPROVED' && new Date(w.expiresAt).getTime() > Date.now(),
  );
  const waivedIds = new Set(activeWaivers.map((w) => w.controlId));

  const failingNonWaivable = controls.filter((c) => c.nonWaivable && c.status !== 'PASS');
  const failingUnwaived = controls.filter((c) => !c.nonWaivable && c.status !== 'PASS' && !waivedIds.has(c.id));
  const openCriticalIncidents = (state.incidents || []).filter(
    (inc) => inc.status !== 'CLOSED' && inc.severity === 'CRITICAL' && (!fleetId || inc.fleetId === fleetId),
  );
  const recentBlockedGates = (state.gateEvaluations || []).filter(
    (g) => !g.passed && (!fleetId || g.fleetId === fleetId),
  );

  const passedCount = controls.filter((c) => c.status === 'PASS' || waivedIds.has(c.id)).length;
  const scorePct = controls.length ? Math.round((passedCount / controls.length) * 100) : 0;

  const blockers = [];
  if (state.governance?.globalFreezeActive) {
    blockers.push('Global Fleet Grounding / OTA Emergency Freeze Kill-Switch is active');
  }
  if (failingNonWaivable.length > 0) {
    blockers.push(`Non-waivable invariant(s) failing: ${failingNonWaivable.map((c) => c.id).join(', ')}`);
  }
  if (failingUnwaived.length > 0) {
    blockers.push(`Unwaived control(s) failing: ${failingUnwaived.map((c) => c.id).join(', ')}`);
  }
  if (openCriticalIncidents.length > 0) {
    blockers.push(`${openCriticalIncidents.length} open CRITICAL cyber-physical UAS incident(s)`);
  }

  return {
    readyForCertification: blockers.length === 0,
    complianceScorePct: scorePct,
    controlsPassedOrWaived: passedCount,
    totalControls: controls.length,
    activeWaiverCount: activeWaivers.length,
    failingNonWaivableIds: failingNonWaivable.map((c) => c.id),
    failingUnwaivedIds: failingUnwaived.map((c) => c.id),
    openCriticalIncidentCount: openCriticalIncidents.length,
    historicalBlockedGateCount: recentBlockedGates.length,
    blockers,
  };
}
