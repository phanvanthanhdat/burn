/**
 * LNGSecForge 18-Control Regulatory Compliance Catalog (LNG-01..LNG-18),
 * 4 Non-Waivable Life-Safety Invariants (LNG-01..LNG-04 -> HTTP 403),
 * Dual-Control 2FA Waiver Engine, and Audit Regression Gate.
 */

export const NON_WAIVABLE_CONTROL_IDS = Object.freeze(['LNG-01', 'LNG-02', 'LNG-03', 'LNG-04']);

export const CONTROL_CATALOG = Object.freeze([
  {
    id: 'LNG-01',
    domain: 'Marine Ship-Shore Safety',
    title: 'SIGTTO Hard-Wired Ship-Shore Safety Link (SSL) ESD-1/ESD-2 & PERC Interlock',
    standard: 'SIGTTO ESD / USCG 33 CFR 127.205 / EN 1474',
    severity: 'CRITICAL',
    waivable: false,
    description: 'Hard-wired fiber-optic/pneumatic SSL with ESD-1 <=30s liquid/60s vapor closure, ESD-2 PERC <=5s, zero WAN actuation.',
  },
  {
    id: 'LNG-02',
    domain: 'Safety-PLC Air-Gap',
    title: 'Cryogenic Safety-PLC Physical RUN Key-Switch & IEC 62443 SL-3+ Hardware Data Diode',
    standard: 'IEC 61511 SIS / IEC 62443-3-3 / PHMSA 49 CFR 193',
    severity: 'CRITICAL',
    waivable: false,
    description: 'Safety-PLC locked in RUN position, unidirectional hardware diode/DMZ, zero rogue cellular/VPN modems or IT routes.',
  },
  {
    id: 'LNG-03',
    domain: 'Cryogenic Tank Integrity',
    title: 'Independent SIL-2+ Tank Overfill (LSHH), Dual Pressure/PSV & Rollover LTD Protection',
    standard: 'NFPA 59A §7.4 / EN 1473 / PHMSA 49 CFR 193.2167',
    severity: 'CRITICAL',
    waivable: false,
    description: 'Hard-wired independent LSHH separate from BPCS, mechanical PSVs, and active Level-Temperature-Density rollover profiler.',
  },
  {
    id: 'LNG-04',
    domain: 'Gas, Cryo-Spill & Fire SIS',
    title: 'Hard-Wired CH4 LEL (20%/40%) Gas, Cryogenic Spill Trough RTD & Deluge Foam ESD',
    standard: 'NFPA 59A Ch. 16 / USCG 33 CFR 127.601 / PHMSA 193.2801',
    severity: 'CRITICAL',
    waivable: false,
    description: 'IR/Open-path CH4 gas & <-100°C cryo-spill RTD detectors wired directly to SIL-2+ ESD and un-bypassed deluge/foam.',
  },
  {
    id: 'LNG-05',
    domain: 'Rotating & Cold-Box SIS',
    title: 'MR/BOG Compressor Antisurge, BAHX Thermal-Shock (<=2°C/min) & Vaporizer Freeze-Trip',
    standard: 'ALPEMA / API 617 / NFPA 59A',
    severity: 'CRITICAL',
    waivable: true,
    description: 'Hard-wired compressor antisurge/overspeed, cold-box BAHX cooldown rate & stream ΔT limits, ORV/IFV freeze trip.',
  },
  {
    id: 'LNG-06',
    domain: 'Firmware Supply Chain',
    title: 'Cryptographically Signed Cryogenic PLC/SIS Firmware OTA with CycloneDX/SPDX SBOM',
    standard: 'IEC 62443-4-2 / EU CRA / CISA KEV',
    severity: 'HIGH',
    waivable: true,
    description: 'Ed25519/ECDSA/RSA-PSS signature verification, 0 CISA KEV/Critical CVE, HIL ESD <=500ms proof before field rollout.',
  },
  {
    id: 'LNG-07',
    domain: 'Maintenance Lockout',
    title: 'Cargo-Free & Inerted-Warm-Up Maintenance Gate (LOTO + N2 Purge Verification)',
    standard: 'PHMSA 49 CFR 193.2605 / NFPA 59A §14.8',
    severity: 'HIGH',
    waivable: true,
    description: 'No firmware/logic changes while LNGC berthed; loading arms N2-purged, train <=0.5 bar(g), mechanical LOTO verified.',
  },
  {
    id: 'LNG-08',
    domain: 'Telemetry Integrity',
    title: 'Cryogenic Saturation Physics & Sensor Replay-Freeze Spoof Detection',
    standard: 'IEC 62443-3-3 SR 3.1 / NIST SP 800-82',
    severity: 'HIGH',
    waivable: true,
    description: 'Continuous thermodynamic validation against LNG boiling envelope (-165°C..-155°C) and flatline replay detection.',
  },
  {
    id: 'LNG-09',
    domain: 'Methane & Flare MRV',
    title: 'EU Methane Regulation (EU 2024/1787) LDAR & >=98% Flare Destruction Efficiency',
    standard: 'EU Reg. 2024/1787 Art. 14-17',
    severity: 'HIGH',
    waivable: true,
    description: 'Quarterly LDAR leak sweeps, flare DRE >=98.0% continuous monitoring, and venting mass-balance audit ledger.',
  },
  {
    id: 'LNG-10',
    domain: 'Access & Privileged OT',
    title: 'Zero-Trust Bastion Jump-Host, Phishing-Resistant 2FA & Dual-Control OT Elevation',
    standard: 'EU NIS2 Art. 21(2)(j) / IEC 62443-3-3 SR 1.1',
    severity: 'HIGH',
    waivable: true,
    description: 'Time-bound JIT vendor/engineer access with recorded sessions and independent Safety Officer 2FA approval.',
  },
  {
    id: 'LNG-11',
    domain: 'Network Segmentation',
    title: 'Purdue Level 0-3.5 Zone/Conduit Firewalling for Liquefaction, Tank & Jetty Control',
    standard: 'IEC 62443-3-2 / TSA SD Pipeline-LNG',
    severity: 'HIGH',
    waivable: true,
    description: 'Strict L1/L2/L3 micro-segmentation separating Marine Jetty SSL, Liquefaction Trains, Storage Tanks and Historian.',
  },
  {
    id: 'LNG-12',
    domain: 'Incident Readiness',
    title: '15m AHJ/COTP, 1h PHMSA/USCG NRC & 24h NIS2/CISA Cyber-Physical Incident Runbooks',
    standard: '33 CFR 127.015 / 49 CFR 191.5 / EU NIS2 Art. 23',
    severity: 'HIGH',
    waivable: true,
    description: 'Automated statutory countdown clocks, pre-staged NRC/CSIRT dossiers, and semi-annual tabletop drills.',
  },
  {
    id: 'LNG-13',
    domain: 'Physical & Maritime Perimeter',
    title: 'USCG MTSA / ISPS Code Waterfront Perimeter, Vessel Screening & Control-Room Access',
    standard: '33 CFR Part 105 / 33 CFR Part 127 / ISPS Code',
    severity: 'MEDIUM',
    waivable: true,
    description: 'TWIC/biometric control-room access, waterfront exclusion zone monitoring, and IMO carrier pre-arrival cyber vetting.',
  },
  {
    id: 'LNG-14',
    domain: 'Vendor & EPC Supply Chain',
    title: 'Cryogenic EPC, Loading-Arm OEM & SIS Integrator Cyber-Security Attestations',
    standard: 'EU NIS2 Art. 21(2)(d) / IEC 62443-2-4',
    severity: 'MEDIUM',
    waivable: true,
    description: 'Signed vendor cyber attestations, factory acceptance test (FAT) malware scans, and zero hardcoded service credentials.',
  },
  {
    id: 'LNG-15',
    domain: 'Backup & Island-Mode Recovery',
    title: 'Air-Gapped Immutable PLC Golden-Image Backups & Manual Island-Mode Safe-State Drill',
    standard: 'EU CER Directive / PHMSA 49 CFR 193.2509',
    severity: 'MEDIUM',
    waivable: true,
    description: 'Offline verified SIS/DCS golden images and documented manual local safe-shutdown capability if SCADA is lost.',
  },
  {
    id: 'LNG-16',
    domain: 'Hazard Siting & Dispersion',
    title: 'NFPA 59A / 49 CFR 193 Thermal Radiation & Flammable Vapor Dispersion Exclusion Zones',
    standard: '49 CFR 193.2057-2059 / NFPA 59A Ch. 5',
    severity: 'MEDIUM',
    waivable: true,
    description: 'Verified impoundment dikes, vapor dispersion exclusion boundaries, and annual FERC/PHMSA siting reviews.',
  },
  {
    id: 'LNG-17',
    domain: 'Evidence Retention',
    title: '15-Year Cryptographic AES-256-GCM Retention of PHMSA/USCG/FERC/NIS2 Audit Artifacts',
    standard: '49 CFR 193.2639 / EN 1473 / EU NIS2',
    severity: 'MEDIUM',
    waivable: true,
    description: 'Tamper-evident hash-chained audit trail and encrypted 15-year evidence vault with legal hold support.',
  },
  {
    id: 'LNG-18',
    domain: 'Governance & Board Oversight',
    title: 'EU NIS2 Art. 20 Board Cybersecurity Training & Annual Safety-Case Recertification',
    standard: 'EU NIS2 Art. 20 / EU Seveso III Art. 10',
    severity: 'MEDIUM',
    waivable: true,
    description: 'Executive management accountability sign-off, annual Seveso safety report update, and third-party OT pen-test.',
  },
]);

export function createInitialControlStates() {
  const states = {};
  for (const c of CONTROL_CATALOG) {
    states[c.id] = {
      controlId: c.id,
      status: 'PASS',
      evidenceRef: null,
      updatedAt: new Date().toISOString(),
      updatedBy: 'seed',
      notes: 'Baseline verified',
    };
  }
  return states;
}

export function evaluateCompliancePosture(facility, waivers = []) {
  const states = facility.controls || createInitialControlStates();
  const nowMs = Date.now();
  const activeWaiversByControl = new Map();
  for (const w of waivers) {
    if (
      w.facilityId === facility.id &&
      w.status === 'ACTIVE' &&
      (!w.expiresAt || Date.parse(w.expiresAt) > nowMs)
    ) {
      activeWaiversByControl.set(w.controlId, w);
    }
  }

  let passed = 0;
  let waived = 0;
  let failed = 0;
  const blockers = [];
  const items = [];

  for (const def of CONTROL_CATALOG) {
    const st = states[def.id] || { controlId: def.id, status: 'FAIL' };
    const activeWaiver = def.waivable ? activeWaiversByControl.get(def.id) || null : null;
    let effectiveStatus = st.status;
    if (st.status === 'FAIL' && activeWaiver) {
      effectiveStatus = 'WAIVED';
    }
    if (effectiveStatus === 'PASS') passed += 1;
    else if (effectiveStatus === 'WAIVED') waived += 1;
    else {
      failed += 1;
      if (!def.waivable || def.severity === 'CRITICAL') {
        blockers.push({
          controlId: def.id,
          title: def.title,
          nonWaivable: !def.waivable,
          severity: def.severity,
        });
      }
    }
    items.push({
      ...def,
      rawStatus: st.status,
      effectiveStatus,
      evidenceRef: st.evidenceRef || null,
      updatedAt: st.updatedAt || null,
      activeWaiverId: activeWaiver ? activeWaiver.id : null,
    });
  }

  const scorePct = Math.round(((passed + waived * 0.75) / CONTROL_CATALOG.length) * 100);
  const auditRegressionGatePassed = blockers.length === 0;

  return {
    facilityId: facility.id,
    totalControls: CONTROL_CATALOG.length,
    passed,
    waived,
    failed,
    scorePct,
    auditRegressionGatePassed,
    blockers,
    controls: items,
  };
}
