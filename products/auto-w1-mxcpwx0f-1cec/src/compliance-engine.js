'use strict';

const { randomId, signCertificate } = require('./security');
const {
  classifyNis2AndEedScope,
  computeEedSustainabilityMetrics,
  evaluateOtSubsystemGate,
  evaluateFirmwareChangeGate,
  computeIncidentExposure,
} = require('./dcsec-engine');

const NON_WAIVABLE_CONTROLS = new Set([
  'DC-CTRL-01', // EPO / Generator ATS / VESDA Fire Suppression Physical Air-Gap
  'DC-CTRL-02', // Tenant Cage / IPMI to BMS-EPMS VRF Isolation
  'DC-CTRL-03', // Liquid-Cooling CDU Out-of-Band Hardware Thermal & Leak Watchdog
  'DC-CTRL-07', // 2N Dual-Feed A+B Concurrent Maintenance Lock
]);

const CONTROL_CATALOG = [
  { id: 'DC-CTRL-01', framework: 'EN 50600-2-2 / IEC 62443', domain: 'LIFE_SAFETY_INTERLOCK', title: 'EPO, Generator ATS & VESDA Fire Suppression Hardwired Air-Gap', weight: 10, nonWaivable: true },
  { id: 'DC-CTRL-02', framework: 'IEC 62443-3-3 SR 5.1', domain: 'SEGMENTATION', title: 'Tenant Colocation Cage & IPMI/BMC VRF Isolation from Facility OT Backbone', weight: 10, nonWaivable: true },
  { id: 'DC-CTRL-03', framework: 'ASHRAE TC 9.9 / EN 50600-2-3', domain: 'LIQUID_COOLING', title: 'Direct-to-Chip Liquid-Cooling CDU Hardware Thermal & Leak Watchdog', weight: 9, nonWaivable: true },
  { id: 'DC-CTRL-04', framework: 'ASHRAE 135 / IEC 62443', domain: 'BMS_PROTOCOL', title: 'BACnet/SC (TLS 1.3) & Modbus/TLS or Strict DMZ Protocol Proxy Enforcement', weight: 8, nonWaivable: false },
  { id: 'DC-CTRL-05', framework: 'EU NIS2 Art. 21(2)(a)', domain: 'RISK_MANAGEMENT', title: 'OT Asset Inventory & Critical BMS/EPMS/CDU Dependency Mapping', weight: 5, nonWaivable: false },
  { id: 'DC-CTRL-06', framework: 'EU NIS2 Art. 21(2)(e)', domain: 'SUPPLY_CHAIN', title: 'Cryptographically Signed Controller Firmware (Ed25519/RSA-PSS/ECDSA) & SBOM', weight: 7, nonWaivable: false },
  { id: 'DC-CTRL-07', framework: 'ANSI/TIA-942-C / EN 50600', domain: 'CHANGE_SAFETY', title: '2N / N+1 Dual-Feed A+B Concurrent Maintenance Hard Lock', weight: 9, nonWaivable: true },
  { id: 'DC-CTRL-08', framework: 'EU NIS2 Art. 21(2)(e)', domain: 'VULNERABILITY_SLA', title: '15-Day CISA KEV Remediation SLA & Zero Factory Default Credentials', weight: 6, nonWaivable: false },
  { id: 'DC-CTRL-09', framework: 'IEC 62443-3-3 SR 1.1', domain: 'VENDOR_ACCESS', title: 'Zero Persistent Vendor Cellular Modems & Dual-Control JIT MEP Jump Sessions', weight: 6, nonWaivable: false },
  { id: 'DC-CTRL-10', framework: 'EU NIS2 Art. 23', domain: 'INCIDENT_RESPONSE', title: '1h Tenant P1, 24h CSIRT Early Warning & 72h Formal Incident Reporting', weight: 5, nonWaivable: false },
  { id: 'DC-CTRL-11', framework: 'EU EED (EU) 2024/1364', domain: 'SUSTAINABILITY_EED', title: 'Automated PUE / WUE / REF / ERF Metering & EU Database Annual Attestation (>=500 kW)', weight: 5, nonWaivable: false },
  { id: 'DC-CTRL-12', framework: 'Germany EnEfG §11 / EED', domain: 'SUSTAINABILITY_EED', title: 'Statutory PUE Ceiling (<=1.20/1.30) & Waste-Heat Reuse (ERF) Verification', weight: 4, nonWaivable: false },
  { id: 'DC-CTRL-13', framework: 'EN 50600-2-5', domain: 'PHYSICAL_SECURITY', title: 'Mantrap Biometric / Dual-Badge Access to White Space & MEP Galleries', weight: 4, nonWaivable: false },
  { id: 'DC-CTRL-14', framework: 'IEC 62443-3-3 SR 6.1', domain: 'OT_MONITORING', title: 'Passive OT Deep-Packet Telemetry & Tamper-Evident SHA-256 Audit Ledger', weight: 4, nonWaivable: false },
  { id: 'DC-CTRL-15', framework: 'EU NIS2 Art. 21(2)(c)', domain: 'BUSINESS_CONTINUITY', title: 'Offline Immutable BMS/PLC Golden Config Backups & Black-Start Generator Drill', weight: 3, nonWaivable: false },
  { id: 'DC-CTRL-16', framework: 'ANSI/TIA-942-C', domain: 'POWER_RESILIENCE', title: 'UPS Battery Thermal Monitoring & Automated ATS Load-Bank Failover Test', weight: 2, nonWaivable: false },
  { id: 'DC-CTRL-17', framework: 'EU NIS2 Art. 21(2)(h)', domain: 'CRYPTOGRAPHY', title: '10-Year AES-256-GCM Evidence Vault with KEK Rotation & Ed25519 JWKS', weight: 2, nonWaivable: false },
  { id: 'DC-CTRL-18', framework: 'ISO/IEC 27001 / EN 50600', domain: 'TENANT_ASSURANCE', title: 'Zero-Leakage Hyperscale Tenant & Regulator Assurance Portal Transparency', weight: 1, nonWaivable: false },
];

function createDefaultControls(facilityId) {
  const now = new Date().toISOString();
  return CONTROL_CATALOG.map((c) => ({
    ...c,
    facilityId,
    status: 'PASS',
    evidenceRef: `seed-${facilityId}-${c.id.toLowerCase()}`,
    owner: 'DC OT CISO',
    lastVerifiedAt: now,
    notes: 'Verified baseline control',
  }));
}

function computeFacilityReadiness(state, facilityId) {
  const facility = (state.facilities || []).find((f) => f.id === facilityId);
  if (!facility) return null;

  const scope = classifyNis2AndEedScope(facility);
  const controls = (state.controls || []).filter((c) => c.facilityId === facilityId);
  const subsystems = (state.subsystems || []).filter((s) => s.facilityId === facilityId);
  const firmwareReleases = (state.firmwareReleases || []).filter((r) => r.facilityId === facilityId);
  const incidents = (state.incidents || []).filter((i) => i.facilityId === facilityId);
  const waivers = (state.waivers || []).filter((w) => w.facilityId === facilityId);
  const eedRecords = (state.eedReports || []).filter((e) => e.facilityId === facilityId);

  let totalWeight = 0;
  let earnedWeight = 0;
  let failedNonWaivable = 0;
  let passedControls = 0;
  let failedControls = 0;

  for (const ctrl of controls) {
    const w = Number(ctrl.weight || 1);
    totalWeight += w;
    if (ctrl.status === 'PASS') {
      earnedWeight += w;
      passedControls += 1;
    } else if (ctrl.status === 'WAIVED' && !NON_WAIVABLE_CONTROLS.has(ctrl.id)) {
      const activeWaiver = waivers.find(
        (wv) => wv.controlId === ctrl.id && wv.status === 'APPROVED' && new Date(wv.expiresAt).getTime() > Date.now()
      );
      if (activeWaiver) {
        earnedWeight += Math.floor(w * 0.8);
        passedControls += 1;
      } else {
        failedControls += 1;
      }
    } else {
      failedControls += 1;
      if (NON_WAIVABLE_CONTROLS.has(ctrl.id)) failedNonWaivable += 1;
    }
  }

  let blockedSubsystems = 0;
  for (const node of subsystems) {
    const evalRes = evaluateOtSubsystemGate(node, facility);
    if (evalRes.gateDecision !== 'PASS') blockedSubsystems += 1;
  }

  let blockedFirmware = 0;
  for (const rel of firmwareReleases) {
    if (rel.status === 'PENDING' || rel.status === 'BLOCKED') {
      const fwEval = evaluateFirmwareChangeGate(rel, facility, state);
      if (fwEval.gateDecision !== 'APPROVED_FOR_CANARY') blockedFirmware += 1;
    }
  }

  let openIncidents = 0;
  let overdueIncidentClocks = 0;
  let aggregateExposureEurCents = 0n;
  for (const inc of incidents) {
    if (inc.status !== 'CLOSED') {
      openIncidents += 1;
      const exp = computeIncidentExposure(inc, facility);
      aggregateExposureEurCents += BigInt(exp.exposure.totalExposureEurCents);
      if (exp.clocks.earlyWarningOverdue || exp.clocks.assessmentOverdue || exp.clocks.tenantNoticeOverdue) {
        overdueIncidentClocks += 1;
      }
    }
  }

  const latestEed = eedRecords[0] || null;
  const eedMetrics = latestEed ? computeEedSustainabilityMetrics(latestEed, facility) : null;
  if (eedMetrics && eedMetrics.statutoryNonComplianceExposureEurCents) {
    aggregateExposureEurCents += BigInt(eedMetrics.statutoryNonComplianceExposureEurCents);
  }

  let score = totalWeight > 0 ? Math.round((earnedWeight / totalWeight) * 100) : 0;
  score = Math.max(0, score - blockedSubsystems * 12 - overdueIncidentClocks * 10);
  if (failedNonWaivable > 0) score = Math.min(score, 49);

  const readyForCertification =
    score >= 85 && failedNonWaivable === 0 && blockedSubsystems === 0 && overdueIncidentClocks === 0;

  return {
    facilityId,
    facilityName: facility.name,
    score,
    grade: score >= 95 ? 'A+' : score >= 85 ? 'A' : score >= 70 ? 'B' : score >= 50 ? 'C' : 'F',
    readyForCertification,
    scope,
    controlsSummary: { total: controls.length, passed: passedControls, failed: failedControls, failedNonWaivable },
    subsystemsSummary: { total: subsystems.length, blocked: blockedSubsystems, passed: subsystems.length - blockedSubsystems },
    firmwareSummary: { total: firmwareReleases.length, blocked: blockedFirmware },
    incidentsSummary: { total: incidents.length, open: openIncidents, overdueClocks: overdueIncidentClocks },
    eedSummary: eedMetrics,
    aggregateExposureEurCents: aggregateExposureEurCents.toString(),
  };
}

function runAuditRegressionGate(state, facilityId) {
  const readiness = computeFacilityReadiness(state, facilityId);
  if (!readiness) {
    const err = new Error(`Facility "${facilityId}" not found`);
    err.status = 404;
    err.code = 'FACILITY_NOT_FOUND';
    throw err;
  }
  const blockers = [];
  if (readiness.controlsSummary.failedNonWaivable > 0) {
    blockers.push(`${readiness.controlsSummary.failedNonWaivable} non-waivable life-safety/segmentation controls failed`);
  }
  if (readiness.subsystemsSummary.blocked > 0) {
    blockers.push(`${readiness.subsystemsSummary.blocked} OT subsystem(s) blocked by air-gap / safety-interlock gate`);
  }
  if (readiness.incidentsSummary.overdueClocks > 0) {
    blockers.push(`${readiness.incidentsSummary.overdueClocks} open incident(s) have overdue NIS2/Tenant notification clocks`);
  }
  if (readiness.score < 85) {
    blockers.push(`Readiness score ${readiness.score}/100 is below 85/100 audit certification threshold`);
  }
  return {
    passed: blockers.length === 0,
    blockers,
    readiness,
  };
}

function runRadarSweep(state) {
  const now = Date.now();
  const findings = [];

  for (const wv of state.waivers || []) {
    if (wv.status === 'APPROVED' && new Date(wv.expiresAt).getTime() <= now) {
      wv.status = 'EXPIRED';
      findings.push({
        type: 'WAIVER_EXPIRED',
        severity: 'HIGH',
        facilityId: wv.facilityId,
        refId: wv.id,
        message: `Compensating waiver "${wv.id}" for control ${wv.controlId} expired`,
      });
    }
  }

  for (const v of state.vendors || []) {
    if (v.jitSessionActive && v.jitExpiresAt && new Date(v.jitExpiresAt).getTime() <= now) {
      v.jitSessionActive = false;
      v.status = 'JIT_AUTO_REVOKED';
      findings.push({
        type: 'VENDOR_JIT_EXPIRED',
        severity: 'MEDIUM',
        facilityId: v.facilityId,
        refId: v.id,
        message: `MEP/BMS vendor "${v.vendorName}" JIT remote session auto-revoked on TTL expiry`,
      });
    }
  }

  for (const inc of state.incidents || []) {
    if (inc.status === 'CLOSED') continue;
    const fac = (state.facilities || []).find((f) => f.id === inc.facilityId) || {};
    const exp = computeIncidentExposure(inc, fac);
    if (exp.clocks.earlyWarningOverdue || exp.clocks.assessmentOverdue || exp.clocks.tenantNoticeOverdue) {
      findings.push({
        type: 'INCIDENT_CLOCK_BREACH',
        severity: 'CRITICAL',
        facilityId: inc.facilityId,
        refId: inc.id,
        message: `Open incident "${inc.title}" breached statutory/tenant SLA reporting deadline`,
      });
    }
  }

  for (const node of state.subsystems || []) {
    const fac = (state.facilities || []).find((f) => f.id === node.facilityId) || {};
    const gate = evaluateOtSubsystemGate(node, fac);
    if (gate.gateDecision !== 'PASS') {
      findings.push({
        type: 'OT_SUBSYSTEM_HARD_BLOCK',
        severity: 'CRITICAL',
        facilityId: node.facilityId,
        refId: node.id,
        message: `OT subsystem "${node.controllerId}" failed ${gate.hardBlockCount} air-gap/interlock gate(s)`,
      });
    }
  }

  for (const fac of state.facilities || []) {
    const reports = (state.eedReports || []).filter((e) => e.facilityId === fac.id);
    const scope = classifyNis2AndEedScope(fac);
    if (scope.eedReportingMandatory && reports.length === 0) {
      findings.push({
        type: 'EED_REPORT_MISSING',
        severity: 'HIGH',
        facilityId: fac.id,
        refId: fac.eedFacilityId,
        message: `Facility "${fac.name}" (>=500 kW) has no EU EED 2024/1364 sustainability report filed`,
      });
    } else if (reports.length > 0) {
      const m = computeEedSustainabilityMetrics(reports[0], fac);
      if (m.eedStatus !== 'COMPLIANT' && m.eedStatus !== 'EXEMPT_BELOW_500KW') {
        findings.push({
          type: 'EED_THRESHOLD_BREACH',
          severity: 'HIGH',
          facilityId: fac.id,
          refId: reports[0].id,
          message: `Facility "${fac.name}" EED status is ${m.eedStatus} (PUE ${m.pueFormatted} vs target ${m.pueTargetFormatted})`,
        });
      }
    }
  }

  return {
    sweptAt: new Date().toISOString(),
    findingCount: findings.length,
    criticalCount: findings.filter((f) => f.severity === 'CRITICAL').length,
    findings,
  };
}

// 8 Offline JWKS-Verifiable Ed25519 Certificate Issuers:
// DCSC1 (Facility Registration & NIS2/EED Tier), DCOT1 (OT Air-Gap Clearance),
// DCEE1 (EU EED 2024/1364 Sustainability), DCFW1 (Signed Firmware Change Release),
// DCIN1 (Incident Statutory Dossier), DCVN1 (MEP Vendor JIT Audit),
// DCWV1 (Compensating Waiver), DCPA1 (Master Facility Assurance Pack)
function issueTypedCertificate(state, certType, payload) {
  const validTypes = new Set(['DCSC1', 'DCOT1', 'DCEE1', 'DCFW1', 'DCIN1', 'DCVN1', 'DCWV1', 'DCPA1']);
  const norm = String(certType || '').toUpperCase();
  if (!validTypes.has(norm)) {
    const err = new Error(`Unsupported certificate type "${certType}"`);
    err.status = 400;
    err.code = 'INVALID_CERT_TYPE';
    throw err;
  }
  return signCertificate(state, norm, { ...payload, certId: randomId(norm.toLowerCase()) });
}

module.exports = {
  NON_WAIVABLE_CONTROLS,
  CONTROL_CATALOG,
  createDefaultControls,
  computeFacilityReadiness,
  runAuditRegressionGate,
  runRadarSweep,
  issueTypedCertificate,
};
