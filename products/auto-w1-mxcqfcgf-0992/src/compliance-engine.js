'use strict';

const { signCertificateToken } = require('./security');
const { evaluateInverterOtGate, evaluatePkiAndFleetMetrics } = require('./solarsec-engine');

/**
 * 4 Non-Waivable Grid Safety & Cybersecurity Invariants:
 * Cannot be waived under any compensating control waiver request.
 */
const NON_WAIVABLE_CONTROLS = new Set([
  'PV-01', // Rogue / Undocumented Cellular & RF Modem Prohibition
  'PV-02', // Authenticated SunSpec / DNP3-SAv5 / IEC 62351 Control Plane
  'PV-03', // Mass-Trip Blast-Radius (<50 MW or Dual-Control PPC Interlock)
  'PV-04', // IEEE 1547-2018 Ride-Through & Anti-Islanding Physical Lockout
]);

const CONTROL_TEMPLATES = [
  { id: 'PV-01', domain: 'Rogue Comms & Perimeter', framework: 'IEEE 1547.3 / EU NCCS Art. 28', title: 'Zero Undocumented Cellular/RF Modems or Direct Vendor Cloud Backdoors', severity: 'CRITICAL', nonWaivable: true },
  { id: 'PV-02', domain: 'OT Control Plane Auth', framework: 'IEEE 1547.3 / IEC 62351 / DNP3-SAv5', title: 'Authenticated SunSpec Modbus (Model 123/704), DNP3 & IEC-104 Commands', severity: 'CRITICAL', nonWaivable: true },
  { id: 'PV-03', domain: 'Grid Stability Interlock', framework: 'NERC CIP-003-9 / EU NCCS', title: 'Mass-Trip Blast-Radius Partitioning (<50 MW) & Dual-Control PPC Ramp Interlock', severity: 'CRITICAL', nonWaivable: true },
  { id: 'PV-04', domain: 'Protection & Ride-Through', framework: 'IEEE 1547-2018 Cat III / UL 2941', title: 'Physical Local-Lockout Switch for Voltage/Frequency Ride-Through & Anti-Islanding', severity: 'CRITICAL', nonWaivable: true },
  { id: 'PV-05', domain: 'CSIP / PKI Trust', framework: 'IEEE 2030.5 §6.3.3 / SunSpec PKI', title: 'Cryptographic LFDI-to-SFDI Binding & Automated ECDSA Certificate Lifecycle', severity: 'HIGH', nonWaivable: false },
  { id: 'PV-06', domain: 'Network Segmentation', framework: 'IEC 62443-3-3 / NERC CIP-005', title: 'Purdue Level 0-3 Inverter/PPC VLAN Segmentation & Unidirectional Historian Diode', severity: 'HIGH', nonWaivable: false },
  { id: 'PV-07', domain: 'Firmware Supply Chain', framework: 'UL 2941 / EU CRA / NERC CIP-010', title: 'Signed Inverter/PPC Firmware OTA with CycloneDX/SPDX SBOM & Zero KEV Gate', severity: 'CRITICAL', nonWaivable: false },
  { id: 'PV-08', domain: 'Grid-Code HIL Testing', framework: 'IEEE 1547.1 / NERC PRC-024', title: 'Hardware-in-the-Loop (HIL) Ride-Through Regression Before Production OTA', severity: 'HIGH', nonWaivable: false },
  { id: 'PV-09', domain: 'Canary & Irradiance Freeze', framework: 'NERC CIP-010 / ISO Ops', title: 'Canary <=10% Inverter Block Rollout & Solar-Noon (>60% Output) Freeze Window', severity: 'HIGH', nonWaivable: false },
  { id: 'PV-10', domain: 'Inverter Hardware Attestation', framework: 'UL 2941 / NIST SP 800-193', title: 'Hardware Root-of-Trust Secure Boot & Tamper-Evident Enclosure Seals', severity: 'HIGH', nonWaivable: false },
  { id: 'PV-11', domain: 'Remote Vendor Maintenance', framework: 'NERC CIP-003-9 R2 / IEC 62443', title: 'Time-Boxed MFA Jump-Host Sessions & Recorded OEM Diagnostic Access', severity: 'HIGH', nonWaivable: false },
  { id: 'PV-12', domain: 'Physical Substation Security', framework: 'NERC CIP-006 / EU CER', title: 'Inverter Skid, Combiner & Substation Cabinet Access Logs + Door Tamper Sensors', severity: 'MEDIUM', nonWaivable: false },
  { id: 'PV-13', domain: 'OT Telemetry & Detection', framework: 'NERC CIP-015 / EU NCCS', title: 'Internal Network Security Monitoring (INSM) for Rogue Modbus/DNP3 Traffic', severity: 'HIGH', nonWaivable: false },
  { id: 'PV-14', domain: 'Incident Response Clocks', framework: 'DOE OE-417 / NERC CIP-008 / NIS2', title: 'Automated 1h TSO, 4h DOE OE-417 & 24h EU NCCS Breach Escalation Playbooks', severity: 'HIGH', nonWaivable: false },
  { id: 'PV-15', domain: 'Tracker & Weather Station OT', framework: 'IEC 62443-3-3', title: 'Single-Axis Solar Tracker Stow-Command Integrity & Pyranometer Spoof Detection', severity: 'MEDIUM', nonWaivable: false },
  { id: 'PV-16', domain: 'Backup & Black-Start Recovery', framework: 'NERC CIP-009 / ISO 22301', title: 'Offline Signed Golden PPC/Inverter Config Backups & Quarterly Restore Drills', severity: 'HIGH', nonWaivable: false },
  { id: 'PV-17', domain: 'OEM Supply-Chain Vetting', framework: 'NERC CIP-013 / EU NCCS', title: 'Annual Inverter/PPC OEM Geopolitical, Firmware Provenance & Vulnerability Audits', severity: 'HIGH', nonWaivable: false },
  { id: 'PV-18', domain: '10-Year Cryptographic Archive', framework: 'NERC CIP / EU NIS2 / FERC', title: 'AES-256-GCM Tamper-Evident Evidence Retention (>=10 Years) & Ed25519 Attestation', severity: 'MEDIUM', nonWaivable: false },
];

function createDefaultControls(plantId) {
  const now = new Date().toISOString();
  return CONTROL_TEMPLATES.map((tpl) => ({
    ...tpl,
    plantId,
    status: 'IMPLEMENTED',
    owner: 'OT Security Team',
    evidenceRef: `EV-${tpl.id}`,
    lastReviewedAt: now,
    notes: '',
  }));
}

function computePlantReadiness(state, plantId) {
  const plant = (state.plants || []).find((p) => p.id === plantId);
  if (!plant) return null;

  const controls = (state.controls || []).filter((c) => c.plantId === plantId);
  const inverters = (state.inverters || []).filter((i) => i.plantId === plantId);
  const pkiEndpoints = (state.pkiEndpoints || []).filter((e) => e.plantId === plantId);
  const activeWaivers = (state.waivers || []).filter(
    (w) => w.plantId === plantId && w.status === 'APPROVED' && Date.parse(w.expiresAt || '') > Date.now()
  );
  const openIncidents = (state.incidents || []).filter((inc) => inc.plantId === plantId && inc.status !== 'CLOSED');

  const waivedControlIds = new Set(activeWaivers.map((w) => w.controlId));
  let passedControls = 0;
  const failedNonWaivable = [];
  const failedControls = [];

  for (const c of controls) {
    const ok = c.status === 'IMPLEMENTED' || (!c.nonWaivable && waivedControlIds.has(c.id));
    if (ok) {
      passedControls += 1;
    } else {
      failedControls.push(c.id);
      if (c.nonWaivable || NON_WAIVABLE_CONTROLS.has(c.id)) {
        failedNonWaivable.push(c.id);
      }
    }
  }

  const inverterEval = inverters.map((inv) => ({
    id: inv.id,
    name: inv.name,
    gate: evaluateInverterOtGate(inv),
  }));
  const blockedInverters = inverterEval.filter((r) => r.gate.decision === 'BLOCK');
  const pkiMetrics = evaluatePkiAndFleetMetrics(plant, pkiEndpoints);

  const controlScorePct = controls.length > 0 ? Math.round((passedControls / controls.length) * 100) : 100;
  const inverterScorePct = inverters.length > 0
    ? Math.round(((inverters.length - blockedInverters.length) / inverters.length) * 100)
    : 100;
  const pkiScorePct = Math.round(Number(pkiMetrics.compliancePct));

  const overallScore = Math.round(controlScorePct * 0.5 + inverterScorePct * 0.3 + pkiScorePct * 0.2);

  const certificationReady =
    failedNonWaivable.length === 0 &&
    blockedInverters.length === 0 &&
    pkiMetrics.expiredCerts === 0 &&
    pkiMetrics.sfdiMismatches === 0 &&
    controlScorePct >= 85;

  return {
    plantId,
    plantName: plant.name,
    overallScore,
    controlScorePct,
    inverterScorePct,
    pkiScorePct,
    passedControls,
    totalControls: controls.length,
    failedControls,
    failedNonWaivable,
    blockedInverterCount: blockedInverters.length,
    blockedInverters: blockedInverters.map((b) => ({
      id: b.id,
      name: b.name,
      hardBlocks: b.gate.hardBlocks.map((hb) => hb.code),
    })),
    openIncidentCount: openIncidents.length,
    activeWaiverCount: activeWaivers.length,
    pkiMetrics,
    certificationReady,
    computedAt: new Date().toISOString(),
  };
}

function runAuditRegressionGate(state, plantId) {
  const readiness = computePlantReadiness(state, plantId);
  if (!readiness) {
    const err = new Error(`Plant not found: ${plantId}`);
    err.status = 404;
    err.code = 'PLANT_NOT_FOUND';
    throw err;
  }
  const regressions = [];
  if (readiness.failedNonWaivable.length > 0) {
    regressions.push(`Non-waivable grid-safety invariants failed: ${readiness.failedNonWaivable.join(', ')}`);
  }
  if (readiness.blockedInverterCount > 0) {
    regressions.push(`${readiness.blockedInverterCount} inverter/PPC OT asset(s) triggered hard blocks`);
  }
  if (readiness.pkiMetrics.expiredCerts > 0 || readiness.pkiMetrics.sfdiMismatches > 0) {
    regressions.push(
      `IEEE 2030.5 PKI integrity issues (expired=${readiness.pkiMetrics.expiredCerts}, sfdiMismatch=${readiness.pkiMetrics.sfdiMismatches})`
    );
  }
  if (readiness.controlScorePct < 85) {
    regressions.push(`Control pass rate ${readiness.controlScorePct}% is below 85% minimum audit threshold`);
  }

  return {
    plantId,
    gateStatus: regressions.length === 0 ? 'PASS' : 'FAIL',
    regressions,
    readiness,
    evaluatedAt: new Date().toISOString(),
  };
}

function runRadarSweep(state) {
  const alerts = [];
  const nowMs = Date.now();

  for (const plant of state.plants || []) {
    const readiness = computePlantReadiness(state, plant.id);
    if (readiness.blockedInverterCount > 0) {
      alerts.push({
        severity: 'CRITICAL',
        category: 'OT_HARD_BLOCK',
        plantId: plant.id,
        message: `${plant.name}: ${readiness.blockedInverterCount} inverter/PPC asset(s) blocked by hard safety/cyber gate`,
      });
    }
    if (readiness.pkiMetrics.expiredCerts > 0) {
      alerts.push({
        severity: 'CRITICAL',
        category: 'PKI_CERT_EXPIRED',
        plantId: plant.id,
        message: `${plant.name}: ${readiness.pkiMetrics.expiredCerts} IEEE 2030.5 device certificate(s) expired/revoked`,
      });
    }
    if (readiness.pkiMetrics.expiringSoon30d > 0) {
      alerts.push({
        severity: 'HIGH',
        category: 'PKI_CERT_EXPIRING',
        plantId: plant.id,
        message: `${plant.name}: ${readiness.pkiMetrics.expiringSoon30d} IEEE 2030.5 certificate(s) expiring within 30 days`,
      });
    }
  }

  for (const inc of state.incidents || []) {
    if (inc.status === 'CLOSED') continue;
    const tsoDeadline = Date.parse(inc.exposure && inc.exposure.statutoryDeadlines && inc.exposure.statutoryDeadlines.tsoControlRoom1h);
    if (Number.isFinite(tsoDeadline) && tsoDeadline < nowMs && !inc.tsoNotifiedAt) {
      alerts.push({
        severity: 'CRITICAL',
        category: 'INCIDENT_1H_TSO_OVERDUE',
        plantId: inc.plantId,
        targetId: inc.id,
        message: `Incident ${inc.id} exceeded 1-hour TSO/ISO notification deadline`,
      });
    }
  }

  for (const w of state.waivers || []) {
    if (w.status !== 'APPROVED') continue;
    const expMs = Date.parse(w.expiresAt || '');
    if (Number.isFinite(expMs) && expMs < nowMs) {
      alerts.push({
        severity: 'HIGH',
        category: 'WAIVER_EXPIRED',
        plantId: w.plantId,
        targetId: w.id,
        message: `Compensating control waiver ${w.id} (${w.controlId}) has expired`,
      });
    }
  }

  return {
    sweptAt: new Date().toISOString(),
    plantCount: (state.plants || []).length,
    alertCount: alerts.length,
    criticalCount: alerts.filter((a) => a.severity === 'CRITICAL').length,
    alerts,
  };
}

const VALID_CERT_TYPES = new Set([
  'PVSC1', // Plant Site Compliance Certificate
  'PVIG1', // Inverter/PPC Isolation & Rogue-Comms Gate Certificate
  'PVPK1', // IEEE 2030.5 / SunSpec CSIP PKI Attestation Certificate
  'PVFW1', // Signed Inverter Firmware / Grid-Code OTA Certificate
  'PVIN1', // Grid-Impact Cyber Incident Report Certificate
  'PVVN1', // Inverter/PPC OEM Supply-Chain Vetting Certificate
  'PVWV1', // Compensating Control Waiver Certificate
  'PVPA1', // Full Regulator / Utility Interconnection Audit Pack Certificate
]);

function issueTypedCertificate(state, certType, payload) {
  if (!VALID_CERT_TYPES.has(certType)) {
    const err = new Error(`Unsupported certificate type: ${certType}`);
    err.status = 400;
    err.code = 'INVALID_CERT_TYPE';
    throw err;
  }
  const signed = signCertificateToken(state, certType, payload);
  if (!Array.isArray(state.certificates)) state.certificates = [];
  const record = {
    id: `cert_${signed.digestSha256.slice(0, 12)}`,
    certType,
    plantId: payload.plantId || null,
    subjectId: payload.subjectId || payload.plantId || null,
    kid: signed.kid,
    issuedAt: signed.issuedAt,
    digestSha256: signed.digestSha256,
    token: signed.token,
    summary: payload.summary || `${certType} Ed25519 attestation`,
  };
  state.certificates.unshift(record);
  return record;
}

module.exports = {
  NON_WAIVABLE_CONTROLS,
  CONTROL_TEMPLATES,
  VALID_CERT_TYPES,
  createDefaultControls,
  computePlantReadiness,
  runAuditRegressionGate,
  runRadarSweep,
  issueTypedCertificate,
};
