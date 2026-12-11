import { generateId } from './security.js';

/**
 * 18-Control Hydrogen OT Cybersecurity & Safety Compliance Catalog (H2-01..H2-18).
 * Includes 4 Non-Waivable Safety Invariants (H2-01..H2-04) and Audit Regression Gate.
 */

export const NON_WAIVABLE_CONTROLS = new Set(['H2-01', 'H2-02', 'H2-03', 'H2-04']);

export const CONTROL_CATALOG = [
  { id: 'H2-01', domain: 'Gas Crossover SIS', title: 'H2-in-O2 / O2-in-H2 Hard-Wired SIL-2+ ESD (<=2.0% vol / 50% LFL)', framework: 'ISO 22734:2025 / IEC 61511', nonWaivable: true, weight: 8 },
  { id: 'H2-02', domain: 'OT Boundary', title: 'Safety-PLC Air-Gap, Physical RUN Key-Switch & Zero Rogue Cellular Modems', framework: 'IEC 62443-3-3 SL-3 / EU NIS2 1(e)', nonWaivable: true, weight: 8 },
  { id: 'H2-03', domain: 'Hazardous Area', title: 'ATEX / IECEx Group IIC T1 Equipment & Ventilation-Interlocked H2 Leak Trip', framework: 'ATEX 2014/34/EU / NFPA 2 §6.13', nonWaivable: true, weight: 8 },
  { id: 'H2-04', domain: 'High-Pressure Safety', title: 'SAE J2601 / ISO 19880-1 Mechanical PRV, 85°C Thermal Cap & IrDA Tamper Abort', framework: 'ISO 19880-1 / SAE J2601', nonWaivable: true, weight: 8 },
  { id: 'H2-05', domain: 'Electrolysis SIS', title: 'Electrolyzer Stack ΔP Interlock, Auto N2 Inert-Purge & Rectifier DC Disconnect', framework: 'ISO 22734:2025 §4.4-4.7', nonWaivable: false, weight: 6 },
  { id: 'H2-06', domain: 'Control Plane Auth', title: 'Authenticated OPC-UA SignAndEncrypt / TLS 1.3 / Signed Modbus Gateway', framework: 'IEC 62443-4-2 / EU NIS2', nonWaivable: false, weight: 6 },
  { id: 'H2-07', domain: 'Firmware Supply Chain', title: 'Signed Electrolyzer/PLC/Dispenser Firmware + CycloneDX/SPDX SBOM + Zero KEV', framework: 'EU CRA / NIS2 / IEC 62443-4-1', nonWaivable: false, weight: 6 },
  { id: 'H2-08', domain: 'Change Control', title: 'Depressurized N2-Inerted OTA Maintenance Window & Dual-Control 2FA Approval', framework: 'OSHA PSM MOC / ISO 22734', nonWaivable: false, weight: 5 },
  { id: 'H2-09', domain: 'Carbon Telemetry', title: 'Tamper-Evident RFNBO / IRA §45V Hourly Renewable Metering & MID Calibration', framework: 'EU RED III 2023/1184 / US IRA §45V', nonWaivable: false, weight: 6 },
  { id: 'H2-10', domain: 'Optical Detection', title: 'UV/IR Optical Hydrogen Flame Detection & Perimeter Acoustic Leak Monitoring', framework: 'NFPA 2 Ch. 6 / Seveso III', nonWaivable: false, weight: 5 },
  { id: 'H2-11', domain: 'Incident Response', title: '15m AHJ / 24h NIS2-CISA / 72h CSIRT Statutory Incident Clock & ESD Tabletop Drills', framework: 'EU NIS2 Art. 23 / CISA CIRCIA', nonWaivable: false, weight: 5 },
  { id: 'H2-12', domain: 'Network Monitoring', title: 'Passive OT IDS / Deep-Packet Inspection on Electrolyzer & Compressor VLANs', framework: 'IEC 62443-3-3 / NIST SP 800-82r3', nonWaivable: false, weight: 5 },
  { id: 'H2-13', domain: 'Remote Access', title: 'Zero-Trust Jump-Host with Session Recording & Time-Bound Break-Glass MFA', framework: 'IEC 62443-2-4 / EU NIS2', nonWaivable: false, weight: 5 },
  { id: 'H2-14', domain: 'Vendor & EPC Risk', title: 'OEM/EPC Cyber Attestation for Electrolyzer, Compressor & Dispenser Vendors', framework: 'EU NIS2 Art. 21(2)(d) / IEC 62443-2-4', nonWaivable: false, weight: 4 },
  { id: 'H2-15', domain: 'Evidence Retention', title: '10-Year AES-256-GCM Tamper-Evident Technical File & Safety-PLC Audit Vault', framework: 'ATEX Annex III / OSHA PSM / IRS §45V', nonWaivable: false, weight: 4 },
  { id: 'H2-16', domain: 'Cryogenic & Storage', title: 'LH2 Boil-Off Pressure Relief, Vacuum-Jacket Integrity & Cavern Wellhead Lockout', framework: 'NFPA 2 Ch. 8 / Seveso III', nonWaivable: false, weight: 4 },
  { id: 'H2-17', domain: 'Backup & Island Mode', title: 'Offline Immutable PLC Logic Backups & Safe Local Island-Mode Shutdown Verification', framework: 'EU NIS2 Art. 21(2)(c) / IEC 61511', nonWaivable: false, weight: 4 },
  { id: 'H2-18', domain: 'Physical Security', title: 'Perimeter Intrusion Detection, Tank-Farm Access Control & Portable Media Scan Kiosk', framework: 'EU CER 2022/2557 / NFPA 2', nonWaivable: false, weight: 3 },
];

export function initializeControlsForFacility(facilityId) {
  return CONTROL_CATALOG.map((c) => ({
    ...c,
    facilityId,
    status: 'NOT_ASSESSED', // PASS | FAIL | WAIVED | NOT_ASSESSED
    evidenceId: null,
    lastTestedAt: null,
    testedBy: null,
    notes: '',
    history: [],
  }));
}

export function updateControlAssessment(state, facilityId, controlId, update = {}) {
  let rec = state.controls.find((c) => c.facilityId === facilityId && c.id === controlId);
  if (!rec) {
    const template = CONTROL_CATALOG.find((c) => c.id === controlId);
    if (!template) {
      const err = new Error(`Unknown Hydrogen OT control ${controlId}`);
      err.statusCode = 404;
      throw err;
    }
    rec = { ...template, facilityId, status: 'NOT_ASSESSED', evidenceId: null, lastTestedAt: null, testedBy: null, notes: '', history: [] };
    state.controls.push(rec);
  }

  const nextStatus = String(update.status || '').toUpperCase();
  if (!['PASS', 'FAIL', 'WAIVED', 'NOT_ASSESSED'].includes(nextStatus)) {
    const err = new Error(`Invalid control status '${nextStatus}'`);
    err.statusCode = 400;
    throw err;
  }

  if (nextStatus === 'WAIVED' && NON_WAIVABLE_CONTROLS.has(controlId)) {
    const err = new Error(`Non-Waivable Safety Invariant violation: Control ${controlId} (${rec.title}) CANNOT be waived.`);
    err.statusCode = 423;
    throw err;
  }

  const regressionDetected = rec.status === 'PASS' && nextStatus === 'FAIL';
  rec.history.push({
    at: new Date().toISOString(),
    from: rec.status,
    to: nextStatus,
    actor: update.testedBy || 'operator',
    notes: update.notes || '',
    regressionDetected,
  });
  rec.status = nextStatus;
  if (update.evidenceId !== undefined) rec.evidenceId = update.evidenceId;
  rec.lastTestedAt = new Date().toISOString();
  rec.testedBy = update.testedBy || 'operator';
  if (update.notes !== undefined) rec.notes = update.notes;

  return { control: rec, regressionDetected };
}

export function createRiskWaiver(state, input = {}) {
  const { facilityId, controlId, justification, compensatingControls, expiresAt, approvedBy } = input;
  if (!facilityId || !controlId) {
    const err = new Error('facilityId and controlId are required');
    err.statusCode = 400;
    throw err;
  }
  if (NON_WAIVABLE_CONTROLS.has(controlId)) {
    const err = new Error(`HARD BLOCK: Non-Waivable Safety Invariant ${controlId} cannot receive a risk waiver under ISO 22734 / ATEX IIC / IEC 61511.`);
    err.statusCode = 423;
    throw err;
  }
  const tpl = CONTROL_CATALOG.find((c) => c.id === controlId);
  if (!tpl) {
    const err = new Error(`Control ${controlId} does not exist`);
    err.statusCode = 404;
    throw err;
  }
  if (!justification || String(justification).trim().length < 12) {
    const err = new Error('Waiver justification (>=12 chars) is required');
    err.statusCode = 400;
    throw err;
  }
  const waiver = {
    id: generateId('wvr'),
    facilityId,
    controlId,
    controlTitle: tpl.title,
    justification,
    compensatingControls: compensatingControls || 'Manual hourly operator verification & isolated VLAN',
    approvedBy: approvedBy || 'chief-safety-officer',
    status: 'ACTIVE',
    createdAt: new Date().toISOString(),
    expiresAt: expiresAt || new Date(Date.now() + 90 * 86400_000).toISOString(),
  };
  state.waivers.push(waiver);
  updateControlAssessment(state, facilityId, controlId, {
    status: 'WAIVED',
    testedBy: waiver.approvedBy,
    notes: `Waiver ${waiver.id}: ${justification}`,
  });
  return waiver;
}

export function computeFacilityComplianceSummary(state, facilityId) {
  const controls = state.controls.filter((c) => c.facilityId === facilityId);
  const totalWeight = controls.reduce((acc, c) => acc + c.weight, 0) || 100;
  let earnedWeight = 0;
  let passed = 0;
  let failed = 0;
  let waived = 0;
  let notAssessed = 0;
  const nonWaivableFailures = [];
  const regressions = [];

  for (const c of controls) {
    if (c.status === 'PASS') {
      passed += 1;
      earnedWeight += c.weight;
    } else if (c.status === 'WAIVED') {
      waived += 1;
      earnedWeight += Math.floor(c.weight * 0.5);
    } else if (c.status === 'FAIL') {
      failed += 1;
      if (c.nonWaivable) nonWaivableFailures.push(c.id);
    } else {
      notAssessed += 1;
    }
    const lastHist = c.history[c.history.length - 1];
    if (lastHist && lastHist.regressionDetected) {
      regressions.push({ controlId: c.id, at: lastHist.at, actor: lastHist.actor });
    }
  }

  const scorePct = Math.round((earnedWeight / totalWeight) * 100);
  const auditReady = nonWaivableFailures.length === 0 && failed === 0 && regressions.length === 0 && scorePct >= 80;

  return {
    facilityId,
    totalControls: controls.length,
    passed,
    failed,
    waived,
    notAssessed,
    scorePct,
    nonWaivableFailures,
    regressions,
    auditReady,
  };
}
