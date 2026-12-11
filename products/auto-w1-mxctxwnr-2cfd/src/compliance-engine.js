import { generateId } from './security.js';

export const NON_WAIVABLE_CONTROL_IDS = new Set(['SUB-01', 'SUB-02', 'SUB-03', 'SUB-04']);

export function buildDefaultControlCatalog() {
  const specs = [
    ['SUB-01', 'PFE High-Voltage Physical Kirk-Key Interlock & Dual-End De-Energization Handshake', 'IEC 62443-3-3 / ICPC Rec. 4', true],
    ['SUB-02', 'SLTE, Branching-Unit & HVDC Protection Control-Plane Hardware Air-Gap / Data Diode', 'EU Rec. 2024/779 / IEC 62443 SL-3', true],
    ['SUB-03', 'Continuous OTDR & DAS Optical-Tap / Shunt-Fault Integrity Telemetry', 'EU CER 2022/2557 / ICPC Rec. 17', true],
    ['SUB-04', 'Zero Prohibited High-Risk Vendor (HRV) Wet-Plant SLTE / PFE Modules', 'EU 2024/779 / US Team Telecom / UK TSA', true],
    ['SUB-05', 'Beach Manhole (BMH) Lid-Tamper, Flood & Physical Intrusion Sensors Online', 'EU CER / FCC 47 CFR §1.767', false],
    ['SUB-06', 'CLS Wet-Plant Cage Dual-Badge & Biometric Access Control with CCTV Retention', 'UK TSA CoP / ISO 27001 A.7', false],
    ['SUB-07', 'Signed SLTE / PFE / HVDC-Relay Firmware Verification & CycloneDX/SPDX SBOM Gate', 'EU CRA / IEC 62443-4-2', false],
    ['SUB-08', 'Zero CISA KEV & Critical CVE Policy on Cable Landing Station Management Plane', 'US CISA BOD 22-01 / EU NIS2', false],
    ['SUB-09', 'Dual-Diverse Terrestrial Backhaul Fiber Routing out of CLS', 'EU Rec. 2024/779 §3.1 / ICPC', false],
    ['SUB-10', 'AIS Maritime Corridor Geofencing (500m Exclusion / 1000m Caution) & Anchor-Drag Alerting', 'ICPC Rec. 2 / EU Cable Action Plan', false],
    ['SUB-11', 'Cable-Repair Vessel (CS) Pre-Contracted Standby SLA & Spare Cable Depot Audit', 'EU 2024/779 / FCC Resilience', false],
    ['SUB-12', 'IEC 61850 GOOSE / SV Cryptographic Message Authentication for HVDC Converter Stations', 'IEC 61850-90-5 / ENTSO-E', false],
    ['SUB-13', 'Team Telecom / National Security Vetted Personnel Clearance for CLS & NOC Operators', 'US E.O. 13913 / UK TSA', false],
    ['SUB-14', '2h FCC NORS/DIRT & 24h EU NIS2/CER Cyber-Physical Incident Drill Recertification', 'FCC 47 CFR §4.9 / EU NIS2 Art. 23', false],
    ['SUB-15', '15-Year Tamper-Evident AES-256-GCM Regulatory & As-Built Route Evidence Vault', 'EU NIS2 / FCC Recordkeeping', false],
    ['SUB-16', 'Branching Unit (BU) Power-Switching Dual-Control Hardware MFA Authorization', 'IEC 62443-3-3 SR 1.2', false],
    ['SUB-17', 'PFE Earth-Fault & HVDC Valve-Hall Emergency Trip Tested <=200ms Annually', 'IEC 61511 / IEEE C37', false],
    ['SUB-18', 'Subsea Wet-Plant & Cable-Ship Vendor Annual Security Attestation & Supply-Chain Audit', 'EU NIS2 Art. 21(2)(d) / EU 2024/779', false]
  ];
  return specs.map(([control_id, title, framework, non_waivable]) => ({
    control_id,
    title,
    framework,
    non_waivable,
    status: 'PASS',
    previous_status: 'PASS',
    last_verified_at: new Date().toISOString(),
    owner: 'subsea-ot-security'
  }));
}

export function updateControlStatus(store, controlId, newStatus, actor, evidenceNote = '') {
  const allowed = new Set(['PASS', 'FAIL', 'WAIVED', 'IN_REMEDIATION']);
  if (!allowed.has(newStatus)) {
    return { ok: false, status: 400, error: 'INVALID_CONTROL_STATUS' };
  }
  const ctrl = store.state.controls.find((c) => c.control_id === controlId);
  if (!ctrl) {
    return { ok: false, status: 404, error: 'CONTROL_NOT_FOUND' };
  }
  if (newStatus === 'WAIVED' && NON_WAIVABLE_CONTROL_IDS.has(controlId)) {
    return { ok: false, status: 403, error: 'NON_WAIVABLE_LIFE_SAFETY_INVARIANT' };
  }
  ctrl.previous_status = ctrl.status;
  ctrl.status = newStatus;
  ctrl.last_verified_at = new Date().toISOString();
  ctrl.evidence_note = String(evidenceNote || '');
  ctrl.updated_by = String(actor || 'operator');
  store.appendAudit('CONTROL_UPDATED', actor, {
    control_id: controlId,
    from: ctrl.previous_status,
    to: newStatus
  });
  store.save();
  return { ok: true, control: ctrl };
}

export function createControlWaiver(store, input, totpValid) {
  const controlId = String(input.control_id || '').toUpperCase();
  const ctrl = store.state.controls.find((c) => c.control_id === controlId);
  if (!ctrl) {
    return { ok: false, status: 404, error: 'CONTROL_NOT_FOUND' };
  }
  if (NON_WAIVABLE_CONTROL_IDS.has(controlId) || ctrl.non_waivable) {
    return {
      ok: false,
      status: 403,
      error: 'NON_WAIVABLE_LIFE_SAFETY_INVARIANT',
      message: `${controlId} is a non-waivable subsea life-safety / sovereign-grid invariant (SUB-01..SUB-04)`
    };
  }
  if (!input.requester_id || !input.approver_id || input.requester_id === input.approver_id) {
    return { ok: false, status: 400, error: 'DUAL_CONTROL_REQUIRED' };
  }
  if (!totpValid) {
    return { ok: false, status: 401, error: 'INVALID_TOTP_2FA' };
  }
  if (!input.compensating_control || String(input.compensating_control).trim().length < 10) {
    return { ok: false, status: 400, error: 'COMPENSATING_CONTROL_REQUIRED' };
  }
  const expiresDays = Math.min(90, Math.max(1, Number(input.duration_days || 30)));
  const waiver = {
    waiver_id: generateId('wav'),
    control_id: controlId,
    requester_id: input.requester_id,
    approver_id: input.approver_id,
    compensating_control: String(input.compensating_control),
    status: 'ACTIVE',
    issued_at: new Date().toISOString(),
    expires_at: new Date(Date.now() + expiresDays * 86400 * 1000).toISOString()
  };
  store.state.waivers.push(waiver);
  ctrl.previous_status = ctrl.status;
  ctrl.status = 'WAIVED';
  ctrl.last_verified_at = new Date().toISOString();
  store.appendAudit('WAIVER_APPROVED', input.approver_id, {
    waiver_id: waiver.waiver_id,
    control_id: controlId
  });
  store.save();
  return { ok: true, waiver };
}

export function evaluateCompliancePosture(store) {
  const now = Date.now();
  const activeWaivers = new Set(
    store.state.waivers
      .filter((w) => w.status === 'ACTIVE' && new Date(w.expires_at).getTime() > now)
      .map((w) => w.control_id)
  );

  const regressions = [];
  const failing = [];
  let passedCount = 0;
  let waivedCount = 0;

  for (const ctrl of store.state.controls) {
    if (ctrl.status === 'PASS') {
      passedCount += 1;
    } else if (ctrl.status === 'WAIVED' && activeWaivers.has(ctrl.control_id)) {
      waivedCount += 1;
    } else {
      failing.push(ctrl.control_id);
      if (ctrl.previous_status === 'PASS' && ctrl.status === 'FAIL') {
        regressions.push(ctrl.control_id);
      }
    }
  }

  const total = store.state.controls.length || 1;
  const scorePct = Math.round(((passedCount + waivedCount) / total) * 100);
  const auditRegressionBlocked = regressions.length > 0 || failing.some((id) => NON_WAIVABLE_CONTROL_IDS.has(id));

  return {
    evaluated_at: new Date().toISOString(),
    total_controls: store.state.controls.length,
    passed: passedCount,
    waived: waivedCount,
    failing: failing.length,
    failing_controls: failing,
    regressions_detected: regressions,
    audit_regression_gate: auditRegressionBlocked ? 'BLOCKED' : 'PASS',
    compliance_score_pct: scorePct
  };
}
