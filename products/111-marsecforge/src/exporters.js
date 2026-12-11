'use strict';

const { evaluateVesselGate } = require('./compliance-engine');
const { evaluateCbsSystem, evaluateSeaTrialRecord } = require('./marsec-engine');
const { getJwksDocument, verifyAuditChain } = require('./security');

// OWASP CSV Formula Injection Neutralizer
function csvCell(value) {
  let str = value === null || value === undefined ? '' : String(value);
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

function buildClassSurveyBundle(state, vesselId) {
  const vessel = (state.vessels || []).find((v) => v.id === vesselId);
  if (!vessel) {
    const err = new Error(`Vessel "${vesselId}" not found`);
    err.status = 404;
    err.code = 'VESSEL_NOT_FOUND';
    throw err;
  }

  const gate = evaluateVesselGate(state, vesselId);
  const controls = (state.controls || []).filter((c) => c.vesselId === vesselId);
  const cbsSystems = (state.cbsSystems || [])
    .filter((s) => s.vesselId === vesselId)
    .map((s) => ({
      ...s,
      evaluation: evaluateCbsSystem(s),
    }));
  const seaTrials = (state.seaTrials || [])
    .filter((t) => t.vesselId === vesselId)
    .map((t) => ({
      ...t,
      evaluation: evaluateSeaTrialRecord(t),
    }));
  const remoteSessions = (state.remoteSessions || []).filter((r) => r.vesselId === vesselId);
  const incidents = (state.incidents || []).filter((i) => i.vesselId === vesselId);
  const oemVendors = (state.oemVendors || []).filter(
    (o) => o.vesselId === vesselId || o.vesselId === 'FLEET'
  );
  const waivers = (state.waivers || []).filter((w) => w.vesselId === vesselId);
  const vaultEvidence = ((state.vault && state.vault.records) || [])
    .filter((r) => r.vesselId === vesselId && !r.shredded)
    .map((r) => ({
      id: r.id,
      artifactType: r.artifactType,
      title: r.title,
      sha256: r.sha256,
      retentionUntil: r.retentionUntil,
      legalHold: r.legalHold,
      createdAt: r.createdAt,
    }));

  return {
    schema: 'marsecforge.iacs-class-survey-pack/v1',
    standards: vessel.requiredRegimes,
    generatedAt: new Date().toISOString(),
    vessel,
    gate,
    controls,
    cbsSystems,
    seaTrials,
    remoteSessions,
    incidents,
    oemVendors,
    waivers,
    vaultEvidence,
    auditChainVerification: verifyAuditChain(state.auditLog || []),
    jwks: getJwksDocument(state),
  };
}

function exportCbsInventoryCsv(state, classScope = 'ALL') {
  const scope = String(classScope || 'ALL').toUpperCase();
  const vesselsById = new Map((state.vessels || []).map((v) => [v.id, v]));
  const rows = [
    [
      'CBS_ID',
      'VESSEL_ID',
      'VESSEL_NAME',
      'IMO_NUMBER',
      'CLASS_SOCIETY',
      'SYSTEM_NAME',
      'SYSTEM_CATEGORY',
      'OEM_VENDOR',
      'UNTRUSTED_NETWORK',
      'CAPABILITIES_IMPLEMENTED',
      'CAPABILITIES_REQUIRED',
      'E27_STATUS',
      'USB_HARDENED',
      'FIRMWARE_SHA256',
    ],
  ];

  for (const cbs of state.cbsSystems || []) {
    const vessel = vesselsById.get(cbs.vesselId);
    const cls = (vessel && vessel.classSociety) || cbs.classSociety || 'DNV';
    if (scope !== 'ALL' && String(cls).toUpperCase() !== scope) continue;
    const ev = evaluateCbsSystem(cbs);
    rows.push([
      cbs.id,
      cbs.vesselId,
      vessel ? vessel.name : '',
      vessel ? vessel.imoNumber : '',
      cls,
      cbs.name,
      cbs.systemCategory,
      cbs.oemVendor,
      cbs.untrustedNetworkConnected ? 'YES' : 'NO',
      ev.implementedCapabilities,
      ev.requiredCapabilities,
      cbs.e27ApprovalStatus,
      cbs.usbHardened ? 'YES' : 'NO',
      cbs.firmwareSha256 || '',
    ]);
  }

  return rows.map((r) => r.map(csvCell).join(',')).join('\n');
}

function exportIncidentsCsv(state, classScope = 'ALL') {
  const scope = String(classScope || 'ALL').toUpperCase();
  const rows = [
    [
      'INCIDENT_ID',
      'VESSEL_ID',
      'CLASS_SOCIETY',
      'CATEGORY',
      'SEVERITY',
      'STATUS',
      'DETECTED_AT',
      'FLAG_NOTIFIED_AT',
      'CLASS_NOTIFIED_AT',
      'MANUAL_FALLBACK_ACTIVATED',
      'SUMMARY',
    ],
  ];

  for (const inc of state.incidents || []) {
    if (scope !== 'ALL' && String(inc.classSociety || '').toUpperCase() !== scope) continue;
    rows.push([
      inc.id,
      inc.vesselId,
      inc.classSociety,
      inc.category,
      inc.severity,
      inc.status,
      inc.detectedAt,
      inc.flagStateNotifiedAt || '',
      inc.classSocietyNotifiedAt || '',
      inc.manualFallbackActivated ? 'YES' : 'NO',
      inc.summary || '',
    ]);
  }

  return rows.map((r) => r.map(csvCell).join(',')).join('\n');
}

module.exports = {
  csvCell,
  buildClassSurveyBundle,
  exportCbsInventoryCsv,
  exportIncidentsCsv,
};
