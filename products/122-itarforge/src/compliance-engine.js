'use strict';

const {
  ITAR_CONTROLS_TEMPLATE,
  NON_WAIVABLE_CONTROLS,
  EXPORT_DIVISIONS,
  validateDdtcCode,
  validateUsmlOrEccn,
  validateCageCode,
  classifyExportProgramScope,
  evaluateTechDataEnclave,
  evaluateTcpAudit,
  evaluateDeemedExportRequest,
  computeVsdClocks,
  formatUsdCents,
} = require('./itar-engine');
const { randomId } = require('./security');

function createProgramWithControls(state, input, actor) {
  const ddtc = validateDdtcCode(input.ddtcRegistrantCode);
  if (!ddtc.valid) {
    const err = new Error(`Invalid DDTC Registrant Code: ${ddtc.reason}`);
    err.status = 400;
    err.code = 'INVALID_DDTC_CODE';
    throw err;
  }
  const cls = validateUsmlOrEccn(input.classificationCode);
  if (!cls.valid) {
    const err = new Error(`Invalid USML/ECCN Classification: ${cls.reason}`);
    err.status = 400;
    err.code = 'INVALID_CLASSIFICATION_CODE';
    throw err;
  }
  const cage = validateCageCode(input.cageCode);
  if (!cage.valid) {
    const err = new Error(`Invalid DLA CAGE Code: ${cage.reason}`);
    err.status = 400;
    err.code = 'INVALID_CAGE_CODE';
    throw err;
  }
  const divisionScope = String(input.divisionScope || 'US_DEFENSE_AEROSPACE').toUpperCase();
  if (!EXPORT_DIVISIONS.has(divisionScope)) {
    const err = new Error(`Unsupported divisionScope "${divisionScope}"`);
    err.status = 400;
    err.code = 'INVALID_DIVISION_SCOPE';
    throw err;
  }

  const scope = classifyExportProgramScope({
    classificationCode: cls.normalized,
    projectedViolationCount: input.projectedViolationCount,
    transactionValueUsd: input.transactionValueUsd,
  });

  const programId = input.id || randomId('prg');
  const now = new Date().toISOString();
  const program = {
    id: programId,
    name: String(input.name || `${cls.normalized} Defense Program`).trim(),
    contractorName: String(input.contractorName || 'US Defense Contractor Inc.').trim(),
    ddtcRegistrantCode: ddtc.normalized,
    registrantType: ddtc.registrantType,
    classificationCode: cls.normalized,
    regime: cls.regime,
    cageCode: cage.normalized,
    divisionScope,
    empoweredOfficialName: String(input.empoweredOfficialName || 'Designated Empowered Official').trim(),
    tier: scope.tier,
    requiredRegimes: scope.requiredRegimes,
    financialExposure: scope.financialExposure,
    certificationStatus: 'UNCERTIFIED',
    certificateToken: null,
    certifiedAt: null,
    certifiedBy: null,
    createdBy: actor ? actor.id : 'system',
    createdAt: now,
    updatedAt: now,
  };

  if (!Array.isArray(state.programs)) state.programs = [];
  state.programs.push(program);

  if (!Array.isArray(state.controls)) state.controls = [];
  for (const tpl of ITAR_CONTROLS_TEMPLATE) {
    state.controls.push({
      id: `${programId}_${tpl.code}`,
      programId,
      code: tpl.code,
      pillar: tpl.pillar,
      title: tpl.title,
      regulation: tpl.regulation,
      nonWaivable: tpl.nonWaivable,
      status: input.initialControlsPassed ? 'PASSED' : 'OPEN',
      evidenceNote: input.initialControlsPassed ? 'Verified during baseline ITAR/TCP onboarding' : '',
      updatedBy: actor ? actor.id : 'system',
      updatedAt: now,
    });
  }

  return program;
}

function getActiveWaiverForControl(state, programId, controlCode) {
  const now = Date.now();
  return (state.waivers || []).find(
    (w) =>
      w.programId === programId &&
      w.controlCode === controlCode &&
      w.status === 'APPROVED' &&
      new Date(w.expiresAt).getTime() > now
  );
}

function isDivisionFrozen(state, divisionScope) {
  const freezes = state.freezes || {};
  if (freezes.ALL && freezes.ALL.active) return freezes.ALL;
  const key = String(divisionScope || '').toUpperCase();
  if (freezes[key] && freezes[key].active) return freezes[key];
  return null;
}

function evaluateProgramGate(state, programId) {
  const program = (state.programs || []).find((p) => p.id === programId);
  if (!program) {
    const err = new Error(`Export program "${programId}" not found`);
    err.status = 404;
    err.code = 'PROGRAM_NOT_FOUND';
    throw err;
  }

  const blockers = [];
  const freeze = isDivisionFrozen(state, program.divisionScope);
  if (freeze) {
    blockers.push({
      code: 'DDTC_EXPORT_FREEZE',
      severity: 'CRITICAL',
      message: `Export control gate frozen (${freeze.scope}): ${freeze.reason}`,
    });
  }

  const controls = (state.controls || []).filter((c) => c.programId === programId);
  let controlsPassed = 0;
  for (const ctrl of controls) {
    if (ctrl.status === 'PASSED') {
      controlsPassed += 1;
      continue;
    }
    const waiver = !NON_WAIVABLE_CONTROLS.has(ctrl.code)
      ? getActiveWaiverForControl(state, programId, ctrl.code)
      : null;
    if (waiver) {
      controlsPassed += 1;
      continue;
    }
    blockers.push({
      code: `CONTROL_OPEN_${ctrl.code}`,
      severity: ctrl.nonWaivable ? 'CRITICAL' : 'HIGH',
      message: `Mandatory control ${ctrl.code} (${ctrl.title}) is ${ctrl.status}`,
    });
  }

  const enclaves = (state.enclaves || []).filter((e) => e.programId === programId);
  if (enclaves.length === 0) {
    blockers.push({
      code: 'NO_TECH_DATA_ENCLAVES',
      severity: 'HIGH',
      message: 'At least one cleared US-sovereign technical data enclave is required',
    });
  }
  for (const enc of enclaves) {
    const ev = evaluateTechDataEnclave(enc);
    if (!ev.compliant) {
      for (const issue of ev.issues) {
        blockers.push({ code: issue.code, severity: 'CRITICAL', message: `Enclave "${enc.name}": ${issue.message}` });
      }
    }
    if (enc.approvalStatus !== 'APPROVED') {
      blockers.push({
        code: 'ENCLAVE_UNAPPROVED',
        severity: 'HIGH',
        message: `Enclave "${enc.name}" is ${enc.approvalStatus} (Empowered Official dual-control required)`,
      });
    }
  }

  const audits = (state.tcpAudits || []).filter((a) => a.programId === programId);
  const approvedAudits = audits.filter((a) => a.approvalStatus === 'APPROVED');
  if (approvedAudits.length === 0) {
    blockers.push({
      code: 'NO_APPROVED_TCP_AUDIT',
      severity: 'HIGH',
      message: 'No dual-control approved Technology Control Plan (TCP) annual audit on file',
    });
  } else {
    const ev = evaluateTcpAudit(approvedAudits[0]);
    if (!ev.compliant) {
      for (const issue of ev.issues) blockers.push({ code: issue.code, severity: 'HIGH', message: issue.message });
    }
  }

  const deemed = (state.deemedExports || []).filter((d) => d.programId === programId);
  for (const d of deemed) {
    if (d.approvalStatus !== 'APPROVED') {
      blockers.push({
        code: 'DEEMED_EXPORT_PENDING',
        severity: 'HIGH',
        message: `Deemed-export/TAA request for "${d.personName}" is ${d.approvalStatus}`,
      });
    } else {
      const ev = evaluateDeemedExportRequest(d);
      if (!ev.compliant) {
        for (const issue of ev.issues) blockers.push({ code: issue.code, severity: 'CRITICAL', message: issue.message });
      }
    }
  }

  const incidents = (state.incidents || []).filter((i) => i.programId === programId);
  for (const inc of incidents) {
    const clocks = computeVsdClocks(inc);
    if (inc.status !== 'CLOSED' && (inc.severity === 'CRITICAL' || inc.severity === 'HIGH' || !inc.enclaveContained)) {
      blockers.push({
        code: 'ACTIVE_EXPORT_VIOLATION_VSD',
        severity: 'CRITICAL',
        message: `Active ${inc.severity} export violation "${inc.title}" (5d DDTC: ${clocks.ddtcInitialStatus})`,
      });
    }
    if (inc.status !== 'CLOSED' && clocks.anyOverdue) {
      blockers.push({
        code: 'VSD_FILING_OVERDUE',
        severity: 'CRITICAL',
        message: `Export incident "${inc.title}" breached statutory DDTC VSD notification deadline`,
      });
    }
  }

  const vendors = (state.defenseVendors || []).filter(
    (v) => v.programId === programId || v.programId === 'PROGRAM_ALL'
  );
  for (const v of vendors) {
    if (v.approvalStatus !== 'APPROVED') {
      blockers.push({
        code: 'DEFENSE_VENDOR_UNAPPROVED',
        severity: 'HIGH',
        message: `Sub-tier supplier "${v.vendorName}" is ${v.approvalStatus} (Empowered Official review required)`,
      });
    }
    if (!v.ddtcRegisteredVerified) {
      blockers.push({
        code: 'SUBTIER_DDTC_UNVERIFIED',
        severity: 'CRITICAL',
        message: `Sub-tier supplier "${v.vendorName}" lacks verified active DDTC registration`,
      });
    }
  }

  let decision = 'PASS';
  if (freeze) decision = 'FROZEN';
  else if (blockers.length > 0) decision = 'BLOCKED';

  return {
    programId: program.id,
    programName: program.name,
    classificationCode: program.classificationCode,
    ddtcRegistrantCode: program.ddtcRegistrantCode,
    cageCode: program.cageCode,
    divisionScope: program.divisionScope,
    tier: program.tier,
    decision,
    frozen: Boolean(freeze),
    controlsPassed,
    controlsTotal: controls.length,
    enclavesCount: enclaves.length,
    approvedAuditsCount: approvedAudits.length,
    openIncidentsCount: incidents.filter((i) => i.status !== 'CLOSED').length,
    blockers,
    evaluatedAt: new Date().toISOString(),
  };
}

function buildExportOverview(state, actor) {
  const scope = actor && actor.regionScope ? String(actor.regionScope).toUpperCase() : 'ALL';
  const programs = (state.programs || []).filter(
    (p) => scope === 'ALL' || String(p.divisionScope).toUpperCase() === scope
  );

  let passed = 0;
  let blocked = 0;
  let frozen = 0;
  let totalExposureCents = 0n;

  const programSummaries = programs.map((p) => {
    const gate = evaluateProgramGate(state, p.id);
    if (gate.decision === 'PASS') passed += 1;
    else if (gate.decision === 'FROZEN') frozen += 1;
    else blocked += 1;
    totalExposureCents += BigInt((p.financialExposure && p.financialExposure.totalExposureUsdCents) || '0');
    return { ...p, gate };
  });

  const programIds = new Set(programs.map((p) => p.id));
  const enclaves = (state.enclaves || []).filter((e) => programIds.has(e.programId));
  const openIncidents = (state.incidents || []).filter(
    (i) => programIds.has(i.programId) && i.status !== 'CLOSED'
  );

  return {
    product: 'ITARForge',
    regionScope: scope,
    totalPrograms: programs.length,
    programsPassed: passed,
    programsBlocked: blocked,
    programsFrozen: frozen,
    totalEnclaves: enclaves.length,
    openIncidentsCount: openIncidents.length,
    totalExposureUsdCents: totalExposureCents.toString(),
    totalExposureFormatted: formatUsdCents(totalExposureCents),
    activeFreezes: Object.values(state.freezes || {}).filter((f) => f && f.active),
    lastRadar: (state.radarRuns || [])[0] || null,
    programs: programSummaries,
  };
}

module.exports = {
  createProgramWithControls,
  getActiveWaiverForControl,
  isDivisionFrozen,
  evaluateProgramGate,
  buildExportOverview,
};
