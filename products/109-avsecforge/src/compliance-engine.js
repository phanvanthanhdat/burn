'use strict';

const {
  randomId,
  signCertificate,
  verifyActorEsigReauth,
  appendAudit,
  hashSecretPin,
  canAccessAuthority,
} = require('./security');
const {
  validateIcao24,
  validateFlsPartNumber,
  validateOrgApproval,
  scanForCrewPassengerPii,
  evaluateSraThreat,
  evaluateFlsRelease,
  evaluateEccairsSla,
  computeFleetAogExposure,
  createProgramBaselineControls,
} = require('./avsec-engine');

const NON_WAIVABLE_CODES = new Set([
  'MISSING_ISMM_CERT',
  'OPEN_UNACCEPTABLE_CATASTROPHIC_SRA',
  'FLS_WOW_INTERLOCK_UNVERIFIED',
  'OVERDUE_72H_ECCAIRS2_OCCURRENCE',
  'IS.D.OR.200',
  'IS.D.OR.230',
]);

function assertNoCrewPassengerPii(payload) {
  const scan = scanForCrewPassengerPii(payload);
  if (scan.hasPii) {
    const err = new Error(`Crew/passenger PII rejected from airworthiness compliance payload: ${scan.findings.join(', ')}`);
    err.status = 400;
    err.code = 'CREW_PASSENGER_PII_BLOCKED';
    err.findings = scan.findings;
    throw err;
  }
}

function assertNotFrozen(state, authority) {
  const gov = state.governance || {};
  if (gov.globalFreeze) {
    const err = new Error(
      `Airworthiness & FLS release operations frozen globally: ${gov.globalFreezeReason || 'Part-IS Emergency Airworthiness Freeze Active'}`
    );
    err.status = 423;
    err.code = 'AIRWORTHINESS_FREEZE_ACTIVE';
    throw err;
  }
  const auth = String(authority || '').toUpperCase();
  if (auth && gov.authorityFreezes && gov.authorityFreezes[auth]) {
    const err = new Error(
      `Authority "${auth}" frozen: ${gov.authorityFreezes[auth].reason || 'Regional Airworthiness Authority Freeze'}`
    );
    err.status = 423;
    err.code = 'AUTHORITY_FREEZE_ACTIVE';
    throw err;
  }
}

function getProgramOrThrow(state, programId) {
  const prog = (state.programs || []).find((p) => p.id === programId);
  if (!prog) {
    const err = new Error(`Aircraft/avionics program "${programId}" not found`);
    err.status = 404;
    err.code = 'PROGRAM_NOT_FOUND';
    throw err;
  }
  return prog;
}

function createProgram(state, input, actor) {
  assertNoCrewPassengerPii(input);
  const authority = String(input.authority || 'EASA_EU').toUpperCase();
  assertNotFrozen(state, authority);

  const icaoCheck = validateIcao24(input.referenceIcao24);
  if (!icaoCheck.valid) {
    const err = new Error(icaoCheck.reason);
    err.status = 400;
    err.code = 'INVALID_ICAO24';
    throw err;
  }
  const flsCheck = validateFlsPartNumber(input.activeFlsPartNumber);
  if (!flsCheck.valid) {
    const err = new Error(flsCheck.reason);
    err.status = 400;
    err.code = 'INVALID_FLS_PART_NUMBER';
    throw err;
  }
  const approvalCheck = validateOrgApproval(input.orgApprovalNumber);
  if (!approvalCheck.valid) {
    const err = new Error(approvalCheck.reason);
    err.status = 400;
    err.code = 'INVALID_ORG_APPROVAL';
    throw err;
  }

  const program = {
    id: input.id || randomId('prog'),
    name: String(input.name || 'Unnamed Aircraft Program').trim(),
    organizationName: String(input.organizationName || 'Avionics Engineering DOA').trim(),
    aircraftModel: String(input.aircraftModel || 'A350-900 / IMA-NG').trim(),
    aircraftCategory: String(input.aircraftCategory || 'CS_25_LARGE_AEROPLANE').toUpperCase(),
    authority,
    referenceIcao24: icaoCheck.normalized,
    icaoAllocation: icaoCheck.allocation,
    activeFlsPartNumber: flsCheck.normalized,
    orgApprovalNumber: approvalCheck.normalized,
    orgScopeType: approvalCheck.scopeType,
    fleetAircraftCount: Math.max(0, Math.floor(Number(input.fleetAircraftCount || 25))),
    aogDailyCostCents: Math.max(0, Math.floor(Number(input.aogDailyCostCents || 15000000))),
    estimatedGroundedDays: Math.max(0, Math.floor(Number(input.estimatedGroundedDays || 3))),
    ismsCertified: false,
    ismsCertToken: null,
    ismsCertExpiresAt: null,
    ismsCertifiedBy: null,
    createdBy: actor ? actor.id : 'system',
    createdAt: new Date().toISOString(),
  };

  state.programs.push(program);
  const controls = createProgramBaselineControls(program.id, authority, 'NOT_STARTED');
  state.controls.push(...controls);

  appendAudit(state, {
    action: 'PROGRAM_CREATED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    authorityScope: authority,
    resourceType: 'program',
    resourceId: program.id,
    summary: `Registered aircraft program ${program.name} (${program.orgApprovalNumber}, ${program.activeFlsPartNumber})`,
  });

  return { program, controls };
}

function updateControl(state, controlId, input, actor) {
  assertNoCrewPassengerPii(input);
  const ctrl = (state.controls || []).find((c) => c.id === controlId);
  if (!ctrl) {
    const err = new Error(`Part-IS control "${controlId}" not found`);
    err.status = 404;
    err.code = 'CONTROL_NOT_FOUND';
    throw err;
  }
  assertNotFrozen(state, ctrl.authority);
  const status = String(input.status || '').toUpperCase();
  const allowed = new Set(['NOT_STARTED', 'IN_PROGRESS', 'PASS', 'FAIL']);
  if (!allowed.has(status)) {
    const err = new Error(`Invalid control status "${status}"`);
    err.status = 400;
    err.code = 'INVALID_CONTROL_STATUS';
    throw err;
  }
  ctrl.status = status;
  ctrl.evidenceRef = input.evidenceRef !== undefined ? String(input.evidenceRef || '') : ctrl.evidenceRef;
  ctrl.notes = input.notes !== undefined ? String(input.notes || '') : ctrl.notes;
  ctrl.updatedBy = actor ? actor.id : 'system';
  ctrl.updatedAt = new Date().toISOString();

  appendAudit(state, {
    action: 'CONTROL_UPDATED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    authorityScope: ctrl.authority,
    resourceType: 'control',
    resourceId: ctrl.id,
    summary: `Updated ${ctrl.code} to ${status}`,
  });

  return ctrl;
}

function certifyProgramIsms(state, programId, input, actor) {
  assertNoCrewPassengerPii(input);
  const prog = getProgramOrThrow(state, programId);
  assertNotFrozen(state, prog.authority);

  if (actor && prog.createdBy && prog.createdBy === actor.id && actor.role !== 'ADMIN') {
    const err = new Error('Separation of Duties violation: program creator cannot self-certify EASA Part-IS ISMS');
    err.status = 409;
    err.code = 'SOD_VIOLATION';
    throw err;
  }
  if (input.enforceCreatorSod !== false && actor && prog.createdBy === actor.id) {
    const err = new Error('Separation of Duties violation: program creator cannot self-certify EASA Part-IS ISMS');
    err.status = 409;
    err.code = 'SOD_VIOLATION';
    throw err;
  }

  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning || 'PART_IS_ISMM_CERTIFIED', [
    'PART_IS_ISMM_CERTIFIED',
  ]);

  const controls = (state.controls || []).filter((c) => c.programId === prog.id);
  const failedOrIncomplete = controls.filter((c) => c.mandatory && c.status !== 'PASS');
  if (failedOrIncomplete.length > 0) {
    const err = new Error(
      `Cannot certify EASA Part-IS ISMS while mandatory controls are incomplete: ${failedOrIncomplete.map((c) => c.code).join(', ')}`
    );
    err.status = 409;
    err.code = 'MANDATORY_CONTROLS_INCOMPLETE';
    err.missingControls = failedOrIncomplete.map((c) => c.code);
    throw err;
  }

  const validityMonths = Math.max(12, Math.min(36, Number(input.validityMonths || 24)));
  const expiresAt = new Date(Date.now() + validityMonths * 30 * 24 * 3600 * 1000).toISOString();
  const cert = signCertificate(state, 'AVIS1', {
    programId: prog.id,
    programName: prog.name,
    orgApprovalNumber: prog.orgApprovalNumber,
    referenceIcao24: prog.referenceIcao24,
    authority: prog.authority,
    standard: 'EASA_PART_IS_2022_1645_2023_203',
    esig,
    expiresAt,
  });

  prog.ismsCertified = true;
  prog.ismsCertToken = cert.token;
  prog.ismsCertExpiresAt = expiresAt;
  prog.ismsCertifiedBy = actor.id;
  prog.ismsCertifiedAt = new Date().toISOString();

  appendAudit(state, {
    action: 'PART_IS_ISMS_CERTIFIED',
    actorId: actor.id,
    actorRole: actor.role,
    authorityScope: prog.authority,
    resourceType: 'program',
    resourceId: prog.id,
    summary: `Issued Ed25519 AVIS1 Part-IS ISMS certificate for ${prog.name} (${prog.orgApprovalNumber})`,
  });

  return { program: prog, certificate: cert };
}

function createSraThreat(state, input, actor) {
  assertNoCrewPassengerPii(input);
  const prog = getProgramOrThrow(state, input.programId);
  assertNotFrozen(state, prog.authority);

  const evaluation = evaluateSraThreat(input);
  const sra = {
    id: input.id || randomId('sra'),
    programId: prog.id,
    authority: prog.authority,
    threatCategoryId: String(input.threatCategoryId || 'AV-T02').toUpperCase(),
    assetName: String(input.assetName || 'Flight Management System (FMS) LRU').trim(),
    attackScenario: String(input.attackScenario || 'Spoofed ARINC 665 maintenance software load').trim(),
    safetyEffect: evaluation.safetyEffect,
    requiredDal: evaluation.requiredDal,
    attackPath: evaluation.attackPath,
    attackPotential: input.attackPotential || {},
    totalAttackPotential: evaluation.totalAttackPotential,
    feasibility: evaluation.feasibility,
    salLevel: evaluation.salLevel,
    riskLevel: evaluation.riskLevel,
    riskTreatment: evaluation.riskTreatment,
    mitigationControl: String(input.mitigationControl || '').trim(),
    mitigationVerified: evaluation.mitigationVerified,
    residualRisk: evaluation.residualRisk,
    blocksAirworthiness: evaluation.blocksAirworthiness,
    status: 'OPEN',
    approvalCertToken: null,
    approvedBy: null,
    approvedAt: null,
    createdBy: actor ? actor.id : 'system',
    createdAt: new Date().toISOString(),
  };

  state.sraThreats.unshift(sra);
  appendAudit(state, {
    action: 'SRA_THREAT_CREATED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    authorityScope: prog.authority,
    resourceType: 'sra',
    resourceId: sra.id,
    summary: `Logged DO-326A SRA ${sra.assetName} (${sra.salLevel}/${sra.requiredDal}, ${sra.riskLevel})`,
  });

  return sra;
}

function approveSraThreat(state, sraId, input, actor) {
  assertNoCrewPassengerPii(input);
  const sra = (state.sraThreats || []).find((t) => t.id === sraId);
  if (!sra) {
    const err = new Error(`DO-326A SRA threat "${sraId}" not found`);
    err.status = 404;
    err.code = 'SRA_NOT_FOUND';
    throw err;
  }
  assertNotFrozen(state, sra.authority);
  if (actor && sra.createdBy === actor.id) {
    const err = new Error('Separation of Duties violation: SRA author cannot self-approve DO-326A risk assessment');
    err.status = 409;
    err.code = 'SOD_VIOLATION';
    throw err;
  }
  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning || 'DO326A_SRA_APPROVED', [
    'DO326A_SRA_APPROVED',
  ]);

  if (input.mitigationControl !== undefined) {
    sra.mitigationControl = String(input.mitigationControl).trim();
  }
  const updatedEval = evaluateSraThreat({
    safetyEffect: sra.safetyEffect,
    attackPath: sra.attackPath,
    attackPotential: sra.attackPotential,
    riskTreatment: input.riskTreatment || sra.riskTreatment,
    mitigationVerified: input.mitigationVerified !== undefined ? Boolean(input.mitigationVerified) : sra.mitigationVerified,
  });

  if (updatedEval.blocksAirworthiness) {
    const err = new Error(
      `Cannot approve DO-326A SRA while ${updatedEval.salLevel} (${updatedEval.safetyEffect}) remains unmitigated`
    );
    err.status = 409;
    err.code = 'SRA_UNMITIGATED_SAL3';
    throw err;
  }

  sra.riskTreatment = updatedEval.riskTreatment;
  sra.mitigationVerified = updatedEval.mitigationVerified;
  sra.residualRisk = updatedEval.residualRisk;
  sra.blocksAirworthiness = updatedEval.blocksAirworthiness;
  sra.status = 'APPROVED';
  sra.approvedBy = actor.id;
  sra.approvedAt = new Date().toISOString();

  const cert = signCertificate(state, 'AVSR1', {
    sraId: sra.id,
    programId: sra.programId,
    assetName: sra.assetName,
    salLevel: sra.salLevel,
    requiredDal: sra.requiredDal,
    residualRisk: sra.residualRisk,
    esig,
  });
  sra.approvalCertToken = cert.token;

  appendAudit(state, {
    action: 'SRA_THREAT_APPROVED',
    actorId: actor.id,
    actorRole: actor.role,
    authorityScope: sra.authority,
    resourceType: 'sra',
    resourceId: sra.id,
    summary: `Approved DO-326A SRA ${sra.id} (${sra.salLevel}, residual ${sra.residualRisk}) with AVSR1 cert`,
  });

  return { sra, certificate: cert };
}

function createFlsPackage(state, input, actor) {
  assertNoCrewPassengerPii(input);
  const prog = getProgramOrThrow(state, input.programId);
  assertNotFrozen(state, prog.authority);

  const check = evaluateFlsRelease(input);
  const pkg = {
    id: input.id || randomId('fls'),
    programId: prog.id,
    authority: prog.authority,
    lruTarget: String(input.lruTarget || 'FMS-NG Primary Computer').trim(),
    flsPartNumber: check.flsPartNumber || String(input.flsPartNumber || '').trim().toUpperCase(),
    previousFlsPartNumber: String(input.previousFlsPartNumber || prog.activeFlsPartNumber || '').trim().toUpperCase(),
    dalLevel: check.dalLevel,
    previousSecurityVersion: Number(input.previousSecurityVersion ?? 0),
    securityVersion: Number(input.securityVersion ?? 0),
    packageSha256: String(input.packageSha256 || '').trim().toLowerCase(),
    luhCrc32: String(input.luhCrc32 || '').trim().toUpperCase(),
    arinc827SignaturePresent: Boolean(input.arinc827SignaturePresent),
    weightOnWheelsInterlockVerified: Boolean(input.weightOnWheelsInterlockVerified),
    rollbackVerified: Boolean(input.rollbackVerified),
    mcdcCoverageVerified: Boolean(input.mcdcCoverageVerified),
    scrApproved: Boolean(input.scrApproved),
    affectsTypeDesign: Boolean(input.affectsTypeDesign),
    evaluation: check,
    status: check.passed ? 'PENDING_DER_APPROVAL' : 'FAILED_CHECKS',
    releaseCertToken: null,
    approvedBy: null,
    approvedAt: null,
    createdBy: actor ? actor.id : 'system',
    createdAt: new Date().toISOString(),
  };

  state.flsPackages.unshift(pkg);
  appendAudit(state, {
    action: 'FLS_PACKAGE_SUBMITTED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    authorityScope: prog.authority,
    resourceType: 'fls',
    resourceId: pkg.id,
    summary: `Submitted FLS load ${pkg.flsPartNumber} (score ${check.integrityScore}%, passed=${check.passed})`,
  });

  return pkg;
}

function approveFlsPackage(state, flsId, input, actor) {
  assertNoCrewPassengerPii(input);
  const pkg = (state.flsPackages || []).find((f) => f.id === flsId);
  if (!pkg) {
    const err = new Error(`FLS package "${flsId}" not found`);
    err.status = 404;
    err.code = 'FLS_NOT_FOUND';
    throw err;
  }
  assertNotFrozen(state, pkg.authority);
  if (actor && pkg.createdBy === actor.id) {
    const err = new Error('Separation of Duties violation: FLS release engineer cannot self-approve airborne load');
    err.status = 409;
    err.code = 'SOD_VIOLATION';
    throw err;
  }
  if (!pkg.evaluation || !pkg.evaluation.passed) {
    const err = new Error(
      `Cannot release FLS package with failed DO-355/ARINC 665 integrity checks: ${(pkg.evaluation && pkg.evaluation.blockers || []).join('; ')}`
    );
    err.status = 409;
    err.code = 'FLS_INTEGRITY_FAILED';
    throw err;
  }

  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning || 'DO355_FLS_RELEASED', [
    'DO355_FLS_RELEASED',
  ]);

  const cert = signCertificate(state, 'AVFL1', {
    flsId: pkg.id,
    programId: pkg.programId,
    flsPartNumber: pkg.flsPartNumber,
    dalLevel: pkg.dalLevel,
    securityVersion: pkg.securityVersion,
    packageSha256: pkg.packageSha256,
    luhCrc32: pkg.luhCrc32,
    esig,
  });

  pkg.status = 'RELEASED';
  pkg.releaseCertToken = cert.token;
  pkg.approvedBy = actor.id;
  pkg.approvedAt = new Date().toISOString();

  const prog = (state.programs || []).find((p) => p.id === pkg.programId);
  if (prog) {
    prog.activeFlsPartNumber = pkg.flsPartNumber;
  }

  appendAudit(state, {
    action: 'FLS_PACKAGE_RELEASED',
    actorId: actor.id,
    actorRole: actor.role,
    authorityScope: pkg.authority,
    resourceType: 'fls',
    resourceId: pkg.id,
    summary: `Released DO-355/ARINC 665 FLS ${pkg.flsPartNumber} with Ed25519 AVFL1 cert`,
  });

  return { flsPackage: pkg, certificate: cert };
}

function createSupplierAttestation(state, input, actor) {
  assertNoCrewPassengerPii(input);
  const prog = getProgramOrThrow(state, input.programId);
  assertNotFrozen(state, prog.authority);

  const sup = {
    id: input.id || randomId('sup'),
    programId: prog.id,
    authority: prog.authority,
    supplierName: String(input.supplierName || 'Tier-1 Avionics LRU Supplier').trim(),
    supplierType: String(input.supplierType || 'TIER1_AVIONICS_OEM').toUpperCase(),
    lruComponent: String(input.lruComponent || 'IMA Core Processing Module').trim(),
    partIsFlowdownSigned: Boolean(input.partIsFlowdownSigned),
    sbomDelivered: Boolean(input.sbomDelivered),
    do326aEvidenceAttached: Boolean(input.do326aEvidenceAttached),
    status: 'PENDING_REVIEW',
    attestationCertToken: null,
    approvedBy: null,
    approvedAt: null,
    createdBy: actor ? actor.id : 'system',
    createdAt: new Date().toISOString(),
  };

  state.suppliers.unshift(sup);
  appendAudit(state, {
    action: 'SUPPLIER_CREATED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    authorityScope: prog.authority,
    resourceType: 'supplier',
    resourceId: sup.id,
    summary: `Registered IS.D.OR.235 supplier ${sup.supplierName} (${sup.lruComponent})`,
  });
  return sup;
}

function approveSupplierAttestation(state, supplierId, input, actor) {
  assertNoCrewPassengerPii(input);
  const sup = (state.suppliers || []).find((s) => s.id === supplierId);
  if (!sup) {
    const err = new Error(`Supplier "${supplierId}" not found`);
    err.status = 404;
    err.code = 'SUPPLIER_NOT_FOUND';
    throw err;
  }
  assertNotFrozen(state, sup.authority);
  if (actor && sup.createdBy === actor.id) {
    const err = new Error('Separation of Duties violation: submitter cannot self-approve supplier Part-IS attestation');
    err.status = 409;
    err.code = 'SOD_VIOLATION';
    throw err;
  }
  if (!sup.partIsFlowdownSigned || !sup.sbomDelivered) {
    const err = new Error('Supplier must have signed IS.D.OR.235 flowdown agreement and delivered SBOM before approval');
    err.status = 409;
    err.code = 'SUPPLIER_PREREQUISITES_MISSING';
    throw err;
  }
  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning || 'SUPPLIER_PART_IS_ATTESTED', [
    'SUPPLIER_PART_IS_ATTESTED',
  ]);
  const cert = signCertificate(state, 'AVSP1', {
    supplierId: sup.id,
    programId: sup.programId,
    supplierName: sup.supplierName,
    lruComponent: sup.lruComponent,
    esig,
  });
  sup.status = 'APPROVED';
  sup.attestationCertToken = cert.token;
  sup.approvedBy = actor.id;
  sup.approvedAt = new Date().toISOString();

  appendAudit(state, {
    action: 'SUPPLIER_ATTESTED',
    actorId: actor.id,
    actorRole: actor.role,
    authorityScope: sup.authority,
    resourceType: 'supplier',
    resourceId: sup.id,
    summary: `Approved IS.D.OR.235 supplier ${sup.supplierName} with AVSP1 cert`,
  });
  return { supplier: sup, certificate: cert };
}

function createOccurrence(state, input, actor) {
  assertNoCrewPassengerPii(input);
  const prog = getProgramOrThrow(state, input.programId);
  assertNotFrozen(state, prog.authority);

  const detectedAt = input.detectedAt || new Date().toISOString();
  const occ = {
    id: input.id || randomId('occ'),
    programId: prog.id,
    authority: prog.authority,
    title: String(input.title || 'Airborne Cyber Occurrence').trim(),
    safetyEffect: String(input.safetyEffect || 'MAJOR').toUpperCase(),
    affectedLru: String(input.affectedLru || 'SATCOM Gateway').trim(),
    avionicsIntegrityCompromised: Boolean(input.avionicsIntegrityCompromised),
    eccairsRefNumber: input.eccairsRefNumber ? String(input.eccairsRefNumber).trim() : null,
    detectedAt,
    eccairsReportedAt: input.eccairsReportedAt || null,
    status: 'OPEN',
    containmentSummary: String(input.containmentSummary || '').trim(),
    closureCertToken: null,
    closedBy: null,
    closedAt: null,
    createdBy: actor ? actor.id : 'system',
    createdAt: new Date().toISOString(),
  };
  occ.sla = evaluateEccairsSla(occ);

  state.occurrences.unshift(occ);
  appendAudit(state, {
    action: 'OCCURRENCE_CREATED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    authorityScope: prog.authority,
    resourceType: 'occurrence',
    resourceId: occ.id,
    summary: `Opened IS.D.OR.230 occurrence ${occ.title} (${occ.safetyEffect}, 72h deadline ${occ.sla.deadlineAt})`,
  });
  return occ;
}

function closeOccurrence(state, occId, input, actor) {
  assertNoCrewPassengerPii(input);
  const occ = (state.occurrences || []).find((o) => o.id === occId);
  if (!occ) {
    const err = new Error(`Occurrence "${occId}" not found`);
    err.status = 404;
    err.code = 'OCCURRENCE_NOT_FOUND';
    throw err;
  }
  assertNotFrozen(state, occ.authority);
  if (!input.eccairsRefNumber && !occ.eccairsRefNumber) {
    const err = new Error('ECCAIRS2 / FAA SDR filing reference number is required to close cyber occurrence');
    err.status = 400;
    err.code = 'ECCAIRS_REF_REQUIRED';
    throw err;
  }
  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning || 'ECCAIRS2_OCCURRENCE_CLOSED', [
    'ECCAIRS2_OCCURRENCE_CLOSED',
  ]);
  occ.eccairsRefNumber = String(input.eccairsRefNumber || occ.eccairsRefNumber).trim();
  occ.eccairsReportedAt = input.eccairsReportedAt || occ.eccairsReportedAt || new Date().toISOString();
  occ.containmentSummary = String(input.containmentSummary || occ.containmentSummary || 'Containment & AD assessment complete').trim();
  occ.status = 'CLOSED';
  occ.closedBy = actor.id;
  occ.closedAt = new Date().toISOString();
  occ.sla = evaluateEccairsSla(occ);

  const cert = signCertificate(state, 'AVOC1', {
    occurrenceId: occ.id,
    programId: occ.programId,
    eccairsRefNumber: occ.eccairsRefNumber,
    safetyEffect: occ.safetyEffect,
    esig,
  });
  occ.closureCertToken = cert.token;

  appendAudit(state, {
    action: 'OCCURRENCE_CLOSED',
    actorId: actor.id,
    actorRole: actor.role,
    authorityScope: occ.authority,
    resourceType: 'occurrence',
    resourceId: occ.id,
    summary: `Closed ECCAIRS2 occurrence ${occ.id} (${occ.eccairsRefNumber}) with AVOC1 cert`,
  });
  return { occurrence: occ, certificate: cert };
}

function createPentest(state, input, actor) {
  assertNoCrewPassengerPii(input);
  const prog = getProgramOrThrow(state, input.programId);
  assertNotFrozen(state, prog.authority);

  const pt = {
    id: input.id || randomId('pt'),
    programId: prog.id,
    authority: prog.authority,
    testScope: String(input.testScope || 'DO-356A Avionics HIL Bench & ARINC 429/AFDX Penetration Test').trim(),
    labName: String(input.labName || 'Accredited Aviation Security Test Lab').trim(),
    criticalFindingsOpen: Math.max(0, Math.floor(Number(input.criticalFindingsOpen || 0))),
    highFindingsOpen: Math.max(0, Math.floor(Number(input.highFindingsOpen || 0))),
    status: 'SUBMITTED',
    verificationCertToken: null,
    certifiedBy: null,
    certifiedAt: null,
    createdBy: actor ? actor.id : 'system',
    createdAt: new Date().toISOString(),
  };

  state.pentests.unshift(pt);
  appendAudit(state, {
    action: 'PENTEST_SUBMITTED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    authorityScope: prog.authority,
    resourceType: 'pentest',
    resourceId: pt.id,
    summary: `Submitted avionics bench test ${pt.testScope} (critical=${pt.criticalFindingsOpen})`,
  });
  return pt;
}

function certifyPentest(state, ptId, input, actor) {
  assertNoCrewPassengerPii(input);
  const pt = (state.pentests || []).find((p) => p.id === ptId);
  if (!pt) {
    const err = new Error(`Avionics bench test "${ptId}" not found`);
    err.status = 404;
    err.code = 'PENTEST_NOT_FOUND';
    throw err;
  }
  assertNotFrozen(state, pt.authority);
  if (actor && pt.createdBy === actor.id) {
    const err = new Error('Separation of Duties violation: bench test submitter cannot self-certify verification');
    err.status = 409;
    err.code = 'SOD_VIOLATION';
    throw err;
  }
  if (pt.criticalFindingsOpen > 0) {
    const err = new Error(`Cannot certify avionics bench test with ${pt.criticalFindingsOpen} open critical findings`);
    err.status = 409;
    err.code = 'OPEN_CRITICAL_FINDINGS';
    throw err;
  }
  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning || 'AVIONICS_BENCH_VERIFIED', [
    'AVIONICS_BENCH_VERIFIED',
  ]);
  const cert = signCertificate(state, 'AVPT1', {
    pentestId: pt.id,
    programId: pt.programId,
    testScope: pt.testScope,
    labName: pt.labName,
    esig,
  });
  pt.status = 'CERTIFIED';
  pt.verificationCertToken = cert.token;
  pt.certifiedBy = actor.id;
  pt.certifiedAt = new Date().toISOString();

  appendAudit(state, {
    action: 'PENTEST_CERTIFIED',
    actorId: actor.id,
    actorRole: actor.role,
    authorityScope: pt.authority,
    resourceType: 'pentest',
    resourceId: pt.id,
    summary: `Certified avionics bench test ${pt.id} with AVPT1 cert`,
  });
  return { pentest: pt, certificate: cert };
}

function createWaiver(state, input, actor) {
  assertNoCrewPassengerPii(input);
  const prog = getProgramOrThrow(state, input.programId);
  assertNotFrozen(state, prog.authority);

  const code = String(input.requirementCode || '').trim().toUpperCase();
  if (!code) {
    const err = new Error('requirementCode is required');
    err.status = 400;
    err.code = 'INVALID_WAIVER';
    throw err;
  }
  if (NON_WAIVABLE_CODES.has(code)) {
    const err = new Error(`Statutory requirement "${code}" is non-waivable under EASA Part-IS & DO-326A`);
    err.status = 403;
    err.code = 'NON_WAIVABLE_STATUTORY_CONTROL';
    throw err;
  }

  const waiver = {
    id: input.id || randomId('wav'),
    programId: prog.id,
    authority: prog.authority,
    requirementCode: code,
    justification: String(input.justification || 'Compensating operational airworthiness mitigation').trim(),
    compensatingControl: String(input.compensatingControl || 'Ground-only isolated maintenance loader with dual-key physical interlock').trim(),
    expiresAt: input.expiresAt || new Date(Date.now() + 90 * 24 * 3600 * 1000).toISOString(),
    status: 'PENDING_APPROVAL',
    waiverCertToken: null,
    approvedBy: null,
    approvedAt: null,
    createdBy: actor ? actor.id : 'system',
    createdAt: new Date().toISOString(),
  };

  state.waivers.unshift(waiver);
  appendAudit(state, {
    action: 'WAIVER_REQUESTED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    authorityScope: prog.authority,
    resourceType: 'waiver',
    resourceId: waiver.id,
    summary: `Requested airworthiness security waiver for ${code}`,
  });
  return waiver;
}

function approveWaiver(state, waiverId, input, actor) {
  assertNoCrewPassengerPii(input);
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error(`Waiver "${waiverId}" not found`);
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  assertNotFrozen(state, waiver.authority);
  if (NON_WAIVABLE_CODES.has(waiver.requirementCode)) {
    const err = new Error(`Statutory requirement "${waiver.requirementCode}" cannot be waived`);
    err.status = 403;
    err.code = 'NON_WAIVABLE_STATUTORY_CONTROL';
    throw err;
  }
  if (actor && waiver.createdBy === actor.id) {
    const err = new Error('Separation of Duties violation: waiver requester cannot self-approve');
    err.status = 409;
    err.code = 'SOD_VIOLATION';
    throw err;
  }
  const esig = verifyActorEsigReauth(actor, input.esigPin, input.signatureMeaning || 'AIRWORTHINESS_WAIVER_APPROVED', [
    'AIRWORTHINESS_WAIVER_APPROVED',
  ]);
  const cert = signCertificate(state, 'AVWA1', {
    waiverId: waiver.id,
    programId: waiver.programId,
    requirementCode: waiver.requirementCode,
    expiresAt: waiver.expiresAt,
    esig,
  });
  waiver.status = 'APPROVED';
  waiver.waiverCertToken = cert.token;
  waiver.approvedBy = actor.id;
  waiver.approvedAt = new Date().toISOString();

  appendAudit(state, {
    action: 'WAIVER_APPROVED',
    actorId: actor.id,
    actorRole: actor.role,
    authorityScope: waiver.authority,
    resourceType: 'waiver',
    resourceId: waiver.id,
    summary: `Approved waiver ${waiver.id} for ${waiver.requirementCode} with AVWA1 cert`,
  });
  return { waiver, certificate: cert };
}

function setGovernanceFreeze(state, input, actor) {
  assertNoCrewPassengerPii(input);
  if (!state.governance) state.governance = { globalFreeze: false, globalFreezeReason: null, authorityFreezes: {} };
  const scope = String(input.scope || 'GLOBAL').toUpperCase();
  const frozen = Boolean(input.frozen);
  const reason = frozen ? String(input.reason || 'EASA / FAA Emergency Airworthiness Security Freeze').trim() : null;

  if (scope === 'GLOBAL') {
    state.governance.globalFreeze = frozen;
    state.governance.globalFreezeReason = reason;
    state.governance.updatedAt = new Date().toISOString();
    state.governance.updatedBy = actor ? actor.id : 'system';
  } else {
    if (!state.governance.authorityFreezes) state.governance.authorityFreezes = {};
    if (frozen) {
      state.governance.authorityFreezes[scope] = {
        frozen: true,
        reason,
        updatedAt: new Date().toISOString(),
        updatedBy: actor ? actor.id : 'system',
      };
    } else {
      delete state.governance.authorityFreezes[scope];
    }
  }

  appendAudit(state, {
    action: frozen ? 'AIRWORTHINESS_FREEZE_ENABLED' : 'AIRWORTHINESS_FREEZE_LIFTED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    authorityScope: scope === 'GLOBAL' ? 'ALL' : scope,
    resourceType: 'governance',
    resourceId: scope,
    summary: `${frozen ? 'Enabled' : 'Lifted'} ${scope} airworthiness freeze${reason ? `: ${reason}` : ''}`,
  });

  return state.governance;
}

function evaluateProgramGate(state, programId) {
  const prog = getProgramOrThrow(state, programId);
  const gov = state.governance || {};
  if (gov.globalFreeze || (gov.authorityFreezes && gov.authorityFreezes[prog.authority])) {
    return {
      programId: prog.id,
      programName: prog.name,
      authority: prog.authority,
      orgApprovalNumber: prog.orgApprovalNumber,
      activeFlsPartNumber: prog.activeFlsPartNumber,
      decision: 'FROZEN',
      readinessScore: 0,
      blockers: [
        gov.globalFreeze
          ? `GLOBAL_FREEZE: ${gov.globalFreezeReason || 'Active'}`
          : `AUTHORITY_FREEZE(${prog.authority}): ${gov.authorityFreezes[prog.authority].reason}`,
      ],
      evaluatedAt: new Date().toISOString(),
    };
  }

  const blockers = [];
  if (!prog.ismsCertified || !prog.ismsCertToken) {
    blockers.push('MISSING_ISMM_CERT: Program lacks active Ed25519 AVIS1 EASA Part-IS ISMS certificate');
  }

  const controls = (state.controls || []).filter((c) => c.programId === prog.id);
  const passedControls = controls.filter((c) => c.status === 'PASS').length;
  const incompleteMandatory = controls.filter((c) => c.mandatory && c.status !== 'PASS');
  if (incompleteMandatory.length > 0) {
    blockers.push(`INCOMPLETE_PART_IS_CONTROLS: ${incompleteMandatory.map((c) => c.code).join(', ')}`);
  }

  const sras = (state.sraThreats || []).filter((s) => s.programId === prog.id);
  const blockingSras = sras.filter((s) => s.blocksAirworthiness || (s.salLevel === 'SAL_3' && s.status !== 'APPROVED'));
  for (const s of blockingSras) {
    blockers.push(`OPEN_UNACCEPTABLE_CATASTROPHIC_SRA: ${s.id} (${s.assetName}, ${s.salLevel}/${s.requiredDal})`);
  }

  const flsLoads = (state.flsPackages || []).filter((f) => f.programId === prog.id);
  const releasedFls = flsLoads.filter((f) => f.status === 'RELEASED');
  const failedWow = flsLoads.filter((f) => f.status !== 'RELEASED' && !f.weightOnWheelsInterlockVerified);
  if (releasedFls.length === 0) {
    blockers.push('NO_RELEASED_FLS_LOAD: Program requires at least one AVFL1-certified ARINC 665 FLS release');
  }
  if (failedWow.length > 0) {
    blockers.push(`FLS_WOW_INTERLOCK_UNVERIFIED: ${failedWow.map((f) => f.flsPartNumber).join(', ')}`);
  }

  const openOccurrences = (state.occurrences || []).filter((o) => o.programId === prog.id && o.status !== 'CLOSED');
  for (const occ of openOccurrences) {
    const sla = evaluateEccairsSla(occ);
    if (sla.slaBreached) {
      blockers.push(`OVERDUE_72H_ECCAIRS2_OCCURRENCE: ${occ.id} (${occ.title})`);
    } else if (sla.requiresEmergencyAd) {
      blockers.push(`OPEN_HIGH_SEVERITY_OCCURRENCE: ${occ.id} (${occ.safetyEffect})`);
    }
  }

  const controlRatio = controls.length > 0 ? passedControls / controls.length : 0;
  const readinessScore = Math.max(
    0,
    Math.min(100, Math.round(controlRatio * 60 + (prog.ismsCertified ? 20 : 0) + (blockingSras.length === 0 ? 10 : 0) + (releasedFls.length > 0 ? 10 : 0) - blockers.length * 8))
  );

  return {
    programId: prog.id,
    programName: prog.name,
    authority: prog.authority,
    orgApprovalNumber: prog.orgApprovalNumber,
    activeFlsPartNumber: prog.activeFlsPartNumber,
    decision: blockers.length === 0 ? 'PASS' : 'BLOCKED',
    readinessScore: blockers.length === 0 ? Math.max(92, readinessScore) : readinessScore,
    controlsPassed: passedControls,
    controlsTotal: controls.length,
    openBlockingSras: blockingSras.length,
    releasedFlsCount: releasedFls.length,
    openOccurrencesCount: openOccurrences.length,
    blockers,
    evaluatedAt: new Date().toISOString(),
  };
}

function runPostureRadar(state, actor, options = {}) {
  const nowMs = options.nowMs || Date.now();
  const cooldownMs = 24 * 3600 * 1000;
  if (!options.bypassCooldown && state.lastRadarRunAt) {
    const elapsed = nowMs - new Date(state.lastRadarRunAt).getTime();
    if (elapsed < cooldownMs) {
      const err = new Error(
        `Posture radar 24-hour cooldown active (${Math.ceil((cooldownMs - elapsed) / 60000)} minutes remaining)`
      );
      err.status = 429;
      err.code = 'RADAR_COOLDOWN_ACTIVE';
      throw err;
    }
  }

  const visiblePrograms = (state.programs || []).filter((p) => !actor || canAccessAuthority(actor, p.authority));
  const gates = visiblePrograms.map((p) => evaluateProgramGate(state, p.id));
  const openOccs = (state.occurrences || []).filter((o) => o.status !== 'CLOSED');
  const exposure = computeFleetAogExposure(visiblePrograms, openOccs);

  const summary = {
    runId: randomId('rad'),
    ranAt: new Date(nowMs).toISOString(),
    ranBy: actor ? actor.id : 'system',
    programsEvaluated: gates.length,
    passingPrograms: gates.filter((g) => g.decision === 'PASS').length,
    blockedPrograms: gates.filter((g) => g.decision === 'BLOCKED').length,
    frozenPrograms: gates.filter((g) => g.decision === 'FROZEN').length,
    fleetAogExposure: exposure,
    gates,
  };

  const cert = signCertificate(state, 'AVPR1', {
    runId: summary.runId,
    ranAt: summary.ranAt,
    programsEvaluated: summary.programsEvaluated,
    passingPrograms: summary.passingPrograms,
    blockedPrograms: summary.blockedPrograms,
    combinedExposureUsd: exposure.combinedExposureUsd,
  });

  summary.certificateToken = cert.token;
  state.lastRadarRunAt = summary.ranAt;
  if (!Array.isArray(state.radarHistory)) state.radarHistory = [];
  state.radarHistory.unshift(summary);
  state.radarHistory = state.radarHistory.slice(0, 25);

  appendAudit(state, {
    action: 'POSTURE_RADAR_EXECUTED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    authorityScope: actor ? actor.authorityScope || 'ALL' : 'ALL',
    resourceType: 'radar',
    resourceId: summary.runId,
    summary: `Executed fleet posture radar (${summary.passingPrograms}/${summary.programsEvaluated} PASS, exposure ${exposure.combinedExposureUsd})`,
  });

  return summary;
}

function createPortalInvite(state, input, actor) {
  assertNoCrewPassengerPii(input);
  const prog = getProgramOrThrow(state, input.programId);
  const pin = String(input.pin || `DER-${Math.floor(100000 + Math.random() * 900000)}`).trim();
  const invite = {
    id: input.id || randomId('inv'),
    programId: prog.id,
    authority: prog.authority,
    recipientName: String(input.recipientName || 'EASA DOA / FAA DER Reviewer').trim(),
    recipientRole: String(input.recipientRole || 'EASA_FAA_DER').toUpperCase(),
    pinHash: hashSecretPin(pin),
    status: 'ACTIVE',
    expiresAt: input.expiresAt || new Date(Date.now() + 14 * 24 * 3600 * 1000).toISOString(),
    createdBy: actor ? actor.id : 'system',
    createdAt: new Date().toISOString(),
  };

  if (!Array.isArray(state.portalInvites)) state.portalInvites = [];
  state.portalInvites.unshift(invite);

  appendAudit(state, {
    action: 'PORTAL_INVITE_CREATED',
    actorId: actor ? actor.id : 'system',
    actorRole: actor ? actor.role : 'SYSTEM',
    authorityScope: prog.authority,
    resourceType: 'portal_invite',
    resourceId: invite.id,
    summary: `Created zero-leakage DER/Supplier portal invite for ${invite.recipientName} (${prog.name})`,
  });

  return {
    invite: {
      id: invite.id,
      programId: invite.programId,
      authority: invite.authority,
      recipientName: invite.recipientName,
      recipientRole: invite.recipientRole,
      status: invite.status,
      expiresAt: invite.expiresAt,
      createdAt: invite.createdAt,
    },
    oneTimePin: pin,
  };
}

module.exports = {
  NON_WAIVABLE_CODES,
  assertNoCrewPassengerPii,
  assertNotFrozen,
  getProgramOrThrow,
  createProgram,
  updateControl,
  certifyProgramIsms,
  createSraThreat,
  approveSraThreat,
  createFlsPackage,
  approveFlsPackage,
  createSupplierAttestation,
  approveSupplierAttestation,
  createOccurrence,
  closeOccurrence,
  createPentest,
  certifyPentest,
  createWaiver,
  approveWaiver,
  setGovernanceFreeze,
  evaluateProgramGate,
  runPostureRadar,
  createPortalInvite,
};
