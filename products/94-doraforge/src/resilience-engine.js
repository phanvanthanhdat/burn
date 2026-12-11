'use strict';

const {
  generateId,
  issueCertificate,
  hashPin,
  verifyPin,
  issuePortalToken,
  appendAudit,
  canAccessMemberState,
  ensureSigningKeys,
} = require('./security');
const {
  DORA_ENTITY_TYPES,
  ICT_SERVICE_TYPES,
  NON_WAIVABLE_CODES,
  isValidEuMemberState,
  validateLei,
  toBigIntStrict,
  lintIctContractClauses,
  computeConcentrationAndSubcontracting,
  classifyMajorIctIncident,
  buildIncidentProvisionJournalEntries,
  evaluateTlptExercise,
} = require('./dora-engine');

function assertEntityAccess(entity, actor) {
  if (!canAccessMemberState(actor, entity.memberState)) {
    const err = new Error(`Member-State RBAC denied access to ${entity.memberState} entity`);
    err.status = 403;
    err.code = 'MEMBER_STATE_SCOPE_DENIED';
    throw err;
  }
}

function assertNotFrozen(state, memberState) {
  const gov = state.governance || {};
  if (gov.globalFreeze) {
    const err = new Error(`Supervisory freeze active: ${gov.freezeReason || 'NCA Examination Freeze'}`);
    err.status = 423;
    err.code = 'SUPERVISORY_FREEZE_ACTIVE';
    throw err;
  }
  const ms = String(memberState || '').toUpperCase();
  if (ms && Array.isArray(gov.frozenMemberStates) && gov.frozenMemberStates.includes(ms)) {
    const err = new Error(`Member-State supervisory freeze active for ${ms}`);
    err.status = 423;
    err.code = 'SUPERVISORY_FREEZE_ACTIVE';
    throw err;
  }
}

function registerEntity(state, input, actor) {
  const name = String(input.name || '').trim();
  const memberState = String(input.memberState || '').trim().toUpperCase();
  const entityType = String(input.entityType || '').trim().toUpperCase();
  if (!name) {
    const err = new Error('Entity name is required');
    err.status = 400;
    err.code = 'INVALID_ENTITY';
    throw err;
  }
  if (!isValidEuMemberState(memberState)) {
    const err = new Error(`Invalid EU-27 memberState: ${memberState}`);
    err.status = 422;
    err.code = 'INVALID_MEMBER_STATE';
    throw err;
  }
  if (!canAccessMemberState(actor, memberState)) {
    const err = new Error(`Role ${actor.role} cannot register entities in ${memberState}`);
    err.status = 403;
    err.code = 'MEMBER_STATE_SCOPE_DENIED';
    throw err;
  }
  assertNotFrozen(state, memberState);
  const typeDef = DORA_ENTITY_TYPES.find((t) => t.code === entityType);
  if (!typeDef) {
    const err = new Error(`Unknown DORA entityType: ${entityType}`);
    err.status = 422;
    err.code = 'INVALID_ENTITY_TYPE';
    throw err;
  }
  const leiCheck = validateLei(input.lei);
  if (!leiCheck.valid) {
    const err = new Error(leiCheck.error);
    err.status = 422;
    err.code = 'INVALID_LEI_STATUTORY';
    throw err;
  }
  if ((state.entities || []).some((e) => e.lei === leiCheck.normalized)) {
    const err = new Error(`Financial entity with LEI ${leiCheck.normalized} already exists`);
    err.status = 409;
    err.code = 'DUPLICATE_ENTITY_LEI';
    throw err;
  }
  const entity = {
    id: generateId('ent'),
    name,
    lei: leiCheck.normalized,
    memberState,
    entityType,
    esa: typeDef.esa,
    ncaName: String(input.ncaName || `${memberState} National Competent Authority`).trim(),
    tlptMandatory: input.tlptMandatory !== undefined ? Boolean(input.tlptMandatory) : typeDef.defaultTlptMandatory,
    totalAssetsEurCents: toBigIntStrict(input.totalAssetsEurCents || '0', 'totalAssetsEurCents').toString(),
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
  };
  state.entities.push(entity);
  appendAudit(state, 'ENTITY_REGISTERED', actor, {
    entityId: entity.id,
    lei: entity.lei,
    memberState: entity.memberState,
  });
  return entity;
}

function registerFunction(state, input, actor) {
  const entity = (state.entities || []).find((e) => e.id === input.entityId);
  if (!entity) {
    const err = new Error(`Financial entity ${input.entityId} not found`);
    err.status = 404;
    err.code = 'ENTITY_NOT_FOUND';
    throw err;
  }
  assertEntityAccess(entity, actor);
  assertNotFrozen(state, entity.memberState);
  const name = String(input.name || '').trim();
  const criticality = String(input.criticality || 'CIF').trim().toUpperCase();
  if (!name || !['CIF', 'NON_CIF'].includes(criticality)) {
    const err = new Error('Function name and criticality (CIF or NON_CIF) are required');
    err.status = 422;
    err.code = 'INVALID_FUNCTION';
    throw err;
  }
  const rtoMinutes = Number(input.rtoMinutes || 120);
  const rpoMinutes = Number(input.rpoMinutes || 15);
  if (!Number.isFinite(rtoMinutes) || rtoMinutes <= 0 || !Number.isFinite(rpoMinutes) || rpoMinutes < 0) {
    const err = new Error('rtoMinutes (>0) and rpoMinutes (>=0) must be valid numbers');
    err.status = 422;
    err.code = 'INVALID_RTO_RPO';
    throw err;
  }
  const fn = {
    id: generateId('fn'),
    entityId: entity.id,
    memberState: entity.memberState,
    name,
    criticality,
    licensedActivity: String(input.licensedActivity || 'Core Financial Service').trim(),
    rtoMinutes,
    rpoMinutes,
    discontinuedImpact: String(input.discontinuedImpact || (criticality === 'CIF' ? 'HIGH' : 'LOW')).toUpperCase(),
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
  };
  state.functions.push(fn);
  appendAudit(state, 'FUNCTION_REGISTERED', actor, {
    functionId: fn.id,
    entityId: entity.id,
    criticality: fn.criticality,
  });
  return fn;
}

function registerProvider(state, input, actor) {
  const name = String(input.name || '').trim();
  const hqCountry = String(input.hqCountry || '').trim().toUpperCase();
  if (!name || !/^[A-Z]{2}$/.test(hqCountry)) {
    const err = new Error('Provider name and 2-letter ISO hqCountry are required');
    err.status = 422;
    err.code = 'INVALID_PROVIDER';
    throw err;
  }
  const leiCheck = validateLei(input.lei);
  if (!leiCheck.valid) {
    const err = new Error(leiCheck.error);
    err.status = 422;
    err.code = 'INVALID_LEI_STATUTORY';
    throw err;
  }
  if ((state.providers || []).some((p) => p.lei === leiCheck.normalized)) {
    const err = new Error(`ICT provider with LEI ${leiCheck.normalized} already exists`);
    err.status = 409;
    err.code = 'DUPLICATE_PROVIDER_LEI';
    throw err;
  }
  const substitutability = String(input.substitutability || 'MEDIUM').trim().toUpperCase();
  if (!['EASILY_SUBSTITUTABLE', 'MEDIUM', 'HIGH_COMPLEXITY', 'NOT_SUBSTITUTABLE'].includes(substitutability)) {
    const err = new Error(`Invalid substitutability: ${substitutability}`);
    err.status = 422;
    err.code = 'INVALID_SUBSTITUTABILITY';
    throw err;
  }
  const provider = {
    id: generateId('prv'),
    name,
    lei: leiCheck.normalized,
    hqCountry,
    ultimateParentLei: input.ultimateParentLei ? String(input.ultimateParentLei).trim().toUpperCase() : null,
    isCtppDesignated: Boolean(input.isCtppDesignated),
    substitutability,
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
  };
  state.providers.push(provider);
  appendAudit(state, 'ICT_PROVIDER_REGISTERED', actor, {
    providerId: provider.id,
    lei: provider.lei,
    isCtppDesignated: provider.isCtppDesignated,
  });
  return provider;
}

function registerContract(state, input, actor) {
  const entity = (state.entities || []).find((e) => e.id === input.entityId);
  if (!entity) {
    const err = new Error(`Entity ${input.entityId} not found`);
    err.status = 404;
    err.code = 'ENTITY_NOT_FOUND';
    throw err;
  }
  assertEntityAccess(entity, actor);
  assertNotFrozen(state, entity.memberState);
  const provider = (state.providers || []).find((p) => p.id === input.providerId);
  if (!provider) {
    const err = new Error(`ICT Provider ${input.providerId} not found`);
    err.status = 404;
    err.code = 'PROVIDER_NOT_FOUND';
    throw err;
  }
  const contractRef = String(input.contractRef || '').trim();
  if (!contractRef) {
    const err = new Error('contractRef is required');
    err.status = 422;
    err.code = 'INVALID_CONTRACT_REF';
    throw err;
  }
  if ((state.contracts || []).some((c) => c.contractRef === contractRef)) {
    const err = new Error(`Contract reference ${contractRef} already exists`);
    err.status = 409;
    err.code = 'DUPLICATE_CONTRACT_REF';
    throw err;
  }
  const ictServiceType = String(input.ictServiceType || 'S04').trim().toUpperCase();
  if (!ICT_SERVICE_TYPES.some((s) => s.code === ictServiceType)) {
    const err = new Error(`Unsupported ESA ICT service type: ${ictServiceType}`);
    err.status = 422;
    err.code = 'INVALID_ICT_SERVICE_TYPE';
    throw err;
  }
  const functionIds = Array.isArray(input.functionIds) ? input.functionIds : [];
  const linkedFunctions = (state.functions || []).filter(
    (f) => f.entityId === entity.id && functionIds.includes(f.id)
  );
  const supportsCif =
    input.supportsCif !== undefined
      ? Boolean(input.supportsCif)
      : linkedFunctions.some((f) => f.criticality === 'CIF');

  const annualSpendCents = toBigIntStrict(input.annualSpendCents || '0', 'annualSpendCents');
  if (annualSpendCents < 0n) {
    const err = new Error('annualSpendCents cannot be negative');
    err.status = 422;
    err.code = 'INVALID_ANNUAL_SPEND';
    throw err;
  }

  const lintResult = lintIctContractClauses({
    supportsCif,
    clauses: input.clauses || {},
    subcontractors: input.subcontractors || [],
    dataStorageCountries: input.dataStorageCountries || [],
    thirdCountryTransferSafeguard: Boolean(input.thirdCountryTransferSafeguard),
    exitPlanTestedAt: input.exitPlanTestedAt || null,
  });

  const contract = {
    id: generateId('ctr'),
    contractRef,
    entityId: entity.id,
    memberState: entity.memberState,
    providerId: provider.id,
    functionIds: linkedFunctions.map((f) => f.id),
    ictServiceType,
    supportsCif,
    annualSpendCents: annualSpendCents.toString(),
    currency: String(input.currency || 'EUR').toUpperCase(),
    startDate: input.startDate || new Date().toISOString().slice(0, 10),
    endDate: input.endDate || '2029-12-31',
    dataStorageCountries: Array.isArray(input.dataStorageCountries)
      ? input.dataStorageCountries.map((c) => String(c).toUpperCase())
      : [entity.memberState],
    thirdCountryTransferSafeguard: Boolean(input.thirdCountryTransferSafeguard),
    exitPlanTestedAt: input.exitPlanTestedAt || null,
    clauses: input.clauses || {},
    subcontractors: Array.isArray(input.subcontractors) ? input.subcontractors : [],
    vaultDocId: input.vaultDocId || null,
    lintResult,
    status: 'DRAFT',
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
    verifiedAt: null,
    verifiedBy: null,
  };
  state.contracts.push(contract);
  appendAudit(state, 'ICT_CONTRACT_REGISTERED', actor, {
    contractId: contract.id,
    contractRef: contract.contractRef,
    supportsCif: contract.supportsCif,
    art30Compliant: lintResult.compliant,
  });
  return contract;
}

function updateContract(state, contractId, patch, actor) {
  const contract = (state.contracts || []).find((c) => c.id === contractId);
  if (!contract) {
    const err = new Error(`Contract ${contractId} not found`);
    err.status = 404;
    err.code = 'CONTRACT_NOT_FOUND';
    throw err;
  }
  const entity = (state.entities || []).find((e) => e.id === contract.entityId);
  if (entity) {
    assertEntityAccess(entity, actor);
    assertNotFrozen(state, entity.memberState);
  }
  if (patch.clauses && typeof patch.clauses === 'object') {
    contract.clauses = { ...contract.clauses, ...patch.clauses };
  }
  if (Array.isArray(patch.subcontractors)) {
    contract.subcontractors = patch.subcontractors;
  }
  if (Array.isArray(patch.dataStorageCountries)) {
    contract.dataStorageCountries = patch.dataStorageCountries.map((c) => String(c).toUpperCase());
  }
  if (patch.exitPlanTestedAt !== undefined) {
    contract.exitPlanTestedAt = patch.exitPlanTestedAt;
  }
  if (patch.thirdCountryTransferSafeguard !== undefined) {
    contract.thirdCountryTransferSafeguard = Boolean(patch.thirdCountryTransferSafeguard);
  }
  if (patch.annualSpendCents !== undefined) {
    contract.annualSpendCents = toBigIntStrict(patch.annualSpendCents, 'annualSpendCents').toString();
  }
  if (patch.vaultDocId !== undefined) {
    contract.vaultDocId = patch.vaultDocId;
  }
  contract.lintResult = lintIctContractClauses({
    supportsCif: contract.supportsCif,
    clauses: contract.clauses,
    subcontractors: contract.subcontractors,
    dataStorageCountries: contract.dataStorageCountries,
    thirdCountryTransferSafeguard: contract.thirdCountryTransferSafeguard,
    exitPlanTestedAt: contract.exitPlanTestedAt,
  });
  if (contract.status === 'VERIFIED' && !contract.lintResult.compliant) {
    contract.status = 'DRAFT';
    contract.verifiedAt = null;
    contract.verifiedBy = null;
  }
  contract.updatedAt = new Date().toISOString();
  appendAudit(state, 'ICT_CONTRACT_UPDATED', actor, {
    contractId: contract.id,
    art30Compliant: contract.lintResult.compliant,
  });
  return contract;
}

function verifyContract(state, contractId, actor) {
  const contract = (state.contracts || []).find((c) => c.id === contractId);
  if (!contract) {
    const err = new Error(`Contract ${contractId} not found`);
    err.status = 404;
    err.code = 'CONTRACT_NOT_FOUND';
    throw err;
  }
  const entity = (state.entities || []).find((e) => e.id === contract.entityId);
  if (entity) {
    assertEntityAccess(entity, actor);
    assertNotFrozen(state, entity.memberState);
  }
  if (contract.createdBy === actor.id) {
    const err = new Error('Dual-Control SoD violation: contract creator cannot self-verify Art. 30 compliance');
    err.status = 409;
    err.code = 'SELF_VERIFICATION_FORBIDDEN';
    throw err;
  }
  contract.lintResult = lintIctContractClauses({
    supportsCif: contract.supportsCif,
    clauses: contract.clauses,
    subcontractors: contract.subcontractors,
    dataStorageCountries: contract.dataStorageCountries,
    thirdCountryTransferSafeguard: contract.thirdCountryTransferSafeguard,
    exitPlanTestedAt: contract.exitPlanTestedAt,
  });
  if (!contract.lintResult.compliant) {
    const first = contract.lintResult.violations[0];
    const err = new Error(first.message);
    err.status = 422;
    err.code = first.code;
    err.details = contract.lintResult.violations;
    throw err;
  }
  contract.status = 'VERIFIED';
  contract.verifiedAt = new Date().toISOString();
  contract.verifiedBy = actor.id;
  appendAudit(state, 'ICT_CONTRACT_VERIFIED', actor, {
    contractId: contract.id,
    contractRef: contract.contractRef,
  });
  return contract;
}

function compileEsaRoiPackage(state, entityId) {
  const scopedEntities = entityId
    ? (state.entities || []).filter((e) => e.id === entityId)
    : state.entities || [];
  const entityIds = new Set(scopedEntities.map((e) => e.id));
  const entityById = new Map(scopedEntities.map((e) => [e.id, e]));
  const providerById = new Map((state.providers || []).map((p) => [p.id, p]));

  const scopedContracts = (state.contracts || []).filter((c) => entityIds.has(c.entityId));
  const scopedFunctions = (state.functions || []).filter((f) => entityIds.has(f.entityId));
  const usedProviderIds = new Set(scopedContracts.map((c) => c.providerId));
  const scopedProviders = (state.providers || []).filter((p) => usedProviderIds.has(p.id));

  const supplyChain = [];
  const integrityErrors = [];

  for (const e of scopedEntities) {
    if (!validateLei(e.lei).valid) {
      integrityErrors.push({ code: 'INVALID_LEI_STATUTORY', targetId: e.id, message: `Invalid LEI on entity ${e.name}` });
    }
  }
  for (const p of scopedProviders) {
    if (!validateLei(p.lei).valid) {
      integrityErrors.push({ code: 'INVALID_LEI_STATUTORY', targetId: p.id, message: `Invalid LEI on provider ${p.name}` });
    }
  }
  for (const c of scopedContracts) {
    if (c.supportsCif && (!c.lintResult || !c.lintResult.art30_3Passed)) {
      integrityErrors.push({
        code: 'ART30_3_CIF_CLAUSE_MISSING',
        targetId: c.id,
        message: `CIF contract ${c.contractRef} fails DORA Art. 30(3) mandatory clause check`,
      });
    }
    if (c.supportsCif && c.status !== 'VERIFIED') {
      integrityErrors.push({
        code: 'UNVERIFIED_CIF_CONTRACT',
        targetId: c.id,
        message: `CIF contract ${c.contractRef} must be independently verified before ESA RoI sealing`,
      });
    }
    for (const sub of c.subcontractors || []) {
      supplyChain.push({
        contractRef: c.contractRef,
        rank: Number(sub.rank || 2),
        lei: String(sub.lei || '').toUpperCase(),
        name: sub.name || '',
        country: String(sub.country || 'EU').toUpperCase(),
      });
    }
  }

  const concentration = computeConcentrationAndSubcontracting(scopedContracts, scopedProviders);

  return {
    B_01_02_entities: scopedEntities.map((e) => ({
      id: e.id,
      lei: e.lei,
      name: e.name,
      entityType: e.entityType,
      esa: e.esa,
      memberState: e.memberState,
    })),
    B_02_01_contracts: scopedContracts.map((c) => ({
      id: c.id,
      contractRef: c.contractRef,
      entityLei: (entityById.get(c.entityId) || {}).lei || '',
      providerLei: (providerById.get(c.providerId) || {}).lei || '',
      ictServiceType: c.ictServiceType,
      supportsCif: c.supportsCif,
      annualSpendCents: c.annualSpendCents,
      art30Compliant: Boolean(c.lintResult && c.lintResult.compliant),
      status: c.status,
    })),
    B_05_01_providers: scopedProviders.map((p) => ({
      id: p.id,
      lei: p.lei,
      name: p.name,
      hqCountry: p.hqCountry,
      isCtppDesignated: p.isCtppDesignated,
      substitutability: p.substitutability,
    })),
    B_05_02_supplyChain: supplyChain,
    B_06_01_functions: scopedFunctions.map((f) => ({
      id: f.id,
      entityLei: (entityById.get(f.entityId) || {}).lei || '',
      name: f.name,
      criticality: f.criticality,
      rtoMinutes: f.rtoMinutes,
      rpoMinutes: f.rpoMinutes,
    })),
    B_07_01_assessments: {
      hhiBps: concentration.hhiBps,
      concentrationBand: concentration.concentrationBand,
      totalCifSpendCents: concentration.totalCifSpendCents,
      alertCount: concentration.alerts.length,
    },
    integrityErrors,
  };
}

function draftRoiFiling(state, input, actor) {
  const reportingPeriod = String(input.reportingPeriod || '').trim();
  if (!/^\d{4}-(Q[1-4]|FY)$/.test(reportingPeriod)) {
    const err = new Error('reportingPeriod must match YYYY-Q1..Q4 or YYYY-FY');
    err.status = 422;
    err.code = 'INVALID_REPORTING_PERIOD';
    throw err;
  }
  const maintainingEntity = (state.entities || []).find((e) => e.id === input.maintainingEntityId);
  if (!maintainingEntity) {
    const err = new Error(`Maintaining entity ${input.maintainingEntityId} not found`);
    err.status = 404;
    err.code = 'ENTITY_NOT_FOUND';
    throw err;
  }
  assertEntityAccess(maintainingEntity, actor);
  assertNotFrozen(state, maintainingEntity.memberState);

  const locked = (state.roiFilings || []).some(
    (f) =>
      f.reportingPeriod === reportingPeriod &&
      f.maintainingEntityId === maintainingEntity.id &&
      f.status === 'SEALED'
  );
  if (locked) {
    const err = new Error(`ESA RoI reporting period ${reportingPeriod} is already sealed & locked for ${maintainingEntity.name}`);
    err.status = 423;
    err.code = 'REPORTING_PERIOD_LOCKED';
    throw err;
  }

  const roiPackage = compileEsaRoiPackage(state, input.scopeEntityId || maintainingEntity.id);
  const filing = {
    id: generateId('roi'),
    reportingPeriod,
    maintainingEntityId: maintainingEntity.id,
    maintainingEntityLei: maintainingEntity.lei,
    memberState: maintainingEntity.memberState,
    esa: maintainingEntity.esa,
    scopeEntityId: input.scopeEntityId || maintainingEntity.id,
    roiPackage,
    status: 'DRAFT',
    certificate: null,
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
    sealedAt: null,
    sealedBy: null,
  };
  state.roiFilings.push(filing);
  appendAudit(state, 'ESA_ROI_DRAFTED', actor, {
    filingId: filing.id,
    reportingPeriod,
    integrityErrors: roiPackage.integrityErrors.length,
  });
  return filing;
}

function sealRoiFiling(state, filingId, actor) {
  const filing = (state.roiFilings || []).find((f) => f.id === filingId);
  if (!filing) {
    const err = new Error(`ESA RoI filing ${filingId} not found`);
    err.status = 404;
    err.code = 'ROI_FILING_NOT_FOUND';
    throw err;
  }
  const entity = (state.entities || []).find((e) => e.id === filing.maintainingEntityId);
  if (entity) {
    assertEntityAccess(entity, actor);
    assertNotFrozen(state, entity.memberState);
  }
  if (filing.status === 'SEALED') {
    const err = new Error('ESA RoI filing is already sealed and immutable');
    err.status = 423;
    err.code = 'REPORTING_PERIOD_LOCKED';
    throw err;
  }
  if (filing.createdBy === actor.id) {
    const err = new Error('Dual-Control SoD violation: RoI drafter cannot self-seal ESA Register of Information');
    err.status = 409;
    err.code = 'SELF_SEALING_FORBIDDEN';
    throw err;
  }
  const freshPkg = compileEsaRoiPackage(state, filing.scopeEntityId);
  filing.roiPackage = freshPkg;
  if (freshPkg.integrityErrors.length > 0) {
    const err = new Error(`Cannot seal ESA RoI filing: ${freshPkg.integrityErrors[0].message}`);
    err.status = 422;
    err.code = 'ROI_INTEGRITY_BLOCKED';
    err.details = freshPkg.integrityErrors;
    throw err;
  }
  filing.status = 'SEALED';
  filing.sealedAt = new Date().toISOString();
  filing.sealedBy = actor.id;
  filing.certificate = issueCertificate(state, 'DRRI1', {
    filingId: filing.id,
    reportingPeriod: filing.reportingPeriod,
    maintainingEntityLei: filing.maintainingEntityLei,
    esa: filing.esa,
    entitiesCount: freshPkg.B_01_02_entities.length,
    contractsCount: freshPkg.B_02_01_contracts.length,
    providersCount: freshPkg.B_05_01_providers.length,
    hhiBps: freshPkg.B_07_01_assessments.hhiBps,
    sealedBy: actor.id,
  });
  appendAudit(state, 'ESA_ROI_SEALED', actor, {
    filingId: filing.id,
    reportingPeriod: filing.reportingPeriod,
    certKid: filing.certificate.kid,
  });
  return filing;
}

function reportIncident(state, input, actor) {
  const entity = (state.entities || []).find((e) => e.id === input.entityId);
  if (!entity) {
    const err = new Error(`Entity ${input.entityId} not found`);
    err.status = 404;
    err.code = 'ENTITY_NOT_FOUND';
    throw err;
  }
  assertEntityAccess(entity, actor);
  const title = String(input.title || '').trim();
  if (!title) {
    const err = new Error('Incident title is required');
    err.status = 400;
    err.code = 'INVALID_INCIDENT';
    throw err;
  }
  const result = classifyMajorIctIncident(input);
  const insuranceRecoveryCents = toBigIntStrict(
    input.insuranceRecoveryCents || '0',
    'insuranceRecoveryCents'
  ).toString();
  const incident = {
    id: generateId('inc'),
    entityId: entity.id,
    memberState: entity.memberState,
    title,
    rootCauseCategory: String(input.rootCauseCategory || 'CYBER_ATTACK').toUpperCase(),
    providerId: input.providerId || null,
    detectedAt: input.detectedAt || new Date().toISOString(),
    classifiedAt: input.classifiedAt || new Date().toISOString(),
    classification: result.classification,
    isMajor: result.isMajor,
    triggerBasis: result.triggerBasis,
    criticalServicesAffected: result.criticalServicesAffected,
    maliciousUnauthorizedAccess: result.maliciousUnauthorizedAccess,
    triggeredCriteria: result.triggeredCriteria,
    clientsAffectedCount: Number(input.clientsAffectedCount || 0),
    clientsAffectedBps: Number(input.clientsAffectedBps || 0),
    serviceDowntimeMinutes: Number(input.serviceDowntimeMinutes || 0),
    incidentDurationMinutes: Number(input.incidentDurationMinutes || 0),
    affectedMemberStates: Array.isArray(input.affectedMemberStates)
      ? input.affectedMemberStates.map((s) => String(s).toUpperCase())
      : [entity.memberState],
    dataLossImpact: Boolean(input.dataLossImpact),
    reputationalImpact: Boolean(input.reputationalImpact),
    estimatedLossCents: result.estimatedLossCents,
    insuranceRecoveryCents,
    deadlines: result.deadlines,
    stages: {
      initial: null,
      intermediate: null,
      final: null,
    },
    journalEntries: null,
    status: result.isMajor ? 'OPEN_MAJOR' : 'LOGGED_NON_MAJOR',
    certificate: null,
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
  };
  state.incidents.push(incident);
  appendAudit(state, 'ICT_INCIDENT_REPORTED', actor, {
    incidentId: incident.id,
    classification: incident.classification,
    triggerBasis: incident.triggerBasis,
  });
  return incident;
}

function submitIncidentStage(state, incidentId, input, actor) {
  const incident = (state.incidents || []).find((i) => i.id === incidentId);
  if (!incident) {
    const err = new Error(`Incident ${incidentId} not found`);
    err.status = 404;
    err.code = 'INCIDENT_NOT_FOUND';
    throw err;
  }
  const entity = (state.entities || []).find((e) => e.id === incident.entityId);
  if (entity) assertEntityAccess(entity, actor);
  if (incident.status === 'CERTIFIED_FINAL') {
    const err = new Error('Incident final report is already certified and immutable');
    err.status = 423;
    err.code = 'INCIDENT_LOCKED';
    throw err;
  }
  const stage = String(input.stage || '').trim().toUpperCase();
  if (!['INITIAL_4H', 'INTERMEDIATE_72H', 'FINAL_30D'].includes(stage)) {
    const err = new Error('stage must be INITIAL_4H, INTERMEDIATE_72H, or FINAL_30D');
    err.status = 422;
    err.code = 'INVALID_INCIDENT_STAGE';
    throw err;
  }
  const submittedAt = input.submittedAt || new Date().toISOString();
  const submittedMs = Date.parse(submittedAt);
  if (!Number.isFinite(submittedMs)) {
    const err = new Error('submittedAt must be valid ISO-8601');
    err.status = 422;
    err.code = 'INVALID_TIMESTAMP';
    throw err;
  }
  const summary = String(input.summary || '').trim() || `DORA Art. 19 ${stage} regulatory filing`;
  const ncaReceiptRef = String(input.ncaReceiptRef || `NCA-${incident.memberState}-${Date.now()}`).trim();

  if (stage === 'INITIAL_4H') {
    const onTime = submittedMs <= Date.parse(incident.deadlines.initialDueAt);
    incident.stages.initial = { submittedAt, submittedBy: actor.id, summary, ncaReceiptRef, onTime };
    incident.status = 'INITIAL_SUBMITTED';
  } else if (stage === 'INTERMEDIATE_72H') {
    if (!incident.stages.initial) {
      const err = new Error('Cannot submit INTERMEDIATE_72H before INITIAL_4H notification');
      err.status = 409;
      err.code = 'INITIAL_STAGE_REQUIRED';
      throw err;
    }
    const onTime = submittedMs <= Date.parse(incident.deadlines.intermediateDueAt);
    incident.stages.intermediate = { submittedAt, submittedBy: actor.id, summary, ncaReceiptRef, onTime };
    incident.deadlines.finalDueAt = new Date(submittedMs + 30 * 24 * 3600 * 1000).toISOString();
    incident.status = 'INTERMEDIATE_SUBMITTED';
  } else if (stage === 'FINAL_30D') {
    if (!incident.stages.intermediate) {
      const err = new Error('Cannot submit FINAL_30D before INTERMEDIATE_72H report');
      err.status = 409;
      err.code = 'INTERMEDIATE_STAGE_REQUIRED';
      throw err;
    }
    const onTime = submittedMs <= Date.parse(incident.deadlines.finalDueAt);
    incident.stages.final = { submittedAt, submittedBy: actor.id, summary, ncaReceiptRef, onTime };
    incident.status = 'FINAL_SUBMITTED';
  }

  appendAudit(state, 'INCIDENT_STAGE_SUBMITTED', actor, {
    incidentId: incident.id,
    stage,
    ncaReceiptRef,
  });
  return incident;
}

function certifyIncidentFinal(state, incidentId, actor) {
  const incident = (state.incidents || []).find((i) => i.id === incidentId);
  if (!incident) {
    const err = new Error(`Incident ${incidentId} not found`);
    err.status = 404;
    err.code = 'INCIDENT_NOT_FOUND';
    throw err;
  }
  const entity = (state.entities || []).find((e) => e.id === incident.entityId);
  if (entity) assertEntityAccess(entity, actor);
  if (incident.status === 'CERTIFIED_FINAL') {
    const err = new Error('Incident is already certified');
    err.status = 423;
    err.code = 'INCIDENT_LOCKED';
    throw err;
  }
  if (!incident.isMajor) {
    const err = new Error('Only MAJOR_INCIDENT filings require Art. 19 NCA final certification');
    err.status = 422;
    err.code = 'NOT_MAJOR_INCIDENT';
    throw err;
  }
  if (!incident.stages.initial || !incident.stages.intermediate || !incident.stages.final) {
    const err = new Error('All 3 DORA Art. 19 stages (INITIAL_4H, INTERMEDIATE_72H, FINAL_30D) must be submitted prior to certification');
    err.status = 409;
    err.code = 'INCOMPLETE_INCIDENT_STAGES';
    throw err;
  }
  if (incident.createdBy === actor.id || incident.stages.final.submittedBy === actor.id) {
    const err = new Error('Dual-Control SoD violation: incident reporter/final submitter cannot self-certify DRIN1');
    err.status = 409;
    err.code = 'SELF_CERTIFICATION_FORBIDDEN';
    throw err;
  }
  incident.journalEntries = buildIncidentProvisionJournalEntries(incident);
  incident.status = 'CERTIFIED_FINAL';
  incident.certifiedAt = new Date().toISOString();
  incident.certifiedBy = actor.id;
  incident.certificate = issueCertificate(state, 'DRIN1', {
    incidentId: incident.id,
    entityId: incident.entityId,
    entityLei: entity ? entity.lei : '',
    classification: incident.classification,
    triggerBasis: incident.triggerBasis,
    estimatedLossCents: incident.estimatedLossCents,
    glBalanced: incident.journalEntries.balanced,
    initialOnTime: incident.stages.initial.onTime,
    intermediateOnTime: incident.stages.intermediate.onTime,
    finalOnTime: incident.stages.final.onTime,
    certifiedBy: actor.id,
  });
  appendAudit(state, 'INCIDENT_FINAL_CERTIFIED', actor, {
    incidentId: incident.id,
    certKid: incident.certificate.kid,
  });
  return incident;
}

function recordTlptExercise(state, input, actor) {
  const entity = (state.entities || []).find((e) => e.id === input.entityId);
  if (!entity) {
    const err = new Error(`Entity ${input.entityId} not found`);
    err.status = 404;
    err.code = 'ENTITY_NOT_FOUND';
    throw err;
  }
  assertEntityAccess(entity, actor);
  assertNotFrozen(state, entity.memberState);
  const evalRes = evaluateTlptExercise(input, entity);
  if (!evalRes.valid) {
    const first = evalRes.errors[0];
    const err = new Error(first.message);
    err.status = 422;
    err.code = first.code;
    err.details = evalRes.errors;
    throw err;
  }
  const exercise = {
    id: generateId('tlpt'),
    exerciseRef: String(input.exerciseRef || `TIBER-${entity.memberState}-${Date.now()}`).trim(),
    entityId: entity.id,
    memberState: entity.memberState,
    framework: String(input.framework || 'TIBER-EU').toUpperCase(),
    testerType: String(input.testerType || 'EXTERNAL').toUpperCase(),
    testerName: String(input.testerName || 'Independent Red Team GmbH').trim(),
    testerLei: evalRes.testerLei,
    ncaInternalApprovalRef: input.ncaInternalApprovalRef || null,
    scopeFunctionIds: Array.isArray(input.scopeFunctionIds) ? input.scopeFunctionIds : [],
    includedCtppProviderIds: Array.isArray(input.includedCtppProviderIds) ? input.includedCtppProviderIds : [],
    completedAt: input.completedAt || new Date().toISOString(),
    nextDueAt: evalRes.nextDueAt,
    openCriticalFindings: evalRes.openCriticalFindings,
    openHighFindings: evalRes.openHighFindings,
    vaultDocId: input.vaultDocId || null,
    status: 'DRAFT',
    certificate: null,
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
    sealedAt: null,
    sealedBy: null,
  };
  state.tlptExercises.push(exercise);
  appendAudit(state, 'TLPT_EXERCISE_RECORDED', actor, {
    tlptId: exercise.id,
    entityId: entity.id,
    testerLei: exercise.testerLei,
  });
  return exercise;
}

function sealTlptExercise(state, tlptId, actor) {
  const ex = (state.tlptExercises || []).find((t) => t.id === tlptId);
  if (!ex) {
    const err = new Error(`TLPT exercise ${tlptId} not found`);
    err.status = 404;
    err.code = 'TLPT_NOT_FOUND';
    throw err;
  }
  const entity = (state.entities || []).find((e) => e.id === ex.entityId);
  if (entity) assertEntityAccess(entity, actor);
  if (ex.status === 'SEALED') {
    const err = new Error('TLPT exercise is already sealed');
    err.status = 423;
    err.code = 'TLPT_LOCKED';
    throw err;
  }
  if (ex.createdBy === actor.id) {
    const err = new Error('Dual-Control SoD violation: TLPT recorder cannot self-seal DRTL1 attestation');
    err.status = 409;
    err.code = 'SELF_SEALING_FORBIDDEN';
    throw err;
  }
  if (!ex.vaultDocId) {
    const err = new Error('Encrypted Vault red-team test report (vaultDocId) is required to seal TLPT');
    err.status = 422;
    err.code = 'TLPT_VAULT_EVIDENCE_REQUIRED';
    throw err;
  }
  if (Number(ex.openCriticalFindings || 0) > 0) {
    const err = new Error(`Cannot seal TLPT attestation while ${ex.openCriticalFindings} CRITICAL finding(s) remain open`);
    err.status = 422;
    err.code = 'TLPT_CRITICAL_FINDINGS_OPEN';
    throw err;
  }
  ex.status = 'SEALED';
  ex.sealedAt = new Date().toISOString();
  ex.sealedBy = actor.id;
  ex.certificate = issueCertificate(state, 'DRTL1', {
    tlptId: ex.id,
    exerciseRef: ex.exerciseRef,
    entityLei: entity ? entity.lei : '',
    testerLei: ex.testerLei,
    framework: ex.framework,
    nextDueAt: ex.nextDueAt,
    vaultDocId: ex.vaultDocId,
    sealedBy: actor.id,
  });
  appendAudit(state, 'TLPT_EXERCISE_SEALED', actor, {
    tlptId: ex.id,
    certKid: ex.certificate.kid,
  });
  return ex;
}

function requestWaiver(state, input, actor) {
  const requirementCode = String(input.requirementCode || '').trim().toUpperCase();
  if (NON_WAIVABLE_CODES.has(requirementCode)) {
    const err = new Error(`Statutory DORA mandate "${requirementCode}" is NON-WAIVABLE under EU 2022/2554`);
    err.status = 403;
    err.code = 'NON_WAIVABLE_STATUTORY_REQUIREMENT';
    throw err;
  }
  const entity = (state.entities || []).find((e) => e.id === input.entityId);
  if (!entity) {
    const err = new Error(`Entity ${input.entityId} not found`);
    err.status = 404;
    err.code = 'ENTITY_NOT_FOUND';
    throw err;
  }
  assertEntityAccess(entity, actor);
  const waiver = {
    id: generateId('wav'),
    entityId: entity.id,
    memberState: entity.memberState,
    targetId: input.targetId || entity.id,
    requirementCode,
    justification: String(input.justification || 'Temporary remediation bridge with compensating controls').trim(),
    expiresAt: input.expiresAt || new Date(Date.now() + 90 * 24 * 3600 * 1000).toISOString(),
    status: 'PENDING',
    certificate: null,
    requestedAt: new Date().toISOString(),
    requestedBy: actor.id,
    approvedAt: null,
    approvedBy: null,
  };
  state.waivers.push(waiver);
  appendAudit(state, 'WAIVER_REQUESTED', actor, {
    waiverId: waiver.id,
    requirementCode,
  });
  return waiver;
}

function approveWaiver(state, waiverId, actor) {
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error(`Waiver ${waiverId} not found`);
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  if (waiver.requestedBy === actor.id) {
    const err = new Error('Dual-Control SoD violation: requester cannot self-approve waiver');
    err.status = 409;
    err.code = 'SELF_APPROVAL_FORBIDDEN';
    throw err;
  }
  waiver.status = 'APPROVED';
  waiver.approvedAt = new Date().toISOString();
  waiver.approvedBy = actor.id;
  waiver.certificate = issueCertificate(state, 'DRWA1', {
    waiverId: waiver.id,
    entityId: waiver.entityId,
    targetId: waiver.targetId,
    requirementCode: waiver.requirementCode,
    expiresAt: waiver.expiresAt,
    approvedBy: actor.id,
  });
  appendAudit(state, 'WAIVER_APPROVED', actor, {
    waiverId: waiver.id,
    certKid: waiver.certificate.kid,
  });
  return waiver;
}

function revokeWaiver(state, waiverId, actor) {
  const waiver = (state.waivers || []).find((w) => w.id === waiverId);
  if (!waiver) {
    const err = new Error(`Waiver ${waiverId} not found`);
    err.status = 404;
    err.code = 'WAIVER_NOT_FOUND';
    throw err;
  }
  waiver.status = 'REVOKED';
  waiver.revokedAt = new Date().toISOString();
  waiver.revokedBy = actor.id;
  appendAudit(state, 'WAIVER_REVOKED', actor, { waiverId: waiver.id });
  return waiver;
}

function toggleGlobalFreeze(state, input, actor) {
  if (!state.governance) state.governance = { globalFreeze: false, frozenMemberStates: [], freezeReason: null };
  if (input.memberState) {
    const ms = String(input.memberState).trim().toUpperCase();
    const set = new Set(state.governance.frozenMemberStates || []);
    if (input.frozen) set.add(ms);
    else set.delete(ms);
    state.governance.frozenMemberStates = Array.from(set);
  } else {
    state.governance.globalFreeze = Boolean(input.frozen);
  }
  state.governance.freezeReason = input.reason || (input.frozen ? 'NCA Supervisory Examination Freeze' : null);
  state.governance.updatedAt = new Date().toISOString();
  appendAudit(state, 'GOVERNANCE_FREEZE_UPDATED', actor, {
    globalFreeze: state.governance.globalFreeze,
    frozenMemberStates: state.governance.frozenMemberStates,
    reason: state.governance.freezeReason,
  });
  return state.governance;
}

function hasActiveWaiver(state, entityId, targetId, requirementCode) {
  const now = Date.now();
  return (state.waivers || []).some(
    (w) =>
      w.status === 'APPROVED' &&
      w.entityId === entityId &&
      (w.targetId === targetId || w.targetId === entityId) &&
      w.requirementCode === requirementCode &&
      Date.parse(w.expiresAt) > now
  );
}

function evaluateDoraGate(state, query = {}) {
  const blockers = [];
  const gov = state.governance || {};

  let contract = null;
  let entity = null;

  if (query.contractId) {
    contract = (state.contracts || []).find((c) => c.id === query.contractId || c.contractRef === query.contractId);
    if (!contract) {
      return {
        decision: 'BLOCKED',
        frozen: false,
        blockers: [{ code: 'CONTRACT_NOT_FOUND', message: `Contract ${query.contractId} not found` }],
      };
    }
    entity = (state.entities || []).find((e) => e.id === contract.entityId);
  } else if (query.entityId) {
    entity = (state.entities || []).find((e) => e.id === query.entityId || e.lei === query.entityId);
    if (!entity) {
      return {
        decision: 'BLOCKED',
        frozen: false,
        blockers: [{ code: 'ENTITY_NOT_FOUND', message: `Entity ${query.entityId} not found` }],
      };
    }
  } else {
    entity = (state.entities || [])[0] || null;
  }

  const ms = entity ? entity.memberState : null;
  const isFrozen = Boolean(gov.globalFreeze || (ms && (gov.frozenMemberStates || []).includes(ms)));
  if (isFrozen) {
    blockers.push({
      code: 'SUPERVISORY_FREEZE_ACTIVE',
      message: gov.freezeReason || 'DORA Supervisory Examination Freeze active',
    });
  }

  if (contract) {
    if (!contract.lintResult || !contract.lintResult.art30_3Passed) {
      blockers.push({
        code: 'ART30_3_CIF_CLAUSE_MISSING',
        nonWaivable: true,
        message: `CIF contract ${contract.contractRef} is missing mandatory DORA Art. 30(3) clauses`,
      });
    }
    if (!contract.lintResult || !contract.lintResult.art30_2Passed) {
      if (!hasActiveWaiver(state, contract.entityId, contract.id, 'ART30_2_CLAUSE_MISSING')) {
        blockers.push({
          code: 'ART30_2_CLAUSE_MISSING',
          message: `Contract ${contract.contractRef} is missing mandatory DORA Art. 30(2) clauses`,
        });
      }
    }
    if (contract.supportsCif && contract.status !== 'VERIFIED') {
      if (!hasActiveWaiver(state, contract.entityId, contract.id, 'UNVERIFIED_CIF_CONTRACT')) {
        blockers.push({
          code: 'UNVERIFIED_CIF_CONTRACT',
          message: `CIF contract ${contract.contractRef} has not passed Dual-Control verification`,
        });
      }
    }
  } else if (entity) {
    const entContracts = (state.contracts || []).filter((c) => c.entityId === entity.id);
    for (const c of entContracts) {
      if (c.supportsCif && (!c.lintResult || !c.lintResult.art30_3Passed)) {
        blockers.push({
          code: 'ART30_3_CIF_CLAUSE_MISSING',
          contractId: c.id,
          nonWaivable: true,
          message: `CIF contract ${c.contractRef} missing DORA Art. 30(3) clauses`,
        });
      }
    }
    if (entity.tlptMandatory) {
      const sealedTlpts = (state.tlptExercises || []).filter(
        (t) => t.entityId === entity.id && t.status === 'SEALED' && Date.parse(t.nextDueAt) > Date.now()
      );
      if (sealedTlpts.length === 0 && !hasActiveWaiver(state, entity.id, entity.id, 'TLPT_CYCLE_OVERDUE')) {
        blockers.push({
          code: 'TLPT_CYCLE_OVERDUE',
          message: `TLPT-mandatory entity ${entity.name} lacks a valid 3-year sealed TIBER-EU TLPT attestation`,
        });
      }
    }
    const nowMs = Date.now();
    const overdueMajors = (state.incidents || []).filter(
      (i) =>
        i.entityId === entity.id &&
        i.isMajor &&
        !i.stages.initial &&
        Date.parse(i.deadlines.initialDueAt) < nowMs
    );
    if (overdueMajors.length > 0) {
      blockers.push({
        code: 'ART19_4H_INITIAL_NOTIFICATION',
        nonWaivable: true,
        message: `${overdueMajors.length} major ICT incident(s) missed the statutory 4h initial NCA notification deadline`,
      });
    }
  }

  return {
    decision: blockers.length === 0 ? 'PASS' : 'BLOCKED',
    frozen: isFrozen,
    entityId: entity ? entity.id : null,
    entityLei: entity ? entity.lei : null,
    contractId: contract ? contract.id : null,
    checkedAt: new Date().toISOString(),
    blockers,
  };
}

function runPostureRadar(state, input, actor) {
  const now = Date.now();
  const cooldownMs = 24 * 3600 * 1000;
  const force = Boolean(input && input.force && actor.role === 'ADMIN');
  if (state.lastRadarRunAt && !force && now - Date.parse(state.lastRadarRunAt) < cooldownMs) {
    const err = new Error('DORA Posture Radar 24-hour cooldown is active');
    err.status = 429;
    err.code = 'RADAR_COOLDOWN_ACTIVE';
    throw err;
  }
  const concentration = computeConcentrationAndSubcontracting(state.contracts || [], state.providers || []);
  const nonCompliantCifs = (state.contracts || []).filter(
    (c) => c.supportsCif && (!c.lintResult || !c.lintResult.compliant)
  );
  const openMajors = (state.incidents || []).filter((i) => i.isMajor && i.status !== 'CERTIFIED_FINAL');
  const sealedRois = (state.roiFilings || []).filter((f) => f.status === 'SEALED');

  const score = Math.max(
    0,
    100 - nonCompliantCifs.length * 18 - openMajors.length * 10 - concentration.alerts.length * 7
  );

  const run = {
    id: generateId('rad'),
    ranAt: new Date(now).toISOString(),
    ranBy: actor.id,
    resilienceScore: score,
    hhiBps: concentration.hhiBps,
    concentrationBand: concentration.concentrationBand,
    nonCompliantCifCount: nonCompliantCifs.length,
    openMajorIncidentsCount: openMajors.length,
    sealedRoiCount: sealedRois.length,
    alerts: concentration.alerts,
  };
  run.certificate = issueCertificate(state, 'DRPS1', {
    radarId: run.id,
    resilienceScore: score,
    hhiBps: concentration.hhiBps,
    nonCompliantCifCount: nonCompliantCifs.length,
    openMajorIncidentsCount: openMajors.length,
    ranBy: actor.id,
  });
  state.lastRadarRunAt = run.ranAt;
  state.radarRuns.push(run);
  appendAudit(state, 'POSTURE_RADAR_EXECUTED', actor, {
    radarId: run.id,
    resilienceScore: score,
    certKid: run.certificate.kid,
  });
  return run;
}

function createPortalInvite(state, input, actor) {
  const partnerRole = String(input.partnerRole || 'ICT_PROVIDER').trim().toUpperCase();
  if (!['ICT_PROVIDER', 'TLPT_TESTER', 'NCA_SUPERVISOR'].includes(partnerRole)) {
    const err = new Error('partnerRole must be ICT_PROVIDER, TLPT_TESTER, or NCA_SUPERVISOR');
    err.status = 422;
    err.code = 'INVALID_PORTAL_ROLE';
    throw err;
  }
  const pin = String(input.pin || '').trim();
  if (pin.length < 6) {
    const err = new Error('Portal PIN must be at least 6 characters');
    err.status = 422;
    err.code = 'WEAK_PORTAL_PIN';
    throw err;
  }
  const invite = {
    id: generateId('inv'),
    partnerName: String(input.partnerName || 'External Partner').trim(),
    partnerEmail: String(input.partnerEmail || 'compliance@partner.eu').trim(),
    partnerRole,
    providerId: input.providerId || null,
    entityId: input.entityId || null,
    pinHash: hashPin(pin),
    status: 'ACTIVE',
    issuedJtis: [],
    createdAt: new Date().toISOString(),
    createdBy: actor.id,
  };
  state.portalInvites.push(invite);
  appendAudit(state, 'PORTAL_INVITE_CREATED', actor, {
    inviteId: invite.id,
    partnerRole,
    providerId: invite.providerId,
    entityId: invite.entityId,
  });
  return {
    id: invite.id,
    partnerName: invite.partnerName,
    partnerEmail: invite.partnerEmail,
    partnerRole: invite.partnerRole,
    providerId: invite.providerId,
    entityId: invite.entityId,
    status: invite.status,
    createdAt: invite.createdAt,
  };
}

function loginPortal(state, input) {
  const invite = (state.portalInvites || []).find((i) => i.id === input.inviteId);
  if (!invite || invite.status !== 'ACTIVE') {
    const err = new Error('Portal invite not found or revoked');
    err.status = 401;
    err.code = 'PORTAL_INVITE_INVALID';
    throw err;
  }
  if (!verifyPin(input.pin, invite.pinHash)) {
    const err = new Error('Invalid Portal PIN');
    err.status = 401;
    err.code = 'INVALID_PORTAL_PIN';
    throw err;
  }
  const issued = issuePortalToken(state, {
    inviteId: invite.id,
    partnerRole: invite.partnerRole,
    partnerName: invite.partnerName,
    providerId: invite.providerId,
    entityId: invite.entityId,
  });
  invite.issuedJtis.push(issued.jti);
  appendAudit(
    state,
    'PORTAL_LOGIN_SUCCEEDED',
    { id: invite.id, role: `PORTAL_${invite.partnerRole}`, memberStateScope: 'ALL' },
    { inviteId: invite.id, jti: issued.jti }
  );
  return {
    token: issued.token,
    jti: issued.jti,
    partnerRole: invite.partnerRole,
    partnerName: invite.partnerName,
    providerId: invite.providerId,
    entityId: invite.entityId,
  };
}

function revokePortalInvite(state, inviteId, actor) {
  const invite = (state.portalInvites || []).find((i) => i.id === inviteId);
  if (!invite) {
    const err = new Error(`Portal invite ${inviteId} not found`);
    err.status = 404;
    err.code = 'PORTAL_INVITE_NOT_FOUND';
    throw err;
  }
  invite.status = 'REVOKED';
  invite.revokedAt = new Date().toISOString();
  const sec = ensureSigningKeys(state);
  for (const jti of invite.issuedJtis || []) {
    if (!sec.revokedPortalJtis.includes(jti)) sec.revokedPortalJtis.push(jti);
  }
  appendAudit(state, 'PORTAL_INVITE_REVOKED', actor, {
    inviteId: invite.id,
    revokedJtis: (invite.issuedJtis || []).length,
  });
  return { id: invite.id, status: invite.status, revokedJtis: (invite.issuedJtis || []).length };
}

function getPortalWorkspace(state, portalSession) {
  const role = portalSession.partnerRole;
  if (role === 'ICT_PROVIDER') {
    const prov = (state.providers || []).find((p) => p.id === portalSession.providerId) || null;
    const contracts = (state.contracts || [])
      .filter((c) => c.providerId === portalSession.providerId)
      .map((c) => ({
        id: c.id,
        contractRef: c.contractRef,
        ictServiceType: c.ictServiceType,
        supportsCif: c.supportsCif,
        status: c.status,
        art30_2Passed: Boolean(c.lintResult && c.lintResult.art30_2Passed),
        art30_3Passed: Boolean(c.lintResult && c.lintResult.art30_3Passed),
        missingArt30_3: c.lintResult ? c.lintResult.missingArt30_3 : [],
        subcontractors: c.subcontractors || [],
      }));
    return {
      partnerRole: role,
      partnerName: portalSession.partnerName,
      provider: prov
        ? { id: prov.id, name: prov.name, lei: prov.lei, hqCountry: prov.hqCountry, isCtppDesignated: prov.isCtppDesignated }
        : null,
      contracts,
      submissions: (state.portalSubmissions || []).filter((s) => s.providerId === portalSession.providerId),
    };
  }
  if (role === 'TLPT_TESTER') {
    const entity = (state.entities || []).find((e) => e.id === portalSession.entityId) || null;
    const exercises = (state.tlptExercises || [])
      .filter((t) => t.entityId === portalSession.entityId)
      .map((t) => ({
        id: t.id,
        exerciseRef: t.exerciseRef,
        framework: t.framework,
        status: t.status,
        openCriticalFindings: t.openCriticalFindings,
        nextDueAt: t.nextDueAt,
      }));
    return {
      partnerRole: role,
      partnerName: portalSession.partnerName,
      entity: entity ? { id: entity.id, name: entity.name, lei: entity.lei, memberState: entity.memberState } : null,
      tlptExercises: exercises,
      submissions: (state.portalSubmissions || []).filter((s) => s.entityId === portalSession.entityId),
    };
  }
  return {
    partnerRole: 'NCA_SUPERVISOR',
    partnerName: portalSession.partnerName,
    sealedRoiFilings: (state.roiFilings || []).filter((f) => f.status === 'SEALED'),
    majorIncidents: (state.incidents || []).filter((i) => i.isMajor),
    sealedTlptExercises: (state.tlptExercises || []).filter((t) => t.status === 'SEALED'),
  };
}

function submitPortalMessage(state, portalSession, input) {
  if (portalSession.partnerRole === 'NCA_SUPERVISOR') {
    const err = new Error('NCA_SUPERVISOR portal access is read-only');
    err.status = 403;
    err.code = 'PORTAL_READ_ONLY';
    throw err;
  }
  if (portalSession.partnerRole === 'ICT_PROVIDER') {
    if (input.providerId && input.providerId !== portalSession.providerId) {
      const err = new Error('Zero-leakage isolation: ICT provider cannot submit declarations for another provider');
      err.status = 403;
      err.code = 'PORTAL_CROSS_PROVIDER_FORBIDDEN';
      throw err;
    }
    if (input.contractId) {
      const ctr = (state.contracts || []).find((c) => c.id === input.contractId);
      if (!ctr || ctr.providerId !== portalSession.providerId) {
        const err = new Error('Zero-leakage isolation: contract does not belong to this ICT provider');
        err.status = 403;
        err.code = 'PORTAL_CROSS_PROVIDER_FORBIDDEN';
        throw err;
      }
    }
  }
  if (portalSession.partnerRole === 'TLPT_TESTER') {
    if (input.entityId && input.entityId !== portalSession.entityId) {
      const err = new Error('Zero-leakage isolation: TLPT tester cannot submit reports for another financial entity');
      err.status = 403;
      err.code = 'PORTAL_CROSS_ENTITY_FORBIDDEN';
      throw err;
    }
  }
  const submission = {
    id: generateId('psub'),
    inviteId: portalSession.inviteId,
    partnerRole: portalSession.partnerRole,
    partnerName: portalSession.partnerName,
    providerId: portalSession.providerId || null,
    entityId: portalSession.entityId || null,
    contractId: input.contractId || null,
    submissionType: String(input.submissionType || 'ART30_ADDENDUM_ATTESTATION').toUpperCase(),
    note: String(input.note || '').trim(),
    subcontractors: Array.isArray(input.subcontractors) ? input.subcontractors : [],
    submittedAt: new Date().toISOString(),
  };
  state.portalSubmissions.push(submission);
  appendAudit(
    state,
    'PORTAL_SUBMISSION_RECORDED',
    { id: portalSession.inviteId, role: `PORTAL_${portalSession.partnerRole}`, memberStateScope: 'ALL' },
    { submissionId: submission.id, submissionType: submission.submissionType }
  );
  return submission;
}

function computeOverview(state, actor) {
  const entities = (state.entities || []).filter((e) => canAccessMemberState(actor, e.memberState));
  const entityIds = new Set(entities.map((e) => e.id));
  const functions = (state.functions || []).filter((f) => entityIds.has(f.entityId));
  const contracts = (state.contracts || []).filter((c) => entityIds.has(c.entityId));
  const incidents = (state.incidents || []).filter((i) => entityIds.has(i.entityId));
  const roiFilings = (state.roiFilings || []).filter((f) => entityIds.has(f.maintainingEntityId));
  const tlpts = (state.tlptExercises || []).filter((t) => entityIds.has(t.entityId));
  const concentration = computeConcentrationAndSubcontracting(contracts, state.providers || []);

  const compliantCifs = contracts.filter((c) => c.supportsCif && c.lintResult && c.lintResult.compliant).length;
  const totalCifs = contracts.filter((c) => c.supportsCif).length;
  const majorIncidents = incidents.filter((i) => i.isMajor);
  const openMajorIncidents = majorIncidents.filter((i) => i.status !== 'CERTIFIED_FINAL');
  const sealedRois = roiFilings.filter((f) => f.status === 'SEALED');
  const sealedTlpts = tlpts.filter((t) => t.status === 'SEALED');

  return {
    product: 'DORAForge',
    regulation: 'Regulation (EU) 2022/2554 (DORA)',
    memberStateScope: actor.memberStateScope || 'ALL',
    counts: {
      entities: entities.length,
      functions: functions.length,
      cifFunctions: functions.filter((f) => f.criticality === 'CIF').length,
      providers: (state.providers || []).length,
      ctppProviders: (state.providers || []).filter((p) => p.isCtppDesignated).length,
      contracts: contracts.length,
      cifContracts: totalCifs,
      compliantCifContracts: compliantCifs,
      roiFilings: roiFilings.length,
      sealedRoiFilings: sealedRois.length,
      incidents: incidents.length,
      majorIncidents: majorIncidents.length,
      openMajorIncidents: openMajorIncidents.length,
      tlptExercises: tlpts.length,
      sealedTlptExercises: sealedTlpts.length,
      vaultDocuments: (state.vault && state.vault.documents ? state.vault.documents : []).filter(
        (d) => canAccessMemberState(actor, d.memberState)
      ).length,
    },
    concentration,
    governance: state.governance || { globalFreeze: false, frozenMemberStates: [] },
    latestRadar: state.radarRuns.length > 0 ? state.radarRuns[state.radarRuns.length - 1] : null,
  };
}

module.exports = {
  registerEntity,
  registerFunction,
  registerProvider,
  registerContract,
  updateContract,
  verifyContract,
  compileEsaRoiPackage,
  draftRoiFiling,
  sealRoiFiling,
  reportIncident,
  submitIncidentStage,
  certifyIncidentFinal,
  recordTlptExercise,
  sealTlptExercise,
  requestWaiver,
  approveWaiver,
  revokeWaiver,
  toggleGlobalFreeze,
  evaluateDoraGate,
  runPostureRadar,
  createPortalInvite,
  loginPortal,
  revokePortalInvite,
  getPortalWorkspace,
  submitPortalMessage,
  computeOverview,
};
