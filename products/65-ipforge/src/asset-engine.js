'use strict';

const { genId, nowIso, actorLabel, appendAudit } = require('./security');

const ASSET_TYPES = new Set([
  'patent_provisional',
  'patent_utility',
  'trademark',
  'copyright_registration',
  'domain_name',
  'trade_secret'
]);

function computeAssetStatus(state, asset, asOfDateStr) {
  const asOfMs = asOfDateStr ? Date.parse(asOfDateStr) : Date.now();
  const titleMatchesEntity =
    String(asset.registeredOwner || '').trim().toLowerCase() ===
    String(state.workspace.legalEntityName || '').trim().toLowerCase();

  let daysUntilDeadline = null;
  let deadlineStatus = 'no_deadline';
  if (asset.renewalOrConversionDate) {
    const dueMs = Date.parse(asset.renewalOrConversionDate);
    if (Number.isFinite(dueMs)) {
      daysUntilDeadline = Math.floor((dueMs - asOfMs) / (24 * 3600 * 1000));
      if (daysUntilDeadline < 0) deadlineStatus = 'expired';
      else if (daysUntilDeadline <= 30) deadlineStatus = 'expiring_30d';
      else if (daysUntilDeadline <= 90) deadlineStatus = 'expiring_90d';
      else deadlineStatus = 'healthy';
    }
  }

  const issues = [];
  if (!titleMatchesEntity) {
    issues.push({
      code: 'TITLE_ASSIGNMENT_MISMATCH',
      severity: asset.criticality === 'critical' ? 'critical' : 'high',
      message: `Asset "${asset.title}" is registered to "${asset.registeredOwner}" instead of legal entity "${state.workspace.legalEntityName}".`
    });
  }
  if (deadlineStatus === 'expired') {
    issues.push({
      code: 'STATUTORY_DEADLINE_BREACHED',
      severity: 'critical',
      message: `${asset.assetType} "${asset.title}" passed its statutory renewal/conversion deadline (${asset.renewalOrConversionDate}).`
    });
  } else if (deadlineStatus === 'expiring_30d') {
    issues.push({
      code: 'STATUTORY_DEADLINE_IMMINENT',
      severity: 'high',
      message: `${asset.assetType} "${asset.title}" deadline in ${daysUntilDeadline} days (${asset.renewalOrConversionDate}).`
    });
  } else if (deadlineStatus === 'expiring_90d') {
    issues.push({
      code: 'STATUTORY_DEADLINE_UPCOMING',
      severity: 'medium',
      message: `${asset.assetType} "${asset.title}" deadline in ${daysUntilDeadline} days (${asset.renewalOrConversionDate}).`
    });
  }

  return Object.assign({}, asset, {
    titleMatchesEntity,
    daysUntilDeadline,
    deadlineStatus,
    issues
  });
}

function registerIpAsset(state, input, actor) {
  const title = String(input.title || '').trim();
  const assetType = String(input.assetType || 'patent_provisional').trim();
  if (!title) throw Object.assign(new Error('Asset title is required'), { statusCode: 400, code: 'TITLE_REQUIRED' });
  if (!ASSET_TYPES.has(assetType)) {
    throw Object.assign(new Error(`Unsupported assetType: ${assetType}`), { statusCode: 400, code: 'INVALID_ASSET_TYPE' });
  }

  const asset = {
    id: input.id || genId('ipa'),
    assetType,
    title: title.slice(0, 140),
    registrationNumber: String(input.registrationNumber || 'PENDING').slice(0, 80),
    jurisdiction: String(input.jurisdiction || 'USPTO').toUpperCase().slice(0, 20),
    registeredOwner: String(input.registeredOwner || state.workspace.legalEntityName).trim().slice(0, 140),
    filingDate: input.filingDate || null,
    renewalOrConversionDate: input.renewalOrConversionDate || null,
    criticality: ['critical', 'high', 'standard'].includes(input.criticality) ? input.criticality : 'high',
    assignmentRecordedWithOffice: Boolean(input.assignmentRecordedWithOffice),
    createdBy: actorLabel(actor),
    createdAt: nowIso()
  };

  state.ipAssets.push(asset);
  const evaluated = computeAssetStatus(state, asset);
  appendAudit(state, {
    action: 'ip_asset.registered',
    actor,
    resourceType: 'ip_asset',
    resourceId: asset.id,
    details: {
      assetType,
      title: asset.title,
      registeredOwner: asset.registeredOwner,
      titleMatchesEntity: evaluated.titleMatchesEntity
    }
  });
  return evaluated;
}

function recordAssetTitleTransfer(state, assetId, input, actor) {
  const asset = (state.ipAssets || []).find((a) => a.id === assetId);
  if (!asset) throw Object.assign(new Error('IP asset not found'), { statusCode: 404, code: 'IP_ASSET_NOT_FOUND' });
  const newOwner = String(input.registeredOwner || state.workspace.legalEntityName).trim();
  if (!newOwner) throw Object.assign(new Error('registeredOwner is required'), { statusCode: 400, code: 'OWNER_REQUIRED' });

  const prevOwner = asset.registeredOwner;
  asset.registeredOwner = newOwner.slice(0, 140);
  if (input.assignmentRecordedWithOffice !== undefined) {
    asset.assignmentRecordedWithOffice = Boolean(input.assignmentRecordedWithOffice);
  }
  if (input.renewalOrConversionDate !== undefined) {
    asset.renewalOrConversionDate = input.renewalOrConversionDate;
  }
  asset.updatedBy = actorLabel(actor);
  asset.updatedAt = nowIso();

  appendAudit(state, {
    action: 'ip_asset.title_updated',
    actor,
    resourceType: 'ip_asset',
    resourceId: asset.id,
    details: { previousOwner: prevOwner, newOwner: asset.registeredOwner, assignmentRecordedWithOffice: asset.assignmentRecordedWithOffice }
  });
  return computeAssetStatus(state, asset);
}

function listEvaluatedAssets(state, asOfDateStr) {
  return (state.ipAssets || []).map((a) => computeAssetStatus(state, a, asOfDateStr));
}

module.exports = {
  ASSET_TYPES,
  computeAssetStatus,
  registerIpAsset,
  recordAssetTitleTransfer,
  listEvaluatedAssets
};
