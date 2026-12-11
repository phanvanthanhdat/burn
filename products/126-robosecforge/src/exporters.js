'use strict';

const crypto = require('node:crypto');
const { evaluateCellGate, computePortfolioSummary } = require('./compliance-engine');
const { canAccessRobotRegion, verifyAuditChain, getJwksDocument } = require('./security');
const { sanitizeVaultMeta } = require('./vault-engine');

const UTF8_BOM = Buffer.from([0xef, 0xbb, 0xbf]);

const DOSSIER_STYLE_CSS = [
  '  @page { size: A4; margin: 14mm; }',
  '  body { font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; color: #0f172a; margin: 24px; line-height: 1.45; }',
  '  h1 { color: #0f172a; font-size: 20px; border-bottom: 2px solid #0284c7; padding-bottom: 8px; }',
  '  h2 { color: #0f172a; font-size: 15px; margin-top: 22px; page-break-after: avoid; }',
  '  .section { margin-bottom: 18px; page-break-inside: avoid; }',
  '  .meta { background: #f8fafc; border: 1px solid #cbd5e1; padding: 12px 16px; border-radius: 8px; margin-bottom: 18px; font-size: 13px; }',
  '  .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 10px; margin: 12px 0 18px; }',
  '  .stat { border: 1px solid #cbd5e1; border-radius: 6px; padding: 10px; background: #ffffff; }',
  '  .stat-k { font-size: 11px; color: #475569; text-transform: uppercase; }',
  '  .stat-v { font-size: 17px; font-weight: 700; margin-top: 4px; }',
  '  table { width: 100%; border-collapse: collapse; margin-bottom: 16px; font-size: 12px; }',
  '  th, td { border: 1px solid #cbd5e1; padding: 6px 8px; text-align: left; word-break: break-word; }',
  '  th { background: #f1f5f9; font-weight: 600; }',
  '  .empty { text-align: center; color: #64748b; font-style: italic; }',
  '  .seal { background: #f0fdf4; border: 1px solid #86efac; padding: 10px 14px; border-radius: 6px; font-size: 12px; }',
].join('\n');

const DOSSIER_STYLE_SHA256 = `'sha256-${crypto.createHash('sha256').update(DOSSIER_STYLE_CSS, 'utf8').digest('base64')}'`;

function neutralizeFormulaCell(val) {
  const s = val === null || val === undefined ? '' : String(val);
  const normalized = s.replace(/[\r\n]+/g, ' ');
  if (/^[\s\t\r]*[=+\-@|]/.test(normalized)) {
    return `'${normalized}`;
  }
  return normalized;
}

function escapeCsvCell(val) {
  const safe = neutralizeFormulaCell(val);
  if (/[",\r\n]/.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

function buildBomCsvBuffer(headers, rows) {
  const lines = [headers.map(escapeCsvCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(escapeCsvCell).join(','));
  }
  const body = Buffer.from(`${lines.join('\r\n')}\r\n`, 'utf8');
  return Buffer.concat([UTF8_BOM, body]);
}

function escapeHtml(val) {
  return String(val === null || val === undefined ? '' : val)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function exportCellsCsv(state, actor) {
  const cells = (state.cells || []).filter((c) => canAccessRobotRegion(actor, c.robotRegion));
  const headers = [
    'CELL_ID',
    'CELL_NAME',
    'ROBOT_CELL_CODE',
    'NOTIFIED_BODY_ID',
    'ROBOT_REGION',
    'ROBOT_DOMAIN',
    'SAFETY_TIER',
    'STATUS',
    'GATE_STATUS',
    'CONTROLS_PASSED',
    'OPEN_BLOCKERS',
    'EXPOSURE_USD',
  ];
  const rows = cells.map((c) => {
    const g = evaluateCellGate(state, c.id);
    return [
      c.id,
      c.name,
      c.robotCellCode,
      c.notifiedBodyId,
      c.robotRegion,
      c.robotDomain,
      c.safetyTier,
      c.status,
      g.status,
      `${g.controlsPassed}/${g.controlsTotal}`,
      g.blockerCount,
      g.exposure.totalExposureUsd,
    ];
  });
  return buildBomCsvBuffer(headers, rows);
}

function exportSafetyAssetsCsv(state, actor) {
  const assets = (state.safetyAssets || []).filter((a) => canAccessRobotRegion(actor, a.robotRegion));
  const headers = [
    'ASSET_ID',
    'CELL_ID',
    'SAFETY_PLC_ID',
    'ASSET_NAME',
    'PERFORMANCE_LEVEL',
    'SIL_LEVEL',
    'FIELDBUS_PROTOCOL',
    'STO_AIR_GAPPED',
    'KEY_SWITCH_RUN',
    'LOG_RETENTION_YRS',
    'IEC62443_SL',
    'STATUS',
  ];
  const rows = assets.map((a) => [
    a.id,
    a.cellId,
    a.safetyPlcId,
    a.name,
    a.performanceLevel,
    `SIL ${a.silLevel}`,
    a.safetyFieldbusProtocol,
    a.stoSlsAirGapped ? 'YES' : 'NO',
    a.keySwitchInRunMode ? 'RUN' : 'UNLOCKED',
    a.interventionLogRetentionYears,
    `SL-${a.iec62443SlAchieved}`,
    a.status,
  ]);
  return buildBomCsvBuffer(headers, rows);
}

function exportFirmwareReleasesCsv(state, actor) {
  const items = (state.firmwareReleases || []).filter((f) => canAccessRobotRegion(actor, f.robotRegion));
  const headers = [
    'RECORD_ID',
    'CELL_ID',
    'RECORD_TYPE',
    'TITLE',
    'FIRMWARE_VERSION',
    'SAFETY_CHECKSUM',
    'MAX_FORCE_N',
    'MAX_SPEED_MM_S',
    'CVE_SEVERITY',
    'STATUS',
  ];
  const rows = items.map((f) => [
    f.id,
    f.cellId,
    f.recordType,
    f.title,
    f.firmwareVersion || '',
    f.safetyChecksumHex || '',
    f.maxForceNewtons ?? '',
    f.maxCobotSpeedMmSec ?? '',
    f.cveSeverity || '',
    f.status,
  ]);
  return buildBomCsvBuffer(headers, rows);
}

function exportIncidentsCsv(state, actor) {
  const items = (state.incidents || []).filter((i) => canAccessRobotRegion(actor, i.robotRegion));
  const headers = [
    'INCIDENT_ID',
    'CELL_ID',
    'INCIDENT_TYPE',
    'TITLE',
    'ROBOT_REGION',
    'STATUS',
    'DETECTED_AT',
    'MSA_CRA_24H_DEADLINE_AT',
    'FORMAL_72H_DEADLINE_AT',
  ];
  const rows = items.map((i) => [
    i.id,
    i.cellId,
    i.incidentType,
    i.title,
    i.robotRegion,
    i.status,
    i.detectedAt,
    i.msaCra24hDeadlineAt || '',
    i.formal72hDeadlineAt || '',
  ]);
  return buildBomCsvBuffer(headers, rows);
}

function buildRegulatoryDossierJson(state, actor, cellId) {
  const scope = actor && actor.regionScope ? actor.regionScope : 'ALL';
  const cells = (state.cells || []).filter(
    (c) => (!cellId || c.id === cellId) && canAccessRobotRegion(actor, c.robotRegion)
  );
  const gates = cells.map((c) => evaluateCellGate(state, c.id));
  const summary = computePortfolioSummary(state, scope);
  const auditIntegrity = verifyAuditChain(state.auditLog || []);
  const jwks = getJwksDocument(state);
  const vaultRecords = ((state.vault && state.vault.records) || [])
    .filter((v) => (!cellId || v.cellId === cellId) && canAccessRobotRegion(actor, v.robotRegion))
    .map(sanitizeVaultMeta);

  return {
    schema: 'robosecforge.eu2023-1230-iso10218-dossier/v1',
    version: '1.1.0',
    generatedAt: new Date().toISOString(),
    generatedBy: actor ? { id: actor.id, name: actor.name, role: actor.role, regionScope: scope } : null,
    summary,
    cells: cells.map((c) => ({
      ...c,
      gate: gates.find((g) => g.cellId === c.id),
      controls: (state.controls || []).filter((ctrl) => ctrl.cellId === c.id),
      safetyAssets: (state.safetyAssets || []).filter((a) => a.cellId === c.id),
      audits: (state.audits || []).filter((a) => a.cellId === c.id),
      firmwareReleases: (state.firmwareReleases || []).filter((f) => f.cellId === c.id),
      incidents: (state.incidents || []).filter((i) => i.cellId === c.id),
      vendors: (state.vendors || []).filter((v) => v.cellId === c.id),
      waivers: (state.waivers || []).filter((w) => w.cellId === c.id),
    })),
    vaultRecords,
    auditIntegrity,
    jwks,
  };
}

function emptyRow(colSpan, label) {
  return `<tr><td colspan="${colSpan}" class="empty">${escapeHtml(label)}</td></tr>`;
}

function buildRegulatoryDossierHtml(state, actor, cellId) {
  const dossier = buildRegulatoryDossierJson(state, actor, cellId);

  const cellRows =
    dossier.cells.length > 0
      ? dossier.cells
          .map((c) => {
            const g = c.gate;
            return `<tr>
        <td>${escapeHtml(c.name)}</td>
        <td><code>${escapeHtml(c.robotCellCode)}</code></td>
        <td><code>${escapeHtml(c.notifiedBodyId)}</code></td>
        <td>${escapeHtml(c.robotRegion)}</td>
        <td>${escapeHtml(c.safetyTier)}</td>
        <td><strong>${escapeHtml(g.status)}</strong></td>
        <td>${escapeHtml(`${g.controlsPassed}/${g.controlsTotal}`)}</td>
        <td>${escapeHtml(String(g.blockerCount))}</td>
        <td>${escapeHtml(g.exposure.totalExposureUsd)}</td>
      </tr>`;
          })
          .join('\n')
      : emptyRow(9, 'No industrial robot cells or AMR fleets in scope.');

  const allAssets = dossier.cells.flatMap((c) => c.safetyAssets);
  const assetRows =
    allAssets.length > 0
      ? allAssets
          .map(
            (a) => `<tr>
        <td><code>${escapeHtml(a.safetyPlcId)}</code></td>
        <td>${escapeHtml(a.name)}</td>
        <td>${escapeHtml(a.performanceLevel)} / SIL ${escapeHtml(String(a.silLevel))}</td>
        <td>${escapeHtml(a.safetyFieldbusProtocol)}</td>
        <td>${escapeHtml(a.stoSlsAirGapped ? 'AIR-GAPPED' : 'EXPOSED')}</td>
        <td>${escapeHtml(`${a.interventionLogRetentionYears}y`)}</td>
        <td>${escapeHtml(a.status)}</td>
      </tr>`
          )
          .join('\n')
      : emptyRow(7, 'No Safety-PLC assets registered.');

  const allAudits = dossier.cells.flatMap((c) => c.audits);
  const auditRows =
    allAudits.length > 0
      ? allAudits
          .map(
            (a) => `<tr>
        <td>${escapeHtml(a.title)}</td>
        <td><code>${escapeHtml(a.notifiedBodyId)}</code></td>
        <td>${escapeHtml(`${a.conductedWithinDays}d ago`)}</td>
        <td>${escapeHtml(a.stoBypassAttackBlocked ? 'BLOCKED' : 'VULNERABLE')}</td>
        <td>${escapeHtml(a.pflForceTestPassed ? 'PASS' : 'FAIL')}</td>
        <td>${escapeHtml(a.notifiedBodyModuleBPassed ? 'PASS' : 'N/A')}</td>
        <td>${escapeHtml(a.status)}</td>
      </tr>`
          )
          .join('\n')
      : emptyRow(7, 'No validation audits recorded.');

  const allFirmware = dossier.cells.flatMap((c) => c.firmwareReleases);
  const firmwareRows =
    allFirmware.length > 0
      ? allFirmware
          .map(
            (f) => `<tr>
        <td>${escapeHtml(f.recordType)}</td>
        <td>${escapeHtml(f.title)}</td>
        <td><code>${escapeHtml(f.firmwareVersion || '')}</code></td>
        <td>${escapeHtml(f.signedByOemPki ? 'OEM-SIGNED' : 'UNSIGNED')}</td>
        <td>${escapeHtml(f.maxForceNewtons !== null && f.maxForceNewtons !== undefined ? `${f.maxForceNewtons}N / ${f.maxCobotSpeedMmSec}mm/s` : f.safetyChecksumHex || 'N/A')}</td>
        <td>${escapeHtml(f.status)}</td>
      </tr>`
          )
          .join('\n')
      : emptyRow(6, 'No Safety-PLC firmware or AI safety-envelope releases recorded.');

  const allIncidents = dossier.cells.flatMap((c) => c.incidents);
  const incidentRows =
    allIncidents.length > 0
      ? allIncidents
          .map(
            (i) => `<tr>
        <td>${escapeHtml(i.incidentType)}</td>
        <td>${escapeHtml(i.title)}</td>
        <td>${escapeHtml(i.severity)}</td>
        <td>${escapeHtml(i.msaCra24hDeadlineAt || '')}</td>
        <td>${escapeHtml(i.msaReference || 'PENDING')}</td>
        <td>${escapeHtml(i.status)}</td>
      </tr>`
          )
          .join('\n')
      : emptyRow(6, 'No safety-cyber incidents logged.');

  const allVendors = dossier.cells.flatMap((c) => c.vendors);
  const vendorRows =
    allVendors.length > 0
      ? allVendors
          .map(
            (v) => `<tr>
        <td>${escapeHtml(v.name)}</td>
        <td>${escapeHtml(v.category)}</td>
        <td><code>${escapeHtml(v.notifiedBodyId)}</code></td>
        <td>${escapeHtml(v.iec62443Certified ? 'YES' : 'NO')}</td>
        <td>${escapeHtml(v.sbomDelivered ? 'YES' : 'NO')}</td>
        <td>${escapeHtml(v.status)}</td>
      </tr>`
          )
          .join('\n')
      : emptyRow(6, 'No Robot OEM / System Integrator partners logged.');

  const allWaivers = dossier.cells.flatMap((c) => c.waivers);
  const waiverRows =
    allWaivers.length > 0
      ? allWaivers
          .map(
            (w) => `<tr>
        <td><code>${escapeHtml(w.controlCode)}</code></td>
        <td>${escapeHtml(w.compensatingControl)}</td>
        <td>${escapeHtml(w.expiresAt)}</td>
        <td>${escapeHtml(w.status)}</td>
      </tr>`
          )
          .join('\n')
      : emptyRow(4, 'No active compensating-control waivers.');

  const vaultRows =
    dossier.vaultRecords.length > 0
      ? dossier.vaultRecords
          .map(
            (v) => `<tr>
        <td><code>${escapeHtml(v.id)}</code></td>
        <td>${escapeHtml(v.title)}</td>
        <td>${escapeHtml(v.artifactType)}</td>
        <td>${escapeHtml(`${v.retentionMonths} mo`)}</td>
        <td>${escapeHtml(v.legalHold ? 'LEGAL HOLD' : 'STANDARD')}</td>
        <td><code>${escapeHtml((v.sha256 || '').slice(0, 16))}...</code></td>
      </tr>`
          )
          .join('\n')
      : emptyRow(6, 'No Annex IV Technical File vault documents.');

  const jwksRows = (dossier.jwks.keys || [])
    .map(
      (k) => `<tr>
        <td><code>${escapeHtml(k.kid)}</code></td>
        <td>${escapeHtml(`${k.kty}/${k.crv} (${k.alg})`)}</td>
        <td>${escapeHtml(k.status)}</td>
        <td><code>${escapeHtml(k.x)}</code></td>
      </tr>`
    )
    .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>RoboSecForge EU 2023/1230 &amp; ISO 10218-1/2:2025 Annex IV Technical File Dossier</title>
<style>${DOSSIER_STYLE_CSS}</style>
</head>
<body>
  <h1>RoboSecForge — EU Machinery Regulation (EU 2023/1230) &amp; ISO 10218-1/2:2025 Annex IV Technical File Dossier</h1>

  <section class="section" id="sec-1-executive">
    <h2>Section 1. Executive Compliance Posture &amp; Statutory Exposure</h2>
    <div class="meta">
      <div><strong>Schema:</strong> ${escapeHtml(dossier.schema)} (v${escapeHtml(dossier.version)})</div>
      <div><strong>Generated At:</strong> ${escapeHtml(dossier.generatedAt)} | <strong>Operator:</strong> ${escapeHtml(dossier.generatedBy ? `${dossier.generatedBy.name} (${dossier.generatedBy.role})` : 'System')}</div>
      <div><strong>Global Plant Safety Freeze:</strong> ${escapeHtml(dossier.summary.globalFreeze ? `ACTIVE (${dossier.summary.freezeReason || 'Safety Hold'})` : 'INACTIVE')}</div>
    </div>
    <div class="grid">
      <div class="stat"><div class="stat-k">Cells Passing Gate</div><div class="stat-v">${escapeHtml(`${dossier.summary.passedCells} / ${dossier.summary.totalCells}`)}</div></div>
      <div class="stat"><div class="stat-k">Open Safety Blockers</div><div class="stat-v">${escapeHtml(String(dossier.summary.totalBlockers))}</div></div>
      <div class="stat"><div class="stat-k">Open 24h MSA Incidents</div><div class="stat-v">${escapeHtml(String(dossier.summary.openIncidentCount))}</div></div>
      <div class="stat"><div class="stat-k">Statutory Exposure</div><div class="stat-v">${escapeHtml(dossier.summary.totalExposureUsd)}</div></div>
    </div>
  </section>

  <section class="section" id="sec-2-cells">
    <h2>Section 2. Industrial Robot Cells &amp; Warehouse AMR Fleets Commissioning Matrix</h2>
    <table>
      <thead>
        <tr><th>Cell / Fleet</th><th>Cell Code</th><th>Notified Body</th><th>Region</th><th>Safety Tier</th><th>Gate</th><th>Controls</th><th>Blockers</th><th>Exposure</th></tr>
      </thead>
      <tbody>${cellRows}</tbody>
    </table>
  </section>

  <section class="section" id="sec-3-safety-plcs">
    <h2>Section 3. Safety-PLC &amp; STO/SLS Air-Gap Registry (EU 2023/1230 §1.1.9)</h2>
    <table>
      <thead>
        <tr><th>Safety-PLC ID</th><th>Asset Name</th><th>PL / SIL</th><th>Safety Fieldbus</th><th>STO/SLS Isolation</th><th>Log Ret.</th><th>Status</th></tr>
      </thead>
      <tbody>${assetRows}</tbody>
    </table>
  </section>

  <section class="section" id="sec-4-audits-firmware">
    <h2>Section 4. ISO 10218 Validation Audits &amp; Signed Safety-PLC Firmware / AI Envelopes</h2>
    <table>
      <thead>
        <tr><th>Validation Audit</th><th>Notified Body</th><th>Recency</th><th>STO Red-Team</th><th>PFL / LiDAR</th><th>Module B</th><th>Status</th></tr>
      </thead>
      <tbody>${auditRows}</tbody>
    </table>
    <table>
      <thead>
        <tr><th>Record Type</th><th>Release Title</th><th>Version</th><th>PKI Signature</th><th>Checksum / Envelope</th><th>Status</th></tr>
      </thead>
      <tbody>${firmwareRows}</tbody>
    </table>
  </section>

  <section class="section" id="sec-5-incidents-partners-waivers">
    <h2>Section 5. 24h MSA/CRA Incidents, Robot OEM Partners &amp; Compensating Waivers</h2>
    <table>
      <thead>
        <tr><th>Incident Type</th><th>Title</th><th>Severity</th><th>24h MSA/CRA Deadline</th><th>MSA Ref</th><th>Status</th></tr>
      </thead>
      <tbody>${incidentRows}</tbody>
    </table>
    <table>
      <thead>
        <tr><th>Partner Organization</th><th>Category</th><th>Notified Body</th><th>IEC 62443</th><th>SBOM</th><th>Status</th></tr>
      </thead>
      <tbody>${vendorRows}</tbody>
    </table>
    <table>
      <thead>
        <tr><th>Control Code</th><th>Compensating Control</th><th>Expires At</th><th>Status</th></tr>
      </thead>
      <tbody>${waiverRows}</tbody>
    </table>
  </section>

  <section class="section" id="sec-6-vault-jwks-audit">
    <h2>Section 6. 10-Year Annex IV AES-256-GCM Vault, Active Ed25519 JWKS &amp; Audit Chain Seal</h2>
    <table>
      <thead>
        <tr><th>Vault ID</th><th>Technical File Title</th><th>Artifact Type</th><th>Retention</th><th>Hold</th><th>SHA-256 Prefix</th></tr>
      </thead>
      <tbody>${vaultRows}</tbody>
    </table>
    <table>
      <thead>
        <tr><th>Key ID (kid)</th><th>Algorithm</th><th>Status</th><th>Ed25519 Public Key (x)</th></tr>
      </thead>
      <tbody>${jwksRows}</tbody>
    </table>
    <div class="seal">
      <strong>Tamper-Evident SHA-256 Audit Chain:</strong> ${escapeHtml(dossier.auditIntegrity.valid ? 'VERIFIED INTACT' : 'BROKEN')}
      | <strong>Entries:</strong> ${escapeHtml(String(dossier.auditIntegrity.count))}
      | <strong>Head Hash:</strong> <code>${escapeHtml(dossier.auditIntegrity.headHash || 'GENESIS')}</code>
    </div>
  </section>
</body>
</html>`;
}

module.exports = {
  UTF8_BOM,
  DOSSIER_STYLE_SHA256,
  neutralizeFormulaCell,
  escapeCsvCell,
  buildBomCsvBuffer,
  escapeHtml,
  exportCellsCsv,
  exportSafetyAssetsCsv,
  exportFirmwareReleasesCsv,
  exportIncidentsCsv,
  buildRegulatoryDossierJson,
  buildRegulatoryDossierHtml,
};
