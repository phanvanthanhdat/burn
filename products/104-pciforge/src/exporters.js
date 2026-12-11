'use strict';

const { csvCell, escapeHtml } = require('./security');
const { compileAocDossier } = require('./pci-engine');
const { evaluatePciGate } = require('./compliance-engine');

const UTF8_BOM = '\uFEFF';

function exportControlsCsv(controls) {
  const header = ['ControlID', 'CDE_ID', 'Scope', 'ReqID', 'PrincipalReq', 'Title', 'March2025Mandate', 'Approach', 'Status', 'EvidenceRef', 'UpdatedAt'];
  const lines = [header.map(csvCell).join(',')];
  for (const c of controls) {
    lines.push([
      c.id,
      c.cdeId,
      c.cdeScope,
      c.reqId,
      c.principalReq,
      c.title,
      c.march2025Mandate ? 'YES' : 'NO',
      c.approach,
      c.status,
      c.evidenceRef || '',
      c.updatedAt,
    ].map(csvCell).join(','));
  }
  return UTF8_BOM + lines.join('\r\n');
}

function exportPaymentPagesCsv(pages) {
  const header = ['PageID', 'CDE_ID', 'PageName', 'PageURL', 'ScriptCount', 'CadenceDays', 'Status', 'AlertCount', 'LastCheckedAt', 'AttestedAt'];
  const lines = [header.map(csvCell).join(',')];
  for (const p of pages) {
    lines.push([
      p.id,
      p.cdeId,
      p.pageName,
      p.pageUrl,
      Array.isArray(p.authorizedScripts) ? p.authorizedScripts.length : 0,
      p.checkCadenceDays,
      p.status,
      p.lastEvaluation ? p.lastEvaluation.alertCount : 0,
      p.lastCheckedAt,
      p.attestedAt || '',
    ].map(csvCell).join(','));
  }
  return UTF8_BOM + lines.join('\r\n');
}

function exportScansCsv(scans) {
  const header = ['ScanID', 'CDE_ID', 'ScanType', 'Quarter', 'VendorName', 'ASVCertID', 'MaxCVSS', 'BlockingCount', 'Status', 'ScanDate', 'NextDueAt'];
  const lines = [header.map(csvCell).join(',')];
  for (const s of scans) {
    lines.push([
      s.id,
      s.cdeId,
      s.scanType,
      s.quarter,
      s.vendorName,
      s.asvCertificateId,
      s.evaluation ? s.evaluation.maxCvss : 0,
      s.evaluation ? s.evaluation.blockingCount : 0,
      s.status,
      s.scanDate,
      s.evaluation ? s.evaluation.nextDueAt : '',
    ].map(csvCell).join(','));
  }
  return UTF8_BOM + lines.join('\r\n');
}

function exportTrasCsv(tras) {
  const header = ['TRA_ID', 'CDE_ID', 'TargetReq', 'Title', 'RiskTier', 'ProposedCadenceDays', 'ExposureUSD', 'Status', 'RemediationStatus', 'NextReviewAt'];
  const lines = [header.map(csvCell).join(',')];
  for (const t of tras) {
    lines.push([
      t.id,
      t.cdeId,
      t.targetRequirement,
      t.title,
      t.scoring ? t.scoring.tier : '',
      t.scoring ? t.scoring.proposedCadenceDays : '',
      t.scoring ? t.scoring.totalExposureUsd : '$0.00',
      t.status,
      t.remediationStatus,
      t.nextReviewAt,
    ].map(csvCell).join(','));
  }
  return UTF8_BOM + lines.join('\r\n');
}

function exportTpspsCsv(tpsps) {
  const header = ['TPSP_ID', 'CDE_ID', 'VendorName', 'Category', 'PCILevel', 'AOCExpiresAt', 'WrittenAck_12_8_2', 'Matrix_12_8_5', 'Status'];
  const lines = [header.map(csvCell).join(',')];
  for (const t of tpsps) {
    lines.push([
      t.id,
      t.cdeId,
      t.vendorName,
      t.serviceCategory,
      t.pciLevel,
      t.aocExpiresAt,
      t.writtenChdAcknowledgement ? 'YES' : 'NO',
      t.responsibilityMatrixDocumented ? 'YES' : 'NO',
      t.status,
    ].map(csvCell).join(','));
  }
  return UTF8_BOM + lines.join('\r\n');
}

function renderA4DossierHtml(state, cde) {
  const controls = (state.controls || []).filter((c) => c.cdeId === cde.id);
  const pages = (state.paymentPages || []).filter((p) => p.cdeId === cde.id);
  const scans = (state.scans || []).filter((s) => s.cdeId === cde.id);
  const tras = (state.tras || []).filter((t) => t.cdeId === cde.id);
  const tpsps = (state.tpsps || []).filter((t) => t.cdeId === cde.id);
  const waivers = (state.waivers || []).filter((w) => w.cdeId === cde.id);
  const dossier = compileAocDossier(cde, controls, pages, scans, tras, tpsps, waivers);
  const gate = evaluatePciGate(state, cde.id, { role: 'ADMIN', cdeScope: 'ALL' });

  const controlRows = controls
    .map(
      (c) => `<tr>
        <td>${escapeHtml(c.reqId)}</td>
        <td>${escapeHtml(c.title)}</td>
        <td>${c.march2025Mandate ? 'March 2025' : 'Core v4.0.1'}</td>
        <td>${escapeHtml(c.approach)}</td>
        <td><strong>${escapeHtml(c.status)}</strong></td>
        <td>${escapeHtml(c.evidenceRef || '—')}</td>
      </tr>`
    )
    .join('\n');

  const pageRows = pages
    .map(
      (p) => `<tr>
        <td>${escapeHtml(p.pageName)}</td>
        <td>${escapeHtml(p.pageUrl)}</td>
        <td>${escapeHtml(String((p.authorizedScripts || []).length))}</td>
        <td>${escapeHtml(p.status)}</td>
        <td>${escapeHtml(p.lastCheckedAt || '—')}</td>
      </tr>`
    )
    .join('\n');

  const scanRows = scans
    .map(
      (s) => `<tr>
        <td>${escapeHtml(s.quarter)}</td>
        <td>${escapeHtml(s.scanType)}</td>
        <td>${escapeHtml(s.vendorName)}</td>
        <td>${escapeHtml(String(s.evaluation ? s.evaluation.maxCvss : 0))}</td>
        <td><strong>${escapeHtml(s.status)}</strong></td>
      </tr>`
    )
    .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>PCI-DSS v4.0.1 AOC &amp; ROC Dossier — ${escapeHtml(cde.name)}</title>
<style>
  @page { size: A4; margin: 16mm; }
  body { font-family: system-ui, -apple-system, Segoe UI, sans-serif; color: #0f172a; font-size: 12px; line-height: 1.45; margin: 24px; }
  h1 { font-size: 20px; margin: 0 0 6px; color: #0b3a66; }
  h2 { font-size: 14px; margin: 18px 0 8px; border-bottom: 1px solid #cbd5e1; padding-bottom: 4px; color: #0b3a66; }
  .meta { display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px; background: #f8fafc; border: 1px solid #e2e8f0; padding: 10px; border-radius: 6px; }
  .kpi { font-weight: 700; color: #0f172a; }
  table { width: 100%; border-collapse: collapse; margin-top: 6px; }
  th, td { border: 1px solid #cbd5e1; padding: 5px 6px; text-align: left; font-size: 11px; }
  th { background: #f1f5f9; }
  .digest { font-family: ui-monospace, Consolas, monospace; font-size: 10px; word-break: break-all; background: #f8fafc; padding: 8px; border: 1px solid #cbd5e1; }
</style>
</head>
<body>
  <h1>PCI-DSS v4.0.1 ROC / SAQ Attestation of Compliance (AOC) Dossier</h1>
  <p>Generated by <strong>PCIForge</strong> | Schema: ${escapeHtml(dossier.schema)} | Timestamp: ${escapeHtml(dossier.generatedAt)}</p>
  <div class="meta">
    <div>CDE Environment: <span class="kpi">${escapeHtml(cde.name)}</span></div>
    <div>MID / Acquirer BIN: <span class="kpi">${escapeHtml(cde.mid)} / ${escapeHtml(cde.acquirerBin)}</span></div>
    <div>Validation Instrument: <span class="kpi">${escapeHtml(cde.classification.validationInstrument)}</span></div>
    <div>PCI Gate Decision: <span class="kpi">${escapeHtml(gate.decision)}</span></div>
    <div>Overall / March 2025 Readiness: <span class="kpi">${escapeHtml(dossier.readiness.readinessPct)}% / ${escapeHtml(dossier.readiness.march2025Pct)}%</span></div>
    <div>AOC Status: <span class="kpi">${escapeHtml(cde.aocStatus)}</span></div>
  </div>

  <h2>1. Req. 6.4.3 &amp; 11.6.1 Payment-Page Script Integrity &amp; E-Skimming Guard</h2>
  <table>
    <thead><tr><th>Checkout Page</th><th>URL</th><th>Authorized Scripts</th><th>Status</th><th>Last Checked</th></tr></thead>
    <tbody>${pageRows || '<tr><td colspan="5">No payment pages registered</td></tr>'}</tbody>
  </table>

  <h2>2. Req. 11.3.2 Quarterly ASV Scans &amp; Req. 11.4 Penetration Testing</h2>
  <table>
    <thead><tr><th>Quarter</th><th>Scan Type</th><th>ASV / Pentest Vendor</th><th>Max CVSS</th><th>Status</th></tr></thead>
    <tbody>${scanRows || '<tr><td colspan="5">No scans recorded</td></tr>'}</tbody>
  </table>

  <h2>3. PCI-DSS v4.0.1 24-Control Requirement Matrix</h2>
  <table>
    <thead><tr><th>Req.</th><th>Control Description</th><th>Mandate</th><th>Approach</th><th>Status</th><th>Evidence Ref</th></tr></thead>
    <tbody>${controlRows}</tbody>
  </table>

  <h2>4. Cryptographic Integrity &amp; Ed25519 Attestation</h2>
  <div class="digest">Canonical SHA-256 Digest: ${escapeHtml(dossier.canonicalDigest)}<br>Ed25519 AOC Certificate: ${escapeHtml(cde.aocCertificate || 'NOT_YET_CERTIFIED')}</div>
</body>
</html>`;
}

function renderPrometheusMetrics(state) {
  const cdes = state.cdes || [];
  const controls = state.controls || [];
  const pages = state.paymentPages || [];
  const scans = state.scans || [];
  const tras = state.tras || [];
  const tpsps = state.tpsps || [];
  const vaultDocs = (state.vault && state.vault.documents) || [];

  const metControls = controls.filter((c) => c.status === 'IN_PLACE' || c.status === 'NOT_APPLICABLE').length;
  const tamperPages = pages.filter((p) => p.lastEvaluation && p.lastEvaluation.status === 'TAMPER_ALERT').length;
  const failingScans = scans.filter((s) => s.evaluation && !s.evaluation.passed).length;
  const frozen = state.governance && state.governance.acquirerFreeze && state.governance.acquirerFreeze.active ? 1 : 0;

  return [
    '# HELP pciforge_cdes_total Total registered Cardholder Data Environments (CDEs)',
    '# TYPE pciforge_cdes_total gauge',
    `pciforge_cdes_total ${cdes.length}`,
    '# HELP pciforge_controls_met_total Total PCI-DSS v4.0.1 controls IN_PLACE or NOT_APPLICABLE',
    '# TYPE pciforge_controls_met_total gauge',
    `pciforge_controls_met_total ${metControls}`,
    '# HELP pciforge_controls_total Total tracked PCI-DSS v4.0.1 controls',
    '# TYPE pciforge_controls_total gauge',
    `pciforge_controls_total ${controls.length}`,
    '# HELP pciforge_payment_pages_tamper_alerts Payment pages with active Req 6.4.3/11.6.1 tamper alerts',
    '# TYPE pciforge_payment_pages_tamper_alerts gauge',
    `pciforge_payment_pages_tamper_alerts ${tamperPages}`,
    '# HELP pciforge_asv_scans_failed_total Failing or expired ASV/pentest scans',
    '# TYPE pciforge_asv_scans_failed_total gauge',
    `pciforge_asv_scans_failed_total ${failingScans}`,
    '# HELP pciforge_tras_total Total Req 12.3.1 Targeted Risk Analyses',
    '# TYPE pciforge_tras_total gauge',
    `pciforge_tras_total ${tras.length}`,
    '# HELP pciforge_tpsps_total Total Req 12.8 Third-Party Service Providers',
    '# TYPE pciforge_tpsps_total gauge',
    `pciforge_tpsps_total ${tpsps.length}`,
    '# HELP pciforge_vault_documents_total Total AES-256-GCM QSA evidence vault documents',
    '# TYPE pciforge_vault_documents_total gauge',
    `pciforge_vault_documents_total ${vaultDocs.length}`,
    '# HELP pciforge_acquirer_freeze_active Whether global Card-Brand PFI/Acquirer Freeze is active (1=active)',
    '# TYPE pciforge_acquirer_freeze_active gauge',
    `pciforge_acquirer_freeze_active ${frozen}`,
    '',
  ].join('\n');
}

module.exports = {
  exportControlsCsv,
  exportPaymentPagesCsv,
  exportScansCsv,
  exportTrasCsv,
  exportTpspsCsv,
  renderA4DossierHtml,
  renderPrometheusMetrics,
};
