'use strict';

const { evaluateMarketGate } = require('./passport-engine');
const { canAccessRegion } = require('./security');

const UTF8_BOM = '\uFEFF';

function neutralizeFormulaCell(val) {
  const s = String(val ?? '');
  if (/^[=+\-@\t\r]/.test(s)) {
    return `'${s}`;
  }
  return s;
}

function csvCell(val) {
  const safe = neutralizeFormulaCell(val);
  if (/[",\r\n]/.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

function toBomCsv(headers, rows) {
  const lines = [headers.map(csvCell).join(',')];
  for (const row of rows) {
    lines.push(row.map(csvCell).join(','));
  }
  return UTF8_BOM + lines.join('\r\n') + '\r\n';
}

function escapeHtml(val) {
  return String(val ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function exportPassportsCsv(state, actor) {
  const visible = (state.batteries || []).filter((b) => canAccessRegion(actor, b.regionCode));
  const headers = [
    'UBI',
    'Model',
    'Manufacturer',
    'Category',
    'Chemistry',
    'Region',
    'Capacity_kWh',
    'GTIN14',
    'Carbon_Class',
    'Carbon_kgCO2e_kWh',
    'SoH_pct',
    'Lifecycle_Status',
    'Market_Gate',
    'Passport_Status',
  ];
  const rows = visible.map((b) => {
    const g = evaluateMarketGate(state, b);
    return [
      b.ubi,
      b.modelName,
      b.manufacturerName,
      b.category,
      b.chemistry,
      b.regionCode,
      b.ratedCapacityKwh,
      b.gtin14,
      g.carbonClass || 'N/A',
      g.intensityKgPerKwh || 'N/A',
      (b.bmsTelemetry.sohBps / 100).toFixed(2),
      b.bmsTelemetry.status,
      g.gateStatus,
      g.passportStatus,
    ];
  });
  return toBomCsv(headers, rows);
}

function exportCarbonCsv(state, actor) {
  const visible = (state.carbonDeclarations || []).filter((d) => canAccessRegion(actor, d.regionCode));
  const headers = [
    'Declaration_ID',
    'UBI',
    'Region',
    'Methodology',
    'RawMaterial_g',
    'Manufacturing_g',
    'Distribution_g',
    'EndOfLife_g',
    'Total_g',
    'Intensity_kgCO2e_kWh',
    'Performance_Class',
    'Status',
  ];
  const rows = visible.map((d) => [
    d.id,
    d.ubi,
    d.regionCode,
    d.methodology,
    d.stagesGrams.rawMaterialGrams,
    d.stagesGrams.manufacturingGrams,
    d.stagesGrams.distributionGrams,
    d.stagesGrams.endOfLifeGrams,
    d.totalLifecycleGrams,
    d.intensityKgPerKwh,
    d.performanceClass,
    d.status,
  ]);
  return toBomCsv(headers, rows);
}

function exportRecycledCsv(state, actor) {
  const visible = (state.recycledDeclarations || []).filter((d) => canAccessRegion(actor, d.regionCode));
  const headers = [
    'Declaration_ID',
    'UBI',
    'Region',
    'Phase',
    'Cobalt_pct',
    'Lead_pct',
    'Lithium_pct',
    'Nickel_pct',
    'Compliant',
    'Status',
  ];
  const rows = visible.map((d) => [
    d.id,
    d.ubi,
    d.regionCode,
    d.phase,
    d.metals.cobalt.present ? d.metals.cobalt.sharePct : 'N/A',
    d.metals.lead.present ? d.metals.lead.sharePct : 'N/A',
    d.metals.lithium.present ? d.metals.lithium.sharePct : 'N/A',
    d.metals.nickel.present ? d.metals.nickel.sharePct : 'N/A',
    d.compliant ? 'YES' : 'NO',
    d.status,
  ]);
  return toBomCsv(headers, rows);
}

function exportDinSpec99100JsonLd(state, batteryIdOrUbi) {
  const battery = (state.batteries || []).find((b) => b.id === batteryIdOrUbi || b.ubi === batteryIdOrUbi);
  if (!battery) {
    const err = new Error('Battery not found');
    err.status = 404;
    err.code = 'BATTERY_NOT_FOUND';
    throw err;
  }
  const carbon = (state.carbonDeclarations || []).filter((d) => d.batteryId === battery.id).slice(-1)[0] || null;
  const recycled = (state.recycledDeclarations || []).filter((d) => d.batteryId === battery.id).slice(-1)[0] || null;
  const passport = (state.passports || []).filter((p) => p.batteryId === battery.id).slice(-1)[0] || null;
  const gate = evaluateMarketGate(state, battery);

  return {
    '@context': [
      'https://www.w3.org/2018/credentials/v1',
      'https://w3id.org/din-spec-99100/battery-passport/v1',
    ],
    type: ['DigitalBatteryPassport', 'EU2023_1542_AnnexXIII'],
    id: battery.gs1DigitalLink,
    uniqueBatteryIdentifier: battery.ubi,
    gtin14: battery.gtin14,
    serialNumber: battery.serialNumber,
    batchNumber: battery.batchNumber,
    generalProductInformation: {
      modelName: battery.modelName,
      manufacturerName: battery.manufacturerName,
      manufacturerEori: battery.manufacturerEori,
      manufacturingPlant: battery.manufacturingPlant,
      manufacturingDate: battery.manufacturingDate,
      batteryCategory: battery.category,
      batteryChemistry: battery.chemistry,
      ratedCapacityWh: battery.ratedCapacityWh,
      nominalVoltageMv: battery.nominalVoltageMv,
      massGrams: battery.massGrams,
      hazardousSubstances: battery.hazardous,
    },
    carbonFootprintDeclaration: carbon
      ? {
          article: 'EU 2023/1542 Art. 7',
          methodology: carbon.methodology,
          intensityGramsPerKwh: carbon.intensityGramsPerKwh,
          intensityKgPerKwh: carbon.intensityKgPerKwh,
          performanceClass: carbon.performanceClass,
          stageSharesBps: carbon.stageSharesBps,
          status: carbon.status,
          certificateToken: carbon.certificate?.token || null,
        }
      : null,
    recycledContentDeclaration: recycled
      ? {
          article: 'EU 2023/1542 Art. 8',
          phase: recycled.phase,
          metals: recycled.metals,
          status: recycled.status,
          certificateToken: recycled.certificate?.token || null,
        }
      : null,
    performanceAndDurability: battery.bmsTelemetry,
    supplyChainDueDiligence: battery.dueDiligence,
    euConformity: {
      euDocReference: passport?.euDocReference || null,
      passportStatus: passport?.status || 'NOT_COMPILED',
      marketGateStatus: gate.gateStatus,
      certificateToken: passport?.certificate?.token || null,
    },
    exportedAt: new Date().toISOString(),
  };
}

function exportEuDocHtml(state, actor, reportingYear = 2026) {
  const yr = Number(reportingYear || 2026);
  const visible = (state.batteries || []).filter((b) => (!yr || b.reportingYear === yr) && canAccessRegion(actor, b.regionCode));
  const rowsHtml = visible
    .map((b) => {
      const g = evaluateMarketGate(state, b);
      const blockers = g.blockers.map((x) => x.code).join(', ') || 'NONE';
      return `<tr>
        <td>${escapeHtml(b.ubi)}</td>
        <td>${escapeHtml(b.modelName)}</td>
        <td>${escapeHtml(b.category)} / ${escapeHtml(b.chemistry)}</td>
        <td>${escapeHtml(b.ratedCapacityKwh)} kWh</td>
        <td>${escapeHtml(g.carbonClass || 'N/A')} (${escapeHtml(g.intensityKgPerKwh || 'N/A')} kg/kWh)</td>
        <td>${escapeHtml((b.bmsTelemetry.sohBps / 100).toFixed(1))}% (${escapeHtml(b.bmsTelemetry.status)})</td>
        <td>${escapeHtml(g.gateStatus)}</td>
        <td>${escapeHtml(blockers)}</td>
      </tr>`;
    })
    .join('\n');

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>BatteryForge EU 2023/1542 Declaration of Conformity &amp; Passport Dossier (${escapeHtml(yr)})</title>
  <link rel="stylesheet" href="/styles.css">
</head>
<body class="print-doc">
  <header class="print-header">
    <h1>EU Battery Regulation (EU 2023/1542) — Digital Battery Passport &amp; DoC Dossier</h1>
    <p>Reporting Year: ${escapeHtml(yr)} | Generated: ${escapeHtml(new Date().toISOString())} | Scope: ${escapeHtml(actor?.regionScope || 'GLOBAL')}</p>
  </header>
  <main>
    <table class="data-table">
      <thead>
        <tr>
          <th>UBI</th>
          <th>Model</th>
          <th>Category / Chem</th>
          <th>Capacity</th>
          <th>Art. 7 Carbon</th>
          <th>Art. 14 BMS SoH</th>
          <th>Market Gate</th>
          <th>Blockers</th>
        </tr>
      </thead>
      <tbody>
        ${rowsHtml}
      </tbody>
    </table>
  </main>
</body>
</html>`;
}

module.exports = {
  UTF8_BOM,
  neutralizeFormulaCell,
  exportPassportsCsv,
  exportCarbonCsv,
  exportRecycledCsv,
  exportDinSpec99100JsonLd,
  exportEuDocHtml,
};
