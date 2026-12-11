'use strict';

const { canAccessRegion } = require('./security');
const { compileTracesGeoJson } = require('./geo-engine');
const { formatGramsAsKg, evaluateCustomsGate } = require('./dds-engine');

const UTF8_BOM = Buffer.from([0xef, 0xbb, 0xbf]);

function csvSafeCell(value) {
  let s = String(value ?? '');
  if (/^[=+\-@\t\r]/.test(s)) {
    s = `'${s}`;
  }
  if (/[",\r\n]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

function buildCsvBuffer(headers, rows) {
  const lines = [headers.map(csvSafeCell).join(',')];
  for (const r of rows) {
    lines.push(r.map(csvSafeCell).join(','));
  }
  return Buffer.concat([UTF8_BOM, Buffer.from(`${lines.join('\r\n')}\r\n`, 'utf8')]);
}

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function escapeXml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function exportShipmentsCsv(state, actor, reportingYear = 2026) {
  const yr = Number(reportingYear || 2026);
  const shipments = (state.shipments || []).filter(
    (s) => Number(s.reportingYear) === yr && canAccessRegion(actor, s.regionCode)
  );
  const headers = [
    'ShipmentRef',
    'Region',
    'ReportingYear',
    'Commodity',
    'HSCode',
    'ScientificName',
    'NetMassKg',
    'OperatorEORI',
    'CustomsGate',
    'TracesRefNumber',
    'RiskScore',
    'RiskConclusion',
    'Description',
  ];
  const rows = shipments.map((s) => {
    const gate = evaluateCustomsGate(state, s.shipmentRef, yr);
    return [
      s.shipmentRef,
      s.regionCode,
      s.reportingYear,
      s.commodity,
      s.hsCode,
      s.scientificName || '',
      formatGramsAsKg(s.netMassGrams),
      s.operatorEori || '',
      gate.gateStatus,
      gate.tracesReferenceNumber || '',
      gate.riskScore,
      gate.riskConclusion,
      s.description || '',
    ];
  });
  return buildCsvBuffer(headers, rows);
}

function exportPlotsCsv(state, actor) {
  const plots = (state.plots || []).filter((p) => canAccessRegion(actor, p.regionCode));
  const headers = [
    'PlotCode',
    'Name',
    'Region',
    'Country',
    'Subnational',
    'Commodity',
    'GeometryType',
    'GeodesicAreaHa',
    'MaxYieldCapacityKg',
    'Post2020CanopyLossBps',
    'GeoValid',
    'DeforestationFree',
    'Status',
    'LandTitleRef',
  ];
  const rows = plots.map((p) => [
    p.plotCode,
    p.name,
    p.regionCode,
    p.countryCode,
    p.subnationalCode || '',
    p.commodity,
    p.geometry?.type || '',
    p.validation?.areaHectaresDisplay || '0.0000',
    formatGramsAsKg(p.maxHarvestCapacityGrams || '0'),
    p.canopyLossPost2020Bps || 0,
    p.validation?.valid ? 'YES' : 'NO',
    p.cutoffEvaluation?.deforestationFree ? 'YES' : 'NO',
    p.status,
    p.legality?.landTitleRef || '',
  ]);
  return buildCsvBuffer(headers, rows);
}

function exportDdsCsv(state, actor, reportingYear = 2026) {
  const yr = Number(reportingYear || 2026);
  const ddsList = (state.ddsStatements || []).filter(
    (d) => Number(d.reportingYear) === yr && canAccessRegion(actor, d.regionCode)
  );
  const headers = [
    'DdsId',
    'TracesReferenceNumber',
    'VerificationNumber',
    'ShipmentRef',
    'Region',
    'Commodity',
    'HSCode',
    'OperatorEORI',
    'NetMassKg',
    'DueDiligencePath',
    'Status',
    'PayloadSha256',
    'CertifiedBy',
  ];
  const rows = ddsList.map((d) => [
    d.id,
    d.referenceNumber,
    d.verificationNumber,
    d.shipmentRef,
    d.regionCode,
    d.commodity,
    d.hsCode,
    d.operatorEori,
    d.netMassKg,
    d.dueDiligencePath,
    d.status,
    d.payloadSha256,
    d.certifiedBy || '',
  ]);
  return buildCsvBuffer(headers, rows);
}

function exportDdsXml(dds) {
  const features = dds.annex2Payload?.geoJsonFeatureCollection?.features || [];
  const plotsXml = features
    .map(
      (f) =>
        `    <ProductionPlace id="${escapeXml(f.id)}"><Name>${escapeXml(f.properties.ProductionPlace)}</Name><Country>${escapeXml(f.properties.ProducerCountry)}</Country><AreaHectares>${escapeXml(f.properties.Area)}</AreaHectares><GeometryType>${escapeXml(f.geometry?.type)}</GeometryType></ProductionPlace>`
    )
    .join('\n');

  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<DueDiligenceStatement xmlns="urn:eu:ec:traces:eudr:dds:v1.2" regulation="EU-2023-1115">',
    `  <ReferenceNumber>${escapeXml(dds.referenceNumber)}</ReferenceNumber>`,
    `  <VerificationNumber>${escapeXml(dds.verificationNumber)}</VerificationNumber>`,
    `  <Status>${escapeXml(dds.status)}</Status>`,
    `  <DueDiligencePath>${escapeXml(dds.dueDiligencePath)}</DueDiligencePath>`,
    '  <Operator>',
    `    <Name>${escapeXml(dds.operatorName)}</Name>`,
    `    <EORI>${escapeXml(dds.operatorEori)}</EORI>`,
    '  </Operator>',
    '  <Commodity>',
    `    <Type>${escapeXml(dds.commodity)}</Type>`,
    `    <HSCode>${escapeXml(dds.hsCode)}</HSCode>`,
    `    <NetMassKg>${escapeXml(dds.netMassKg)}</NetMassKg>`,
    `    <ShipmentRef>${escapeXml(dds.shipmentRef)}</ShipmentRef>`,
    '  </Commodity>',
    '  <Declarations>',
    '    <DeforestationFreePost2020>true</DeforestationFreePost2020>',
    '    <LegalityCompliant>true</LegalityCompliant>',
    `    <PayloadSha256>${escapeXml(dds.payloadSha256)}</PayloadSha256>`,
    '  </Declarations>',
    '  <ProductionPlaces>',
    plotsXml,
    '  </ProductionPlaces>',
    '</DueDiligenceStatement>',
  ].join('\n');
}

function exportGeoJsonBuffer(state, actor, shipmentId = null) {
  let plots = (state.plots || []).filter((p) => canAccessRegion(actor, p.regionCode));
  if (shipmentId) {
    const sh = (state.shipments || []).find((s) => s.id === shipmentId || s.shipmentRef === shipmentId);
    if (sh && canAccessRegion(actor, sh.regionCode)) {
      const ids = new Set((sh.plotAllocations || []).map((a) => a.plotId));
      plots = plots.filter((p) => ids.has(p.id));
    } else {
      plots = [];
    }
  }
  const fc = compileTracesGeoJson(plots);
  return Buffer.from(JSON.stringify(fc, null, 2), 'utf8');
}

function exportAuditPackHtml(state, actor, reportingYear = 2026) {
  const yr = Number(reportingYear || 2026);
  const shipments = (state.shipments || []).filter(
    (s) => Number(s.reportingYear) === yr && canAccessRegion(actor, s.regionCode)
  );
  const plots = (state.plots || []).filter((p) => canAccessRegion(actor, p.regionCode));
  const ddsList = (state.ddsStatements || []).filter(
    (d) => Number(d.reportingYear) === yr && canAccessRegion(actor, d.regionCode)
  );

  const shipmentRows = shipments
    .map((s) => {
      const gate = evaluateCustomsGate(state, s.shipmentRef, yr);
      return `<tr><td>${escapeHtml(s.shipmentRef)}</td><td>${escapeHtml(s.regionCode)}</td><td>${escapeHtml(s.commodity)}</td><td>${escapeHtml(s.hsCode)}</td><td>${escapeHtml(formatGramsAsKg(s.netMassGrams))} kg</td><td>${escapeHtml(gate.gateStatus)}</td><td>${escapeHtml(gate.tracesReferenceNumber || 'PENDING')}</td><td>${escapeHtml(s.description)}</td></tr>`;
    })
    .join('');

  const plotRows = plots
    .map(
      (p) =>
        `<tr><td>${escapeHtml(p.plotCode)}</td><td>${escapeHtml(p.name)}</td><td>${escapeHtml(p.countryCode)}</td><td>${escapeHtml(p.commodity)}</td><td>${escapeHtml(p.validation?.areaHectaresDisplay || '0.0000')} ha</td><td>${escapeHtml(p.cutoffEvaluation?.deforestationFree ? 'CLEAR' : 'ALERT')}</td><td>${escapeHtml(p.status)}</td></tr>`
    )
    .join('');

  return [
    '<!DOCTYPE html>',
    '<html lang="en">',
    '<head>',
    '<meta charset="utf-8">',
    `<title>EUDRForge — EU 2023/1115 Due Diligence Audit Dossier (${escapeHtml(yr)})</title>`,
    '<link rel="stylesheet" href="/styles.css">',
    '</head>',
    '<body>',
    '<main>',
    `<h1>EUDRForge — EU 2023/1115 Deforestation Due Diligence Dossier (${escapeHtml(yr)})</h1>`,
    `<p>Generated for: ${escapeHtml(actor?.email || 'system')} | Scope: ${escapeHtml(actor?.regionScope || 'GLOBAL')} | Statutory Cut-Off: 2020-12-31</p>`,
    '<h2>1. Shipments &amp; EU Customs Release Gate Matrix</h2>',
    '<table><thead><tr><th>Shipment Ref</th><th>Region</th><th>Commodity</th><th>HS/CN</th><th>Net Mass</th><th>Customs Gate</th><th>TRACES NT Ref</th><th>Description</th></tr></thead>',
    `<tbody>${shipmentRows}</tbody></table>`,
    '<h2>2. Production Plots &amp; GeoJSON Cut-Off Traceability</h2>',
    '<table><thead><tr><th>Plot Code</th><th>Plot Name</th><th>Country</th><th>Commodity</th><th>Geodesic Area</th><th>Post-2020 Canopy</th><th>Status</th></tr></thead>',
    `<tbody>${plotRows}</tbody></table>`,
    `<p>Total TRACES NT DDS Filings in Scope: ${escapeHtml(ddsList.length)} | Certified: ${escapeHtml(ddsList.filter((d) => d.status === 'CERTIFIED').length)}</p>`,
    '</main>',
    '</body>',
    '</html>',
  ].join('\n');
}

module.exports = {
  csvSafeCell,
  escapeHtml,
  escapeXml,
  exportShipmentsCsv,
  exportPlotsCsv,
  exportDdsCsv,
  exportDdsXml,
  exportGeoJsonBuffer,
  exportAuditPackHtml,
};
