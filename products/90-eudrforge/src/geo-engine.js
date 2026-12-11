'use strict';

const { divRoundHalfUp, toBigIntInt } = require('./security');

// Official EU 2023/1115 Annex I — 7 Regulated Commodities & HS/CN Prefixes + Biological Max Yield Guard (kg/ha/yr)
const EUDR_COMMODITIES = {
  COFFEE: {
    code: 'COFFEE',
    name: 'Coffee',
    hsPrefixes: ['0901'],
    requiresScientificName: false,
    allowsPointOver4Ha: false,
    maxBiologicalYieldKgPerHa: 5500, // Even intensive irrigated Robusta rarely exceeds 5.5 t/ha green bean
  },
  COCOA: {
    code: 'COCOA',
    name: 'Cocoa',
    hsPrefixes: ['1801', '1802', '1803', '1804', '1805', '1806'],
    requiresScientificName: false,
    allowsPointOver4Ha: false,
    maxBiologicalYieldKgPerHa: 3500,
  },
  RUBBER: {
    code: 'RUBBER',
    name: 'Natural Rubber',
    hsPrefixes: ['4001', '4005', '4006', '4007', '4008', '4010', '4011', '4012', '4013', '4015', '4016', '4017'],
    requiresScientificName: false,
    allowsPointOver4Ha: false,
    maxBiologicalYieldKgPerHa: 3500,
  },
  WOOD: {
    code: 'WOOD',
    name: 'Wood & Timber Products',
    hsPrefixes: [
      '4401', '4402', '4403', '4404', '4405', '4406', '4407', '4408', '4409', '4410',
      '4411', '4412', '4413', '4414', '4415', '4416', '4417', '4418', '4419', '4420',
      '4421', '4701', '4702', '4703', '4704', '4705', '4706', '4801', '4802', '4803',
      '4804', '4805', '4806', '4807', '4808', '4809', '4810', '4811', '4812', '4813',
      '4814', '4816', '4817', '4818', '4819', '4820', '4821', '4822', '4823', '4901',
      '4902', '4903', '4904', '4905', '4906', '4907', '4908', '4909', '4910', '4911',
      '9401', '9403', '9406',
    ],
    requiresScientificName: true, // EUDR Art. 9(1)(a) mandates scientific name for wood
    allowsPointOver4Ha: false,
    maxBiologicalYieldKgPerHa: 450000, // Mature timber standing biomass harvest per ha
  },
  PALM_OIL: {
    code: 'PALM_OIL',
    name: 'Oil Palm',
    hsPrefixes: ['1511', '151321', '151329', '120710', '230660', '290545', '291570', '291590', '382311', '382312', '382313', '382319', '382370'],
    requiresScientificName: false,
    allowsPointOver4Ha: false,
    maxBiologicalYieldKgPerHa: 35000, // Fresh fruit bunches / crude palm oil
  },
  SOY: {
    code: 'SOY',
    name: 'Soya',
    hsPrefixes: ['1201', '120810', '1507', '2304'],
    requiresScientificName: false,
    allowsPointOver4Ha: false,
    maxBiologicalYieldKgPerHa: 6000,
  },
  CATTLE: {
    code: 'CATTLE',
    name: 'Cattle',
    hsPrefixes: ['0102', '0201', '0202', '0206', '160250', '4101', '4104', '4107'],
    requiresScientificName: false,
    allowsPointOver4Ha: true, // EUDR Art. 9(1)(d): single geolocation point suffices for cattle establishments
    maxBiologicalYieldKgPerHa: 12000,
  },
};

// WGS84 mean equatorial / authalic Earth radius in meters (Chamberlain & Duquette 2007 JPL spherical excess)
const WGS84_RADIUS_M = 6378137.0;
const DEG_TO_RAD = Math.PI / 180;
const FOUR_HECTARES_SQM = 40000n; // 4.0000 hectares = 40,000 m²

function validateEoriNumber(eori) {
  const raw = String(eori || '').trim().toUpperCase();
  if (!/^[A-Z]{2}[A-Z0-9]{4,15}$/.test(raw)) {
    return {
      valid: false,
      normalized: raw,
      code: 'INVALID_EORI_FORMAT',
      reason: 'EU EORI must begin with 2-letter ISO country code followed by 4-15 alphanumeric characters (e.g., DE123456789012345)',
    };
  }
  return { valid: true, normalized: raw, countryCode: raw.slice(0, 2) };
}

function validateCommodityAndHsCode(commodity, hsCode) {
  const commKey = String(commodity || '').trim().toUpperCase();
  const spec = EUDR_COMMODITIES[commKey];
  if (!spec) {
    return {
      valid: false,
      code: 'UNSUPPORTED_EUDR_COMMODITY',
      reason: `Commodity must be one of EU 2023/1115 Annex I: ${Object.keys(EUDR_COMMODITIES).join(', ')}`,
    };
  }
  const cleanHs = String(hsCode || '').replace(/[\s.-]/g, '');
  if (!/^\d{4,10}$/.test(cleanHs)) {
    return {
      valid: false,
      code: 'INVALID_HS_CODE_FORMAT',
      reason: 'HS/CN code must be 4 to 10 digits (e.g., 09011100)',
    };
  }
  const matched = spec.hsPrefixes.some((p) => cleanHs.startsWith(p));
  if (!matched) {
    return {
      valid: false,
      code: 'HS_CODE_COMMODITY_MISMATCH',
      reason: `HS/CN code ${cleanHs} is not in EUDR Annex I for commodity ${commKey}`,
    };
  }
  return { valid: true, commodity: commKey, hsCode: cleanHs, spec };
}

function countDecimalPlaces(val) {
  if (typeof val !== 'number' || !Number.isFinite(val)) return 0;
  const s = String(val);
  if (s.includes('e') || s.includes('E')) {
    const fixed = val.toFixed(10).replace(/0+$/, '');
    const dot = fixed.indexOf('.');
    return dot === -1 ? 0 : fixed.length - dot - 1;
  }
  const dot = s.indexOf('.');
  return dot === -1 ? 0 : s.length - dot - 1;
}

function ringSignedArea2D(ring) {
  // Shoelace formula in (lon, lat): > 0 => CCW (RFC 7946 exterior), < 0 => CW (RFC 7946 hole)
  let sum = 0;
  for (let i = 0; i < ring.length - 1; i++) {
    const [x1, y1] = ring[i];
    const [x2, y2] = ring[i + 1];
    sum += x1 * y2 - x2 * y1;
  }
  return sum / 2;
}

function ringGeodesicAreaSqm(ring) {
  // Chamberlain & Duquette (2007) JPL spherical polygon area on WGS84 sphere
  if (!Array.isArray(ring) || ring.length < 4) return 0;
  const n = ring.length - 1; // exclude duplicate closing vertex
  let total = 0;
  for (let i = 0; i < n; i++) {
    const prev = ring[(i - 1 + n) % n];
    const curr = ring[i];
    const next = ring[(i + 1) % n];
    const lonNext = next[0] * DEG_TO_RAD;
    const lonPrev = prev[0] * DEG_TO_RAD;
    const latCurr = curr[1] * DEG_TO_RAD;
    total += (lonNext - lonPrev) * Math.sin(latCurr);
  }
  return Math.abs((total * WGS84_RADIUS_M * WGS84_RADIUS_M) / 2);
}

function cross2D(ax, ay, bx, by, cx, cy) {
  return (bx - ax) * (cy - ay) - (by - ay) * (cx - ax);
}

function onSegment(ax, ay, bx, by, px, py) {
  const eps = 1e-12;
  return (
    px >= Math.min(ax, bx) - eps &&
    px <= Math.max(ax, bx) + eps &&
    py >= Math.min(ay, by) - eps &&
    py <= Math.max(ay, by) + eps
  );
}

function segmentsIntersect(p1, p2, p3, p4) {
  const [x1, y1] = p1;
  const [x2, y2] = p2;
  const [x3, y3] = p3;
  const [x4, y4] = p4;
  const eps = 1e-12;

  const d1 = cross2D(x3, y3, x4, y4, x1, y1);
  const d2 = cross2D(x3, y3, x4, y4, x2, y2);
  const d3 = cross2D(x1, y1, x2, y2, x3, y3);
  const d4 = cross2D(x1, y1, x2, y2, x4, y4);

  if (((d1 > eps && d2 < -eps) || (d1 < -eps && d2 > eps)) && ((d3 > eps && d4 < -eps) || (d3 < -eps && d4 > eps))) {
    return true;
  }
  if (Math.abs(d1) <= eps && onSegment(x3, y3, x4, y4, x1, y1)) return true;
  if (Math.abs(d2) <= eps && onSegment(x3, y3, x4, y4, x2, y2)) return true;
  if (Math.abs(d3) <= eps && onSegment(x1, y1, x2, y2, x3, y3)) return true;
  if (Math.abs(d4) <= eps && onSegment(x1, y1, x2, y2, x4, y4)) return true;
  return false;
}

function ringHasSelfIntersection(ring) {
  const edgeCount = ring.length - 1;
  for (let i = 0; i < edgeCount; i++) {
    const a1 = ring[i];
    const a2 = ring[i + 1];
    for (let j = i + 2; j < edgeCount; j++) {
      // Skip adjacent closing edge pair (edge 0 and last edge share vertex 0)
      if (i === 0 && j === edgeCount - 1) continue;
      const b1 = ring[j];
      const b2 = ring[j + 1];
      if (segmentsIntersect(a1, a2, b1, b2)) {
        return { intersects: true, edgeA: i, edgeB: j };
      }
    }
  }
  return { intersects: false };
}

function pointInRing(point, ring) {
  const [px, py] = point;
  let inside = false;
  for (let i = 0, j = ring.length - 1; i < ring.length; j = i++) {
    const [xi, yi] = ring[i];
    const [xj, yj] = ring[j];
    const intersect = yi > py !== yj > py && px < ((xj - xi) * (py - yi)) / (yj - yi) + xi;
    if (intersect) inside = !inside;
  }
  return inside;
}

function ringsOverlap(ringA, ringB) {
  // Check if any vertex of A is inside B or vice-versa, or any edges cross
  for (let i = 0; i < ringA.length - 1; i++) {
    if (pointInRing(ringA[i], ringB)) return true;
  }
  for (let i = 0; i < ringB.length - 1; i++) {
    if (pointInRing(ringB[i], ringA)) return true;
  }
  for (let i = 0; i < ringA.length - 1; i++) {
    for (let j = 0; j < ringB.length - 1; j++) {
      if (segmentsIntersect(ringA[i], ringA[i + 1], ringB[j], ringB[j + 1])) return true;
    }
  }
  return false;
}

function computeBoundingBoxAndCentroid(geometry) {
  let minLon = Infinity;
  let minLat = Infinity;
  let maxLon = -Infinity;
  let maxLat = -Infinity;
  let sumLon = 0;
  let sumLat = 0;
  let count = 0;

  const visitPos = (pos) => {
    const [lon, lat] = pos;
    if (lon < minLon) minLon = lon;
    if (lon > maxLon) maxLon = lon;
    if (lat < minLat) minLat = lat;
    if (lat > maxLat) maxLat = lat;
    sumLon += lon;
    sumLat += lat;
    count += 1;
  };

  if (geometry.type === 'Point') {
    visitPos(geometry.coordinates);
  } else if (geometry.type === 'Polygon') {
    const ext = geometry.coordinates[0] || [];
    for (let i = 0; i < Math.max(0, ext.length - 1); i++) visitPos(ext[i]);
  } else if (geometry.type === 'MultiPolygon') {
    for (const poly of geometry.coordinates || []) {
      const ext = poly[0] || [];
      for (let i = 0; i < Math.max(0, ext.length - 1); i++) visitPos(ext[i]);
    }
  }

  if (count === 0) return { bbox: null, centroid: null };
  return {
    bbox: [Number(minLon.toFixed(6)), Number(minLat.toFixed(6)), Number(maxLon.toFixed(6)), Number(maxLat.toFixed(6))],
    centroid: [Number((sumLon / count).toFixed(6)), Number((sumLat / count).toFixed(6))],
  };
}

function validateCoordinate(pos, errors, context, minDecimals = 6) {
  if (!Array.isArray(pos) || pos.length < 2) {
    errors.push({ code: 'INVALID_COORDINATE_TUPLE', message: `${context}: coordinate must be [lon, lat]` });
    return false;
  }
  const [lon, lat] = pos;
  if (typeof lon !== 'number' || typeof lat !== 'number' || !Number.isFinite(lon) || !Number.isFinite(lat)) {
    errors.push({ code: 'NON_NUMERIC_COORDINATE', message: `${context}: lon/lat must be finite numbers` });
    return false;
  }
  if (pos.length > 2) {
    errors.push({ code: 'ALTITUDE_NOT_ALLOWED_TRACES', message: `${context}: EC TRACES NT GeoJSON requires 2D [lon, lat] without Z altitude` });
    return false;
  }
  if (lon < -180 || lon > 180 || lat < -90 || lat > 90) {
    errors.push({ code: 'WGS84_BOUNDS_EXCEEDED', message: `${context}: [${lon}, ${lat}] outside WGS84 EPSG:4326 bounds` });
    return false;
  }
  if (minDecimals > 0 && (countDecimalPlaces(lon) < minDecimals || countDecimalPlaces(lat) < minDecimals)) {
    errors.push({
      code: 'INSUFFICIENT_COORDINATE_PRECISION',
      message: `${context}: [${lon}, ${lat}] has fewer than ${minDecimals} decimal places required by EC TRACES NT`,
    });
    return false;
  }
  return true;
}

function validateLinearRing(ring, isExterior, ringLabel, errors, warnings, minDecimals = 6) {
  if (!Array.isArray(ring) || ring.length < 4) {
    errors.push({ code: 'RING_TOO_FEW_POINTS', message: `${ringLabel}: linear ring must contain at least 4 coordinates` });
    return 0;
  }
  let coordsOk = true;
  for (let i = 0; i < ring.length; i++) {
    if (!validateCoordinate(ring[i], errors, `${ringLabel}[${i}]`, minDecimals)) {
      coordsOk = false;
    }
  }
  if (!coordsOk) return 0;

  const first = ring[0];
  const last = ring[ring.length - 1];
  if (first[0] !== last[0] || first[1] !== last[1]) {
    errors.push({
      code: 'POLYGON_RING_UNCLOSED',
      message: `${ringLabel}: first and last coordinates must match exactly to close ring`,
    });
    return 0;
  }

  for (let i = 0; i < ring.length - 1; i++) {
    if (ring[i][0] === ring[i + 1][0] && ring[i][1] === ring[i + 1][1]) {
      errors.push({
        code: 'DUPLICATE_CONSECUTIVE_VERTEX',
        message: `${ringLabel}: consecutive duplicate vertex at index ${i}`,
      });
      return 0;
    }
  }

  const selfCheck = ringHasSelfIntersection(ring);
  if (selfCheck.intersects) {
    errors.push({
      code: 'POLYGON_SELF_INTERSECTION',
      message: `${ringLabel}: self-intersecting edges (${selfCheck.edgeA} x ${selfCheck.edgeB}) violate RFC 7946 / TRACES NT`,
    });
  }

  const signed2D = ringSignedArea2D(ring);
  if (Math.abs(signed2D) < 1e-14) {
    errors.push({ code: 'ZERO_AREA_POLYGON', message: `${ringLabel}: degenerate zero-area sliver polygon` });
    return 0;
  }

  if (isExterior && signed2D < 0) {
    errors.push({
      code: 'INVALID_WINDING_ORDER',
      message: `${ringLabel}: RFC 7946 exterior ring must be counter-clockwise (right-hand rule)`,
    });
  } else if (!isExterior && signed2D > 0) {
    errors.push({
      code: 'INVALID_HOLE_WINDING_ORDER',
      message: `${ringLabel}: RFC 7946 interior hole ring must be clockwise`,
    });
  }

  const area = ringGeodesicAreaSqm(ring);
  if (area < 1) {
    warnings.push({ code: 'TINY_PLOT_AREA', message: `${ringLabel}: computed area is less than 1 m²` });
  }
  return area;
}

function validatePlotGeoJson(geometry, options = {}) {
  const errors = [];
  const warnings = [];
  const commodity = String(options.commodity || 'COFFEE').toUpperCase();
  const commSpec = EUDR_COMMODITIES[commodity] || EUDR_COMMODITIES.COFFEE;
  const minDecimals = options.minDecimals !== undefined ? Number(options.minDecimals) : 6;
  const declaredAreaSqm =
    options.declaredAreaSqm !== undefined && options.declaredAreaSqm !== null
      ? toBigIntInt(options.declaredAreaSqm, 'declaredAreaSqm')
      : null;

  if (!geometry || typeof geometry !== 'object' || !geometry.type || !geometry.coordinates) {
    return {
      valid: false,
      geometryType: null,
      geodesicAreaSqm: '0',
      areaHectaresBps: '0',
      areaHectaresDisplay: '0.0000',
      bbox: null,
      centroid: null,
      protectedZonesHit: [],
      errors: [{ code: 'MISSING_GEOJSON_GEOMETRY', message: 'GeoJSON geometry with type and coordinates is required' }],
      warnings: [],
    };
  }

  const allowedTypes = new Set(['Point', 'Polygon', 'MultiPolygon']);
  if (!allowedTypes.has(geometry.type)) {
    return {
      valid: false,
      geometryType: geometry.type,
      geodesicAreaSqm: '0',
      areaHectaresBps: '0',
      areaHectaresDisplay: '0.0000',
      bbox: null,
      centroid: null,
      protectedZonesHit: [],
      errors: [
        {
          code: 'UNSUPPORTED_GEOJSON_TYPE',
          message: `EC TRACES NT only accepts Point, Polygon, or MultiPolygon (received ${geometry.type})`,
        },
      ],
      warnings: [],
    };
  }

  let computedAreaSqmFloat = 0;
  let exteriorRings = [];

  if (geometry.type === 'Point') {
    validateCoordinate(geometry.coordinates, errors, 'Point', minDecimals);
    // EUDR Art. 9(1)(d): plots > 4 ha MUST be Polygon/MultiPolygon except Cattle establishments
    if (declaredAreaSqm !== null && declaredAreaSqm > FOUR_HECTARES_SQM && !commSpec.allowsPointOver4Ha) {
      errors.push({
        code: 'POINT_FORBIDDEN_OVER_4HA',
        message: `EUDR Art. 9(1)(d) requires a Polygon for plots exceeding 4.0000 ha (declared ${Number(declaredAreaSqm) / 10000} ha for ${commodity})`,
      });
    }
    computedAreaSqmFloat = declaredAreaSqm !== null ? Number(declaredAreaSqm) : 10000; // default 1ha if Point w/o declared
  } else if (geometry.type === 'Polygon') {
    if (!Array.isArray(geometry.coordinates) || geometry.coordinates.length === 0) {
      errors.push({ code: 'EMPTY_POLYGON_RINGS', message: 'Polygon must contain at least one exterior linear ring' });
    } else {
      const extArea = validateLinearRing(geometry.coordinates[0], true, 'Polygon.exterior', errors, warnings, minDecimals);
      exteriorRings.push(geometry.coordinates[0]);
      let holeArea = 0;
      for (let h = 1; h < geometry.coordinates.length; h++) {
        holeArea += validateLinearRing(geometry.coordinates[h], false, `Polygon.hole[${h}]`, errors, warnings, minDecimals);
      }
      computedAreaSqmFloat = Math.max(0, extArea - holeArea);
    }
  } else if (geometry.type === 'MultiPolygon') {
    if (!Array.isArray(geometry.coordinates) || geometry.coordinates.length === 0) {
      errors.push({ code: 'EMPTY_MULTIPOLYGON', message: 'MultiPolygon must contain at least one Polygon' });
    } else {
      for (let p = 0; p < geometry.coordinates.length; p++) {
        const poly = geometry.coordinates[p];
        if (!Array.isArray(poly) || poly.length === 0) {
          errors.push({ code: 'EMPTY_POLYGON_RINGS', message: `MultiPolygon[${p}] has no rings` });
          continue;
        }
        const extArea = validateLinearRing(poly[0], true, `MultiPolygon[${p}].exterior`, errors, warnings, minDecimals);
        exteriorRings.push(poly[0]);
        let holeArea = 0;
        for (let h = 1; h < poly.length; h++) {
          holeArea += validateLinearRing(poly[h], false, `MultiPolygon[${p}].hole[${h}]`, errors, warnings, minDecimals);
        }
        computedAreaSqmFloat += Math.max(0, extArea - holeArea);
      }
    }
  }

  const geodesicAreaSqm = BigInt(Math.round(computedAreaSqmFloat));
  // 1 hectare = 10,000 m². areaHectaresBps = exact 1/10,000 ha = 1 m²!
  // Wait: 1.0000 ha = 10,000 bps = 10,000 m²! So areaHectaresBps === geodesicAreaSqm!
  const areaHectaresBps = geodesicAreaSqm;
  const wholeHa = areaHectaresBps / 10000n;
  const fracHa = (areaHectaresBps % 10000n).toString().padStart(4, '0');
  const areaHectaresDisplay = `${wholeHa}.${fracHa}`;

  if (geometry.type !== 'Point' && declaredAreaSqm !== null && declaredAreaSqm > 0n && geodesicAreaSqm > 0n) {
    const diff = geodesicAreaSqm > declaredAreaSqm ? geodesicAreaSqm - declaredAreaSqm : declaredAreaSqm - geodesicAreaSqm;
    const diffBps = divRoundHalfUp(diff * 10000n, declaredAreaSqm);
    if (diffBps > 5000n) {
      errors.push({
        code: 'AREA_DISCREPANCY_CRITICAL',
        message: `Geodesic polygon area (${areaHectaresDisplay} ha) deviates >50% from declared area (${Number(declaredAreaSqm) / 10000} ha)`,
      });
    } else if (diffBps > 2000n) {
      warnings.push({
        code: 'AREA_DISCREPANCY_WARNING',
        message: `Geodesic polygon area (${areaHectaresDisplay} ha) deviates >20% from declared area`,
      });
    }
  }

  // Protected forest / conservation zone intersection check
  const protectedZonesHit = [];
  const protectedZones = Array.isArray(options.protectedZones) ? options.protectedZones : [];
  if (errors.length === 0 && protectedZones.length > 0) {
    for (const zone of protectedZones) {
      const zRing = zone.geometry?.coordinates?.[0];
      if (!Array.isArray(zRing) || zRing.length < 4) continue;
      let hit = false;
      if (geometry.type === 'Point') {
        hit = pointInRing(geometry.coordinates, zRing);
      } else {
        for (const ext of exteriorRings) {
          if (ringsOverlap(ext, zRing)) {
            hit = true;
            break;
          }
        }
      }
      if (hit) {
        protectedZonesHit.push({ id: zone.id, name: zone.name, countryCode: zone.countryCode, designation: zone.designation });
        errors.push({
          code: 'PROTECTED_FOREST_OVERLAP',
          message: `Plot geometry overlaps protected conservation area: ${zone.name} (${zone.designation})`,
        });
      }
    }
  }

  const { bbox, centroid } = errors.some((e) => e.code === 'NON_NUMERIC_COORDINATE' || e.code === 'INVALID_COORDINATE_TUPLE')
    ? { bbox: null, centroid: null }
    : computeBoundingBoxAndCentroid(geometry);

  return {
    valid: errors.length === 0,
    geometryType: geometry.type,
    geodesicAreaSqm: geodesicAreaSqm.toString(),
    areaHectaresBps: areaHectaresBps.toString(),
    areaHectaresDisplay,
    requiresPolygon: geodesicAreaSqm > FOUR_HECTARES_SQM && !commSpec.allowsPointOver4Ha,
    bbox,
    centroid,
    protectedZonesHit,
    errors,
    warnings,
  };
}

function compileTracesGeoJson(plots) {
  return {
    type: 'FeatureCollection',
    name: 'EUDR_TRACES_NT_ProductionPlaces',
    crs: {
      type: 'name',
      properties: { name: 'urn:ogc:def:crs:OGC:1.3:CRS84' },
    },
    features: (plots || []).map((p) => ({
      type: 'Feature',
      id: p.plotCode || p.id,
      properties: {
        ProductionPlace: p.name,
        ProducerCountry: p.countryCode,
        Commodity: p.commodity,
        Area: Number(p.validation?.areaHectaresDisplay || (Number(p.declaredAreaSqm || 0) / 10000).toFixed(4)),
        CutoffVerified2020: Boolean(p.deforestationFreeVerified),
        PlotId: p.id,
      },
      geometry: p.geometry,
    })),
  };
}

module.exports = {
  EUDR_COMMODITIES,
  FOUR_HECTARES_SQM,
  validateEoriNumber,
  validateCommodityAndHsCode,
  countDecimalPlaces,
  ringSignedArea2D,
  ringGeodesicAreaSqm,
  ringHasSelfIntersection,
  pointInRing,
  ringsOverlap,
  validatePlotGeoJson,
  compileTracesGeoJson,
};
