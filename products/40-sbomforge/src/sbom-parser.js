'use strict';

const { sha256Hex, randomId } = require('./security');

function inferEcosystemFromPurl(purl) {
  if (!purl || typeof purl !== 'string') return 'unknown';
  const m = purl.match(/^pkg:([a-z0-9.+_-]+)\//i);
  return m ? m[1].toLowerCase() : 'unknown';
}

function buildPurl(ecosystem, name, version) {
  const eco = String(ecosystem || 'generic').toLowerCase().replace(/[^a-z0-9.+_-]/g, '');
  const cleanName = String(name || 'unnamed').trim();
  const cleanVer = String(version || '').trim();
  if (!cleanVer) return `pkg:${eco}/${cleanName}`;
  return `pkg:${eco}/${cleanName}@${cleanVer}`;
}

function extractCdxLicense(comp) {
  if (!comp) return 'NOASSERTION';
  if (typeof comp.licenseExpression === 'string' && comp.licenseExpression.trim()) {
    return comp.licenseExpression.trim();
  }
  const list = Array.isArray(comp.licenses) ? comp.licenses : [];
  const parts = [];
  for (const item of list) {
    if (!item) continue;
    if (typeof item === 'string' && item.trim()) {
      parts.push(item.trim());
    } else if (item.expression && String(item.expression).trim()) {
      parts.push(String(item.expression).trim());
    } else if (item.license) {
      const id = item.license.id || item.license.name;
      if (id && String(id).trim()) parts.push(String(id).trim());
    }
  }
  if (parts.length === 0) return 'NOASSERTION';
  if (parts.length === 1) return parts[0];
  return parts.join(' AND ');
}

function extractCdxHashes(comp) {
  const hashes = {};
  const raw = Array.isArray(comp && comp.hashes) ? comp.hashes : [];
  for (const h of raw) {
    if (!h || !h.alg || !h.content) continue;
    const alg = String(h.alg).toLowerCase().replace(/[^a-z0-9]/g, '');
    hashes[alg] = String(h.content).trim();
  }
  if (comp && comp.hashes && !Array.isArray(comp.hashes) && typeof comp.hashes === 'object') {
    for (const [k, v] of Object.entries(comp.hashes)) {
      if (v) hashes[String(k).toLowerCase().replace(/[^a-z0-9]/g, '')] = String(v).trim();
    }
  }
  return hashes;
}

function normalizeComponent(raw, directRefs = new Set()) {
  const name = String(raw.name || '').trim();
  const version = String(raw.version || '').trim();
  const purl = String(raw.purl || '').trim() || (name ? buildPurl(raw.ecosystem || 'generic', name, version) : '');
  const ecosystem = raw.ecosystem ? String(raw.ecosystem).toLowerCase() : inferEcosystemFromPurl(purl);
  const supplier = String(
    (raw.supplier && typeof raw.supplier === 'object' ? raw.supplier.name : raw.supplier) ||
    raw.publisher ||
    raw.author ||
    ''
  ).trim();
  const licenseExpression = String(raw.licenseExpression || raw.licenseConcluded || raw.licenseDeclared || 'NOASSERTION').trim() || 'NOASSERTION';
  const hashes = extractCdxHashes(raw);
  const bomRef = String(raw['bom-ref'] || raw.bomRef || raw.SPDXID || purl || `${name}@${version}`);
  const scope = ['required', 'optional', 'dev', 'excluded'].includes(String(raw.scope || '').toLowerCase())
    ? String(raw.scope).toLowerCase()
    : 'required';
  const direct = raw.direct !== undefined ? Boolean(raw.direct) : directRefs.has(bomRef) || directRefs.has(purl);

  return {
    bomRef,
    name,
    version,
    purl,
    ecosystem,
    supplier,
    licenseExpression,
    hashes,
    scope,
    direct,
    cpe: String(raw.cpe || '').trim(),
    type: String(raw.type || 'library').toLowerCase(),
    homepage: String(raw.homepage || '').trim()
  };
}

function parseCycloneDx(doc) {
  const meta = doc.metadata || {};
  const metaComp = meta.component || {};
  const authorParts = [];
  if (Array.isArray(meta.authors)) {
    for (const a of meta.authors) {
      if (a && a.name) authorParts.push(a.name);
      else if (typeof a === 'string') authorParts.push(a);
    }
  }
  if (Array.isArray(meta.tools)) {
    for (const t of meta.tools) {
      if (t && t.name) authorParts.push(`${t.name}${t.version ? `@${t.version}` : ''}`);
    }
  } else if (meta.tools && Array.isArray(meta.tools.components)) {
    for (const t of meta.tools.components) {
      if (t && t.name) authorParts.push(`${t.name}${t.version ? `@${t.version}` : ''}`);
    }
  }
  if (meta.supplier && meta.supplier.name) {
    authorParts.push(meta.supplier.name);
  }

  const rootRef = metaComp['bom-ref'] || metaComp.purl || metaComp.name || null;
  const directRefs = new Set();
  const dependencies = [];
  if (Array.isArray(doc.dependencies)) {
    for (const dep of doc.dependencies) {
      if (!dep || !dep.ref) continue;
      const dependsOn = Array.isArray(dep.dependsOn) ? dep.dependsOn.map(String) : [];
      dependencies.push({ ref: String(dep.ref), dependsOn });
      if (rootRef && String(dep.ref) === String(rootRef)) {
        for (const child of dependsOn) directRefs.add(child);
      }
    }
  }

  const components = (Array.isArray(doc.components) ? doc.components : []).map((c) => {
    const licenseExpression = extractCdxLicense(c);
    return normalizeComponent({ ...c, licenseExpression }, directRefs);
  });

  const embeddedVulns = (Array.isArray(doc.vulnerabilities) ? doc.vulnerabilities : []).map((v) => {
    const rating = Array.isArray(v.ratings) && v.ratings[0] ? v.ratings[0] : {};
    const affectedPurls = (Array.isArray(v.affects) ? v.affects : []).map((a) => String(a.ref || '')).filter(Boolean);
    return {
      cveId: String(v.id || '').trim(),
      severity: String(rating.severity || 'medium').toLowerCase(),
      cvssScore: Number(rating.score) || 0,
      description: String(v.description || '').trim(),
      affectedPurls
    };
  }).filter((v) => v.cveId);

  return {
    format: 'cyclonedx',
    specVersion: String(doc.specVersion || '1.5'),
    serialNumber: String(doc.serialNumber || `urn:uuid:${randomId('cdx')}`),
    author: authorParts.join(', ') || String(meta.author || ''),
    timestamp: String(meta.timestamp || ''),
    rootName: String(metaComp.name || doc.name || ''),
    rootVersion: String(metaComp.version || ''),
    components,
    dependencies,
    embeddedVulns
  };
}

function parseSpdx(doc) {
  const creation = doc.creationInfo || {};
  const creators = Array.isArray(creation.creators) ? creation.creators : [];
  const author = creators.map((c) => String(c).replace(/^(Tool|Organization|Person):\s*/i, '')).join(', ');

  const rootSpdxId = doc.SPDXID || 'SPDXRef-DOCUMENT';
  const describedTargets = new Set();
  const directRefs = new Set();
  const depMap = new Map();

  for (const rel of (Array.isArray(doc.relationships) ? doc.relationships : [])) {
    if (!rel) continue;
    const type = String(rel.relationshipType || '').toUpperCase();
    const elem = String(rel.spdxElementId || '');
    const related = String(rel.relatedSpdxElement || '');
    if (type === 'DESCRIBES' && elem === rootSpdxId) {
      describedTargets.add(related);
    }
    if (type === 'DEPENDS_ON' && elem && related) {
      if (!depMap.has(elem)) depMap.set(elem, []);
      depMap.get(elem).push(related);
      if (elem === rootSpdxId || describedTargets.has(elem)) {
        directRefs.add(related);
      }
    }
  }

  const dependencies = Array.from(depMap.entries()).map(([ref, dependsOn]) => ({ ref, dependsOn }));
  const packages = Array.isArray(doc.packages) ? doc.packages : [];

  const components = packages
    .filter((pkg) => !describedTargets.has(String(pkg.SPDXID || '')) || packages.length === 1)
    .map((pkg) => {
      const extRefs = Array.isArray(pkg.externalRefs) ? pkg.externalRefs : [];
      const purlRef = extRefs.find((r) => r && String(r.referenceType || '').toLowerCase() === 'purl');
      const cpeRef = extRefs.find((r) => r && String(r.referenceType || '').toLowerCase().startsWith('cpe'));
      const hashes = {};
      for (const cs of (Array.isArray(pkg.checksums) ? pkg.checksums : [])) {
        if (cs && cs.algorithm && cs.checksumValue) {
          hashes[String(cs.algorithm).toLowerCase().replace(/[^a-z0-9]/g, '')] = String(cs.checksumValue).trim();
        }
      }
      const supplierRaw = String(pkg.supplier || pkg.originator || '').replace(/^(Organization|Person):\s*/i, '').trim();
      const supplier = supplierRaw.toUpperCase() === 'NOASSERTION' ? '' : supplierRaw;
      const lic = (pkg.licenseConcluded && pkg.licenseConcluded !== 'NOASSERTION')
        ? pkg.licenseConcluded
        : (pkg.licenseDeclared || 'NOASSERTION');
      return normalizeComponent({
        SPDXID: pkg.SPDXID,
        name: pkg.name,
        version: pkg.versionInfo || pkg.version || '',
        purl: purlRef ? purlRef.referenceLocator : '',
        cpe: cpeRef ? cpeRef.referenceLocator : '',
        supplier,
        licenseExpression: lic,
        hashes,
        homepage: pkg.homepage && pkg.homepage !== 'NOASSERTION' ? pkg.homepage : ''
      }, directRefs);
    });

  const rootPkg = packages.find((p) => describedTargets.has(String(p.SPDXID || '')));
  return {
    format: 'spdx',
    specVersion: String(doc.spdxVersion || 'SPDX-2.3'),
    serialNumber: String(doc.documentNamespace || `https://sbomforge.local/spdx/${randomId('spdx')}`),
    author,
    timestamp: String(creation.created || ''),
    rootName: String((rootPkg && rootPkg.name) || doc.name || ''),
    rootVersion: String((rootPkg && rootPkg.versionInfo) || ''),
    components,
    dependencies,
    embeddedVulns: []
  };
}

function parseGenericOrLockfile(doc) {
  const directRefs = new Set();
  const components = [];
  const dependencies = [];

  if (doc.packages && typeof doc.packages === 'object' && !Array.isArray(doc.packages)) {
    // npm package-lock.json v2/v3
    const rootPkg = doc.packages[''] || {};
    const rootDeps = new Set(Object.keys(rootPkg.dependencies || {}));
    for (const [pkgPath, meta] of Object.entries(doc.packages)) {
      if (!pkgPath) continue;
      const name = meta.name || pkgPath.replace(/^.*node_modules\//, '');
      const version = meta.version || '';
      const purl = buildPurl('npm', name, version);
      const direct = rootDeps.has(name);
      if (direct) directRefs.add(purl);
      components.push(normalizeComponent({
        name,
        version,
        purl,
        ecosystem: 'npm',
        supplier: meta.author || 'npm registry',
        licenseExpression: meta.license || 'NOASSERTION',
        hashes: meta.integrity ? { sha512: String(meta.integrity) } : {},
        scope: meta.dev ? 'dev' : 'required',
        direct
      }, directRefs));
    }
    dependencies.push({
      ref: buildPurl('npm', doc.name || 'app', doc.version || '1.0.0'),
      dependsOn: Array.from(directRefs)
    });
    return {
      format: 'lockfile',
      specVersion: `npm-lock-v${doc.lockfileVersion || 3}`,
      serialNumber: `urn:sbomforge:lockfile:${randomId('lck')}`,
      author: 'SBOMForge Lockfile Converter',
      timestamp: new Date().toISOString(),
      rootName: String(doc.name || ''),
      rootVersion: String(doc.version || ''),
      components,
      dependencies,
      embeddedVulns: []
    };
  }

  // Canonical SBOMForge JSON
  const rawComps = Array.isArray(doc.components) ? doc.components : [];
  for (const c of rawComps) {
    const normalized = normalizeComponent(c, directRefs);
    components.push(normalized);
  }
  return {
    format: String(doc.format || 'canonical').toLowerCase(),
    specVersion: String(doc.specVersion || '1.0'),
    serialNumber: String(doc.serialNumber || `urn:sbomforge:${randomId('sbm')}`),
    author: String(doc.author || ''),
    timestamp: String(doc.timestamp || ''),
    rootName: String(doc.rootName || doc.name || ''),
    rootVersion: String(doc.rootVersion || doc.version || ''),
    components,
    dependencies: Array.isArray(doc.dependencies) ? doc.dependencies : [],
    embeddedVulns: []
  };
}

function computeCanonicalSbomDigest(components, meta = {}) {
  const sorted = (components || [])
    .map((c) => ({
      purl: c.purl || '',
      name: c.name || '',
      version: c.version || '',
      licenseExpression: c.licenseExpression || 'NOASSERTION',
      sha256: (c.hashes && c.hashes.sha256) || ''
    }))
    .sort((a, b) => `${a.purl}|${a.name}|${a.version}`.localeCompare(`${b.purl}|${b.name}|${b.version}`));
  return sha256Hex(JSON.stringify({
    format: meta.format || 'cyclonedx',
    rootName: meta.rootName || '',
    rootVersion: meta.rootVersion || '',
    components: sorted
  }));
}

function evaluateNtiaMinimumElements(parsed) {
  const comps = Array.isArray(parsed.components) ? parsed.components : [];
  const total = comps.length;

  const missingName = comps.filter((c) => !c.name).length;
  const missingVersion = comps.filter((c) => !c.version).length;
  const missingPurlOrCpe = comps.filter((c) => !c.purl && !c.cpe).length;
  const missingSupplier = comps.filter((c) => !c.supplier).length;
  const missingHash = comps.filter((c) => !c.hashes || Object.keys(c.hashes).length === 0).length;
  const missingLicense = comps.filter((c) => !c.licenseExpression || c.licenseExpression === 'NOASSERTION' || c.licenseExpression === 'NONE').length;

  const hasAuthor = Boolean(parsed.author && parsed.author.trim().length > 0);
  const hasTimestamp = Boolean(parsed.timestamp && !Number.isNaN(Date.parse(parsed.timestamp)));
  const hasDependencyGraph = Array.isArray(parsed.dependencies) && parsed.dependencies.length > 0;

  const ratio = (missing) => (total === 0 ? 0 : (total - missing) / total);

  // NTIA 7 Minimum Elements + EO 14028 Hash & License Quality (total 100 pts)
  const breakdown = {
    componentName: Math.round(ratio(missingName) * 15),
    componentVersion: Math.round(ratio(missingVersion) * 15),
    uniqueIdentifiers: Math.round(ratio(missingPurlOrCpe) * 15),
    supplierName: Math.round(ratio(missingSupplier) * 15),
    dependencyRelationships: hasDependencyGraph ? 10 : 0,
    sbomAuthor: hasAuthor ? 10 : 0,
    timestamp: hasTimestamp ? 5 : 0,
    cryptographicHashes: Math.round(ratio(missingHash) * 10),
    licenseMetadata: Math.round(ratio(missingLicense) * 5)
  };

  const score = Object.values(breakdown).reduce((sum, n) => sum + n, 0);
  const missingFields = [];
  if (total === 0) missingFields.push('NO_COMPONENTS');
  if (missingName > 0) missingFields.push(`MISSING_NAME(${missingName})`);
  if (missingVersion > 0) missingFields.push(`MISSING_VERSION(${missingVersion})`);
  if (missingPurlOrCpe > 0) missingFields.push(`MISSING_PURL_OR_CPE(${missingPurlOrCpe})`);
  if (missingSupplier > 0) missingFields.push(`MISSING_SUPPLIER(${missingSupplier})`);
  if (!hasDependencyGraph) missingFields.push('MISSING_DEPENDENCY_GRAPH');
  if (!hasAuthor) missingFields.push('MISSING_AUTHOR');
  if (!hasTimestamp) missingFields.push('MISSING_TIMESTAMP');
  if (missingHash > 0) missingFields.push(`MISSING_HASH(${missingHash})`);
  if (missingLicense > 0) missingFields.push(`MISSING_LICENSE(${missingLicense})`);

  const ntiaCompliant = total > 0 && score >= 80 && missingName === 0 && missingVersion === 0 && hasAuthor && hasTimestamp;

  return {
    score,
    ntiaCompliant,
    totalComponents: total,
    breakdown,
    missingCounts: {
      name: missingName,
      version: missingVersion,
      uniqueId: missingPurlOrCpe,
      supplier: missingSupplier,
      hash: missingHash,
      license: missingLicense
    },
    missingFields
  };
}

function parseSbomDocument(documentInput) {
  let doc = documentInput;
  if (typeof doc === 'string') {
    try {
      doc = JSON.parse(doc);
    } catch (err) {
      throw new Error(`INVALID_SBOM_JSON: ${err.message}`);
    }
  }
  if (!doc || typeof doc !== 'object') {
    throw new Error('INVALID_SBOM_DOCUMENT: Expected JSON object');
  }

  let parsed;
  if (String(doc.bomFormat || '').toLowerCase() === 'cyclonedx') {
    parsed = parseCycloneDx(doc);
  } else if (String(doc.spdxVersion || '').toUpperCase().startsWith('SPDX-')) {
    parsed = parseSpdx(doc);
  } else {
    parsed = parseGenericOrLockfile(doc);
  }

  // Deduplicate components by purl (or name@version)
  const seen = new Map();
  for (const c of parsed.components) {
    const key = c.purl || `${c.ecosystem}:${c.name}@${c.version}`;
    if (!seen.has(key)) {
      seen.set(key, c);
    }
  }
  parsed.components = Array.from(seen.values());
  parsed.canonicalDigest = computeCanonicalSbomDigest(parsed.components, parsed);
  parsed.ntia = evaluateNtiaMinimumElements(parsed);
  return parsed;
}

function compareSemverLoose(a, b) {
  const pa = String(a || '0').replace(/^[^0-9]*/, '').split('.').map((x) => parseInt(x, 10) || 0);
  const pb = String(b || '0').replace(/^[^0-9]*/, '').split('.').map((x) => parseInt(x, 10) || 0);
  const len = Math.max(pa.length, pb.length, 3);
  for (let i = 0; i < len; i += 1) {
    const va = pa[i] || 0;
    const vb = pb[i] || 0;
    if (va !== vb) return va > vb ? 1 : -1;
  }
  return String(a || '').localeCompare(String(b || ''));
}

function diffSboms(fromSbom, toSbom) {
  const keyOf = (c) => `${c.ecosystem || 'generic'}:${c.name}`;
  const fromMap = new Map();
  const toMap = new Map();
  for (const c of (fromSbom.components || [])) fromMap.set(keyOf(c), c);
  for (const c of (toSbom.components || [])) toMap.set(keyOf(c), c);

  const added = [];
  const removed = [];
  const upgraded = [];
  const downgraded = [];
  const licenseChanged = [];
  const hashChanged = [];
  let unchangedCount = 0;

  for (const [k, toComp] of toMap.entries()) {
    const fromComp = fromMap.get(k);
    if (!fromComp) {
      added.push({
        name: toComp.name,
        version: toComp.version,
        purl: toComp.purl,
        licenseExpression: toComp.licenseExpression,
        ecosystem: toComp.ecosystem
      });
      continue;
    }
    let changed = false;
    if (fromComp.version !== toComp.version) {
      changed = true;
      const cmp = compareSemverLoose(toComp.version, fromComp.version);
      const delta = {
        name: toComp.name,
        ecosystem: toComp.ecosystem,
        fromVersion: fromComp.version,
        toVersion: toComp.version,
        fromPurl: fromComp.purl,
        toPurl: toComp.purl,
        fromLicense: fromComp.licenseExpression,
        toLicense: toComp.licenseExpression
      };
      if (cmp >= 0) upgraded.push(delta);
      else downgraded.push(delta);
    }
    if (fromComp.licenseExpression !== toComp.licenseExpression) {
      changed = true;
      licenseChanged.push({
        name: toComp.name,
        version: toComp.version,
        purl: toComp.purl,
        fromLicense: fromComp.licenseExpression,
        toLicense: toComp.licenseExpression
      });
    }
    const fromSha = (fromComp.hashes && fromComp.hashes.sha256) || '';
    const toSha = (toComp.hashes && toComp.hashes.sha256) || '';
    if (fromComp.version === toComp.version && fromSha && toSha && fromSha !== toSha) {
      changed = true;
      hashChanged.push({
        name: toComp.name,
        version: toComp.version,
        purl: toComp.purl,
        fromSha256: fromSha,
        toSha256: toSha
      });
    }
    if (!changed) unchangedCount += 1;
  }

  for (const [k, fromComp] of fromMap.entries()) {
    if (!toMap.has(k)) {
      removed.push({
        name: fromComp.name,
        version: fromComp.version,
        purl: fromComp.purl,
        licenseExpression: fromComp.licenseExpression,
        ecosystem: fromComp.ecosystem
      });
    }
  }

  return {
    fromSbomId: fromSbom.id,
    fromVersion: fromSbom.releaseVersion,
    toSbomId: toSbom.id,
    toVersion: toSbom.releaseVersion,
    summary: {
      added: added.length,
      removed: removed.length,
      upgraded: upgraded.length,
      downgraded: downgraded.length,
      licenseChanged: licenseChanged.length,
      hashChanged: hashChanged.length,
      unchanged: unchangedCount
    },
    added,
    removed,
    upgraded,
    downgraded,
    licenseChanged,
    hashChanged
  };
}

function exportCycloneDxJson(sbom, product, org) {
  const rootRef = `pkg:generic/${product.slug}@${sbom.releaseVersion}`;
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber: sbom.serialNumber || `urn:uuid:${sbom.id}`,
    version: 1,
    metadata: {
      timestamp: sbom.createdAt,
      tools: [
        {
          vendor: org.name,
          name: 'SBOMForge',
          version: '1.0.0'
        }
      ],
      authors: sbom.author ? [{ name: sbom.author }] : [{ name: org.name }],
      supplier: { name: org.name },
      component: {
        'bom-ref': rootRef,
        type: 'application',
        name: product.name,
        version: sbom.releaseVersion,
        purl: rootRef
      }
    },
    components: (sbom.components || []).map((c) => ({
      'bom-ref': c.bomRef || c.purl,
      type: c.type || 'library',
      name: c.name,
      version: c.version,
      purl: c.purl,
      cpe: c.cpe || undefined,
      supplier: c.supplier ? { name: c.supplier } : undefined,
      scope: c.scope || 'required',
      licenses: c.licenseExpression && c.licenseExpression !== 'NOASSERTION'
        ? [{ expression: c.licenseExpression }]
        : [],
      hashes: Object.entries(c.hashes || {}).map(([alg, content]) => ({
        alg: alg.toUpperCase().replace('SHA256', 'SHA-256').replace('SHA512', 'SHA-512'),
        content
      }))
    })),
    dependencies: (sbom.dependencies && sbom.dependencies.length > 0)
      ? sbom.dependencies
      : [{
          ref: rootRef,
          dependsOn: (sbom.components || []).filter((c) => c.direct).map((c) => c.bomRef || c.purl)
        }]
  };
}

function exportSpdxJson(sbom, product, org) {
  const rootId = `SPDXRef-App-${product.slug.replace(/[^a-zA-Z0-9.-]/g, '-')}`;
  const packages = [
    {
      SPDXID: rootId,
      name: product.name,
      versionInfo: sbom.releaseVersion,
      downloadLocation: 'NOASSERTION',
      filesAnalyzed: false,
      supplier: `Organization: ${org.name}`,
      licenseConcluded: 'NOASSERTION',
      licenseDeclared: 'NOASSERTION'
    }
  ];
  const relationships = [
    {
      spdxElementId: 'SPDXRef-DOCUMENT',
      relationshipType: 'DESCRIBES',
      relatedSpdxElement: rootId
    }
  ];

  (sbom.components || []).forEach((c, idx) => {
    const pkgId = `SPDXRef-Pkg-${idx + 1}-${String(c.name).replace(/[^a-zA-Z0-9.-]/g, '-')}`;
    packages.push({
      SPDXID: pkgId,
      name: c.name,
      versionInfo: c.version || 'NOASSERTION',
      downloadLocation: c.homepage || 'NOASSERTION',
      filesAnalyzed: false,
      supplier: c.supplier ? `Organization: ${c.supplier}` : 'NOASSERTION',
      licenseConcluded: c.licenseExpression || 'NOASSERTION',
      licenseDeclared: c.licenseExpression || 'NOASSERTION',
      checksums: Object.entries(c.hashes || {}).map(([alg, val]) => ({
        algorithm: alg.toUpperCase().replace('SHA256', 'SHA256').replace('SHA512', 'SHA512'),
        checksumValue: val
      })),
      externalRefs: c.purl
        ? [{ referenceCategory: 'PACKAGE-MANAGER', referenceType: 'purl', referenceLocator: c.purl }]
        : []
    });
    if (c.direct) {
      relationships.push({
        spdxElementId: rootId,
        relationshipType: 'DEPENDS_ON',
        relatedSpdxElement: pkgId
      });
    }
  });

  return {
    spdxVersion: 'SPDX-2.3',
    dataLicense: 'CC0-1.0',
    SPDXID: 'SPDXRef-DOCUMENT',
    name: `${product.name}-${sbom.releaseVersion}`,
    documentNamespace: `https://${org.slug}.sbomforge.local/spdx/${sbom.id}`,
    creationInfo: {
      created: sbom.createdAt,
      creators: [`Organization: ${org.name}`, 'Tool: SBOMForge-1.0.0']
    },
    packages,
    relationships
  };
}

function exportOpenVexJson(vexStatements, org, product = null) {
  return {
    '@context': 'https://openvex.dev/ns/v0.2.0',
    '@id': `https://${org.slug}.sbomforge.local/vex/${product ? product.slug : 'org'}-${Date.now()}`,
    author: org.name,
    role: 'Product Security & Supply Chain Governance',
    timestamp: new Date().toISOString(),
    version: 1,
    statements: (vexStatements || []).map((v) => ({
      vulnerability: {
        name: v.cveId,
        description: v.summary || ''
      },
      products: [
        {
          '@id': v.productPurl || `pkg:generic/${v.productSlug || 'product'}@${v.releaseVersion || 'latest'}`,
          subcomponents: v.affectedPurl ? [{ '@id': v.affectedPurl }] : []
        }
      ],
      status: v.status,
      justification: v.status === 'not_affected' ? v.justification : undefined,
      impact_statement: v.impactStatement || undefined,
      action_statement: v.status === 'affected' ? (v.actionStatement || 'Upgrade to patched version') : undefined,
      timestamp: v.sealedAt || v.updatedAt || v.createdAt,
      sbomforgeAttestation: v.certificate ? { typ: 'SBVX1', fingerprint: v.certificateFingerprint } : undefined
    }))
  };
}

module.exports = {
  inferEcosystemFromPurl,
  buildPurl,
  computeCanonicalSbomDigest,
  evaluateNtiaMinimumElements,
  parseSbomDocument,
  diffSboms,
  exportCycloneDxJson,
  exportSpdxJson,
  exportOpenVexJson
};
