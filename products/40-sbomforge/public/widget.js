(function () {
  'use strict';

  var ORG_SLUG = '__SBOMFORGE_ORG_SLUG__';
  var scriptEl = document.currentScript;
  var baseUrl = '';
  if (scriptEl && scriptEl.src) {
    try {
      baseUrl = new URL(scriptEl.src).origin;
    } catch {
      baseUrl = '';
    }
  }
  if (!ORG_SLUG || ORG_SLUG.indexOf('__SBOMFORGE') === 0) {
    ORG_SLUG = (scriptEl && scriptEl.getAttribute('data-org')) || 'aegiscloud';
  }

  var host = document.createElement('div');
  host.setAttribute('data-sbomforge-widget', ORG_SLUG);
  if (scriptEl && scriptEl.parentNode) {
    scriptEl.parentNode.insertBefore(host, scriptEl.nextSibling);
  } else if (document.body) {
    document.body.appendChild(host);
  }

  var shadow = host.attachShadow({ mode: 'open' });
  var style = document.createElement('style');
  style.textContent =
    '.sbf-card{font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#f1f5f9;border:1px solid #334155;border-radius:10px;padding:12px 16px;max-width:380px;font-size:13px;box-shadow:0 6px 18px rgba(0,0,0,.25)}' +
    '.sbf-row{display:flex;justify-content:space-between;align-items:center;gap:10px}' +
    '.sbf-title{font-weight:700;color:#38bdf8;font-size:14px}' +
    '.sbf-grade{background:#16a34a;color:#fff;font-weight:800;border-radius:999px;padding:2px 10px;font-size:12px}' +
    '.sbf-meta{margin-top:8px;color:#94a3b8;font-size:11px;display:flex;flex-wrap:wrap;gap:10px}' +
    '.sbf-link{color:#7dd3fc;text-decoration:none;font-size:11px;display:inline-block;margin-top:8px}';
  shadow.appendChild(style);

  var card = document.createElement('div');
  card.className = 'sbf-card';
  card.textContent = 'Loading verified SBOM supply-chain status...';
  shadow.appendChild(card);

  fetch(baseUrl + '/api/public/trust/' + encodeURIComponent(ORG_SLUG))
    .then(function (r) { return r.ok ? r.json() : Promise.reject(new Error('HTTP_' + r.status)); })
    .then(function (data) {
      card.textContent = '';
      var top = document.createElement('div');
      top.className = 'sbf-row';
      var title = document.createElement('div');
      title.className = 'sbf-title';
      title.textContent = data.orgName + ' · Verified SBOM Supply Chain';
      var grade = document.createElement('span');
      grade.className = 'sbf-grade';
      grade.textContent = 'Grade ' + data.grade + ' (' + data.overallScore + '/100)';
      top.appendChild(title);
      top.appendChild(grade);

      var meta = document.createElement('div');
      meta.className = 'sbf-meta';
      meta.textContent =
        'EU CRA: ' + data.frameworks.euCra.score + '% · ' +
        'EO 14028/NTIA: ' + data.avgNtiaScore + '/100 · ' +
        'Attested Products: ' + data.attestedProducts + '/' + data.totalProducts + ' · ' +
        'Sealed VEX: ' + data.sealedVexCount;

      var link = document.createElement('a');
      link.className = 'sbf-link';
      link.href = baseUrl + '/.well-known/sbomforge-keys.json';
      link.target = '_blank';
      link.rel = 'noopener';
      link.textContent = 'Verify Ed25519 JWKS Public Keys ->';

      card.appendChild(top);
      card.appendChild(meta);
      card.appendChild(link);
    })
    .catch(function () {
      card.textContent = 'SBOMForge Supply-Chain Status unavailable.';
    });
})();
