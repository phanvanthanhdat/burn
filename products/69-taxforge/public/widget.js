(function () {
  'use strict';

  var currentScript = document.currentScript;
  var baseUrl = (currentScript && currentScript.getAttribute('data-base-url')) ||
    (currentScript && currentScript.src ? new URL(currentScript.src).origin : window.location.origin);

  var host = document.createElement('div');
  host.setAttribute('data-taxforge-widget', '1');
  if (currentScript && currentScript.parentNode) {
    currentScript.parentNode.insertBefore(host, currentScript.nextSibling);
  } else {
    document.body.appendChild(host);
  }

  var shadow = host.attachShadow({ mode: 'open' });
  var styleEl = document.createElement('style');
  styleEl.textContent =
    '.tf-badge{display:inline-flex;align-items:center;gap:10px;padding:8px 14px;border-radius:999px;background:#0f172a;color:#e2e8f0;border:1px solid #334155;font-family:-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif;font-size:12px;line-height:1.3;}' +
    '.tf-dot{width:8px;height:8px;border-radius:50%;background:#22c55e;flex-shrink:0;}' +
    '.tf-dot.block{background:#f59e0b;}' +
    '.tf-link{color:#38bdf8;text-decoration:none;font-weight:600;}';
  shadow.appendChild(styleEl);

  var wrap = document.createElement('div');
  wrap.className = 'tf-badge';
  var dot = document.createElement('span');
  dot.className = 'tf-dot';
  var text = document.createElement('span');
  text.textContent = 'TaxForge Indirect Tax Posture: Loading...';
  var link = document.createElement('a');
  link.className = 'tf-link';
  link.href = baseUrl + '/.well-known/jwks.json';
  link.target = '_blank';
  link.rel = 'noopener';
  link.textContent = 'JWKS';
  wrap.appendChild(dot);
  wrap.appendChild(text);
  wrap.appendChild(link);
  shadow.appendChild(wrap);

  fetch(baseUrl + '/api/public/trust-summary')
    .then(function (r) { return r.json(); })
    .then(function (data) {
      var ok = data.gateDecision === 'ALLOW';
      dot.className = ok ? 'tf-dot' : 'tf-dot block';
      text.textContent =
        (data.workspaceName || 'TaxForge') +
        ' • Gate: ' + (data.gateDecision || 'UNKNOWN') +
        ' • Registered: ' + (data.registeredJurisdictions || 0) +
        ' • Filed: ' + (data.filedReturnsCount || 0);
    })
    .catch(function () {
      dot.className = 'tf-dot block';
      text.textContent = 'TaxForge Posture Unavailable';
    });
})();
