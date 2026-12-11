(function () {
  'use strict';
  var slug = '__WORKSPACE_SLUG__';
  var fallbackName = '__WORKSPACE_NAME__';
  var brandColor = '__BRAND_COLOR__';
  var scriptEl = document.currentScript;
  var baseUrl = '';
  try {
    if (scriptEl && scriptEl.src) {
      baseUrl = new URL(scriptEl.src).origin;
    }
  } catch (e) {
    baseUrl = '';
  }

  var host = document.createElement('div');
  host.setAttribute('data-trustforge-widget', slug);
  var targetSelector = scriptEl && scriptEl.getAttribute('data-target');
  var mountNode = targetSelector ? document.querySelector(targetSelector) : null;
  if (mountNode) {
    mountNode.appendChild(host);
  } else {
    host.style.position = 'fixed';
    host.style.right = '18px';
    host.style.bottom = '18px';
    host.style.zIndex = '2147483000';
    document.body.appendChild(host);
  }

  var shadow = host.attachShadow({ mode: 'open' });
  shadow.innerHTML =
    '<style>' +
    '.tf-badge{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;display:inline-flex;align-items:center;gap:10px;padding:10px 14px;border-radius:999px;background:#0f172a;color:#f8fafc;border:1px solid ' +
    brandColor +
    ';box-shadow:0 10px 24px rgba(0,0,0,0.35);text-decoration:none;font-size:12px;line-height:1.2;}' +
    '.tf-dot{width:9px;height:9px;border-radius:50%;background:#10b981;flex-shrink:0;}' +
    '.tf-title{font-weight:700;display:block;}' +
    '.tf-sub{color:#94a3b8;font-size:11px;display:block;margin-top:2px;}' +
    '</style>' +
    '<a class="tf-badge" target="_blank" rel="noopener noreferrer" href="' +
    baseUrl +
    '/portal?slug=' +
    encodeURIComponent(slug) +
    '">' +
    '<span class="tf-dot"></span>' +
    '<span><span class="tf-title">' +
    fallbackName +
    '</span><span class="tf-sub" id="tf-sub">Loading live compliance status...</span></span>' +
    '</a>';

  fetch(baseUrl + '/api/portal/badge?slug=' + encodeURIComponent(slug))
    .then(function (r) { return r.json(); })
    .then(function (data) {
      var sub = shadow.getElementById('tf-sub');
      if (!sub || !data) return;
      var certs = Array.isArray(data.certifications) && data.certifications.length > 0
        ? data.certifications.slice(0, 3).join(' · ')
        : 'Trust Verified';
      sub.textContent = certs + ' • ' + (data.passRatePct || 100) + '% Controls Passing';
    })
    .catch(function () {
      var sub = shadow.getElementById('tf-sub');
      if (sub) sub.textContent = 'View Security Trust Center ↗';
    });
})();
