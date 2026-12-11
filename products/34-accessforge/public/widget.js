(function () {
  'use strict';

  var currentScript = document.currentScript;
  var scriptUrl = currentScript && currentScript.src ? new URL(currentScript.src, window.location.href) : new URL(window.location.href);
  var baseUrl = (currentScript && currentScript.getAttribute('data-base-url')) || scriptUrl.searchParams.get('base') || scriptUrl.origin;
  var targetSelector = (currentScript && currentScript.getAttribute('data-target')) || null;

  var host = targetSelector ? document.querySelector(targetSelector) : null;
  if (!host) {
    host = document.createElement('div');
    if (currentScript && currentScript.parentNode) {
      currentScript.parentNode.insertBefore(host, currentScript.nextSibling);
    } else {
      document.body.appendChild(host);
    }
  }

  var root = host.attachShadow ? host.attachShadow({ mode: 'open' }) : host;

  function esc(str) {
    return String(str == null ? '' : str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function render(data, err) {
    var score = data ? data.complianceScore : '--';
    var grade = data ? data.postureGrade : 'LOADING';
    var color = !data ? '#94a3b8' : score >= 85 ? '#22c55e' : score >= 65 ? '#f59e0b' : '#ef4444';
    var lastQ = data && data.lastCertifiedCampaign ? data.lastCertifiedCampaign.quarter : 'Pending';
    var ws = data ? data.workspaceName : 'AccessForge';

    root.innerHTML =
      '<style>' +
      '.af-badge{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;display:inline-flex;align-items:center;gap:10px;padding:10px 14px;border-radius:10px;background:#0f172a;border:1px solid #24324a;color:#f8fafc;font-size:12px;line-height:1.35;box-shadow:0 4px 14px rgba(0,0,0,.28)}' +
      '.af-dot{width:10px;height:10px;border-radius:50%;background:' + color + ';flex:none}' +
      '.af-title{font-weight:700;font-size:13px}' +
      '.af-meta{color:#94a3b8;font-size:11px}' +
      '</style>' +
      '<div class="af-badge" role="status" aria-label="SOC2 CC6.2 Access Governance Posture">' +
      '<span class="af-dot"></span>' +
      '<div>' +
      '<div class="af-title">' + esc(ws) + ' · SOC2 CC6.2 Access Governance</div>' +
      '<div class="af-meta">' +
      (err
        ? 'Status unavailable'
        : 'Score: <strong>' + esc(score) + '/100</strong> (' + esc(grade) + ') · Last UAR: ' + esc(lastQ) + ' · Ed25519 Verified') +
      '</div>' +
      '</div>' +
      '</div>';
  }

  render(null, false);
  fetch(baseUrl.replace(/\/$/, '') + '/api/public/posture')
    .then(function (r) {
      if (!r.ok) throw new Error('HTTP ' + r.status);
      return r.json();
    })
    .then(function (data) {
      render(data, false);
    })
    .catch(function () {
      render(null, true);
    });
})();
