(function () {
  var currentScript = document.currentScript;
  var scriptUrl = currentScript && currentScript.src ? new URL(currentScript.src) : new URL(window.location.href);
  var apiOrigin = scriptUrl.origin;
  var targetSelector = (currentScript && currentScript.getAttribute('data-target')) || '#vendorforge-subprocessors';
  var workspaceName = __WORKSPACE_NAME__;

  function esc(str) {
    return String(str == null ? '' : str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function mount() {
    var host = document.querySelector(targetSelector);
    if (!host) {
      host = document.createElement('div');
      document.body.appendChild(host);
    }
    var shadow = host.shadowRoot || host.attachShadow({ mode: 'open' });
    shadow.innerHTML =
      '<style>' +
      ':host{display:block;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;color:#0f172a;}' +
      '.vf-box{border:1px solid #e2e8f0;border-radius:12px;background:#fff;padding:16px;box-shadow:0 4px 16px rgba(15,23,42,.06);}' +
      '.vf-head{display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;}' +
      '.vf-title{font-size:15px;font-weight:700;margin:0;}' +
      '.vf-badge{font-size:11px;font-weight:600;padding:3px 9px;border-radius:999px;background:#ecfdf5;color:#047857;border:1px solid #a7f3d0;}' +
      'table{width:100%;border-collapse:collapse;font-size:12.5px;}' +
      'th,td{text-align:left;padding:8px;border-bottom:1px solid #f1f5f9;}' +
      'th{font-size:11px;text-transform:uppercase;color:#64748b;}' +
      '.vf-foot{margin-top:10px;font-size:11px;color:#64748b;display:flex;justify-content:space-between;}' +
      '</style>' +
      '<div class="vf-box"><div class="vf-head"><h4 class="vf-title">' + esc(workspaceName) + ' — Authorized Subprocessors</h4><span class="vf-badge">SOC 2 CC9.2 Verified</span></div><div class="vf-body">Loading subprocessors...</div></div>';

    fetch(apiOrigin + '/api/public/subprocessors')
      .then(function (r) { return r.json(); })
      .then(function (data) {
        var list = (data && data.subprocessors) || [];
        var rows = list.map(function (sp) {
          return '<tr><td><strong>' + esc(sp.name) + '</strong><br><small style="color:#64748b">' + esc(sp.domain) + '</small></td><td>' + esc(sp.purpose) + '</td><td>' + esc(sp.hostingRegion) + '</td><td>' + esc((sp.certifications || []).join(', ')) + '</td></tr>';
        }).join('');
        var body = shadow.querySelector('.vf-body');
        body.innerHTML =
          '<table><thead><tr><th>Subprocessor</th><th>Purpose</th><th>Region</th><th>Assurances</th></tr></thead><tbody>' +
          (rows || '<tr><td colspan="4">No active subprocessors published.</td></tr>') +
          '</tbody></table><div class="vf-foot"><span>Powered by VendorForge TPRM</span><span>GDPR Art. 28 Live Registry</span></div>';
      })
      .catch(function () {
        var body = shadow.querySelector('.vf-body');
        if (body) body.textContent = 'Unable to load subprocessor directory.';
      });
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', mount);
  } else {
    mount();
  }
})();
