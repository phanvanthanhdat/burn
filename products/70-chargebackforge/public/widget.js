(function initChargebackForgeWidget() {
  'use strict';

  var currentScript = document.currentScript;
  var baseUrl = (currentScript && currentScript.getAttribute('data-base-url')) || window.location.origin;
  var mountId = (currentScript && currentScript.getAttribute('data-mount-id')) || 'chargebackforge-widget';

  function renderWidget(data) {
    var host = document.getElementById(mountId);
    if (!host) {
      host = document.createElement('div');
      host.id = mountId;
      document.body.appendChild(host);
    }
    var shadow = host.shadowRoot || host.attachShadow({ mode: 'open' });
    while (shadow.firstChild) shadow.removeChild(shadow.firstChild);

    var style = document.createElement('style');
    style.textContent =
      '.cf-badge{font-family:system-ui,sans-serif;display:inline-flex;align-items:center;gap:10px;padding:8px 14px;border-radius:10px;background:#0f172a;color:#e2e8f0;border:1px solid #334155;font-size:13px}' +
      '.cf-dot{width:10px;height:10px;border-radius:50%;background:#22c55e}' +
      '.cf-dot.warn{background:#f59e0b}.cf-dot.crit{background:#ef4444}' +
      '.cf-meta{color:#94a3b8;font-size:12px}';
    shadow.appendChild(style);

    var wrap = document.createElement('div');
    wrap.className = 'cf-badge';

    var dot = document.createElement('span');
    dot.className =
      'cf-dot' +
      (data.vampPosture === 'CRITICAL_BREACH' ? ' crit' : data.vampPosture === 'WARNING' ? ' warn' : '');
    wrap.appendChild(dot);

    var title = document.createElement('strong');
    title.textContent = 'ChargebackForge: ' + String(data.vampPosture || 'HEALTHY');
    wrap.appendChild(title);

    var meta = document.createElement('span');
    meta.className = 'cf-meta';
    var winPct = ((Number(data.winRateBps) || 0) / 100).toFixed(1);
    meta.textContent =
      'Win Rate ' +
      winPct +
      '% | CE 3.0 Qualified: ' +
      String(data.ce3QualifiedCount || 0) +
      ' | RDR Deflected: ' +
      String(data.preDisputeDeflectedCount || 0);
    wrap.appendChild(meta);

    shadow.appendChild(wrap);
  }

  fetch(baseUrl.replace(/\/$/, '') + '/api/public/widget')
    .then(function onResp(r) {
      return r.json();
    })
    .then(renderWidget)
    .catch(function onErr() {
      renderWidget({ vampPosture: 'OFFLINE', winRateBps: 0, ce3QualifiedCount: 0, preDisputeDeflectedCount: 0 });
    });
})();
