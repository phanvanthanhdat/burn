(function () {
  'use strict';

  var currentScript = document.currentScript;
  var baseUrl = (currentScript && currentScript.getAttribute('data-evsecforge-url')) || window.location.origin;
  var mountSelector = (currentScript && currentScript.getAttribute('data-mount')) || null;

  var host = document.createElement('div');
  host.setAttribute('data-evsecforge-widget', '1');
  if (mountSelector) {
    var target = document.querySelector(mountSelector);
    if (target) target.appendChild(host);
    else document.body.appendChild(host);
  } else {
    document.body.appendChild(host);
  }

  var shadow = host.attachShadow({ mode: 'open' });
  var style = document.createElement('style');
  style.textContent = [
    ':host { display: inline-block; font-family: system-ui, -apple-system, Segoe UI, sans-serif; }',
    '.badge { display: flex; align-items: center; gap: 10px; background: #082f49; color: #f0f9ff; border: 1px solid #0ea5e9; border-radius: 10px; padding: 10px 14px; font-size: 13px; box-shadow: 0 6px 18px rgba(8,47,73,0.24); }',
    '.dot { width: 10px; height: 10px; border-radius: 50%; background: #38bdf8; flex-shrink: 0; }',
    '.dot.warn { background: #f59e0b; }',
    '.dot.frozen { background: #ef4444; }',
    '.title { font-weight: 700; letter-spacing: 0.01em; }',
    '.sub { font-size: 11px; color: #bae6fd; }',
  ].join('\n');

  var card = document.createElement('div');
  card.className = 'badge';
  var dot = document.createElement('span');
  dot.className = 'dot';
  var col = document.createElement('div');
  var title = document.createElement('div');
  title.className = 'title';
  title.textContent = 'EVSecForge Charging Posture';
  var sub = document.createElement('div');
  sub.className = 'sub';
  sub.textContent = 'Checking ISO 15118-20 / OCPP 2.0.1...';

  col.appendChild(title);
  col.appendChild(sub);
  card.appendChild(dot);
  card.appendChild(col);
  shadow.appendChild(style);
  shadow.appendChild(card);

  fetch(baseUrl.replace(/\/+$/, '') + '/api/public/posture')
    .then(function (r) {
      return r.json();
    })
    .then(function (d) {
      if (d.status === 'FROZEN') dot.className = 'dot frozen';
      else if (d.status !== 'COMPLIANT') dot.className = 'dot warn';
      else dot.className = 'dot';
      title.textContent = 'EVSecForge: ' + d.status;
      sub.textContent =
        d.passedStations + '/' + d.totalStations + ' Stations Cleared · ' + d.totalBlockers + ' Blockers';
    })
    .catch(function () {
      dot.className = 'dot warn';
      sub.textContent = 'Posture feed unavailable';
    });
})();
