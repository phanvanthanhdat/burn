(function () {
  'use strict';

  var currentScript = document.currentScript;
  var baseUrl = (currentScript && currentScript.getAttribute('data-bessforge-url')) || window.location.origin;
  var mountSelector = (currentScript && currentScript.getAttribute('data-mount')) || null;

  var host = document.createElement('div');
  host.setAttribute('data-bessforge-widget', '1');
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
    '.badge { display: flex; align-items: center; gap: 10px; background: #0f172a; color: #fef3c7; border: 1px solid #f59e0b; border-radius: 10px; padding: 10px 14px; font-size: 13px; box-shadow: 0 6px 18px rgba(15,23,42,0.28); }',
    '.dot { width: 10px; height: 10px; border-radius: 50%; background: #10b981; flex-shrink: 0; }',
    '.dot.warn { background: #f59e0b; }',
    '.dot.frozen { background: #ef4444; }',
    '.title { font-weight: 700; letter-spacing: 0.01em; }',
    '.sub { font-size: 11px; color: #fde68a; }',
  ].join('\n');

  var card = document.createElement('div');
  card.className = 'badge';
  var dot = document.createElement('span');
  dot.className = 'dot';
  var col = document.createElement('div');
  var title = document.createElement('div');
  title.className = 'title';
  title.textContent = 'BESSForge Safety & OT Posture';
  var sub = document.createElement('div');
  sub.className = 'sub';
  sub.textContent = 'Checking NFPA 855 / UL 9540A / IEEE 1547...';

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
      title.textContent = 'BESSForge: ' + d.status;
      sub.textContent =
        d.passedSites + '/' + d.totalSites + ' Sites Cleared · ' + d.totalCapacityMwh + ' MWh · ' + d.totalBlockers + ' Blockers';
    })
    .catch(function () {
      dot.className = 'dot warn';
      sub.textContent = 'Posture feed unavailable';
    });
})();
