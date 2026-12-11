(function () {
  'use strict';

  var scriptEl = document.currentScript;
  if (!scriptEl) return;

  var server = (scriptEl.getAttribute('data-server') || window.location.origin || '').replace(/\/+$/, '');
  var portalSlug = scriptEl.getAttribute('data-portal') || '';

  var host = document.createElement('div');
  scriptEl.parentNode.insertBefore(host, scriptEl.nextSibling);
  var shadow = host.attachShadow({ mode: 'open' });

  var style = document.createElement('style');
  style.textContent = [
    '.af-badge { font-family: system-ui, sans-serif; display: inline-flex; align-items: center; gap: 10px; background: #0f172a; color: #f8fafc; border: 1px solid #334155; border-radius: 999px; padding: 8px 14px; font-size: 12px; }',
    '.af-dot { width: 9px; height: 9px; border-radius: 50%; background: #22c55e; display: inline-block; }',
    '.af-dot.frozen { background: #ef4444; }',
    '.af-link { color: #38bdf8; text-decoration: none; font-weight: 600; }',
  ].join('\n');
  shadow.appendChild(style);

  var box = document.createElement('div');
  box.className = 'af-badge';

  var dot = document.createElement('span');
  dot.className = 'af-dot';
  var label = document.createElement('span');
  label.textContent = 'ApprovalForge Spend Governance: loading...';

  box.appendChild(dot);
  box.appendChild(label);

  if (portalSlug) {
    var link = document.createElement('a');
    link.className = 'af-link';
    link.href = server + '/portal/' + encodeURIComponent(portalSlug);
    link.target = '_blank';
    link.rel = 'noopener noreferrer';
    link.textContent = 'Vendor Portal';
    box.appendChild(link);
  }
  shadow.appendChild(box);

  fetch(server + '/api/public/summary')
    .then(function (r) { return r.json(); })
    .then(function (data) {
      if (data.workspaceFrozen) {
        dot.className = 'af-dot frozen';
        label.textContent = 'ApprovalForge: SPEND FROZEN (Grade ' + (data.grade || 'D') + ')';
      } else {
        label.textContent = 'ApprovalForge SOX Posture: ' + data.postureScore + '/100 (' + data.grade + ') · 3-Way Clean ' + data.cleanMatchRatePct + '%';
      }
    })
    .catch(function () {
      label.textContent = 'ApprovalForge Posture Unavailable';
    });
})();
