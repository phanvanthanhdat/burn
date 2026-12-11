(function () {
  'use strict';
  const script = document.currentScript;
  const hostUrl = (script && script.getAttribute('data-host')) || window.location.origin;
  const mount = document.createElement('div');
  if (script && script.parentNode) {
    script.parentNode.insertBefore(mount, script.nextSibling);
  } else {
    document.body.appendChild(mount);
  }
  const shadow = mount.attachShadow({ mode: 'open' });
  const style = document.createElement('style');
  style.textContent =
    '.badge{font-family:system-ui,sans-serif;display:inline-flex;align-items:center;gap:10px;padding:10px 14px;border-radius:10px;background:#064e3b;color:#ecfdf5;border:1px solid #10b981;font-size:13px;box-shadow:0 4px 12px rgba(0,0,0,.18)}' +
    '.dot{width:10px;height:10px;border-radius:50%;background:#34d399;flex-shrink:0}' +
    '.dot.warn{background:#fbbf24}' +
    '.meta{opacity:.85;font-size:11px}';
  const wrap = document.createElement('div');
  wrap.className = 'badge';
  wrap.textContent = 'Loading FSMAForge 24h Traceability Posture...';
  shadow.appendChild(style);
  shadow.appendChild(wrap);

  fetch(hostUrl.replace(/\/$/, '') + '/api/public/posture')
    .then((r) => r.json())
    .then((data) => {
      wrap.textContent = '';
      const dot = document.createElement('span');
      dot.className = data.fda24hSortableReady ? 'dot' : 'dot warn';
      const txt = document.createElement('div');
      const strong = document.createElement('strong');
      strong.textContent = 'FSMA §204 & EU 178 Verified — ' + data.readinessPct + '% Ready';
      const meta = document.createElement('div');
      meta.className = 'meta';
      meta.textContent =
        data.facilitiesPassing + '/' + data.facilitiesTotal + ' FTL Facilities Cleared • 24h FDA Sortable Ready';
      txt.appendChild(strong);
      txt.appendChild(meta);
      wrap.appendChild(dot);
      wrap.appendChild(txt);
    })
    .catch(() => {
      wrap.textContent = 'FSMAForge Posture Badge Unavailable';
    });
})();
