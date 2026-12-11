'use strict';

(function () {
  const script = document.currentScript;
  const endpoint = (script && script.getAttribute('data-endpoint')) || '/api/widget/posture';
  const host = document.createElement('div');
  const shadow = host.attachShadow({ mode: 'open' });

  const style = document.createElement('style');
  style.textContent =
    '.pill{display:inline-flex;align-items:center;gap:8px;padding:6px 12px;border-radius:999px;background:#0f172a;color:#f8fafc;border:1px solid #334155;font:600 12px/1.2 system-ui,sans-serif}.dot{width:8px;height:8px;border-radius:50%;background:#10b981}.dot.warn{background:#f59e0b}.dot.fail{background:#ef4444}';

  const pill = document.createElement('div');
  pill.className = 'pill';
  const dot = document.createElement('span');
  dot.className = 'dot';
  const text = document.createElement('span');
  text.textContent = 'RoboSecForge: Checking EU 2023/1230 posture...';

  pill.appendChild(dot);
  pill.appendChild(text);
  shadow.appendChild(style);
  shadow.appendChild(pill);

  if (script && script.parentNode) {
    script.parentNode.insertBefore(host, script.nextSibling);
  } else {
    document.body.appendChild(host);
  }

  fetch(endpoint)
    .then((r) => r.json())
    .then((data) => {
      if (data.globalFreeze) {
        dot.className = 'dot fail';
        text.textContent = 'RoboSecForge: PLANT SAFETY FREEZE ACTIVE';
      } else if (data.totalBlockers > 0) {
        dot.className = 'dot warn';
        text.textContent = `RoboSecForge EU 2023/1230: ${data.passedCells}/${data.totalCells} Cells PASS (${data.totalBlockers} blockers)`;
      } else {
        dot.className = 'dot';
        text.textContent = `RoboSecForge EU 2023/1230: ${data.passedCells}/${data.totalCells} Cells Verified`;
      }
    })
    .catch(() => {
      dot.className = 'dot fail';
      text.textContent = 'RoboSecForge: Posture Unavailable';
    });
})();
