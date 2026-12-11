'use strict';

(function mountFedRampPostureWidget() {
  const script = document.currentScript;
  if (!script) return;
  const baseUrl = (script.getAttribute('data-base-url') || '').replace(/\/+$/, '');
  const packageId = script.getAttribute('data-package-id') || 'pkg_gsa_mod_001';

  const host = document.createElement('div');
  script.parentNode.insertBefore(host, script.nextSibling);
  const shadow = host.attachShadow({ mode: 'open' });

  const style = document.createElement('style');
  style.textContent = [
    '.fr-badge { font-family: system-ui, sans-serif; display: inline-flex; align-items: center; gap: 10px;',
    '  background: #0b192c; color: #e6f0ff; border: 1px solid #1e3a5f; border-radius: 10px; padding: 10px 14px; font-size: 13px; }',
    '.fr-dot { width: 10px; height: 10px; border-radius: 50%; background: #22c55e; flex-shrink: 0; }',
    '.fr-dot.blocked { background: #ef4444; }',
    '.fr-meta { font-size: 11px; color: #93accb; }',
  ].join('\n');

  const box = document.createElement('div');
  box.className = 'fr-badge';
  const dot = document.createElement('span');
  dot.className = 'fr-dot';
  const textWrap = document.createElement('div');
  const title = document.createElement('div');
  title.textContent = 'Loading FedRAMP ConMon Posture...';
  const meta = document.createElement('div');
  meta.className = 'fr-meta';
  textWrap.append(title, meta);
  box.append(dot, textWrap);
  shadow.append(style, box);

  fetch(`${baseUrl}/api/public/posture/${encodeURIComponent(packageId)}`)
    .then((r) => r.json())
    .then((data) => {
      if (data.decision !== 'PASS') dot.classList.add('blocked');
      title.textContent = `FedRAMP ${data.impactLevel || ''} (${data.fedrampId || packageId}): ${data.decision || 'UNKNOWN'}`;
      meta.textContent = `800-53 Readiness ${data.readinessPct || '0.00'}% · 20x KSI ${data.ksiPassPct || '0.00'}%`;
    })
    .catch(() => {
      dot.classList.add('blocked');
      title.textContent = 'FedRAMP ConMon Posture Unavailable';
      meta.textContent = packageId;
    });
})();
