'use strict';

(function mountHipaaPostureWidget() {
  const script = document.currentScript;
  if (!script) return;
  const baseUrl = (script.getAttribute('data-base-url') || '').replace(/\/+$/, '');
  const entityId = script.getAttribute('data-entity-id') || 'ent_telehealth_001';

  const host = document.createElement('div');
  script.parentNode.insertBefore(host, script.nextSibling);
  const shadow = host.attachShadow({ mode: 'open' });

  const style = document.createElement('style');
  style.textContent = [
    '.hf-badge { font-family: system-ui, sans-serif; display: inline-flex; align-items: center; gap: 10px;',
    '  background: #081e24; color: #e6f7f5; border: 1px solid #1d4450; border-radius: 10px; padding: 10px 14px; font-size: 13px; }',
    '.hf-dot { width: 10px; height: 10px; border-radius: 50%; background: #22c55e; flex-shrink: 0; }',
    '.hf-dot.blocked { background: #ef4444; }',
    '.hf-meta { font-size: 11px; color: #8fb8c0; }',
  ].join('\n');

  const box = document.createElement('div');
  box.className = 'hf-badge';
  const dot = document.createElement('span');
  dot.className = 'hf-dot';
  const textWrap = document.createElement('div');
  const title = document.createElement('div');
  title.textContent = 'Loading HIPAA Security Posture...';
  const meta = document.createElement('div');
  meta.className = 'hf-meta';
  textWrap.append(title, meta);
  box.append(dot, textWrap);
  shadow.append(style, box);

  fetch(`${baseUrl}/api/public/posture/${encodeURIComponent(entityId)}`)
    .then((r) => r.json())
    .then((data) => {
      if (data.decision !== 'PASS') dot.classList.add('blocked');
      title.textContent = `HIPAA 45 CFR §164 (${data.entityName || entityId}): ${data.decision || 'UNKNOWN'}`;
      meta.textContent = `Readiness ${data.readinessPct || '0.00'}% · 2025 NPRM ${data.nprmReadinessPct || '0.00'}%`;
    })
    .catch(() => {
      dot.classList.add('blocked');
      title.textContent = 'HIPAA Posture Unavailable';
      meta.textContent = entityId;
    });
})();
