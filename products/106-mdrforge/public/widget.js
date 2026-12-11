'use strict';

(function () {
  const script = document.currentScript;
  if (!script) return;
  const baseUrl = (script.getAttribute('data-base-url') || '').replace(/\/$/, '');
  const deviceId = script.getAttribute('data-device-id') || '';

  const host = document.createElement('div');
  script.parentNode.insertBefore(host, script.nextSibling);
  const shadow = host.attachShadow({ mode: 'open' });

  const style = document.createElement('style');
  style.textContent =
    '.badge{display:inline-flex;align-items:center;gap:8px;padding:8px 12px;border-radius:10px;background:#0f172a;color:#f8fafc;border:1px solid #334155;font-family:system-ui,sans-serif;font-size:12px}.dot{width:8px;height:8px;border-radius:50%;background:#10b981}.dot.blocked{background:#ef4444}';
  const wrap = document.createElement('div');
  wrap.className = 'badge';
  const dot = document.createElement('span');
  dot.className = 'dot';
  const label = document.createElement('span');
  label.textContent = 'MDRForge: Verifying conformity...';
  wrap.appendChild(dot);
  wrap.appendChild(label);
  shadow.appendChild(style);
  shadow.appendChild(wrap);

  const query = deviceId ? `?deviceId=${encodeURIComponent(deviceId)}` : '';
  fetch(`${baseUrl}/api/public/posture${query}`)
    .then((r) => r.json())
    .then((data) => {
      const ok = data && data.decision === 'PASS';
      dot.className = ok ? 'dot' : 'dot blocked';
      label.textContent = `MDRForge · ${data.deviceName || 'Device'} (${data.euMdrClass || 'MDR'}) · ${data.decision || 'UNKNOWN'} (${data.readinessPct || '0.00'}%)`;
    })
    .catch(() => {
      dot.className = 'dot blocked';
      label.textContent = 'MDRForge · Conformity Status Unavailable';
    });
})();
