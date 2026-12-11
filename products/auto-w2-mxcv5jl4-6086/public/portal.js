(() => {
  'use strict';

  const form = document.getElementById('portalForm');
  const out = document.getElementById('portalOutput');

  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const token = document.getElementById('portalTokenInput').value.trim();
    const pin = document.getElementById('portalPinInput').value.trim();
    const res = await fetch('/api/v1/portal/access', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ token, pin }),
    });
    const data = await res.json();
    out.textContent = JSON.stringify({ httpStatus: res.status, ...data }, null, 2);
  });
})();
