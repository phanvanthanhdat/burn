(function () {
  'use strict';

  const tokenInput = document.getElementById('portalTokenInput');
  const pinInput = document.getElementById('portalPinInput');
  const statusEl = document.getElementById('portalStatus');
  const outEl = document.getElementById('portalDataOut');

  document.getElementById('unlockPortalBtn').addEventListener('click', async () => {
    statusEl.textContent = 'Verifying LNPT1 Ed25519 signature and PIN...';
    const token = tokenInput.value.trim();
    const pin = pinInput.value.trim();
    try {
      const res = await fetch('/api/v1/portal/view', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({ pin }),
      });
      const data = await res.json();
      if (!res.ok) {
        statusEl.textContent = `Access denied (${res.status}): ${data.error || 'Unauthorized'}`;
        outEl.textContent = JSON.stringify(data, null, 2);
        return;
      }
      statusEl.textContent = `Authorized for ${data.regulatorAuthority} — Scoped exclusively to ${data.facility.name}`;
      outEl.textContent = JSON.stringify(data, null, 2);
    } catch (err) {
      statusEl.textContent = `Network error: ${err.message}`;
    }
  });
})();
