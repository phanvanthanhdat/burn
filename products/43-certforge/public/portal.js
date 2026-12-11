'use strict';

(function initPartnerPortal() {
  const params = new URLSearchParams(window.location.search);
  const urlToken = params.get('token') || '';
  const tokenInput = document.getElementById('portalTokenInput');
  if (urlToken) tokenInput.value = urlToken;

  function showMsg(msg) {
    const el = document.getElementById('portalToast');
    el.textContent = msg;
    el.classList.remove('hidden');
  }

  document.getElementById('unlockPortalBtn').addEventListener('click', async () => {
    try {
      const token = tokenInput.value.trim();
      const pin = document.getElementById('portalPinInput').value.trim();
      const res = await fetch('/api/portal/unlock', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token, pin })
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      document.getElementById('scopedCertCard').classList.remove('hidden');
      document.getElementById('scopedCnTitle').textContent = `${data.certificate.commonName} (${data.portal.partnerName})`;
      document.getElementById('scopedTierBadge').textContent = `${data.certificate.expiryTier} (${data.certificate.daysRemaining}d)`;
      document.getElementById('scopedCertDetails').textContent = JSON.stringify(data.certificate, null, 2);
      showMsg('Scoped certificate unlocked securely.');
    } catch (err) {
      showMsg(`Unlock failed: ${err.message}`);
    }
  });

  document.getElementById('submitPartnerPemBtn').addEventListener('click', async () => {
    try {
      const token = tokenInput.value.trim();
      const pin = document.getElementById('portalPinInput').value.trim();
      const pem = document.getElementById('partnerPemInput').value.trim();
      const notes = document.getElementById('partnerNotesInput').value.trim();
      const res = await fetch('/api/portal/submit-pem', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token, pin, pem, notes })
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      showMsg(`Submitted ${data.commonName} (${data.fingerprint256.slice(0, 23)}...) — Status: ${data.status}`);
    } catch (err) {
      showMsg(`Submission failed: ${err.message}`);
    }
  });
})();
