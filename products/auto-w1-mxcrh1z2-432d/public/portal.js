'use strict';

(function () {
  const sessionIdInput = document.getElementById('sessionIdInput');
  const pinInput = document.getElementById('pinInput');
  const loginBtn = document.getElementById('loginBtn');
  const portalStatus = document.getElementById('portalStatus');
  const portalDataCard = document.getElementById('portalDataCard');
  const portalDataOut = document.getElementById('portalDataOut');

  loginBtn.addEventListener('click', async () => {
    portalStatus.textContent = 'Authenticating PIN & issuing HYPT1 scoped token...';
    const loginRes = await fetch('/api/portal/login', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        sessionId: sessionIdInput.value.trim(),
        pin: pinInput.value.trim(),
      }),
    });
    const loginData = await loginRes.json().catch(() => ({}));
    if (!loginRes.ok) {
      portalStatus.textContent = `Access Denied (${loginRes.status}): ${loginData.error || 'Unknown error'}`;
      portalDataCard.classList.add('hidden');
      return;
    }

    const viewRes = await fetch('/api/portal/view', {
      headers: { 'x-portal-token': loginData.token },
    });
    const viewData = await viewRes.json().catch(() => ({}));
    if (!viewRes.ok) {
      portalStatus.textContent = `Portal View Blocked (${viewRes.status}): ${viewData.error || 'Unknown error'}`;
      return;
    }

    portalStatus.textContent = `HYPT1 Token Verified (JTI: ${loginData.jti}) · Expires: ${loginData.expiresAt}`;
    portalDataOut.textContent = JSON.stringify(viewData, null, 2);
    portalDataCard.classList.remove('hidden');
  });
})();
