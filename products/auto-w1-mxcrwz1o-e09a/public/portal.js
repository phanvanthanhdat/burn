(function () {
  const form = document.getElementById('portalAuthForm');
  const out = document.getElementById('portalViewOutput');

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(form);
    const authRes = await fetch('/api/v1/portal/auth', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        sessionId: fd.get('sessionId'),
        pin: fd.get('pin'),
      }),
    });
    const authData = await authRes.json();
    if (!authRes.ok) {
      out.textContent = JSON.stringify({ error: authData.error }, null, 2);
      return;
    }
    const viewRes = await fetch('/api/v1/portal/view', {
      headers: { authorization: `Bearer ${authData.token}` },
    });
    const viewData = await viewRes.json();
    out.textContent = JSON.stringify(viewData, null, 2);
  });
})();
