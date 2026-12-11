'use strict';

(function () {
  const form = document.getElementById('portalForm');
  const tokenInput = document.getElementById('portalToken');
  const pinInput = document.getElementById('portalPin');
  const out = document.getElementById('portalOut');

  const params = new URLSearchParams(window.location.search);
  if (params.get('token')) {
    tokenInput.value = params.get('token');
  }

  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const url = `/api/v1/portal/view?token=${encodeURIComponent(tokenInput.value.trim())}`;
      const res = await fetch(url, {
        headers: pinInput.value ? { 'x-portal-pin': pinInput.value.trim() } : {},
      });
      const data = await res.json();
      if (!res.ok) {
        out.textContent = `Access denied (${res.status}): ${(data && data.error && data.error.message) || 'Unknown error'}`;
        return;
      }
      out.textContent = JSON.stringify(data, null, 2);
    } catch (err) {
      out.textContent = `Portal error: ${err.message}`;
    }
  });
})();
