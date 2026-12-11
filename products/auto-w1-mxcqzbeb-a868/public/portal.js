(function () {
  const tokenInput = document.getElementById('portalToken');
  const pinInput = document.getElementById('portalPin');
  const output = document.getElementById('portalOutput');

  document.getElementById('portalAuthBtn').addEventListener('click', async () => {
    output.textContent = 'Verifying Ed25519 signature, JTI revocation status, and PIN...';
    try {
      const res = await fetch('/api/v1/portal/view', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ token: tokenInput.value.trim(), pin: pinInput.value.trim() }),
      });
      const data = await res.json();
      output.textContent = `HTTP ${res.status}\n${JSON.stringify(data, null, 2)}`;
    } catch (err) {
      output.textContent = `Portal connection error: ${err.message}`;
    }
  });
})();
