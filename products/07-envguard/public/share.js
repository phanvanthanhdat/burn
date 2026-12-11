(() => {
  const $ = (id) => document.getElementById(id);

  function getShareId() {
    const parts = window.location.pathname.split('/').filter(Boolean);
    if (parts[0] === 'share' && parts[1]) return decodeURIComponent(parts[1]);
    return new URLSearchParams(window.location.search).get('id') || '';
  }

  function getZkFragmentKey() {
    const hash = window.location.hash || '';
    const match = hash.match(/zk=([A-Za-z0-9_-]+)/);
    return match ? match[1] : '';
  }

  function base64UrlToBytes(str) {
    const padded = str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4);
    const bin = atob(padded);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
    return out;
  }

  async function decryptClientZeroKnowledge(envelopeStr, fragmentKey) {
    const parsed = JSON.parse(envelopeStr);
    if (!parsed || parsed.zk !== 'v1' || !parsed.iv || !parsed.ct) {
      throw new Error('Malformed zero-knowledge payload');
    }
    if (!fragmentKey) {
      throw new Error('Missing #zk decryption key in URL fragment. Ask the sender for the complete link including #zk=...');
    }
    const rawKey = base64UrlToBytes(fragmentKey);
    const iv = base64UrlToBytes(parsed.iv);
    const ct = base64UrlToBytes(parsed.ct);
    const cryptoKey = await window.crypto.subtle.importKey('raw', rawKey, { name: 'AES-GCM' }, false, ['decrypt']);
    const plainBuf = await window.crypto.subtle.decrypt({ name: 'AES-GCM', iv }, cryptoKey, ct);
    return new TextDecoder().decode(plainBuf);
  }

  function showError(msg) {
    $('errorBox').style.display = 'block';
    $('errorBox').textContent = msg;
  }

  const shareId = getShareId();
  const zkKey = getZkFragmentKey();

  async function loadMeta() {
    if (!shareId) {
      $('dropTitle').textContent = 'No Secret Drop Specified';
      $('dropStatusBadge').textContent = 'INVALID';
      $('dropStatusBadge').className = 'badge badge-err';
      showError('Missing share ID in URL. Expected /share/<id>.');
      return;
    }

    try {
      const res = await fetch(`/api/public/shares/${encodeURIComponent(shareId)}/meta`);
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);

      $('dropTitle').textContent = data.title || 'One-Time Secret Drop';
      $('dropNote').textContent = data.note || 'Protected with AES-256-GCM envelope encryption. Destroys itself after view limit or expiry.';
      $('dropStatusBadge').textContent = data.status;
      $('dropStatusBadge').className = data.status === 'ACTIVE' ? 'badge badge-ok' : 'badge badge-err';

      $('metaBox').innerHTML = `
        Views remaining: <strong>${Number(data.remainingViews)}</strong> of ${Number(data.maxViews)}<br>
        Expires: <strong>${new Date(data.expiresAt).toLocaleString()}</strong><br>
        Encryption: <strong>${data.zeroKnowledgeClientKey ? 'Zero-Knowledge Browser #zk + AES-256-GCM' : 'Server AES-256-GCM Envelope'}</strong>
        ${data.passphraseProtected ? ' • <strong>Passphrase Required</strong>' : ''}
      `;

      if (data.status !== 'ACTIVE') {
        showError(`This secret drop is ${data.status} and can no longer be viewed.`);
        return;
      }

      if (data.passphraseProtected) {
        $('passphraseField').style.display = 'block';
      }
      $('claimPanel').style.display = 'block';
    } catch (err) {
      $('dropStatusBadge').textContent = 'UNAVAILABLE';
      $('dropStatusBadge').className = 'badge badge-err';
      showError(err.message);
    }
  }

  $('btnClaimSecret').onclick = async () => {
    $('errorBox').style.display = 'none';
    try {
      const res = await fetch(`/api/public/shares/${encodeURIComponent(shareId)}/claim`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ passphrase: $('passphraseInput').value || '' })
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);

      let finalSecret = data.payload;
      if (data.zeroKnowledgeClientKey) {
        finalSecret = await decryptClientZeroKnowledge(data.payload, zkKey);
      }

      $('claimPanel').style.display = 'none';
      $('revealedPanel').style.display = 'block';
      $('secretOutput').textContent = finalSecret;
      $('burnBanner').textContent = data.burnedNow
        ? 'BURNED — Permanently destroyed from server'
        : `Revealed (${data.remainingViews} view(s) remaining)`;
      $('burnBanner').className = data.burnedNow ? 'badge badge-err' : 'badge badge-warn';
      $('dropStatusBadge').textContent = data.burnedNow ? 'BURNED' : 'ACTIVE';
      $('dropStatusBadge').className = data.burnedNow ? 'badge badge-err' : 'badge badge-ok';
    } catch (err) {
      showError(err.message);
    }
  };

  $('btnCopySecret').onclick = () => {
    navigator.clipboard?.writeText($('secretOutput').textContent);
    $('btnCopySecret').textContent = 'Copied!';
    setTimeout(() => { $('btnCopySecret').textContent = 'Copy Secret'; }, 1500);
  };

  loadMeta();
})();
