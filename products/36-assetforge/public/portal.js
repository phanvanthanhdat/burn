'use strict';

(function () {
  const params = new URLSearchParams(window.location.search);
  const portalToken = params.get('token') || '';
  let unlockToken = '';

  const $ = (id) => document.getElementById(id);

  function esc(val) {
    return String(val ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function showToast(msg, isError = false) {
    const el = $('portalToast');
    el.textContent = msg;
    el.classList.remove('hidden', 'error');
    if (isError) el.classList.add('error');
  }

  async function portalFetch(url, options = {}) {
    const headers = {
      'Content-Type': 'application/json',
      'X-Portal-Token': portalToken,
      ...(options.headers || {})
    };
    if (unlockToken) headers['X-Portal-Unlock'] = unlockToken;
    const res = await fetch(url, { ...options, headers });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  async function loadSession() {
    if (!portalToken) {
      return showToast('Missing portal access token in URL.', true);
    }
    try {
      const data = await portalFetch('/api/portal/session');
      $('portalWorkspace').textContent = `${data.workspace || 'AssetForge'} — Hardware Portal`;
      if (data.pinRequired && !data.pinUnlocked) {
        $('pinGateSection').classList.remove('hidden');
        $('portalMainSection').classList.add('hidden');
        $('pinWelcomeText').textContent = `Hi ${data.employeeFirstName || 'there'}, please enter your portal PIN to view your assigned hardware.`;
        return;
      }
      $('pinGateSection').classList.add('hidden');
      $('portalMainSection').classList.remove('hidden');
      renderSession(data);
    } catch (err) {
      showToast(err.message, true);
    }
  }

  function renderSession(data) {
    $('employeeHeading').textContent = `${data.employee.name} (${data.employee.email})`;
    $('employeeStatusPill').textContent = data.employee.status;

    const banner = $('offboardingBanner');
    if (data.offboardingActive) {
      banner.textContent = `Offboarding return active — return devices by ${(data.returnDueAt || '').slice(0, 10)} to: ${data.shippingAddress}`;
      banner.classList.remove('hidden');
    } else {
      banner.classList.add('hidden');
    }

    const devicesEl = $('portalDevicesList');
    if (!data.assets || data.assets.length === 0) {
      devicesEl.innerHTML = '<div class="panel muted">No corporate hardware currently assigned to your account.</div>';
    } else {
      devicesEl.innerHTML = data.assets.map((a) => {
        const handoverForm = a.requiresHandoverSignature ? `
          <form class="form-grid" data-handover-asset="${esc(a.id)}">
            <input name="confirmedSerial" class="input mono" placeholder="Type full Serial Number (ends ${esc(a.serialMask)})" required>
            <select name="conditionGrade" class="input">
              <option value="EXCELLENT">EXCELLENT</option>
              <option value="GOOD">GOOD</option>
              <option value="MINOR_WEAR">MINOR_WEAR</option>
              <option value="DAMAGED">DAMAGED</option>
            </select>
            <label class="check-label"><input type="checkbox" name="acceptedPolicyTerms" required> I confirm receipt &amp; accept IT security policy</label>
            <button class="btn btn-primary" type="submit">Sign AFHC1 Handover Receipt</button>
          </form>
        ` : '';

        const returnForm = a.returnWorkflow && a.returnWorkflow.returnStatus === 'RETURN_REQUESTED' ? `
          <form class="form-grid" data-return-asset="${esc(a.id)}">
            <select name="carrier" class="input">
              <option value="FEDEX">FEDEX</option>
              <option value="UPS">UPS</option>
              <option value="DHL">DHL</option>
              <option value="IN_PERSON">IN_PERSON</option>
            </select>
            <input name="trackingNumber" class="input mono" placeholder="Return Tracking Number" required>
            <button class="btn btn-secondary" type="submit">Submit Return Shipment</button>
          </form>
        ` : '';

        return `
          <div class="device-card">
            <div class="panel-head">
              <div>
                <strong>${esc(a.manufacturer)} ${esc(a.model)}</strong>
                <div class="muted small mono">${esc(a.assetTag)} | Serial Mask: ${esc(a.serialMask)} | ${esc(a.specs || a.category)}</div>
              </div>
              <span class="pill">${esc(a.status)}</span>
            </div>
            ${a.handoverCertificateId ? `<div class="small muted">Handover signed: <span class="mono">${esc(a.handoverCertificateId)}</span></div>` : ''}
            ${a.returnWorkflow && a.returnWorkflow.trackingNumber ? `<div class="small muted">Return shipment: ${esc(a.returnWorkflow.carrier)} <span class="mono">${esc(a.returnWorkflow.trackingNumber)}</span> (${esc(a.returnWorkflow.returnStatus)})</div>` : ''}
            ${handoverForm}
            ${returnForm}
          </div>
        `;
      }).join('');
    }

    const certsEl = $('portalCertsList');
    certsEl.innerHTML = (!data.handoverCertificates || data.handoverCertificates.length === 0)
      ? '<div class="muted small">No signed handover receipts yet.</div>'
      : data.handoverCertificates.map((c) => `
        <div class="code-box">
          <strong>${esc(c.summary)}</strong>\nCert ID: ${esc(c.id)} | Fingerprint: ${esc(c.fingerprint)}\nToken: ${esc(c.certificate)}
        </div>
      `).join('');
  }

  $('pinUnlockForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const res = await portalFetch('/api/portal/unlock', {
        method: 'POST',
        body: JSON.stringify({ pin: $('pinInput').value.trim() })
      });
      unlockToken = res.unlockToken || '';
      showToast('Portal unlocked.');
      loadSession();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.body.addEventListener('submit', async (e) => {
    const hForm = e.target.closest('[data-handover-asset]');
    if (hForm) {
      e.preventDefault();
      const assetId = hForm.dataset.handoverAsset;
      const fd = new FormData(hForm);
      try {
        const res = await portalFetch(`/api/portal/handover/${encodeURIComponent(assetId)}`, {
          method: 'POST',
          body: JSON.stringify({
            confirmedSerial: fd.get('confirmedSerial'),
            conditionGrade: fd.get('conditionGrade'),
            acceptedPolicyTerms: fd.get('acceptedPolicyTerms') === 'on'
          })
        });
        showToast(`Signed Ed25519 Handover Receipt: ${res.certificate.id}`);
        loadSession();
      } catch (err) {
        showToast(err.message, true);
      }
      return;
    }

    const rForm = e.target.closest('[data-return-asset]');
    if (rForm) {
      e.preventDefault();
      const assetId = rForm.dataset.returnAsset;
      const fd = new FormData(rForm);
      try {
        await portalFetch(`/api/portal/return-shipment/${encodeURIComponent(assetId)}`, {
          method: 'POST',
          body: JSON.stringify({
            carrier: fd.get('carrier'),
            trackingNumber: fd.get('trackingNumber')
          })
        });
        showToast('Return shipping tracking submitted to IT Operations.');
        loadSession();
      } catch (err) {
        showToast(err.message, true);
      }
    }
  });

  loadSession();
})();
