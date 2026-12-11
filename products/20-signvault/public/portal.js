(() => {
  'use strict';

  const CANVAS_W = 420;
  const CANVAS_H = 150;

  const portalState = {
    token: '',
    unlockedAccessCode: null,
    data: null,
    sigMode: 'draw', // 'draw' | 'type'
    fontStyle: 'cursive', // 'cursive' | 'serif' | 'mono'
    strokes: [], // Array of Array<{x: number, y: number}>
    drawing: false,
    activePointerId: null
  };

  const $ = (id) => document.getElementById(id);

  function escapeHtml(val) {
    return String(val ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function statusPill(status) {
    const clean = String(status || 'unknown').toLowerCase();
    return `<span class="pill pill-${escapeHtml(clean)}">${escapeHtml(clean.replace(/_/g, ' '))}</span>`;
  }

  function formatDate(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    return d.toLocaleString(undefined, {
      year: 'numeric',
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit'
    });
  }

  function toast(message, type = 'info') {
    const stack = $('toastStack');
    const el = document.createElement('div');
    el.className = `toast ${type}`;
    el.innerHTML = `<span>${escapeHtml(message)}</span>`;
    stack.appendChild(el);
    setTimeout(() => el.remove(), 4500);
  }

  function showOnlySection(sectionId) {
    const ids = [
      'portalTokenEntrySection',
      'portalErrorSection',
      'portalPinLockSection',
      'portalWorkspaceSection'
    ];
    for (const id of ids) {
      const el = $(id);
      if (!el) continue;
      if (id === sectionId) {
        el.style.display = id === 'portalWorkspaceSection' ? 'flex' : 'block';
      } else {
        el.style.display = 'none';
      }
    }
  }

  // =========================================================================
  // Portal API Client (X-Portal-Token Header)
  // =========================================================================
  async function portalFetch(path, options = {}) {
    const headers = new Headers(options.headers || {});
    if (portalState.token) {
      headers.set('X-Portal-Token', portalState.token);
    }
    if (portalState.unlockedAccessCode && options.includeAccessCodeHeader) {
      headers.set('X-Access-Code', portalState.unlockedAccessCode);
    }
    let body = options.body;
    if (body !== undefined && typeof body !== 'string') {
      headers.set('Content-Type', 'application/json');
      body = JSON.stringify(body);
    }
    const res = await fetch(path, {
      method: options.method || 'GET',
      headers,
      body
    });
    const ct = res.headers.get('content-type') || '';
    const isJson = ct.includes('application/json');
    const payload = isJson ? await res.json().catch(() => ({})) : await res.text();
    if (!res.ok) {
      const msg = isJson && payload && payload.error ? payload.error : `HTTP ${res.status}`;
      const err = new Error(msg);
      err.status = res.status;
      err.code = isJson && payload ? payload.code : 'ERROR';
      throw err;
    }
    return payload;
  }

  // =========================================================================
  // Signature Canvas Pad (SVG Path Capture)
  // =========================================================================
  function round1(n) {
    return Math.round(n * 10) / 10;
  }

  function getCanvasCoords(canvas, evt) {
    const rect = canvas.getBoundingClientRect();
    const scaleX = CANVAS_W / (rect.width || CANVAS_W);
    const scaleY = CANVAS_H / (rect.height || CANVAS_H);
    const x = Math.max(0, Math.min(CANVAS_W, (evt.clientX - rect.left) * scaleX));
    const y = Math.max(0, Math.min(CANVAS_H, (evt.clientY - rect.top) * scaleY));
    return { x: round1(x), y: round1(y) };
  }

  function redrawCanvas() {
    const canvas = $('sigCanvas');
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    ctx.clearRect(0, 0, CANVAS_W, CANVAS_H);
    ctx.lineCap = 'round';
    ctx.lineJoin = 'round';
    ctx.lineWidth = 2.6;
    ctx.strokeStyle = '#0f172a';

    for (const stroke of portalState.strokes) {
      if (!stroke.length) continue;
      ctx.beginPath();
      ctx.moveTo(stroke[0].x, stroke[0].y);
      if (stroke.length === 1) {
        ctx.lineTo(stroke[0].x + 0.5, stroke[0].y + 0.5);
      } else {
        for (let i = 1; i < stroke.length; i++) {
          ctx.lineTo(stroke[i].x, stroke[i].y);
        }
      }
      ctx.stroke();
    }

    const hint = $('sigStrokeCountHint');
    if (hint) {
      const n = portalState.strokes.length;
      hint.textContent = `${n} stroke${n === 1 ? '' : 's'} captured`;
    }
  }

  function strokesToSafeSvgPaths() {
    const paths = [];
    for (const stroke of portalState.strokes) {
      if (!stroke.length) continue;
      if (stroke.length === 1) {
        const p = stroke[0];
        paths.push(`M ${p.x} ${p.y} L ${round1(p.x + 1)} ${round1(p.y + 1)}`);
      } else {
        const cmds = [`M ${stroke[0].x} ${stroke[0].y}`];
        for (let i = 1; i < stroke.length; i++) {
          cmds.push(`L ${stroke[i].x} ${stroke[i].y}`);
        }
        paths.push(cmds.join(' '));
      }
    }
    return paths;
  }

  function setupSignatureCanvas() {
    const canvas = $('sigCanvas');
    if (!canvas) return;

    canvas.addEventListener('pointerdown', (e) => {
      e.preventDefault();
      canvas.setPointerCapture(e.pointerId);
      portalState.drawing = true;
      portalState.activePointerId = e.pointerId;
      const pt = getCanvasCoords(canvas, e);
      portalState.strokes.push([pt]);
      redrawCanvas();
    });

    canvas.addEventListener('pointermove', (e) => {
      if (!portalState.drawing || e.pointerId !== portalState.activePointerId) return;
      e.preventDefault();
      const pt = getCanvasCoords(canvas, e);
      const current = portalState.strokes[portalState.strokes.length - 1];
      if (!current) return;
      const last = current[current.length - 1];
      if (!last || Math.hypot(pt.x - last.x, pt.y - last.y) >= 1.5) {
        current.push(pt);
        redrawCanvas();
      }
    });

    const finishStroke = (e) => {
      if (!portalState.drawing || e.pointerId !== portalState.activePointerId) return;
      portalState.drawing = false;
      portalState.activePointerId = null;
      redrawCanvas();
    };

    canvas.addEventListener('pointerup', finishStroke);
    canvas.addEventListener('pointercancel', finishStroke);
    canvas.addEventListener('lostpointercapture', finishStroke);

    $('sigClearBtn').addEventListener('click', () => {
      portalState.strokes = [];
      redrawCanvas();
    });

    $('sigUndoBtn').addEventListener('click', () => {
      portalState.strokes.pop();
      redrawCanvas();
    });
  }

  function switchSignatureTab(mode) {
    portalState.sigMode = mode === 'type' ? 'type' : 'draw';
    document.querySelectorAll('[data-sig-tab]').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.sigTab === portalState.sigMode);
    });
    $('sigDrawPanel').style.display = portalState.sigMode === 'draw' ? 'flex' : 'none';
    $('sigTypePanel').style.display = portalState.sigMode === 'type' ? 'flex' : 'none';
  }

  function updateTypedSignaturePreview() {
    const text = $('typedSigInput').value.trim();
    const preview = $('typedSigPreview');
    preview.textContent = text || 'Your Signature';
    preview.className = `typed-sig-preview font-${portalState.fontStyle}`;
  }

  // =========================================================================
  // Dynamic Assigned Fields Rendering & Collection
  // =========================================================================
  function renderAssignedFields(fields, signer) {
    const container = $('portalDynamicFields');
    const nonSigFields = (fields || []).filter((f) => f.type !== 'signature');
    if (nonSigFields.length === 0) {
      container.innerHTML = '';
      return;
    }

    const today = new Date().toISOString().slice(0, 10);
    container.innerHTML = nonSigFields
      .map((f) => {
        const reqBadge = f.required ? '<span style="color:var(--rose);">*</span>' : '<span class="form-hint">(optional)</span>';
        const keyAttr = escapeHtml(f.key);
        const typeAttr = escapeHtml(f.type);
        const reqAttr = f.required ? 'required' : '';

        if (f.type === 'checkbox') {
          return `
            <div class="form-field">
              <label class="checkbox-row">
                <input type="checkbox" data-field-key="${keyAttr}" data-field-type="${typeAttr}" ${reqAttr}>
                <span>${escapeHtml(f.label)} ${reqBadge}</span>
              </label>
            </div>
          `;
        }

        if (f.type === 'dropdown') {
          const opts = (f.options || [])
            .map((o) => `<option value="${escapeHtml(o)}">${escapeHtml(o)}</option>`)
            .join('');
          return `
            <div class="form-field">
              <label class="form-label">${escapeHtml(f.label)} ${reqBadge}</label>
              <select class="select" data-field-key="${keyAttr}" data-field-type="${typeAttr}" ${reqAttr}>
                <option value="">Select an option...</option>
                ${opts}
              </select>
            </div>
          `;
        }

        let defaultVal = '';
        if (f.type === 'date') defaultVal = today;
        else if (f.type === 'title' && signer.title) defaultVal = signer.title;
        else if (f.type === 'company' && signer.company) defaultVal = signer.company;

        const inputType = f.type === 'date' ? 'date' : 'text';
        const placeholder = f.placeholder || (f.type === 'initials' ? 'e.g. JD' : `Enter ${f.label}`);

        return `
          <div class="form-field">
            <label class="form-label">${escapeHtml(f.label)} ${reqBadge}</label>
            <input class="input" type="${inputType}" data-field-key="${keyAttr}" data-field-type="${typeAttr}" value="${escapeHtml(defaultVal)}" placeholder="${escapeHtml(placeholder)}" ${reqAttr}>
          </div>
        `;
      })
      .join('');
  }

  function collectAssignedFieldValues() {
    const values = {};
    const nodes = $('portalDynamicFields').querySelectorAll('[data-field-key]');
    for (const el of nodes) {
      const key = el.dataset.fieldKey;
      const type = el.dataset.fieldType;
      if (type === 'checkbox') {
        values[key] = Boolean(el.checked);
      } else {
        values[key] = String(el.value || '').trim();
      }
    }
    return values;
  }

  // =========================================================================
  // Portal State Rendering
  // =========================================================================
  function renderPortalView(data) {
    portalState.data = data;
    const { envelope, signer, fields, participants, certificateAvailable, legalDisclosure } = data;

    $('portalHeaderSubtitle').textContent = `${envelope.title} · ${signer.name} (${signer.role})`;
    $('portalEnvelopeStatusBadge').innerHTML = statusPill(envelope.status);

    // Completed Download Buttons
    $('portalDownloadCertBtn').style.display = certificateAvailable ? 'inline-flex' : 'none';
    $('portalOpenExecutedBtn').style.display = envelope.status === 'completed' ? 'inline-flex' : 'none';

    // PIN Lock Gate Check
    if (signer.accessCodeRequired && !signer.accessCodeUnlocked) {
      $('portalPinLockDesc').textContent = `Hello ${signer.name}, "${envelope.title}" requires a sender-provided access code before viewing or signing.`;
      $('portalPinError').style.display = 'none';
      $('portalPinInput').value = '';
      showOnlySection('portalPinLockSection');
      return;
    }

    // Main Unlocked Workspace
    showOnlySection('portalWorkspaceSection');

    // Paper Contract Sheet
    $('docPaperTitle').textContent = envelope.title;
    $('docPaperMeta').textContent = `Envelope: ${envelope.id} · Document SHA-256: ${envelope.documentSha256}`;
    if (envelope.message) {
      $('docPaperMessage').style.display = 'block';
      $('docPaperMessage').textContent = `Message from sender: ${envelope.message}`;
    } else {
      $('docPaperMessage').style.display = 'none';
    }
    // Server-sanitized HTML from renderContractSafeHtml
    $('docPaperBody').innerHTML = envelope.renderedHtml || '<p>No contract content available.</p>';

    // Identity & Participant Tracker
    $('portalSignerIdentity').textContent = `Signed in as ${signer.name} (${signer.email}) · Role: ${signer.role}`;
    $('portalRoutingBadge').innerHTML = statusPill(envelope.routingMode);

    $('portalParticipantsList').innerHTML = (participants || [])
      .map(
        (p) => `
        <div class="participant-item ${p.isYou ? 'is-you' : ''}">
          <div style="display:flex; align-items:center; gap:10px; min-width:0;">
            <span class="participant-order">${escapeHtml(p.routingOrder)}</span>
            <div style="min-width:0;">
              <div style="font-weight:600; font-size:13px; white-space:nowrap; overflow:hidden; text-overflow:ellipsis;">
                ${escapeHtml(p.name)} ${p.isYou ? '<span style="color:var(--indigo); font-size:11px;">(You)</span>' : ''}
              </div>
              <div class="mono" style="font-size:11px; color:var(--text-muted);">${escapeHtml(p.role)} · ${escapeHtml(p.recipientType)}</div>
            </div>
          </div>
          <div>${statusPill(p.status)}</div>
        </div>`
      )
      .join('');

    // Contextual Status Banner
    const banner = $('portalStatusBanner');
    if (envelope.status === 'completed') {
      banner.style.display = 'block';
      banner.innerHTML = `
        <div class="banner banner-emerald">
          <div>
            <strong style="font-size:15px;">Envelope Completed &amp; Ed25519 Sealed</strong>
            <div style="font-size:12px; margin-top:3px;">Completed at ${escapeHtml(formatDate(envelope.completedAt))}. You can download the cryptographic Completion Certificate JSON and printable executed A4 contract from the top bar.</div>
          </div>
          <span class="pill pill-verified">SEALED</span>
        </div>`;
    } else if (envelope.status === 'declined') {
      banner.style.display = 'block';
      banner.innerHTML = `
        <div class="banner banner-rose">
          <div>
            <strong style="font-size:15px;">Envelope Declined</strong>
            <div style="font-size:12px; margin-top:3px;">This signing session has been closed because a participant declined the agreement.</div>
          </div>
        </div>`;
    } else if (envelope.status === 'voided' || envelope.status === 'expired') {
      banner.style.display = 'block';
      banner.innerHTML = `
        <div class="banner banner-rose">
          <div>
            <strong style="font-size:15px;">Envelope ${escapeHtml(envelope.status.toUpperCase())}</strong>
            <div style="font-size:12px; margin-top:3px;">This document is closed and can no longer be signed.</div>
          </div>
        </div>`;
    } else if (signer.recipientType === 'cc') {
      banner.style.display = 'block';
      banner.innerHTML = `
        <div class="banner banner-indigo">
          <div>
            <strong>Copy Recipient (CC Only)</strong>
            <div style="font-size:12px; margin-top:3px;">You are viewing a read-only copy of this agreement. No signature is required from you.</div>
          </div>
        </div>`;
    } else if (signer.status === 'signed') {
      banner.style.display = 'block';
      banner.innerHTML = `
        <div class="banner banner-emerald">
          <div>
            <strong>Your Signature Has Been Recorded (${escapeHtml(formatDate(signer.signedAt))})</strong>
            <div style="font-size:12px; margin-top:3px;">Waiting for remaining participant(s) to complete signing before the final Ed25519 completion seal is issued.</div>
          </div>
        </div>`;
    } else if (!signer.turnActive) {
      banner.style.display = 'block';
      banner.innerHTML = `
        <div class="banner banner-amber">
          <div>
            <strong>Sequential Turn Locked — Waiting for Earlier Signer(s)</strong>
            <div style="font-size:12px; margin-top:3px;">This agreement enforces sequential routing order. You are assigned to order #${escapeHtml(signer.routingOrder)} and can review the document now; signing unlocks automatically once earlier signers finish.</div>
          </div>
        </div>`;
    } else {
      banner.style.display = 'none';
    }

    // Sign Action Card
    const signCard = $('portalSignCard');
    if (signer.canSignNow) {
      signCard.style.display = 'block';
      renderAssignedFields(fields, signer);
      $('typedSigInput').value = signer.name || '';
      updateTypedSignaturePreview();
      $('portalLegalDisclosure').textContent = legalDisclosure || '';
      $('portalConsentCheckbox').checked = false;
      $('portalDeclineForm').style.display = 'none';
      portalState.strokes = [];
      redrawCanvas();
    } else {
      signCard.style.display = 'none';
    }
  }

  async function loadPortalEnvelope() {
    if (!portalState.token) {
      showOnlySection('portalTokenEntrySection');
      return;
    }
    try {
      const data = await portalFetch('/api/portal/envelope', { includeAccessCodeHeader: true });
      renderPortalView(data);
    } catch (err) {
      $('portalErrorTitle').textContent = err.code === 'PORTAL_TOKEN_REVOKED'
        ? 'Portal Link Revoked'
        : err.code === 'PORTAL_TOKEN_EXPIRED'
          ? 'Portal Link Expired'
          : 'Unable to Access Signing Session';
      $('portalErrorMessage').textContent = err.message;
      showOnlySection('portalErrorSection');
    }
  }

  // =========================================================================
  // Portal Interactions (Unlock, Sign, Decline, Download Cert & Executed HTML)
  // =========================================================================
  async function handleUnlockSubmit(e) {
    e.preventDefault();
    const pin = $('portalPinInput').value.trim();
    if (!pin) return;
    const errEl = $('portalPinError');
    errEl.style.display = 'none';
    try {
      const data = await portalFetch('/api/portal/unlock', {
        method: 'POST',
        body: { accessCode: pin }
      });
      portalState.unlockedAccessCode = pin;
      toast('Document unlocked', 'success');
      renderPortalView(data);
    } catch (err) {
      errEl.textContent = err.message;
      errEl.style.display = 'block';
    }
  }

  async function handleSignSubmit(e) {
    e.preventDefault();
    const consentAccepted = $('portalConsentCheckbox').checked;
    if (!consentAccepted) {
      toast('You must accept the electronic signature legal consent checkbox', 'error');
      return;
    }

    let signature;
    const signerName = portalState.data?.signer?.name || '';
    if (portalState.sigMode === 'draw') {
      const paths = strokesToSafeSvgPaths();
      if (paths.length === 0) {
        toast('Please draw your signature on the pad (or switch to the Type tab)', 'error');
        return;
      }
      signature = {
        mode: 'drawn',
        paths,
        width: CANVAS_W,
        height: CANVAS_H,
        text: signerName
      };
    } else {
      const text = $('typedSigInput').value.trim();
      if (!text) {
        toast('Please type your signature text', 'error');
        return;
      }
      signature = {
        mode: 'typed',
        text,
        fontStyle: portalState.fontStyle
      };
    }

    const fieldValues = collectAssignedFieldValues();
    const btn = $('portalSubmitSignBtn');
    btn.disabled = true;
    btn.textContent = 'Sealing Signature...';

    try {
      const payload = {
        consentAccepted: true,
        signature,
        fieldValues
      };
      if (portalState.unlockedAccessCode) {
        payload.accessCode = portalState.unlockedAccessCode;
      }
      const res = await portalFetch('/api/portal/sign', {
        method: 'POST',
        body: payload
      });
      toast(
        res.completed
          ? 'Document signed & sealed with Ed25519 completion certificate!'
          : 'Signature captured & recorded in legal audit trail!',
        'success'
      );
      if (res.portal) {
        renderPortalView(res.portal);
      } else {
        await loadPortalEnvelope();
      }
    } catch (err) {
      toast(`Signing failed: ${err.message}`, 'error');
    } finally {
      btn.disabled = false;
      btn.textContent = 'Adopt Signature & Sign Document';
    }
  }

  async function handleDeclineSubmit(e) {
    e.preventDefault();
    const reason = $('portalDeclineReason').value.trim();
    if (!reason) {
      toast('Please provide a reason for declining', 'error');
      return;
    }
    try {
      await portalFetch('/api/portal/decline', {
        method: 'POST',
        body: { reason }
      });
      toast('Envelope declined', 'info');
      await loadPortalEnvelope();
    } catch (err) {
      toast(`Decline failed: ${err.message}`, 'error');
    }
  }

  async function handleDownloadCertificate() {
    try {
      const cert = await portalFetch('/api/portal/certificate');
      const envId = portalState.data?.envelope?.id || 'envelope';
      const blob = new Blob([JSON.stringify(cert, null, 2)], { type: 'application/json;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `signvault-certificate-${envId}.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 15000);
      toast('Downloaded Ed25519 Completion Certificate JSON', 'success');
    } catch (err) {
      toast(`Certificate download failed: ${err.message}`, 'error');
    }
  }

  async function handleOpenExecutedHtml() {
    try {
      const html = await portalFetch('/api/portal/executed.html');
      const envId = portalState.data?.envelope?.id || 'envelope';
      const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const win = window.open(url, '_blank', 'noopener');
      if (!win) {
        const a = document.createElement('a');
        a.href = url;
        a.download = `signvault-executed-${envId}.html`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        toast('Popup blocked — downloaded executed HTML instead', 'info');
      }
      setTimeout(() => URL.revokeObjectURL(url), 60000);
    } catch (err) {
      toast(`Could not open executed contract: ${err.message}`, 'error');
    }
  }

  // =========================================================================
  // Event Wiring & Boot
  // =========================================================================
  function bindEvents() {
    setupSignatureCanvas();

    $('portalTokenForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const raw = $('manualPortalTokenInput').value.trim();
      if (!raw) return;
      portalState.token = raw;
      portalState.unlockedAccessCode = null;
      await loadPortalEnvelope();
    });

    $('portalRetryTokenBtn').addEventListener('click', () => {
      $('manualPortalTokenInput').value = portalState.token || '';
      showOnlySection('portalTokenEntrySection');
    });

    $('portalUnlockForm').addEventListener('submit', handleUnlockSubmit);
    $('portalSignForm').addEventListener('submit', handleSignSubmit);
    $('portalDeclineForm').addEventListener('submit', handleDeclineSubmit);

    $('toggleDeclineBtn').addEventListener('click', () => {
      const form = $('portalDeclineForm');
      form.style.display = form.style.display === 'none' ? 'flex' : 'none';
    });
    $('cancelDeclineBtn').addEventListener('click', () => {
      $('portalDeclineForm').style.display = 'none';
    });

    document.querySelectorAll('[data-sig-tab]').forEach((btn) => {
      btn.addEventListener('click', () => switchSignatureTab(btn.dataset.sigTab));
    });

    $('typedSigInput').addEventListener('input', updateTypedSignaturePreview);
    document.querySelectorAll('[data-font-style]').forEach((btn) => {
      btn.addEventListener('click', () => {
        portalState.fontStyle = btn.dataset.fontStyle;
        document.querySelectorAll('[data-font-style]').forEach((b) => {
          b.classList.toggle('btn-primary', b.dataset.fontStyle === portalState.fontStyle);
        });
        updateTypedSignaturePreview();
      });
    });

    $('portalDownloadCertBtn').addEventListener('click', handleDownloadCertificate);
    $('portalOpenExecutedBtn').addEventListener('click', handleOpenExecutedHtml);
  }

  async function init() {
    bindEvents();
    const params = new URLSearchParams(window.location.search);
    const tokenFromUrl = (params.get('token') || '').trim();
    if (tokenFromUrl) {
      portalState.token = tokenFromUrl;
      await loadPortalEnvelope();
    } else {
      showOnlySection('portalTokenEntrySection');
    }
  }

  init();
})();
