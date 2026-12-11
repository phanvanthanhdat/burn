'use strict';

(function initDmarcForgeStudio() {
  let sse = null;
  let cachedSummary = null;

  const $ = (id) => document.getElementById(id);

  function showToast(msg, isError = false) {
    const el = $('toast');
    el.textContent = msg;
    el.className = isError ? 'toast show err' : 'toast show';
    window.clearTimeout(el._timer);
    el._timer = window.setTimeout(() => { el.className = 'toast'; }, 4200);
  }

  function getAuthHeaders(extra = {}) {
    return {
      'X-API-Key': $('api-key-input').value.trim(),
      'X-Actor-Email': $('actor-email-input').value.trim() || 'ciso@acmecloud.io',
      ...extra
    };
  }

  async function apiFetch(url, options = {}) {
    const res = await fetch(url, {
      ...options,
      headers: getAuthHeaders(options.headers || {})
    });
    const contentType = res.headers.get('content-type') || '';
    const data = contentType.includes('application/json') ? await res.json() : await res.text();
    if (!res.ok) {
      const msg = (data && data.error) ? `${data.code || res.status}: ${data.error}` : `HTTP ${res.status}`;
      throw new Error(msg);
    }
    return data;
  }

  function showOutput(id, obj) {
    const el = $(id);
    el.textContent = typeof obj === 'string' ? obj : JSON.stringify(obj, null, 2);
    el.classList.remove('hidden');
  }

  function clearEl(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function td(text, badgeClass = null) {
    const cell = document.createElement('td');
    if (badgeClass) {
      const span = document.createElement('span');
      span.className = `badge ${badgeClass}`;
      span.textContent = text;
      cell.appendChild(span);
    } else {
      cell.textContent = text;
    }
    return cell;
  }

  function populateDomainSelects(domains) {
    const selectIds = [
      'promote-domain-select',
      'ruf-domain-select',
      'spf-domain-select',
      'dkim-domain-select',
      'vault-domain-select',
      'portal-domain-select'
    ];
    for (const id of selectIds) {
      const sel = $(id);
      const prev = sel.value;
      clearEl(sel);
      for (const d of domains) {
        const opt = document.createElement('option');
        opt.value = d.domain;
        opt.textContent = `${d.domain} (${d.score}/100 - p=${d.dmarc.policy})`;
        sel.appendChild(opt);
      }
      if (prev && domains.some((d) => d.domain === prev)) sel.value = prev;
    }
  }

  function renderOverview(summary) {
    cachedSummary = summary;
    const kpiBox = $('overview-kpis');
    clearEl(kpiBox);
    const kpis = [
      { label: 'Portfolio Grade', value: `${summary.portfolioGrade} (${summary.averageScore})`, hint: `${summary.totalDomains} managed domains` },
      { label: 'p=reject Enforced', value: `${summary.enforcedRejectCount} / ${summary.totalDomains}`, hint: `${summary.monitoringOnlyCount} monitoring-only` },
      { label: 'RUA Aligned Pass', value: `${summary.portfolioAlignedPct}%`, hint: `${summary.totalMessages} total msgs` },
      { label: 'SPF PermErrors', value: String(summary.spfPermErrorCount), hint: 'RFC 7208 >10 lookups' },
      { label: 'Spoofing Detected', value: String(summary.totalSpoofing), hint: `${summary.totalShadowIt} Shadow-IT msgs` }
    ];
    for (const k of kpis) {
      const card = document.createElement('div');
      card.className = 'card kpi';
      const lbl = document.createElement('div');
      lbl.className = 'label';
      lbl.textContent = k.label;
      const val = document.createElement('div');
      val.className = 'value';
      val.textContent = k.value;
      const hint = document.createElement('div');
      hint.className = 'hint';
      hint.textContent = k.hint;
      card.append(lbl, val, hint);
      kpiBox.appendChild(card);
    }

    const tbody = $('overview-domains-body');
    clearEl(tbody);
    for (const d of summary.domains) {
      const tr = document.createElement('tr');
      tr.append(
        td(`${d.domain} — ${d.clientName}`),
        td(`${d.score}/100 (${d.grade})`, d.score >= 88 ? 'badge-ok' : d.score >= 70 ? 'badge-warn' : 'badge-danger'),
        td(`p=${d.dmarc.policy} (${d.dmarc.pct}%)`, d.dmarc.policy === 'reject' ? 'badge-ok' : d.dmarc.policy === 'quarantine' ? 'badge-warn' : 'badge-danger'),
        td(`${d.spf.dnsLookups}/10 ${d.spf.permError ? 'PERMERROR' : 'OK'}`, d.spf.permError ? 'badge-danger' : 'badge-ok'),
        td(`${d.telemetry.alignedPassRatePct}%`),
        td(String(d.telemetry.spoofingMessages), d.telemetry.spoofingMessages > 0 ? 'badge-warn' : 'badge-ok'),
        td(d.gateDecision, d.gateDecision === 'ALLOW' ? 'badge-ok' : 'badge-danger')
      );
      tbody.appendChild(tr);
    }
    populateDomainSelects(summary.domains);
  }

  async function refreshAll() {
    try {
      const [summary, ruaData, dkimData, vaultData, portalsData, webhooksData, auditData] = await Promise.all([
        apiFetch('/api/v1/summary'),
        apiFetch('/api/v1/rua/reports'),
        apiFetch('/api/v1/dkim/keys'),
        apiFetch('/api/v1/vault/documents'),
        apiFetch('/api/v1/portals'),
        apiFetch('/api/v1/webhooks'),
        apiFetch('/api/v1/audit')
      ]);

      renderOverview(summary);

      // RUA Reports table
      const ruaBody = $('rua-reports-body');
      clearEl(ruaBody);
      for (const r of ruaData.reports) {
        const tr = document.createElement('tr');
        tr.append(
          td(r.domain),
          td(r.orgName),
          td(r.reportId),
          td(r.detectedEncoding, 'badge-info'),
          td(String(r.summary.totalMessages)),
          td(`${r.summary.alignedPassRatePct}%`),
          td(String(r.summary.spoofingMessages), r.summary.spoofingMessages > 0 ? 'badge-danger' : 'badge-ok')
        );
        ruaBody.appendChild(tr);
      }

      // DKIM Keys & Rotations
      const dkimBody = $('dkim-keys-body');
      clearEl(dkimBody);
      for (const k of dkimData.keys) {
        const tr = document.createElement('tr');
        tr.append(
          td(k.domain),
          td(k.selector),
          td(k.provider),
          td(`${k.keyType.toUpperCase()}-${k.keyBits}`, k.keyBits < 2048 && k.keyType === 'rsa' ? 'badge-danger' : 'badge-ok'),
          td(k.status, k.status === 'ACTIVE' ? 'badge-ok' : 'badge-info'),
          td(k.createdDate)
        );
        dkimBody.appendChild(tr);
      }

      const rotBody = $('dkim-rotations-body');
      clearEl(rotBody);
      for (const rot of dkimData.rotations) {
        const tr = document.createElement('tr');
        const actionCell = document.createElement('td');
        if (rot.status === 'PENDING_DNS_APPROVAL') {
          const btn = document.createElement('button');
          btn.className = 'btn btn-secondary';
          btn.textContent = 'Approve (SoD)';
          btn.addEventListener('click', async () => {
            try {
              const res = await apiFetch(`/api/v1/dkim/rotations/${rot.id}/approve`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ dnsVerifiedNote: 'Verified via Studio UI' })
              });
              showToast(`DKIM rotation approved (${res.certificate.certId})`);
              refreshAll();
            } catch (err) {
              showToast(err.message, true);
            }
          });
          actionCell.appendChild(btn);
        } else {
          actionCell.textContent = rot.approvedBy || 'Done';
        }
        tr.append(
          td(rot.domain),
          td(`${rot.oldSelector || 'none'} -> ${rot.newSelector}`),
          td(rot.requestedBy),
          td(rot.status, rot.status === 'COMPLETED' ? 'badge-ok' : 'badge-warn'),
          actionCell
        );
        rotBody.appendChild(tr);
      }

      // Vault Docs
      const vaultBody = $('vault-docs-body');
      clearEl(vaultBody);
      for (const doc of vaultData.documents) {
        const tr = document.createElement('tr');
        const act = document.createElement('td');
        const btn = document.createElement('button');
        btn.className = 'btn btn-secondary';
        btn.textContent = 'Decrypt';
        btn.addEventListener('click', async () => {
          try {
            const revealed = await apiFetch(`/api/v1/vault/documents/${doc.id}/reveal`, {
              method: 'POST',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ reason: 'Incident forensics investigation via Studio' })
            });
            showOutput('vault-output', revealed);
          } catch (err) {
            showToast(err.message, true);
          }
        });
        act.appendChild(btn);
        tr.append(td(doc.title), td(doc.domain), td(doc.keyId), act);
        vaultBody.appendChild(tr);
      }

      // Portals
      const portalBody = $('portals-body');
      clearEl(portalBody);
      for (const p of portalsData.portals) {
        const tr = document.createElement('tr');
        const act = document.createElement('td');
        if (!p.revoked) {
          const btn = document.createElement('button');
          btn.className = 'btn btn-danger';
          btn.textContent = 'Revoke';
          btn.addEventListener('click', async () => {
            try {
              await apiFetch(`/api/v1/portals/${p.id}/revoke`, { method: 'POST' });
              showToast(`Portal ${p.id} revoked immediately`);
              refreshAll();
            } catch (err) {
              showToast(err.message, true);
            }
          });
          act.appendChild(btn);
        } else {
          act.textContent = 'Revoked';
        }
        tr.append(
          td(p.domain),
          td(p.recipientEmail),
          td(p.revoked ? 'REVOKED' : 'ACTIVE', p.revoked ? 'badge-danger' : 'badge-ok'),
          act
        );
        portalBody.appendChild(tr);
      }

      // Webhooks
      const whBody = $('webhooks-body');
      clearEl(whBody);
      for (const w of webhooksData.webhooks) {
        const tr = document.createElement('tr');
        tr.append(td(w.name), td(w.url), td(w.active ? 'ACTIVE' : 'PAUSED', 'badge-ok'));
        whBody.appendChild(tr);
      }

      // Audit Log
      const auditBody = $('audit-log-body');
      clearEl(auditBody);
      for (const a of auditData.entries.slice(0, 20)) {
        const tr = document.createElement('tr');
        tr.append(
          td(String(a.seq)),
          td(a.action),
          td(a.actor),
          td(`${a.resourceType}:${a.resourceId || '-'}`),
          td(`${a.hash.slice(0, 14)}...`)
        );
        auditBody.appendChild(tr);
      }
    } catch (err) {
      showToast(err.message, true);
    }
  }

  function connectSse() {
    if (sse) sse.close();
    const key = $('api-key-input').value.trim();
    sse = new EventSource(`/api/v1/events/stream?apiKey=${encodeURIComponent(key)}`);
    const pill = $('sse-status');
    sse.addEventListener('connected', () => {
      pill.textContent = 'SSE: Live';
      pill.className = 'sse-pill live';
    });
    sse.onerror = () => {
      pill.textContent = 'SSE: Reconnecting...';
      pill.className = 'sse-pill';
    };
  }

  // Navigation switching
  const headings = {
    overview: 'Executive Deliverability Overview',
    domains: 'Domains & Safe DMARC Enforcement Gate',
    rua: 'RUA / RUF Forensic Telemetry Analyzer',
    spf: 'SPF 10-Lookup Recursive Flattening Guard',
    dkim: 'DKIM Dual-Control Rotation & BIMI/MTA-STS',
    vault: 'Encrypted Forensic Vault & Client Portals',
    audit: 'Audit Chain, Webhooks & Compliance Exports'
  };

  $('nav-list').addEventListener('click', (e) => {
    const btn = e.target.closest('.nav-btn');
    if (!btn) return;
    const view = btn.getAttribute('data-view');
    document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
    document.querySelectorAll('.view').forEach((v) => v.classList.remove('active'));
    btn.classList.add('active');
    $(`view-${view}`).classList.add('active');
    $('view-heading').textContent = headings[view] || 'DMARCForge';
  });

  // Action Listeners
  $('btn-connect').addEventListener('click', () => { connectSse(); refreshAll(); });

  $('btn-run-sweep').addEventListener('click', async () => {
    try {
      const res = await apiFetch('/api/v1/sweep', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ force: false })
      });
      showOutput('overview-output', res);
      showToast(`Sweep scanned ${res.domainsScanned} domains (${res.triggeredAlerts.length} alerts)`);
      refreshAll();
    } catch (err) { showToast(err.message, true); }
  });

  $('btn-issue-posture-cert').addEventListener('click', async () => {
    try {
      const res = await apiFetch('/api/v1/posture/certificate', { method: 'POST' });
      showOutput('overview-output', res.certificate);
      showToast(`Issued Ed25519 Posture Cert ${res.certificate.certId}`);
    } catch (err) { showToast(err.message, true); }
  });

  $('btn-create-domain').addEventListener('click', async () => {
    try {
      await apiFetch('/api/v1/domains', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          domain: $('dom-domain').value.trim(),
          clientName: $('dom-client').value.trim(),
          spfRecord: $('dom-spf').value.trim(),
          dmarcRecord: $('dom-dmarc').value.trim()
        })
      });
      showToast('Domain added to DMARCForge');
      refreshAll();
    } catch (err) { showToast(err.message, true); }
  });

  $('btn-promote-dmarc').addEventListener('click', async () => {
    try {
      const dom = $('promote-domain-select').value;
      const reason = $('promote-override').value.trim();
      const res = await apiFetch(`/api/v1/domains/${encodeURIComponent(dom)}/dmarc/promote`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          targetPolicy: $('promote-policy-select').value,
          pct: Number($('promote-pct').value || 100),
          breakGlassOverride: Boolean(reason),
          overrideReason: reason
        })
      });
      showOutput('promote-output', res);
      showToast(`DMARC policy updated for ${dom}`);
      refreshAll();
    } catch (err) {
      showOutput('promote-output', { error: err.message });
      showToast(err.message, true);
    }
  });

  $('btn-ingest-rua').addEventListener('click', async () => {
    try {
      const res = await apiFetch('/api/v1/rua/ingest', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ xml: $('rua-xml-input').value.trim() })
      });
      showOutput('rua-ingest-output', res.report.summary);
      showToast(`Ingested RUA report for ${res.report.domain}`);
      refreshAll();
    } catch (err) { showToast(err.message, true); }
  });

  $('btn-ingest-ruf').addEventListener('click', async () => {
    try {
      await apiFetch('/api/v1/ruf/ingest', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          domain: $('ruf-domain-select').value,
          sourceIp: $('ruf-ip').value.trim(),
          headerFrom: $('ruf-from').value.trim(),
          subject: $('ruf-subject').value.trim()
        })
      });
      showToast('RUF forensic failure recorded');
      refreshAll();
    } catch (err) { showToast(err.message, true); }
  });

  $('btn-spf-analyze').addEventListener('click', async () => {
    try {
      const dom = $('spf-domain-select').value;
      const res = await apiFetch(`/api/v1/domains/${encodeURIComponent(dom)}/spf/analyze`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({})
      });
      showOutput('spf-output', res);
    } catch (err) { showToast(err.message, true); }
  });

  $('btn-spf-flatten-preview').addEventListener('click', async () => {
    try {
      const dom = $('spf-domain-select').value;
      const res = await apiFetch(`/api/v1/domains/${encodeURIComponent(dom)}/spf/flatten`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ qualifier: $('spf-qualifier-select').value, applyToDomain: false })
      });
      showOutput('spf-output', res);
      showToast(`Flattened preview: ${res.before.dnsLookups} -> ${res.after.dnsLookups} lookups`);
    } catch (err) { showToast(err.message, true); }
  });

  $('btn-spf-flatten-apply').addEventListener('click', async () => {
    try {
      const dom = $('spf-domain-select').value;
      const res = await apiFetch(`/api/v1/domains/${encodeURIComponent(dom)}/spf/flatten`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ qualifier: $('spf-qualifier-select').value, applyToDomain: true })
      });
      showOutput('spf-output', res);
      showToast(`Flattened SPF applied & DMSP1 cert issued (${res.certificate.certId})`);
      refreshAll();
    } catch (err) { showToast(err.message, true); }
  });

  $('btn-request-dkim').addEventListener('click', async () => {
    try {
      await apiFetch('/api/v1/dkim/rotations', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          domain: $('dkim-domain-select').value,
          oldSelector: $('dkim-old-selector').value.trim() || null,
          newSelector: $('dkim-new-selector').value.trim(),
          keyType: $('dkim-keytype').value
        })
      });
      showToast('DKIM rotation requested (awaiting independent SoD approval)');
      refreshAll();
    } catch (err) { showToast(err.message, true); }
  });

  $('btn-vault-store').addEventListener('click', async () => {
    try {
      await apiFetch('/api/v1/vault/documents', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          title: $('vault-title').value.trim(),
          domain: $('vault-domain-select').value,
          content: $('vault-content').value
        })
      });
      showToast('Document encrypted with AES-256-GCM + AAD');
      refreshAll();
    } catch (err) { showToast(err.message, true); }
  });

  $('btn-vault-rotate-kek').addEventListener('click', async () => {
    try {
      const res = await apiFetch('/api/v1/vault/rotate-key', { method: 'POST' });
      showOutput('vault-output', res);
      showToast(`KEK rotated (${res.rewrappedCount} docs re-wrapped)`);
      refreshAll();
    } catch (err) { showToast(err.message, true); }
  });

  $('btn-create-portal').addEventListener('click', async () => {
    try {
      const res = await apiFetch('/api/v1/portals', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          domain: $('portal-domain-select').value,
          recipientEmail: $('portal-email').value.trim(),
          pin: $('portal-pin').value.trim()
        })
      });
      showOutput('portal-created-output', res);
      showToast(`Created Zero-Leakage Client Portal for ${res.domain}`);
      refreshAll();
    } catch (err) { showToast(err.message, true); }
  });

  $('btn-register-wh').addEventListener('click', async () => {
    try {
      await apiFetch('/api/v1/webhooks', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: $('wh-name').value.trim(), url: $('wh-url').value.trim() })
      });
      showToast('Webhook registered');
      refreshAll();
    } catch (err) { showToast(err.message, true); }
  });

  $('btn-verify-audit').addEventListener('click', async () => {
    try {
      const res = await apiFetch('/api/v1/audit/verify');
      showOutput('audit-output', res);
      showToast(res.valid ? 'SHA-256 Audit Chain VERIFIED' : 'Audit Chain TAMPERED', !res.valid);
    } catch (err) { showToast(err.message, true); }
  });

  $('btn-rotate-jwks').addEventListener('click', async () => {
    try {
      const res = await apiFetch('/api/v1/signing-keys/rotate', { method: 'POST' });
      showOutput('audit-output', res);
      showToast(`Rotated Ed25519 JWKS -> ${res.activeKid}`);
    } catch (err) { showToast(err.message, true); }
  });

  async function downloadText(url, filename) {
    try {
      const text = await apiFetch(url);
      const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = filename;
      a.click();
      URL.revokeObjectURL(a.href);
    } catch (err) { showToast(err.message, true); }
  }

  $('btn-export-domains-csv').addEventListener('click', () => downloadText('/api/v1/exports/domains.csv', 'dmarcforge-domains.csv'));
  $('btn-export-senders-csv').addEventListener('click', () => downloadText('/api/v1/exports/rua-senders.csv', 'dmarcforge-rua-senders.csv'));
  $('btn-export-pack-html').addEventListener('click', async () => {
    try {
      const html = await apiFetch('/api/v1/exports/executive-pack.html');
      const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
      window.open(URL.createObjectURL(blob), '_blank', 'noopener');
    } catch (err) { showToast(err.message, true); }
  });

  // Boot
  connectSse();
  refreshAll();
})();
