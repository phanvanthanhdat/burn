'use strict';

(function () {
  let apiKey = 'wsf_ciso_demo_key_2026';
  let activeTab = 'farms';
  let overviewData = null;
  let sse = null;

  const kpiGrid = document.getElementById('kpiGrid');
  const tabContent = document.getElementById('tabContent');
  const banner = document.getElementById('banner');
  const roleSelect = document.getElementById('roleSelect');
  const sseStatus = document.getElementById('sseStatus');

  function esc(v) {
    return String(v ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function showBanner(msg, isFreeze = false) {
    banner.textContent = msg;
    banner.className = isFreeze ? 'status-banner freeze' : 'status-banner';
  }

  async function api(method, path, body) {
    const headers = { 'X-API-Key': apiKey };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(path, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  function connectSse() {
    if (sse) sse.close();
    sse = new EventSource(`/api/events?apiKey=${encodeURIComponent(apiKey)}`);
    sse.addEventListener('connected', () => {
      sseStatus.textContent = 'SSE: live';
      sseStatus.className = 'badge ok';
    });
    sse.onerror = () => {
      sseStatus.textContent = 'SSE: reconnecting';
      sseStatus.className = 'badge warn';
    };
  }

  function renderKpis(ov) {
    const expEur = (BigInt(ov.aggregateExposureCents || '0') / 100n).toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
    kpiGrid.innerHTML = `
      <div class="kpi-card"><div class="label">Wind Farms</div><div class="value">${esc(ov.certifiedFarms)} / ${esc(ov.totalFarms)} Certified</div></div>
      <div class="kpi-card"><div class="label">Installed Capacity</div><div class="value">${esc(ov.totalInstalledMw)} MW (${esc(ov.totalTurbines)} WTGs)</div></div>
      <div class="kpi-card"><div class="label">Fleet OT Readiness</div><div class="value">${esc(ov.avgReadinessPct)}%</div></div>
      <div class="kpi-card"><div class="label">Blocked Safety-PLCs</div><div class="value">${esc(ov.blockedSafetyNodes)}</div></div>
      <div class="kpi-card"><div class="label">Open Grid Incidents</div><div class="value">${esc(ov.openGridIncidents)}</div></div>
      <div class="kpi-card"><div class="label">Modeled Statutory Exposure</div><div class="value">&euro;${esc(expEur)}</div></div>
    `;
    if (ov.otaFreezeActive) {
      showBanner(`EMERGENCY OTA FREEZE ACTIVE: ${ov.otaFreezeReason || 'Grid Dispatch Lock'}`, true);
    } else if (banner.classList.contains('freeze')) {
      banner.className = 'status-banner hidden';
    }
  }

  async function renderTab() {
    try {
      if (activeTab === 'farms') {
        const { farms } = await api('GET', '/api/farms');
        tabContent.innerHTML = `
          <h2>Registered Offshore &amp; Onshore Wind Farms (${farms.length})</h2>
          <div class="table-wrap"><table>
            <thead><tr><th>Wind Farm</th><th>Grid Zone</th><th>WPP ID / ENTSO-E EIC</th><th>MW / WTGs</th><th>NIS2 / NERC</th><th>Readiness</th><th>Status</th><th>Exports</th></tr></thead>
            <tbody>${farms.map((f) => {
              const cls = f.status === 'CERTIFIED' ? 'ok' : f.posture.blockers.length > 0 ? 'danger' : 'warn';
              return `<tr>
                <td><strong>${esc(f.name)}</strong><div class="small-note">${esc(f.tsoOperator)}</div></td>
                <td><code>${esc(f.gridZone)}</code></td>
                <td><code>${esc(f.iec61400WppId)}</code><div class="small-note">EIC: <code>${esc(f.entsoEicCode)}</code></div></td>
                <td>${esc(f.installedMw)} MW / ${esc(f.turbineCount)}</td>
                <td><span class="badge info">${esc(f.nis2Classification.tier)}</span> <span class="badge warn">${esc(f.nercClassification.tier)}</span></td>
                <td>${esc(f.posture.readinessPct)}% (${esc(f.posture.passedControls)}/${esc(f.posture.totalControls)})</td>
                <td><span class="badge ${cls}">${esc(f.status)}</span></td>
                <td><button class="secondary btn-dossier" data-id="${esc(f.id)}">A4 Dossier</button></td>
              </tr>`;
            }).join('')}</tbody>
          </table></div>`;
        tabContent.querySelectorAll('.btn-dossier').forEach((btn) => {
          btn.addEventListener('click', async () => {
            const id = btn.getAttribute('data-id');
            const res = await fetch(`/api/exports/farms/${encodeURIComponent(id)}/dossier.html`, {
              headers: { 'X-API-Key': apiKey },
            });
            const html = await res.text();
            const w = window.open('', '_blank');
            if (w) { w.document.open(); w.document.write(html); w.document.close(); }
          });
        });
      } else if (activeTab === 'nodes') {
        const { nodes } = await api('GET', '/api/nodes');
        tabContent.innerHTML = `
          <h2>Pitch/Yaw Safety-PLC, Nacelle &amp; HVDC Substation OT Gate (${nodes.length})</h2>
          <div class="table-wrap"><table>
            <thead><tr><th>Node</th><th>IEC 61400-25 ID</th><th>Role</th><th>Protocol</th><th>IEC 62443</th><th>Gate</th><th>Hard Blocks</th><th>Status</th></tr></thead>
            <tbody>${nodes.map((n) => {
              const gs = n.gateEvaluation.gateStatus;
              const cls = gs === 'PASS' ? 'ok' : gs === 'BLOCKED' ? 'danger' : 'warn';
              const blocks = n.gateEvaluation.hardBlocks.map((b) => b.code).join(', ') || 'None';
              return `<tr>
                <td><strong>${esc(n.name)}</strong></td>
                <td><code>${esc(n.iec61400NodeId)}</code></td>
                <td><code>${esc(n.nodeRole)}</code></td>
                <td>${esc(n.protocol)}</td>
                <td>SL-${esc(n.iec62443SlAchieved)}</td>
                <td><span class="badge ${cls}">${esc(gs)}</span></td>
                <td><span class="small-note">${esc(blocks)}</span></td>
                <td><span class="badge info">${esc(n.status)}</span></td>
              </tr>`;
            }).join('')}</tbody>
          </table></div>`;
      } else if (activeTab === 'ota') {
        const { otaReleases } = await api('GET', '/api/ota');
        tabContent.innerHTML = `
          <h2>Signed Rotor-Controller &amp; Pitch-PLC Firmware OTA Releases (${otaReleases.length})</h2>
          <div class="table-wrap"><table>
            <thead><tr><th>Version</th><th>Target Role</th><th>Alg</th><th>Canary %</th><th>Wind (m/s)</th><th>Gate</th><th>Status</th><th>SHA-256</th></tr></thead>
            <tbody>${otaReleases.map((o) => {
              const cls = o.gateEvaluation.gateStatus === 'PASS' ? 'ok' : 'danger';
              return `<tr>
                <td><strong>${esc(o.releaseVersion)}</strong></td>
                <td><code>${esc(o.targetNodeRole)}</code></td>
                <td>${esc(o.signatureAlg)}</td>
                <td>${esc(o.canaryTurbinePercent)}%</td>
                <td>${esc(o.windSpeedMs)} m/s</td>
                <td><span class="badge ${cls}">${esc(o.gateEvaluation.gateStatus)}</span></td>
                <td><span class="badge info">${esc(o.status)}</span></td>
                <td><code>${esc(o.firmwareSha256.slice(0, 16))}...</code></td>
              </tr>`;
            }).join('')}</tbody>
          </table></div>`;
      } else if (activeTab === 'incidents') {
        const { incidents } = await api('GET', '/api/incidents');
        tabContent.innerHTML = `
          <h2>1h TSO Dispatch / 24h EU NIS2 / 72h CSIRT Grid Cyber Incidents (${incidents.length})</h2>
          <div class="table-wrap"><table>
            <thead><tr><th>Title</th><th>Category</th><th>Severity</th><th>Affected MW</th><th>1h TSO Due</th><th>24h NIS2 Due</th><th>Status</th></tr></thead>
            <tbody>${incidents.map((i) => `<tr>
              <td><strong>${esc(i.title)}</strong></td>
              <td><code>${esc(i.category)}</code></td>
              <td><span class="badge ${i.severity === 'CRITICAL' ? 'danger' : 'warn'}">${esc(i.severity)}</span></td>
              <td>${esc(i.affectedMw)} MW</td>
              <td>${esc(i.clock ? i.clock.tso1hDueAt : '—')}</td>
              <td>${esc(i.clock ? i.clock.nis2Early24hDueAt : '—')}</td>
              <td><span class="badge info">${esc(i.status)}</span></td>
            </tr>`).join('')}</tbody>
          </table></div>`;
      } else if (activeTab === 'controls') {
        const { controls } = await api('GET', '/api/controls');
        tabContent.innerHTML = `
          <h2>IEC 61400-25 / EU NIS2 / ENTSO-E NCCS / NERC CIP Controls (${controls.length})</h2>
          <div class="table-wrap"><table>
            <thead><tr><th>Code</th><th>Framework</th><th>Grid Zone</th><th>Title</th><th>Critical</th><th>Status</th></tr></thead>
            <tbody>${controls.slice(0, 60).map((c) => {
              const cls = c.status === 'PASS' ? 'ok' : c.status === 'FAIL' ? 'danger' : 'warn';
              return `<tr>
                <td><code>${esc(c.code)}</code></td>
                <td>${esc(c.framework)}</td>
                <td><code>${esc(c.gridZone)}</code></td>
                <td>${esc(c.title)}</td>
                <td>${c.critical ? 'YES' : 'NO'}</td>
                <td><span class="badge ${cls}">${esc(c.status)}</span></td>
              </tr>`;
            }).join('')}</tbody>
          </table></div>`;
      } else if (activeTab === 'vault') {
        const { activeKekId, records } = await api('GET', '/api/vault');
        tabContent.innerHTML = `
          <h2>10-Year AES-256-GCM Wind OT Evidence Vault (Active KEK: <code>${esc(activeKekId)}</code>)</h2>
          <div class="table-wrap"><table>
            <thead><tr><th>ID</th><th>Title</th><th>Grid Zone</th><th>Artifact Type</th><th>Retention Until</th><th>Legal Hold</th><th>SHA-256</th></tr></thead>
            <tbody>${records.map((r) => `<tr>
              <td><code>${esc(r.id)}</code></td>
              <td><strong>${esc(r.title)}</strong></td>
              <td><code>${esc(r.gridZone)}</code></td>
              <td>${esc(r.artifactType)}</td>
              <td>${esc(r.retentionUntil.slice(0, 10))}</td>
              <td>${r.legalHold ? '<span class="badge danger">HOLD</span>' : '<span class="badge ok">CLEAR</span>'}</td>
              <td><code>${esc(r.sha256.slice(0, 16))}...</code></td>
            </tr>`).join('')}</tbody>
          </table></div>`;
      } else if (activeTab === 'validators') {
        tabContent.innerHTML = `
          <h2>ENTSO-E EIC &amp; IEC 61400-25 Live Validator</h2>
          <div class="inline-form">
            <input id="eicInput" placeholder="16-char ENTSO-E EIC (e.g. 10W1001A1001N01V)" size="34">
            <button id="btnCheckEic">Validate EIC</button>
          </div>
          <pre id="validatorOut" class="small-note">Enter an ENTSO-E EIC code to verify ISO 7064 Mod-37 check character.</pre>
        `;
        document.getElementById('btnCheckEic').addEventListener('click', async () => {
          const code = document.getElementById('eicInput').value;
          const out = await api('POST', '/api/validators/eic', { code });
          document.getElementById('validatorOut').textContent = JSON.stringify(out, null, 2);
        });
      } else if (activeTab === 'audit') {
        const [logRes, verRes] = await Promise.all([api('GET', '/api/audit?limit=40'), api('GET', '/api/audit/verify')]);
        tabContent.innerHTML = `
          <h2>Tamper-Evident SHA-256 Audit Ledger (Chain Valid: <span class="badge ${verRes.valid ? 'ok' : 'danger'}">${verRes.valid ? 'VERIFIED' : 'BROKEN'}</span> &bull; ${esc(verRes.count)} entries)</h2>
          <div class="table-wrap"><table>
            <thead><tr><th>Seq</th><th>Timestamp</th><th>Action</th><th>Actor</th><th>Zone</th><th>Summary</th></tr></thead>
            <tbody>${logRes.auditLog.map((e) => `<tr>
              <td>#${esc(e.seq)}</td>
              <td>${esc(e.ts.slice(0, 19))}</td>
              <td><code>${esc(e.action)}</code></td>
              <td>${esc(e.actorId)} (${esc(e.actorRole)})</td>
              <td><code>${esc(e.gridZone)}</code></td>
              <td>${esc(e.summary)}</td>
            </tr>`).join('')}</tbody>
          </table></div>`;
      }
    } catch (err) {
      showBanner(`Error: ${err.message}`);
    }
  }

  async function refreshAll() {
    try {
      overviewData = await api('GET', '/api/overview');
      renderKpis(overviewData);
      await renderTab();
    } catch (err) {
      showBanner(`Failed to load overview: ${err.message}`);
    }
  }

  roleSelect.addEventListener('change', () => {
    apiKey = roleSelect.value;
    connectSse();
    refreshAll();
  });

  document.getElementById('tabBar').addEventListener('click', (e) => {
    const btn = e.target.closest('.tab-btn');
    if (!btn) return;
    document.querySelectorAll('.tab-btn').forEach((b) => b.classList.remove('active'));
    btn.classList.add('active');
    activeTab = btn.getAttribute('data-tab');
    renderTab();
  });

  document.getElementById('btnRadar').addEventListener('click', async () => {
    try {
      const { report } = await api('POST', '/api/radar/run', {});
      showBanner(`OT Radar completed: ${report.totalFindings} finding(s) (${report.criticalCount} critical, ${report.highCount} high).`);
      refreshAll();
    } catch (err) {
      showBanner(`Radar error: ${err.message}`);
    }
  });

  document.getElementById('btnFreeze').addEventListener('click', async () => {
    try {
      const next = !(overviewData && overviewData.otaFreezeActive);
      await api('POST', '/api/governance/freeze', {
        active: next,
        reason: next ? 'Emergency North Sea / Baltic TSO Grid Cyber Alert' : 'Grid stability restored',
      });
      refreshAll();
    } catch (err) {
      showBanner(`Freeze toggle failed: ${err.message}`);
    }
  });

  connectSse();
  refreshAll();
})();
