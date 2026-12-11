'use strict';

(function initPortal() {
  const params = new URLSearchParams(window.location.search);
  const token = params.get('token') || 'dcpt_hyperscale_tenant_demo_2026';

  async function loadPortal() {
    const banner = document.getElementById('portalBanner');
    const audienceEl = document.getElementById('portalAudience');
    const host = document.getElementById('portalFacilities');

    try {
      const res = await fetch(`/api/portal/${encodeURIComponent(token)}/summary`);
      const data = await res.json();
      if (!res.ok) throw new Error((data.error && data.error.message) || `HTTP ${res.status}`);

      audienceEl.textContent = data.portal.audience;
      banner.textContent = `${data.portal.label} · Zero-Leakage Redacted View (Internal IPs, CIDRs & KEKs Omitted) · ${data.jwks.keys.length} JWKS Key(s) Published`;

      host.textContent = '';
      (data.facilities || []).forEach((fac) => {
        const card = document.createElement('section');
        card.className = 'panel active';
        const h2 = document.createElement('h2');
        h2.textContent = `${fac.name} — ${fac.tier} / ${fac.en50600Class}`;
        card.appendChild(h2);

        const p = document.createElement('p');
        const eed = fac.readiness.eedSummary;
        p.textContent = `EU EED ID: ${fac.eedFacilityId} | PeeringDB: ${fac.peeringDbId} | Readiness: ${fac.readiness.score}/100 (${fac.readiness.grade}) | NIS2: ${fac.readiness.nis2EntityType}` +
          (eed ? ` | PUE: ${eed.pueFormatted} | WUE: ${eed.wueLitersPerKwhFormatted} L/kWh | REF: ${eed.refPercentFormatted}% | ERF: ${eed.erfPercentFormatted}%` : '');
        card.appendChild(p);

        const certList = document.createElement('div');
        (fac.certificates || []).slice(0, 5).forEach((c) => {
          const row = document.createElement('p');
          const code = document.createElement('code');
          code.textContent = `[${c.certType}] kid=${c.kid} sha256=${c.digestSha256.slice(0, 24)}...`;
          row.appendChild(code);
          certList.appendChild(row);
        });
        card.appendChild(certList);
        host.appendChild(card);
      });
    } catch (err) {
      banner.className = 'banner danger';
      banner.textContent = `Portal verification failed: ${err.message}`;
    }
  }

  loadPortal();
})();
