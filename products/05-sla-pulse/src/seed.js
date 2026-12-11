export function seedDemoData(store) {
  if (store.state.clients.length > 0) return;

  const now = Date.now();
  const hourMs = 60 * 60 * 1000;
  const dayMs = 24 * hourMs;

  // 1. Client A — Healthy 99.95% Enterprise FinTech Retainer ($4,800/mo)
  const apex = store.createClient({
    id: 'cli_apex',
    name: 'ApexPay Commerce',
    slug: 'apexpay',
    logoText: 'ApexPay Status',
    primaryColor: '#2563eb',
    accentColor: '#0ea5e9',
    customDomainHint: 'status.apexpay.io',
    supportEmail: 'noc@apexpay.io',
    retainerMonthlyUsd: 4800,
    slaTargetPct: 99.95,
    creditTiers: [
      { belowPct: 99.95, creditPct: 10, label: 'Tier 1 Breach (< 99.95%)' },
      { belowPct: 99.5, creditPct: 25, label: 'Tier 2 Breach (< 99.5%)' },
      { belowPct: 98.0, creditPct: 50, label: 'Severe Outage (< 98.0%)' }
    ],
    internalNotes: 'VIP FinTech retainer — monthly SLA PDF sent every 1st of month to CFO.'
  }, 'seed');

  // 2. Client B — SaaS Retainer with SLA Warning / High Burn ($3,200/mo)
  const cloudmed = store.createClient({
    id: 'cli_cloudmed',
    name: 'CloudMed Telehealth',
    slug: 'cloudmed',
    logoText: 'CloudMed Health Status',
    primaryColor: '#059669',
    accentColor: '#10b981',
    customDomainHint: 'status.cloudmed.health',
    supportEmail: 'ops@cloudmed.health',
    retainerMonthlyUsd: 3200,
    slaTargetPct: 99.9,
    internalNotes: 'HIPAA-adjacent clinic portal. Watch TLS renewal on api.cloudmed.health.'
  }, 'seed');

  // 3. Client C — E-Commerce Retainer with Active Outage & SLA Breach ($2,500/mo)
  const nordic = store.createClient({
    id: 'cli_nordic',
    name: 'NordicCart Logistics',
    slug: 'nordiccart',
    logoText: 'NordicCart System Status',
    primaryColor: '#7c3aed',
    accentColor: '#a855f7',
    customDomainHint: 'status.nordiccart.eu',
    supportEmail: 'support@nordiccart.eu',
    retainerMonthlyUsd: 2500,
    slaTargetPct: 99.9,
    internalNotes: 'Checkout API experienced warehouse webhook outage earlier this cycle.'
  }, 'seed');

  // Monitors (paused=true on synthetic demo URLs so offline background ticks don't flap until user triggers live probe)
  const mApexApi = store.createMonitor({
    id: 'mon_apex_api',
    clientId: apex.id,
    name: 'Checkout & Payments API',
    group: 'Core APIs',
    type: 'HTTP',
    url: 'https://api.apexpay.example/v1/health',
    expectedStatusCodes: [200],
    expectedKeyword: 'ok',
    checkSsl: true,
    sslDaysRemaining: 74,
    sslIssuer: "Let's Encrypt R10",
    sslValidTo: new Date(now + 74 * dayMs).toISOString(),
    degradedThresholdMs: 600,
    paused: true,
    currentStatus: 'UP'
  }, 'seed');

  const mApexSsl = store.createMonitor({
    id: 'mon_apex_ssl',
    clientId: apex.id,
    name: 'Merchant Dashboard TLS',
    group: 'Web & Edge',
    type: 'SSL',
    url: 'https://dashboard.apexpay.example',
    checkSsl: true,
    sslDaysRemaining: 62,
    sslIssuer: 'DigiCert Global G2',
    sslValidTo: new Date(now + 62 * dayMs).toISOString(),
    paused: true,
    currentStatus: 'UP'
  }, 'seed');

  const mApexCron = store.createMonitor({
    id: 'mon_apex_cron',
    clientId: apex.id,
    name: 'Nightly Settlement Reconciliation Cron',
    group: 'Background Workers',
    type: 'HEARTBEAT',
    heartbeatToken: 'hb_apexpay_settlement_demo',
    expectedIntervalSec: 86400,
    graceSec: 1800,
    paused: true,
    currentStatus: 'UP'
  }, 'seed');
  mApexCron.lastHeartbeatAt = new Date(now - 2 * hourMs).toISOString();

  const mCloudApi = store.createMonitor({
    id: 'mon_cloud_api',
    clientId: cloudmed.id,
    name: 'Patient Booking API',
    group: 'Clinical APIs',
    type: 'HTTP',
    url: 'https://api.cloudmed.example/health',
    checkSsl: true,
    sslDaysRemaining: 11,
    sslIssuer: "Let's Encrypt R11",
    sslValidTo: new Date(now + 11 * dayMs).toISOString(),
    degradedThresholdMs: 800,
    paused: true,
    currentStatus: 'DEGRADED'
  }, 'seed');

  const mCloudVideo = store.createMonitor({
    id: 'mon_cloud_video',
    clientId: cloudmed.id,
    name: 'WebRTC Signaling Gateway',
    group: 'Telehealth Media',
    type: 'HTTP',
    url: 'https://rtc.cloudmed.example/status',
    checkSsl: true,
    sslDaysRemaining: 88,
    sslIssuer: 'Cloudflare Inc ECC CA-3',
    sslValidTo: new Date(now + 88 * dayMs).toISOString(),
    paused: true,
    currentStatus: 'UP'
  }, 'seed');

  const mNordicCheckout = store.createMonitor({
    id: 'mon_nordic_checkout',
    clientId: nordic.id,
    name: 'EU Order Fulfillment Webhook',
    group: 'Logistics Core',
    type: 'HTTP',
    url: 'https://fulfillment.nordiccart.example/health',
    checkSsl: true,
    sslDaysRemaining: 45,
    sslIssuer: 'GlobalSign Atlas',
    sslValidTo: new Date(now + 45 * dayMs).toISOString(),
    paused: true,
    currentStatus: 'DOWN'
  }, 'seed');

  const mNordicSync = store.createMonitor({
    id: 'mon_nordic_sync',
    clientId: nordic.id,
    name: 'ERP Inventory Sync Heartbeat',
    group: 'Background Workers',
    type: 'HEARTBEAT',
    heartbeatToken: 'hb_nordic_erp_sync_demo',
    expectedIntervalSec: 3600,
    graceSec: 300,
    paused: true,
    currentStatus: 'UP'
  }, 'seed');
  mNordicSync.lastHeartbeatAt = new Date(now - 20 * 60 * 1000).toISOString();

  // Seed realistic check telemetry over last 14 days
  const seededMonitors = [
    { m: mApexApi, baseMs: 118, status: 'UP' },
    { m: mApexSsl, baseMs: 92, status: 'UP' },
    { m: mCloudApi, baseMs: 640, status: 'DEGRADED' },
    { m: mCloudVideo, baseMs: 145, status: 'UP' },
    { m: mNordicCheckout, baseMs: 280, status: 'DOWN' }
  ];

  for (const item of seededMonitors) {
    for (let i = 12; i >= 1; i -= 1) {
      const ts = new Date(now - i * 6 * hourMs).toISOString();
      const jitter = ((i * 37) % 45) - 15;
      const isLastFail = item.status === 'DOWN' && i === 1;
      const isDegraded = item.status === 'DEGRADED' && i <= 2;
      store.state.checks.push({
        id: `chk_seed_${item.m.id}_${i}`,
        monitorId: item.m.id,
        checkedAt: ts,
        status: isLastFail ? 'DOWN' : isDegraded ? 'DEGRADED' : 'UP',
        statusCode: isLastFail ? 503 : 200,
        latencyMs: Math.max(25, item.baseMs + jitter + (isDegraded ? 240 : 0)),
        ssl: item.m.sslDaysRemaining ? { ok: true, daysRemaining: item.m.sslDaysRemaining, issuer: item.m.sslIssuer } : null,
        error: isLastFail ? 'HTTP 503 Service Unavailable' : isDegraded ? 'SSL certificate expires in 11 days' : null
      });
    }
    item.m.lastCheckedAt = new Date(now - 6 * hourMs).toISOString();
    item.m.lastLatencyMs = item.baseMs;
    item.m.lastStatusCode = item.status === 'DOWN' ? 503 : 200;
    item.m.lastError = item.status === 'DOWN' ? 'HTTP 503 Service Unavailable' : item.status === 'DEGRADED' ? 'SSL expires in 11 days' : null;
  }

  // Maintenance window for ApexPay (proving planned maintenance exclusion from SLA!)
  store.createMaintenanceWindow({
    id: 'mnt_apex_db',
    clientId: apex.id,
    monitorIds: [mApexApi.id],
    title: 'PostgreSQL 16 Minor Security Patch',
    description: 'Zero-downtime failover and read-replica resync during approved 02:00 UTC maintenance window.',
    startsAt: new Date(now - 5 * dayMs).toISOString(),
    endsAt: new Date(now - 5 * dayMs + 35 * 60 * 1000).toISOString()
  }, 'seed');

  // Resolved incident for CloudMed (18 minutes -> inside 43.2 min 99.9% budget)
  const incCloud = store.createIncident({
    id: 'inc_cloud_01',
    clientId: cloudmed.id,
    monitorId: mCloudApi.id,
    title: 'Elevated TLS Handshake Latency on US-East Edge',
    status: 'RESOLVED',
    impact: 'MINOR',
    startedAt: new Date(now - 3 * dayMs).toISOString(),
    resolvedAt: new Date(now - 3 * dayMs + 18 * 60 * 1000).toISOString(),
    message: 'Upstream CDN edge node degraded; traffic automatically rerouted to healthy POPs.'
  }, 'seed');
  incCloud.updates.push({
    id: 'upd_seed_cloud_res',
    status: 'RESOLVED',
    message: 'Latency returned to baseline (145ms P95) after edge cache flush.',
    createdAt: new Date(now - 3 * dayMs + 18 * 60 * 1000).toISOString(),
    actor: 'seed'
  });

  // Active outage for NordicCart (65 minutes -> breaches 43.2 min 99.9% SLA budget -> triggers 10% credit!)
  store.createIncident({
    id: 'inc_nordic_01',
    clientId: nordic.id,
    monitorId: mNordicCheckout.id,
    title: 'EU Fulfillment API Returning HTTP 503',
    status: 'IDENTIFIED',
    impact: 'CRITICAL',
    autoDetected: true,
    startedAt: new Date(now - 65 * 60 * 1000).toISOString(),
    message: 'Warehouse ERP database pool saturated. Scaling connection pooler and draining stuck jobs.'
  }, 'seed');

  store.save();
}
