'use strict';

const crypto = require('node:crypto');
const { randomId, hashPin, signToken, formatUtcDate, addDaysUtc } = require('./security');
const { ingestRuaReport, ingestRufSample } = require('./rua-engine');
const { storeVaultDocument } = require('./vault-engine');

function generateRsaDkimTxt(bits = 2048) {
  const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: bits });
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  return `v=DKIM1; k=rsa; p=${spki.toString('base64')}`;
}

function buildSampleRuaXml({ orgName, reportId, domain, policy = 'none', records = [] }) {
  const nowSec = Math.floor(Date.now() / 1000);
  const recXml = records.map((r) => `
  <record>
    <row>
      <source_ip>${r.sourceIp}</source_ip>
      <count>${r.count}</count>
      <policy_evaluated>
        <disposition>${r.disposition || 'none'}</disposition>
        <dkim>${r.evalDkim || 'fail'}</dkim>
        <spf>${r.evalSpf || 'fail'}</spf>
      </policy_evaluated>
    </row>
    <identifiers>
      <header_from>${domain}</header_from>
      <envelope_from>${r.envelopeFrom || domain}</envelope_from>
    </identifiers>
    <auth_results>
      <dkim>
        <domain>${r.dkimDomain || domain}</domain>
        <selector>${r.dkimSelector || 's1'}</selector>
        <result>${r.dkimResult || 'fail'}</result>
      </dkim>
      <spf>
        <domain>${r.spfDomain || domain}</domain>
        <scope>mfrom</scope>
        <result>${r.spfResult || 'fail'}</result>
      </spf>
    </auth_results>
  </record>`).join('\n');

  return `<?xml version="1.0" encoding="UTF-8" ?>
<feedback>
  <report_metadata>
    <org_name>${orgName}</org_name>
    <email>noreply-dmarc-support@${orgName.toLowerCase().replace(/[^a-z0-9]/g, '')}.com</email>
    <report_id>${reportId}</report_id>
    <date_range>
      <begin>${nowSec - 86400}</begin>
      <end>${nowSec}</end>
    </date_range>
  </report_metadata>
  <policy_published>
    <domain>${domain}</domain>
    <adkim>r</adkim>
    <aspf>r</aspf>
    <p>${policy}</p>
    <sp>${policy}</sp>
    <pct>100</pct>
  </policy_published>
  ${recXml}
</feedback>`;
}

function seedDemoData(store) {
  if (store.state.domains.length > 0) return { seeded: false };

  const today = formatUtcDate(Date.now());
  const keys = {
    admin: store.registerApiKey({
      label: 'Demo Security Admin',
      role: 'admin',
      createdBy: 'seed',
      rawKeyOverride: 'dm_adm_demo_admin_key_2026_dmarcforge'
    }).rawKey,
    deliverabilityLead: store.registerApiKey({
      label: 'Demo Deliverability Lead',
      role: 'deliverability_lead',
      createdBy: 'seed',
      rawKeyOverride: 'dm_del_demo_lead_key_2026_dmarcforge'
    }).rawKey,
    securityEngineer: store.registerApiKey({
      label: 'Demo Security Engineer',
      role: 'security_engineer',
      createdBy: 'seed',
      rawKeyOverride: 'dm_sec_demo_sec_key_2026_dmarcforge'
    }).rawKey,
    dnsOperator: store.registerApiKey({
      label: 'Demo DNS Operator',
      role: 'dns_operator',
      createdBy: 'seed',
      rawKeyOverride: 'dm_dns_demo_dns_key_2026_dmarcforge'
    }).rawKey,
    auditor: store.registerApiKey({
      label: 'Demo Compliance Auditor',
      role: 'auditor',
      createdBy: 'seed',
      rawKeyOverride: 'dm_aud_demo_auditor_key_2026_dmarcforge'
    }).rawKey,
    observer: store.registerApiKey({
      label: 'Demo Read-Only Observer',
      role: 'observer',
      createdBy: 'seed',
      rawKeyOverride: 'dm_obs_demo_observer_key_2026_dmarcforge'
    }).rawKey
  };

  // Domain 1: Gold-standard hardened SaaS domain (p=reject, 0-lookup flattened SPF, strong 2048-bit DKIM, BIMI + MTA-STS enforce)
  const dom1 = {
    id: randomId('dom'),
    domain: 'acmecloud.io',
    clientName: 'Acme Cloud Corp (Primary SaaS)',
    ownerEmail: 'deliverability@acmecloud.io',
    spfRecord: 'v=spf1 ip4:209.85.128.0/17 ip4:50.31.156.0/24 ip4:54.187.205.235/32 -all',
    dmarcRecord: 'v=DMARC1; p=reject; sp=reject; adkim=s; aspf=r; rua=mailto:dmarc-rua@acmecloud.io; ruf=mailto:dmarc-ruf@acmecloud.io; fo=1;',
    bimiRecord: 'v=BIMI1; l=https://assets.acmecloud.io/brand/bimi-logo.svg; a=https://assets.acmecloud.io/brand/vmc-cert.pem;',
    mtaStsPolicy: {
      policyId: '2026120101',
      mode: 'enforce',
      maxAgeSeconds: 604800,
      mx: ['aspmx.l.google.com', '*.aspmx.l.google.com']
    },
    tlsRptRecord: 'v=TLSRPTv1; rua=mailto:tls-rpt@acmecloud.io',
    authorizedSenders: ['Google Workspace', 'Postmark', 'Stripe'],
    status: 'ENFORCED_REJECT',
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString()
  };

  // Domain 2: High-risk agency client domain in p=none with 12-lookup SPF PermError + Shadow-IT HubSpot + Spoofing attack
  const dom2 = {
    id: randomId('dom'),
    domain: 'growthrocket.co',
    clientName: 'GrowthRocket Agency Client',
    ownerEmail: 'it-ops@growthrocket.co',
    // Google (4 lookups) + Salesforce (3 lookups) + Mailgun (2 lookups) + HubSpot (2 lookups) + Zendesk (1) + SendGrid (1) = 13 lookups -> PermError!
    spfRecord: 'v=spf1 include:_spf.google.com include:_spf.salesforce.com include:mailgun.org include:spf.hubspotemail.net include:mail.zendesk.com include:sendgrid.net ~all',
    dmarcRecord: 'v=DMARC1; p=none; adkim=r; aspf=r; rua=mailto:dmarc@growthrocket.co; fo=1;',
    bimiRecord: null,
    mtaStsPolicy: {
      policyId: '2026111501',
      mode: 'testing',
      maxAgeSeconds: 86400,
      mx: ['mail.growthrocket.co']
    },
    tlsRptRecord: null,
    authorizedSenders: ['Google Workspace', 'SendGrid'],
    status: 'MONITORING',
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString()
  };

  // Domain 3: Fintech client in p=quarantine with a weak legacy 1024-bit DKIM selector + stale rotation age
  const dom3 = {
    id: randomId('dom'),
    domain: 'payledger.finance',
    clientName: 'PayLedger Fintech Ltd',
    ownerEmail: 'secops@payledger.finance',
    spfRecord: 'v=spf1 include:spf.protection.outlook.com include:amazonses.com include:spf.stripe.com -all',
    dmarcRecord: 'v=DMARC1; p=quarantine; pct=50; adkim=r; aspf=r; rua=mailto:dmarc-rua@payledger.finance; fo=1;',
    bimiRecord: null,
    mtaStsPolicy: {
      policyId: '2026112001',
      mode: 'enforce',
      maxAgeSeconds: 1209600,
      mx: ['*.mail.protection.outlook.com']
    },
    tlsRptRecord: 'v=TLSRPTv1; rua=mailto:tls-rpt@payledger.finance',
    authorizedSenders: ['Microsoft 365', 'Amazon SES', 'Stripe'],
    status: 'ENFORCED_QUARANTINE',
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString()
  };

  store.state.domains.push(dom1, dom2, dom3);

  // DKIM keys (real cryptographic SPKI keys!)
  const rsa2048Txt = generateRsaDkimTxt(2048);
  const rsa1024Txt = generateRsaDkimTxt(1024);

  store.state.dkimKeys.push(
    {
      id: randomId('dkim'),
      domain: dom1.domain,
      selector: 'google2026',
      provider: 'Google Workspace',
      keyType: 'rsa',
      keyBits: 2048,
      publicKeyRecord: rsa2048Txt,
      status: 'ACTIVE',
      createdDate: addDaysUtc(today, -35),
      createdAt: new Date().toISOString()
    },
    {
      id: randomId('dkim'),
      domain: dom1.domain,
      selector: 'pm202610',
      provider: 'Postmark',
      keyType: 'rsa',
      keyBits: 2048,
      publicKeyRecord: rsa2048Txt,
      status: 'ACTIVE',
      createdDate: addDaysUtc(today, -45),
      createdAt: new Date().toISOString()
    },
    {
      id: randomId('dkim'),
      domain: dom2.domain,
      selector: 's1',
      provider: 'SendGrid',
      keyType: 'rsa',
      keyBits: 2048,
      publicKeyRecord: rsa2048Txt,
      status: 'ACTIVE',
      createdDate: addDaysUtc(today, -210), // Stale > 180d
      createdAt: new Date().toISOString()
    },
    {
      id: randomId('dkim'),
      domain: dom3.domain,
      selector: 'legacy2024',
      provider: 'Microsoft 365 Legacy',
      keyType: 'rsa',
      keyBits: 1024, // Weak 1024-bit key
      publicKeyRecord: rsa1024Txt,
      status: 'ACTIVE',
      createdDate: addDaysUtc(today, -260),
      createdAt: new Date().toISOString()
    }
  );

  // Ingest realistic RFC 7489 RUA XML reports for all 3 domains
  ingestRuaReport(store, {
    xml: buildSampleRuaXml({
      orgName: 'google.com',
      reportId: '18446744073709551001',
      domain: dom1.domain,
      policy: 'reject',
      records: [
        { sourceIp: '209.85.220.41', count: 4820, disposition: 'none', evalDkim: 'pass', evalSpf: 'pass', dkimDomain: dom1.domain, dkimSelector: 'google2026', dkimResult: 'pass', spfDomain: dom1.domain, spfResult: 'pass' },
        { sourceIp: '50.31.156.96', count: 3150, disposition: 'none', evalDkim: 'pass', evalSpf: 'pass', dkimDomain: dom1.domain, dkimSelector: 'pm202610', dkimResult: 'pass', spfDomain: `pm-bounces.${dom1.domain}`, spfResult: 'pass' },
        { sourceIp: '185.220.101.45', count: 42, disposition: 'reject', evalDkim: 'fail', evalSpf: 'fail', dkimDomain: 'evil-phish.ru', dkimResult: 'fail', spfDomain: 'evil-phish.ru', spfResult: 'fail' }
      ]
    })
  }, 'seed@dmarcforge.local');

  ingestRuaReport(store, {
    xml: buildSampleRuaXml({
      orgName: 'Enterprise Outlook',
      reportId: 'ms-rua-20261206-gr01',
      domain: dom2.domain,
      policy: 'none',
      records: [
        { sourceIp: '209.85.220.69', count: 1200, disposition: 'none', evalDkim: 'pass', evalSpf: 'pass', dkimDomain: dom2.domain, dkimSelector: 's1', dkimResult: 'pass', spfDomain: dom2.domain, spfResult: 'pass' },
        // Shadow-IT HubSpot sender (passes HubSpot's own DKIM/SPF, but unaligned with growthrocket.co!)
        { sourceIp: '199.15.212.114', count: 340, disposition: 'none', evalDkim: 'fail', evalSpf: 'fail', dkimDomain: 'hubspotemail.net', dkimSelector: 'hs1', dkimResult: 'pass', spfDomain: 'bf01x.hubspotemail.net', spfResult: 'pass', envelopeFrom: 'bf01x.hubspotemail.net' },
        // Active phishing/spoofing campaign hitting growthrocket.co
        { sourceIp: '91.134.188.22', count: 165, disposition: 'none', evalDkim: 'fail', evalSpf: 'fail', dkimDomain: 'fake-invoice.biz', dkimResult: 'fail', spfDomain: 'fake-invoice.biz', spfResult: 'fail', envelopeFrom: 'fake-invoice.biz' }
      ]
    })
  }, 'seed@dmarcforge.local');

  ingestRuaReport(store, {
    xml: buildSampleRuaXml({
      orgName: 'Yahoo! Inc.',
      reportId: 'yahoo-20261206-pl01',
      domain: dom3.domain,
      policy: 'quarantine',
      records: [
        { sourceIp: '40.107.22.88', count: 2940, disposition: 'none', evalDkim: 'pass', evalSpf: 'pass', dkimDomain: dom3.domain, dkimSelector: 'legacy2024', dkimResult: 'pass', spfDomain: dom3.domain, spfResult: 'pass' },
        { sourceIp: '54.240.48.11', count: 1850, disposition: 'none', evalDkim: 'pass', evalSpf: 'pass', dkimDomain: dom3.domain, dkimSelector: 'legacy2024', dkimResult: 'pass', spfDomain: `mail.${dom3.domain}`, spfResult: 'pass' }
      ]
    })
  }, 'seed@dmarcforge.local');

  // Seed one RUF Forensic failure sample
  ingestRufSample(store, {
    domain: dom2.domain,
    sourceIp: '91.134.188.22',
    headerFrom: 'cfo@growthrocket.co',
    envelopeFrom: 'bounce@fake-invoice.biz',
    subject: 'URGENT: Wire Transfer Approval Needed Today',
    authFailureReason: 'dkim=fail (no key); spf=fail (IP not authorized)',
    disposition: 'none',
    reporterOrg: 'Mimecast Forensic Loop',
    severity: 'CRITICAL'
  }, 'seed@dmarcforge.local');

  // Seed encrypted forensic vault document
  storeVaultDocument(store, {
    domain: dom2.domain,
    title: 'Mimecast RUF Wire-Fraud Spoofing Header Sample #2026-12',
    docType: 'ruf_forensic_sample',
    classification: 'CONFIDENTIAL_FORENSICS',
    content: 'Authentication-Results: mx.receiver.example; dmarc=fail (p=none) header.from=growthrocket.co; spf=fail smtp.mailfrom=bounce@fake-invoice.biz; dkim=fail\nReturn-Path: <bounce@fake-invoice.biz>\nReceived-SPF: fail (sender IP 91.134.188.22)'
  }, 'seed@dmarcforge.local');

  // Seed a PIN-gated Zero-Leakage Client Deliverability Portal for GrowthRocket
  const portalPin = '482910';
  const portalId = randomId('prt');
  const signedPortal = signToken(
    { portalId, domainId: dom2.id, domain: dom2.domain, clientName: dom2.clientName },
    store.state.workspace.portalSigningSecret,
    86400 * 30,
    'DMCP1'
  );
  store.state.portals.push({
    id: portalId,
    jti: signedPortal.payload.jti,
    domainId: dom2.id,
    domain: dom2.domain,
    clientName: dom2.clientName,
    recipientEmail: dom2.ownerEmail,
    pinHash: hashPin(portalPin),
    token: signedPortal.token,
    revoked: false,
    createdBy: 'seed@dmarcforge.local',
    createdAt: new Date().toISOString()
  });

  store.save();
  return {
    seeded: true,
    keys,
    demoPortal: {
      portalId,
      domain: dom2.domain,
      pin: portalPin,
      token: signedPortal.token
    }
  };
}

module.exports = {
  seedDemoData,
  buildSampleRuaXml,
  generateRsaDkimTxt
};
