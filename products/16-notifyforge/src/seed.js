import { appendAudit, encryptSecret, generateId, sha256Hex, TOKEN_ROLES } from './security.js';

export const DEMO_ADMIN_KEY = process.env.NOTIFYFORGE_ADMIN_KEY || 'nf_adm_demo_master_key_2026';
export const DEMO_TRIGGER_KEY = 'nf_trg_demo_backend_trigger_2026';
export const DEMO_SUBSCRIBER_KEY = 'nf_sub_demo_inbox_reader_2026';
export const DEMO_OBSERVER_KEY = 'nf_obs_demo_readonly_2026';

export function createInitialState(masterSecret = 'notifyforge-master-secret') {
  const now = new Date().toISOString();

  const state = {
    version: '1.0.0',
    createdAt: now,
    topics: [
      {
        key: 'billing',
        name: 'Billing & Invoices',
        description: 'Invoice receipts, upcoming renewals, and payment notifications',
        critical: false,
        channels: ['in_app', 'email', 'webhook']
      },
      {
        key: 'activity',
        name: 'Workspace Activity Digest',
        description: 'Batched comments, mentions, and collaboration updates',
        critical: false,
        channels: ['in_app', 'email', 'slack']
      },
      {
        key: 'security',
        name: 'Security & Critical Alerts',
        description: '2FA codes, suspicious sign-ins, and API key rotations (cannot be muted)',
        critical: true,
        channels: ['in_app', 'email', 'slack', 'sms']
      },
      {
        key: 'onboarding',
        name: 'Product Onboarding',
        description: 'Delayed tips and activation nudges (auto-cancelled once user completes setup)',
        critical: false,
        channels: ['in_app', 'email']
      }
    ],
    templates: [
      {
        key: 'invoice-paid',
        name: 'Invoice Paid Receipt',
        topicKey: 'billing',
        defaultLocale: 'en',
        activeVersion: 1,
        draftVersion: null,
        createdAt: now,
        updatedAt: now,
        versions: [
          {
            id: 'tplv_inv_v1',
            version: 1,
            notes: 'Initial production release (EN + VI)',
            createdBy: 'system',
            createdAt: now,
            publishedAt: now,
            locales: {
              en: {
                email: {
                  subject: 'Receipt for Invoice {{invoiceNumber}} ({{amount | currency:USD}})',
                  text: 'Hi {{subscriber.name | default:there}}, we received {{amount | currency:USD}} for invoice {{invoiceNumber}}.',
                  html: '<h2>Payment Confirmed</h2><p>Hi {{subscriber.name | default:there}},</p><p>We received <strong>{{amount | currency:USD}}</strong> for invoice <code>{{invoiceNumber}}</code>.</p>{{#if receiptUrl}}<p><a href="{{receiptUrl}}">Download Receipt</a></p>{{/if}}<p style="font-size:12px;color:#64748b"><a href="{{unsubscribeUrl}}">Unsubscribe</a></p>'
                },
                in_app: {
                  title: 'Invoice {{invoiceNumber}} Paid',
                  body: 'Payment of {{amount | currency:USD}} was processed successfully.',
                  actionUrl: '{{receiptUrl | default:/billing}}',
                  category: 'billing'
                },
                webhook: {
                  title: 'invoice.paid',
                  body: 'Invoice {{invoiceNumber}} paid: {{amount | currency:USD}}'
                }
              },
              vi: {
                email: {
                  subject: 'Biên lai hóa đơn {{invoiceNumber}} ({{amount | currency:VND}})',
                  text: 'Xin chào {{subscriber.name | default:bạn}}, chúng tôi đã nhận thanh toán {{amount | currency:VND}} cho hóa đơn {{invoiceNumber}}.',
                  html: '<h2>Xác nhận thanh toán</h2><p>Xin chào {{subscriber.name | default:bạn}},</p><p>Chúng tôi đã nhận <strong>{{amount | currency:VND}}</strong> cho hóa đơn <code>{{invoiceNumber}}</code>.</p>'
                },
                in_app: {
                  title: 'Đã thanh toán hóa đơn {{invoiceNumber}}',
                  body: 'Thanh toán {{amount | currency:VND}} đã được ghi nhận thành công.',
                  actionUrl: '{{receiptUrl | default:/billing}}',
                  category: 'billing'
                }
              }
            }
          }
        ]
      },
      {
        key: 'activity-digest',
        name: 'Workspace Activity Digest',
        topicKey: 'activity',
        defaultLocale: 'en',
        activeVersion: 1,
        draftVersion: null,
        createdAt: now,
        updatedAt: now,
        versions: [
          {
            id: 'tplv_dig_v1',
            version: 1,
            notes: 'Digest batching template with {{#each items}}',
            createdBy: 'system',
            createdAt: now,
            publishedAt: now,
            locales: {
              en: {
                email: {
                  subject: 'You have {{itemCount}} new updates in {{digest.groupValue | default:Workspace}}',
                  text: 'Hi {{subscriber.name}}, {{itemCount}} updates occurred:\n{{#each items}}- {{this.actor}}: {{this.message}}\n{{/each}}',
                  html: '<h2>{{itemCount}} New Updates in {{digest.groupValue | default:Workspace}}</h2><ul>{{#each items}}<li><strong>{{this.actor}}</strong>: {{this.message}}</li>{{/each}}</ul><p style="font-size:12px"><a href="{{unsubscribeUrl}}">Manage preferences or unsubscribe</a></p>'
                },
                in_app: {
                  title: '{{itemCount}} new updates in {{digest.groupValue | default:Workspace}}',
                  body: 'Latest from {{lastItem.actor | default:Team}}: {{lastItem.message | truncate:90}}',
                  actionUrl: '/activity',
                  category: 'activity'
                },
                slack: {
                  title: '{{itemCount}} Activity Updates ({{digest.groupValue}})',
                  text: '{{#each items}}• *{{this.actor}}*: {{this.message}}\n{{/each}}',
                  color: '#06b6d4'
                }
              }
            }
          }
        ]
      },
      {
        key: 'security-alert',
        name: 'Critical Security Alert',
        topicKey: 'security',
        defaultLocale: 'en',
        activeVersion: 1,
        draftVersion: null,
        createdAt: now,
        updatedAt: now,
        versions: [
          {
            id: 'tplv_sec_v1',
            version: 1,
            notes: 'Critical bypass-mute security template',
            createdBy: 'system',
            createdAt: now,
            publishedAt: now,
            locales: {
              en: {
                email: {
                  subject: '[SECURITY] {{eventTitle}} from {{ipAddress | default:unknown IP}}',
                  text: 'Alert for {{subscriber.name}}: {{eventTitle}} detected from {{ipAddress}} ({{location | default:Unknown}}).',
                  html: '<h2 style="color:#dc2626">Critical Security Alert</h2><p>{{eventTitle}} detected from <code>{{ipAddress}}</code> ({{location | default:Unknown}}).</p>'
                },
                in_app: {
                  title: 'Security Alert: {{eventTitle}}',
                  body: 'Detected from {{ipAddress | default:unknown IP}}. Review immediately.',
                  actionUrl: '/security/sessions',
                  category: 'security'
                },
                slack: {
                  title: 'Security Alert: {{eventTitle}}',
                  text: 'User {{subscriber.email}} — IP `{{ipAddress}}`',
                  color: '#ef4444'
                },
                sms: {
                  body: '[NotifyForge Security] {{eventTitle}} from {{ipAddress}}. Freeze account if unrecognized.'
                }
              }
            }
          }
        ]
      },
      {
        key: 'onboarding-nudge',
        name: 'Delayed Activation Nudge',
        topicKey: 'onboarding',
        defaultLocale: 'en',
        activeVersion: 1,
        draftVersion: null,
        createdAt: now,
        updatedAt: now,
        versions: [
          {
            id: 'tplv_onb_v1',
            version: 1,
            notes: 'Delayed workflow nudge',
            createdBy: 'system',
            createdAt: now,
            publishedAt: now,
            locales: {
              en: {
                email: {
                  subject: 'Finish setting up {{workspaceName | default:your workspace}}',
                  text: 'Hi {{subscriber.name}}, complete your first API key setup to unlock live webhooks.',
                  html: '<h2>Ready to ship?</h2><p>Hi {{subscriber.name}}, complete setup for <strong>{{workspaceName | default:your workspace}}</strong>.</p>'
                },
                in_app: {
                  title: 'Finish setting up {{workspaceName | default:your workspace}}',
                  body: 'Create your first API key to start streaming notifications.',
                  actionUrl: '/onboarding',
                  category: 'onboarding'
                }
              }
            }
          }
        ]
      }
    ],
    workflows: [
      {
        key: 'invoice-paid',
        name: 'Invoice Paid Receipt',
        topicKey: 'billing',
        templateKey: 'invoice-paid',
        channels: ['in_app', 'email', 'webhook'],
        critical: false,
        enabled: true,
        maxRetries: 3,
        digest: { enabled: false },
        delay: { delaySec: 0 },
        throttle: { limit: 0, windowSec: 60 },
        tenantId: 'default',
        createdAt: now,
        updatedAt: now
      },
      {
        key: 'comment-digest',
        name: 'Batched Comment Digest',
        topicKey: 'activity',
        templateKey: 'activity-digest',
        channels: ['in_app', 'email', 'slack'],
        critical: false,
        enabled: true,
        maxRetries: 3,
        digest: {
          enabled: true,
          windowType: 'fixed',
          windowSec: 300,
          maxBatchSize: 5,
          groupByKey: 'projectName',
          digestTemplateKey: 'activity-digest'
        },
        delay: { delaySec: 0 },
        throttle: { limit: 0, windowSec: 60 },
        tenantId: 'default',
        createdAt: now,
        updatedAt: now
      },
      {
        key: 'security-alert',
        name: 'Critical Security Alert',
        topicKey: 'security',
        templateKey: 'security-alert',
        channels: ['in_app', 'email', 'slack'],
        critical: true,
        enabled: true,
        maxRetries: 3,
        digest: { enabled: false },
        delay: { delaySec: 0 },
        throttle: { limit: 0, windowSec: 60 },
        tenantId: 'default',
        createdAt: now,
        updatedAt: now
      },
      {
        key: 'onboarding-nudge',
        name: 'Delayed Onboarding Nudge',
        topicKey: 'onboarding',
        templateKey: 'onboarding-nudge',
        channels: ['in_app', 'email'],
        critical: false,
        enabled: true,
        maxRetries: 2,
        digest: { enabled: false },
        delay: { delaySec: 1800 },
        throttle: { limit: 0, windowSec: 60 },
        tenantId: 'default',
        createdAt: now,
        updatedAt: now
      }
    ],
    providers: [
      {
        id: 'prv_email_primary',
        name: 'Resend / SMTP Primary (Sandbox)',
        channel: 'email',
        mode: 'sandbox',
        priority: 1,
        enabled: true,
        endpointUrl: '',
        secretEncrypted: encryptSecret('nf_prv_email_sec_primary', masterSecret, 'provider:prv_email_primary'),
        circuitBreaker: { state: 'closed', consecutiveFailures: 0, openUntilMs: null, threshold: 3, cooldownMs: 30000 },
        stats: { sent: 12, failed: 0, failovers: 0 },
        createdAt: now
      },
      {
        id: 'prv_email_backup',
        name: 'Postmark Failover (Sandbox)',
        channel: 'email',
        mode: 'sandbox',
        priority: 2,
        enabled: true,
        endpointUrl: '',
        secretEncrypted: encryptSecret('nf_prv_email_sec_backup', masterSecret, 'provider:prv_email_backup'),
        circuitBreaker: { state: 'closed', consecutiveFailures: 0, openUntilMs: null, threshold: 3, cooldownMs: 30000 },
        stats: { sent: 1, failed: 0, failovers: 1 },
        createdAt: now
      },
      {
        id: 'prv_slack_default',
        name: 'Slack Incoming Webhook (Sandbox)',
        channel: 'slack',
        mode: 'sandbox',
        priority: 1,
        enabled: true,
        endpointUrl: '',
        circuitBreaker: { state: 'closed', consecutiveFailures: 0, openUntilMs: null, threshold: 3, cooldownMs: 30000 },
        stats: { sent: 8, failed: 0, failovers: 0 },
        createdAt: now
      },
      {
        id: 'prv_discord_default',
        name: 'Discord Alerts Bot (Sandbox)',
        channel: 'discord',
        mode: 'sandbox',
        priority: 1,
        enabled: true,
        endpointUrl: '',
        circuitBreaker: { state: 'closed', consecutiveFailures: 0, openUntilMs: null, threshold: 3, cooldownMs: 30000 },
        stats: { sent: 3, failed: 0, failovers: 0 },
        createdAt: now
      },
      {
        id: 'prv_webhook_default',
        name: 'Customer Signed Webhook (Sandbox)',
        channel: 'webhook',
        mode: 'sandbox',
        priority: 1,
        enabled: true,
        endpointUrl: '',
        secretEncrypted: encryptSecret('nf_whsec_demo_primary_2026', masterSecret, 'provider:prv_webhook_default'),
        circuitBreaker: { state: 'closed', consecutiveFailures: 0, openUntilMs: null, threshold: 3, cooldownMs: 30000 },
        stats: { sent: 5, failed: 0, failovers: 0 },
        createdAt: now
      },
      {
        id: 'prv_sms_default',
        name: 'Twilio SMS Gateway (Sandbox)',
        channel: 'sms',
        mode: 'sandbox',
        priority: 1,
        enabled: true,
        endpointUrl: '',
        circuitBreaker: { state: 'closed', consecutiveFailures: 0, openUntilMs: null, threshold: 3, cooldownMs: 30000 },
        stats: { sent: 2, failed: 0, failovers: 0 },
        createdAt: now
      }
    ],
    subscribers: [
      {
        subscriberId: 'usr_alex',
        tenantId: 'default',
        name: 'Alex Rivera',
        email: 'alex@acme.dev',
        phone: '+14155550199',
        locale: 'en',
        timezone: 'America/New_York',
        tokenVersion: 1,
        attributes: { plan: 'Enterprise' },
        preferences: {
          globalMute: false,
          channels: { in_app: true, email: true, slack: true, discord: true, webhook: true, sms: true },
          topics: {},
          quietHours: { enabled: true, start: '22:00', end: '07:00', mode: 'defer', days: [0, 1, 2, 3, 4, 5, 6] }
        },
        createdAt: now,
        updatedAt: now
      },
      {
        subscriberId: 'usr_linh',
        tenantId: 'default',
        name: 'Linh Nguyen',
        email: 'linh@vietcloud.vn',
        phone: '+84901234567',
        locale: 'vi',
        timezone: 'Asia/Ho_Chi_Minh',
        tokenVersion: 1,
        attributes: { plan: 'Pro' },
        preferences: {
          globalMute: false,
          channels: { in_app: true, email: true, slack: true, discord: false, webhook: true, sms: true },
          topics: {},
          quietHours: { enabled: false, start: '23:00', end: '06:30', mode: 'defer', days: [0, 1, 2, 3, 4, 5, 6] }
        },
        createdAt: now,
        updatedAt: now
      },
      {
        subscriberId: 'usr_sam',
        tenantId: 'default',
        name: 'Sam Patel',
        email: 'sam@fintech.io',
        phone: '+447700900123',
        locale: 'en',
        timezone: 'Europe/London',
        tokenVersion: 1,
        attributes: { plan: 'Scale' },
        preferences: {
          globalMute: false,
          channels: { in_app: true, email: false, slack: true, discord: true, webhook: true, sms: false },
          topics: { billing: { muted: false, channels: { email: false } } },
          quietHours: { enabled: true, start: '21:00', end: '08:00', mode: 'drop', days: [0, 6] }
        },
        createdAt: now,
        updatedAt: now
      }
    ],
    triggers: [],
    deliveries: [],
    digests: [],
    scheduledNotifications: [],
    inbox: [
      {
        id: generateId('msg'),
        deliveryId: 'dlv_seed_001',
        triggerId: 'trg_seed_001',
        subscriberId: 'usr_alex',
        tenantId: 'default',
        workflowKey: 'invoice-paid',
        topicKey: 'billing',
        title: 'Invoice INV-2026-089 Paid',
        body: 'Payment of $149.00 was processed successfully.',
        actionUrl: '/billing/INV-2026-089',
        category: 'billing',
        read: false,
        readAt: null,
        archived: false,
        createdAt: now
      }
    ],
    sandboxSink: [],
    tokens: [
      {
        id: 'tok_demo_admin',
        name: 'Master Admin Key',
        role: TOKEN_ROLES.ADMIN,
        tokenHash: sha256Hex(DEMO_ADMIN_KEY),
        tokenPrefix: DEMO_ADMIN_KEY.slice(0, 14) + '...',
        tenantId: null,
        workflowAllowlist: [],
        subscriberId: null,
        createdAt: now,
        revokedAt: null
      },
      {
        id: 'tok_demo_trigger',
        name: 'Backend Trigger Service Token',
        role: TOKEN_ROLES.TRIGGER,
        tokenHash: sha256Hex(DEMO_TRIGGER_KEY),
        tokenPrefix: DEMO_TRIGGER_KEY.slice(0, 14) + '...',
        tenantId: 'default',
        workflowAllowlist: [],
        subscriberId: null,
        createdAt: now,
        revokedAt: null
      },
      {
        id: 'tok_demo_subscriber',
        name: 'Subscriber Inbox Token (usr_alex)',
        role: TOKEN_ROLES.SUBSCRIBER,
        tokenHash: sha256Hex(DEMO_SUBSCRIBER_KEY),
        tokenPrefix: DEMO_SUBSCRIBER_KEY.slice(0, 14) + '...',
        tenantId: 'default',
        workflowAllowlist: [],
        subscriberId: 'usr_alex',
        createdAt: now,
        revokedAt: null
      },
      {
        id: 'tok_demo_observer',
        name: 'Read-Only Analytics Observer',
        role: TOKEN_ROLES.OBSERVER,
        tokenHash: sha256Hex(DEMO_OBSERVER_KEY),
        tokenPrefix: DEMO_OBSERVER_KEY.slice(0, 14) + '...',
        tenantId: 'default',
        workflowAllowlist: [],
        subscriberId: null,
        createdAt: now,
        revokedAt: null
      }
    ],
    auditLogs: []
  };

  appendAudit(state, {
    actor: 'system',
    action: 'workspace.initialized',
    resourceType: 'workspace',
    resourceId: 'notifyforge',
    details: { version: '1.0.0', workflows: state.workflows.length, templates: state.templates.length }
  });

  return state;
}
