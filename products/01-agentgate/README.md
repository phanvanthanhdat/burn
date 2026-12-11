# AgentGate — Human-in-the-Loop AI Agent Approval, Policy Engine & Tamper-Evident Audit Middleware

**Stop unsupervised AI agents from making costly mistakes.**  
AgentGate is a zero-dependency, self-hostable approval gateway, policy engine, and SHA-256 hash-chained audit ledger for B2B teams deploying autonomous LLM agents (refunds, CRM/DB writes, outbound emails, infrastructure changes).

---

## Key Capabilities

- **Declarative Policy Engine**: Automatically `AUTO_APPROVE`, `REQUIRE_APPROVAL`, or `AUTO_REJECT` agent tool calls based on priority-ordered rules (`eq`, `neq`, `gt`, `gte`, `lt`, `lte`, `in`, `contains`, `regex`).
- **Human-in-the-Loop Approval Queue (Dashboard UI)**: 1-click Approve/Reject console with reviewer notes, live filtering, and built-in agent action simulator.
- **Tamper-Evident SHA-256 Audit Chain**: Every submission, policy change, and human decision is cryptographically chained (`prev_hash` → `hash`) with a live `/api/v1/audit/verify` integrity endpoint.
- **Signed Webhooks (HMAC-SHA256)**: Real-time callback notifications (`X-AgentGate-Signature`, `X-AgentGate-Timestamp`) with timing-safe verification.
- **Drop-In JavaScript SDK**: Wrap any dangerous AI tool call in `client.guard(action, executorFn)` in 5 lines of code.
- **Zero External Dependencies & Near-Zero OpEx**: Runs on native Node.js 18+ (`$0–$5/mo` on any single container or VPS).

---

## Quickstart

```bash
# 1. Start the AgentGate server & Dashboard UI
npm start

# 2. Open the Approval Console in your browser
# http://127.0.0.1:4310

# 3. Run the automated test suite
npm test
```

---

## Drop-In SDK Usage

```js
import { AgentGateClient } from 'agentgate/sdk';

const gate = new AgentGateClient({
  baseUrl: 'http://127.0.0.1:4310',
  apiKey: process.env.AGENTGATE_API_KEY
});

const outcome = await gate.guard(
  {
    agent_id: 'support-agent-01',
    tool_name: 'stripe_refund',
    summary: 'Refund $450 to customer cus_999 for duplicate charge',
    risk_level: 'high',
    payload: { amount: 450, currency: 'USD', customer: 'cus_999' }
  },
  async (approvedAction) => {
    // Executes ONLY if AUTO_APPROVED by policy or APPROVED by a human reviewer
    return await stripe.refunds.create({ amount: approvedAction.payload.amount * 100 });
  }
);

if (!outcome.allowed) {
  console.log('Blocked by human reviewer or policy:', outcome.action.status);
}
```

---

## REST API Reference

All `/api/v1/*` endpoints require `Authorization: Bearer <API_KEY>` or `X-API-Key: <API_KEY>`.

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/health` | Public health check |
| `GET` | `/api/v1/metrics` | Workspace KPIs & audit integrity status |
| `POST` | `/api/v1/actions` | Submit an AI agent action for policy evaluation |
| `GET` | `/api/v1/actions` | List actions (`?status=PENDING&agent_id=...&search=...`) |
| `GET` | `/api/v1/actions/:id` | Get single action details |
| `POST` | `/api/v1/actions/:id/approve` | Approve a pending action & dispatch signed webhook |
| `POST` | `/api/v1/actions/:id/reject` | Reject a pending action & dispatch signed webhook |
| `GET` | `/api/v1/policies` | List all policy rules sorted by priority |
| `POST` | `/api/v1/policies` | Create a new policy rule |
| `PATCH` | `/api/v1/policies/:id` | Update an existing policy rule |
| `DELETE` | `/api/v1/policies/:id` | Delete a policy rule |
| `GET` | `/api/v1/audit` | Retrieve tamper-evident audit log entries |
| `GET` | `/api/v1/audit/verify` | Verify SHA-256 hash chain integrity |

---

## Commercial Licensing & Monetization

- **Cloud SaaS**: `$49/mo` (Starter) / `$199/mo` (Team & SOC2 Audit Export)
- **Self-Hosted Pro License**: `$299` one-time commercial license (deploy inside your own VPC with zero data egress).
