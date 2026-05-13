<div align="center">

# Execution Integrity Layer (EIL)

**Per-request authorization and signed tool execution for AI agent platforms.**

*Every tool call is individually authorised, cryptographically signed, replay-resistant, scope-bound, and logged as audit evidence — in under 5 ms.*

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Runtime: Bun](https://img.shields.io/badge/Runtime-Bun_%E2%89%A5_1.3-black)](https://bun.sh)
[![Tests: 93 passing](https://img.shields.io/badge/Tests-93_passing-brightgreen)](#testing)
[![Type: monorepo](https://img.shields.io/badge/Type-monorepo-orange)](#repository-layout)

</div>

---

## The problem EIL solves

> *"My LangChain agent has the company's full CRM API token. It got prompt-injected. It read 50 customer records, sent them to an attacker, and updated 12 contacts before anyone noticed. The audit log shows one row: 'agent invoked CRM at 14:32'."*

This is what happens today in production AI agent systems:

| Symptom | Root cause |
|---|---|
| Agent has **god-mode session token** for an entire tool (Slack, CRM, email, payments) | Tools authenticate sessions, not actions |
| **Prompt injection** turns one allowed action into ten unintended actions | No per-call authorization between agent and tool |
| **Compromised orchestrator** can replay any tool call indefinitely | Tokens are bearer-style with long TTLs |
| **No tamper detection** — the request body the agent decided on isn't bound to the authorization | Auth is decoupled from the actual payload |
| **Audit log shows "agent called CRM"** — not *what it called CRM with* or *whether it was approved per-call* | Audit happens at the session level, not the action level |
| **Cross-tenant accidents** in a shared agent runtime | Tenant boundary lives in app code, not the auth ticket |

This is fine for human users behind OAuth, MFA, and a session window. **It is not fine for autonomous agents** making thousands of tool calls per hour on behalf of customers.

### Before EIL

```
┌─────────┐   "create contact"        ┌─────────┐
│  Agent  │ ───────────────────────▶  │  CRM    │
│         │   Authorization:          │  API    │
│         │   Bearer <session_token>  │         │
└─────────┘                           └─────────┘
                                          │
                                          ▼
                              ┌──────────────────────┐
                              │ Was this action the  │
                              │ one the operator     │
                              │ approved?            │
                              │                      │
                              │ Was the body the     │
                              │ agent decided on the │
                              │ one that arrived?    │
                              │                      │
                              │ Could it be replayed?│
                              │                      │
                              │ Tenant isolation?    │
                              │                      │
                              │ → Nobody knows.      │
                              └──────────────────────┘
```

### After EIL

```
┌─────────┐  1. evaluate policy +     ┌──────────┐
│  Agent  │ ───────────────────────▶  │  EIL     │
│ /Orch.  │     issue grant            │ Issuer   │
└────┬────┘                            └────┬─────┘
     │                                       │
     │  2. signed grant (TTL=30s)            │
     │     bound to: tenant, agent,          │
     │     tool, action, method, path,       │
     │     body_hash, nonce, key_id          │
     │ ◀─────────────────────────────────────┘
     │
     │  3. POST /crm/contacts                ┌──────────┐
     │     X-EIL-Grant: <jwt-like>           │  EIL     │
     ├─────────────────────────────────────▶ │ Verifier │
     │                                       └────┬─────┘
     │                                            │  verify:
     │                                            │  • HMAC over canonical bytes
     │                                            │  • TTL ±5s clock skew
     │                                            │  • nonce burn (Redis NX EX)
     │                                            │  • body hash match
     │                                            │  • tenant/agent/scope bind
     │                                            │  • key not revoked
     │                                            ▼
     │                                       ┌──────────┐
     │                                       │  CRM     │ ◀── only if all 6 pass
     │                                       │  API     │
     │                                       └──────────┘
                                                  │
                                                  ▼
                                       ┌──────────────────────┐
                                       │ Hash-chained audit:  │
                                       │ grant.issued         │
                                       │ grant.verified       │
                                       │ tool.executed        │
                                       │ + sha256 prev_hash   │
                                       └──────────────────────┘
```

### What this buys you, concretely

| Threat | Before | After |
|---|---|---|
| Prompt-injected agent replays the same approved CRM call 100×  | Succeeds. Same token. | Blocked on call #2 (nonce already burnt). |
| Agent gets tricked into using `email.send` instead of `email.draft` | Succeeds — token covers both. | Issuer denies at grant time. `scope_mismatch`. |
| MITM swaps `recipient=alice@corp` for `recipient=evil@x` between agent and tool | Succeeds — token is bearer. | `body_hash_mismatch` — payload is bound to the signature. |
| Service token leaks to a coworker's git repo | Lateral movement for weeks. | Blast radius = 30 seconds, one specific action, one specific payload. |
| Tenant A's agent ends up calling Tenant B's resource | Often silent. | `tenant_mismatch` — auth ticket is tenant-bound. |
| Auditor asks "show me every Salesforce write your agent did last quarter, with the exact payload hash and the policy version that approved it" | Best-effort log diving. | One SQL query against `execution_audit_events`. |

---

## How EIL is positioned

> **EIL is to AI agent platforms what mTLS is to microservices, and what short-lived AWS STS tokens are to humans.**

It's **not** an identity provider — it doesn't authenticate users. It assumes you've already got OAuth / OIDC / your IdP of choice deciding *who* the agent is acting on behalf of.

It's the layer that decides:

- **Per-call:** is this *specific* action, on this *specific* payload, allowed *right now*?
- **Per-call:** has the action been signed by an authorized policy?
- **Per-call:** is this a replay?
- **Per-call:** has the payload been tampered with after authorization?

---

## At a glance

| Property | Value |
|---|---|
| Runtime | Bun ≥ 1.3, Node-compatible |
| HTTP framework | Fastify 5 |
| DB / ORM | PostgreSQL 17 + Prisma 7 |
| Nonce / revocation store | Redis 8 |
| Signing | HMAC-SHA256 over a canonical grant string |
| At-rest secret encryption | AES-256-GCM with a 32-byte master key |
| Default grant TTL | 30 s (hard cap; configurable per-policy ≤ 30 s) |
| Clock skew tolerance | ±5 s |
| Replay protection | Redis `SET NX EX` keyed `nonce:<tenant>:<nonce>` |
| Audit log | Per-tenant hash-chained events with optional Merkle evidence packages signed by Ed25519 |
| Approval flow | Policy effect `require_approval` → admin-decisioned grant materialization |
| Latency target | < 5 ms p99 on grant issue + verify (single-region Postgres + Redis) |

---

## Repository layout

```
.
├── apps/
│   ├── issuer-service/         POST /v1/grants/issue (+ admin: policies, keys, approvals)
│   ├── verifier-service/       POST /v1/grants/verify (+ audit search, chain verify, evidence)
│   └── tool-proxy/             POST /v1/execute (verify-then-forward to a mock CRM upstream)
├── packages/
│   ├── core/                   Types, zod schemas, error codes, constants
│   ├── canonicalizer/          Deterministic JSON + canonical grant-string builder
│   ├── crypto/                 HMAC-SHA256, SHA-256, KMS (AES-256-GCM), nonce helpers
│   ├── policy-engine/          Pure scope/policy evaluation (v2: rules + ABAC + constraints)
│   ├── audit/                  Hash-chained audit logger + Merkle evidence packages
│   ├── sdk/                    TypeScript client + Fastify guard plugin
│   └── db/                     Prisma client wrapper
├── prisma/schema.prisma        signing_keys, agent_policies, execution_audit_events,
│                               audit_chain_head, approval_requests, audit_evidence_packages
├── infra/docker/               docker-compose.yml (full stack) + .infra.yml (db + redis only)
├── scripts/                    seed.ts + end-to-end demo.ts
├── tests/
│   ├── unit/                   Canonicalizer, crypto, policy-engine, merkle
│   ├── integration/            issue → verify → execute, audit chain, approvals, evidence
│   └── adversarial/            replay, tamper, expiry, cross-tenant, revoked-key
├── docs/ARCHITECTURE.md        Sequence diagrams and component contracts
├── blueprint.md                Original design doc
└── .env.example
```

---

## Quick start (5 minutes)

### 1. Install dependencies and prepare env

```bash
bun install
cp .env.example .env

# Generate a real 32-byte master key for at-rest secret encryption:
bun -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"
# → paste into KMS_MASTER_KEY in .env
```

### 2. Boot Postgres + Redis

```bash
docker compose -f infra/docker/docker-compose.infra.yml up -d
bun run prisma:generate
bun run prisma:migrate:deploy
```

### 3. Run the three services (three terminals)

```bash
bun run dev:issuer       # :4001
bun run dev:verifier     # :4002
bun run dev:proxy        # :4003
```

### 4. Seed and run the demo

```bash
bun run seed
bun run demo
```

You will see, in order: an allowed call succeed, a **replay** rejected, a **body tamper** rejected, an out-of-scope action **denied at issuance**, a **revoked key** blocking subsequent calls, and an audit trail that prints the count of every event type observed.

---

## Embedding EIL in your platform

### Orchestrator side: get a grant

```ts
import { EILClient } from "@eil/sdk";

const eil = new EILClient({
  issuerUrl: "http://eil-issuer:4001",
  verifierUrl: "http://eil-verifier:4002",
  toolProxyUrl: "http://eil-tool-proxy:4003",
  adminApiKey: process.env.EIL_ADMIN_API_KEY!,
});

const { signature, grant } = await eil.issueGrant({
  tenantId: "tenant_abc",
  agentId: "agent_underwriter_01",
  tool: "crm",
  action: "contact.create",
  method: "POST",
  path: "/crm/contacts",
  requestBody: { name: "Jane Doe", email: "jane@corp.example" },
  environment: "prod",
});
```

If the policy outcome is `require_approval`, `issueGrant` throws `ApprovalRequiredError` and an admin must approve via the `/v1/approvals/:id/approve` route. Once approved, the orchestrator mints the signed grant via `eil.grantFromApproval(approvalId)`.

### Tool server side: drop-in Fastify guard

```ts
import Fastify from "fastify";
import { fastifyEILPlugin } from "@eil/sdk";

const app = Fastify();
await app.register(fastifyEILPlugin, {
  verifierUrl: "http://eil-verifier:4002",
});

app.post("/crm/contacts", async (req) => {
  // req.eilGrant is populated and fully verified before this handler runs.
  // If verification fails the request is rejected with a structured 401.
  return createContact(req.body);
});
```

### One-shot helper

```ts
const result = await eil.invoke({
  /* same fields as issueGrant */
});
// invoke() = issue → execute → return upstream response, all verified end-to-end.
```

---

## API reference

### Issuer service (`:4001`)

| Method | Path | Auth | Purpose |
|---|---|---|---|
| `POST` | `/v1/grants/issue` | none | Issue a signed execution grant. Returns `201` for signed, `202` for `pending_approval`. |
| `POST` | `/v1/grants/from-approval/:id` | none | Mint a grant from an approved request. |
| `GET` | `/v1/policies/:tenantId/:agentId` | admin key | Read an agent policy. |
| `PUT` | `/v1/policies/:tenantId/:agentId` | admin key | Upsert an agent policy. |
| `POST` | `/v1/keys` | admin key | Create a new signing key. |
| `POST` | `/v1/keys/revoke` | admin key | Revoke a signing key. |
| `GET` | `/v1/approvals?status=pending` | admin key | List approval requests. |
| `POST` | `/v1/approvals/:id/approve` | admin key | Approve a pending request. |
| `POST` | `/v1/approvals/:id/deny` | admin key | Deny a pending request. |
| `GET` | `/health`, `/health/ready` | none | Liveness / readiness. |

### Verifier service (`:4002`)

| Method | Path | Auth | Purpose |
|---|---|---|---|
| `POST` | `/v1/grants/verify` | none | Verify a signed grant. |
| `GET` | `/v1/audit/events` | admin key | Search audit log (tenant-scoped). |
| `GET` | `/v1/audit/chain/verify` | admin key | Verify the per-tenant hash chain. |
| `POST` | `/v1/audit/evidence` | admin key | Build a Merkle-rooted evidence package over a window, optionally Ed25519-signed. |
| `GET` | `/v1/audit/evidence/:id/verify` | admin key | Verify a previously-built evidence package. |
| `GET` | `/health`, `/health/ready` | none | Liveness / readiness. |

### Tool proxy (`:4003`)

| Method | Path | Auth | Purpose |
|---|---|---|---|
| `POST` | `/v1/execute` | signed grant | Verify grant, then forward to the upstream tool. |
| `GET` | `/health`, `/health/ready` | none | Liveness / readiness. |

---

## Failure reasons (machine-readable)

Every denial returns a stable error code so callers can route programmatically without parsing strings.

```
policy_denied              invalid_signature        expired_or_not_yet_valid
replay_detected            body_hash_mismatch       scope_mismatch
revoked_key                unknown_key              tenant_mismatch
agent_mismatch             invalid_path             invalid_method
invalid_grant_shape        require_approval         approval_expired
internal_error
```

---

## Policy engine v2

A policy is a document of **rules**, each producing one of four effects:

| Effect | Meaning |
|---|---|
| `allow` | Issue a signed grant immediately. |
| `allow_with_constraints` | Issue a grant, but stamp it with extra constraints (rate limits, payload caps, fields to redact). |
| `require_approval` | Hold issuance; create an `ApprovalRequest`; admin decisions unblock the grant. |
| `deny` | Refuse with a stable reason code. |

Rules can be conditioned on:

- environments (prod / staging / dev)
- HTTP methods
- risk levels (low / medium / high / critical)
- data classifications (public / internal / confidential / pii / phi / pci)
- arbitrary resource attributes (ABAC predicates)

Decision precedence is `deny > require_approval > allow_with_constraints > allow`. Constraints from multiple matched rules are **merged** — rate limits take the minimum, redact-field lists union, etc.

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the full decision pipeline and [`docs/sample-policies.json`](docs/sample-policies.json) for examples.

---

## Audit + evidence

Every `grant.issued`, `grant.verified`, `tool.executed`, `approval.*`, and `evidence.*` event is:

1. Appended to `execution_audit_events` with a monotonically-increasing per-tenant `sequence`.
2. Linked to the previous event via `prev_hash` (SHA-256 over the canonical event payload).
3. Hashed itself into `event_hash`, which becomes the next row's `prev_hash`.

This produces a **per-tenant hash chain** that can be verified by walking forward and recomputing every hash. A single mutated event breaks the chain at its row and at every subsequent row.

For external attestation:

- `POST /v1/audit/evidence` builds a **Merkle tree** over the `event_hash`es in a time window.
- The Merkle root is optionally **Ed25519-signed** with an evidence-signing key.
- The signed root can be handed to auditors / regulators / downstream verifiers, who can cross-check it against the raw events without trusting the EIL operator.

---

## Threat model (honest)

EIL improves **execution control**, not absolute trust. It addresses:

- ✅ Prompt injection leading to unintended downstream actions
- ✅ Token replay
- ✅ Lateral movement across tools sharing a session token
- ✅ Tampered request bodies in flight
- ✅ Cross-tenant misuse in a shared agent runtime
- ✅ Stale grants
- ✅ Forged requests from compromised intermediate services
- ✅ "Who approved what, with which policy version" — provable per call

It does **not** solve:

- ❌ A malicious orchestrator with legitimate, currently-valid access (use four-eyes / approval flow for high-risk actions)
- ❌ A stolen KMS master key (rotate immediately; in production use AWS KMS / GCP KMS / Vault Transit instead of an env-resident key)
- ❌ Compromised upstream endpoints that execute valid grants
- ❌ Data exfiltration via *allowed* scopes (this is a policy-design problem, not an enforcement problem)
- ❌ Human misconfiguration of policies (lint your policies; the engine ships with a deny-by-default posture)

The signing secret is never persisted in plaintext. The `encryptSecret` / `decryptSecret` interface in `@eil/crypto` is the single seam — swap the implementation for your KMS of choice in production.

---

## Testing

```bash
bun run test:unit             # no infra needed
bun run test:integration      # needs Postgres + Redis
bun run test:adversarial      # needs Postgres + Redis
bun run test:all              # the lot
```

**93 tests passing**, covering:

- Canonical JSON byte-for-byte determinism
- HMAC determinism + constant-time compare
- AES-256-GCM encrypt/decrypt round-trip + tamper detection
- Scope matching, policy v1 + v2 evaluation, constraint merging
- Merkle tree construction and verification
- Full issue → verify → execute pipeline
- Replay rejection (nonce already burnt)
- Body / path / method / nonce / timestamp tampering
- Hard-cap TTL enforcement
- Cross-tenant isolation
- Key revocation
- Approval flow happy path and timeout
- Audit chain tampering detection
- Evidence package round-trip with Ed25519 signature verification

---

## When NOT to use EIL

- **You only have human users behind a session.** Use OAuth/OIDC; you don't need per-call signing.
- **Your agent calls one tool, once, ever, in a CLI script.** A static API key is fine.
- **Your tool already enforces per-call permissions via a richer mechanism (e.g., signed JWT-OPA on every call).** EIL would be redundant.

EIL pays off when you have **autonomous agents** making **many tool calls** on behalf of **multiple tenants** against **multiple tools**, and you need per-call evidence that any one of those calls was authorized.

---

## Production hardening checklist

| Item | Default | Production |
|---|---|---|
| KMS master key | `env: KMS_MASTER_KEY` | AWS KMS / GCP KMS / Vault Transit |
| Postgres | local docker | Managed Postgres 17 with PITR |
| Redis | local docker | Managed Redis with persistence + replication |
| Issuer ↔ Verifier auth | none | mTLS via service mesh |
| Admin key | env var | rotate via Vault dynamic secrets |
| Audit retention | unbounded | tier into cold storage after N days; Merkle-anchor monthly |
| Grant TTL | 30 s | tune per-policy down to seconds for the riskiest actions |

---

## Architecture diagram

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for end-to-end sequence diagrams, component contracts, and the data model.

---

## License

Apache-2.0. See [`LICENSE`](LICENSE).

---

## Who is this for?

- **Platform teams** at fintechs, insurers, healthcare, and government building agent platforms that need *evidence per call*.
- **Compliance / Risk** teams who need "show me every action your AI did last quarter, with the exact payload and the policy version that approved it" to be a single query, not a six-week investigation.
- **AI engineers** who've felt the cold dread of giving an LLM a token that can do *anything* to a production system.

If that's you, EIL is the layer you were going to end up building anyway. We already built it.
