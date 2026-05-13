Execution Integrity Layer (EIL)

Per-request authorization and signed tool execution for platforms

Build a production-grade TypeScript service called "Execution Integrity Layer" (EIL) 

Goal:
Implement per-request authorisation for AI agents and tools. Every action must be individually signed, scoped, short-lived, replay-resistant, and auditable.

Tech stack:
- Node.js + TypeScript
- Fastify or NestJS
- Redis for nonce storage
- PostgreSQL for policies and audit logs
- Prisma ORM
- Docker support
- pnpm workspace monorepo

Core services:
1. issuer-service
   - POST /v1/grants/issue
   - evaluates agent policy
   - canonicalizes request body
   - computes request/body hash
   - builds execution grant
   - signs using HMAC-SHA256
   - returns grant + signature

2. verifier-service
   - POST /v1/grants/verify
   - validates signature
   - validates TTL with clock skew
   - checks nonce in Redis
   - recomputes body hash
   - rejects replay or tampering
   - returns structured verification result

3. tool-proxy
   - accepts signed tool execution requests
   - verifies grant before forwarding
   - emits audit events
   - demonstrates one mock external API integration

Shared packages:
- core types
- canonicalizer
- crypto helpers
- policy engine
- TypeScript SDK

Requirements:
- strict typing
- modular architecture
- comprehensive tests
- structured error codes
- audit logging for all grant issue/verify/execute events
- clear README and environment config
- no placeholder security logic
- no fake cryptography
- use constant-time comparison where relevant

Data model:
- signing_keys
- agent_policies
- execution_audit_events

Grant fields:
- grantId
- tenantId
- agentId
- workflowId optional
- tool
- action
- resource optional
- method
- path
- bodyHash
- issuedAt
- expiresAt
- nonce
- scope
- keyId

Verification rules:
- deny revoked or unknown keys
- deny expired or not-yet-valid grants
- deny nonce replay
- deny body hash mismatch
- deny invalid signature
- store nonce after successful verification

Policies:
- allow agent-specific scope allowlists and deny lists
- max TTL 30 seconds for v1

Deliverables:
- working monorepo
- Docker Compose for postgres + redis
- sample policies
- mock demo flow
- test suite including replay and tamper cases
- markdown architecture docs

Focus on correctness and security over UI polish.


⸻

1. Purpose

Build a lightweight Execution Integrity Layer (EIL) that ensures every agent/tool/API action is:
	•	explicitly scoped
	•	cryptographically signed
	•	short-lived
	•	replay-resistant
	•	tenant-aware
	•	fully auditable

This is not user login/authentication.
This is machine/action authorization for agent systems.

Core objective

Replace:
	•	session-level blanket permissions
	•	static API keys passed around agents
	•	weak “trust the orchestrator” assumptions

With:
	•	per-request signed execution grants
	•	action-bound authorization
	•	verifiable execution trails

⸻

2. Strategic positioning

Do not position this as “auth protocol”.

Position it as:

Execution Integrity Layer for enterprise AI systems
Every tool call is individually authorised, signed, scoped, logged, and revocable.

Commercial value:
	•	reduces blast radius from prompt injection
	•	provides audit evidence
	•	supports regulated environments
	•	allows safe multi-agent orchestration
	•	creates enterprise-grade control for AI operations

⸻

3. What we are building

v1 scope

A service and SDK that:
	1.	receives an execution request
	2.	creates a short-lived signed grant for one specific action
	3.	binds that grant to:
	•	tenant
	•	agent
	•	tool
	•	action
	•	target resource
	•	timestamp
	•	nonce
	•	request hash
	4.	verifies the grant at execution time
	5.	blocks replay / tampering / scope mismatch
	6.	emits audit events

⸻

4. Target use cases

AAA / Intellistudio examples

	

	•	email.send
	•	[crm.contact](https://crm.contact).create
	•	policy.quote.generate
	•	[claim.triage.run](https://claim.triage.run)
	•	document.extract.entities
	•	whatsapp.message.send
	•	[payment.link](https://payment.link).create
	•	customer.lookup
	
	Example problem solved

Without EIL:
	•	agent gets broad CRM token
	•	prompt injection tricks it into creating records or sending data elsewhere
	•	token remains valid across actions

With EIL:
	•	each request is valid only for:
	•	one action
	•	one scope
	•	one request body hash
	•	one short time window
	•	compromise of one execution does not create a full session compromise

This is the same basic principle the deck pushes with “per-call, per-tool scoped” keys rather than blanket session access.  ￼

⸻

5. Architecture

flowchart LR
    U[User / Trigger / Workflow] --> O[Orchestrator / AAA]
    O --> P[Policy Engine]
    P --> G[Grant Issuer]
    G --> S[Signed Execution Grant]
    S --> X[Tool Proxy / API Gateway]
    X --> T[Tool / External API / Internal Service]
    X --> V[Verifier]
    V --> N[Nonce Store]
    V --> A[Audit Log]
    P --> K[Key Manager]
    
 Components

1. Orchestrator
The caller that decides an action needs to occur.

2. Policy Engine
Determines whether a given agent may perform an action in tenant context.

3. Grant Issuer
Creates a signed short-lived execution grant.

4. Verifier
Checks:
	•	signature
	•	expiry
	•	nonce
	•	request hash
	•	scope match
	•	tenant/agent validity

5. Nonce Store
Prevents replay. Use Redis first.

6. Audit Log
Stores signed execution decision records.

7. Tool Proxy / Gateway
Optional but recommended. Central place where external tool/API calls are verified.

⸻

6. Design principles

Required
	•	per-request signing
	•	short TTL
	•	scope-bound authorisation
	•	replay resistance
	•	canonical request hashing
	•	tenant isolation
	•	audit first

Avoid
	•	long-lived static agent tokens
	•	agent-to-agent blanket trust
	•	using LLM output as authorisation
	•	“policy in prompt” nonsense
	•	complex PKI in v1 unless required

⸻

7. Security model

Threats addressed
	•	prompt injection leading to unintended action
	•	token replay
	•	lateral movement across tools
	•	tampered request body
	•	cross-tenant misuse
	•	stale execution grants
	•	forged requests from compromised intermediate service

Threats not fully solved
	•	malicious orchestrator with legitimate access
	•	stolen root signing key
	•	compromised endpoint that executes valid grants
	•	data exfiltration via allowed scopes
	•	human misconfiguration of policies

So be honest:
This improves execution control, not absolute trust.

⸻

8. Authorisation model

Each request needs explicit fields:
	•	tenant_id
	•	agent_id
	•	workflow_id
	•	tool_name
	•	action
	•	resource
	•	method
	•	path
	•	body_hash
	•	issued_at
	•	expires_at
	•	nonce
	•	key_id
	•	signature

Scope model

Use structured scopes:

tool:calendar action:read
tool:email action:send
tool:crm action:create_contact
tool:claims action:triage
tool:whatsapp action:send_message

Or a compact scope string:



email.send
[crm.contact](https://crm.contact).create
[claims.triage.run](https://claims.triage.run)

Use the compact format externally, structured format internally.

⸻

9. Grant structure

JSON execution grant

{
  "grant_id": "grt_01JX...",
  "tenant_id": "tenant_123",
  "agent_id": "agent_underwriter_01",
  "workflow_id": "wf_456",
  "tool": "crm",
  "action": "contact.create",
  "resource": "customer:prospect",
  "method": "POST",
  "path": "/crm/contacts",
  "body_hash": "sha256:abc123...",
  "issued_at": 1774900000,
  "expires_at": 1774900030,
  "nonce": "2d3f2c9f...",
  "key_id": "kid_2026_01",
  "scope": "[crm.contact](https://crm.contact).create"
}

Signature input

Sign a canonical string, not raw JSON.

Example canonical string:

grant_id=grt_01JX...
tenant_id=tenant_123
agent_id=agent_underwriter_01
workflow_id=wf_456
tool=crm
action=contact.create
resource=customer:prospect
method=POST
path=/crm/contacts
body_hash=sha256:abc123...
issued_at=1774900000
expires_at=1774900030
nonce=2d3f2c9f...
scope=[crm.contact](https://crm.contact).create
key_id=kid_2026_01

Then sign using HMAC-SHA256 for v1.

⸻

10. Cryptographic choice

v1 recommendation

Use:
	•	HMAC-SHA256
	•	shared signing secret per tenant or per environment
	•	key rotation support

Why:
	•	fast
	•	simple
	•	sufficient for v1
	•	easy to deploy

v2 option

Move to:
	•	Ed25519 signatures
	•	verifier uses public key only
	•	better for distributed verification

Decision

Start with HMAC-SHA256, design key abstraction so you can swap to Ed25519 later.

⸻

11. Canonical request hashing

Hash the exact request body and selected request metadata.

Canonical body rules
	•	JSON keys sorted
	•	no whitespace sensitivity
	•	UTF-8 encoding
	•	empty body = SHA256 of empty string

Include in hash
	•	method
	•	path
	•	canonical body
	•	selected headers if needed

Example:

POST
/crm/contacts
{"email":"[x@example.com](mailto:x@example.com)","name":"John Doe"}

Then:

body_hash = sha256(canonical_request_payload)

If request body is changed after grant issuance, verification fails.

⸻

12. Replay protection

Use Redis with TTL.

Nonce key

nonce:{tenant_id}:{nonce}

Verification logic
	•	if nonce exists → reject
	•	if not exists → store with TTL = grant expiry window

TTL

Set nonce TTL = expires_at - now + skew_buffer

⸻

13. Time window

Use very short TTL.

Recommended v1
	•	issue for 30 seconds
	•	allow ±5 seconds clock skew

Rules
	•	if now < issued_at - skew → reject
	•	if now > expires_at + skew → reject

⸻

14. Policy engine

The policy engine decides whether a grant may be issued.

Inputs
	•	tenant
	•	agent
	•	workflow
	•	tool
	•	action
	•	resource
	•	environment
	•	optional risk level

Simple v1 policy format

{
  "tenant_id": "tenant_123",
  "agent_id": "agent_underwriter_01",
  "allowed_scopes": [
    "[crm.contact](https://crm.contact).create",
    "[crm.contact.read](https://crm.contact.read)",
    "policy.quote.generate"
  ],
  "denied_scopes": [
    "payment.refund.issue",
    "admin.user.delete"
  ],
  "conditions": {
    "environments": ["prod"],
    "max_ttl_seconds": 30
  }
}

v2 additions
	•	ABAC rules
	•	row/resource conditions
	•	customer-specific allowlists
	•	risk score thresholds
	•	approval gates for sensitive actions
	

15. Verification flow
sequenceDiagram
    participant O as Orchestrator
    participant G as Grant Issuer
    participant X as Tool Proxy
    participant V as Verifier
    participant R as Redis Nonce Store
    participant T as Tool/API
    participant A as Audit Log

    O->>G: Request execution grant
    G->>G: Evaluate policy
    G->>G: Compute body hash
    G->>G: Sign grant
    G-->>O: Return grant + signature
    O->>X: Execute request with signed grant
    X->>V: Verify grant
    V->>R: Check nonce
    R-->>V: Nonce unused
    V->>V: Verify signature, scope, expiry, body hash
    V->>R: Store nonce with TTL
    V->>A: Emit verification success
    V-->>X: Approved
    X->>T: Forward request
    T-->>X: Response
    X->>A: Emit execution outcome
    X-->>O: Response
    
    16. API design

16.1 Issue execution grant

POST /v1/grants/issue

Request

{
  "tenant_id": "tenant_123",
  "agent_id": "agent_underwriter_01",
  "workflow_id": "wf_456",
  "tool": "crm",
  "action": "contact.create",
  "resource": "customer:prospect",
  "method": "POST",
  "path": "/crm/contacts",
  "request_body": {
    "name": "John Doe",
    "email": "[john@example.com](mailto:john@example.com)"
  }
}

Response
{
  "grant": {
    "grant_id": "grt_01JX...",
    "tenant_id": "tenant_123",
    "agent_id": "agent_underwriter_01",
    "workflow_id": "wf_456",
    "tool": "crm",
    "action": "contact.create",
    "resource": "customer:prospect",
    "method": "POST",
    "path": "/crm/contacts",
    "body_hash": "sha256:....",
    "issued_at": 1774900000,
    "expires_at": 1774900030,
    "nonce": "2d3f2c9f...",
    "scope": "[crm.contact](https://crm.contact).create",
    "key_id": "kid_2026_01"
  },
  "signature": "base64:hmacsig..."
}

16.2 Verify grant

POST /v1/grants/verify

Request

{
  "grant": { "...": "..." },
  "signature": "base64:hmacsig...",
  "request_body": {
    "name": "John Doe",
    "email": "[john@example.com](mailto:john@example.com)"
  }
}

Response

{
  "valid": true,
  "reason": "ok"
}

16.3 Revoke key

POST /v1/keys/revoke

Request

{
  "tenant_id": "tenant_123",
  "key_id": "kid_2026_01"
}

16.4 Policy management
	•	GET /v1/policies/:tenant_id/:agent_id
	•	PUT /v1/policies/:tenant_id/:agent_id

⸻

16.5 Audit search
	•	GET /v1/audit/events?tenant_id=...&agent_id=...&status=...

⸻

17. Headers for tool execution

When forwarding the request to internal tool proxy or external gateway, include:

X-EIL-Grant: <base64 encoded canonical grant json>
X-EIL-Signature: <signature>
X-EIL-Key-Id: <key id>
X-EIL-Tenant: <tenant id>
X-EIL-Agent: <agent id>

18. Database schema

Table: signing_keys
CREATE TABLE signing_keys (
  id UUID PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  key_id TEXT NOT NULL,
  secret_ciphertext TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('active', 'revoked', 'expired')),
  algorithm TEXT NOT NULL DEFAULT 'HMAC-SHA256',
  created_at TIMESTAMP NOT NULL DEFAULT NOW(),
  rotated_at TIMESTAMP NULL,
  expires_at TIMESTAMP NULL
);

Table: agent_policies
CREATE TABLE agent_policies (
  id UUID PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  policy_json JSONB NOT NULL,
  version INT NOT NULL DEFAULT 1,
  created_at TIMESTAMP NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMP NOT NULL DEFAULT NOW(),
  UNIQUE (tenant_id, agent_id)
);

Table: execution_audit_events
CREATE TABLE execution_audit_events (
  id UUID PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  grant_id TEXT NOT NULL,
  agent_id TEXT NOT NULL,
  workflow_id TEXT NULL,
  tool TEXT NOT NULL,
  action TEXT NOT NULL,
  resource TEXT NULL,
  request_hash TEXT NOT NULL,
  verification_status TEXT NOT NULL,
  verification_reason TEXT NULL,
  executed BOOLEAN NOT NULL DEFAULT FALSE,
  upstream_status_code INT NULL,
  created_at TIMESTAMP NOT NULL DEFAULT NOW()
);

Redis keys
nonce:{tenant_id}:{nonce}
revoked_key:{tenant_id}:{key_id}

19. Folder structure

Recommended repo layout

execution-integrity-layer/
  apps/
    issuer-service/
    verifier-service/
    tool-proxy/
  packages/
    sdk-typescript/
    sdk-python/
    core/
    canonicalizer/
    crypto/
    policy-engine/
  infra/
    docker/
    terraform/
  docs/

    
    
    

  tests/
    unit/
    integration/
    adversarial/
    
20. TypeScript interfaces
export type ExecutionGrant = {
  grantId: string;
  tenantId: string;
  agentId: string;
  workflowId?: string;
  tool: string;
  action: string;
  resource?: string;
  method: string;
  path: string;
  bodyHash: string;
  issuedAt: number;
  expiresAt: number;
  nonce: string;
  scope: string;
  keyId: string;
};

export type SignedGrant = {
  grant: ExecutionGrant;
  signature: string;
};

export type PolicyDecisionInput = {
  tenantId: string;
  agentId: string;
  tool: string;
  action: string;
  resource?: string;
  environment?: string;
};

export type VerifyResult = {
  valid: boolean;
  reason: string;
};

21. Pseudocode

21.1 Grant issuance
function issueGrant(input: IssueGrantInput): SignedGrant {
  const policy = loadPolicy(input.tenantId, input.agentId);

  if (!policyAllows(policy, input.tool, input.action, input.resource)) {
    throw new Error("policy_denied");
  }

  const canonicalBody = canonicalizeJson(input.requestBody ?? {});
  const bodyHash = sha256(`${input.method}\n${input.path}\n${canonicalBody}`);

  const now = epochSeconds();
  const grant: ExecutionGrant = {
    grantId: generateId(),
    tenantId: input.tenantId,
    agentId: input.agentId,
    workflowId: input.workflowId,
    tool: input.tool,
    action: input.action,
    resource: input.resource,
    method: input.method,
    path: input.path,
    bodyHash,
    issuedAt: now,
    expiresAt: now + 30,
    nonce: randomNonce(),
    scope: `${input.tool}.${input.action}`,
    keyId: getActiveKeyId(input.tenantId)
  };

  const signingString = canonicalizeGrant(grant);
  const signature = signHmac(signingSecret(grant.keyId), signingString);

  return { grant, signature };
}

21.2 Verification
function verifyGrant(signedGrant: SignedGrant, requestBody: unknown): VerifyResult {
  const { grant, signature } = signedGrant;

  if (isRevokedKey(grant.tenantId, grant.keyId)) {
    return { valid: false, reason: "revoked_key" };
  }

  if (!withinTimeWindow(grant.issuedAt, grant.expiresAt, 5)) {
    return { valid: false, reason: "expired_or_not_yet_valid" };
  }

  if (nonceExists(grant.tenantId, grant.nonce)) {
    return { valid: false, reason: "replay_detected" };
  }

  const computedBodyHash = sha256(
    `${grant.method}\n${grant.path}\n${canonicalizeJson(requestBody ?? {})}`
  );

  if (computedBodyHash !== grant.bodyHash) {
    return { valid: false, reason: "body_hash_mismatch" };
  }

  const signingString = canonicalizeGrant(grant);
  const expectedSig = signHmac(signingSecret(grant.keyId), signingString);

  if (!constantTimeEqual(signature, expectedSig)) {
    return { valid: false, reason: "invalid_signature" };
  }

  storeNonce(grant.tenantId, grant.nonce, grant.expiresAt + 5);

  return { valid: true, reason: "ok" };
}

22. Tool proxy behaviour

The proxy should:
	1.	accept request from orchestrator
	2.	extract EIL headers
	3.	verify signed grant
	4.	optionally map scope to specific upstream credentials
	5.	forward request only if valid
	6.	log outcome

Important

Never let the agent hold raw upstream credentials directly if avoidable.

Instead:
	•	EIL proxy holds upstream secrets
	•	signed grant only authorises the proxy to use them

That is much better architecture.

⸻

23. Multi-tenant model

Minimum isolation rules
	•	each tenant has separate signing key material
	•	each tenant has separate policy store view
	•	nonce namespaces separated by tenant
	•	audit logs queryable per tenant only
	•	no cross-tenant wildcard scopes

Recommended key hierarchy
	•	environment master secret in vault
	•	derive per-tenant signing secret
	•	later optionally derive per-agent secret

⸻

24. Audit model

Every decision should create an event.

Audit event types
	•	grant.issued
	•	grant.denied
	•	grant.verified
	•	grant.rejected
	•	request.executed
	•	request.failed
	•	key.revoked
	•	policy.updated

Audit event payload

{
  "event_type": "grant.verified",
  "tenant_id": "tenant_123",
  "agent_id": "agent_underwriter_01",
  "grant_id": "grt_01JX...",
  "scope": "[crm.contact](https://crm.contact).create",
  "tool": "crm",
  "action": "contact.create",
  "status": "success",
  "reason": "ok",
  "timestamp": "2026-04-01T12:10:00Z"
}

This is where you get enterprise value:
	•	evidence
	•	audit trails
	•	action accountability

⸻

25. Failure reasons

Standardise failure reasons:

policy_denied
invalid_signature
expired_or_not_yet_valid
replay_detected
body_hash_mismatch
scope_mismatch
revoked_key
unknown_key
tenant_mismatch
agent_mismatch
invalid_path
invalid_method
internal_error

These must be machine-readable.

26. Testing plan

The deck makes a big point of adversarial testing and protocol validation. You should do the same properly, but without the theatre.  ￼

26.1 Unit tests
	•	canonical JSON sort order
	•	body hash stability
	•	HMAC signing deterministic
	•	expiry logic
	•	nonce rejection
	•	constant-time compare path

26.2 Integration tests
	•	issue grant then execute
	•	mutate body then verify fail
	•	replay same grant then reject
	•	wrong tenant key then reject
	•	revoked key then reject
	•	policy denied then no grant

26.3 Adversarial tests
	•	tampered method
	•	tampered path
	•	modified nonce
	•	modified timestamps
	•	stale grant replay
	•	swapped body with same path
	•	cross-tenant grant reuse
	•	parallel replay attempts

26.4 Load tests
	•	1k req/s verification
	•	Redis latency impact
	•	grant issue latency under load
	•	proxy throughput

⸻

27. MVP build phases

Phase 1 — 3 to 5 days

Goal: prove mechanism

Build:
	•	grant issuer
	•	verifier
	•	HMAC signing
	•	Redis nonce store
	•	one sample proxy
	•	one sample tool integration
	•	TypeScript SDK
	•	basic tests

Deliverable:
	•	end-to-end demo where one agent executes one allowed tool call successfully and replay/tamper attempts fail

Phase 2 — week 2 to 3

Goal: make usable internally

Add:
	•	policy store
	•	key rotation
	•	audit events
	•	tenant model
	•	dashboard/API visibility
	•	Python SDK
	•	integration tests

Deliverable:
	•	internal execution integrity module for AAA / Intellistudio

Phase 3 — week 4 to 8

Goal: enterprise-ready v1

Add:
	•	vault integration
	•	admin UI
	•	revocation API
	•	SSO admin control if needed
	•	richer audit search
	•	risk-scored actions
	•	external API connector patterns
	•	docs and deployment guides

Deliverable:
	•	client-facing module

								- GTM------------

29. Commercial embedding into Intellistudio

This is where you win.

Do not sell:
	•	“novel auth protocol”

Sell:
	•	safe enterprise agent execution
	•	auditable tool calling
	•	per-action blast radius reduction
	•	regulated workflow control
	•	zero-trust agent operations

Product label inside Intellistudio
	•	Execution Integrity Layer
	•	Secure Action Gateway
	•	Verified Tool Execution
	•	ActionScope Runtime
	•	Agent Trust Boundary

Best option:

Verified Tool Execution (powered by EIL)

Simple. Clear. Commercial.

⸻

30. Integration into AAA / Intellistudio

Suggested deployment
	•	Orchestrator asks EIL for grant before tool call
	•	Tool call goes through Intellistudio proxy
	•	Proxy verifies grant
	•	Proxy uses upstream secret
	•	Response returned to orchestrator
	•	Audit captured centrally

Why this is superior

Because agents should never freely roam with direct keys.
Your architecture should become:
agent intent → policy approval → signed grant → verified execution → audit

Not:
agent thinks → uses key → hope for the best

⸻

31. Example enterprise pitch line

Intellistudio does not allow agents to act on blanket permissions. Every tool invocation is individually authorised, cryptographically verified, replay-resistant, and logged as audit evidence.

That is clean and buyer-relevant.

⸻

32. What not to waste time on

Do not waste weeks on:
	•	patents
	•	RFC fantasies
	•	custom crypto
	•	over-complicated PKI
	•	10 SDKs
	•	academic proofs before shipping
	•	pretending this alone is a business

This is a control layer inside a revenue product. Keep it there.

⸻

33. Brutal prioritisation

Build now
	•	TypeScript implementation
	•	Redis replay protection
	•	HMAC signatures
	•	tool proxy
	•	audit logs
	•	one real integration
	
	
Build later
	•	Ed25519
	•	policy UI
	•	risk-based approvals
	•	cross-environment policy graph
	•	hardware-backed keys
	•	formal verification	