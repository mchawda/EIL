# EIL Architecture

## High-level flow

```
┌──────────────┐   1. issue grant request    ┌──────────────────┐
│ Orchestrator │ ─────────────────────────▶ │  issuer-service  │
│  / Agent     │                            │ ───────────────  │
└──────┬───────┘   2. signed grant returned │ • policy eval    │
       │           ◀───────────────────────  │ • body hash      │
       │                                    │ • HMAC-SHA256    │
       │                                    │ • audit          │
       │                                    └────────┬─────────┘
       │                                             │
       │ 3. invoke tool with                          │ uses signing key
       │    X-EIL-Grant + X-EIL-Signature             │ (encrypted at rest)
       ▼                                             ▼
┌──────────────┐   4. verify(grant, body)   ┌──────────────────┐
│  tool-proxy  │ ─────────────────────────▶ │ verifier-service │
│              │                            │ ───────────────  │
│ • parse hdrs │   5. valid/invalid + audit │ • signature      │
│ • call up-   │   ◀───────────────────────  │ • TTL + skew     │
│   stream API │                            │ • nonce (Redis)  │
│ • audit      │                            │ • body hash      │
│              │                            │ • revocation     │
└──────┬───────┘                            │ • audit          │
       │                                    └──────────────────┘
       │  6. forward to mock-crm / real upstream
       ▼
┌──────────────┐
│  Tool / API  │
│  (mock CRM)  │
└──────────────┘
```

## Verification rules (in order)

1. Optional `expectedTenantId` / `expectedAgentId` match.
2. Key not in revocation cache (`revoked_key:<tenant>:<keyId>` in Redis).
3. Key exists in DB and is `ACTIVE`.
4. `now ± skew` within `[issuedAt, expiresAt]`.
5. `expiresAt - issuedAt ≤ MAX_GRANT_TTL_SECONDS` (defence in depth).
6. Recomputed `sha256(METHOD\nPATH\ncanonicalJson(body))` equals `grant.bodyHash`.
7. `verifyHmac(secret, canonicalizeGrant(grant), signature)` (constant time).
8. **Atomic** Redis `SET NX EX` of `nonce:<tenant>:<nonce>` succeeds.
9. Emit `grant.verified` audit event.

Each step that fails emits a `grant.rejected` audit event with a stable
machine-readable reason and short-circuits the rest.

## Canonical signing string

```
grant_id=<id>
tenant_id=<id>
agent_id=<id>
workflow_id=<id-or-empty>
tool=<tool>
action=<action>
resource=<resource-or-empty>
method=<UPPERCASE>
path=</path>
body_hash=sha256:<hex>
issued_at=<unix-seconds>
expires_at=<unix-seconds>
nonce=<32-byte-hex>
scope=<tool.action>
key_id=<id>
```

Field order is part of the protocol — bumping it requires a version bump
of `EIL_VERSION` in `@eil/core/constants.ts`.

## Canonical request body hash

```
sha256( "<METHOD>\n<PATH>\n<canonical_json(body)>" )
```

`canonical_json` rules:

- Object keys lexicographically sorted (UTF-16 code unit order).
- No insignificant whitespace.
- `undefined` object props are dropped; `undefined` array items become
  `null`.
- Non-finite numbers and bigints are rejected.
- `null`/`undefined` top-level input produces `{}` so "no body" has a
  stable, well-defined hash.

## Storage

### `signing_keys`
Per-tenant HMAC secret material. The plaintext secret is never written —
only the AES-256-GCM ciphertext is stored (`iv || ct || authTag`,
base64-encoded). Status is one of `ACTIVE | REVOKED | EXPIRED`.

### `agent_policies`
JSON policy documents keyed by `(tenant_id, agent_id)`. Each upsert
increments a `version` counter. Documents are validated against
`AgentPolicyDocumentSchema` (zod) on every read — corrupt documents are
treated as no-policy (fail-closed).

### `execution_audit_events`
Append-only ledger. Indexed by `(tenant_id, created_at)`,
`(tenant_id, agent_id, created_at)`, `(tenant_id, grant_id)`, and
`(tenant_id, event_type, created_at)` for the common audit query
patterns. The application code never exposes update/delete endpoints
for this table.

### Redis keys

- `nonce:<tenant_id>:<nonce>` — TTL = `expiresAt - now + skew + 10s`.
- `revoked_key:<tenant_id>:<key_id>` — set by `POST /v1/keys/revoke`,
  60s TTL (just long enough to cover any in-flight grant). The
  authoritative source is the DB row's `status = REVOKED`.

## Multi-tenant isolation

- Every API request carries explicit `tenant_id`. Policies, signing
  keys, and audit queries are scoped on it server-side.
- Nonce namespace is keyed by tenant (`nonce:<tenant>:...`), so the same
  nonce value across tenants is benign.
- The issuer fails closed on tenant/agent mismatch in the loaded policy
  (`reason: tenant_mismatch`).
- The verifier supports optional `expectedTenantId` / `expectedAgentId`
  pinning — useful when the proxy already knows who is calling and
  wants to ensure the grant matches.
- The KMS master key is shared across tenants but the encrypted
  secret per tenant is independent.

## Key rotation

`POST /v1/keys` creates a fresh `ACTIVE` key for a tenant. Existing
grants remain verifiable because verification looks up the specific
`keyId` claimed by the grant. New issuance picks the most-recent
`ACTIVE` key. `POST /v1/keys/revoke` marks a key `REVOKED`, primes the
revocation cache in Redis, and emits `key.revoked` audit.

## Future work

- Ed25519 signatures (asymmetric verification across services).
- Vault Transit / KMS providers behind the existing `encryptSecret`
  interface.
- Risk-scored actions and approval gates.
- Hash-chained audit log for tamper-evident audit trails.
- Cross-environment policy graph.
