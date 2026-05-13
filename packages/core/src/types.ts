export interface ExecutionGrant {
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
}

export interface SignedGrant {
  grant: ExecutionGrant;
  signature: string;
}

export interface IssueGrantInput {
  tenantId: string;
  agentId: string;
  workflowId?: string;
  tool: string;
  action: string;
  resource?: string;
  method: string;
  path: string;
  requestBody?: unknown;
  ttlSeconds?: number;
  environment?: string;
}

export interface VerifyGrantInput {
  grant: ExecutionGrant;
  signature: string;
  requestBody?: unknown;
  /** Optional. If the verifier is fronted by a proxy that already knows
   *  the executed tenant/agent, pass it in to enforce a hard match. */
  expectedTenantId?: string;
  expectedAgentId?: string;
  /** Optional override for clock skew tolerance (seconds). */
  clockSkewSeconds?: number;
}

export interface VerifyResult {
  valid: boolean;
  /** Stable machine-readable reason. "ok" on success. */
  reason: string;
  grantId?: string;
}

/**
 * Per-scope constraint block. A policy rule can attach constraints to a
 * scope that the *issuer* binds into the grant and the *verifier* /
 * tool-proxy enforces at execution time.
 */
export interface ScopeConstraints {
  /** Hard cap on requests/min for this (agent, scope). Enforced in
   *  Redis at the proxy. Absent ⇒ unlimited. */
  rateLimitPerMinute?: number;
  /** Reject the request if the canonical body exceeds this many bytes. */
  maxPayloadBytes?: number;
  /** JSON pointer-style paths to redact from upstream responses before
   *  returning to the agent. Honoured by the tool-proxy. */
  redactFields?: string[];
  /** ABAC: resource attribute keys -> allowed values list. Evaluated
   *  against `PolicyDecisionInput.resourceAttributes`. */
  resourceFilters?: Record<string, string[]>;
  /** Free-form metadata propagated into the grant + audit log. */
  metadata?: Record<string, unknown>;
}

/**
 * A single policy rule. When `scope` matches the requested scope and all
 * predicates evaluate true, the rule produces a decision and (optional)
 * constraints. Stronger decisions win (DENY > REQUIRE_APPROVAL >
 * ALLOW_WITH_CONSTRAINTS > ALLOW).
 */
export interface PolicyRule {
  id?: string;
  scope: string;
  effect: "allow" | "allow_with_constraints" | "require_approval" | "deny";
  when?: {
    environments?: string[];
    methods?: string[];
    minRiskLevel?: "low" | "medium" | "high" | "critical";
    maxRiskLevel?: "low" | "medium" | "high" | "critical";
    /** ABAC predicates over `PolicyDecisionInput.resourceAttributes`.
     *  Keys are attribute names; values are the allow-list. */
    resourceAttributes?: Record<string, string[]>;
    dataClassificationIn?: Array<"public" | "internal" | "confidential" | "restricted" | "regulated">;
  };
  constraints?: ScopeConstraints;
  /** Severity tag for matched_rules in the decision; default depends on
   *  effect (deny=high, require_approval=medium, allow*=low). */
  severity?: "low" | "medium" | "high" | "critical";
  /** Approval requirements when effect=require_approval. */
  approval?: {
    approverRoles?: string[];
    timeoutMinutes?: number;
  };
}

export interface AgentPolicyDocument {
  tenantId: string;
  agentId: string;
  /**
   * Legacy v1 fields — still honoured. New policies should use `rules`.
   * When both are present, legacy fields are evaluated first as a
   * coarse allow-list / deny-list, then `rules` refine the decision.
   */
  allowedScopes: string[];
  deniedScopes?: string[];
  conditions?: {
    environments?: string[];
    maxTtlSeconds?: number;
    allowedTools?: string[];
    allowedMethods?: string[];
  };
  /** v2: ordered rule list (first-match per effect class). */
  rules?: PolicyRule[];
  metadata?: Record<string, unknown>;
}

export interface PolicyDecisionInput {
  tenantId: string;
  agentId: string;
  tool: string;
  action: string;
  resource?: string;
  environment?: string;
  method?: string;
  requestedTtlSeconds?: number;
  /** Optional ABAC inputs. */
  resourceAttributes?: Record<string, string | number | boolean>;
  riskLevel?: "low" | "medium" | "high" | "critical";
  dataClassification?: "public" | "internal" | "confidential" | "restricted" | "regulated";
  /** Size of the canonical request body in bytes — used by maxPayloadBytes. */
  payloadBytes?: number;
}

export interface MatchedRuleRef {
  ruleId?: string;
  scope: string;
  effect: PolicyRule["effect"];
  severity: "low" | "medium" | "high" | "critical";
}

export type PolicyDecisionOutcome = "allow" | "allow_with_constraints" | "require_approval" | "deny";

export interface PolicyDecision {
  /** True iff outcome === "allow" or "allow_with_constraints" — kept for
   *  backwards compatibility with the v1 issuer code path. */
  allow: boolean;
  outcome: PolicyDecisionOutcome;
  reason: string;
  reasonCodes: string[];
  effectiveTtlSeconds: number;
  matchedScope?: string;
  constraints: ScopeConstraints;
  severity: "low" | "medium" | "high" | "critical";
  matchedRules: MatchedRuleRef[];
  approval?: {
    approverRoles: string[];
    timeoutMinutes: number;
  };
}

export type AuditEventType =
  | "grant.issued"
  | "grant.denied"
  | "grant.verified"
  | "grant.rejected"
  | "request.executed"
  | "request.failed"
  | "key.revoked"
  | "key.rotated"
  | "policy.updated"
  | "approval.requested"
  | "approval.granted"
  | "approval.denied"
  | "approval.expired"
  | "grant.from_approval"
  | "evidence.built"
  | "evidence.verified";

export interface AuditEvent {
  eventType: AuditEventType;
  tenantId: string;
  agentId: string;
  grantId: string;
  workflowId?: string;
  tool: string;
  action: string;
  resource?: string;
  scope?: string;
  keyId?: string;
  requestHash: string;
  verificationStatus: "SUCCESS" | "DENIED" | "REJECTED" | "ERROR";
  verificationReason?: string;
  severity?: "low" | "medium" | "high" | "critical";
  executed?: boolean;
  upstreamStatusCode?: number;
  metadata?: Record<string, unknown>;
}

/**
 * A row from the audit chain — sequence number, prev hash and event
 * hash are computed by the audit logger and exposed to verifiers.
 */
export interface PersistedAuditEvent extends AuditEvent {
  id: string;
  sequence: bigint;
  prevHash: string | null;
  eventHash: string;
  createdAt: Date;
}

export interface AuditChainVerifyResult {
  ok: boolean;
  /** Total events scanned. */
  count: number;
  /** First sequence at which the chain broke, if any. */
  brokenAt?: bigint;
  reason?: string;
  /** First and last event hashes in the scanned window, for external
   *  cross-checks (e.g. against a previously emitted evidence package). */
  firstSequence?: bigint;
  lastSequence?: bigint;
  firstEventHash?: string;
  lastEventHash?: string;
}

export interface ApprovalRequestRow {
  id: string;
  tenantId: string;
  agentId: string;
  workflowId?: string;
  tool: string;
  action: string;
  resource?: string;
  method: string;
  path: string;
  bodyHash: string;
  requestBody?: unknown;
  scope: string;
  status: "pending" | "approved" | "denied" | "expired" | "consumed";
  reasonCodes: string[];
  constraints?: ScopeConstraints;
  rationale?: string;
  requestedBy?: string;
  decidedBy?: string;
  decidedAt?: Date;
  expiresAt: Date;
  consumedGrantId?: string;
  consumedAt?: Date;
  createdAt: Date;
  updatedAt: Date;
}

export interface AuditEvidencePackageRow {
  id: string;
  tenantId: string;
  periodStart: Date;
  periodEnd: Date;
  eventTypeFilter?: string;
  leafCount: number;
  firstSequence: bigint;
  lastSequence: bigint;
  merkleRoot: string;
  signingPublicKey?: string;
  signature?: string;
  status: "active" | "revoked";
  metadata?: Record<string, unknown>;
  createdAt: Date;
}
