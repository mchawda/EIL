import type {
  AgentPolicyDocument,
  ApprovalRequestRow,
  ExecutionGrant,
  IssueGrantInput,
  ScopeConstraints,
  SignedGrant,
} from "@eil/core";
import { DEFAULTS, EILError, FailureReason } from "@eil/core";
import { canonicalRequest, canonicalizeGrant } from "@eil/canonicalizer";
import { generateGrantId, generateNonce, signHmac, sha256Prefixed } from "@eil/crypto";
import { evaluatePolicy, scopeFor } from "@eil/policy-engine";
import type { AuditLogger } from "./audit.js";
import type { ApprovalStore } from "./approval-store.js";
import type { KeyManager } from "./key-manager.js";
import type { PolicyStore } from "./policy-store.js";

export interface GrantIssuerDeps {
  keyManager: KeyManager;
  policyStore: PolicyStore;
  approvalStore: ApprovalStore;
  audit: AuditLogger;
  defaultTtlSeconds: number;
  maxTtlSeconds: number;
}

/**
 * Result of `issue()`. The issuer either returns a signed grant
 * immediately or, when the policy returned `require_approval`, returns
 * a pending approval reference. Callers MUST switch on `status`.
 */
export type IssueGrantResult =
  | { status: "signed"; signed: SignedGrant; constraints: ScopeConstraints; matchedScope?: string; severity: string }
  | {
      status: "pending_approval";
      approval: ApprovalRequestRow;
      reasonCodes: string[];
      constraints: ScopeConstraints;
      matchedScope?: string;
    };

export class GrantIssuer {
  constructor(private readonly deps: GrantIssuerDeps) {}

  async issue(input: IssueGrantInput & { requestedBy?: string }): Promise<IssueGrantResult> {
    const policy: AgentPolicyDocument | null = await this.deps.policyStore.get(
      input.tenantId,
      input.agentId,
    );

    const requestedTtl = clamp(
      input.ttlSeconds ?? this.deps.defaultTtlSeconds,
      1,
      this.deps.maxTtlSeconds,
    );

    const canonicalBody = canonicalRequest(input.method, input.path, input.requestBody);
    const bodyHash = sha256Prefixed(canonicalBody);
    const payloadBytes = Buffer.byteLength(canonicalBody, "utf8");

    const decision = evaluatePolicy(policy, {
      tenantId: input.tenantId,
      agentId: input.agentId,
      tool: input.tool,
      action: input.action,
      resource: input.resource,
      environment: input.environment,
      method: input.method,
      requestedTtlSeconds: requestedTtl,
      payloadBytes,
    });

    const scope = scopeFor(input.tool, input.action);

    if (decision.outcome === "deny" || !decision.allow) {
      if (decision.outcome !== "require_approval") {
        const grantId = generateGrantId();
        await this.deps.audit.record({
          eventType: "grant.denied",
          tenantId: input.tenantId,
          agentId: input.agentId,
          grantId,
          workflowId: input.workflowId,
          tool: input.tool,
          action: input.action,
          resource: input.resource,
          scope,
          requestHash: bodyHash,
          verificationStatus: "DENIED",
          verificationReason: decision.reason,
          severity: decision.severity,
          metadata: {
            reasonCodes: decision.reasonCodes,
            matchedRules: decision.matchedRules,
          },
        });
        const reason =
          decision.reason === "payload_too_large"
            ? FailureReason.PAYLOAD_TOO_LARGE
            : decision.reason === FailureReason.SCOPE_MISMATCH
              ? FailureReason.SCOPE_MISMATCH
              : FailureReason.POLICY_DENIED;
        throw new EILError(reason, `grant denied: ${decision.reason}`, {
          details: {
            reason: decision.reason,
            reasonCodes: decision.reasonCodes,
            matchedScope: decision.matchedScope,
            severity: decision.severity,
          },
        });
      }
    }

    if (decision.outcome === "require_approval") {
      const approval = await this.deps.approvalStore.create({
        tenantId: input.tenantId,
        agentId: input.agentId,
        workflowId: input.workflowId,
        tool: input.tool,
        action: input.action,
        resource: input.resource,
        method: input.method,
        path: input.path,
        bodyHash,
        requestBody: input.requestBody,
        scope,
        reasonCodes: decision.reasonCodes,
        constraints: decision.constraints,
        requestedBy: input.requestedBy,
        approverRoles: decision.approval?.approverRoles ?? ["operator"],
        timeoutMinutes: decision.approval?.timeoutMinutes ?? 60,
      });
      await this.deps.audit.record({
        eventType: "approval.requested",
        tenantId: input.tenantId,
        agentId: input.agentId,
        grantId: approval.id,
        workflowId: input.workflowId,
        tool: input.tool,
        action: input.action,
        resource: input.resource,
        scope,
        requestHash: bodyHash,
        verificationStatus: "DENIED",
        verificationReason: FailureReason.REQUIRE_APPROVAL,
        severity: decision.severity,
        metadata: {
          approvalRequestId: approval.id,
          reasonCodes: decision.reasonCodes,
          matchedRules: decision.matchedRules,
          expiresAt: approval.expiresAt.toISOString(),
        },
      });
      return {
        status: "pending_approval",
        approval,
        reasonCodes: decision.reasonCodes,
        constraints: decision.constraints,
        matchedScope: decision.matchedScope,
      };
    }

    const signed = await this.signGrant({
      ...input,
      ttl: decision.effectiveTtlSeconds,
      bodyHash,
      scope,
      constraints: decision.constraints,
      severity: decision.severity,
      reasonCodes: decision.reasonCodes,
      auditEventType: "grant.issued",
    });
    return {
      status: "signed",
      signed,
      constraints: decision.constraints,
      matchedScope: decision.matchedScope,
      severity: decision.severity,
    };
  }

  /**
   * Materialise a signed grant from an already-approved approval
   * request. The body hash bound into the approval is re-checked so an
   * agent can't substitute a different payload at consume time.
   */
  async issueFromApproval(input: {
    tenantId: string;
    approvalId: string;
    requestBody?: unknown;
    actor?: string;
  }): Promise<SignedGrant> {
    const approval = await this.deps.approvalStore.get(input.tenantId, input.approvalId);
    if (!approval) {
      throw new EILError(FailureReason.APPROVAL_DENIED, "approval not found", { statusCode: 404 });
    }
    if (approval.status === "denied") {
      throw new EILError(FailureReason.APPROVAL_DENIED, "approval denied");
    }
    if (approval.status === "pending") {
      throw new EILError(FailureReason.APPROVAL_PENDING, "approval still pending");
    }
    if (approval.status === "expired" || approval.expiresAt.getTime() < Date.now()) {
      throw new EILError(FailureReason.APPROVAL_EXPIRED, "approval expired");
    }
    if (approval.status === "consumed") {
      throw new EILError(FailureReason.APPROVAL_ALREADY_CONSUMED, "approval already consumed");
    }
    if (approval.status !== "approved") {
      throw new EILError(FailureReason.APPROVAL_DENIED, `approval status=${approval.status}`);
    }

    if (input.requestBody !== undefined) {
      const reconstructed = sha256Prefixed(
        canonicalRequest(approval.method, approval.path, input.requestBody),
      );
      if (reconstructed !== approval.bodyHash) {
        throw new EILError(FailureReason.APPROVAL_BODY_MISMATCH, "body hash does not match approval");
      }
    }

    const signed = await this.signGrant({
      tenantId: approval.tenantId,
      agentId: approval.agentId,
      workflowId: approval.workflowId,
      tool: approval.tool,
      action: approval.action,
      resource: approval.resource,
      method: approval.method,
      path: approval.path,
      bodyHash: approval.bodyHash,
      scope: approval.scope,
      ttl: this.deps.defaultTtlSeconds,
      constraints: approval.constraints ?? {},
      severity: "low",
      reasonCodes: ["approved", ...approval.reasonCodes],
      auditEventType: "grant.from_approval",
      metadata: {
        approvalRequestId: approval.id,
        decidedBy: approval.decidedBy,
        rationale: approval.rationale,
      },
    });
    await this.deps.approvalStore.markConsumed(input.tenantId, approval.id, signed.grant.grantId);
    return signed;
  }

  // ── internal helpers ──

  private async signGrant(input: {
    tenantId: string;
    agentId: string;
    workflowId?: string;
    tool: string;
    action: string;
    resource?: string;
    method: string;
    path: string;
    bodyHash: string;
    scope: string;
    ttl: number;
    constraints: ScopeConstraints;
    severity: string;
    reasonCodes: string[];
    auditEventType: "grant.issued" | "grant.from_approval";
    metadata?: Record<string, unknown>;
  }): Promise<SignedGrant> {
    const { keyId, secret } = await this.deps.keyManager.getActiveKey(input.tenantId);
    const now = Math.floor(Date.now() / 1000);
    const ttl = Math.min(input.ttl || DEFAULTS.GRANT_TTL_SECONDS, this.deps.maxTtlSeconds);
    const grant: ExecutionGrant = {
      grantId: generateGrantId(),
      tenantId: input.tenantId,
      agentId: input.agentId,
      ...(input.workflowId ? { workflowId: input.workflowId } : {}),
      tool: input.tool,
      action: input.action,
      ...(input.resource ? { resource: input.resource } : {}),
      method: input.method.toUpperCase(),
      path: input.path,
      bodyHash: input.bodyHash,
      issuedAt: now,
      expiresAt: now + ttl,
      nonce: generateNonce(),
      scope: input.scope,
      keyId,
    };
    const signature = signHmac(secret, canonicalizeGrant(grant));

    await this.deps.audit.record({
      eventType: input.auditEventType,
      tenantId: grant.tenantId,
      agentId: grant.agentId,
      grantId: grant.grantId,
      workflowId: grant.workflowId,
      tool: grant.tool,
      action: grant.action,
      resource: grant.resource,
      scope: grant.scope,
      keyId: grant.keyId,
      requestHash: grant.bodyHash,
      verificationStatus: "SUCCESS",
      verificationReason: "ok",
      severity: input.severity as never,
      metadata: {
        reasonCodes: input.reasonCodes,
        constraints: input.constraints,
        ttlSeconds: ttl,
        ...input.metadata,
      },
    });

    return { grant, signature };
  }
}

function clamp(n: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, n));
}
