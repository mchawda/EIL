import type { SignedGrant, VerifyResult } from "@eil/core";
import { DEFAULTS, FailureReason } from "@eil/core";
import { canonicalRequest, canonicalizeGrant } from "@eil/canonicalizer";
import { sha256Prefixed, verifyHmac } from "@eil/crypto";
import type { NonceStore } from "./nonce-store.js";
import type { KeyResolver } from "./key-resolver.js";
import type { AuditLogger } from "./audit.js";

export interface GrantVerifierDeps {
  nonceStore: NonceStore;
  keyResolver: KeyResolver;
  audit: AuditLogger;
  clockSkewSeconds: number;
}

export interface VerifyContext {
  expectedTenantId?: string;
  expectedAgentId?: string;
  clockSkewSeconds?: number;
  requestBody?: unknown;
}

export class GrantVerifier {
  constructor(private readonly deps: GrantVerifierDeps) {}

  async verify(signed: SignedGrant, ctx: VerifyContext = {}): Promise<VerifyResult> {
    const { grant, signature } = signed;
    const skew = ctx.clockSkewSeconds ?? this.deps.clockSkewSeconds;

    if (ctx.expectedTenantId && ctx.expectedTenantId !== grant.tenantId) {
      return await this.reject(grant, FailureReason.TENANT_MISMATCH);
    }
    if (ctx.expectedAgentId && ctx.expectedAgentId !== grant.agentId) {
      return await this.reject(grant, FailureReason.AGENT_MISMATCH);
    }

    if (await this.deps.keyResolver.isRevoked(grant.tenantId, grant.keyId)) {
      return await this.reject(grant, FailureReason.REVOKED_KEY);
    }

    const key = await this.deps.keyResolver.resolve(grant.tenantId, grant.keyId);
    if (!key) {
      return await this.reject(grant, FailureReason.UNKNOWN_KEY);
    }
    if (key.status === "REVOKED") {
      return await this.reject(grant, FailureReason.REVOKED_KEY);
    }
    if (key.status === "EXPIRED") {
      return await this.reject(grant, FailureReason.EXPIRED_OR_NOT_YET_VALID);
    }

    const now = Math.floor(Date.now() / 1000);
    if (now + skew < grant.issuedAt) {
      return await this.reject(grant, FailureReason.EXPIRED_OR_NOT_YET_VALID);
    }
    if (now - skew > grant.expiresAt) {
      return await this.reject(grant, FailureReason.EXPIRED_OR_NOT_YET_VALID);
    }
    if (grant.expiresAt - grant.issuedAt > DEFAULTS.MAX_GRANT_TTL_SECONDS) {
      return await this.reject(grant, FailureReason.EXPIRED_OR_NOT_YET_VALID);
    }

    const computedBodyHash = sha256Prefixed(canonicalRequest(grant.method, grant.path, ctx.requestBody));
    if (computedBodyHash !== grant.bodyHash) {
      return await this.reject(grant, FailureReason.BODY_HASH_MISMATCH);
    }

    const signingString = canonicalizeGrant(grant);
    if (!verifyHmac(key.secret, signingString, signature)) {
      return await this.reject(grant, FailureReason.INVALID_SIGNATURE);
    }

    // All checks pass — reserve the nonce atomically. If reservation fails
    // it means another verifier already claimed it: replay.
    const ttl =
      Math.max(1, grant.expiresAt - now) + skew + DEFAULTS.NONCE_EXTRA_TTL_SECONDS;
    const reserved = await this.deps.nonceStore.reserve(grant.tenantId, grant.nonce, ttl);
    if (!reserved) {
      return await this.reject(grant, FailureReason.REPLAY_DETECTED);
    }

    await this.deps.audit.record({
      eventType: "grant.verified",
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
    });

    return { valid: true, reason: "ok", grantId: grant.grantId };
  }

  private async reject(grant: SignedGrant["grant"], reason: string): Promise<VerifyResult> {
    try {
      await this.deps.audit.record({
        eventType: "grant.rejected",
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
        verificationStatus: "REJECTED",
        verificationReason: reason,
      });
    } catch {
      // audit failure must never cause the verifier to *accept* a grant.
    }
    return { valid: false, reason, grantId: grant.grantId };
  }
}
