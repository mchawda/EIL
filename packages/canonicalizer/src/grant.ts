import type { ExecutionGrant } from "@eil/core";

/**
 * Canonical representation of an ExecutionGrant for signing.
 *
 * Format: newline-separated `key=value` pairs in a fixed order. All grant
 * fields are present; optional fields are emitted as empty string when
 * absent. Numeric fields are stringified without leading zeros.
 *
 * The key order is part of the protocol and MUST NOT change without a
 * version bump.
 */
export function canonicalizeGrant(grant: ExecutionGrant): string {
  const fields: Array<readonly [string, string]> = [
    ["grant_id", grant.grantId],
    ["tenant_id", grant.tenantId],
    ["agent_id", grant.agentId],
    ["workflow_id", grant.workflowId ?? ""],
    ["tool", grant.tool],
    ["action", grant.action],
    ["resource", grant.resource ?? ""],
    ["method", grant.method.toUpperCase()],
    ["path", grant.path],
    ["body_hash", grant.bodyHash],
    ["issued_at", String(grant.issuedAt)],
    ["expires_at", String(grant.expiresAt)],
    ["nonce", grant.nonce],
    ["scope", grant.scope],
    ["key_id", grant.keyId],
  ];
  return fields.map(([k, v]) => `${k}=${v}`).join("\n");
}
