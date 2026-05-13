import { describe, test, expect } from "bun:test";
import { evaluatePolicy } from "@eil/policy-engine";
import type { AgentPolicyDocument } from "@eil/core";

describe("policy engine v2: rules + constraints", () => {
  const policy: AgentPolicyDocument = {
    tenantId: "t1",
    agentId: "a1",
    allowedScopes: ["crm.contact.create", "crm.contact.read"],
    conditions: { environments: ["prod"], maxTtlSeconds: 30 },
    rules: [
      {
        id: "rate-limit-creates",
        scope: "crm.contact.create",
        effect: "allow_with_constraints",
        constraints: { rateLimitPerMinute: 10, redactFields: ["email"] },
      },
      {
        id: "require-approval-on-high-risk",
        scope: "crm.contact.create",
        effect: "require_approval",
        when: { minRiskLevel: "high" },
        approval: { approverRoles: ["security"], timeoutMinutes: 30 },
      },
      {
        id: "deny-restricted-data",
        scope: "crm.*",
        effect: "deny",
        when: { dataClassificationIn: ["restricted", "regulated"] },
      },
      {
        id: "allow-premium-resources",
        scope: "crm.contact.read",
        effect: "allow_with_constraints",
        when: { resourceAttributes: { tier: ["premium", "enterprise"] } },
        constraints: { maxPayloadBytes: 4096 },
      },
    ],
  };

  test("merges constraints from matched rule into allow_with_constraints", () => {
    const d = evaluatePolicy(policy, {
      tenantId: "t1",
      agentId: "a1",
      tool: "crm",
      action: "contact.create",
      environment: "prod",
    });
    expect(d.outcome).toBe("allow_with_constraints");
    expect(d.constraints.rateLimitPerMinute).toBe(10);
    expect(d.constraints.redactFields).toContain("email");
    expect(d.matchedRules.length).toBeGreaterThan(0);
  });

  test("require_approval wins over allow_with_constraints when matched", () => {
    const d = evaluatePolicy(policy, {
      tenantId: "t1",
      agentId: "a1",
      tool: "crm",
      action: "contact.create",
      environment: "prod",
      riskLevel: "critical",
    });
    expect(d.outcome).toBe("require_approval");
    expect(d.approval?.approverRoles).toContain("security");
    expect(d.constraints.rateLimitPerMinute).toBe(10);
  });

  test("deny rule wins over require_approval and allow", () => {
    const d = evaluatePolicy(policy, {
      tenantId: "t1",
      agentId: "a1",
      tool: "crm",
      action: "contact.create",
      environment: "prod",
      dataClassification: "restricted",
    });
    expect(d.outcome).toBe("deny");
    expect(d.matchedRules.some((r) => r.scope === "crm.*")).toBe(true);
  });

  test("ABAC resource_attributes gate prevents unmatched tier", () => {
    const d = evaluatePolicy(policy, {
      tenantId: "t1",
      agentId: "a1",
      tool: "crm",
      action: "contact.read",
      environment: "prod",
      resourceAttributes: { tier: "free" },
    });
    // No matching rule for free tier → falls back to coarse allow-list match
    expect(d.outcome).toBe("allow");
  });

  test("ABAC resource_attributes gate triggers premium constraints", () => {
    const d = evaluatePolicy(policy, {
      tenantId: "t1",
      agentId: "a1",
      tool: "crm",
      action: "contact.read",
      environment: "prod",
      resourceAttributes: { tier: "premium" },
    });
    expect(d.outcome).toBe("allow_with_constraints");
    expect(d.constraints.maxPayloadBytes).toBe(4096);
  });

  test("payloadBytes exceeding constraint → deny", () => {
    const d = evaluatePolicy(policy, {
      tenantId: "t1",
      agentId: "a1",
      tool: "crm",
      action: "contact.read",
      environment: "prod",
      resourceAttributes: { tier: "premium" },
      payloadBytes: 10_000,
    });
    expect(d.outcome).toBe("deny");
    expect(d.reason).toBe("payload_too_large");
  });

  test("merging two allow_with_constraints rules takes the minimum rate-limit", () => {
    const p: AgentPolicyDocument = {
      ...policy,
      rules: [
        ...(policy.rules ?? []),
        {
          id: "extra-rate",
          scope: "crm.contact.create",
          effect: "allow_with_constraints",
          constraints: { rateLimitPerMinute: 3 },
        },
      ],
    };
    const d = evaluatePolicy(p, {
      tenantId: "t1",
      agentId: "a1",
      tool: "crm",
      action: "contact.create",
      environment: "prod",
    });
    expect(d.outcome).toBe("allow_with_constraints");
    expect(d.constraints.rateLimitPerMinute).toBe(3);
  });

  test("severity escalates to the highest matched rule's severity", () => {
    const p: AgentPolicyDocument = {
      ...policy,
      rules: [
        { id: "low", scope: "crm.*", effect: "allow_with_constraints", severity: "low" },
        { id: "med", scope: "crm.contact.*", effect: "allow_with_constraints", severity: "medium" },
      ],
    };
    const d = evaluatePolicy(p, {
      tenantId: "t1",
      agentId: "a1",
      tool: "crm",
      action: "contact.create",
      environment: "prod",
    });
    expect(d.severity).toBe("medium");
  });
});
