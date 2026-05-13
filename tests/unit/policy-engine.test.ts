import { describe, test, expect } from "bun:test";
import { evaluatePolicy, scopeMatches, scopeFor } from "@eil/policy-engine";
import type { AgentPolicyDocument } from "@eil/core";

const basePolicy: AgentPolicyDocument = {
  tenantId: "t1",
  agentId: "a1",
  allowedScopes: ["crm.contact.create", "crm.contact.read", "policy.quote.generate"],
  deniedScopes: ["payment.refund.issue", "admin.*"],
  conditions: { environments: ["prod"], maxTtlSeconds: 30 },
};

describe("scopeFor / scopeMatches", () => {
  test("scopeFor produces tool.action", () => {
    expect(scopeFor("crm", "contact.create")).toBe("crm.contact.create");
  });

  test("exact scope matches", () => {
    expect(scopeMatches("crm.contact.create", "crm.contact.create")).toBe(true);
    expect(scopeMatches("crm.contact.create", "crm.contact.delete")).toBe(false);
  });

  test("wildcard matches", () => {
    expect(scopeMatches("crm.*", "crm.contact.create")).toBe(true);
    expect(scopeMatches("crm.*", "crm.deal.create")).toBe(true);
    expect(scopeMatches("crm.*", "email.send")).toBe(false);
    expect(scopeMatches("*", "anything.at.all")).toBe(true);
  });

  test("wildcard does not match wrong prefix", () => {
    expect(scopeMatches("crm.contact.*", "crm.contact.create")).toBe(true);
    expect(scopeMatches("crm.contact.*", "crm.deal.create")).toBe(false);
  });
});

describe("evaluatePolicy", () => {
  test("denies when no policy is found", () => {
    const d = evaluatePolicy(null, {
      tenantId: "t1",
      agentId: "a1",
      tool: "crm",
      action: "contact.create",
    });
    expect(d.allow).toBe(false);
    expect(d.reason).toBe("no_policy_found");
  });

  test("allows scope on allowlist", () => {
    const d = evaluatePolicy(basePolicy, {
      tenantId: "t1",
      agentId: "a1",
      tool: "crm",
      action: "contact.create",
      environment: "prod",
    });
    expect(d.allow).toBe(true);
    expect(d.matchedScope).toBe("crm.contact.create");
    expect(d.effectiveTtlSeconds).toBeGreaterThan(0);
    expect(d.effectiveTtlSeconds).toBeLessThanOrEqual(30);
  });

  test("denies scope on denylist (overrides allowlist)", () => {
    const p: AgentPolicyDocument = {
      ...basePolicy,
      allowedScopes: ["payment.refund.issue", ...basePolicy.allowedScopes],
    };
    const d = evaluatePolicy(p, {
      tenantId: "t1",
      agentId: "a1",
      tool: "payment",
      action: "refund.issue",
      environment: "prod",
    });
    expect(d.allow).toBe(false);
    expect(d.reason).toBe("policy_denied");
  });

  test("denies tenant/agent mismatch", () => {
    const d = evaluatePolicy(basePolicy, {
      tenantId: "other-tenant",
      agentId: "a1",
      tool: "crm",
      action: "contact.create",
    });
    expect(d.allow).toBe(false);
    expect(d.reason).toBe("tenant_mismatch");
  });

  test("denies scope not in allowlist", () => {
    const d = evaluatePolicy(basePolicy, {
      tenantId: "t1",
      agentId: "a1",
      tool: "email",
      action: "send",
      environment: "prod",
    });
    expect(d.allow).toBe(false);
    expect(d.reason).toBe("scope_mismatch");
  });

  test("denies wrong environment", () => {
    const d = evaluatePolicy(basePolicy, {
      tenantId: "t1",
      agentId: "a1",
      tool: "crm",
      action: "contact.create",
      environment: "staging",
    });
    expect(d.allow).toBe(false);
    expect(d.reason).toBe("environment_not_allowed");
  });

  test("denies disallowed method when conditions specify allowedMethods", () => {
    const p: AgentPolicyDocument = {
      ...basePolicy,
      conditions: { ...basePolicy.conditions, allowedMethods: ["GET"] },
    };
    const d = evaluatePolicy(p, {
      tenantId: "t1",
      agentId: "a1",
      tool: "crm",
      action: "contact.create",
      method: "POST",
      environment: "prod",
    });
    expect(d.allow).toBe(false);
    expect(d.reason).toBe("invalid_method");
  });

  test("clamps requested ttl to maxTtlSeconds", () => {
    const d = evaluatePolicy(basePolicy, {
      tenantId: "t1",
      agentId: "a1",
      tool: "crm",
      action: "contact.create",
      environment: "prod",
      requestedTtlSeconds: 9999,
    });
    expect(d.allow).toBe(true);
    expect(d.effectiveTtlSeconds).toBeLessThanOrEqual(30);
  });

  test("never exceeds hard cap of 30s even if policy says higher", () => {
    const p: AgentPolicyDocument = {
      ...basePolicy,
      conditions: { ...basePolicy.conditions, maxTtlSeconds: 600 },
    };
    const d = evaluatePolicy(p, {
      tenantId: "t1",
      agentId: "a1",
      tool: "crm",
      action: "contact.create",
      environment: "prod",
      requestedTtlSeconds: 300,
    });
    expect(d.effectiveTtlSeconds).toBeLessThanOrEqual(30);
  });

  test("admin.* denylist blocks specific actions", () => {
    const p: AgentPolicyDocument = {
      ...basePolicy,
      allowedScopes: ["admin.user.delete"],
    };
    const d = evaluatePolicy(p, {
      tenantId: "t1",
      agentId: "a1",
      tool: "admin",
      action: "user.delete",
      environment: "prod",
    });
    expect(d.allow).toBe(false);
    expect(d.reason).toBe("policy_denied");
  });
});
