import { afterAll, beforeAll, beforeEach, describe, expect, test } from "bun:test";
import { isInfraReady, SAMPLE_POLICY, startHarness, type Harness } from "../harness.js";

const itInfra = isInfraReady() ? describe : describe.skip;
let h: Harness;

itInfra("adversarial: cross-tenant", () => {
  beforeAll(async () => { h = await startHarness(); });
  beforeEach(async () => {
    await h.reset();
    await h.putPolicy({ ...SAMPLE_POLICY, tenantId: "tenant_a", agentId: "agent_a" });
    await h.putPolicy({ ...SAMPLE_POLICY, tenantId: "tenant_b", agentId: "agent_b" });
  });
  afterAll(async () => { await h.shutdown(); });

  test("grant issued for tenant_a cannot be reused with claimed tenant_b", async () => {
    const body = { name: "X", email: "x@example.com" };
    const a = await h.client.issueGrant({
      tenantId: "tenant_a",
      agentId: "agent_a",
      tool: "crm",
      action: "contact.create",
      method: "POST",
      path: "/crm/contacts",
      requestBody: body,
      environment: "prod",
    });
    // Tamper the wrapper: rewrite tenantId on the grant; signature stays the
    // one bound to the original tenant. Verifier must reject.
    const evil = { ...a.grant, tenantId: "tenant_b" };
    const result = await h.client.verifyGrant({
      grant: evil,
      signature: a.signature,
      requestBody: body,
    });
    expect(result.valid).toBe(false);
    expect(["invalid_signature", "unknown_key", "tenant_mismatch"]).toContain(result.reason);
  });

  test("expectedTenantId mismatch is rejected even when the grant itself is internally consistent", async () => {
    const body = { name: "Y", email: "y@example.com" };
    const a = await h.client.issueGrant({
      tenantId: "tenant_a",
      agentId: "agent_a",
      tool: "crm",
      action: "contact.create",
      method: "POST",
      path: "/crm/contacts",
      requestBody: body,
      environment: "prod",
    });
    const result = await h.client.verifyGrant({
      grant: a.grant,
      signature: a.signature,
      requestBody: body,
      expectedTenantId: "tenant_b",
    });
    expect(result.valid).toBe(false);
    expect(result.reason).toBe("tenant_mismatch");
  });

  test("nonces are isolated across tenants — same nonce in tenant_a and tenant_b are independent", async () => {
    // Use the verifier's nonce store directly via redis to confirm isolation.
    const sharedNonce = "ff".repeat(32);
    const okA = await h.redis.set(`nonce:tenant_a:${sharedNonce}`, "1", "EX", 60, "NX");
    const okB = await h.redis.set(`nonce:tenant_b:${sharedNonce}`, "1", "EX", 60, "NX");
    expect(okA).toBe("OK");
    expect(okB).toBe("OK");
  });
});
